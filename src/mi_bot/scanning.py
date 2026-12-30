"""Which files hold a key, for `mi scan` (docs/sdlc/leaks/spec.md, part 1).

It reads and changes nothing, and what it returns has no key in it, nor a part of one: a key is a
number, in the order they were found, and the values are kept as digests under a key of this run's
own, to tell one from another. A path is cleaned before it leaves here, since a file can be named
after a key.

A file is read in pieces, so its size doesn't matter. What can't be read is listed with the reason,
and never counted among the files that were.
"""

from __future__ import annotations

import codecs
import gzip
import hashlib
import os
import re
import secrets
import stat
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote_to_bytes

from mi_bot import keyshapes, scrub

PIECE = 4 * 1024 * 1024
MAX_CONFIG = 32 * 1024 * 1024  # a bigger one is searched for known formats only, and that is said

# (what tells one key from another, its kind, how many times) for the part of a piece from lo to hi
Finder = Callable[[bytes, int, int, bool], Iterable[tuple[bytes, str, int]]]


class NotChecked(Exception):
    """This file can't be searched; the message says why."""


@dataclass
class Key:
    number: int
    kind: str
    files: int = 0
    times: int = 0
    in_config: list[str] = field(default_factory=list)


@dataclass
class File:
    path: str  # cleaned
    changed: datetime
    keys: dict[int, int] = field(default_factory=dict)  # number -> times


@dataclass
class Result:
    keys: list[Key] = field(default_factory=list)
    files: list[File] = field(default_factory=list)  # those that hold one
    not_checked: list[tuple[str, str]] = field(default_factory=list)  # (cleaned path, why)
    read: int = 0
    size: int = 0
    older: int = 0
    pictures: int = 0
    links: int = 0

    @property
    def exit_code(self) -> int:
        """1 for a key found, and it is 1 too where some files couldn't be read: that is said."""
        return 1 if self.files else 2 if self.not_checked else 0


@dataclass(frozen=True)
class _Target:
    path: str
    info: os.stat_result
    config: bool


# ------------------------------------------------------------------------------- the files


def _reason(exc: BaseException) -> str:
    """The class only: a message may quote what was read."""
    said = {"PermissionError": "no permission", "FileNotFoundError": "not found"}
    name = type(exc).__name__
    return said.get(name, f"couldn't be read ({name})")


def _is_link(entry: os.DirEntry) -> bool:
    if entry.is_symlink():
        return True
    if os.name != "nt":
        return False
    # a junction is a link to a folder. (DirEntry.is_junction came with Python 3.12)
    tag = getattr(entry.stat(follow_symlinks=False), "st_reparse_tag", 0)
    return tag == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", None)


def _below(folder: str, result: Result, clean: Callable[[str], str]) -> Iterator[tuple[str, os.stat_result]]:  # fmt: skip
    """Every regular file in a folder. A link is counted and not followed: what it points to is
    either in a place that is read anyway, or outside those that were asked for (L5)."""
    waiting = [folder]
    while waiting:
        now = waiting.pop()
        try:
            with os.scandir(now) as entries:
                for entry in entries:
                    try:
                        if _is_link(entry):
                            result.links += 1
                        elif entry.is_dir(follow_symlinks=False):
                            waiting.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            # (on Windows the entry's own stat may be behind the file)
                            yield entry.path, os.stat(entry.path, follow_symlinks=False)
                    except FileNotFoundError:
                        pass  # deleted meanwhile, as an agent's old transcripts are
                    except OSError as exc:
                        result.not_checked.append((clean(entry.path), _reason(exc)))
        except FileNotFoundError:
            pass  # the same
        except OSError as exc:
            result.not_checked.append((clean(now), _reason(exc)))


_CONFIG_NAME = re.compile(r"mcp|config|settings|secret|credential|opencode|^\.claude\.json", re.I)
_CONFIG_ENDS = (".toml", ".yaml", ".yml", ".ini", ".cfg", ".conf", ".env", ".properties")


def is_config(path: str) -> bool:
    """Whether a file somebody named is a settings file, where a name such as GITHUB_TOKEN says
    what the value is. In a transcript it would find the word "token" in people's sentences."""
    name = os.path.basename(path)
    if name.lower().endswith((".json", ".jsonc")):
        return _CONFIG_NAME.search(name) is not None
    return name.lower().endswith(_CONFIG_ENDS) or name.startswith(".env") or name == ".npmrc"


def _targets(
    roots: Iterable[tuple[Path, bool | None]],
    since: datetime | None,
    result: Result,
    clean: Callable[[str], str],
) -> list[_Target]:
    found: dict[str, _Target] = {}
    for root, config in roots:
        # the place itself may be a link, as in a dotfiles repo: it was asked for
        real = os.path.realpath(root)
        try:
            info = os.stat(real)
        except OSError as exc:
            result.not_checked.append((clean(str(root)), _reason(exc)))
            continue
        if stat.S_ISDIR(info.st_mode):
            files = _below(real, result, clean)
        elif stat.S_ISREG(info.st_mode):
            files = iter([(real, info)])
        else:
            result.not_checked.append((clean(str(root)), "not a file or a folder"))
            continue
        for path, about in files:
            if since is not None and about.st_mtime < since.timestamp():
                result.older += 1
                continue
            as_config = is_config(path) if config is None else config
            key = os.path.normcase(path)
            if key not in found or as_config:
                found[key] = _Target(path, about, as_config)
    return sorted(found.values(), key=lambda t: t.path)


# -------------------------------------------------------------------------------- one file

# Pictures, sound, video and fonts have no text to read. (An archive or a PDF does have some.)
_PICTURE = re.compile(
    rb"\x89PNG|\xff\xd8\xff|GIF8|RIFF....(?:WEBP|WAVE|AVI )|....ftyp|OggS|ID3|\x1aE\xdf\xa3|wOF[F2]",
    re.DOTALL,
)
_PACKED = {
    b"PK\x03\x04": "an archive",
    b"7z\xbc\xaf\x27\x1c": "an archive",
    b"\xfd7zXZ\x00": "an archive",
    b"Rar!\x1a\x07": "an archive",
    b"BZh91AY&SY": "an archive",
    b"%PDF-": "a PDF",
}
ZSTD = "compressed with zstd, which mi can read with Python 3.14 or later"


class _Recoded:
    """A UTF-16 file, as PowerShell writes one, read as UTF-8."""

    def __init__(self, raw):
        self.raw, self.decoder = raw, codecs.getincrementaldecoder("utf-16")("replace")

    def read(self, size: int) -> bytes:
        while piece := self.raw.read(size):
            if text := self.decoder.decode(piece):
                return text.encode("utf-8", "replace")
        return b""


def _text(raw):
    """What to read the file's text from. None: a picture."""
    head = raw.read(32)
    raw.seek(0)
    if _PICTURE.match(head):
        return None
    for start, what in _PACKED.items():
        if head.startswith(start):
            raise NotChecked(what)
    if head.startswith(b"\x1f\x8b"):
        return gzip.GzipFile(fileobj=raw)
    if head.startswith(b"\x28\xb5\x2f\xfd"):  # Codex packs its older transcripts
        try:
            from compression import zstd  # type: ignore[import-not-found]
        except ImportError:
            raise NotChecked(ZSTD) from None
        return zstd.ZstdFile(raw)
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return _Recoded(raw)
    return raw


def _open(path: str):
    """Only a regular file, and not one that a link took the place of since it was listed. (A pipe
    would wait for ever: O_NONBLOCK is for that.)"""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0))
    raw = os.fdopen(fd, "rb", buffering=0)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        raw.close()
        raise NotChecked("no longer a file")
    return raw


def pieces(source) -> Iterator[tuple[bytes, int, int]]:
    """(bytes, lo, hi) for each piece: what begins from lo to before hi is this piece's to find, and
    the rest is what is around it, so that a key across two pieces is found once and whole."""
    data, lo = b"", 0
    while new := source.read(PIECE):
        data += new
        hi = len(data) - keyshapes.AFTER
        if hi > lo:
            yield data, lo, hi
            first = max(0, hi - keyshapes.BEFORE)
            data, lo = data[first:], hi - first
    yield data, lo, len(data)


# ------------------------------------------------------------------------------- any key


class AnyKey:
    """A `Finder` of keys by their format, and in a config file by their name."""

    by_name = True

    def __init__(self) -> None:
        self._mark = secrets.token_bytes(32)

    def __call__(self, data: bytes, lo: int, hi: int, config: bool) -> Iterator[tuple[bytes, str, int]]:  # fmt: skip
        found = keyshapes.find(data, lo, hi)
        if config:  # a known format says more than a name does, so it goes first where they meet
            named = [
                one
                for one in keyshapes.find_named(data, lo, hi)
                if not any(one.start < f.end and f.start < one.end for f in found)
            ]
            found += named
        for one in found:
            yield hashlib.blake2b(one.value, key=self._mark).digest(), one.kind, 1

    def clean(self, path: str) -> str:
        return clean_path(path)


# A key in a file's name, or the start of one. Looser than the formats: what is left out of a path
# costs little, and a letter of a key must not be shown.
_IN_A_PATH = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    + "|".join(map(re.escape, sorted({*scrub.TOKEN_PREFIXES, *(p.decode() for p in keyshapes.PREFIXES if len(p) > 2)},
                                     key=len, reverse=True)))
    + r")(?=[\w\-]*[0-9])[\w\-]{12,}(?:\.[\w\-]{16,})*"
)  # fmt: skip


def clean_path(path: str) -> str:
    """A path to show: with no key in it, and nothing that a terminal would act on."""
    path = _IN_A_PATH.sub(scrub.REDACTED, path)
    data = os.fsencode(path)
    for one in reversed(keyshapes.find(data)):
        data = data[: one.start] + scrub.REDACTED.encode() + data[one.end :]
    return "".join(c if c.isprintable() else "?" for c in os.fsdecode(data))


# ----------------------------------------------------------------------------- one key of mi's


class OneKey:
    """A `Finder` of one value, in every form the scrubber knows: as it is, escaped in JSON, in a
    URL, in hex and in base64 (L4). The scrubber itself is too slow for gigabytes, so the forms are
    looked for as bytes, and the text is read once more for each level of %-escapes."""

    by_name = False

    def __init__(self, name: str, value: str):
        self.name = name
        self._scrubber = scrub.Scrubber(high_entropy="off")
        self._scrubber.add(name, value)
        forms = dict(scrub.variants(value))
        # a transcript holds JSON inside JSON, where a value with a quote or a line in it is
        # escaped twice
        for form in [form for form, kind in forms.items() if kind == "json"]:
            forms |= {text: "json" for text, kind in scrub.variants(form) if kind == "json"}
        self._forms = [f.encode() for f, kind in forms.items() if len(f) >= scrub.MIN_SECRET_LEN]
        self._forms.sort(key=len, reverse=True)
        self._plain = {v.encode() for v in (value, value.replace(" ", "+"))}
        # each level of escapes makes a letter three times as long, and there may be three
        longest = max(len(v) for v in self._plain) * 3**scrub.ESCAPED_TIMES
        self._reach = min(keyshapes.AFTER, max(longest, *(len(f) for f in self._forms)))

    def __call__(self, data: bytes, lo: int, hi: int, config: bool) -> Iterator[tuple[bytes, str, int]]:  # fmt: skip
        # those that begin in this piece: all from lo on, less those that begin after hi
        times = self._times(data[lo : hi + self._reach])
        if times and hi < len(data):
            times -= self._times(data[hi : hi + self._reach])
        if times > 0:
            yield b"", self.name, times

    def _times(self, data: bytes) -> int:
        spans = []
        for form in self._forms:
            at = data.find(form)
            while at >= 0:
                spans.append((at, at + len(form)))
                at = data.find(form, at + len(form))
        times, end = 0, -1
        for start, stop in sorted(spans):  # a form can be inside a longer one
            times, end = times + (start >= end), max(end, stop)
        for _ in range(scrub.ESCAPED_TIMES):
            if b"%" not in data:
                break
            data = unquote_to_bytes(data)
            times = max(times, sum(data.count(value) for value in self._plain))
        return times

    def clean(self, path: str) -> str:
        return clean_path(self._scrubber.scrub_text(path))


# --------------------------------------------------------------------------------- the scan


def scan(
    roots: Iterable[tuple[Path, bool | None]],
    finder: AnyKey | OneKey,
    *,
    since: datetime | None = None,
    progress: Callable[[int, int], None] = lambda done, total: None,
) -> Result:
    """`roots`: files and folders, each with whether its files are settings files (None: judge by
    the name)."""
    result, numbers = Result(), {}
    targets = _targets(roots, since, result, finder.clean)
    done, total = 0, sum(target.info.st_size for target in targets)
    for target in targets:
        try:
            times = _in_file(target, finder, lambda at, so_far=done: progress(so_far + at, total))
        except NotChecked as exc:
            result.not_checked.append((finder.clean(target.path), str(exc)))
        except FileNotFoundError:
            pass  # deleted since it was listed: there is nothing left to check
        except Exception as exc:  # noqa: BLE001 - a damaged archive raises kinds of its own
            result.not_checked.append((finder.clean(target.path), _reason(exc)))
        else:
            if times is None:
                result.pictures += 1
            else:
                result.read += 1
                result.size += target.info.st_size
                if _too_big(target, finder):
                    why = f"too big to look for keys by their names (over {MAX_CONFIG >> 20} MB): only the known formats were looked for"
                    result.not_checked.append((finder.clean(target.path), why))
                if times:
                    _add(result, numbers, target, times, finder.clean(target.path))
        done += target.info.st_size
    progress(total, total)
    result.not_checked = sorted(set(result.not_checked))  # two places may share a folder
    return result


def _too_big(target: _Target, finder: AnyKey | OneKey) -> bool:
    return target.config and finder.by_name and target.info.st_size > MAX_CONFIG


def _in_file(
    target: _Target, finder: AnyKey | OneKey, progress: Callable[[int], None]
) -> Counter | None:
    times: Counter = Counter()
    by_name = target.config and not _too_big(target, finder)
    with _open(target.path) as raw:
        if (source := _text(raw)) is None:
            return None
        for data, lo, hi in pieces(source):
            for mark, kind, count in finder(data, lo, hi, by_name):
                times[mark, kind] += count
            progress(raw.tell())
    return times


def _add(result: Result, numbers: dict[bytes, int], target: _Target, times: Counter, path: str) -> None:  # fmt: skip
    file = File(path, datetime.fromtimestamp(target.info.st_mtime).astimezone())
    for (mark, kind), count in times.items():
        if mark not in numbers:
            numbers[mark] = len(result.keys) + 1
            result.keys.append(Key(numbers[mark], kind))
        key = result.keys[numbers[mark] - 1]
        if key.number not in file.keys:
            key.files += 1
            if target.config:
                key.in_config.append(path)
        file.keys[key.number] = file.keys.get(key.number, 0) + count
        key.times += count
    result.files.append(file)
