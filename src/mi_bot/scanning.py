"""Which files hold a key, for `mi scan` (docs/sdlc/leaks/spec.md, part 1).

It reads and changes nothing, and what it returns has no key in it, nor a part of one: a key is a
number, in the order they were found, told from another by a digest under a key of this run's own. A
file can be named after a key, so every path is cleaned before it leaves here. Only for that are the
values kept, in memory and until the scan ends.

A file is read in pieces, so its size doesn't matter. What can't be read is listed with the reason,
and never counted among the files that were.
"""

from __future__ import annotations

import codecs
import contextlib
import gzip
import hashlib
import json
import os
import re
import secrets
import stat
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from mi_bot import faults, keyshapes, scrub
from mi_bot.matching import joined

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
    path: str
    changed: datetime
    keys: dict[int, int] = field(default_factory=dict)  # number -> times


@dataclass
class Result:
    keys: list[Key] = field(default_factory=list)
    files: list[File] = field(default_factory=list)  # those that hold one
    not_checked: list[tuple[str, str]] = field(default_factory=list)  # (path, why)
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
    """In mi's own words: a message may quote what was read."""
    if isinstance(exc, OSError) and not isinstance(exc, gzip.BadGzipFile):
        return faults.why(exc)
    return "it is damaged, or cut off"  # an archive, of whichever kind


def _is_link(entry: os.DirEntry) -> bool:
    if entry.is_symlink():
        return True
    if os.name != "nt":
        return False
    # a junction is a link to a folder. (DirEntry.is_junction came with Python 3.12)
    tag = getattr(entry.stat(follow_symlinks=False), "st_reparse_tag", 0)
    return tag == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", None)


def _below(folder: str, result: Result) -> Iterator[tuple[str, os.stat_result]]:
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
                        result.not_checked.append((entry.path, _reason(exc)))
        except FileNotFoundError:
            pass  # the same
        except OSError as exc:
            result.not_checked.append((now, _reason(exc)))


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
) -> list[_Target]:
    found: dict[str, _Target] = {}
    for root, config in roots:
        # the place itself may be a link, as in a dotfiles repo: it was asked for
        real = os.path.realpath(root)
        try:
            info = os.stat(real)
        except OSError as exc:
            result.not_checked.append((str(root), _reason(exc)))
            continue
        if stat.S_ISDIR(info.st_mode):
            files = _below(real, result)
        elif stat.S_ISREG(info.st_mode):
            files = iter([(real, info)])
        else:
            result.not_checked.append((str(root), "not a file or a folder"))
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
        self._values = _InPaths()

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
            self._values.add(one.value)
            yield hashlib.blake2b(one.value, key=self._mark).digest(), one.kind, 1

    def clean(self, path: str) -> str:
        return clean_path(path, self._values.spans(path))


class _InPaths:
    """The values that a scan found, to take them out of the paths it shows: only the file that names
    a key may say that it is one. As they are, or as Claude Code names the folder of a project, with a
    dash for each sign. What only looks like one goes too: that costs little."""

    def __init__(self) -> None:
        self._by_start: dict[str, set[str]] = {}

    def add(self, value: bytes) -> None:
        text = value.decode("utf-8", "surrogateescape")
        with contextlib.suppress(ValueError):  # as JSON writes it: a\\/b
            self.keep(str(json.loads(f'"{text}"')))
        self.keep(text)

    def keep(self, text: str) -> None:
        if len(flat := _flat(text)) > 1:
            self._by_start.setdefault(flat[:2], set()).add(flat)

    def spans(self, path: str) -> Iterator[tuple[int, int]]:
        flat = _flat(path)
        for at in range(len(flat)):
            for value in self._by_start.get(flat[at : at + 2], ()):
                if flat.startswith(value, at):
                    yield at, at + len(value)


def _flat(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "-", text).lower()  # as long as it was


# A key in a file's name, or the start of one. Looser than the formats: what is left out of a path
# costs little, and a letter of a key must not be shown.
_IN_A_PATH = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    + "|".join(map(re.escape, sorted({*scrub.TOKEN_PREFIXES, *(p.decode() for p in keyshapes.PREFIXES if len(p) > 2)},
                                     key=len, reverse=True)))
    + r")(?=[\w\-]*[0-9])[\w\-]{12,}(?:\.[\w\-]{16,})*"
)  # fmt: skip


def clean_path(path: str, values: Iterable[tuple[int, int]] = ()) -> str:
    """A path to show: with no key in it, and nothing that a terminal would act on. `values`: where
    it has one that its format doesn't tell."""
    data = path.encode("utf-8", "surrogatepass")
    # all of them on the path as it is: with one taken out first, the rest of another would stay
    spans = [*values, *(match.span() for match in _IN_A_PATH.finditer(path))]
    for one in keyshapes.find(data):
        start = len(data[: one.start].decode("utf-8", "surrogatepass"))
        spans.append(
            (start, start + len(data[one.start : one.end].decode("utf-8", "surrogatepass")))
        )
    out, last = [], 0
    for start, end in joined(spans, touching=False):
        out += (path[last:start], scrub.REDACTED)
        last = end
    return "".join(c if c.isprintable() else "?" for c in "".join(out) + path[last:])


# ----------------------------------------------------------------------------- one key of mi's


WINDOW = (
    512 * 1024
)  # how much text the scrubber gets at once: reading escapes takes many times that


class OneKey:
    """A `Finder` of one value, in every way the scrubber can find one: as it is, in hex and in base64,
    and with any of its letters escaped, for JSON inside JSON, a URL, a page or a program (L4).

    It has to be whole in one window to be found, so a window goes on for AFTER: room for sixteen letters in
    place of each one of a key of 4,000. Each place counts in the window it begins in, so once."""

    by_name = False

    def __init__(self, name: str, value: str):
        self.name = name
        self._scrubber = scrub.Scrubber(high_entropy="off")
        self._scrubber.add(name, value)
        self._values = _InPaths()
        self._values.keep(value)
        self.too_long = self._scrubber.max_bytes() > keyshapes.AFTER

    def __call__(self, data: bytes, lo: int, hi: int, config: bool) -> Iterator[tuple[bytes, str, int]]:  # fmt: skip
        times = 0
        for start in range(lo, hi, WINDOW):
            stop = min(hi, start + WINDOW)
            # what isn't UTF-8 stays what it was, so that places can be counted in bytes
            text = data[start : stop + keyshapes.AFTER].decode("utf-8", "surrogateescape")
            at, place = 0, start
            for begins, _ in self._scrubber.spans(text):
                place += len(text[at:begins].encode("utf-8", "surrogateescape"))
                at = begins
                times += place < stop
        if times:
            yield b"", self.name, times

    def clean(self, path: str) -> str:
        return clean_path(path, [*self._scrubber.spans(path), *self._values.spans(path)])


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
    targets = _targets(roots, since, result)
    done, total = 0, sum(target.info.st_size for target in targets)
    for target in targets:
        try:
            times = _in_file(target, finder, lambda at, so_far=done: progress(so_far + at, total))
        except NotChecked as exc:
            result.not_checked.append((target.path, str(exc)))
        except FileNotFoundError:
            pass  # deleted since it was listed: there is nothing left to check
        except Exception as exc:  # noqa: BLE001 - a damaged archive raises kinds of its own
            result.not_checked.append((target.path, _reason(exc)))
        else:
            if times is None:
                result.pictures += 1
            else:
                result.read += 1
                result.size += target.info.st_size
                if _too_big(target, finder):
                    why = f"too big to look for keys by their names (over {MAX_CONFIG >> 20} MB): only the known formats were looked for"
                    result.not_checked.append((target.path, why))
                if times:
                    _add(result, numbers, target, times)
        done += target.info.st_size
    progress(total, total)
    result.not_checked = sorted(set(result.not_checked))  # two places may share a folder
    _clean(result, finder)
    return result


def _clean(result: Result, finder: AnyKey | OneKey) -> None:
    """Every path in a result, and only now: a file read later may say what is a key in an earlier path."""
    result.not_checked = [(finder.clean(path), why) for path, why in result.not_checked]
    for file in result.files:
        file.path = finder.clean(file.path)
    for key in result.keys:
        key.in_config = [finder.clean(path) for path in key.in_config]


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


def _add(result: Result, numbers: dict[bytes, int], target: _Target, times: Counter) -> None:
    file = File(target.path, datetime.fromtimestamp(target.info.st_mtime).astimezone())
    for (mark, kind), count in times.items():
        if mark not in numbers:
            numbers[mark] = len(result.keys) + 1
            result.keys.append(Key(numbers[mark], kind))
        key = result.keys[numbers[mark] - 1]
        if key.number not in file.keys:
            key.files += 1
            if target.config:
                key.in_config.append(target.path)
        file.keys[key.number] = file.keys.get(key.number, 0) + count
        key.times += count
    result.files.append(file)
