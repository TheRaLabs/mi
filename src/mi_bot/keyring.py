"""Writing to the OS keychain and to the config file, for every surface that does.

`mi secrets add --store` asks for the value on the user's terminal, and `request_secret` in a
hidden dialog. mi hands it to the OS tool (`put`), on stdin and never in argv. On Linux
`secret-tool` asks at the terminal itself (cli.py); macOS's `security` would keep 128 characters.

The config file is edited as text, since the user's comments and order are theirs: a block
is added at the end, or cut out whole, and only when the file then parses to what was
meant. Every writer holds `config_lock`, and every keychain item is set up under `item_lock`.
"""

from __future__ import annotations

import codecs
import contextlib
import errno
import hashlib
import json
import os
import re
import sys
import time
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

from mi_bot import config, faults, filelock
from mi_bot.paths import ensure_private_dir
from mi_bot.secrets.base import SecretError, run_cli

# `security -i` reads a command as one line of at most 4096 bytes, and the value is two hex
# digits a byte
MAX_VALUE = 1900
# as it is, between quotes, one that needs no escape can be longer (`put`'s `long`)
MAX_LONG = 3700


class Busy(Exception):
    """Another mi process holds the lock."""


class ItemExists(SecretError):
    """The keychain already has the item, and replacing it wasn't asked for."""

    code = "item_exists"


# ----------------------------------------------------------------------------- locks


def lock_dir() -> Path:
    """Where the locks of keychain items live: mi's default state folder, found without MI_HOME or
    XDG_STATE_HOME. The keychain is the user's, so every mi install must share the lock:
    one under another MI_HOME could otherwise store the same item at the same time. So are the
    questions on the user's screen (waiting.py). MI_LOCK_DIR is for the tests, which start a mi of their
    own: two with different ones don't wait for each other."""
    if own := os.environ.get("MI_LOCK_DIR"):
        return Path(own)
    if sys.platform == "win32":
        local = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(local) / "mi" / "locks"
    import pwd

    try:
        home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    except KeyError:  # a uid with no passwd entry, as in some containers
        home = Path.home()
    return home / ".local" / "state" / "mi" / "locks"


def item_lock(ref: str):
    """An exclusive lock on one keychain item, between mi processes: a second setup of it
    is refused at once (Busy)."""
    return _shared_lock(item_file(ref, "").name)


def item_file(ref: str, suffix: str) -> Path:
    """The name that belongs to one keychain item in the folder every mi install shares."""
    return lock_dir() / f"store-{_digest(ref)}{suffix}"


@contextlib.contextmanager
def item_turn(ref: str, seconds: float, check: Callable[[], None] = lambda: None):
    """The same lock, for a caller that has to get it: it tries for so long, and then raises Busy.
    `check` is called between tries, and stops the wait by raising."""
    until = time.monotonic() + seconds
    with contextlib.ExitStack() as held:
        while True:
            try:
                held.enter_context(item_lock(ref))
                break
            except Busy:
                if time.monotonic() > until:
                    raise
            check()
            time.sleep(0.1)
        yield


def config_lock(path: Path, *, wait: bool = True):
    """An exclusive lock on one config file, between mi processes, for a check and an edit
    that must not interleave with another's. Held for moments, so it waits.

    mi 0.4.0 and earlier have this lock in `lock_dir`. One that still runs doesn't wait for this mi, nor
    this one for it: of two changes in the same few milliseconds, one could be lost."""
    return _lock(Path(os.path.realpath(path)), wait=wait, elsewhere=True)


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def append_lock(path: Path):
    """An exclusive lock on one file mi processes add lines to, for one line."""
    return _lock(path, wait=True)


def count_lock(path: Path):
    """An exclusive lock on the count of how often keys were used, for one read and one write of it. (mi 0.4.0
    and earlier have no limits, and so no count.)"""
    # the folder's own path, and not where the file may link to: writing it puts a file in the link's place
    return _lock(path.parent.resolve() / path.name, wait=True)


@contextlib.contextmanager
def _lock(file: Path, *, wait: bool, elsewhere: bool = False):
    """An exclusive lock between mi processes on one file, with a file of its own beside that, which goes
    with the lock. Raises Busy if it is held (or, waiting, if Windows gives up after its 10 tries).
    `elsewhere`: where the folder is read-only, as for a config that a system made, the lock is in
    `lock_dir`. mi can't change that file, but may have something else to do that goes by it."""
    places = [file.with_name(f".{file.name}.lock")]
    if elsewhere:
        places.append(lock_dir() / f"config-of-{_digest(str(file))}.lock")
    for place in places:
        try:
            # one that is there keeps its mode: it may be the user's own
            if not place.parent.is_dir():
                ensure_private_dir(place.parent)
            fd = filelock.acquire(place, wait=wait)
            break
        except OSError as exc:
            why = exc
    else:
        raise faults.Told(
            f"can't lock {file} ({faults.why(why)}): mi makes a small file beside it while it changes it, so that "
            f"no two of your mi do at once. Make {file.parent} a folder you can write in"
        ) from None
    if fd is None:
        raise Busy()
    try:
        yield
    finally:
        filelock.release(fd, place)


def _shared(name: str) -> tuple[int | None, Path]:
    """A lock in the folder every mi install shares. A folder that can't be written is said to be so here,
    as a caller would blame the keychain."""
    folder = lock_dir()
    try:
        place = ensure_private_dir(folder) / f"{name}.lock"
        return filelock.acquire(place), place
    except OSError as exc:
        raise faults.Told(
            f"can't write in {folder} ({faults.why(exc)}). mi keeps the locks of keychain items there, wherever "
            "MI_HOME is, so that no two of your mi change one key at once. Make that folder one you can "
            "write in, or mount one there"
        ) from None


def try_shared() -> None:
    """For `mi doctor`: raises what a change of a keychain item would."""
    fd, place = _shared("doctor")
    if fd is not None:
        filelock.release(fd, place)


@contextlib.contextmanager
def _shared_lock(name: str):
    """The lock of a keychain item. Busy if it is held.

    Its file stays, though nobody holds it. An older mi that runs beside this one doesn't look whether the
    file it locked is still there: it could hold the lock on one that was just taken away, while another
    mi holds it on a new one, and then two change one key at once. There is one for each keychain item, so
    they stay few. (`config-*`, `append-*` and `count-*` there are of mi 0.4.0 and earlier, for the same
    reason left alone.)"""
    fd, _ = _shared(name)
    if fd is None:
        raise Busy()
    try:
        yield
    finally:
        os.close(fd)  # closing releases the lock


# -------------------------------------------------------------------- the config file


def toml(value) -> str:
    """A string, a number, a boolean or a list of strings, for a block: JSON writes each as
    TOML does, but for DEL, and for an emoji if it had to be ASCII."""
    return json.dumps(value, ensure_ascii=False).replace("\x7f", "\\u007f")


def not_addable(cfg_file: Path, block: str) -> str:
    """Why the config file, as it is now, would not load with `block` appended, or ""."""
    try:
        current = config.text_of(cfg_file)
        block.encode("utf-8")
        config.parse(tomllib.loads(current + block))
    except OSError as exc:
        return f"{cfg_file} can't be read ({faults.why(exc)})"
    except UnicodeError:
        return f"{cfg_file}, or what would be added to it, isn't UTF-8 text"
    except config.ConfigError as exc:
        return str(exc)
    except tomllib.TOMLDecodeError as exc:
        return config.toml_problem(exc)
    return ""


def append(cfg_file: Path, block: str) -> None:
    """Append a block, under config_lock and after not_addable. The file is replaced whole, so
    a full disk leaves the old config, never half a block that breaks every task."""
    ensure_private_dir(cfg_file.parent)
    replace_text(cfg_file, config.text_of(cfg_file) + block)


class CantRemove(Exception):
    """The block couldn't be cut out safely; the message says why. Nothing was written."""


_HEADER = re.compile(r"\s*\[")


def without_block(text: str, section: str, name: str) -> str:
    """`text` without the [section.name] block: from its header to the last line that is
    its own (comments and blank lines before the next header belong to what follows).
    Raises CantRemove unless the result parses to exactly the old config minus that entry,
    so a block written another way (inline, dotted keys, sub-tables) is never half cut."""
    try:
        want: dict[str, Any] = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise CantRemove(f"the config doesn't parse: {exc}") from None
    if name not in want.get(section, {}):
        raise CantRemove(f"the config has no [{section}.{name}]")
    del want[section][name]
    lines = text.splitlines(keepends=True)
    header = re.compile(rf"\s*\[\s*{re.escape(section)}\s*\.\s*{re.escape(name)}\s*\]")
    starts = [i for i, line in enumerate(lines) if header.match(line)]
    for start in starts:
        # a header-like line inside a multi-line value isn't the end: try each in turn
        ends = [i for i in range(start + 1, len(lines)) if _HEADER.match(lines[i])]
        for end in [*ends, len(lines)]:
            stop = end
            while stop > start + 1 and (
                not lines[stop - 1].strip() or lines[stop - 1].lstrip().startswith("#")
            ):
                stop -= 1
            left = "".join(lines[:start]).rstrip("\n")
            rest = "".join(lines[stop:]).lstrip("\n")
            out = "\n\n".join(p for p in (left, rest) if p.strip())
            out = out if not out or out.endswith("\n") else out + "\n"
            try:
                got = tomllib.loads(out)
            except tomllib.TOMLDecodeError:
                continue
            if got.get(section, {}) == want[section] and {
                k: v for k, v in got.items() if k != section
            } == {k: v for k, v in want.items() if k != section}:
                return out
    raise CantRemove(f"[{section}.{name}] isn't a plain block mi can cut out; delete it by hand")


def replace_text(cfg_file: Path, text: str) -> None:
    """Write the config whole: beside the file, then renamed over it, with its mode, its line ends
    and its byte-order mark kept. A config that is a symlink (a dotfiles repo) stays one: its
    target is what's replaced. A file the user made read-only is refused, though a rename would
    get past its mode."""
    import tempfile

    target = Path(os.path.realpath(cfg_file))
    if target.exists() and not os.access(target, os.W_OK):
        raise PermissionError(errno.EACCES, "the config file is read-only")
    mode = target.stat().st_mode & 0o7777 if target.exists() else 0o600
    before = filelock.patiently(target.read_bytes) if target.exists() else b""
    newline = "\r\n" if b"\r\n" in before else ""  # `text` was read with \n
    encoding = "utf-8-sig" if before.startswith(codecs.BOM_UTF8) else "utf-8"
    fd, tmp = tempfile.mkstemp(prefix=target.name + ".", dir=target.parent)
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline=newline) as fh:
            fh.write(text)
        os.chmod(tmp, mode)
        filelock.patiently(lambda: os.replace(tmp, target))  # an open session may be reading it
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


# -------------------------------------------------------------------- keychain items


def split_item(ref: str) -> tuple[str, str] | None:
    """keychain://SERVICE/ACCOUNT -> (SERVICE, ACCOUNT); None for a reference that doesn't
    name one item (with no account, a tool answers with whichever it lists first)."""
    if not ref.startswith("keychain://"):
        return None
    service, _, account = ref.removeprefix("keychain://").partition("/")
    return (service, account) if service and account else None


def sharers(cfg: config.Config, ref: str, name: str) -> list[str]:
    """What else in the config reads the keychain item `ref` names: another secret, or a
    store's unlock reference. A new value for one would be a new value for all of them, each
    with its own destinations. A reference with no account may answer with any item of its
    service, so it counts."""
    item = split_item(ref)
    if item is None:
        return []
    refs = {f"secrets.{n}": s.ref for n, s in cfg.secrets.items() if n != name}
    refs |= {f"databases.{n}": d.ref for n, d in cfg.databases.items() if n != name}
    for store, options in cfg.stores.items():
        if isinstance(options, dict):
            refs |= {f"stores.{store}.{key}": v for key, v in options.items()
                     if key.endswith("_ref") and isinstance(v, str)}  # fmt: skip
    same = {f"keychain://{item[0]}/{item[1]}", f"keychain://{item[0]}", f"keychain://{item[0]}/"}
    return sorted(where for where, other in refs.items() if other in same)


def has(store, service: str, account: str) -> bool:
    """Whether the keychain item exists. Anything but a clear yes or no raises, since
    storing on an unknown could replace an item nobody said to. macOS lists the item's
    attributes only, never its value; libsecret and Windows have no such call, so there
    the value is read and dropped unseen."""
    from mi_bot.secrets import wincred

    if store.platform == "darwin":
        code, _, _ = run_cli([store.binary, "find-generic-password", "-s", service, "-a", account])
        if code not in (0, 44):  # 44: no such item
            raise SecretError(f"security exited {code}")
        return code == 0
    if store.platform == "win32":
        return wincred.read(f"{service}/{account}") is not None  # OSError but for not-found
    # secret-tool lookup: 0 when the item exists, even with an empty value; 1 and nothing
    # on stderr when there is none; 1 with a message on any error (secret-tool.c)
    code, _, errors = run_cli([store.binary, "lookup", "service", service, "account", account])
    if code == 0:
        return True
    if code == 1 and not errors.strip():
        return False
    raise SecretError(f"secret-tool exited {code}")


def storable(value: str, most: int = MAX_VALUE) -> str:
    """Why the keychain tools can't hold `value` as it is, or "". macOS hands a value that
    isn't plain ASCII back as hex, and reads at most 4096 bytes a line, so it would be
    stored wrong or not at all; one rule on every OS, since keys are ASCII."""
    if not (value.isascii() and value.isprintable()):
        return "it has characters other than plain letters, digits and symbols"
    if len(value) > most:
        return f"it is over {most} characters"
    return ""


def _quoted(text: str) -> str:
    """One word of a `security -i` line."""
    if not text.isprintable():
        raise SecretError("the keychain item's name has control characters")
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def put(
    store, service: str, account: str, value: str, *, label: str, replace: bool, long: bool = False
) -> None:
    """Store a value mi holds. It goes to the OS tool on stdin: `security` takes one only as
    an argument or from a terminal, so it is run as `security -i`, which reads whole
    commands from stdin. Raises ItemExists for an item that is there without `replace`. `long`: take
    one that is over MAX_VALUE too, up to MAX_LONG, if it has no quote or backslash in it."""
    if problem := storable(
        value, MAX_LONG if long and not re.search(r"['\\]", value) else MAX_VALUE
    ):
        raise SecretError(f"the keychain can't hold this value: {problem}")
    if store.platform == "darwin":
        given = f"-X {value.encode().hex()}" if len(value) <= MAX_VALUE else f"-w '{value}'"
        # never over the limit: it would run what is left of the line as another command
        line = (f"add-generic-password {'-U ' if replace else ''}-s {_quoted(service)} "
                f"-a {_quoted(account)} -l {_quoted(label)} {given}\n")  # fmt: skip
        if len(line.encode()) >= 4096:
            raise SecretError("the keychain can't hold this value: its item's name is too long")
        code, _, _ = run_cli([store.binary, "-i"], stdin=line.encode())
        if code == 45 and not replace:  # errSecDuplicateItem
            raise ItemExists("the keychain already has this item")
        if code != 0:
            raise SecretError(f"security exited {code}")
        return
    if not replace and has(store, service, account):  # neither tool below refuses one itself
        raise ItemExists("the keychain already has this item")
    if store.platform == "win32":
        from mi_bot.secrets import wincred

        wincred.write(f"{service}/{account}", value)
        return
    argv = [store.binary, "store", f"--label={label}", "service", service, "account", account]
    code, _, _ = run_cli(argv, stdin=value.encode())  # not a terminal: read whole, as given
    if code != 0:
        raise SecretError(f"secret-tool exited {code}")


def delete(store, service: str, account: str) -> bool:
    """Delete one item. False if there was none."""
    if not has(store, service, account):
        return False
    if store.platform == "win32":
        from mi_bot.secrets import wincred

        wincred.delete(f"{service}/{account}")
        return True
    if store.platform == "darwin":
        argv = [store.binary, "delete-generic-password", "-s", service, "-a", account]
    else:
        argv = [store.binary, "clear", "service", service, "account", account]
    code, _, _ = run_cli(argv)
    if code != 0:
        raise SecretError(f"{Path(store.binary).name} exited {code}")
    return True
