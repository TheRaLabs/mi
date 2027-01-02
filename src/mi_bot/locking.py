"""What is locked, and which of it is open for a while (docs/sdlc/timed-access/spec.md).

Two files in mi's state folder, which every mi of this user shares:

- `locked` is there while everything is locked. That it is there says all of it, so it works when nothing else does.
- `open.json` has what `mi allow` opened: when, for how long, when the computer had started, and which start that was.

What has `locked = true` in the config can't be used, unless the second file says so. An error reading either counts
as locked. Nothing here asks the user anything (lockcli.py does), and no agent's operation opens anything."""

from __future__ import annotations

import contextlib
import ctypes
import json
import math
import os
import stat
import sys
import time
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple

from mi_bot import caps, faults
from mi_bot.paths import ensure_private_dir
from mi_bot.secrets.base import SecretError

if TYPE_CHECKING:  # the config needs caps, which uses.py needs, which needs this
    from mi_bot.config import Config

USUAL, MOST = 3600, 24 * 3600
SLACK = 60  # seconds: clocks are put right a little all the time
NO_START = 2  # seconds of it where the system has no name for a start: less than any restart takes
# when, for how long, when the computer had started, and its `_start`
Opened = tuple[float, float, float, str]
KINDS = {"secrets": "key", "envfiles": "env file", "databases": "database", "mail": "mailbox", "commands": "command",
         "mcp_servers": "MCP server"}  # fmt: skip


class Locked(SecretError):
    code = "locked"
    needs_user = True


class Unreadable(Exception):
    """`open.json` can't be used; the message says why, and names no folder."""


class Thing(NamedTuple):
    """An entry of the config that can be locked."""

    section: str
    name: str

    def __str__(self) -> str:
        return f"{self.section}.{self.name}"  # as `open.json` has it

    @property
    def said(self) -> str:
        return f"the {KINDS[self.section]} {self.name}"


def _started() -> float:
    """When this computer started, by the clock on the wall. So it is another time once it started again, and once that clock
    was set. Seconds of sleep count: only Linux has them in a clock of their own."""
    clock = getattr(time, "CLOCK_BOOTTIME", getattr(time, "CLOCK_MONOTONIC", None))
    return time.time() - (time.monotonic() if clock is None else time.clock_gettime(clock))


def _start() -> str:
    """Which start of this computer this is, by the system's own name for it: two can be seconds apart, which the time
    alone doesn't tell from a clock that was put right. "" where there is no such name (NO_START)."""
    with contextlib.suppress(OSError, AttributeError, ValueError):
        if sys.platform == "linux":
            return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
        if sys.platform == "darwin":
            name, size = ctypes.create_string_buffer(64), ctypes.c_size_t(64)
            ask = ctypes.CDLL(None).sysctlbyname
            if (
                ask(b"kern.bootsessionuuid", name, ctypes.byref(size), None, ctypes.c_size_t(0))
                == 0
            ):
                return name.value.decode("ascii")
        if sys.platform == "win32":
            import winreg

            where = r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters"
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, where) as folder:
                return str(winreg.QueryValueEx(folder, "BootId")[0])  # it counts them
    return ""


def of_key(config: Config, name: str) -> Iterator[Thing]:
    """What a name in the record of uses stands for, a key of an env file (ENTRY.KEY) too, and what that needs."""
    entry = name.partition(".")[0]
    for section in ("secrets", "envfiles", "databases", "mail"):
        if entry in getattr(config, section):
            yield from with_its_keys(config, Thing(section, entry))


def with_its_keys(config: Config, thing: Thing) -> Iterator[Thing]:
    """It, and each key that it can't work without."""
    if (spec := getattr(config, thing.section).get(thing.name)) is None:
        return
    yield thing
    if thing.section in ("commands", "mcp_servers"):
        keys = spec.takes
    elif thing.section == "mail":
        keys = [spec.secret]
    else:
        keys = [how.client_secret] if (how := getattr(spec, "exchange", None)) else []
    for key in filter(None, keys):
        yield from of_key(config, key)


def lockable(config: Config, name: str | None = None) -> list[Thing]:
    """Everything with `locked = true`, or what of it has this name."""
    return [Thing(section, each) for section in KINDS for each, spec in sorted(getattr(config, section).items())
            if spec.locked and name in (None, each)]  # fmt: skip


def _mi() -> str:
    from mi_bot.launch import mi_shell

    return mi_shell()


class Locks:
    """`folder` None: with no state folder nothing can be opened, and there is no lock of all."""

    def __init__(self, folder: Path | None, config: Config | None):
        self.folder, self.config = folder, config

    # ------------------------------------------------------------------ what can be used

    def why_not(
        self, names: Iterable[str] = (), of: Thing | None = None, *, person: bool = False
    ) -> str:
        """Why one of these can't be used now, or "". `names`: keys, as the record of uses names them. `of`: a command or an
        MCP server."""
        if (said := self.everything()) is not None:
            unsure = f" (mi can't tell for sure: {said})" if said else ""
            how = f"`{_mi()} allow --all`"
            return f"everything in mi is locked{unsure}: " + (
                f"{how} ends that" if person else
                f"no key is used until the user ends that, with {how} in a terminal. Tell them, and don't try again before"
            )  # fmt: skip
        shut, problem = self._locked(names, of), ""
        if not shut:
            return ""
        try:
            now = self.opened()
            shut = [thing for thing in shut if str(thing) not in now]
        except Unreadable as exc:
            problem = f" (mi can't read which keys are open: {exc})"
        if not shut:
            return ""
        # a client isn't told that there is a key it may not use
        if any(thing.name not in getattr(self.config, thing.section) for thing in shut):
            return f"what this needs is locked{problem}. Only the user can open it, on their computer: `mi allow` lists it there"
        names = list(dict.fromkeys(thing.name for thing in shut))
        are, them = ("are", "them") if len(names) > 1 else ("is", "it")
        said, how = (
            f"{' and '.join(names)} {are} locked{problem}",
            f"`{_mi()} allow {' '.join(names)}`",
        )
        if person:
            return f"{said}: {how} opens {them} for an hour"
        # not that nothing was sent: an earlier request of the same task may have been, and a program may be at work
        return f"{said}. Only the user can open {them}, for a while, with {how} in a terminal. Tell them: it works once they have"

    def _locked(self, names: Iterable[str], of: Thing | None) -> list[Thing]:
        """What of these has `locked = true`, and of what they need. A client's config hasn't all of that, so it is the whole one's."""
        if self.config is None:
            return []
        whole = self.config.whole or self.config
        needed = [thing for name in names for thing in of_key(whole, name)]
        needed += with_its_keys(whole, of) if of else ()
        return [
            thing
            for thing in dict.fromkeys(needed)
            if getattr(whole, thing.section)[thing.name].locked
        ]

    def said(self, thing: Thing) -> dict[str, Any]:
        """What `list_secrets` says of an entry."""
        if self.everything() is not None:
            return {"locked": True}
        if not (needed := self._locked((), thing)):
            return {}
        try:
            now = self.opened()
            until = time.localtime(min(now[str(each)] for each in needed))
        except (Unreadable, KeyError):  # one of them isn't open
            return {"locked": True}
        return {"open_until": time.strftime("%Y-%m-%dT%H:%M:%S%z", until)}

    def everything(self) -> str | None:
        """None while the lock of all is off. Else "", or why mi can't tell."""
        if self.folder is None:
            return None
        try:
            os.lstat(self.folder / "locked")
        except (FileNotFoundError, NotADirectoryError):  # nor can it be in what is no folder
            return None
        except OSError as exc:
            return faults.why(exc)
        return ""

    def since(self) -> float | None:
        """When everything was locked, if it is known."""
        with contextlib.suppress(OSError):
            return os.lstat(self.folder / "locked").st_mtime
        return None

    def opened(self) -> dict[str, float]:
        """What is open now, by `str(Thing)`, and until when."""
        now, started, start = time.time(), _started(), _start()
        slack = SLACK if start else NO_START
        return {
            name: at + lasts
            for name, (at, lasts, began, then) in self._read().items()
            if then == start and abs(started - began) <= slack and -slack <= now - at < lasts
        }

    def _read(self) -> dict[str, Opened]:
        if self.folder is None:
            return {}
        file = self.folder / "open.json"
        try:
            if os.name == "posix" and stat.S_IMODE(file.stat().st_mode) & 0o077:
                raise Unreadable(f"others may read or change {file.name} in mi's state folder")
            text = file.read_text(encoding="utf-8")
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as exc:
            raise Unreadable(f"{file.name} in mi's state folder: {faults.why(exc)}") from None
        try:
            return {name: _times(each) for name, each in json.loads(text).items()}
        except (ValueError, TypeError, AttributeError, OverflowError, RecursionError):
            raise Unreadable(f"{file.name} in mi's state folder isn't what mi wrote") from None

    # --------------------------------------------------------------- the user's commands

    def open(self, things: Iterable[Thing], seconds: int) -> None:
        """Open these from now on. It raises Locked while everything is locked, and OSError or keyring.Busy."""
        with self._alone():
            if self.everything() is not None:  # since the user was asked, maybe
                raise Locked(self.why_not(person=True))
            self._write(
                {
                    **self._kept(),
                    **{
                        str(thing): (time.time(), seconds, _started(), _start()) for thing in things
                    },
                }
            )

    def close(self, things: Iterable[Thing]) -> None:
        shut = {str(thing) for thing in things}
        with self._alone():
            self._write({name: each for name, each in self._kept().items() if name not in shut})

    def lock_everything(self) -> None:
        """It waits for nothing and reads nothing, so nothing can keep it from working but a disk that takes no new file."""
        ensure_private_dir(self.folder)
        fd = os.open(self.folder / "locked", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with contextlib.suppress(OSError), os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(
                "Everything in mi is locked while this file is here. `mi allow --all` ends that.\n"
            )

    def end_the_lock(self) -> None:
        """And nothing that was open before is open after it."""
        with self._alone():
            self._write({})
            (self.folder / "locked").unlink(missing_ok=True)

    def _alone(self):
        from mi_bot import keyring  # it needs the config

        return keyring.count_lock(self.folder / "open.json")

    def _kept(self) -> dict[str, Opened]:
        """What the file has that is open still. One that can't be read opens nothing, and is begun anew."""
        try:
            now = self.opened()
            return {name: each for name, each in self._read().items() if name in now}
        except Unreadable:
            return {}

    def _write(self, book: dict[str, Opened]) -> None:
        caps._write(self.folder / "open.json", book)


def _times(each: Any) -> Opened:
    at, lasts, began, start = each
    if not isinstance(start, str) or not all(
        isinstance(n, int | float) and not isinstance(n, bool) and math.isfinite(n)
        for n in (at, lasts, began)
    ):
        raise TypeError
    if not 0 < lasts <= MOST:
        raise ValueError
    return at, lasts, began, start
