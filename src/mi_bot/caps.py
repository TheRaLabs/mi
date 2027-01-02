"""How often a key may be used: `max_changes` and `max_uses` (docs/sdlc/key-caps/spec.md).

An agent can't raise a limit, and starting again doesn't reset it: the count is a file in mi's state
folder that every mi of this user shares. A use is counted under a lock before it leaves, and stays
counted whatever comes of it, since mi can't always know whether a change arrived."""

from __future__ import annotations

import json
import math
import os
import re
import tempfile
import threading
import time
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mi_bot import faults, filelock
from mi_bot.paths import ensure_private_dir
from mi_bot.secrets.base import SecretError

PERIODS = {"hour": 3600, "day": 86400}
MOST = 10_000
KINDS = ("changes", "uses")
_CAP = re.compile(r"([1-9][0-9]{0,4})/(hour|day)")


class CapReached(SecretError):
    code = "cap_reached"
    needs_user = True


class CapUnknown(SecretError):
    code = "cap_unknown"
    needs_user = True


@dataclass(frozen=True)
class Cap:
    most: int
    period: str

    def __str__(self) -> str:
        return f"{self.most}/{self.period}"


def read(value: Any) -> tuple[Cap, ...] | None:
    """`"20/day"`, or a list of one for an hour and one for a day. None if it isn't that."""
    texts = value if isinstance(value, list) else [value]
    found = [_CAP.fullmatch(text) for text in texts if isinstance(text, str)]
    caps = tuple(Cap(int(m[1]), m[2]) for m in found if m and int(m[1]) <= MOST)
    whole = len(caps) == len(texts) and 0 < len({cap.period for cap in caps}) == len(caps)
    return caps if whole else None


def of(spec: Any, kind: str) -> tuple[Cap, ...]:
    """A key's limits. (A key of an env file and one that a site gave have none.)"""
    return getattr(spec, f"max_{kind}", ())


class Caps:
    """`folder` None keeps the count in memory only."""

    def __init__(self, folder: Path | None):
        self.file = folder / "caps.json" if folder is not None else None
        self._memory: dict[str, dict[str, list[float]]] = {}
        self._lock = threading.Lock()

    def check(self, wanted: Iterable[tuple[Any, str]]) -> None:
        """Raise what `take` would, and count nothing: for before a dialog opens."""
        self._under(_limited(wanted), lambda book, wanted: _refuse(book, wanted))

    def take(self, wanted: Iterable[tuple[Any, str]]) -> None:
        """Count one use of each: a key's spec, and "changes" or "uses". All of them or none."""
        self._under(_limited(wanted), _counted)

    def _under(self, wanted: list[tuple[Any, str]], change) -> None:
        """`change`, on the count as it is, with every other mi waiting. It gives the new count, or None."""
        from mi_bot import keyring  # it needs the config, which needs this

        if not wanted:
            return
        if self.file is None:
            with self._lock:
                self._memory = change(self._memory, wanted) or self._memory
            return
        try:
            with keyring.count_lock(self.file):
                book = self._now()
                if any(
                    t > time.time()
                    for kinds in book.values()
                    for times in kinds.values()
                    for t in times
                ):
                    book = _kept(
                        book
                    )  # the clock was ahead: kept as it is, that would hold a place for years
                    _write(self.file, book)
                if (after := change(book, wanted)) is not None:
                    _write(self.file, _kept(after))
        except (OSError, keyring.Busy) as exc:
            raise self._unknown(exc) from None

    def left(self, spec: Any) -> dict[str, Any]:
        """What `list_secrets` says of a key's limits."""
        said: dict[str, Any] = {}
        for kind in KINDS:
            if caps := of(spec, kind):
                said[f"max_{kind}"] = [str(cap) for cap in caps]
                try:
                    times = self._now().get(spec.name, {}).get(kind, [])
                except CapUnknown:
                    continue
                said[f"{kind}_left"] = max(
                    0, min(cap.most - len(_within(times, cap)) for cap in caps)
                )
        return said

    def _now(self) -> dict[str, dict[str, list[float]]]:
        if self.file is None:
            return self._memory
        try:
            text = filelock.patiently(lambda: self.file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as exc:
            raise self._unknown(exc) from None
        try:
            return {name: {kind: [_time(t) for t in _items(times)] for kind, times in kinds.items()}
                    for name, kinds in json.loads(text).items()}  # fmt: skip
        except (ValueError, AttributeError, TypeError, OverflowError, RecursionError):
            raise self._unknown(None) from None

    def _unknown(self, exc: BaseException | None) -> CapUnknown:
        # not where anything is: a client in a container may read this
        if isinstance(exc, faults.Told):
            why, fix = "can't be locked", "make that folder one that mi can write in"
        elif exc is not None:
            why, fix = (
                f"can't be used ({faults.why(exc)})",
                "put that right, or delete the file to begin a new count",
            )
        else:
            why, fix = (
                "isn't what mi wrote",
                "put that right, or delete the file to begin a new count",
            )
        return CapUnknown(f"this key has a limit, and mi's count of its uses, {self.file.name} in mi's state folder, {why}, so "
                          f"nothing was sent. The user can {fix}")  # fmt: skip


def _items(times: Any) -> list:
    if not isinstance(times, list):
        raise TypeError
    return times


def _time(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value):
        raise TypeError
    return float(value)


def _limited(wanted: Iterable[tuple[Any, str]]) -> list[tuple[Any, str]]:
    return [(spec, kind) for spec, kind in wanted if of(spec, kind)]


def _within(times: list[float], cap: Cap) -> list[float]:
    """Those of the cap's last period. A time that is still to come is from a clock that was wrong."""
    now = time.time()
    return [t for t in times if min(t, now) > now - PERIODS[cap.period]]


def _refuse(book: dict[str, dict[str, list[float]]], wanted: list[tuple[Any, str]]) -> None:
    for spec, kind in wanted:
        times = sorted(book.get(spec.name, {}).get(kind, []))
        full = [
            (cap, used) for cap in of(spec, kind) if len(used := _within(times, cap)) >= cap.most
        ]
        if not full:
            continue
        # the next is possible once so many have gone out of the period that one place is free
        waits = [min(used[len(used) - cap.most], now) + PERIODS[cap.period] - now for cap, used in full
                 if (now := time.time())]  # fmt: skip
        cap = full[waits.index(max(waits))][0]
        many = f"{cap.most} {kind if cap.most > 1 else kind[:-1]}"
        raise CapReached(
            f"{spec.name} is limited to {many} in {'an hour' if cap.period == 'hour' else 'a day'} (max_{kind} in mi's config), and that "
            f"many were made, so this wasn't sent. The next is possible in {_long(max(waits))}. Only the user can raise the limit. Tell them, "
            "and don't try again before"
        )


def _long(seconds: float) -> str:
    minutes = max(1, -int(-seconds // 60))
    return f"{minutes // 60} h {minutes % 60} min" if minutes >= 60 else f"{minutes} min"


def _kept(book: dict[str, dict[str, list[float]]]) -> dict[str, dict[str, list[float]]]:
    """Without what is older than any limit looks back. A time that is still to come becomes now."""
    now, longest = time.time(), max(PERIODS.values())
    kept = {name: {kind: [min(t, now) for t in times if t > now - longest] for kind, times in kinds.items()}
            for name, kinds in book.items()}  # fmt: skip
    return {name: kinds for name, kinds in kept.items() if any(kinds.values())}


def _counted(book: dict[str, dict[str, list[float]]], wanted: list[tuple[Any, str]]) -> dict:
    _refuse(book, wanted)
    more = {name: {kind: [*times] for kind, times in kinds.items()} for name, kinds in book.items()}
    for spec, kind in wanted:
        more.setdefault(spec.name, {}).setdefault(kind, []).append(time.time())
    return more


def _write(file: Path, book: dict) -> None:
    ensure_private_dir(file.parent)
    fd, tmp = tempfile.mkstemp(dir=file.parent, prefix=f".{file.stem}-")  # 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(book, fh)
        filelock.patiently(lambda: os.replace(tmp, file))  # whole or not at all
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
