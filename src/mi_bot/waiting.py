"""One question at a time, whichever mi asks it.

Every session of an agent has a mi of its own, and they share the user's one screen. Two dialogs would lie over
each other, and a click that is meant for one could answer the other. So whatever opens one (confirm._run) takes
its turn here, in the order they came.

Two kinds of files say whose turn it is, in the folder that all of the user's mi share (keyring.lock_dir):

- `question.lock` is held while a question is open. This alone keeps two apart.
- `waits-TIME-….lock` is held by each that waits. These only say who came first.

A process that ends lets go of both. A lock that can't be used at all, on a full disk say, holds no question
up: it is asked as if there were no other mi, since a question that nobody sees would only refuse."""

from __future__ import annotations

import contextlib
import os
import secrets
import time
from collections.abc import Callable, Iterator
from contextvars import ContextVar
from pathlib import Path

from mi_bot import filelock
from mi_bot.paths import ensure_private_dir
from mi_bot.secrets.base import DialogBusy, GivenUp

WAIT = 120  # seconds, where no config says it ([limits] queue_seconds)
LOOK = 0.1  # seconds between two looks at whose turn it is


def no_turn(given_up: Callable[[], bool]) -> DialogBusy:
    if given_up():
        return GivenUp("the agent gave up this call before the user was asked")
    return DialogBusy("mi is waiting for the user to answer another dialog; try again after")


class Turn:
    """The right to ask, taken by the first question inside `with` that needs the screen and kept to the end of
    it. `until`: when (time.monotonic) to give up waiting."""

    def __init__(self, until: float, given_up: Callable[[], bool] = lambda: False):
        self._until, self._given_up = until, given_up
        self._held: tuple[int, Path] | None = None
        self._taken = False

    def __enter__(self) -> Turn:
        self._before = _mine.set(self)
        return self

    def __exit__(self, *exc) -> None:
        _mine.reset(self._before)
        if self._held is not None:
            filelock.release(*self._held)
            self._held = None

    def take(self) -> None:
        """Wait for it. DialogBusy when that takes too long, GivenUp when the agent doesn't wait any more."""
        if self._taken:
            return
        try:
            self._wait()
        except OSError:  # no lock can be had here, which is no reason to ask nothing
            pass
        self._taken = True

    def _wait(self) -> None:
        from mi_bot import keyring  # it needs the config

        folder = ensure_private_dir(keyring.lock_dir())
        place = folder / f"waits-{time.monotonic_ns():020d}-{secrets.token_hex(4)}.lock"
        while (waits := filelock.acquire(place)) is None:  # another mi looks whether it is held
            time.sleep(0.01)
        screen = folder / "question.lock"
        try:
            while True:
                if self._given_up():
                    raise no_turn(self._given_up)
                if not _anyone_before(place) and (fd := filelock.acquire(screen)) is not None:
                    self._held = fd, screen
                    return
                if time.monotonic() > self._until:
                    raise no_turn(self._given_up)
                time.sleep(LOOK)
        finally:
            filelock.release(waits, place)


@contextlib.contextmanager
def turn(given_up: Callable[[], bool]) -> Iterator[Turn]:
    """For one question: the turn it is in already, or its own where nothing else waits with it, as in a
    command at a terminal."""
    if (mine := _mine.get()) is not None:
        yield mine
        return
    with Turn(time.monotonic() + WAIT, given_up) as own:
        yield own


def _anyone_before(place: Path) -> bool:
    for name in sorted(os.listdir(place.parent)):
        if not name.startswith("waits-") or name >= place.name:
            continue
        with contextlib.suppress(OSError):  # no file of mi's, then
            if filelock.is_held(place.parent / name):
                return True
    return False


_mine: ContextVar[Turn | None] = ContextVar("turn", default=None)
