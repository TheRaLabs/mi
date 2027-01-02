"""One question at a time, whichever mi asks it.

Every session of an agent has a mi of its own, and they share the user's one screen. Two dialogs would lie over
each other, and a click that is meant for one could answer the other. So whatever opens one (confirm._run) takes
its turn here, in the order they came.

Two kinds of files say whose turn it is, in the folder that all of the user's mi share (keyring.lock_dir):

- `question.lock` is held while a question is open. This alone keeps two apart.
- `waits-TIME-….lock` is held by each that waits. These only say who came first.

A process that ends lets go of both, and its question goes with it (confirm.close_all). Only one that is killed
outright can't see to that: its question stays until it gives up by itself, or the user answers it for nothing. One
that is stopped with Ctrl-Z keeps its place, and the others are told that mi is busy.

A question can go without an answer: with its time, its agent or its mi. The user may have been about to click, so the
next one waits a moment (PAUSE). Who had the turn then leaves its file, with a word in it, to say so.

A lock that can't be used at all, on a full disk say, holds no question up: it is asked as if there were no other mi,
since a question that nobody sees would only refuse."""

from __future__ import annotations

import contextlib
import errno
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
# seconds after a question that went without an answer: a click may have been on its way to it
PAUSE = 2
# there are locks, but not just now: an agent with hundreds of calls open can use up mi's files
_LATER = (errno.EMFILE, errno.ENFILE, errno.ENOMEM, errno.EAGAIN)


def no_turn(given_up: Callable[[], bool]) -> DialogBusy:
    if given_up():
        return GivenUp("the agent gave up this call before the user had answered, so what they were asked about wasn't "
                       "done")  # fmt: skip
    return DialogBusy("mi is waiting for the user to answer another dialog; try again after")


class Turn:
    """The right to ask, taken by the first question inside `with` that needs the screen and kept to the end of
    it. `until`: when (time.monotonic) to give up waiting. `since`: when (time.monotonic_ns) it came."""

    def __init__(self, until: float, given_up: Callable[[], bool] = lambda: False, since: int = 0):
        self._until, self._given_up = until, given_up
        self.since = since or time.monotonic_ns()
        self._place: tuple[int, Path] | None = None
        self._held: tuple[int, Path] | None = None
        self._taken = False
        self.unanswered = False  # its question went by itself

    def __enter__(self) -> Turn:
        self._before = _mine.set(self)
        return self

    def __exit__(self, kind: type[BaseException] | None, *exc) -> None:
        _mine.reset(self._before)
        self._leave_line()
        if self._held is None:
            return
        fd, screen = self._held
        self._held = None
        told_to_end = kind is not None and not issubclass(kind, Exception)
        if self.unanswered or told_to_end:
            os.close(fd)
        else:
            filelock.release(fd, screen)

    @property
    def held(self) -> bool:
        return self._held is not None

    def stand(self, since: int) -> None:
        """Take a place in the line now, for a question that first has to wait for another of this very mi.
        Else the questions of others that come meanwhile would be before it."""
        self.since = since
        with contextlib.suppress(OSError):  # `take` has another try
            self._stand()

    def take(self) -> None:
        """Wait for it. DialogBusy when that takes too long, GivenUp when the agent doesn't wait any more."""
        if self._taken:
            return
        try:
            while not self._has_waited():
                if self._given_up() or time.monotonic() > self._until:
                    raise no_turn(self._given_up)
                time.sleep(LOOK)
        finally:
            self._leave_line()
        self._taken = True

    def _has_waited(self) -> bool:
        """False: it has to begin again. Where no lock can be had at all there is nothing to wait for."""
        try:
            self._wait()
        except OSError as exc:
            return exc.errno not in _LATER
        return True

    def _stand(self) -> Path:
        from mi_bot import keyring  # it needs the config

        folder = ensure_private_dir(keyring.lock_dir())
        while self._place is None:
            place = folder / f"waits-{self.since:020d}-{secrets.token_hex(4)}.lock"
            # None: another mi just looks whether anybody holds it
            if (fd := filelock.acquire(place)) is not None:
                self._place = fd, place
        return self._place[1]

    def _leave_line(self) -> None:
        if self._place is not None:
            filelock.release(*self._place)
            self._place = None

    def _wait(self) -> None:
        place = self._stand()
        screen = place.parent / "question.lock"
        while True:
            if self._given_up():
                raise no_turn(self._given_up)
            if not _anyone_before(place) and (fd := filelock.acquire(screen)) is not None:
                self._held = fd, screen
                break
            if time.monotonic() > self._until:
                raise no_turn(self._given_up)
            time.sleep(LOOK)
        if not os.fstat(fd).st_size:
            os.write(fd, b"open")
            return
        self.unanswered = (
            True  # the word stays until the pause is over, also if this agent gives up in it
        )
        until = time.monotonic() + PAUSE
        while time.monotonic() < until:
            if self._given_up():
                raise no_turn(self._given_up)
            time.sleep(LOOK)
        self.unanswered = False


@contextlib.contextmanager
def turn(given_up: Callable[[], bool], until: float = 0, since: int = 0) -> Iterator[Turn]:
    """For one question: the turn it is in already, or its own where nothing else waits with it, as in a
    command at a terminal."""
    if (mine := _mine.get()) is not None:
        yield mine
        return
    with Turn(until or time.monotonic() + WAIT, given_up, since) as own:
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
