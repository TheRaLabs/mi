"""A lock whose waiters go in the order they came (docs/sdlc/validated-gaps/spec.md R2.6)."""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable

LOOK = 0.25  # seconds between two looks at whether a caller still wants its turn


class Turns:
    """Room for `places` at once. A place that comes free goes to whoever waits longest, and
    never to a newcomer. `threading`'s own locks let one in first, so a caller that asks again
    at once could hold back the others for good."""

    def __init__(self, places: int = 1):
        self._value = places  # how many are free: none while anyone waits
        self._line: deque[tuple[threading.Event, int]] = deque()
        self._lock = threading.Lock()
        self.since = 0  # when (time.monotonic_ns) who was let in last had come

    def acquire(
        self,
        blocking: bool = True,
        timeout: float | None = None,
        given_up: Callable[[], bool] | None = None,
        waits: Callable[[int], None] = lambda since: None,
    ) -> bool:
        """`given_up`: when it says so, its caller leaves the line. `waits` is told since when, if there is a
        line to wait in."""
        with self._lock:
            since = time.monotonic_ns()
            if self._value:
                self._value -= 1
                self.since = since
                return True
            if not blocking:
                return False
            turn = threading.Event()
            self._line.append((turn, since))
        until = None if timeout is None else time.monotonic() + timeout
        try:
            waits(since)
            while True:
                left = None if until is None else max(0, until - time.monotonic())
                step = left if given_up is None else min(LOOK, LOOK if left is None else left)
                if turn.wait(step) or step == left or (given_up is not None and given_up()):
                    break
        except BaseException:  # a signal: a place given to a caller that is gone would be lost
            if self._left(turn, since):
                self.release()
            raise
        return self._left(turn, since)

    def _left(self, turn: threading.Event, since: int) -> bool:
        """Whether its turn came, perhaps just as it stopped waiting."""
        with self._lock:
            if not turn.is_set():
                self._line.remove((turn, since))
            return turn.is_set()

    def release(self) -> None:
        with self._lock:
            if self._line:
                turn, self.since = self._line.popleft()
                turn.set()
            else:
                self._value += 1

    def __enter__(self) -> Turns:
        self.acquire()
        return self

    def __exit__(self, *exc) -> None:
        self.release()
