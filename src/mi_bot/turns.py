"""A lock whose waiters go in the order they came (docs/sdlc/validated-gaps/spec.md R2.6)."""

from __future__ import annotations

import threading
from collections import deque


class Turns:
    """Room for `places` at once. A place that comes free goes to whoever waits longest, and
    never to a newcomer. `threading`'s own locks let one in first, so a caller that asks again
    at once could hold back the others for good."""

    def __init__(self, places: int = 1):
        self._value = places  # how many are free: none while anyone waits
        self._line: deque[threading.Event] = deque()
        self._lock = threading.Lock()

    def acquire(self, blocking: bool = True, timeout: float | None = None) -> bool:
        with self._lock:
            if self._value:
                self._value -= 1
                return True
            if not blocking:
                return False
            turn = threading.Event()
            self._line.append(turn)
        try:
            turn.wait(timeout)
        except BaseException:  # a signal: a place given to a caller that is gone would be lost
            if self._left(turn):
                self.release()
            raise
        return self._left(turn)

    def _left(self, turn: threading.Event) -> bool:
        """Whether its turn came, perhaps just as it stopped waiting."""
        with self._lock:
            if not turn.is_set():
                self._line.remove(turn)
            return turn.is_set()

    def release(self) -> None:
        with self._lock:
            if self._line:
                self._line.popleft().set()
            else:
                self._value += 1

    def __enter__(self) -> Turns:
        self.acquire()
        return self

    def __exit__(self, *exc) -> None:
        self.release()
