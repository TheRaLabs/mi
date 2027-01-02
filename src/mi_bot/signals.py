"""Signals that end mi while it starts a program, or has one that only mi can end."""

from __future__ import annotations

import contextlib
import signal
import threading
from collections.abc import Iterator
from typing import Any


@contextlib.contextmanager
def noted() -> Iterator[list[int]]:
    """A signal that comes in here is only noted. One that ended mi while it starts a program would leave that running
    with nobody to stop it, since mi knows its process only afterwards. Python gives signals to the first thread
    alone, so in another one there is nothing to do."""
    came: list[int] = []
    names = [
        getattr(signal, name) for name in ("SIGINT", "SIGTERM", "SIGHUP") if hasattr(signal, name)
    ]
    if threading.current_thread() is not threading.main_thread():
        names = []
    was: dict[int, Any] = {}
    try:
        for number in names:
            # one that is ignored stays so, in the program too
            if (handler := signal.getsignal(number)) != signal.SIG_IGN:
                was[number] = signal.SIG_DFL if handler is None else handler
                signal.signal(number, lambda n, _: came.append(n))
        yield came
    finally:
        _put_back(was)


def _put_back(was: dict[int, Any]) -> None:
    """All of them, also when a signal comes meanwhile and the handler that is back already raises. Ctrl-C's comes last:
    the others end mi, and some commands go on after that one."""
    try:
        for number in reversed(list(was)):
            signal.signal(number, was[number])
            del was[number]
    finally:
        if was:
            _put_back(was)


@contextlib.contextmanager
def held() -> Iterator[list[int]]:
    """And they count afterwards, whatever happened in here. Who is in here for long looks at the list now and then."""
    came: list[int] = []
    try:
        with noted() as came:
            yield came
    finally:
        # the first one raises. Ctrl-C comes last: some commands go on after it
        for number in sorted(came, key=lambda n: n == signal.SIGINT):
            signal.raise_signal(number)
