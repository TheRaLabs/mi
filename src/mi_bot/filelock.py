"""Locks between processes, each on a file of its own. The OS lets go of one when its process ends, however
that ends, so none is ever left behind."""

from __future__ import annotations

import contextlib
import errno
import os
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

_NONE_HERE = (errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS)  # a disk that has no locks
_TAKEN = (errno.EACCES, errno.EDEADLK, 36)  # how Windows says that another has it


def patiently(do: Callable[[], Any]) -> Any:
    """Windows won't replace a file that is open, nor open one that is being replaced. Both take moments."""
    for _ in range(50 if os.name == "nt" else 0):
        try:
            return do()
        except PermissionError:
            time.sleep(0.02)
    return do()


def acquire(path: Path, *, wait: bool = False) -> int | None:
    """The open file that holds the lock, for `release`. None: another has it (waiting, Windows gives up after
    ten tries). An OSError is a file that can't be made, or a disk that has no locks."""
    for tries in range(1_000_000):
        try:
            fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        except PermissionError:
            if os.name != "nt" or tries > 50:
                raise
            time.sleep(0.02)  # it is just being deleted
            continue
        try:
            try:
                ours = _lock(fd, wait)
            except OSError as exc:
                if exc.errno in _NONE_HERE:  # so the file is of no use
                    with contextlib.suppress(OSError):
                        path.unlink()
                raise
            if not ours:
                os.close(fd)
                return None
            if _is_at(fd, path):
                return fd
        except BaseException:
            os.close(fd)
            raise
        os.close(fd)  # who had it took the file away: a new one is there by now, or can be made
    raise OSError(errno.EAGAIN, "a lock's file goes away again and again")


def release(fd: int, path: Path) -> None:
    """Let go, and leave no file. Whoever waits for this one sees that it is gone, and makes a new one. Only for
    a file that every mi takes with `acquire`: an older one doesn't look, and two could have the lock."""
    if os.name == "nt":  # which deletes no file that is open, here or elsewhere
        with contextlib.suppress(OSError):
            # it may have to stay, and what is in it says something (waiting.py)
            os.ftruncate(fd, 0)
        os.close(fd)
        with contextlib.suppress(OSError):
            path.unlink()
        return
    try:
        with contextlib.suppress(OSError):
            path.unlink()
    finally:
        os.close(fd)


def is_held(path: Path) -> bool:
    """Whether a process has it now. A file that nobody has is taken away."""
    try:
        fd = os.open(path, os.O_RDWR)
    except FileNotFoundError:
        return False
    try:
        free = _lock(fd, False) and _is_at(fd, path)
    except BaseException:
        os.close(fd)
        raise
    if free:
        release(fd, path)
        return False
    os.close(fd)
    return True


def _lock(fd: int, wait: bool) -> bool:
    """False when another has it."""
    if os.name == "nt":
        import msvcrt

        try:
            msvcrt.locking(fd, msvcrt.LK_LOCK if wait else msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            if exc.errno in _TAKEN:
                return False
            raise
        return True
    import fcntl

    try:
        fcntl.flock(fd, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
    except BlockingIOError:
        return False
    return True


def _is_at(fd: int, path: Path) -> bool:
    """Whether the open file is the one that others find there."""
    if os.name == "nt":
        return True  # it can't be deleted while it is open
    try:
        return os.path.samestat(os.fstat(fd), os.stat(path))
    except FileNotFoundError:
        return False
