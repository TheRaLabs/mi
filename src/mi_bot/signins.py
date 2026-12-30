"""What every mi of this user knows of a sign-in (docs/sdlc/next-asks/spec.md L3 and L4): a small file for
each keychain item, beside its lock and written only by whoever has that. Together with the keychain it
says all there is to know, so it is no matter which mi goes next, or whether the last one was killed.

- `value`: the one in the keychain that it speaks of. One that it doesn't know is a new sign-in, whoever
  put it there.
- `line`: which sign-in that is of. It stays when a mi replaces the value, so what another one got with it
  is good still.
- `state`: READY. Or SENT, from just before the value leaves until mi knows what came of it. Or SPENT: the
  server gave a new one in its place, and that is lost.
- `rotates`: the server has given a new one before.

A server that rotates may end the sign-in when a value comes twice. So a value that stays SENT, since
its mi was killed or got no answer, counts as spent there. At any other server it is sent again: a session
that was closed mustn't cost a sign-in. The weak spot is the first time that a server gives a new one: if
that very answer is lost, the value is sent twice. An answer that is an error counts as none given.

It has digests under a random key of its own, and never a value. The history's key wouldn't do: that is
one MI_HOME's, and the keychain is the user's. If it can't be read or written, nothing is sent.
"""

from __future__ import annotations

import contextlib
import dataclasses
import errno
import hashlib
import hmac
import json
import os
import secrets
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mi_bot import keyring


class Unreadable(Exception):
    """There is a note, and it doesn't say what it should."""


READY, SENT, SPENT = "ready", "sent", "spent"


@dataclass(frozen=True)
class Note:
    key: str
    line: str
    value: str
    state: str = READY
    rotates: bool = False

    def _digest(self, value: str) -> str:
        return hmac.new(bytes.fromhex(self.key), value.encode(), hashlib.sha256).hexdigest()

    def knows(self, value: str) -> bool:
        return self._digest(value) == self.value

    @property
    def lost(self) -> bool:
        """Whether the value mustn't be sent again."""
        return self.state == SPENT or (self.state == SENT and self.rotates)

    def now(self, state: str) -> Note:
        return dataclasses.replace(self, state=state)

    def replaced(self, value: str, state: str = READY) -> Note:
        """The server gave a new one, and this is what the keychain has now."""
        return dataclasses.replace(self, value=self._digest(value), state=state, rotates=True)


def begin(value: str, before: Note | None = None) -> Note:
    """For a sign-in that no note knows. It is at the same server as the one before."""
    note = Note(
        secrets.token_hex(32), secrets.token_hex(8), "", READY, bool(before and before.rotates)
    )
    return dataclasses.replace(note, value=note._digest(value))


def read(ref: str) -> Note | None:
    try:
        text = _patiently(lambda: _file(ref).read_text(encoding="utf-8"))
        data = json.loads(text)
        note = Note(*(data[field.name] for field in dataclasses.fields(Note)))
        texts = (note.key, note.line, note.value)
        if all(isinstance(t, str) and t for t in texts) and isinstance(note.rotates, bool):
            bytes.fromhex(note.key)
            if note.state in (READY, SENT, SPENT):
                return note
    except FileNotFoundError:
        return None
    except (OSError, ValueError, KeyError, TypeError):
        pass
    raise Unreadable()


def write(ref: str, note: Note) -> None:
    """Whole, as others read it without the lock."""
    file = _file(ref)
    fd, tmp = tempfile.mkstemp(prefix=file.name + ".", dir=file.parent)  # 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(dataclasses.asdict(note), fh)
            fh.flush()
            _to_disk(fh.fileno())
        _patiently(lambda: os.replace(tmp, file))
    except BaseException:
        os.unlink(tmp)
        raise
    _name_to_disk(file)


def spoil(ref: str) -> None:
    """When SPENT can't be written. An empty note is one that can't be read, so nothing is sent until
    somebody signs in, and to make it empty takes no room on a full disk."""
    with open(_file(ref), "r+b") as fh:
        fh.truncate()
        _to_disk(fh.fileno())


def start(ref: str, value: str) -> None:
    """Somebody signed in. It may be with the very value that the note says is spent."""
    try:
        before = read(ref)
    except Unreadable:
        before = None
    write(ref, begin(value, before))


def forget(ref: str) -> None:
    _patiently(lambda: _file(ref).unlink(missing_ok=True))


def _file(ref: str) -> Path:
    return keyring.item_file(ref, ".json")


def _to_disk(fd: int) -> None:
    """A note must outlast a power cut: the server has the refresh token by then."""
    if sys.platform == "darwin":  # where fsync leaves it with the drive
        import fcntl

        with contextlib.suppress(OSError):  # not every file system can
            fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
            return
    os.fsync(fd)


def _name_to_disk(file: Path) -> None:
    """That the file has this name now is written in its folder. Windows can't open one, and there it goes
    with the file."""
    fd = _patiently(
        lambda: os.open(file, os.O_RDWR) if os.name == "nt" else os.open(file.parent, os.O_RDONLY)
    )
    try:
        _to_disk(fd)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.ENOTSUP):  # some file systems have no such thing
            raise
    finally:
        os.close(fd)


def _patiently(do: Callable[[], Any]) -> Any:
    """Windows won't replace a file that is open, nor open one that is being replaced. Both take moments."""
    for _ in range(50 if os.name == "nt" else 0):
        try:
            return do()
        except PermissionError:
            time.sleep(0.02)
    return do()
