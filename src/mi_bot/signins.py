"""What every mi of this user knows of a sign-in (docs/sdlc/next-asks/spec.md L3 and L4): a small file for
each keychain item, beside its lock and written only by whoever has that.

A server may give a new refresh token each time, so the value alone tells another mi little. The note says

- `now`: which value the keychain has, and `line`: which sign-in that is of. The line stays when a mi
  replaces the value, so what another one got with it is good still. A value that the note doesn't
  know is a new sign-in, whoever put it there, and begins a line.
- `spent`: values with a successor that the keychain didn't take. No mi sends one of them again.

It has digests under a random key of its own, and never a value. The history's key wouldn't do: that is
one MI_HOME's, and the keychain is the user's.

With no note, the value is one it doesn't know: each mi gets one new token. With one that can't be read or
written, no refresh token is sent, since nobody could say, or be told, that it was used.
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import json
import os
import secrets
import tempfile
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mi_bot import keyring
from mi_bot.secrets.base import SecretError


class Unreadable(Exception):
    """There is a note, and it doesn't say what it should."""


@dataclass(frozen=True)
class Note:
    key: str
    line: str
    now: str
    spent: tuple[str, ...] = ()

    def _digest(self, value: str) -> str:
        return hmac.new(bytes.fromhex(self.key), value.encode(), hashlib.sha256).hexdigest()

    def is_spent(self, value: str) -> bool:
        return self._digest(value) in self.spent

    def knows(self, value: str) -> bool:
        """Whether a value in the keychain is of this line."""
        return self._digest(value) == self.now or self.is_spent(value)

    def holding(self, value: str) -> Note:
        return dataclasses.replace(self, now=self._digest(value), spent=())

    def spending(self, values: Iterable[str]) -> Note:
        return dataclasses.replace(self, spent=tuple(sorted(map(self._digest, values))))


def begin(value: str) -> Note:
    return Note(secrets.token_hex(32), secrets.token_hex(8), "").holding(value)


def read(ref: str) -> Note | None:
    try:
        text = _patiently(lambda: _file(ref).read_text(encoding="utf-8"))
        data = json.loads(text)
        note = Note(data["key"], data["line"], data["now"], tuple(data["spent"]))
        texts = [note.key, note.line, note.now, *note.spent]
        if isinstance(data["spent"], list) and all(isinstance(t, str) and t for t in texts):
            bytes.fromhex(note.key)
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
        _patiently(lambda: os.replace(tmp, file))
    except BaseException:
        os.unlink(tmp)
        raise


def forget(ref: str) -> None:
    """For a new sign-in, or none: what the old one was is no matter any more."""
    try:
        _patiently(lambda: _file(ref).unlink(missing_ok=True))
    except OSError as exc:
        raise SecretError(
            f"what mi noted of the last sign-in can't be deleted ({type(exc).__name__})"
        ) from None


def _file(ref: str) -> Path:
    return keyring.item_file(ref, ".json")


def _patiently(do: Callable[[], Any]) -> Any:
    """Windows won't replace a file that is open, nor open one that is being replaced. Both take moments."""
    for _ in range(50 if os.name == "nt" else 0):
        try:
            return do()
        except PermissionError:
            time.sleep(0.02)
    return do()
