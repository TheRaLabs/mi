"""What mi remembers of the mails it has read, for as long as it runs (docs/sdlc/mail/spec.md E5).

A mail server looks for an agent's words in all of a mail, also in what mi doesn't show: a code, a token that
it takes out, the HTML. If mi then fetched the mail to find that out, each right guess would take longer than a
wrong one, and an agent could read a token letter by letter with a clock. So mi does that once. From then on the
server's word counts for nothing where a mail has more than mi shows, and mi looks in what it shows by itself.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass

MAILS = 20_000
ROOM = 50_000_000  # characters of all of them together: 5,000 each for a mailbox of 10,000 mails


@dataclass(frozen=True)
class Known:
    held: bool  # it reads like one that opens an account
    # what a search may find of it, by where it looks. None: all of the mail is shown, so the server's word is good
    shown: dict[str, str] | None


class Memory:
    def __init__(self):
        self._mails: dict[tuple, Known] = {}
        self._size, self._lock = 0, threading.Lock()

    def get(self, mail: tuple) -> Known | None:
        return self._mails.get(mail)

    def note(self, mail: tuple, held: bool, shown: dict[str, str] | None) -> Known:
        """A mail that was held back once stays so: what a list couldn't see far down, a read may have."""
        with self._lock:
            before = self._mails.pop(mail, None)
            now = self._mails[mail] = Known(held or before is not None and before.held, shown)
            self._size += _size(now) - _size(before)
            while len(self._mails) > MAILS or self._size > ROOM and len(self._mails) > 1:
                self._size -= _size(self._mails.pop(next(iter(self._mails))))  # the oldest
        return now


def _size(known: Known | None) -> int:
    return sum(map(len, known.shown.values())) if known and known.shown else 0
