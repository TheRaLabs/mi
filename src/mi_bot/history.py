"""Where values went: one line each time mi stores a value or hands one over to be kept
(docs/sdlc/ask-for-a-key/spec.md K3).

`history.jsonl` in mi's state folder is the user's own record, shown by `mi history` and
returned by no agent tool. It holds names, places and a fingerprint, never a value. Unlike
the event log it does name keys, files and a command's arguments, since "which services
have this key" is the question it answers when a key leaks.

The fingerprint is a keyed hash under a random key made on this machine, so it says "the
same value as over there", and tests no guess for anyone who hasn't that key.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from mi_bot import faults, who
from mi_bot.paths import ensure_private_dir
from mi_bot.scrub import Scrubber

MIN_VALUE = 8  # a fingerprint of something shorter narrows it down too much
DONE = ("ok", "exit 0")  # the outcomes of a value that arrived


class History:
    """`by` is who asked for what is recorded: "agent", "you" for a person at the CLI, or the
    name of a client (clients.py)."""

    def __init__(self, folder: Path, by: str):
        self.file, self.key_file = folder / "history.jsonl", folder / "history.key"
        self.by = by

    def fingerprint(self, value: str) -> str | None:
        """8 hex digits, the same for the same value wherever mi saw it on this machine."""
        value = value.strip()  # a file's or a paste's stray newline is no other value
        if len(value) < MIN_VALUE:
            return None
        try:
            return hmac.new(self._key(), value.encode(), hashlib.sha256).hexdigest()[:8]
        except (OSError, ValueError) as exc:
            print(
                f"mi: warning: no fingerprint for the history ({faults.why(exc)})", file=sys.stderr
            )
            return None

    def _key(self) -> bytes:
        if not self.key_file.exists():
            ensure_private_dir(self.key_file.parent)
            fd, tmp = tempfile.mkstemp(dir=self.key_file.parent)  # 0600
            try:
                with os.fdopen(fd, "w") as fh:
                    fh.write(secrets.token_hex(32))
                os.link(tmp, self.key_file)  # whole or not at all, and never over another's
            except FileExistsError:
                pass
            finally:
                os.unlink(tmp)
        return bytes.fromhex(self.key_file.read_text())

    def add(self, what: str, key: str, where: str, *, fingerprint: str | None = None,
            outcome: str = "ok", known: Scrubber | None = None, **more: Any) -> None:  # fmt: skip
        """`what`: saved, replaced, set, copied, moved, sent or removed. What it records has
        happened already, so a line that can't be written is said on stderr, never raised.
        `known` has the value at hand, which the calling program's name may hold: without it
        the line has no name."""
        entry = {"time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "by": self.by,
                 "client": who.shown(known) if known else "", "what": what,
                 "key": key, "where": where, "outcome": outcome,
                 "fingerprint": fingerprint, **more}  # fmt: skip
        try:
            append_line(self.file, entry)
        except OSError as exc:
            print(f"mi: warning: the history's line couldn't be written ({faults.why(exc)}); what "
                  "it was for is done", file=sys.stderr)  # fmt: skip

    def read(self) -> list[dict[str, Any]]:
        """Every line, oldest first; one that isn't an entry (a disk that filled) is skipped.
        A command's run has a line for its start and one for its end: they count as one, and
        as none if the program never started."""
        if not self.file.exists():
            return []
        out: dict[Any, dict[str, Any]] = {}
        text = self.file.read_text(encoding="utf-8", errors="replace")
        for n, line in enumerate(text.splitlines()):
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if isinstance(entry, dict) and {"time", "what", "key", "where"} <= entry.keys():
                run = entry.get("run")
                # a value and an env file given to one command may have the same name
                same = (run, entry["key"], "keys" in entry)
                out[same if isinstance(run, str) else n] = entry
        return [e for e in out.values() if e.get("outcome") != "not_started"]

    def places(self, name: str, mark: str | None = None, new: str | None = None) -> list[str]:
        """Where the values of the secret `name` went, other than the keychain: by its name,
        and by each value it had (a key typed for `openai`, sent on as OPENAI_API_KEY).
        `mark`: the fingerprint of the one it has now, which may be older than the history.
        `new`: of the one that replaces it, and a place that has that already is left out."""
        entries = self.read()
        prints = {mark, *(e.get("fingerprint") for e in entries if e["key"] == name)} - {None}
        found: dict[tuple[str, str, bool, str], bool] = {}  # -> whether it has an earlier value
        for e in entries:
            if e["what"] not in ("set", "copied", "moved", "sent"):
                continue
            for key, sent in (e.get("keys") or {e["key"]: e.get("fingerprint")}).items():
                at = (e["where"], e["key"], "keys" in e, key)
                if e["key"] == name or sent in prints:
                    found[at] = True
                if at in found and sent and sent == new and e.get("outcome") in DONE:
                    found[at] = False
        return list(dict.fromkeys(where for (where, *_), old in found.items() if old))


_appending = threading.Lock()


def append_line(file: Path, entry: dict[str, Any]) -> None:
    """One JSON line at the end of a private file, in one write: other mi processes add theirs.
    Windows appends by a seek and then a write, so there two could land on one place: it takes
    a lock between processes too. A lock held too long is an OSError, as a full disk is."""
    ensure_private_dir(file.parent)
    line = json.dumps(entry).encode() + b"\n"
    with _appending:
        if sys.platform != "win32":
            return _append(file, line)
        from mi_bot import keyring

        try:
            with keyring.append_lock(file):
                return _append(file, line)
        except keyring.Busy:
            raise OSError("another mi holds the file") from None


def _append(file: Path, line: bytes) -> None:
    fd = os.open(file, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a+b") as fh:
        if fh.tell():
            fh.seek(-1, os.SEEK_END)
            if fh.read(1) != b"\n":  # a line that a full disk cut: it stays alone
                line = b"\n" + line
        fh.write(line)
