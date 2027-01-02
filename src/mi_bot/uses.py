"""What each key was used for: one entry per request or command that had one
(docs/sdlc/direct-calls/spec.md U).

`history.jsonl` says where values went to be kept. This says what the keys did, so it grows
with every request: a file per month, the last 12 kept. Like the history it is the user's
own record, shown by `mi history --uses` and returned by no agent tool. It names keys, sites
and paths, so it holds task data, and never a value, a query, a header or a body.

An entry is a line written before the request leaves, and a second one with how it ended. If
the first can't be written, nothing is sent (U5).
"""

from __future__ import annotations

import contextlib
import json
import re
import secrets
import sys
import time
from collections.abc import Iterable
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from mi_bot import faults, who
from mi_bot.caps import Caps
from mi_bot.history import append_line
from mi_bot.locking import Locked, Locks, Thing
from mi_bot.scrub import Scrubber
from mi_bot.secrets.base import SecretError

if TYPE_CHECKING:
    from mi_bot.config import Config

DETAILS = ("path", "site", "off")
KEEP_MONTHS = 12
_FILE = re.compile(r"uses-\d{4}-\d{2}\.jsonl")

# mi's own tools that record more than a handover does: web.send, run_command and an attached MCP
# server (attaching.py) call `start` themselves. A tool that isn't here is recorded by the broker (U4), so a new one is too.
WEB_TOOLS = frozenset(
    {"call_api", "check_secret", "fill_form", "http_request", "inspect_form", "script"}
)
RECORD_THEIR_OWN = WEB_TOOLS | {"run_command", "query_db", "read_mail", "draft_mail", "mcp_server"}


class NotRecorded(SecretError):
    code = "not_recorded"
    needs_user = True


class Use:
    """One entry, open until `end` says how it went."""

    def __init__(self, uses: Uses, file: Path | None, entry: dict[str, Any]):
        self._uses, self._file, self._entry = uses, file, entry

    def end(self, outcome: str) -> None:
        self._entry["outcome"] = outcome
        if self._file is None:
            return
        try:
            append_line(self._file, {"id": self._entry["id"], "outcome": outcome})
        except OSError as exc:  # it has been sent: the entry stays, with no ending
            print(f"mi: warning: how a key's use ended couldn't be written ({faults.why(exc)})",
                  file=sys.stderr)  # fmt: skip


class Uses:
    """`by`: who asks: "agent", "you", or a client by the user's name for it (clients.py).
    `folder` None keeps the entries in memory only. `config`: what has `locked = true` is in it. None: nothing is."""

    def __init__(
        self, folder: Path | None, by: str, detail: str = "path", config: Config | None = None
    ):
        self.folder, self.by, self.detail = folder, by, detail
        self.caps = Caps(folder)  # counted whatever is recorded
        self.locks = Locks(folder, config)
        self.entries: list[dict[str, Any]] = []  # with no folder

    def may(self, names: Iterable[str] = (), *, of: Thing | None = None) -> None:
        """Raise `Locked` if one of these can't be used now, or if everything is locked. The one place that decides it, for
        every caller (timed-access T7). `start` asks it too, so nothing with a line in this record gets past it."""
        if why := self.locks.why_not(names, of, person=self.by == "you"):
            raise Locked(why)

    def start(
        self,
        tool: str,
        keys: Iterable[str],
        scrubber: Scrubber,
        *,
        method: str = "",
        url: str = "",
        command: str = "",
        program: str = "",
        to: str = "",
        in_play: Iterable[str] = (),
        values: Iterable[int] = (),
    ) -> Use:
        """Call it once the values are registered with `scrubber`, and before they leave: a
        key's name, a site or a path can hold a value, so every text is scrubbed (U6).
        `command` is a whole command line, a query's SQL, scrubbed by its caller, or what was done in a mailbox, `program` its
        program, database or mailbox, `to` a tool's own word for where the key goes, `values` how long each
        value given with the SQL is: they are data, and a long one can be more SQL."""
        keys, in_play = {*keys}, {*in_play}
        self.may(keys | in_play)
        entry: dict[str, Any] = {
            "id": secrets.token_hex(6), "time": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "by": self.by, "client": who.shown(scrubber), "tool": tool, "keys": sorted(keys),
            "where": self._place(url, command if self.detail == "path" else program, to),
        }  # fmt: skip
        if method:
            entry["method"] = method
        if others := sorted(in_play - keys):
            entry["in_play"] = others  # used earlier in the task: this request had none of them
        if self.detail == "path" and (values := list(values)):
            entry["values"] = values
        for field in ("tool", "keys", "where", "in_play"):
            if field in entry:
                entry[field] = scrubber.scrub(entry[field])
        entry["outcome"] = "started"
        if self.detail == "off":
            return Use(self, None, entry)
        if self.folder is None:
            self.entries.append(entry)
            return Use(self, None, entry)
        file = self.file()
        try:
            new = not file.exists()
            append_line(file, entry)
        except OSError as exc:
            raise NotRecorded(
                f"mi records each use of a key before it happens, and couldn't write that record "
                f"({faults.why(exc)}), so this wasn't sent. The user can make mi's state folder one that "
                'mi can write in (`mi doctor` names it), or set record_uses = "off" under [security]'
            ) from None
        if new:
            with contextlib.suppress(OSError):  # held open elsewhere, on Windows: next month, then
                self._prune()
        return Use(self, file, entry)

    def file(self) -> Path:
        """This month's."""
        return self.folder / time.strftime("uses-%Y-%m.jsonl")

    def _place(self, url: str, command: str, to: str) -> str:
        if url:
            parts = urlsplit(url)
            site = f"{parts.scheme}://{parts.netloc}"
            return site + (parts.path if self.detail == "path" else "")
        return command or to

    def _files(self) -> list[Path]:
        if self.folder is None or not self.folder.exists():
            return []
        return sorted(p for p in self.folder.iterdir() if _FILE.fullmatch(p.name))

    def _prune(self) -> None:
        for old in self._files()[:-KEEP_MONTHS]:
            old.unlink(missing_ok=True)

    def problem(self) -> str:
        """Why the record can't be written now, or "" (for `mi doctor`)."""
        if self.detail == "off" or self.folder is None:
            return ""
        probe = self.folder / f".uses-{secrets.token_hex(4)}"
        try:
            append_line(probe, {})
            probe.unlink()
            if self.file().exists():
                self.file().open("ab").close()
        except OSError as exc:
            return faults.why(exc)
        return ""

    def read(self, key: str = "") -> list[dict[str, Any]]:
        """Every entry, oldest first, those of one key when it is named. A line that isn't an
        entry (a disk that filled) is skipped."""
        if self.folder is None:
            found = list(self.entries)
        else:
            by_id: dict[str, dict[str, Any]] = {}
            for file in self._files():
                for line in file.read_text(encoding="utf-8", errors="replace").splitlines():
                    try:
                        entry = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(entry, dict) or not isinstance(entry.get("id"), str):
                        continue
                    if {"time", "keys", "where"} <= entry.keys():
                        by_id[entry["id"]] = entry
                    elif entry["id"] in by_id:
                        by_id[entry["id"]]["outcome"] = entry.get("outcome")
            found = list(by_id.values())
        return [e for e in found if not key or key in (*e["keys"], *e.get("in_play", ()))]
