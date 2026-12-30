"""Privacy-preserving event log.

The logger cannot log a prompt, an argument, a URL or an exception message, because it
has no field that would accept one: every field is typed and every string comes from a
fixed vocabulary or a strict pattern. That is the guarantee the tests rely on, rather
than a promise that call sites will behave.
"""

from __future__ import annotations

import json
import os
import re
import sys
import threading
import time
from pathlib import Path

EVENTS = frozenset(
    {
        "task_start",
        "task_end",
        "model_call",
        "tool_call",
        "policy_block",
        "scrub_redaction",
        "secret_fetch",
        "confirm",
        "runtime_start",
        "runtime_stop",
        "runtime_error",
        "install",
        "server_start",
        "auth_fail",
    }
)
STATUSES = frozenset(
    {"ok", "error", "needs_user", "blocked", "denied", "timeout", "invalid", "retry"}
)
SCRUB_KINDS = frozenset(
    {"raw", "json", "url", "escaped", "case", "hex", "base64", "base64url", "entropy", "prefix",
     "label", "issued"}
)  # fmt: skip
_TASK_ID = re.compile(r"^[0-9a-f]{12,32}$")
_IDENT = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_ERROR_TYPE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")

MAX_BYTES = 5 * 1024 * 1024


def error_code(value: object) -> str:
    """`value` as an error_type the log accepts, else "unrecognized": a plugin may raise
    any code, and one the log refuses must not turn a failed call into a failed task."""
    return value if isinstance(value, str) and _ERROR_TYPE.match(value) else "unrecognized"


class LogFieldError(ValueError):
    """Raised when a call site tries to log something outside the vocabulary."""


class EventLog:
    def __init__(self, path: Path | None, echo_warnings: bool = True):
        self.path = path
        self.echo_warnings = echo_warnings
        self._lock = threading.Lock()
        self._said = False  # that it can't be written, once

    def event(
        self,
        name: str,
        *,
        task_id: str | None = None,
        tool: str | None = None,
        status: str | None = None,
        duration_ms: int | None = None,
        steps: int | None = None,
        count: int | None = None,
        kinds: list[str] | tuple[str, ...] | None = None,
        error_type: str | None = None,
    ) -> dict:
        record: dict = {"ts": round(time.time(), 3), "event": _check(name, EVENTS, "event")}
        if task_id is not None:
            record["task_id"] = _match(task_id, _TASK_ID, "task_id")
        if tool is not None:
            record["tool"] = _match(tool, _IDENT, "tool")
        if status is not None:
            record["status"] = _check(status, STATUSES, "status")
        for key, value in (("duration_ms", duration_ms), ("steps", steps), ("count", count)):
            if value is not None:
                if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                    raise LogFieldError(f"{key} must be a non-negative int")
                record[key] = value
        if kinds is not None:
            record["kinds"] = sorted({_check(k, SCRUB_KINDS, "kinds") for k in kinds})
        if error_type is not None:
            record["error_type"] = _match(error_type, _ERROR_TYPE, "error_type")
        self._write(record)
        return record

    def warning_redacted(self, task_id: str | None, count: int, kinds: list[str]) -> None:
        """The scrubber's warning: how many and which kinds, never the value."""
        self.event("scrub_redaction", task_id=task_id, count=count, kinds=kinds)
        if self.echo_warnings and count:
            names = ", ".join(sorted(set(kinds)))
            print(f"mi: warning: scrubber redacted {count} value(s) ({names})", file=sys.stderr)

    def _write(self, record: dict) -> None:
        if self.path is None:
            return
        line = json.dumps(record, separators=(",", ":")) + "\n"
        with self._lock:
            try:
                self._append(self.path, line)
            except OSError as exc:  # it is for finding faults, so it isn't one: the call goes on
                if not self._said:
                    from mi_bot import faults  # only here: `mi hook claude-code` has to start fast

                    print(f"mi: warning: {self.path} can't be written ({faults.why(exc)})",
                          file=sys.stderr)  # fmt: skip
                self._said = True

    @staticmethod
    def _append(path: Path, line: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            if path.stat().st_size > MAX_BYTES:
                os.replace(path, path.with_suffix(".log.1"))
        except FileNotFoundError:
            pass
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write(line)


def _check(value: str, vocab: frozenset[str], key: str) -> str:
    if value not in vocab:
        raise LogFieldError(f"{key}: {value!r} is not in the log vocabulary")
    return value


def _match(value: str, pattern: re.Pattern[str], key: str) -> str:
    if not isinstance(value, str) or not pattern.match(value):
        raise LogFieldError(f"{key}: value does not match the allowed pattern")
    return value


_default: EventLog | None = None


def get_log() -> EventLog:
    global _default
    if _default is None:
        from mi_bot.paths import get_paths

        _default = EventLog(get_paths().log_file)
    return _default


def set_log(log: EventLog | None) -> None:
    global _default
    _default = log
