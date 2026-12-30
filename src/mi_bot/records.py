"""Finding things again in the history and the record of uses (docs/sdlc/next-asks/spec.md W2
to W4): the lines since some time or by some program, and what both say of each configured key."""

from __future__ import annotations

import argparse
import os
import re
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

from mi_bot.config import Config
from mi_bot.envfiles import entry_path
from mi_bot.secrets.base import SecretNotFound
from mi_bot.secrets.stores import parse_dotenv_ref

RECENT, OLD = timedelta(days=30), timedelta(days=180)
_UNITS = {"m": "minutes", "h": "hours", "d": "days"}

Entry = dict[str, Any]


def since(text: str) -> datetime:
    """`--since`: so long ago, or a date, which begins at midnight here."""
    try:
        if ago := re.fullmatch(r"([0-9]+)([mhd])", text):
            return datetime.now().astimezone() - timedelta(**{_UNITS[ago[2]]: int(ago[1])})
        if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", text):
            return datetime.fromisoformat(text).astimezone()
    except (ValueError, OverflowError, OSError):  # no such day, or one no clock here can hold
        pass
    raise argparse.ArgumentTypeError("give 90m, 2h, 7d or a date such as 2026-12-01")


def when(entry: Entry) -> datetime | None:
    """The moment of a line, to compare: its text is the local time where it was written."""
    try:
        return datetime.fromisoformat(entry["time"]).astimezone()
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def chosen(entries: list[Entry], start: datetime | None, client: str | None) -> list[Entry]:
    """Those since `start`, by a program with `client` in its name, in any case: its own word, or
    the one the user gave a client."""
    if start is not None:
        entries = [e for e in entries if (at := when(e)) is not None and at >= start]
    if client:
        entries = [e for e in entries
                   if any(client.lower() in name.lower() for name in (_given(e), str(e.get("client", ""))))]  # fmt: skip
    return entries


def by_key(config: Config, history: list[Entry], uses: list[Entry]) -> list[Entry]:
    """What is known of each key, a row for each. The row of an [envfiles] entry counts all its
    keys, and each of them that was used, or has settings of its own, has a row too: joined
    only, one key used every day would hide another that nobody uses."""
    stored, used = _stored(history), defaultdict(list)
    for use in uses:
        if use.get("outcome") in ("not_started", "not_sent"):  # recorded first, and then it wasn't
            continue
        for name in {part for key in use["keys"] for part in (key, key.partition(".")[0])}:
            used[name].append(use)
    rows = [_row(name, stored.get(_place(spec.ref)), used[name])
            for name, spec in sorted({**config.secrets, **config.databases}.items())]  # fmt: skip
    for name, spec in sorted(config.envfiles.items()):
        file = os.path.realpath(entry_path(spec))
        times = {key: time for (where, key), time in stored.items() if where == file}
        rows.append(_row(name, max(times.values(), key=_moment, default=None), used[name]))
        own = {key.partition(".")[2] for key in used if key.startswith(f"{name}.")}
        rows += [_row(f"{name}.{key}", times.get(key), used[f"{name}.{key}"])
                 for key in sorted(own | spec.keys.keys())]  # fmt: skip
    return rows


def _row(name: str, stored: str | None, uses: list[Entry]) -> Entry:
    recent = datetime.now().astimezone() - RECENT
    last = max(uses, key=lambda use: _moment(use["time"]), default=None)
    clients = dict.fromkeys(_client(use) for use in reversed(uses))  # the latest first
    return {"key": name, "stored": stored, "last_used": last and last["time"],
            "uses_30_days": len(chosen(uses, recent, None)), "clients": list(clients)}  # fmt: skip


def _given(entry: Entry) -> str:
    """The name the user gave the client whose token it was (clients.py), or ""."""
    by = str(entry.get("by", ""))
    return "" if by in ("agent", "you") else by


def _client(use: Entry) -> str:
    """Who used it: a client by the user's name for it, or a program's name without its version,
    or it would be there once for each update. One that gave no name is "agent", and a person
    "you"."""
    return (
        _given(use)
        or re.sub(r" v?[0-9]\S*$", "", str(use.get("client", "")))
        or str(use.get("by", ""))
    )


def _moment(time: str) -> float:
    at = when({"time": time})
    return at.timestamp() if at else 0.0


def _place(ref: str) -> tuple[str, str]:
    """Where a secret's value is kept, as `_stored` names it."""
    try:
        file, key = parse_dotenv_ref(ref)
    except SecretNotFound:  # not a file's, or not one mi can read
        return ref, ""
    return os.path.realpath(file), key


def _stored(history: list[Entry]) -> dict[tuple[str, str], str]:
    """When mi last put a value in each place: (reference, "") or (env file, KEY) -> time. By
    place and not by name, since a name can be given to another value. What is in a place that
    was emptied since, or where mi couldn't read its own write back, isn't known."""
    stored: dict[tuple[str, str], str] = {}
    for line in history:
        what, where, key = line["what"], str(line["where"]), str(line["key"])
        if what in ("saved", "replaced", "removed"):
            place = where, ""
        elif what in ("set", "copied", "moved"):
            place = where, key
        else:
            continue
        if what == "moved":
            stored.pop((str(line.get("from")), key), None)
        if what == "removed" or line.get("outcome") == "verify_failed":
            stored.pop(place, None)
        else:
            stored[place] = line["time"]
    return stored


def not_replaced(config: Config, history: list[Entry]) -> list[tuple[str, str]]:
    """(key, when) for each key whose value mi stored over 180 days ago, and none since."""
    stored = _stored(history)
    keys = {name: spec for name, spec in config.secrets.items()
            if not (spec.exchange and spec.exchange.signed_in)}  # fmt: skip  # mi replaces those itself
    found = {name: stored.get(_place(spec.ref)) for name, spec in {**keys, **config.databases}.items()}  # fmt: skip
    for name, spec in config.envfiles.items():
        file = os.path.realpath(entry_path(spec))
        found |= {f"{name}.{key}": time for (where, key), time in stored.items()
                  if where == file and key not in spec.public_keys}  # fmt: skip
    limit = datetime.now().astimezone() - OLD
    return [(name, time) for name, time in sorted(found.items())
            if time and (at := when({"time": time})) and at < limit]  # fmt: skip
