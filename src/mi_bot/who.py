"""Which program asks: the name and version it gives in MCP's `clientInfo`
(docs/sdlc/next-asks/spec.md W1).

It is that program's own word, so the records show it and nothing is decided by it. (A client's name
is another thing: the user gave it, and its token says whose it is. See clients.py.) It travels
with the call, in a context variable set around it (mcp/protocol.py): one Service answers
several programs at once, and a name kept there would land on another one's line.
"""

from __future__ import annotations

import base64
import secrets
from contextvars import ContextVar
from typing import Any

from mi_bot.scrub import Scrubber

SHOWN = 60
LONGEST = 500  # what mi takes for a name at all

client: ContextVar[str] = ContextVar("client", default="")


def given(info: Any) -> str:
    """The name and version in a `clientInfo`, just as sent, or "". A longer text isn't a name,
    and isn't cut to one here, nor are its spaces: without a part of it, a value is nothing the
    scrubber would know."""
    name, version = (info.get("name"), info.get("version")) if isinstance(info, dict) else ("", "")
    if not isinstance(name, str) or not name.strip():
        return ""
    if isinstance(version, str):
        name = f"{name} {version}"
    return name if len(name) <= LONGEST else ""


def shown(scrubber: Scrubber) -> str:
    """The name for a record that is printed in a terminal: printable ASCII, cut short. It is
    scrubbed whole, since what a cut or a dropped letter leaves of a value matches nothing, and
    again without the other characters, since they may have stood in the middle of one."""
    plain = "".join(c for c in scrubber.scrub_text(client.get()) if " " <= c <= "~")
    return scrubber.scrub_text(plain).strip()[:SHOWN]


def new_session(info: Any) -> str:
    """A session id for a program that says hello over HTTP, which it has to send back with each
    request. Every program has the same bearer token there, so the id is what tells them apart,
    and it holds the name itself: mi keeps nothing, and it still holds after a restart. Like
    the name it proves nothing."""
    name = base64.urlsafe_b64encode(given(info).encode("utf-8", "surrogatepass")).decode()
    return f"{secrets.token_hex(16)}.{name}"


def of_session(session_id: str | None) -> str:
    """The name in an id `new_session` made, or "" for any other."""
    try:
        name = base64.urlsafe_b64decode((session_id or "").partition(".")[2])
        return given({"name": name.decode("utf-8", "surrogatepass")})
    except ValueError:
        return ""
