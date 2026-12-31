"""Which texts in an answer say what is meant, and not how to get in: ids, cursors and page tokens
(docs/sdlc/readable-answers/plan.md R2, R3). An agent can't make its next request without them, and
nothing in their letters tells them from a key. The field they are in does, and what is around it:
`{"id": ...}` is one, `{"session": {"id": ...}}` lets whoever has it in."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from typing import Any

from mi_bot import keyshapes

SHORTEST = 20  # nothing shorter is taken for a key
# The words in a field's name: nodeId, node_id and NODE-ID are two each
_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
_IDS = frozenset({"id", "ids", "uid", "uids", "uuid", "guid", "cursor", "cursors"})
_PAGE = frozenset({"next", "previous", "prev", "start", "starting", "end", "page", "pagination", "continuation",
                   "sync"})  # fmt: skip
# With one of these in its name, or in that of something around it, an id lets whoever has it in
_WAY_IN = frozenset({
    "session", "sessions", "sess", "token", "tokens", "secret", "secrets", "password", "passwd", "passphrase",
    "credential", "credentials", "cookie", "cookies", "otp", "jwt", "private", "login", "auth", "oauth",
    "authorization", "reset", "magic", "challenge", "nonce", "verification",
})  # fmt: skip
_SID = re.compile(r"[A-Z]{2}[0-9a-f]{32}")  # Twilio's. Elsewhere a `sid` is a session's
# Stripe names one object in another by its id alone: `"latest_charge": "ch_3Mml..."`. The start says which
# kind it is, and the field has to say the same
_STRIPE = {
    "ch": "charge", "cus": "customer", "dp": "dispute", "evt": "event", "in": "invoice", "pi": "intent", "pm": "method",
    "po": "payout", "price": "price", "prod": "product", "re": "refund", "seti": "intent", "si": "item",
    "sub": "subscription", "tr": "transfer", "txn": "transaction",
}  # fmt: skip
_STRIPE_ID = re.compile(r"([a-z]{2,5})_[0-9A-Za-z]{14,64}")
# No space, and no dot: a JWT and some keys have one in them
_VALUE = re.compile(r"[^\s.\"'`<>\\]{20,2048}")
_IN_URL = re.compile(r"[?&]([A-Za-z][\w\-]{0,63})=([^&#\s\"'<>]+)")
# A text, with its colon if it is a name, or a bracket. One without an end goes on to the end of it all: begun
# again at each quote in it, a page of `\\"` would take for ever
_PIECE = re.compile(
    r'"(?P<said>[^"\\]*+(?:\\.[^"\\]*+)*+)(?P<end>"(?P<name>\s*+:)?)?|[{}\[\]]', re.S
)


def _words(field: str) -> list[str]:
    return [word.lower() for word in _WORD.findall(re.sub(r"IDs\Z", "Ids", field[:128]))]


def names_a_page(field: str) -> bool:
    """Whether a field holds where the next page begins, whose name often has `token` in it:
    nextPageToken, NextContinuationToken, page_token."""
    *before, last = _words(field) or [""]
    return last == "token" and bool(before) and _PAGE.issuperset(before)


def lets_in(field: str) -> bool:
    """Whether what a field holds, and all under it, may open something."""
    return not _WAY_IN.isdisjoint(_words(field)) and not names_a_page(field)


def is_id(field: str, value: str) -> bool:
    """Whether `value`, found in `field`, says which thing is meant or where a page begins. Never a key
    in a format that mi knows. (What is around the field is the caller's to look at: `texts`.)"""
    words = _words(field)
    if not words or lets_in(field) or not _VALUE.fullmatch(value):
        return False
    last, stripe = words[-1], _STRIPE_ID.fullmatch(value)
    return bool(
        last in _IDS or names_a_page(field) or last == "sid" and _SID.fullmatch(value)
        or stripe and _STRIPE.get(stripe[1]) == last.removesuffix("s")
    ) and not keyshapes.find(value.encode("utf-8", "replace"))  # fmt: skip


def texts(data: Any, field: str = "", closed: bool = False) -> Iterator[tuple[str, str, bool]]:
    """Each text in `data`: its field, itself, and whether that field or one around it lets somebody in.
    JSON that is a text is looked into, and so is a URL's query."""
    if isinstance(data, dict):
        for name, value in data.items():
            yield from texts(value, str(name), closed or lets_in(str(name)))
    elif isinstance(data, list | tuple):
        for value in data:
            yield from texts(value, field, closed)
    elif isinstance(data, str) and len(data) >= SHORTEST:
        yield field, data, closed
        if data.lstrip()[:1] in ("{", "["):
            yield from _in_json(data, closed)
        elif "=" in data:
            for name, value in _IN_URL.findall(data):
                yield name, value, closed or lets_in(name)


def _in_json(text: str, closed: bool) -> Iterator[tuple[str, str, bool]]:
    """`texts` of JSON as it is written. Read piece by piece and not by `json`: what a program prints is
    often one JSON after the other, or only its start."""
    around: list[tuple[str, bool]] = []
    name, shut = "", closed  # of the value that comes next
    for piece in _PIECE.finditer(text):
        said = piece["said"]
        if said is None and piece[0] in "{[":
            around.append((name, shut))
        elif said is None:
            name, shut = around.pop() if around else ("", closed)
        elif not piece["end"]:
            return
        elif piece["name"]:
            name = _read(said)
            shut = (around[-1][1] if around else closed) or lets_in(name)
        elif len(said) >= SHORTEST:
            yield from texts(_read(said), name, shut)


def _read(said: str) -> str:
    if "\\" not in said:
        return said
    try:
        return json.loads(f'"{said}"', strict=False)
    except ValueError:
        return said
