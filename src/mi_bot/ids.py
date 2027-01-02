"""Which texts in an answer say what is meant, and not how to get in: ids, cursors and page tokens
(docs/sdlc/readable-answers/plan.md R2, R3). An agent can't make its next request without them, and
nothing in their letters tells them from a key. The field they are in does, and what is around it:
`{"id": ...}` is one, `{"session": {"id": ...}}` lets whoever has it in."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from typing import Any
from urllib.parse import unquote, unquote_plus

from mi_bot import keyshapes

SHORTEST = 20  # nothing shorter is taken for a key
# The words in a field's name: nodeId, node_id and NODE-ID are two each
_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
_IDS = frozenset({"id", "ids", "uid", "uids", "uuid", "guid", "cursor", "cursors"})
_PAGE = frozenset({"next", "previous", "prev", "start", "starting", "end", "page", "pagination", "continuation",
                   "sync"})  # fmt: skip
_BEFORE = frozenset({"previous", "prev"})
# and in that of a part of a next page's address which says where that begins: starting_after, page_info, since_id
_BEGINS = _PAGE | {"cursor", "after", "before", "marker", "offset", "since", "until", "from", "last", "max", "min", "scroll",
                   "bookmark", "anchor", "position", "info", "id"}  # fmt: skip
# With one of these in its name, or in that of something around it, an id lets whoever has it in
_WAY_IN = frozenset({
    "session", "sessions", "sess", "sid", "sessid", "phpsessid", "token", "tokens", "secret", "secrets", "password", "passwd", "passphrase",
    "credential", "credentials", "cookie", "cookies", "otp", "jwt", "private", "login", "auth", "oauth",
    "authorization", "authentication", "reset", "magic", "magiclink", "confirm", "confirmation", "challenge", "nonce", "verification", "verify", "invite",
    "invites", "invitation", "invitations", "activation", "activate", "recovery", "recover",
    "passcode", "passkey", "pwd", "pass", "cred", "creds", "totp", "pat", "bearer", "license", "licence", "signature", "sig", "hmac",
    "verifier", "codeverifier", "salt", "seed", "mnemonic", "unlock", "dsn", "resetlink", "setcookie", "xauth", "dbpass",
})  # fmt: skip
# The names that a credential has in an answer, wherever in them these stand: `authtoken`, `api_key`
SENSITIVE_KEY = re.compile(
    r"(token|secret|passw(or)?d|passwd|api[_-]?key|apikey|cookie|session|^key$|_key$|"
    r"^otp$|code_verifier|private|credential|authorization|jwt|^access$|^refresh$|^bearer$)",
    re.I,
)
# What a ticket or a file is called: {"key": "PROJ-123"}, S3's {"Key": "reports/2026-12/summary.csv"}
_NAME_KEY = re.compile(r"(?:issue|project|parent|epic|object|file)?key")  # its words as one
_TICKET = re.compile(r"[A-Z][A-Z0-9_]{1,9}-[0-9]{1,9}|[A-Z]{2,5}")  # and a project, by its letters
_FILE = re.compile(
    r"(?=[^/]*/)[\w\-.+@=()/]+|[\w\-]+\.[a-z][a-z0-9]{1,4}"
)  # in a folder, or with an ending
# Where one of those may be a field's name, or end one, with what joins it to its value
WAY_IN = "|".join(sorted(_WAY_IN, key=len, reverse=True))
WAY_IN_FIELD = re.compile(
    rf"(?:key|code|access|refresh|connection[_\-]?string|{WAY_IN})[\w\-]{{0,24}}(?:\\*[\"'`])?\s{{0,3}}(?:=>|:=|[:=])",
    re.I,
)
# And what such a name ends in, its words written as one: `deployKey`, `deploy-key`, `authcode`
ENDS = (
    r"(?:keys?|codes?|connection[ _\-]?string|signature|session|auth|creds|pwd)"
    r"(?:[ _\-]?(?:values?|strings?|text|raw|hex|pem|b(?:ase)?(?:64)?|v[0-9]*))?"  # `encryption_key_b64`
)
_ENDS = re.compile(rf"(?:{ENDS})\Z")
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
_URL = re.compile(r"(?:https?://|/)[^\s\"'<>?]*\?(?P<query>[^\s\"'<>]+)")
# The next piece of JSON: a text, with its colon if it is a name, a bracket, or a plain value. A text without
# an end goes on to the end of it all: begun again at each quote in it, a page of `\"` would take for ever
_PIECE = re.compile(
    r'[\s,:]*+(?:"(?P<said>[^"\\]*+(?:\\.[^"\\]*+)*+)(?P<end>"(?P<name>\s*+:)?)?|(?P<sign>[{}\[\]])'
    r"|-?[0-9][0-9.eE+\-]*+|true|false|null|NaN|-?Infinity)",
    re.S,
)


def _words(field: str) -> list[str]:
    return [word.lower() for word in _WORD.findall(re.sub(r"IDs\Z", "Ids", field[:128]))]


def names_a_page(field: str) -> bool:
    """Whether a field holds where the next page begins, whose name often has `token` in it:
    nextPageToken, NextContinuationToken, page_token, $skiptoken."""
    *before, last = _words(field) or [""]
    if last in ("skiptoken", "deltatoken"):  # Microsoft's
        return True
    # a rotation's `previous_token` is a key
    return last == "token" and _PAGE.issuperset(before) and not _BEFORE.issuperset(before)


_ONE_PIECE = re.compile(r"[\w+/\-~]+={0,2}", re.ASCII)


def begins_a_page(field: str, value: str) -> bool:
    """Whether a part of an address that a site gives for its next page says where that begins: by its name, and only if
    its value, decoded, is one piece. In `after=?reset=KEY` something has a name of its own."""
    field, words = unquote_plus(field), _words(unquote_plus(field))
    # not a bare `id`, which can be all that a reset takes
    named = (
        names_a_page(field) or _BEGINS.issuperset(words) and not {"id", "info"}.issuperset(words)
    )
    return bool(named and (not value or _ONE_PIECE.fullmatch(unquote(value))))


def is_address(text: str) -> bool:
    """Whether it is one with a query, and nothing else."""
    return _URL.fullmatch(text) is not None


def lets_in(field: str) -> bool:
    """Whether what a field holds, and all under it, may open something."""
    words = _words(field)
    keys = (
        not {"key", "keys", "code", "codes"}.isdisjoint(words) and words[-1] not in _IDS
    )  # but `key_id`
    if not (
        keys or _ENDS.search("".join(words)) or SENSITIVE_KEY.search(field)
    ) and _WAY_IN.isdisjoint([*words, *(word.removesuffix("s") for word in words)]):
        return False
    return not names_a_page(field)


def names_a_thing(field: str, value: str) -> bool:
    """Whether a `key` is what a ticket or a file is called, or a `sid` is Twilio's, and not one that opens
    something. (What looks random in a file's name is judged apart from this.)"""
    from mi_bot.scrub import labelled_key

    *before, last = _words(field) or [""]
    if last == "sid":
        return _WAY_IN.isdisjoint(before) and bool(_SID.fullmatch(value))
    if not _NAME_KEY.fullmatch("".join([*before, last])) or len(value) > 256:
        return False
    if not (_TICKET.fullmatch(value) or _FILE.fullmatch(value)):
        return False
    return not (labelled_key(value) or labelled_key(re.sub(r"[\W_]", "", value)))


def is_id(field: str, value: str) -> bool:
    """Whether `value`, found in `field`, says which thing is meant or where a page begins. Never a key
    in a format that mi knows. (Whether the field or one around it lets somebody in is for `texts` to say.)"""
    words = _words(field)
    if not words or not _VALUE.fullmatch(value):
        return False
    last, stripe = words[-1], _STRIPE_ID.fullmatch(value)
    return bool(
        last in _IDS or names_a_page(field) or last == "sid" and _SID.fullmatch(value)
        or stripe and _STRIPE.get(stripe[1]) == last.removesuffix("s")
    ) and not keyshapes.find(value.encode("utf-8", "replace"))  # fmt: skip


def texts(data: Any) -> Iterator[tuple[str, str, bool]]:
    """Each text in `data`: its field, itself, and whether that field or one around it lets somebody in.
    JSON that is a text is looked into. Of any other text on its own nobody knows what is around it."""
    if isinstance(data, str):
        yield from _in_json(data, False)
    else:
        yield from _texts(data, "", False)


def _texts(data: Any, field: str, inside: bool) -> Iterator[tuple[str, str, bool]]:
    """`inside`: whether something around the field lets somebody in."""
    if isinstance(data, dict):
        inside = inside or lets_in(field)
        for name, value in data.items():
            if len(str(name)) >= SHORTEST:
                yield "", str(name), inside  # {"sessions": {"<token>": {...}}}
            yield from _texts(value, str(name), inside)
    elif isinstance(data, list | tuple):
        for value in data:
            yield from _texts(value, field, inside)
    elif isinstance(data, str) and len(data) >= SHORTEST:
        closed = inside or lets_in(field) and not names_a_thing(field, data)
        yield field, data, closed
        yield from _in_json(data, closed)
        if url := _URL.fullmatch(
            data
        ):  # of the next page, perhaps. Its other ids may be all that a reset takes
            for name, _, value in (pair.partition("=") for pair in url["query"].split("&")):
                if names_a_page(name) or _words(name)[-1:] == ["cursor"]:
                    yield name, value, closed


def _in_json(text: str, inside: bool) -> Iterator[tuple[str, str, bool]]:
    """`_texts` of JSON as it is written, piece by piece and not by `json`: what a program prints is often one
    JSON after the other, or only its start. At the first thing that is no JSON it ends: in a line of a log
    (`[INFO] new session: {"id": ...}`), what is around an id isn't said by brackets."""
    if text.lstrip()[:1] not in ("{", "["):
        return
    around: list[tuple[str, bool]] = []
    name, at = "", 0  # the field of the value that comes next
    while piece := _PIECE.match(text, at):
        said, sign, at = piece["said"], piece["sign"], piece.end()
        if sign and sign in "{[":
            around.append((name, inside))
            if sign == "{":
                name, inside = "", inside or lets_in(name)
        elif sign:
            name, inside = around.pop() if around else (name, inside)
        elif said is None:
            continue
        elif not piece["end"]:
            # with no field, since half an id is none
            yield "", said, inside or lets_in(name) and not names_a_thing(name, said)
            return
        elif piece["name"]:
            name = _read(said)
            if len(name) >= SHORTEST:
                yield "", name, inside
        elif len(said) >= SHORTEST:
            yield from _texts(_read(said), name, inside)


def without_json(text: str) -> str:
    """`text` with spaces for the JSON that it begins with: each object that has a named field, also one that was
    cut off. What only begins as JSON stays (`[2026-12-31 10:00:00] "Token" for ann: ...`)."""
    if text.lstrip()[:1] not in ("{", "["):
        return text
    at, parts = 0, []
    open_: list[list] = []  # where each began, whether a field has a name, and its bracket
    while piece := _PIECE.match(text, at):
        sign, at = piece["sign"], piece.end()
        if sign and sign in "{[":
            open_.append([at - 1, False, sign])
        elif sign and open_:
            start, named, _ = open_.pop()
            if named:
                while parts and parts[-1][0] > start:
                    parts.pop()
                parts.append((start, at))
        elif piece["name"] and open_ and open_[-1][2] == "{":
            open_[-1][1] = True
    cut = next((start for start, named, _ in open_ if named), None)
    if cut is not None and not text[at:].strip():
        parts = [part for part in parts if part[0] < cut] + [(cut, len(text))]
    out, at = [], 0
    for start, end in parts:
        out += text[at:start], " " * (end - start)
        at = end
    return "".join([*out, text[at:]])


def _read(said: str) -> str:
    if "\\" not in said:
        return said
    try:
        return json.loads(f'"{said}"', strict=False)
    except ValueError:
        return said
