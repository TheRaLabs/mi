"""Whether a GraphQL request only reads (docs/sdlc/next-asks/spec.md G2).

GraphQL sends a query and a mutation alike, as a POST, so mi has to read the text. An agent may
have written that text to get past this check, and a server's parser isn't mi's. So mi doesn't
guess: what two parsers could read in two ways is refused. That costs little, because a value
with an odd character belongs in `variables`, which can't change what a query is.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlsplit

_JSON_UTF8 = re.compile(r'application/json(?:[ \t]*;[ \t]*charset=(?:utf-8|"utf-8"))?', re.I)
_MEMBERS = {"query": str, "operationName": str | None, "variables": dict | None}

# GraphQL's tokens. A block string may hold no quote and no backslash but in \""", though the
# language allows both: it would end elsewhere for a server from before block strings (2018), to
# which three quotes are an empty string and the start of the next, or for one that reads \\ as
# an escape. Three quotes that begin no such block are no token, never an empty string.
_TOKEN = re.compile(
    r"""(?P<ignored>[ \t\n,]+|\#[^\n]*)
      | (?P<open>[({\[])
      | (?P<close>[)}\]])
      | (?P<other>[_A-Za-z][_0-9A-Za-z]*
        | \.\.\. | [!$&:=@|]
        | -?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?
        | \"""(?:[^"\\]|\\\""")*\"""
        | "(?!"")(?:[^"\\\n]|\\["\\/bfnrt]|\\u[0-9A-Fa-f]{4})*")""",
    re.VERBOSE,
)
_CLOSES = {"(": ")", "{": "}", "[": "]"}

# A document's top level, as `_outline` gives it: queries, `{ ... }` and fragments, nothing else
_NAME = r"[_A-Za-z]\w*"
_DIRECTIVES = rf"(?: @ {_NAME}(?: \( \))?)*"
_DEFINITION = (
    rf"(?:query(?: {_NAME})?(?: \( \))?{_DIRECTIVES} |fragment {_NAME} on {_NAME}{_DIRECTIVES} )?"
    r"\{ \}"
)
_READS = re.compile(rf"{_DEFINITION}(?: {_DEFINITION})*", re.ASCII)


def not_a_read(url: str, headers: dict[str, str], body: bytes | None) -> str:
    """Why a POST, as it will be sent, may do more than read; "" when it is a GraphQL query."""
    if urlsplit(url).query:
        # any at all: names that count are many (query, extensions, documentId, _method)
        return "its URL has a query string, which some servers go by before the body"
    kinds = ", ".join(v for k, v in headers.items() if k.lower() == "content-type")
    if not _JSON_UTF8.fullmatch(kinds):
        return "it isn't sent as application/json in UTF-8"
    try:
        data = json.loads(
            (body or b"").decode("utf-8"), object_pairs_hook=_once, parse_constant=_refused
        )
    except (ValueError, RecursionError):
        return "its body isn't plain JSON, with each name once"
    if (
        not isinstance(data, dict)
        or "query" not in data
        or not all(k in _MEMBERS and isinstance(v, _MEMBERS[k]) for k, v in data.items())
    ):
        return (
            "its body has to be one object with `query` (text) and, if needed, `operationName` "
            "and `variables`, and nothing else"
        )
    outline = _outline(data["query"].replace("\r\n", "\n"))
    if outline is None:
        return (
            "mi can't read its text (an odd character or string, or brackets that don't match): "
            "put values in `variables`"
        )
    if not _READS.fullmatch(outline):
        return "it holds something other than queries and fragments, such as a mutation"
    return ""


def _once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """An object, unless it gives a name twice: which of the two counts is up to the parser."""
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("a name is there twice")
    return data


def _refused(constant: str):
    raise ValueError(f"{constant} isn't JSON")


def _outline(text: str) -> str | None:
    """The tokens outside every bracket, with each bracketed part as an empty pair:
    "query Q ( ) { }". None if mi can't read the text."""
    # A lone \r or a U+2028 ends a comment for some servers only, and a NUL ends the text for
    # some. None of these is printable, nor are a BOM and half a surrogate pair.
    if not all(c.isprintable() or c in "\n\t" for c in text):
        return None
    out: list[str] = []
    closes: list[str] = []  # what would close each open bracket
    at = 0
    while at < len(text):
        token = _TOKEN.match(text, at)
        if token is None:
            return None
        at, said = token.end(), token[0]
        if token["close"] and (not closes or closes.pop() != said):
            return None
        if not closes and token["ignored"] is None:
            out.append(said)
        if token["open"]:
            closes.append(_CLOSES[said])
    return None if closes else " ".join(out)
