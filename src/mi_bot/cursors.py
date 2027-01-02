"""Which part of a next page's address is a cursor, and no credential (docs/sdlc/agent-answers/spec.md H7). Both look random, and
a site can call a text a credential in more ways than anybody can list. So mi doesn't look for those: a text that the site gives for
the next page is a cursor only if it, or a good part of it, stands nowhere else in the answer but where a cursor or an id does."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator

from mi_bot import heads, ids
from mi_bot.net import HttpResult

MOST, MOST_HEADERS = (
    5,
    30_000,
)  # of them in one answer, and letters of all headers. Each is looked for in all of it
_BEFORE = re.compile(r"""([\w\[\]$.-]+)="?\Z""", re.ASCII)  # the name that a value has
_LONGEST_NAME = 64
_PIECE = re.compile(
    r"[\w+/\-~.=]{12,}", re.ASCII
)  # of a text, that could be a part of a credential


def among(
    found: list[str],
    result: HttpResult,
    links: str,
    body: str,
    is_json: bool,
    read: Callable[[str], str],
) -> list[str]:
    """Those of `found` that are one. `links`: the `Link` headers. `body`: as it came, and whether it is JSON. `read`: takes the
    escapes out of an address."""
    found = [
        value for value in dict.fromkeys(found) if len(value) >= ids.SHORTEST
    ]  # no other is taken for a key
    if (
        not found
        or len(found) > MOST
        or sum(len(said) for _, said in result.headers) > MOST_HEADERS
    ):
        return []
    plain, other = {value: read(value) for value in found}, set()
    for field, text, closed in _places(result, links, body, is_json):
        text = read(text)
        for value in found:
            if value not in other and not (
                text == plain[value] and not closed and ids.is_id(field, text)
            ):
                left = _without_page_parts(text, plain[value])
                if any(
                    piece in plain[value] or plain[value] in piece
                    for rest in left
                    for piece in _PIECE.findall(rest)
                ):
                    other.add(value)
    return [value for value in found if value not in other]


def _places(
    result: HttpResult, links: str, body: str, is_json: bool
) -> Iterator[tuple[str, str, bool]]:
    """Each text of the answer: its field, itself, and whether that or one around it lets somebody in."""
    yield "", links, False
    for name, said in result.headers:
        if name.lower() != "link":
            yield "cursor" if name.lower() in heads.CURSORS else "", said.strip(), False
    yield from ids.texts(body) if is_json else [("", body, False)]


def _without_page_parts(text: str, value: str) -> Iterator[str]:
    """What is left of `text` without `value` where that has a page's name before it: `?after=VALUE`, `cursor="VALUE"`."""
    at = 0
    while (found := text.find(value, at)) >= 0:
        start = max(0, found - _LONGEST_NAME)
        name = _BEFORE.search(text, start, found)
        known = name and not (start and name.start() == start)  # else it may begin before that
        yield text[at : found if known and ids.begins_a_page(name[1], "") else found + len(value)]
        at = found + len(value)
    yield text[at:]
