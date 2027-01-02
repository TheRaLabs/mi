"""Which part of a next page's address is a cursor, and no credential (docs/sdlc/agent-answers/spec.md H7). Both look random, and
a site can call a text a credential in more ways than anybody can list. So mi doesn't look for those: a text that the site gives for
the next page is a cursor only if it, or a good part of it, stands nowhere else in the answer, however that is read. But for four
places: as an id, and in a page's address, both in JSON, with a page's name in `Link`, and as all of a cursor's own header."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator

from mi_bot import heads, ids
from mi_bot.escapes import readings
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
    tick: Callable[[], None],
) -> list[str]:
    """Those of `found` that are one. `links`: the `Link` headers. `body`: as it came, and whether mi read it as JSON. `read`:
    takes the escapes out of an address. `tick` may raise, at the end of a task's time."""
    found = [
        value for value in dict.fromkeys(found) if len(value) >= ids.SHORTEST
    ]  # no other is taken for a key
    if (
        not found
        or len(found) > MOST
        or sum(len(said) for _, said in result.headers) > MOST_HEADERS
    ):
        return []
    return [value for value in found
            if not any(_has(text, read(value)) for text in _elsewhere(read(value), result, links, body, is_json, read, tick))]  # fmt: skip


def _has(text: str, value: str) -> bool:
    """Whether `value` or a part of it is there, in any way in which the text can be read."""
    return any(
        value in way or any(piece in value for piece in _PIECE.findall(way))
        for way in (text, *(reading.text for reading in readings(text)))
    )


def _elsewhere(
    value: str,
    result: HttpResult,
    links: str,
    body: str,
    is_json: bool,
    read: Callable[[str], str],
    tick: Callable[[], None],
) -> Iterator[str]:
    """Each text of the answer, without the places where a cursor may stand."""
    yield from _without_page_parts(read(links), value)
    for name, said in result.headers:
        if name.lower() != "link" and not (
            name.lower() in heads.CURSORS and read(said.strip()) == value
        ):
            yield said
    if not is_json:
        yield body
        return
    for field, text, closed in ids.texts(body):
        tick()
        if closed or not (ids.is_id(field, text) and read(text) == value):
            yield from (
                _without_page_parts(read(text), value)
                if ids.is_address(text) and not closed
                else (text,)
            )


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
