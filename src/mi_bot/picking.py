"""What `call_api` returns of a JSON answer (docs/sdlc/readable-answers/plan.md L): only the fields an
agent names, and no more than fits, as JSON still. It works on an answer that was scrubbed already:
half a value would match nothing."""

from __future__ import annotations

import json
from collections.abc import Collection
from typing import Any

MAX_FIELDS, MAX_FIELD = 30, 200
CUT = "... (cut)"


def pick(data: Any, fields: list[str]) -> tuple[Any, list[int]]:
    """`data` with only `fields`, each a path such as `user.login`, taken in every item where there is a
    list on the way. And which of the paths lead nowhere, counted from 1. By number: an agent that saw its
    own words again, scrubbed, could test guesses at a short key with them."""
    ways = [field.split(".") for field in fields]
    return _picked(data, ways), [n for n, way in enumerate(ways, 1) if not _has(data, way)]


def _after(name: str, way: list[str]) -> list[str] | None:
    """What is left of the way behind `name`, which may have dots of its own (@odata.nextLink)."""
    steps = name.split(".") if "." in name else [name]
    return way[len(steps) :] if way[: len(steps)] == steps else None


def _picked(data: Any, ways: list[list[str]]) -> Any:
    if not all(ways):  # one of them ends here: all of it
        return data
    if isinstance(data, list):
        return [_picked(item, ways) for item in data]
    if not isinstance(data, dict):
        return data  # `user.login` where the user is null
    out = {}
    for name, value in data.items():
        if rest := [left for way in ways if (left := _after(name, way)) is not None]:
            out[name] = _picked(value, rest)
    return out


def _has(data: Any, way: list[str]) -> bool:
    if not way:
        return True
    if isinstance(data, list):
        return not data or any(_has(item, way) for item in data)  # an empty one doesn't lack it
    return isinstance(data, dict) and any(
        (left := _after(name, way)) is not None and _has(value, left)
        for name, value in data.items()
    )


def names(data: Any) -> list[str]:
    """What an agent could have asked for: the first paths in the answer, those nearest to its top first."""
    found, look = [], [("", data)]
    while look and len(found) < MAX_FIELDS:
        way, at = look.pop(0)
        while isinstance(at, list) and at:
            at = at[0]
        for name, value in at.items() if isinstance(at, dict) else ():
            path = f"{way}.{name}" if way else name
            if len(path) <= 60:
                found.append(path)
                look.append((path, value))
    return found[:MAX_FIELDS]


def fit(data: Any, most: int) -> tuple[Any, list[dict[str, Any]]]:
    """`data` in at most `most` characters of JSON, and where something was left out: whole items from the
    end of a list or an object, or the end of a text. (None, []) where that isn't enough."""
    cuts: list[dict[str, Any]] = []
    try:
        fitted = _cut(data, most, "", cuts, _Sizes())
        return (fitted, cuts) if _written(fitted) <= most else (None, [])
    except RecursionError:
        return None, []


def _written(data: Any) -> int:
    return len(json.dumps(data, ensure_ascii=False, default=str))


class _Sizes:
    """How long a thing is as JSON. Lists and objects are measured once: an answer can be nested deep, and is
    looked at again on each level. (They are known by their `id`, and all of them live as long as the answer.)"""

    def __init__(self):
        self._known: dict[int, int] = {}

    def of(self, data: Any) -> int:
        if not isinstance(data, list | dict) or not data:
            return _written(data)
        if id(data) not in self._known:
            self._known[id(data)] = sum(self.each(data).values())
        return self._known[id(data)]

    def each(self, data: list | dict) -> dict[Any, int]:
        """What each item takes, with the comma and the space behind it. The last one has none, and its two
        stand for the brackets."""
        if isinstance(data, list):
            return {n: self.of(item) + 2 for n, item in enumerate(data)}
        return {name: _written(name) + self.of(value) + 4 for name, value in data.items()}


def _cut(data: Any, most: int, at: str, cuts: list[dict[str, Any]], sizes: _Sizes) -> Any:
    if not isinstance(data, str | list | dict) or not data or sizes.of(data) <= most:
        return data
    if isinstance(data, str):
        text = data[: max(0, most - len(CUT) - 2)]
        while text and _written(text + CUT) > most:  # a quote and a line's end take two each
            text = text[: len(text) * 9 // 10]
        cuts.append({"at": at, "shown": len(text), "of": len(data), "text": True})
        return text + CUT
    each = sizes.each(data)
    longest = max(each, key=each.__getitem__)
    rest = sum(each.values()) - each[longest]
    if (
        isinstance(data, list) or most - rest < most // 4
    ):  # not one of them is long, but all of them together
        whole = _first(each.values(), most)
        if whole or len(data) > 1:
            cuts.append({"at": at, "shown": max(whole, 1), "of": len(data)})
        if whole:
            return data[:whole] if isinstance(data, list) else dict(list(data.items())[:whole])
        longest, rest = next(iter(each)), 0  # not even the first: as much of it as fits
        data = data[:1] if isinstance(data, list) else {longest: data[longest]}
    room = most - rest - (each[longest] - sizes.of(data[longest]))
    way = at if isinstance(data, list) else f"{at}.{longest}" if at else longest
    inside = _cut(data[longest], room, way, cuts, sizes)
    return [inside] if isinstance(data, list) else {**data, longest: inside}


def _first(sizes: Collection[int], most: int) -> int:
    """How many of them, from the first on, fit."""
    for n, size in enumerate(sizes):
        most -= size
        if most < 0:
            return n
    return len(sizes)
