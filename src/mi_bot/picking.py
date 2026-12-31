"""What `call_api` returns of a JSON answer (docs/sdlc/readable-answers/plan.md L): only the fields an
agent names, and no more than fits, as JSON still. It works on an answer that was scrubbed already:
half a value would match nothing."""

from __future__ import annotations

import json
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
        fitted = _cut(data, most, "", cuts)
        return (fitted, cuts) if _size(fitted) <= most else (None, [])
    except RecursionError:
        return None, []


def _size(data: Any) -> int:
    return len(json.dumps(data, ensure_ascii=False, default=str))


def _cut(data: Any, most: int, at: str, cuts: list[dict[str, Any]]) -> Any:
    if _size(data) <= most:
        return data
    if isinstance(data, str):
        text = data[: max(0, most - len(CUT) - 2)]
        while text and _size(text + CUT) > most:  # a quote and a line's end take two each
            text = text[: len(text) * 9 // 10]
        cuts.append({"at": at, "shown": len(text), "of": len(data), "text": True})
        return text + CUT
    if isinstance(data, list):
        whole = _first([_size(item) + 2 for item in data], most - 2)
        if whole or len(data) > 1:
            cuts.append({"at": at, "shown": max(whole, 1), "of": len(data)})
        return data[:whole] or [_cut(data[0], most - 2, at, cuts)]
    if not isinstance(data, dict):
        return data
    sizes = {
        name: _size({name: value}) for name, value in data.items()
    }  # its brackets are a comma and a space
    longest = max(sizes, key=sizes.__getitem__)
    left = most - (sum(sizes.values()) - sizes[longest])
    if left < most // 4:  # it isn't one of them that is long, but all of them together
        whole = _first(list(sizes.values()), most)
        cuts.append({"at": at, "shown": max(whole, 1), "of": len(data)})
        kept = dict(list(data.items())[: max(whole, 1)])
        if whole:
            return kept
        data, longest, left = kept, next(iter(kept)), most
    room = left - (sizes[longest] - _size(data[longest]))
    inside = _cut(data[longest], room, f"{at}.{longest}" if at else longest, cuts)
    return {name: inside if name == longest else value for name, value in data.items()}


def _first(sizes: list[int], most: int) -> int:
    """How many of them, from the first on, fit."""
    for n, size in enumerate(sizes):
        most -= size
        if most < 0:
            return n
    return len(sizes)
