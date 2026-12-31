"""What `call_api` returns of a JSON answer (docs/sdlc/readable-answers/plan.md L): only the fields an
agent names, and no more than fits, as JSON still. It works on an answer that was scrubbed already:
half a value would match nothing."""

from __future__ import annotations

import json
from typing import Any

MAX_FIELDS, MAX_FIELD = 30, 200
_TEXTS = (4000, 1000, 250)  # how long each text may be, where fewer items don't help


def pick(data: Any, fields: list[str]) -> tuple[Any, list[int]]:
    """`data` with only `fields`, each a path such as `user.login`, taken in every item where there is a
    list on the way. And which of the paths lead nowhere, counted from 1. By number: an agent that saw its
    own words again, scrubbed, could test guesses at a short key with them."""
    tree: dict[str, dict] = {}
    for field in fields:
        at = tree
        for name in field.split("."):
            at = at.setdefault(name, {})
    missing = [n for n, field in enumerate(fields, 1) if not _has(data, field.split("."))]
    # one that is asked for whole stays whole, beside a path into it: the shortest come last
    for field in sorted(fields, key=lambda field: -field.count(".")):
        at = tree
        *way, last = field.split(".")
        for name in way:
            at = at[name]
        at[last] = {}
    return _picked(data, tree), missing


def _picked(data: Any, tree: dict[str, dict]) -> Any:
    if not tree:
        return data
    if isinstance(data, list):
        return [_picked(item, tree) for item in data]
    if isinstance(data, dict):
        return {name: _picked(data[name], rest) for name, rest in tree.items() if name in data}
    return data  # `user.login` where the user is null


def _has(data: Any, way: list[str]) -> bool:
    if not way:
        return True
    if isinstance(data, list):
        return not data or any(_has(item, way) for item in data)  # an empty one doesn't lack it
    return isinstance(data, dict) and way[0] in data and _has(data[way[0]], way[1:])


def names(data: Any) -> list[str]:
    """What an agent could have asked for: the paths to the names in the first item of the answer's
    longest list, or in the answer itself."""
    way = _longest(data) or []
    item = _at(data, way)
    while isinstance(item, list) and item:
        item = item[0]
    if not isinstance(item, dict):
        return []
    return [".".join([*way, name]) for name in item if len(name) <= 60 and len(way) < 3][:30]


def _size(data: Any) -> int:
    return len(json.dumps(data, ensure_ascii=False, default=str))


def fit(data: Any, most: int) -> tuple[Any, dict[str, Any] | None]:
    """`data` in at most `most` characters, and what was left out: whole items from the end of its
    longest list, or else the ends of its texts. (None, None) where neither is enough."""
    if _size(data) <= most:
        return data, None
    if not isinstance(data, dict | list):
        return None, None
    for each in (0, *_TEXTS):
        shorter = _short(data, each) if each else data
        note = {"texts_cut_at": each} if each else {}
        if each and _size(shorter) <= most:
            return shorter, note
        if fewer := _fewer(shorter, most):
            return fewer[0], fewer[1] | note
    if isinstance(data, dict) and (first := _first(data, most)):
        return first, {"list": "", "shown": len(first), "of": len(data)}
    return None, None


def _first(data: dict, most: int) -> dict:
    """As many of its names, with what they hold, as fit."""
    first, left = {}, most
    for name, value in data.items():
        left -= _size({name: value})  # with two brackets, for the comma and the space
        if left < 0:
            break
        first[name] = value
    return first


def _fewer(data: Any, most: int) -> tuple[Any, dict[str, Any]] | None:
    way = [] if isinstance(data, list) else _longest(data)
    if way is None:
        return None
    items = _at(data, way)
    sizes = [_size(item) + 2 for item in items]
    left = most - (_size(data) - sum(sizes)) - 2
    shown = 0
    while shown < len(items) and sizes[shown] <= left:
        left -= sizes[shown]
        shown += 1
    if not shown:
        return None
    return _with(data, way, items[:shown]), {
        "list": ".".join(way), "shown": shown, "of": len(items)}  # fmt: skip


def _longest(data: Any) -> list[str] | None:
    """The way to the longest list in an object, at most three names down."""
    found: list[tuple[int, list[str]]] = []

    def look(at: Any, way: list[str]) -> None:
        for name, value in at.items():
            if isinstance(value, list) and value:
                found.append((_size(value), [*way, name]))
            elif isinstance(value, dict) and len(way) < 2:
                look(value, [*way, name])

    if isinstance(data, dict):
        look(data, [])
    return max(found, key=lambda one: one[0])[1] if found else None


def _at(data: Any, way: list[str]) -> Any:
    for name in way:
        data = data[name]
    return data


def _with(data: Any, way: list[str], items: list) -> Any:
    return {**data, way[0]: _with(data[way[0]], way[1:], items)} if way else items


def _short(data: Any, most: int) -> Any:
    if isinstance(data, str):
        return data if len(data) <= most else f"{data[:most]}... (cut: {len(data):,} characters)"
    if isinstance(data, dict):
        return {name: _short(value, most) for name, value in data.items()}
    return [_short(item, most) for item in data] if isinstance(data, list) else data
