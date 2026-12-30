"""Text as whoever reads it next would have it, with its escapes read (scrub.py looks for values in it).

A site or a program writes some letters of a value another way: `%26`, `\\u0026`, `\\/`, `&amp;`, `''`
inside quotes. Which ones is up to the writer, and one writer's text can be inside another's (JSON in
a JSON string, HTML in JSON). So no list of forms has them all. The text is read here instead, all
the ways at once and up to `TIMES` times over, and each letter keeps the place it came from.
"""

from __future__ import annotations

import functools
import html
import re
from bisect import bisect_right
from collections.abc import Iterator

TIMES = 5  # HTML in JSON in a JSON string in a URL is four

# Each alternative begins with a letter of its own, so text with none of them is passed over fast.
# Bytes beyond ASCII come in runs, since one letter takes several
_URL = r"%[0-7][0-9A-Fa-f]|%[89A-Fa-f][0-9A-Fa-f](?:%[89A-Fa-f][0-9A-Fa-f])*|%u[0-9A-Fa-f]{4}"
_BACKSLASH = (
    r"\\u[dD][89abAB][0-9A-Fa-f]{2}\\u[dD][c-fC-F][0-9A-Fa-f]{2}|\\u[0-9A-Fa-f]{4}"  # JSON
    r"|\\u\{[0-9A-Fa-f]{1,8}\}|\\U[0-9A-Fa-f]{8}"  # JavaScript, Rust, Python, Go
    r"|\\x[0-9A-Fa-f]{2}(?:\\x[89A-Fa-f][0-9A-Fa-f])*|\\[0-3][0-7]{2}(?:\\[23][0-7]{2})*"  # C
    r"|\\[nrtbfvae]|\\[ -/:-@\[-`{-~]"  # and a sign after a backslash: \/ \" \\ \& \_
)
_ENTITY = (  # XML's five are read without their semicolon too, as a browser does
    r"&#[0-9]{1,24};?|&#[xX][0-9A-Fa-f]{1,24};?|&[A-Za-z][A-Za-z0-9]{1,31};|&(?:amp|lt|gt|quot|AMP|LT|GT|QUOT)"
)
_QUOTE = r"""'\\''|'"'"'|''|"\""""  # a quote inside quotes: a shell's, SQL's, YAML's, CSV's
# What nobody sees: where a long word may be broken, and the empty byte beside each letter of UTF-16
# that was read as UTF-8
_NOTHING = r"\0\0*|\xad|\u200b|\u200c|\u200d|\u2060|\ufeff|<[wW][bB][rR] ?/?>"


def _pattern(*ways: str) -> re.Pattern[str]:
    return re.compile(f"({'|'.join(ways)})")


_ALL = _pattern(_URL, _BACKSLASH, _ENTITY, _QUOTE, _NOTHING)
_EACH = [_pattern(way) for way in (_URL, _BACKSLASH, _ENTITY)]
# An e-mail's. Never with the others: `a=BC` is ordinary text in a URL
_PRINTABLE = _pattern(r"=[0-9A-Fa-f]{2}(?:=[89A-Fa-f][0-9A-Fa-f])*|=\r?\n")
# At the end of a text that was cut: half an escape, or half of a letter that takes two
_HALF = re.compile(
    r"[\ud800-\udfff]*(?:%(?:[0-9A-Fa-f]|u[0-9A-Fa-f]{0,3})?|=[0-9A-Fa-f]?"
    r"|\\(?:u[0-9A-Fa-f]{0,3}|u\{[0-9A-Fa-f]{0,8}|U[0-9A-Fa-f]{0,7}|x[0-9A-Fa-f]?|[0-3][0-7]?)?"
    r"""|&(?:\#[xX]?[0-9A-Fa-f]{0,24}|[A-Za-z][A-Za-z0-9]{0,31})?|'(?:\\'?|"(?:'"?)?)?|")?\Z"""
)
_LONGEST_HALF = 40


def _is_half(end: str) -> bool:
    return len(end) <= _LONGEST_HALF and _HALF.fullmatch(end) is not None


_NAMED = dict(zip("nrtbfvae", "\n\r\t\b\f\v\a\x1b", strict=True))


class Reading:
    """`text`, and where in the first text each letter of it begins."""

    def __init__(self, text: str, new=(), old=(), before: Reading | None = None):
        self.text = text
        # where a letter that was an escape begins, and what follows it: here, and in `before`
        self._new, self._old, self._before = new, old, before

    def at(self, place: int) -> int:
        n = bisect_right(self._new, place) - 1
        place += self._old[n] - self._new[n] if n >= 0 else 0
        return self._before.at(place) if self._before else place

    def whole_letters(self) -> Reading:
        """This one without the half of an escape that it ends in."""
        end = self.text[-_LONGEST_HALF:]
        text = self.text[: len(self.text) - len(end)] + _HALF.sub("", end)
        return Reading(text, self._new, self._old, self._before)


def readings(text: str, cut: bool = False) -> Iterator[Reading]:
    """`text` with its escapes read: all ways at once, then what that gives read again. And each time
    each way alone, since a letter that only looks like an escape to one of them (the backslash that a
    password ends in) hides what comes after it. `cut`: the text was cut off anywhere, so what it ends
    in may be half an escape. Each round leaves that out: `&#9` is a letter too, or half of `&#92;`."""
    first = Reading(text)
    yield from _rounds(first, cut)
    first = first.whole_letters() if cut else first
    if mail := _read(first.text, _PRINTABLE, first):  # and what is in an e-mail
        yield mail
        yield from _rounds(mail, cut)


def _rounds(reading: Reading, cut: bool) -> Iterator[Reading]:
    for _ in range(TIMES):
        reading = reading.whole_letters() if cut else reading
        ways = [way for way in _EACH if way.search(reading.text)]
        yield from (_read(reading.text, way, reading) for way in ways if len(ways) > 1)
        again = _read(reading.text, _ALL, reading)
        if again is None or again.text == reading.text:  # `&nothing;` stays what it is
            return
        yield (reading := again)
        if mail := _read(reading.text, _PRINTABLE, reading):
            yield mail


def _read(text: str, escapes: re.Pattern[str], before: Reading | None = None) -> Reading | None:
    """One round, or None if there is nothing to read."""
    parts = escapes.split(text)  # what is between them, and each of them, in turn
    if len(parts) == 1:
        return None
    out, new, old = [parts[0]], [], []
    here = there = len(parts[0])
    for n in range(1, len(parts), 2):
        escape, plain = parts[n], parts[n + 1]
        ends, last = there + len(escape), n + 2 == len(parts) and _is_half(plain)
        said = _said if len(escape) <= 8 else _said.__wrapped__  # what is kept is no value
        for letter, width in said(escape, last):
            out.append(letter)
            new.append(here)
            old.append(there)
            here += len(letter)
            there += width
        new.append(here)
        old.append(ends)
        out.append(plain)
        here += len(plain)
        there = ends + len(plain)
    return Reading("".join(out), new, old, before)


@functools.lru_cache(1024)
def _said(escape: str, last: bool) -> tuple[tuple[str, int], ...]:
    """The letters that an escape stands for, each with how much of the escape is its own. `last`: the
    text ends here, perhaps in the middle of a letter."""
    first, second = escape[0], escape[1:2]
    if first in "'\"":
        return ((first, len(escape)),)
    if first not in "%\\&=" or (first == "=" and second in "\r\n"):
        return (("", len(escape)),)
    if first == "&":
        return _entity(escape)
    if second in ("u", "U"):
        code = escape[2:].strip("{}")
        if "\\" in code:  # two halves of one letter
            high, low = int(code[:4], 16), int(code[6:], 16)
            return ((chr(0x10000 + (high - 0xD800) * 1024 + low - 0xDC00), len(escape)),)
        number = int(code, 16)
        return ((chr(number) if number <= 0x10FFFF else "\ufffd", len(escape)),)
    if first == "\\" and second != "x" and not second.isdigit():
        return ((_NAMED.get(second, second), len(escape)),)
    if first == "\\" and second != "x":
        unit, data = 4, bytes(int(code, 8) for code in escape.split("\\")[1:])
    else:
        unit = 4 if first == "\\" else 3
        data = bytes.fromhex(re.sub(r"\\x|[%=]", "", escape))
    try:
        letters = data.decode("utf-8", "surrogateescape" if last else "strict")
    except UnicodeDecodeError:  # an older page's
        return tuple((letter, unit) for letter in data.decode("latin-1"))
    return tuple((c, unit * len(c.encode("utf-8", "surrogateescape"))) for c in letters)


def _entity(escape: str) -> tuple[tuple[str, int], ...]:
    said = html.unescape(escape)
    rest = said[1:]  # `&notit;` is a sign and then `it;`
    if said == escape or not escape.endswith(rest):  # no name of anything, or of two letters
        return tuple((letter, 1) for letter in escape)
    if not said:  # a number that is no letter's
        return (("", len(escape)),)
    return ((said[0], len(escape) - len(rest)), *((letter, 1) for letter in rest))
