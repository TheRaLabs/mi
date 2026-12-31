"""What the styles of a mail say about being seen (docs/sdlc/mail/spec.md E6): colours, sizes, places, and
which rule holds for which element. mailpage.py asks, for each element of a page.

A setting is read once, into a number or a colour, and only those that matter here are kept, so a style
sheet can't grow in memory. Three things hold everywhere, since a sender may look for the place where mi
reads a style in another way than a browser, to show an agent what nobody sees:

- CSS is taken apart as a browser does it (`plain`, `_until`): strings, addresses, comments, brackets.
- A value that no browser takes changes nothing: the one before it holds.
- **What mi isn't sure of can only hide a text, and never show one:** a value from elsewhere (`var()`), a sum,
  a selector or a condition that it doesn't know (`Rule.maybe`).
"""

from __future__ import annotations

import colorsys
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

RULES = 5_000  # selectors of one page. Mails have some hundred
VALUE = 200  # characters of a selector, and of a name in it
LONG = 1_000  # of a setting's value, without what is in strings and addresses
NESTED = 8  # blocks inside each other


class TooMuch(Exception):
    """More than mi reads of one page. What it hasn't understood may be hidden, so nothing more is shown."""


# ----------------------------------------------------------------------- what CSS is made of

BLANKS = " \t\n\r\f"  # HTML and CSS know no others. To Python, U+2003 is one too
_LOWER = {n: n + 32 for n in range(ord("A"), ord("Z") + 1)}
# A sign in a string or in an address, or written with a \\, is only a letter. It is moved to where nothing
# below takes it for a part of CSS; and _GAP is where a comment stood, which ends a word
_MOVED, _GAP = 0xF700, "\uf7ff"
_ASIDE = {n: _MOVED + n for n in range(128) if not (chr(n).isalnum() or chr(n) in "-_")}
_BACK = {_MOVED + n: n for n in range(128)}
_PRIVATE = re.compile("[\uf700-\uf7ff]")
_MARK = re.compile(r"/\*|[\"'\\(]")
_STRING = {q: re.compile(rf"(?:[^{q}\\\n\r\f]|\\(?:\r\n|.))*+", re.S) for q in "\"'"}
_ADDRESS = re.compile(r"[ \t\n\r\f]*+(?![\"'])((?:[^)\\]|\\.)*+)\)?", re.S)
_ESCAPE = re.compile(r"\\(?:([0-9a-fA-F]{1,6})(?:\r\n|[ \t\n\r\f])?|(\r\n|.)|)", re.S)


def lower(text: str) -> str:
    """Only A to Z, as browsers do it. For Python the sign for Kelvin is a k, too."""
    return text.translate(_LOWER)


def _written(said: re.Match[str]) -> str:
    """The letter that stands for itself with a \\ before it, or whose number does."""
    if said[1]:
        code = int(said[1], 16)
        known = 0 < code < 0xD800 or 0xDFFF < code < 0x110000
        letter = chr(code) if known else "\ufffd"
    else:
        letter = said[2] or "\\"
    return "\ufffd" if _PRIVATE.match(letter) else letter


def _in_string(text: str) -> str:
    if "\\" in text:
        text = _ESCAPE.sub(
            lambda said: "" if said[2] in ("\n", "\r\n", "\r", "\f") else _written(said), text
        )
    return text.translate(_ASIDE)


def _alone(said: re.Match[str]) -> str:
    """An escape outside of strings. A digit written so begins no number, and mi doesn't follow that."""
    letter = _written(said)
    return chr(_MOVED + ord(letter)) if letter in "0123456789" else letter.translate(_ASIDE)


def plain(css: str) -> str:
    """CSS in which each sign is what it looks like."""
    if _PRIVATE.search(css):
        raise TooMuch
    out: list[str] = []
    at, tail = 0, ""
    while found := _MARK.search(css, at):
        mark, start = found[0], found.start()
        out.append(css[at:start])
        tail, at = (tail + css[max(at, start - 4) : start])[-4:], found.end()
        if mark == "/*":
            end = css.find("*/", at)
            at, said = (end + 2 if end >= 0 else len(css)), _GAP
        elif mark == "\\":
            one = _ESCAPE.match(css, start)
            at, said = one.end(), _alone(one)
        elif mark == "(":
            address = _ADDRESS.match(css, at) if _is_url(tail) else None
            said = f"({_in_string(address[1])})" if address else "("
            if address and re.search(rf"[{BLANKS}\"'(]", address[1].strip(BLANKS)):
                said += chr(_MOVED)  # no browser takes that for an address
            at = address.end() if address else at
        else:
            one = _STRING[mark].match(css, at)
            at, said = one.end(), mark + _in_string(one[0])
            if css.startswith(mark, at) or at >= len(css):
                at, said = at + 1, said + mark
            else:  # it never ends, so what it is in means nothing
                said += mark + chr(_MOVED)
        out.append(said)
        tail = (tail + said[-4:])[-4:]
    return "".join([*out, css[at:]])


def _is_url(tail: str) -> bool:
    before = tail[-4:-3]
    return tail[-3:].lower() == "url" and not (
        before.isalnum() or before in ("-", "_") or before > "\x7f"
    )


_BRACKETS = re.compile(r"[()\[\]{};,]")
_CLOSED = {"(": ")", "[": "]", "{": "}"}


def _until(css: str, at: int, ends: str) -> int:
    """Where the first of `ends` stands that is in no brackets, or the end of it all."""
    inside: list[str] = []
    for mark in _BRACKETS.finditer(css, at):
        sign = mark[0]
        if not inside and sign in ends:
            return mark.start()
        if sign in _CLOSED:
            inside.append(_CLOSED[sign])
        elif inside and sign == inside[-1]:
            inside.pop()
    return len(css)


def _split(css: str, sign: str) -> Iterator[str]:
    at = 0
    while at <= len(css):
        end = _until(css, at, sign)
        yield css[at:end]
        at = end + 1


# ------------------------------------------------------------------------ colours and lengths

Color = tuple[int, int, int]
CLEAR: Color = (-1, -1, -1)
STRANGE: Color = (-2, -2, -2)  # paper in a colour that mi can't read
SAME = "same"  # as around it
OWN = "own"  # the paint of letters in their own colour


class As(Enum):
    """What stands in place of a value, and is worked out where the element is known."""

    PARENT = 1  # as its parent has it
    USUAL = 2  # as if nobody had said anything
    LAYER = 3  # for a style: as the sheets say. For a sheet: USUAL


WHITE, BLACK, LINK = (255, 255, 255), (0, 0, 0), (0, 0, 238)
FREE = 1000.0  # as large as what is in it
ALL, BREAKS = "all", "breaks"  # of a text's spaces and lines, what is kept: "" for none of it

# The names of CSS. One that isn't here is no colour, and then the setting before it holds
_NAMES = dict(
    pair.split("=") for pair in
    "aliceblue=f0f8ff antiquewhite=faebd7 aqua=0ff aquamarine=7fffd4 azure=f0ffff beige=f5f5dc bisque=ffe4c4 black=000 "
    "blanchedalmond=ffebcd blue=00f blueviolet=8a2be2 brown=a52a2a burlywood=deb887 cadetblue=5f9ea0 chartreuse=7fff00 "
    "chocolate=d2691e coral=ff7f50 cornflowerblue=6495ed cornsilk=fff8dc crimson=dc143c cyan=0ff darkblue=00008b "
    "darkcyan=008b8b darkgoldenrod=b8860b darkgray=a9a9a9 darkgreen=006400 darkgrey=a9a9a9 darkkhaki=bdb76b "
    "darkmagenta=8b008b darkolivegreen=556b2f darkorange=ff8c00 darkorchid=9932cc darkred=8b0000 darksalmon=e9967a "
    "darkseagreen=8fbc8f darkslateblue=483d8b darkslategray=2f4f4f darkslategrey=2f4f4f darkturquoise=00ced1 "
    "darkviolet=9400d3 deeppink=ff1493 deepskyblue=00bfff dimgray=696969 dimgrey=696969 dodgerblue=1e90ff firebrick=b22222 "
    "floralwhite=fffaf0 forestgreen=228b22 fuchsia=f0f gainsboro=dcdcdc ghostwhite=f8f8ff gold=ffd700 goldenrod=daa520 "
    "gray=808080 green=008000 greenyellow=adff2f grey=808080 honeydew=f0fff0 hotpink=ff69b4 indianred=cd5c5c indigo=4b0082 "
    "ivory=fffff0 khaki=f0e68c lavender=e6e6fa lavenderblush=fff0f5 lawngreen=7cfc00 lemonchiffon=fffacd lightblue=add8e6 "
    "lightcoral=f08080 lightcyan=e0ffff lightgoldenrodyellow=fafad2 lightgray=d3d3d3 lightgreen=90ee90 lightgrey=d3d3d3 "
    "lightpink=ffb6c1 lightsalmon=ffa07a lightseagreen=20b2aa lightskyblue=87cefa lightslategray=778899 "
    "lightslategrey=778899 lightsteelblue=b0c4de lightyellow=ffffe0 lime=0f0 limegreen=32cd32 linen=faf0e6 magenta=f0f "
    "maroon=800000 mediumaquamarine=66cdaa mediumblue=0000cd mediumorchid=ba55d3 mediumpurple=9370db mediumseagreen=3cb371 "
    "mediumslateblue=7b68ee mediumspringgreen=00fa9a mediumturquoise=48d1cc mediumvioletred=c71585 midnightblue=191970 "
    "mintcream=f5fffa mistyrose=ffe4e1 moccasin=ffe4b5 navajowhite=ffdead navy=000080 oldlace=fdf5e6 olive=808000 "
    "olivedrab=6b8e23 orange=ffa500 orangered=ff4500 orchid=da70d6 palegoldenrod=eee8aa palegreen=98fb98 "
    "paleturquoise=afeeee palevioletred=db7093 papayawhip=ffefd5 peachpuff=ffdab9 peru=cd853f pink=ffc0cb plum=dda0dd "
    "powderblue=b0e0e6 purple=800080 rebeccapurple=663399 red=f00 rosybrown=bc8f8f royalblue=4169e1 saddlebrown=8b4513 "
    "salmon=fa8072 sandybrown=f4a460 seagreen=2e8b57 seashell=fff5ee sienna=a0522d silver=c0c0c0 skyblue=87ceeb "
    "slateblue=6a5acd slategray=708090 slategrey=708090 snow=fffafa springgreen=00ff7f steelblue=4682b4 tan=d2b48c "
    "teal=008080 thistle=d8bfd8 tomato=ff6347 turquoise=40e0d0 violet=ee82ee wheat=f5deb3 white=fff whitesmoke=f5f5f5 "
    "yellow=ff0 yellowgreen=9acd32 "
    # and those of the system that Outlook writes
    "windowtext=000 canvastext=000 window=fff canvas=fff".split()
)  # fmt: skip
# Other colours of the system: they are what the reader has set
_SYSTEM = frozenset(
    "accentcolor accentcolortext activeborder activecaption activetext appworkspace background buttonborder buttonface "
    "buttonhighlight buttonshadow buttontext captiontext field fieldtext graytext highlight highlighttext inactiveborder "
    "inactivecaption inactivecaptiontext infobackground infotext linktext mark marktext menu menutext scrollbar selecteditem "
    "selecteditemtext threeddarkshadow threedface threedhighlight threedlightshadow threedshadow visitedtext windowframe "
    "-webkit-link -webkit-activelink -webkit-text -moz-default-color -moz-default-background-color -internal-light-dark".split()
)  # fmt: skip
_HEX = re.compile(r"[0-9a-f]{3,8}")
_NUMBER = re.compile(
    r"([+-]?(?:[0-9]{1,30}(?:\.[0-9]{1,30})?|\.[0-9]{1,30})(?:e[+-]?[0-9]{1,2}(?![0-9]))?)(%|[a-z]{0,5})"
)
_PART = r"[ ]?([+-]?[0-9.]{1,12}%?)[ ]?"
_HUE = r"[ ]?([+-]?[0-9.]{1,12}(?:deg)?)[ ]?"
_FUNCTION = re.compile(
    rf"(rgb|hsl)a?\((?:{_HUE},{_PART},{_PART}(?:,{_PART})?|{_HUE}[ ]{_PART}[ ]{_PART}(?:/{_PART})?|{_PART},{_PART},{_PART}(?:,{_PART})?|{_PART}[ ]{_PART}[ ]{_PART}(?:/{_PART})?)\)"
)
_ATOM = re.compile(
    r" *(?:([+-]?(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)(?:e[+-]?[0-9]{1,2}(?![0-9]))?)(%|[a-z]{0,5})(?![\w.%])|((?:calc|min|max|clamp)?)\()"
)
_PLUS, _TIMES, _ENDS = re.compile(r" +([+-]) +"), re.compile(r" *([*/])"), re.compile(r" *([,)])")


def color_of(word: str) -> Color | str | None:
    """What one word of a value says; None if it is no colour."""
    if word == "currentcolor":
        return SAME
    if word == "transparent":
        return CLEAR
    digits = _NAMES.get(word) or (word[1:] if word[:1] == "#" and _HEX.fullmatch(word, 1) else "")
    if digits and len(digits) in (3, 4, 6, 8):
        if len(digits) < 6:
            digits = "".join(c * 2 for c in digits)
        if digits[6:] and int(digits[6:], 16) < 26:
            return CLEAR
        return int(digits[:2], 16), int(digits[2:4], 16), int(digits[4:6], 16)
    said = _FUNCTION.fullmatch(word)
    parts = [_NUMBER.fullmatch(part) for part in said.groups()[1:] if part] if said else []
    if len(parts) < 3 or not all(parts):
        return None
    numbers = [(float(part[1]), part[2]) for part in parts]
    if said[1] == "rgb" and numbers[0][1] == "deg":
        return None
    shares = [unit == "%" for _, unit in numbers[:3]]
    if shares not in ([[False] * 3, [True] * 3] if said[1] == "rgb" else [[False, True, True]]):
        return None
    if len(numbers) > 3 and numbers[3][0] < (10 if numbers[3][1] == "%" else 0.1):
        return CLEAR
    if said[1] == "rgb":
        of = [n * 2.55 if unit == "%" else n for n, unit in numbers[:3]]
    else:
        full, light = (max(0.0, min(100.0, n)) / 100 for n, _ in numbers[1:3])
        of = [255 * x for x in colorsys.hls_to_rgb(numbers[0][0] / 360 % 1, light, full)]
    red, green, blue = (round(max(0.0, min(255.0, x))) for x in of)
    return red, green, blue


def legacy_color(value: str) -> Color | None:
    """A colour in an attribute, where any text is one (HTML, "parsing a legacy color value")."""
    word = lower(value.strip(BLANKS))
    if not word or word == "transparent":
        return None
    if isinstance(named := color_of(word), tuple) and word[0] != "#" and "(" not in word:
        return named
    if re.fullmatch(r"#[0-9a-f]{3}", word):
        return color_of(word)
    word = (
        "".join(c if c in "0123456789abcdef" else "0" for c in word[:128].removeprefix("#")) or "0"
    )
    word += "0" * (-len(word) % 3)
    long = len(word) // 3
    parts = [word[n * long : (n + 1) * long][-8:] for n in range(3)]
    while len(parts[0]) > 2 and all(part[0] == "0" for part in parts):
        parts = [part[1:] for part in parts]
    red, green, blue = (int(part[:2], 16) for part in parts)
    return red, green, blue


_PIXELS = {"": 1, "px": 1, "pt": 4 / 3, "pc": 16, "in": 96, "cm": 37.8, "mm": 3.78, "q": 0.945, "rem": 16,
           "vw": 10, "vh": 8, "vmin": 8, "vmax": 10, "em": 16, "ex": 8, "ch": 8, "%": 8}  # fmt: skip
_SIZES = {"xx-small": 9, "x-small": 10, "small": 13, "medium": 16, "large": 18, "x-large": 24, "xx-large": 32,
          "xxx-large": 48}  # fmt: skip


def _number(word: str) -> tuple[float, str] | None:
    said = _NUMBER.fullmatch(word)
    return (float(said[1]), said[2]) if said and said[2] in _PIXELS else None


def _length(word: str, hides: Callable[[float], bool]) -> tuple[float, str] | None:
    """A number with its unit. One without a unit is no length but for 0, or it is one, in an old page. So it
    counts only where it `hides`."""
    said = _number(word)
    return said if said and (said[1] or not said[0] or hides(said[0])) else None


@dataclass(frozen=True)
class _Sum:
    """What `calc()` and its like give."""

    value: float  # in pixels, near enough, or a plain number
    length: bool
    loose: bool = False  # it depends on what is around it, or on the screen


def _sum_of(word: str) -> _Sum | None:
    """Of calc(), min(), max() and clamp(). None if mi isn't sure that a browser takes it so."""
    at = 0

    def next_(mark: re.Pattern[str]) -> re.Match[str] | None:
        nonlocal at
        found = mark.match(word, at)
        at = found.end() if found else at
        return found

    def atom(deep: int) -> _Sum:
        said = next_(_ATOM)
        if said is None or deep > NESTED:
            raise ValueError
        if said[1]:
            unit = said[2]
            if unit and unit not in _PIXELS:
                raise ValueError
            return _Sum(float(said[1]) * _PIXELS[unit], bool(unit), unit == "%" or unit[:1] == "v")
        name, parts = said[3] or "calc", [total(deep + 1)]
        while (mark := next_(_ENDS)) and mark[1] == ",":
            parts.append(total(deep + 1))
        if mark is None or len(parts) != {"calc": 1, "clamp": 3}.get(name, len(parts)):
            raise ValueError
        if len({part.length for part in parts}) > 1:
            raise ValueError
        values = [part.value for part in parts]
        if name == "clamp":
            value = max(values[0], min(values[1], values[2]))
        else:
            value = max(values) if name == "max" else min(values)
        return _Sum(value, parts[0].length, any(part.loose for part in parts))

    def product(deep: int) -> _Sum:
        one = atom(deep)
        while sign := next_(_TIMES):
            other = atom(deep)
            if (
                other.length
                and (one.length or sign[1] == "/")
                or sign[1] == "/"
                and not other.value
            ):
                raise ValueError
            value = one.value * other.value if sign[1] == "*" else one.value / other.value
            one = _Sum(value, one.length or other.length, one.loose or other.loose)
        return one

    def total(deep: int) -> _Sum:
        one = product(deep)
        while sign := next_(_PLUS):
            other = product(deep)
            if one.length != other.length:
                raise ValueError
            value = one.value + other.value if sign[1] == "+" else one.value - other.value
            one = _Sum(value, one.length, one.loose or other.loose)
        return one

    try:
        done = atom(0)
    except (ValueError, OverflowError):
        return None
    return done if at == len(word) else None


def _far(word: str, auto: bool = False) -> float | None:
    """How far something is moved, in pixels, near enough. Of a sum that depends on the screen, as far back as
    any number in it; and of one that mi isn't sure of, off the page."""
    if "(" in word:
        said = _sum_of(word)
        if said is None or not said.length:
            return -FREE
        if not said.loose:
            return said.value
        return min(-abs(float(n)) * _PIXELS.get(unit, 1) for n, unit in _NUMBER.findall(word))
    one = _length(word, lambda n: n < -400)
    return one[0] * _PIXELS[one[1]] if one else 0.0 if auto and word == "auto" else None


def room_of(word: str, usual: str = "auto", old: bool = False) -> float | None:
    """How large a box is made. A share of what is around it is taken for enough, and a sum that mi isn't sure
    of for nothing. `usual`: the word for no limit. `old`: in an attribute, where a number is a length."""
    if word == usual or word in ("max-content", "min-content", "fit-content"):
        return FREE
    if "(" in word:
        said = _sum_of(word)
        if said is None or not said.length:
            return 0.0
        return (
            max(0.0, min(FREE, said.value))
            if not said.loose
            else FREE
            if said.value >= 100
            else 0.0
        )
    one = _length(word, lambda n: old or n < 4)
    if one is None or one[0] < 0:
        return None
    return (FREE if one[0] >= 1 else 0.0) if one[1] == "%" else min(FREE, one[0] * _PIXELS[one[1]])


def _size(word: str) -> tuple[str, float] | None:
    """A size of letters: ("is", pixels), or ("times", of the size around it)."""
    if word in _SIZES:
        return "is", _SIZES[word]
    if word in ("smaller", "larger"):
        return "times", 0.83 if word == "smaller" else 1.2
    if (
        "(" in word
    ):  # with a share or an em, it goes by what is around it, which mi doesn't follow here
        said = _sum_of(word) if not re.search(r"%|[0-9.]e[mx]", word) else None
        return "is", max(0.0, said.value) if said and said.length else 0.0
    one = _length(word, lambda n: n < 3)
    if one is None or one[0] < 0:
        return None
    of = {"em": 1, "%": 0.01, "ex": 0.5, "ch": 0.5}.get(one[1])
    return ("times", one[0] * of) if of else ("is", one[0] * _PIXELS[one[1]])


def _share(word: str) -> float | None:
    if "(" in word:
        return 0.0
    said = _NUMBER.fullmatch(word)
    return (
        float(said[1]) * (0.01 if said[2] == "%" else 1) if said and said[2] in ("", "%") else None
    )


# --------------------------------------------------------------------------- what settings mean

Meaning = dict[str, Any] | None
Reader = Callable[[list[str]], Meaning]
_DISPLAYS = frozenset({
    "none", "block", "inline", "inline-block", "flex", "inline-flex", "grid", "inline-grid", "table", "inline-table",
    "table-row", "table-cell", "table-column", "table-caption", "table-row-group", "table-header-group",
    "table-footer-group", "table-column-group", "list-item", "contents", "flow-root", "ruby",
    "-webkit-box", "-webkit-flex", "-webkit-inline-box",
})  # fmt: skip
_POSITIONS = frozenset({"static", "relative", "absolute", "fixed", "sticky", "-webkit-sticky"})
CUTS = frozenset({"hidden", "clip", "scroll", "auto", "overlay"})
SIDES = ("left", "right", "top", "bottom")
MARGINS = ("margin-left", "margin-right", "margin-top")
_BOXES = ("height", "max-height", "width", "max-width")
_PADS = ("padding-top", "padding-left", "padding-bottom", "padding-right")
_FARS = frozenset({*SIDES, *MARGINS, *_PADS, "margin-bottom"})
_EACH = {"margin": ("margin-top", "margin-right", "margin-bottom", "margin-left"), "padding": ("padding-top", "padding-right", "padding-bottom", "padding-left"),
         "inset": ("top", "right", "bottom", "left")}  # fmt: skip
_ALSO = {"margin-inline-start": "margin-left", "margin-inline-end": "margin-right", "margin-block-start": "margin-top",
         "margin-block-end": "margin-bottom", "inset-inline-start": "left", "inset-block-start": "top", "inset-inline-end": "right",
         "inset-block-end": "bottom", "inline-size": "width", "block-size": "height",
         "max-inline-size": "max-width", "max-block-size": "max-height", "padding-block-start": "padding-top",
         "padding-inline-start": "padding-left", "padding-inline-end": "padding-right", "padding-block-end": "padding-bottom", "overflow-inline": "overflow-x", "overflow-block": "overflow-y",
         "text-wrap": "text-wrap-mode", "-webkit-transform": "transform", "-webkit-filter": "filter",
         "-webkit-clip-path": "clip-path", "-webkit-opacity": "opacity"}  # fmt: skip
_FROM_ELSEWHERE = re.compile(r"(?<![\w-])(?:var|env|attr|if|random|inherit)\(")


def _one_of(name: str, known: frozenset[str]) -> Reader:
    return lambda words: {name: words[0]} if len(words) == 1 and words[0] in known else None


def _display(words: list[str]) -> Meaning:
    if (
        len(words) == 2
        and words[0] in ("block", "inline")
        and words[1] in ("flow", "flow-root", "flex", "grid", "table")
    ):
        return {"display": words[0]}
    return _one_of("display", _DISPLAYS)(words)


def _single(name: str, read: Callable[[str], Any]) -> Reader:
    def one(words: list[str]) -> Meaning:
        said = read(words[0]) if len(words) == 1 else None
        return None if said is None else {name: said}

    return one


def _every(name: str) -> Reader:
    """`margin` and its like: one to four lengths."""

    def read(words: list[str]) -> Meaning:
        sizes = [_far(word, auto=name != "padding") for word in words]
        if len(sizes) > 4 or None in sizes:
            return None
        of = {1: (0, 0, 0, 0), 2: (0, 1, 0, 1), 3: (0, 1, 2, 1), 4: (0, 1, 2, 3)}[len(sizes)]
        return {side: sizes[n] for side, n in zip(_EACH[name], of, strict=True) if side}

    return read


def _overflow(name: str) -> Reader:
    def read(words: list[str]) -> Meaning:
        if len(words) > (2 if name == "overflow" else 1) or not all(
            word in CUTS or word == "visible" for word in words
        ):
            return None
        said = next((word for word in words if word in CUTS), "visible")
        return {
            what: said for what in {"overflow": ("overflow-x", "overflow-y")}.get(name, (name,))
        }

    return read


_BEFORE_SIZE = frozenset(
    "normal italic oblique small-caps bold bolder lighter ultra-condensed extra-condensed condensed semi-condensed "
    "semi-expanded expanded extra-expanded ultra-expanded".split()
)
_SYSTEM_FONTS = ("caption", "icon", "menu", "message-box", "small-caption", "status-bar")
_FAMILY = re.compile(r"(?:\"\"|(?![0-9-]*[0-9])[^ ,/()\"!#$%&*+.:;<=>?@\[\]^`{|}~]+)")


def _font(words: list[str]) -> Meaning:
    """The size is before the family, and maybe with the height of a line behind it."""
    if len(words) == 1 and words[0] in _SYSTEM_FONTS:
        return {"size": ("is", 13), "line": ("times", 1.15)}
    at = 0
    while at < len(words) and (
        words[at] in _BEFORE_SIZE or re.fullmatch(r"[1-9][0-9]{0,2}", words[at])
    ):
        at += 1
    size = _size(words[at]) if at < min(len(words), 5) else None
    if size is None:
        return None
    line, at = ("times", 1.15), at + 1
    if words[at : at + 1] == ["/"]:
        high = _line_height(words[at + 1 : at + 2])
        if high is None or "line" not in high:
            return high
        line, at = high["line"], at + 2
    families = " ".join(words[at:]).split(" , ")
    if not all(name and all(map(_FAMILY.fullmatch, name.split(" "))) for name in families):
        return None
    return {"size": size, "line": line}


def _ink(name: str) -> Reader:
    def read(words: list[str]) -> Meaning:
        if name == "fill" and words == ["currentcolor"]:
            return {name: OWN}
        color = color_of(words[0]) if len(words) == 1 else None
        if color is None and len(words) == 1 and ("(" in words[0] or words[0] in _SYSTEM):
            color = CLEAR  # color-mix(), light-dark()... It could be the paper's
        return {name: color} if color else None

    return read


def _back_of(word: str) -> Color | str | None:
    if word == "currentcolor" or word in _SYSTEM:
        return STRANGE  # the colour of the text itself, for one
    return color_of(word) or (STRANGE if "(" in word else None)


_ANGLES = ("deg", "rad", "grad", "turn")
_SIDES_OF = frozenset("left right top bottom center".split())
_ACROSS, _DOWN = frozenset({"left", "right"}), frozenset({"top", "bottom"})
_REPEATS, _BOXED = (
    frozenset("repeat no-repeat space round".split()),
    frozenset("border-box padding-box content-box".split()),
)
_SHAPES = _SIDES_OF | frozenset(
    "to at circle ellipse closest-side closest-corner farthest-side farthest-corner".split()
)


def _is_length(word: str) -> bool:
    if "(" in word:
        said = _sum_of(word)
        return said is not None and said.length
    said = _number(word)
    return said is not None and bool(said[1] or not said[0])


def _is_angle(word: str) -> bool:
    said = _NUMBER.fullmatch(word)
    return said is not None and (said[2] in _ANGLES or not said[2] and not float(said[1]))


def _image_of(word: str) -> tuple[Color, ...] | None:
    """The colours of a gradient, or None for a picture. STRANGE for what mi isn't sure of: a browser may not take
    it, and then what was there before is seen."""
    name, _, inside = word.partition("(")
    if name == "url" or name in ("image-set", "-webkit-image-set") and "url(" in inside:
        return None
    if name.removeprefix("-webkit-").removeprefix("repeating-") not in (
        "linear-gradient",
        "radial-gradient",
    ):
        return (STRANGE,)
    colors: list[Color] = []
    for n, part in enumerate(_split(inside.removesuffix(")"), ",")):
        words = _words(part)
        said = [color for one in words if (color := color_of(one))]
        rest = [one for one in words if not color_of(one)]
        if n == 0 and words and not said:
            if not all(one in _SHAPES or _is_angle(one) or _is_length(one) for one in words):
                return (STRANGE,)
        elif len(said) != 1 or len(rest) > 2 or not all(map(_is_length, rest)):
            return (STRANGE,)
        else:
            colors += [color for color in said if isinstance(color, tuple) and color != CLEAR]
    return tuple(colors) if len(colors) > 1 else (STRANGE,)


def _is_image(word: str) -> bool:
    return bool(
        re.match(
            r"(?:-webkit-|-moz-|-o-|-ms-)?(?:[a-z-]*gradient|url|image|image-set|element|paint|cross-fade|src)\(",
            word,
        )
    )


def _lies(words: list[str]) -> bool:
    """Whether this says where a picture lies, and how large it is, as a browser takes it."""
    at = words.index("/") if "/" in words else len(words)
    place, size = words[:at], words[at + 1 :]
    if at < len(words) and not (
        len(size) == 1
        and size[0] in ("cover", "contain")
        or len(size) in (1, 2)
        and all(one == "auto" or _is_length(one) and one[:1] != "-" for one in size)
    ):
        return False
    named = [one in _SIDES_OF for one in place]
    if not all(name or _is_length(one) for name, one in zip(named, place, strict=True)):
        return False
    if len(place) == 2:
        first, second = place
        crossed = first in _DOWN and not named[1] or second in _ACROSS and not named[0]
        return not crossed and not {first, second} <= _ACROSS and not {first, second} <= _DOWN
    if len(place) == 4:
        return (
            named == [True, False] * 2
            and len({place[0] in _ACROSS, place[2] in _ACROSS}) == 2
            and "center" not in place
        )
    return len(place) == 1 or not place and at == len(words)


def _paper(words: list[str]) -> Meaning:
    """`background`: a colour, pictures, and how they lie. Each picture has a layer of its own, and the colour is in
    the last one."""
    layers = [layer.split("\n") for layer in "\n".join(words).split("\n,\n")]
    if words[0] == "," or words[-1] == ",":
        return None
    back: Color | str = CLEAR
    images: list[str] = []
    for n, layer in enumerate(layers):
        pictures = [word for word in layer if _is_image(word)]
        colors = [
            color
            for word in layer
            if word not in pictures and not _is_length(word) and (color := _back_of(word))
        ]
        rest = [
            word
            for word in layer
            if word not in pictures and (_is_length(word) or not _back_of(word))
        ]
        kinds = {
            "none": [word for word in rest if word == "none"], "repeat": [word for word in rest if word in _REPEATS],
            "one way": [word for word in rest if word in ("repeat-x", "repeat-y")],
            "attached": [word for word in rest if word in ("scroll", "fixed", "local")], "boxes": [word for word in rest if word in _BOXED],
        }  # fmt: skip
        place = [word for word in rest if not any(word in kind for kind in kinds.values())]
        if (
            len(pictures) + len(kinds["none"]) > 1
            or len(colors) > (n == len(layers) - 1)
            or max(len(kinds["repeat"]), len(kinds["boxes"])) > 2
            or len(kinds["one way"]) + bool(kinds["repeat"]) > 1
            or len(kinds["attached"]) > 1
            or place
            and not (_lies(place) and "\n".join(place) in "\n".join(layer))
        ):
            return None
        images += pictures
        back = colors[0] if colors else back
    return {"back": back, "image": _image_of(images[0]) if images else ()}


def _picture(words: list[str]) -> Meaning:
    if words == ["none"]:
        return {"image": ()}
    pictures = [word for word in words[::2] if _is_image(word)]
    if (
        not pictures
        or set(words[1::2]) - {","}
        or set(words[::2]) - {*pictures, "none"}
        or not len(words) % 2
    ):
        return None
    return {"image": _image_of(pictures[0])}


def _line_height(words: list[str]) -> Meaning:
    if len(words) != 1:
        return None
    if words[0] == "normal":
        return {"line": ("times", 1.15)}
    if (
        "(" in words[0]
    ):  # lines that are too high leave a box that is cut off, and too low ones nothing to see
        said = _sum_of(words[0])
        if said is None or said.loose or said.value < 0:
            return {"from-elsewhere": True}
        return {"line": ("is" if said.length else "times", said.value)}
    said = _number(words[0])
    if said is None or said[0] < 0:
        return None
    of = {"": 1, "em": 1, "%": 0.01}.get(said[1])
    return {"line": ("times", said[0] * of) if of else ("is", said[0] * _PIXELS[said[1]])}


def _spacing(word: str) -> float | None:
    return 0.0 if word == "normal" else _far(word)


def _indent(words: list[str]) -> Meaning:
    size = _far(words[0]) if set(words[1:]) <= {"hanging", "each-line"} else None
    return None if size is None else {"indent": size}


def _scale(words: list[str]) -> Meaning:
    if words == ["none"]:
        return {"scale": 1.0}
    shares = [_share(word) for word in words]
    if None in shares or len(shares) > 3:
        return None
    sizes = [abs(share) for share in shares[:2] if share is not None]
    return {"scale": 0.0 if max(sizes) > 1.5 else min(sizes)}  # so large that it is off the page


def _translate(words: list[str]) -> Meaning:
    if words == ["none"]:
        return {"translate": False, "moved": 0.0}
    ways = [_far(word) for word in words]
    if None in ways or len(ways) > 3 or len(ways) == 3 and "%" in words[2]:
        return None
    far = max(abs(way) for way in ways if way is not None)
    return {"translate": far > 400, "moved": far}


def _is_level(word: str) -> bool:
    """Whether an angle leaves a text where it is. One that is turned sticks out over an edge."""
    said = _NUMBER.fullmatch(word)
    turns = {"deg": 360, "grad": 400, "rad": 6.2832, "turn": 1, "": 1}
    if said is None or said[2] not in turns:
        return False
    part = float(said[1]) / turns[said[2]] % 1
    return min(part, 1 - part) * 360 <= 2


def _is_factor(word: str) -> bool:
    said = _NUMBER.fullmatch(word)
    return said is not None and said[2] in ("", "%")


def _is_number(word: str) -> bool:
    said = _NUMBER.fullmatch(word)
    return said is not None and not said[2]


# what a browser takes in each of these: how many, and what
_TAKES: dict[str, tuple[tuple[int, ...], Callable[[str], bool]]] = {
    "translate": ((1, 2), _is_length), "translatex": ((1,), _is_length), "translatey": ((1,), _is_length), "translate3d": ((3,), _is_length),
    "scale": ((1, 2), _is_factor), "scalex": ((1,), _is_factor), "scaley": ((1,), _is_factor), "rotate": ((1,), _is_angle),
    "rotatez": ((1,), _is_angle), "matrix": ((6,), _is_number),
}  # fmt: skip


def _transform(words: list[str]) -> Meaning:
    """Whether it moves, turns or shrinks something out of sight. What mi doesn't work out, does."""
    if words == ["none"]:
        return {"transform": False, "shrink": 1.0, "shifted": 0.0}
    small, away, shifted = 1.0, False, 0.0
    for word in words:
        name, _, inside = word.partition("(")
        said = [part.strip(" ") for part in _split(inside.removesuffix(")"), ",")]
        many, takes = _TAKES.get(name, ((), _is_length))
        if len(said) not in many or not all(map(takes, said)):
            return {"transform": True, "shrink": 1.0, "shifted": FREE}
        if name[:9] == "translate":
            shifted += max(abs(_far(one) or 0.0) for one in said)
        elif name[:5] == "scale":
            small *= min(abs(_share(one) or 0.0) for one in said)
        elif name == "matrix":
            a, b, c, d, right, down = map(float, said)
            small *= abs(a * d - b * c) ** 0.5
            shifted += max(abs(right), abs(down))
            away |= max(abs(b), abs(c)) > 0.04
        elif name[:6] == "rotate":
            away |= not _is_level(said[0])
    away |= shifted > 400 or not 0.05 <= small <= 1.5
    return {
        "transform": away,
        "shrink": min(small, 1.0),
        "shifted": shifted + max(0.0, small - 1) * 100,
    }


def _turned(words: list[str]) -> Meaning:
    return {
        "rotate": not (
            words == ["none"] or len(words) == 1 and words[0][-1:].isalpha() and _is_level(words[0])
        )
    }


def _filter(words: list[str]) -> Meaning:
    if any(word.startswith(("progid", "alpha(")) or word == "gray" for word in words):
        return None  # as Internet Explorer had them
    fine = words == ["none"] or all(
        re.fullmatch(r"(?:grayscale|sepia|saturate)\((?:[0-9]{1,3}%?|[01]?\.[0-9]{1,4})\)", word)
        or re.fullmatch(
            r"drop-shadow\((?: ?-?[0-9]{1,3}(?:px)?){2,3}(?: (?:#[0-9a-f]{3}|#[0-9a-f]{6}|rgba?\([0-9., %]{5,40}\)))?\)",
            word,
        )
        for word in words
    )
    return {"filter": not fine}


def _unless(name: str, *harmless: str) -> Reader:
    """Something that mi doesn't work out: it hides, but for these values."""
    known = frozenset(harmless)
    return lambda words: {name: not all(word in known for word in words)}


def _raised(words: list[str]) -> Meaning:
    if len(words) != 1:
        return None
    if words[0] in (
        "baseline",
        "sub",
        "super",
        "text-top",
        "text-bottom",
        "middle",
        "top",
        "bottom",
    ):
        return {"vertical-align": False, "raised": 0.0}
    size = _far(words[0])
    return None if size is None else {"vertical-align": abs(size) > 400, "raised": abs(size)}


def _edge(*sides: str) -> Reader:
    """How much the line above a box takes, or the one before it, whatever else is said of it."""

    def read(words: list[str]) -> Meaning:
        sizes = [size for word in words if (size := _far(word)) is not None]
        return dict.fromkeys(sides, max(sizes, default=3.0 if len(words) > 1 else 0.0))

    return read


def _clamp(words: list[str]) -> Meaning:
    if words == ["none"]:
        return {"line-clamp": FREE}
    lines = re.fullmatch(r"[1-9][0-9]{0,3}", words[0]) if len(words) == 1 else None
    return {"line-clamp": float(lines[0]) * 20} if lines else None


# what a browser does with the spaces and the lines of a text: does it wrap it, and what does it keep
_WRAPS = {"nowrap": True, "pre": True}
_WRAPPING = frozenset({"wrap", "nowrap"})
_COLLAPSING = frozenset(
    {"collapse", "preserve", "preserve-breaks", "preserve-spaces", "break-spaces"}
)
_WHOLE = frozenset({"normal", "pre", "nowrap", "pre-wrap", "pre-line", "break-spaces"})
_KEEPS = {
    "pre": ALL,
    "pre-wrap": ALL,
    "break-spaces": ALL,
    "preserve": ALL,
    "pre-line": BREAKS,
    "preserve-breaks": BREAKS,
}


def _white_space(*about: str) -> Reader:
    def read(words: list[str]) -> Meaning:
        said_ = set(words)
        if about == ("nowrap",):
            fine = len(words) == 1 and said_ <= _WRAPPING | {"balance", "pretty", "stable", "auto"}
        elif about == ("kept",):
            fine = len(words) == 1 and said_ <= _COLLAPSING
        else:
            fine = (
                len(words) == 1
                and said_ <= _WHOLE | _WRAPPING | _COLLAPSING
                or (len(words) == 2 and len(said_ & _WRAPPING) == 1 == len(said_ & _COLLAPSING))
            )
        if not fine:
            return None
        said = {
            "nowrap": any(word in _WRAPS for word in words),
            "kept": next((_KEEPS[word] for word in words if word in _KEEPS), ""),
        }
        return {what: said[what] for what in about}

    return read


# those that hide what they are set on, if `_unless` or the reader says so
HIDERS = ("clip-path", "transform", "translate", "rotate", "filter", "mask", "blend", "contain", "animation",
          "font-size-adjust", "offset", "all", "text-security", "vertical-align", "from-elsewhere")  # fmt: skip
_READERS: dict[str, Reader] = {
    "display": _display, "position": _one_of("position", _POSITIONS),
    "direction": _one_of("direction", frozenset({"ltr", "rtl"})), "visibility": _one_of("visibility", frozenset({"visible", "hidden", "collapse"})),
    "content-visibility": _one_of("skipped", frozenset({"visible", "hidden", "auto"})), "opacity": _single("opacity", _share),
    "font-size": _single("size", _size), "font": _font, "color": _ink("color"), "-webkit-text-fill-color": _ink("fill"),
    "background-color": _single("back", _back_of), "background": _paper, "background-image": _picture,
    "text-indent": _indent, "overflow": _overflow("overflow"), "overflow-x": _overflow("overflow-x"), "overflow-y": _overflow("overflow-y"),
    "letter-spacing": _single("spacing", _spacing), "word-spacing": _single("words", _spacing), "line-height": _line_height, "zoom": _single("zoom", lambda word: 1.0 if word == "normal" else _share(word)),
    "white-space": _white_space("nowrap", "kept"), "text-wrap-mode": _white_space("nowrap"), "white-space-collapse": _white_space("kept"),
    "scale": _scale, "translate": _translate, "rotate": _turned, "transform": _transform, "filter": _filter,
    "clip": _unless("clip", "auto"), "clip-path": _unless("clip-path", "none", "border-box", "padding-box", "content-box", "margin-box"),
    "mask": _unless("mask", "none"), "mask-image": _unless("mask", "none"), "-webkit-mask": _unless("mask", "none"), "-webkit-mask-image": _unless("mask", "none"),
    "mix-blend-mode": _unless("blend", "normal"), "contain": _unless("contain", "none", "content", "layout", "style", "paint", "inline-size"),
    "animation": _unless("animation", "none"), "animation-name": _unless("animation", "none"), "-webkit-animation": _unless("animation", "none"), "-webkit-animation-name": _unless("animation", "none"),
    "font-size-adjust": _unless("font-size-adjust", "none"), "offset": _unless("offset", "none"), "offset-path": _unless("offset", "none"),
    "border": _edge("border-top", "border-left"), "border-top": _edge("border-top"), "border-left": _edge("border-left"), "border-width": _edge("border-top", "border-left"), "border-top-width": _edge("border-top"), "border-left-width": _edge("border-left"), "all": lambda words: {"all": True}, "-webkit-text-security": _unless("text-security", "none"),
    "vertical-align": _raised, "-webkit-line-clamp": _clamp, "line-clamp": _clamp,
    **{name: _every(name) for name in _EACH}, **{name: _single(name, lambda word: _far(word, auto=True)) for name in (*SIDES, *MARGINS, "margin-bottom")}, **{name: _single(name, _far) for name in _PADS}, "height": _single("height", room_of), "width": _single("width", room_of), "max-height": _single("max-height", lambda word: room_of(word, "none")), "max-width": _single("max-width", lambda word: room_of(word, "none")),
}  # fmt: skip
_KNOWN = frozenset({*_READERS, *_ALSO})
# what each of them is about, where that isn't its name
_ABOUT: dict[str, tuple[str, ...]] = {
    "content-visibility": ("skipped",), "font-size": ("size",), "font": ("size", "line"), "-webkit-text-fill-color": ("fill",),
    "background-color": ("back",), "background": ("back", "image"), "background-image": ("image",), "text-indent": ("indent",),
    "overflow": ("overflow-x", "overflow-y"), "letter-spacing": ("spacing",), "word-spacing": ("words",), "line-height": ("line",),
    "white-space": ("nowrap", "kept"), "text-wrap-mode": ("nowrap",), "white-space-collapse": ("kept",), "transform": ("transform", "shrink", "shifted"), "translate": ("translate", "moved"), "vertical-align": ("vertical-align", "raised"), "border": ("border-top", "border-left"), "border-width": ("border-top", "border-left"), "border-left-width": ("border-left",), "border-top-width": ("border-top",),
    "mask-image": ("mask",), "-webkit-mask": ("mask",), "-webkit-mask-image": ("mask",), "mix-blend-mode": ("blend",),
    "animation-name": ("animation",), "-webkit-animation": ("animation",), "-webkit-animation-name": ("animation",),
    "offset-path": ("offset",), "-webkit-text-security": ("text-security",), "-webkit-line-clamp": ("line-clamp",),
    **{name: tuple(filter(None, sides)) for name, sides in _EACH.items()},
}  # fmt: skip
# Each thing as it is where nobody says anything (`initial`), and those that go on inside an element
FIRST: dict[str, Any] = {
    "display": "inline", "position": "static", "visibility": "visible", "direction": "ltr", "skipped": "visible", "opacity": 1.0, "size": ("is", 16.0),
    "line": ("times", 1.15), "color": BLACK, "fill": OWN, "back": CLEAR, "image": (), "indent": 0.0, "overflow-x": "visible",
    "overflow-y": "visible", "spacing": 0.0, "words": 0.0, "zoom": 1.0, "nowrap": False, "kept": "", "scale": 1.0, "shrink": 1.0,
    "line-clamp": FREE, "moved": 0.0, "shifted": 0.0, "border-top": 0.0, "border-left": 0.0, "raised": 0.0, "clip": False, **dict.fromkeys(_BOXES, FREE), **dict.fromkeys(_FARS, 0.0), **dict.fromkeys(HIDERS, False),
}  # fmt: skip
_GOES_ON = frozenset(
    "color fill indent spacing words line size visibility direction nowrap kept font-size-adjust text-security".split()
)
_KEYWORDS = frozenset({"initial", "inherit", "unset", "revert", "revert-layer"})


def _keyword(name: str, word: str) -> Meaning:
    """What every property takes in place of a value."""
    out: dict[str, Any] = {}
    for what in _ABOUT.get(name, (name,)):
        if word == "revert-layer":
            out[what] = As.LAYER
        elif word == "initial" or word == "unset" and what not in _GOES_ON:
            out[what] = FIRST[what]
        elif word == "revert":  # as the browser has it, and not a colour that an attribute gives
            out[what] = {"color": As.USUAL.name, "back": CLEAR, "image": ()}.get(what, As.USUAL)
        elif what not in _GOES_ON:
            out[what] = As.PARENT
        else:
            same = {"size": ("times", 1), "color": SAME, "fill": SAME, "nowrap": SAME, "kept": SAME}
            out[what] = same.get(what, As.USUAL)
    return out


def _words(value: str) -> list[str]:
    """The words of a value, with a function as one, and each comma and slash by itself."""
    out, at = [], 0
    for said in re.compile(r"[ ]+|[,/]|\(").finditer(value):
        if said.start() < at:
            continue
        if said[0] != "(":
            out += [value[at : said.start()], said[0].strip()]
            at = said.end()
        else:
            end = _until(value, said.end(), ")") + 1
            out.append(value[at:end])
            at = end
    return [word for word in (*out, value[at:]) if word]


def _meaning(name: str, value: str) -> Meaning:
    """What a setting says of the things that matter here. None for a value a browser wouldn't take:
    then the one before it holds."""
    if _FROM_ELSEWHERE.search(value):
        return {"from-elsewhere": True}
    name, words = _ALSO.get(name, name), _words(value)
    if len(words) == 1 and words[0] in _KEYWORDS and name != "all":
        return _keyword(name, words[0])
    return _READERS[name](words) if words else None


# what a rule is about -> (whether it is !important, its place among the rules, what it means)
Settings = dict[str, tuple[bool, int, Any]]
_QUOTED = re.compile(r"\"[^\"]*\"|'[^']*'")
_FILLED = re.compile(r"(url\()[^)]*", re.I)
_GAPS = re.compile(rf"[{BLANKS}{_GAP}]+")
_ODD_SPACE = re.compile(rf"[^\S{BLANKS}]")


# These say nothing of how much room a text takes. All others may, that aren't read here
_CALM = re.compile(
    r"--.*|mso-.*|-ms-.*|outline.*|transition.*|text-decoration.*|background-.*|page-break-.*|break-.*|(?!list-).*-(?:color|style|radius)|"
    r"cursor|opacity|orphans|widows|clear|quotes|hyphens|resize|src|"
    r"font-(?:family|weight|display|smooth)|text-(?:align|align-last|overflow|rendering|shadow|transform|underline-.*)|border-(?:collapse|spacing|color|image.*)|"
    r"box-(?:sizing|shadow)|word-(?:break|wrap)|overflow-wrap|line-break|user-select|pointer-events|color-scheme|object-(?:fit|position)|"
    r"(?:print-)?color-adjust|unicode-bidi|empty-cells|caption-side|will-change|z-index|"
    r"-webkit-(?:font-smoothing|tap-highlight-color|user-select|hyphens|box-orient|box-shadow|print-color-adjust|appearance)|-moz-osx-font-smoothing"
)  # fmt: skip
_NO_ROOM = re.compile(  # each word of a value that says nothing, or next to nothing
    r"|none|auto|normal|initial|unset|static|100%|[0-3](?:px)?|0?\.\d+px|0[a-z%]+|solid|dotted|dashed|disc|circle|square|outside|"
    r"#[0-9a-f]+|(?:light|dark|dim|slate)?gr[ae]y|black|white|transparent"
)


def _takes_room(name: str, value: str) -> bool:
    """Whether a setting that isn't read here can move a text, or make it larger. One that mi doesn't know does."""
    said = _GAPS.sub(" ", value).partition("!")[0].strip(" ")
    return not _CALM.fullmatch(name) and not all(map(_NO_ROOM.fullmatch, said.split(" ")))


# The fonts whose letters are as wide as `mailpage` takes them to be. A page can bring one under any other name
_FONTS = frozenset(
    "arial|helvetica|helvetica neue|verdana|tahoma|trebuchet ms|georgia|times|times new roman|courier|courier new|segoe ui|calibri|cambria|"
    "consolas|menlo|monaco|roboto|geneva|palatino|lucida grande|lucida sans unicode|lucida sans|system-ui|-apple-system|"
    "blinkmacsystemfont|sans-serif|serif|monospace|ui-sans-serif|sans|inherit|initial|unset|apple color emoji|segoe ui emoji|"
    "segoe ui symbol|noto color emoji".split("|")
)
_NAMED = re.compile(r"font-family[^:;]*:([^;]*)", re.I)


def is_wide(value: str) -> bool:
    """Whether a font may be used whose letters are wider than most."""
    names = _GAPS.sub(" ", lower(value).partition("!")[0]).split(",")
    names = [name.strip(" '\"") for name in names]
    first = re.sub(
        r"^.*(?:[0-9][a-z%]*|small|medium|large|normal|/ ?[0-9.]+[a-z%]*) +['\"]?", "", names[0]
    )
    return not {first, *names[1:]} <= _FONTS


# of what is around a box, which the readers of these take for enough
_SHARES = {"width": "share", "max-width": "share", "height": "tall", "max-height": "tall"}


def _settings(css: str, order: int) -> Settings:
    """The settings of one rule that say something about being seen."""
    out: Settings = {}
    for setting in _split(css, ";"):
        name, colon, value = setting.partition(":")
        name = lower(name.replace(_GAP, " ").strip(BLANKS))
        if name in ("font", "font-family") and is_wide(value):
            out["wide"] = (False, order, True)
        if not colon or name not in _KNOWN:
            if colon and _takes_room(name, lower(value)):
                out["float" if name == "float" else "odd"] = (False, order, True)
            continue
        value = _FILLED.sub(r"\1", _QUOTED.sub('""', value))
        value = lower(_GAPS.sub(" ", _ODD_SPACE.sub("_", value))).strip(" ")
        if share := _SHARES.get(_ALSO.get(name, name)):
            if part := re.match(r"(\d{1,3}(?:\.\d*)?|\.\d+)%", value):
                out[share] = (False, order, min(1.0, float(part[1]) / 100))
            elif "(" in value:  # it can be any
                out["odd"] = (False, order, True)
        value, mark, rest = value.partition("!")
        if mark and rest.strip(" ") != "important":
            continue
        if odd := _PRIVATE.search(value):
            if any("0" <= sign.translate(_BACK) <= "9" for sign in _PRIVATE.findall(value)):
                raise TooMuch
            if name != "font" or odd[0] == chr(_MOVED):
                continue  # `none\9` is no word that a browser knows, and a name of a font it can be
        said = _meaning(name, value.strip(" ")) if len(value) <= LONG else {"from-elsewhere": True}
        for what, meaning in (said or {}).items():
            if what not in out or mark or not out[what][0]:
                out[what] = (bool(mark), order, meaning)
    return out


def of_style(css: str) -> Settings:
    """The settings of a style attribute."""
    return _settings(plain(css), 0)


# ------------------------------------------------------------------------------ style sheets

SURE, MAYBE = 2, 1
_DOUBT = 100_000_000  # how much a selector says that mi can't read: more than any other


@dataclass(frozen=True)
class Compound:
    """What a selector says of one element: `td.note[align=left]`."""

    tag: str = ""
    names: frozenset[str] = frozenset()  # .class and #id
    tests: tuple[tuple[str, str, str], ...] = ()  # of attributes: (name, how, value)
    child: bool = False  # and what it is inside of comes right above it
    after: Compound | None = None  # what stands before it, as in `h1 ~ p`
    near: bool = False  # and right before it, as in `h1 + p`
    low: frozenset[str] = field(init=False, default=frozenset())

    def __post_init__(self):
        object.__setattr__(self, "low", frozenset(map(lower, self.names)))

    def takes(
        self, name: str, names: frozenset[str], low: frozenset[str], attributes: dict[str, str]
    ) -> int:
        """SURE, MAYBE or 0. In an old page .Note is .note, and in others it isn't."""
        if self.tag and self.tag != name or not self.low <= low:
            return 0
        holds = SURE if self.names <= names else MAYBE
        for key, how, value in self.tests:
            if not (has := _has(attributes.get(key), how, value)):
                return 0
            holds = min(holds, has)
        return holds


def _has(given: str | None, how: str, value: str) -> int:
    if given is None:
        return 0
    if not how:
        return SURE
    if len(given) > VALUE * 10:
        return MAYBE
    return (
        SURE if _fits(given, how, value) else MAYBE if _fits(lower(given), how, lower(value)) else 0
    )


def _fits(given: str, how: str, value: str) -> bool:
    if how == "=" or how == "|=" and given == value:
        return given == value
    if how == "|=":
        return given.startswith(value + "-")
    if not value or value not in given:
        return False
    if how == "*=":
        return True
    if how == "~=":
        return value in _BETWEEN_WORDS.split(given)
    return given.startswith(value) if how == "^=" else given.endswith(value)


_BETWEEN_WORDS = re.compile(rf"[{BLANKS}]+")


@dataclass
class Rule:
    chain: tuple[Compound, ...]  # the element itself, and then what it has to be inside of
    weight: int
    settings: Settings  # shared by every selector of a rule, and never changed
    # It may not hold, as `h1 + p`, for which mi only looks for an h1 before it. So it can only hide
    maybe: bool = False
    readers: int = 0  # for which of READERS it is there


_START, _REST = "[a-zA-Z_\x80-\U0010ffff]", "[a-zA-Z0-9_\\-\x80-\U0010ffff]"
_NAME = rf"(?:--{_REST}*|-?{_START}{_REST}*)"
_S = rf"[{BLANKS}]*"
_SIMPLE = re.compile(
    rf"((?:{_NAME}|\*)?\|(?!=))?(?:({_NAME}|\*)|([.#])({_NAME})|(::?)({_NAME})(\()?)"
    rf"|\[{_S}((?:{_NAME}|\*)?\|(?!=))?({_NAME}){_S}(?:([~|^$*]?=){_S}(?:\"([^\"]*)\"|'([^']*)'|({_NAME})){_S}([iIsS]?){_S})?\]"
)
_JOINT = re.compile(rf"[{BLANKS}]*([>+~])[{BLANKS}]*|[{BLANKS}]+")
# true of an element only while the reader points at it, or for some readers
_PASSING = frozenset(
    "hover active focus focus-visible focus-within visited target target-within".split()
)
# not the element's own text
_ADDED = frozenset(
    "before after marker placeholder selection backdrop first-letter cue file-selector-button grammar-error spelling-error "
    "target-text".split()
)
# what every browser knows. One that a browser doesn't know ends the whole rule, with all its selectors
_USUAL = (
    _PASSING
    | _ADDED
    | frozenset(
        "root empty link any-link first-child last-child only-child first-of-type last-of-type only-of-type enabled disabled checked "
        "default indeterminate valid invalid required optional in-range out-of-range read-only read-write first-line".split()
    )
)


class Unreadable(Exception):
    """A selector that mi can't read. A browser may, and then it holds for who knows what."""


@dataclass
class Selector:
    """What the element is, and what it is inside of; how much that says; whether it says `more` than mi looks
    at; and whether a browser may not know it (`odd`). No chain: it isn't about what every reader sees."""

    chain: tuple[Compound, ...] = ()
    weight: int = 0
    more: bool = False
    odd: bool = False


def _selector(text: str) -> Selector:
    if _GAP in text:
        if re.search(rf"{_REST}{_GAP}+{_REST}", text):
            raise Unreadable
        text = text.replace(_GAP, "").strip(BLANKS)
    chain: list[Compound] = []
    tag, names, tests, at, weight, maybe, child, any_ = "", set(), [], 0, 0, False, False, False
    after: Compound | None = None
    near = passes = odd = False
    while at < len(text):
        joint = _JOINT.match(text, at)
        if joint:
            if not any_ or joint.end() >= len(text):
                raise Unreadable
            before = Compound(tag, frozenset(names), tuple(tests), child, after, near)
            if joint[1] in ("+", "~"):
                maybe, after, near = True, before, joint[1] == "+"
            else:
                chain.append(before)
                child, after, near = joint[1] == ">", None, False
            tag, names, tests, any_, at = "", set(), [], False, joint.end()
            continue
        one = _SIMPLE.match(text, at)
        if one is None or one[2] and any_:
            raise Unreadable
        any_, at = True, one.end()
        maybe |= bool(one[1] or one[8])
        odd |= (one[1] or one[8] or "*|") != "*|"
        if one[2]:
            tag = "" if one[2] == "*" else lower(one[2].translate(_BACK))
            weight += one[2] != "*"
        elif one[3]:
            names.add(one[3] + one[4].translate(_BACK))
            weight += 1_000_000 if one[3] == "#" else 1000
        elif one[9]:
            value = next((v for v in one.group(11, 12, 13) if v is not None), "")
            tests.append((lower(one[9].translate(_BACK)), one[10] or "", value.translate(_BACK)))
            maybe |= lower(one[14] or "") == "i"
            weight += 1000
        else:
            pseudo = lower(one[6])
            odd |= bool(one[7]) or pseudo not in _USUAL
            passes |= (
                pseudo in _PASSING or pseudo in _ADDED or len(one[5]) == 2 and pseudo[0] == "-"
            )
            if pseudo == "root" and not one[7]:
                tag, weight = "html" if tag in ("", "html") else "\0", weight + 1000
                continue
            if one[7]:  # what is in its brackets can say more than all the rest
                at, weight = _until(text, at, ")") + 1, max(weight, _DOUBT)
            weight, maybe = weight + 1000, True
    if not any_:
        raise Unreadable
    if passes:
        return Selector(odd=odd)
    chain.append(Compound(tag, frozenset(names), tuple(tests), child, after, near))
    return Selector(tuple(reversed(chain)), weight, maybe, odd)


def _of_empty(settings: Settings) -> Settings:
    """What a rule for `:empty` can do to the text around: take a line apart, or not, and push it away."""
    return {
        what: said
        for what, said in settings.items()
        if what == "display"
        and said[2] in ("inline", "inline-block", "contents")
        or what in MARGINS
        and isinstance(said[2], float)
        and said[2] < -400
    }


_FROM = re.compile(r"(?:url\()?[\"']?([^\"')]*)")


def is_own(address: str) -> bool:
    """Whether a sheet comes with the mail, in the address itself or as a part of it (`data:`, `cid:`). mi doesn't
    read that. One from elsewhere no mail program should fetch unasked."""
    where = _FROM.match(lower(re.sub("[\x00-\x20\uf7ff]", "", address.translate(_BACK))))
    kind = re.match(r"([a-z][a-z0-9+.-]*):", where[1] if where else "")
    return kind is not None and kind[1] not in ("http", "https")


class Sheet:
    """The rules of all of a page's style sheets, found by what an element is called."""

    def __init__(self):
        self.rules: dict[str, list[Rule]] = {}
        self.before: set[Compound] = set()  # what some of them want to stand before an element
        self._same: dict[
            tuple[str, int], Rule
        ] = {}  # by the selector's text: the later one goes on top
        self._order = self._count = 0
        self._readers = EVERYBODY  # of the rule that is read
        self.groups: set[int] = set()  # those for whom some rules are there and others aren't
        self.adds = False  # whether there are rules that put something into the page, or a font

    def read(self, css: str, readers: int, maybe: bool = False) -> None:
        """`maybe`: a browser may leave this sheet out."""
        if readers:
            self._blocks(plain(css), maybe, readers, 0)

    def _blocks(self, css: str, maybe: bool, readers: int, deep: int) -> None:
        if deep > NESTED:
            raise TooMuch
        at = 0
        while (at := _BETWEEN.match(css, at).end()) < len(css):
            start, ends = at, ";{" if css[at] == "@" else "{"
            end = _until(css, at, ends)
            head, at = css[start:end], end + 1
            if end >= len(css) or css[end] == ";":
                if lower(head[:8]).startswith("@import") and is_own(head[7:]):
                    raise TooMuch
                continue
            close = _until(css, at, "}")
            body, at = css[at:close], close + 1
            if head[:1] != "@":
                self._readers = readers
                self._rule(head, body, maybe)
                continue
            if lower(head[:10]) == "@font-face":  # under the name of one that all have
                self.adds |= not all(map(is_wide, _NAMED.findall(body)))
            for some, doubt in zip(for_whom(head), (maybe, True), strict=True):
                if some & readers:
                    self._blocks(body, doubt, some & readers, deep + 1)

    def _rule(self, head: str, body: str, maybe: bool) -> None:
        self._order += 1
        own, inside = _parts(body, 0)
        if inside and (hides := _settings(";".join(inside), self._order)):
            self._put((Compound(),), _DOUBT, hides, True)
        if not (settings := _settings(";".join(own), self._order)):
            return
        read: list[tuple[str, Selector]] = []
        for text in _split(head, ","):
            text = text.strip(BLANKS)
            if len(text) > VALUE * 2 or len(read) > RULES:
                raise TooMuch
            try:
                read.append((text, _selector(text)))
                maybe |= read[-1][1].odd
            except Unreadable:  # with one of these, the others hold only if the browser can read it
                maybe = True
                self._put((Compound(),), _DOUBT, settings, True)
        for text, said in read:
            if not said.chain:
                self.adds |= not settings.keys() <= {"color", "fill", "back", "image"}
                continue
            # in what is empty is no text, but it may take a line apart, or not
            empty = lower(text[-6:]) == ":empty"
            self._add(text, said, _of_empty(settings) if empty else settings, maybe)

    def _add(
        self,
        text: str,
        said: Selector,
        settings: Settings,
        maybe: bool,
    ) -> None:
        if not maybe and (there := self._same.get((text, self._readers))):
            above = {k: v for k, v in settings.items() if v[0] or not there.settings.get(k, v)[0]}
            there.settings = there.settings | above
            return
        rule = self._put(said.chain, said.weight, settings, maybe or said.more)
        if not maybe:
            self._same[text, self._readers] = rule

    def _put(
        self, chain: tuple[Compound, ...], weight: int, settings: Settings, maybe: bool
    ) -> Rule:
        self._count += 1
        if self._count > RULES:
            raise TooMuch
        rule = Rule(chain, weight, settings, maybe, self._readers)
        self.groups.add(self._readers)
        self.before |= {each.after for each in chain if each.after}
        self.rules.setdefault(min(chain[0].low, default=chain[0].tag or "*"), []).append(rule)
        return rule


_BETWEEN = re.compile(rf"(?:[{BLANKS}{_GAP}]|<!--|-->)*+")


def _parts(body: str, deep: int) -> tuple[list[str], list[str]]:
    """The settings of a rule, and those of the rules inside it, which hold for something in it."""
    own: list[str] = []
    inside: list[str] = []
    if deep > NESTED:
        raise TooMuch
    at = 0
    while at < len(body):
        end = _until(body, at, ";{")
        part, at = body[at:end], end + 1
        if end >= len(body) or body[end] == ";":
            own.append(part)
            continue
        close = _until(body, at, "}")
        head = part.strip(BLANKS + _GAP)
        if head[:1] != "@" or any(for_whom(head)):
            for each in _parts(body[at:close], deep + 1):
                inside += each
        at = close + 1
    return own, inside


# ------------------------------------------------------------------------------ for which readers

_CONDITION = re.compile(r"\(([^()]{0,120})\)")
_RANGE = re.compile(r"(?:([^ <>=]+) ?(<=?|>=?) ?)?([a-z-]+) ?(?:(<=?|>=?) ?([^ <>=]+))?")
_NO_RULES = frozenset(
    "font-face keyframes page counter-style property font-feature-values font-palette-values view-transition position-try "
    "viewport color-profile".split()
)


@dataclass(frozen=True)
class Screen:
    """Somebody who reads the mail: on a phone or at a desk, in light colours or in dark ones."""

    width: int
    height: int
    dark: bool

    @property
    def phone(self) -> bool:
        return self.width < 600


# Two of each kind, and what is seen has to be seen by both: a sender could write for one width alone
READERS = tuple(
    Screen(width, height, dark)
    for dark in (False, True)
    for width, height in ((360, 720), (412, 880), (1280, 760), (1500, 900))
)
KINDS = ((0, 1), (2, 3), (4, 5), (6, 7))
EVERYBODY = (1 << len(READERS)) - 1


def for_whom(head: str) -> tuple[int, int]:
    """For which of READERS an @-rule holds, a bit for each, and for which it may hold and may not."""
    head = lower(_GAPS.sub(" ", head))
    kind = re.match(r"@(?:-[a-z]+-)?([\w-]*) ?", head)
    if kind is None or kind[1] in _NO_RULES:
        return 0, 0
    if kind[1] != "media":  # @supports, @layer: it may hold, and in another order than the rest
        return 0, EVERYBODY
    if len(head) > VALUE * 5 or _PRIVATE.search(head):
        return 0, EVERYBODY
    queries = [query.strip(" ") for query in _split(head[kind.end() :].strip(" "), ",")]
    sure = maybe = 0
    for n, reader in enumerate(READERS):
        said = [_holds(query, reader) for query in queries]
        if True in said:
            sure |= 1 << n
        elif None in said:
            maybe |= 1 << n
    return sure, maybe


def _holds(query: str, reader: Screen) -> bool | None:
    """Whether a media query holds for this reader. None: mi can't tell."""
    asked = [_condition(said.strip(" "), reader) for said in _CONDITION.findall(query)]
    words = _CONDITION.sub(" () ", query).split()
    turned = words[:1] == ["not"]
    words = words[1:] if turned or words[:1] == ["only"] else words
    kind = words.pop(0) if words and words[0].isalpha() else "all"
    if words[:1] == ["and"] and kind != "all" or kind == "all" and words[:1] == ["and"]:
        words = words[1:]
    joints = set(words[1::2])
    if words[::2] != ["()"] * len(asked) or len(joints) > 1 or not joints <= {"and", "or"}:
        return None if "(" in query or kind in ("all", "screen") else False
    if "or" in joints:
        said = True if True in asked else None if None in asked else False
    else:
        said = False if False in asked else None if None in asked else True
    said = said if kind in ("all", "screen") else False
    return said if not turned or said is None else not said


def _condition(said: str, reader: Screen) -> bool | None:
    name, colon, value = (part.strip(" ") for part in said.partition(":"))
    if colon:
        least = name[:4] == "min-"
        of = name[4:] if name[:4] in ("min-", "max-") else name
        if of in ("width", "height", "device-width", "device-height") and of != name:
            size = _pixels(value)
            if size is None:
                return None
            its = reader.width if of[-5:] == "width" else reader.height
            return its >= size if least else its <= size
        if name.endswith("min-device-pixel-ratio") and value[:1] == "0":
            return True
        known = {
            "orientation": "portrait" if reader.phone else "landscape", "prefers-color-scheme": "dark" if reader.dark else "light",
            "hover": "none" if reader.phone else "hover", "any-hover": "none" if reader.phone else "hover",
            "pointer": "coarse" if reader.phone else "fine", "any-pointer": "coarse" if reader.phone else "fine",
        }  # fmt: skip
        words = ("portrait", "landscape", "dark", "light", "none", "hover", "coarse", "fine")
        return known[name] == value if name in known and value in words else None
    span = _RANGE.fullmatch(said)  # (width >= 1px), (1px < width <= 600px)
    if span is None or span[3] not in ("width", "height") or not (span[2] or span[4]):
        return None
    its = reader.width if span[3] == "width" else reader.height
    for low, sign, high in ((span[1], span[2], its), (its, span[4], span[5])):
        if sign:
            one, other = (_pixels(x) if isinstance(x, str) else float(x) for x in (low, high))
            if one is None or other is None:
                return None
            if not {"<": one < other, "<=": one <= other, ">": one > other, ">=": one >= other}[
                sign
            ]:
                return False
    return True


def _pixels(value: str) -> float | None:
    said = _number(value)
    fits = said is not None and (
        said[1] in ("px", "em", "rem", "pt", "in", "cm", "mm") or not said[0]
    )
    return said[0] * _PIXELS[said[1]] if said and fits else None
