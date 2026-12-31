"""What the styles of a mail say about being seen (docs/sdlc/mail/spec.md E6): colours, sizes, places, and
which rule holds for which element. mailpage.py asks, for each element of a page.

A setting is read once, into a number or a colour, and only those that matter here are kept, so a style
sheet can't grow in memory. **What mi can't work out counts as hidden:** a value from elsewhere
(`var()`), a sum, a colour in a way that it doesn't know. Mails seldom have those, and an order to an
agent may.
"""

from __future__ import annotations

import colorsys
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

RULES = 5_000  # selectors of one page. Mails have some hundred
VALUE = 200  # characters of a setting's value, of a selector and of a name in it


class TooMuch(Exception):
    """More than mi reads of one page. What it hasn't understood may be hidden, so nothing more is shown."""


# ------------------------------------------------------------------------ colours and lengths

Color = tuple[int, int, int]
CLEAR: Color = (-1, -1, -1)
STRANGE: Color = (-2, -2, -2)  # paper in a colour that mi can't read
SAME = "same"  # as around it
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
    "yellow=ff0 yellowgreen=9acd32".split()
)  # fmt: skip
_HEX = re.compile(r"[0-9a-f]{3,8}")
_FUNCTION = re.compile(r"(rgb|hsl)a?\(([^()]{1,100})\)")
_NUMBER = re.compile(
    r"([+-]?(?:[0-9]{1,30}(?:\.[0-9]{0,30})?|\.[0-9]{1,30})(?:e[+-]?[0-9]{1,2})?)(%|[a-z]{0,5})"
)
_WORDS = re.compile(r"[a-z-]{2,24}\([^()]{0,150}\)|[^\s,()]+")  # of a value: a function, or a word


def color_of(word: str) -> Color | str | None:
    """What one word of a value says; None if it is no colour."""
    if word in ("inherit", "currentcolor", "unset", "revert"):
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
    parts = [(float(n), unit) for n, unit in _NUMBER.findall(said[2])][:4] if said else []
    if len(parts) < 3:
        return None
    if len(parts) > 3 and parts[3][0] < (10 if parts[3][1] == "%" else 0.1):
        return CLEAR
    if said[1] == "rgb":
        of = [n * 2.55 if unit == "%" else n for n, unit in parts[:3]]
    else:
        full, light = (max(0.0, min(100.0, n)) / 100 for n, _ in parts[1:3])
        of = [255 * x for x in colorsys.hls_to_rgb(parts[0][0] / 360 % 1, light, full)]
    red, green, blue = (round(max(0.0, min(255.0, x))) for x in of)
    return red, green, blue


_PIXELS = {"": 1, "px": 1, "pt": 4 / 3, "pc": 16, "in": 96, "cm": 37.8, "mm": 3.78, "q": 0.945, "rem": 16,
           "vw": 10, "vh": 8, "vmin": 8, "vmax": 10, "em": 16, "ex": 8, "ch": 8, "%": 8}  # fmt: skip
_SIZES = {"xx-small": 9, "x-small": 10, "small": 13, "medium": 16, "large": 18, "x-large": 24, "xx-large": 32,
          "xxx-large": 48, "initial": 16}  # fmt: skip
_AS_IT_IS = (
    "auto",
    "none",
    "initial",
    "inherit",
    "unset",
    "max-content",
    "min-content",
    "fit-content",
)


def _number(word: str) -> tuple[float, str] | None:
    said = _NUMBER.fullmatch(word)
    return (float(said[1]), said[2]) if said and said[2] in _PIXELS else None


def _far(word: str) -> float | None:
    """How far something is moved, in pixels, near enough. Of a sum, as far back as any number in it."""
    if "(" in word:
        return min((-abs(float(n)) for n, _ in _NUMBER.findall(word)), default=0.0)
    said = _number(word)
    return said[0] * _PIXELS[said[1]] if said else 0.0 if word == "auto" else None


def room_of(word: str) -> float | None:
    """How large a box is made. A share of what is around it is taken for enough, and a sum without a
    share for nothing."""
    if word in _AS_IT_IS:
        return FREE
    if "(" in word:
        return FREE if re.search(r"%|v[hw]", word) else 0.0
    said = _number(word)
    if said is None:
        return None
    return (
        (FREE if said[0] >= 1 else 0.0) if said[1] == "%" else min(FREE, said[0] * _PIXELS[said[1]])
    )


def _size(word: str) -> tuple[str, float] | None:
    """A size of letters: ("is", pixels), or ("times", of the size around it)."""
    if word in _SIZES:
        return "is", _SIZES[word]
    if word in ("smaller", "larger", "inherit", "unset"):
        return "times", {"smaller": 0.83, "larger": 1.2}.get(word, 1)
    if "(" in word:
        return "is", 0.0
    said = _number(word)
    if said is None or said[0] < 0:
        return None
    of = {"em": 1, "%": 0.01, "ex": 0.5, "ch": 0.5}.get(said[1])
    return ("times", said[0] * of) if of else ("is", said[0] * _PIXELS[said[1]])


def _share(word: str) -> float | None:
    if "(" in word:
        return 0.0
    said = _NUMBER.fullmatch(word)
    return (
        float(said[1]) * (0.01 if said[2] == "%" else 1) if said and said[2] in ("", "%") else None
    )


def _image(value: str) -> tuple[Color, ...] | None:
    """What is on the paper: () for nothing, the colours of a gradient, or None for a picture."""
    if "gradient" in value:
        words = re.findall(r"#[0-9a-f]{3,8}|(?:rgb|hsl)a?\([^()]{1,100}\)|[a-z]{3,20}", value)[:20]
        return tuple(c for word in words if isinstance(c := color_of(word), tuple)) or None
    return None if re.search(r"(?:url|image|image-set|element|paint)\(", value) else ()


# --------------------------------------------------------------------------- what settings mean

Meaning = dict[str, Any] | None
_DISPLAYS = frozenset({
    "none", "block", "inline", "inline-block", "flex", "inline-flex", "grid", "inline-grid", "table", "inline-table",
    "table-row", "table-cell", "table-column", "table-caption", "table-row-group", "table-header-group",
    "table-footer-group", "table-column-group", "list-item", "contents", "flow-root", "run-in", "ruby", "inherit",
    "initial", "unset", "revert", "-webkit-box", "-webkit-flex", "-ms-flexbox", "-webkit-inline-box",
})  # fmt: skip
CUTS = frozenset({"hidden", "clip", "scroll", "auto", "overlay"})
SIDES = ("left", "right", "top", "bottom")
MARGINS = ("margin-left", "margin-right", "margin-top")
_BOXES = ("height", "max-height", "width", "max-width")
_PADS = ("padding-top", "padding-left")
_EACH = {"margin": ("margin-top", "margin-right", "", "margin-left"), "padding": ("padding-top", "", "", "padding-left"),
         "inset": ("top", "right", "bottom", "left")}  # fmt: skip
_ALSO = {"margin-inline-start": "margin-left", "margin-inline-end": "margin-right", "margin-block-start": "margin-top",
         "inset-inline-start": "left", "inset-block-start": "top", "inline-size": "width", "block-size": "height",
         "max-inline-size": "max-width", "max-block-size": "max-height", "padding-block-start": "padding-top",
         "padding-inline-start": "padding-left", "overflow-inline": "overflow-x", "overflow-block": "overflow-y",
         "text-wrap": "text-wrap-mode", "word-spacing": "letter-spacing"}  # fmt: skip
_FROM_ELSEWHERE = re.compile(r"\b(?:var|env|attr|if)\(")
_NOTHING = {  # clips, transforms and filters that leave nothing to see
    "clip": ("rect(0", "rect(1px"), "filter": ("opacity(0",),
    "clip-path": ("inset(50%", "inset(100%", "circle(0", "ellipse(0", "polygon(0 0,0 0", "polygon(0 0, 0 0", "polygon(0px 0px"),
    "transform": ("scale(0", "scalex(0", "scaley(0", "scale3d(0", "matrix(0"),
}  # fmt: skip


def _meaning(name: str, value: str) -> Meaning:
    """What a setting says of the things that matter here. None for a value a browser wouldn't take:
    then the one before it holds."""
    name, words = _ALSO.get(name, name), _WORDS.findall(value)
    if not words:
        return None
    if _FROM_ELSEWHERE.search(value):
        return {"skipped": True}
    if name in _EACH:
        sizes = [_far(word) or 0.0 for word in words[:4]]
        four = [
            sizes[n]
            for n in {1: (0, 0, 0, 0), 2: (0, 1, 0, 1), 3: (0, 1, 2, 1), 4: (0, 1, 2, 3)}[
                len(sizes)
            ]
        ]
        return {side: size for side, size in zip(_EACH[name], four, strict=True) if side}
    if name in SIDES or name in MARGINS or name in _PADS:
        size = _far(words[0]) if len(words) == 1 else None
        return None if size is None else {name: size}
    if name in _BOXES:
        size = room_of(words[0]) if len(words) == 1 else None
        return None if size is None else {name: size}
    if name in _NOTHING:
        return _leaves_nothing(name, words)
    return _ONE_BY_ONE[name](value, words)


def _leaves_nothing(name: str, words: list[str]) -> Meaning:
    small = any(w.startswith(_NOTHING[name]) and not re.search(r"\(0?\.[1-9]", w) for w in words)
    if name != "transform":
        return {name: small}
    moved = [w for w in words if w.startswith(("translate", "matrix"))]
    far = any(
        abs(float(n)) * (8 if unit == "%" else 1) > 400
        for w in moved
        for n, unit in _NUMBER.findall(w)
    )
    scales = [abs(float(n)) for w in words if w.startswith("scale") for n, _ in _NUMBER.findall(w)]
    return {name: small or far, "shrink": min(scales, default=1)}


def _one_of(name: str, known: frozenset[str]) -> Callable[[str, list[str]], Meaning]:
    return lambda value, words: {name: words[0]} if words[0] in known else None


def _overflow(name: str) -> Callable[[str, list[str]], Meaning]:
    def read(value: str, words: list[str]) -> Meaning:
        if not all(
            word in CUTS or word in ("visible", "inherit", "initial", "unset") for word in words
        ):
            return None
        return {name: next((word for word in words if word in CUTS), "visible")}

    return read


def _font_size(value: str, words: list[str]) -> Meaning:
    size = _size(words[0]) if len(words) == 1 else None
    return {"size": size} if size else None


def _font(value: str, words: list[str]) -> Meaning:
    """The size is before the family, and maybe with the height of a line behind it."""
    for word in words[:-1][:6]:
        size, _, high = word.partition("/")
        if size not in ("inherit", "unset", "initial") and (read := _size(size)):
            return {
                "size": read,
                **(_line_height(high, [high]) or {} if high else {"line": ("times", 1.15)}),
            }
    return None


def _ink(name: str) -> Callable[[str, list[str]], Meaning]:
    def read(value: str, words: list[str]) -> Meaning:
        color = color_of(words[0]) if len(words) == 1 else None
        if color is None and len(words) == 1 and "(" in words[0]:
            color = CLEAR  # color-mix(), light-dark()... It could be the paper's
        return {name: color} if color else None

    return read


def _paper_color(value: str, words: list[str]) -> Meaning:
    color = color_of(words[0]) if len(words) == 1 else None
    if color is None and "(" in value:
        color = STRANGE
    return {"back": color} if color else None


def _paper(value: str, words: list[str]) -> Meaning:
    image, colors = _image(value), [color for word in words if (color := color_of(word))]
    if image != ():
        return {"back": CLEAR, "image": image}
    if not colors and "(" in value:
        return {"back": STRANGE, "image": ()}
    return {"back": colors[-1] if colors else CLEAR, "image": ()}


def _line_height(value: str, words: list[str]) -> Meaning:
    if words[0] in ("normal", "initial"):
        return {"line": ("times", 1.15)}
    if "(" in words[0]:
        return {"line": ("is", 0.0)}
    said = _number(words[0]) if len(words) == 1 else None
    if said is None:
        return None
    of = {"": 1, "em": 1, "%": 0.01}.get(said[1])
    return {"line": ("times", said[0] * of) if of else ("is", said[0] * _PIXELS[said[1]])}


def _spacing(value: str, words: list[str]) -> Meaning:
    size = 0.0 if words[0] == "normal" else _far(words[0])
    return None if size is None else {"spacing": size}


def _opacity(value: str, words: list[str]) -> Meaning:
    share = _share(words[0]) if len(words) == 1 else None
    return None if share is None else {"opacity": share}


def _zoom(value: str, words: list[str]) -> Meaning:
    share = _share(words[0])
    return None if share is None else {"zoom": share}


# what a browser does with the spaces and the lines of a text: does it wrap it, and what does it keep
_WRAPS = {"nowrap": True, "pre": True}
_KEEPS = {
    "pre": ALL,
    "pre-wrap": ALL,
    "break-spaces": ALL,
    "preserve": ALL,
    "pre-line": BREAKS,
    "preserve-breaks": BREAKS,
}
_AROUND = ("inherit", "unset", "revert", "revert-layer")
_WHITE = frozenset({*_WRAPS, *_KEEPS, *_AROUND, "normal", "initial", "wrap", "collapse", "preserve-spaces", "balance",
                    "pretty", "stable", "auto"})  # fmt: skip


def _white_space(*about: str) -> Callable[[str, list[str]], Meaning]:
    def read(value: str, words: list[str]) -> Meaning:
        if not all(word in _WHITE for word in words):
            return None
        said = {
            "nowrap": any(word in _WRAPS for word in words),
            "kept": next((_KEEPS[word] for word in words if word in _KEEPS), ""),
        }
        return {what: SAME if words[0] in _AROUND else said[what] for what in about}

    return read


_ONE_BY_ONE: dict[str, Callable[[str, list[str]], Meaning]] = {
    "display": _one_of("display", _DISPLAYS), "position": lambda value, words: {"position": words[0]},
    "visibility": _one_of("visibility", frozenset({"visible", "hidden", "collapse", "inherit", "initial", "unset"})),
    "content-visibility": lambda value, words: {"skipped": words[0] == "hidden"}, "opacity": _opacity,
    "font-size": _font_size, "font": _font, "color": _ink("color"), "-webkit-text-fill-color": _ink("fill"),
    "background-color": _paper_color, "background": _paper,
    "background-image": lambda value, words: {"image": () if words[0] == "none" else _image(value)},
    "text-indent": lambda value, words: None if (size := _far(words[0])) is None else {"indent": size},
    "overflow": _overflow("overflow"), "overflow-x": _overflow("overflow-x"), "overflow-y": _overflow("overflow-y"),
    "letter-spacing": _spacing, "line-height": _line_height, "zoom": _zoom,
    "white-space": _white_space("nowrap", "kept"), "text-wrap-mode": _white_space("nowrap"), "white-space-collapse": _white_space("kept"),
    "scale": lambda value, words: {"scale": min((abs(s) for w in words if (s := _share(w)) is not None), default=1)},
    "translate": lambda value, words: {"translate": any(abs(_far(word) or 0) > 400 for word in words)},
}  # fmt: skip
_KNOWN = frozenset({*_ONE_BY_ONE, *_NOTHING, *SIDES, *MARGINS, *_BOXES, *_PADS, *_EACH, *_ALSO})

_ESCAPE = re.compile(r"\\(?:([0-9a-fA-F]{1,6})\s?|(.))", re.S)


def _letter(said: re.Match[str]) -> str:
    """d\\69splay is display, to a browser. A letter that would mean something here is only a letter."""
    code = int(said[1], 16) if said[1] else 0
    letter = said[2] or (chr(code) if 0 < code < 0x110000 else "")
    return letter if letter.isalnum() or letter in "-_%#. " else "_"


def _uncommented(css: str) -> str:
    out, at = [], 0
    while (start := css.find("/*", at)) >= 0:
        out.append(css[at:start])
        end = css.find("*/", start + 2)
        at = end + 2 if end >= 0 else len(css)
    css = "".join([*out, css[at:]])
    return _ESCAPE.sub(_letter, css) if "\\" in css else css


# what a rule is about -> (whether it is !important, its place among the rules, what it means)
Settings = dict[str, tuple[bool, int, Any]]


def _settings(css: str, order: int) -> Settings:
    """The settings of one rule that say something about being seen."""
    out: Settings = {}
    for setting in css.split(";"):
        name, colon, value = setting.partition(":")
        if not colon or (name := name.strip().lower()) not in _KNOWN:
            continue
        value, mark, rest = value[: VALUE * 2].partition("!")
        important = bool(mark) and rest.strip().lower().startswith("important")
        if mark and not important:
            continue
        for what, meaning in (_meaning(name, value.strip().lower()[:VALUE]) or {}).items():
            if what not in out or important or not out[what][0]:
                out[what] = (important, order, meaning)
    return out


def of_style(css: str) -> Settings:
    """The settings of a style attribute."""
    return _settings(_uncommented(css), 0)


# ------------------------------------------------------------------------------ style sheets


@dataclass(frozen=True)
class Compound:
    """What a selector says of one element: `td.note[align=left]`."""

    tag: str = ""
    names: frozenset[str] = frozenset()  # .class and #id
    tests: tuple[tuple[str, str, str], ...] = ()  # of attributes: (name, how, value)

    def takes(self, name: str, names: frozenset[str], attributes: dict[str, str]) -> bool:
        if self.tag and self.tag != name or not self.names <= names:
            return False
        return all(_has(attributes.get(key), how, value) for key, how, value in self.tests)


def _has(given: str | None, how: str, value: str) -> bool:
    if given is None:
        return False
    given = given[: VALUE * 10].lower()
    return {
        "": True, "=": given == value, "~=": value in given.split(), "^=": given.startswith(value),
        "$=": given.endswith(value), "*=": value in given, "|=": given == value or given.startswith(value + "-"),
    }[how]  # fmt: skip


@dataclass
class Rule:
    chain: tuple[Compound, ...]  # the element itself, and then what it has to be inside of
    weight: int
    settings: Settings  # shared by every selector of a rule, and never changed
    maybe: bool = (
        False  # it says something of the element that mi doesn't look at: `h1 + p`, `:first-child`
    )


_SIMPLE = re.compile(
    r"([a-z][a-z0-9-]*|\*)|([.#][\w-]+)"
    r"|\[\s*([a-z][\w-]*)\s*(?:([~|^$*]?=)\s*(?:\"([^\"]*)\"|'([^']*)'|([^\]\s]+))\s*[is]?\s*)?\]"
    r"|(::?[a-z-]+(?:\([^()]*\))?)"
)
_JOINT = re.compile(r"\s*([>+~])\s*|\s+")
# true of an element only at times, or not of the element
_PASSING = ("::", ":hover", ":active", ":focus", ":visited", ":target", ":checked", ":before", ":after", ":first-l",
            ":selection", ":placeholder", ":disabled", ":invalid", ":required", ":empty")  # fmt: skip


def _selector(text: str) -> tuple[tuple[Compound, ...], int, bool] | None:
    """A selector as what the element is, and what it is inside of; how much it says; and whether it
    says more than mi looks at. None for one that isn't about every reader, or that mi can't read."""
    chain: list[Compound] = []
    tag, names, tests, at, weight, maybe = "", set(), [], 0, 0, False
    while at < len(text):
        joint = _JOINT.match(text, at)
        if joint and at:
            if joint[1] in ("+", "~"):
                maybe = True
            else:
                chain.append(Compound(tag, frozenset(names), tuple(tests)))
            tag, names, tests, at = "", set(), [], joint.end()
            continue
        one = _SIMPLE.match(text, at)
        if one is None:
            return None
        at = one.end()
        if one[1]:
            tag = "" if one[1] == "*" else one[1]
            weight += one[1] != "*"
        elif one[2]:
            names.add(one[2])
            weight += 10_000 if one[2][0] == "#" else 100
        elif one[3]:
            tests.append(
                (one[3], one[4] or "", next((v for v in one.group(5, 6, 7) if v is not None), ""))
            )
            weight += 100
        elif one[8].startswith(_PASSING):
            return None
        else:
            weight, maybe = weight + 100, True
    return (Compound(tag, frozenset(names), tuple(tests)), *reversed(chain)), weight, maybe


class Sheet:
    """The rules of all of a page's style sheets, found by what an element is called."""

    def __init__(self):
        self.rules: dict[str, list[Rule]] = {}
        self.maybe = False  # whether any of them may not hold
        self._same: dict[str, Rule] = {}  # by the selector's text: the later one goes on top
        self._order = 0

    def read(self, css: str) -> None:
        css, at = _uncommented(css.replace("<!--", " ").replace("-->", " ")), 0
        while (brace := css.find("{", at)) >= 0:
            heads = css[at:brace].rpartition(";")[2].rpartition("}")[2].strip().lower()
            if heads.startswith("@"):
                at = brace + 1 if for_everybody(heads) else _closing(css, brace + 1)
                continue
            end = css.find("}", brace)
            end = end if end >= 0 else len(css)
            self._order += 1
            if settings := _settings(css[brace + 1 : end], self._order):
                for text in heads.split(","):
                    self._add(text.strip(), settings)
            at = end + 1

    def _add(self, text: str, settings: Settings) -> None:
        if len(text) > VALUE * 2 or len(self._same) >= RULES:
            raise TooMuch
        if there := self._same.get(text):
            above = {k: v for k, v in settings.items() if v[0] or not there.settings.get(k, v)[0]}
            there.settings = there.settings | above
        elif text and (read := _selector(text)):
            chain, weight, maybe = read
            self._same[text] = rule = Rule(chain, weight, settings, maybe)
            self.maybe |= maybe
            first = rule.chain[0]
            key = min(first.names, default=first.tag or "*")
            self.rules.setdefault(key, []).append(rule)


def _closing(css: str, at: int) -> int:
    """Past the brace that closes the one before `at`."""
    depth = 1
    for mark in re.compile("[{}]").finditer(css, at):
        depth += 1 if mark[0] == "{" else -1
        if not depth:
            return mark.end()
    return len(css)


_CONDITION = re.compile(r"\(\s*([a-z-]+)\s*:?\s*([^()]{0,40}?)\s*\)")


def for_everybody(head: str) -> bool:
    """Whether what an @-rule holds is for every reader: on a screen of 320 pixels and on one of 1920."""
    kind, mark, query = re.sub(r"^(@[a-z-]+)", r"\1 ", head[: VALUE * 5]).partition(" ")
    if kind in ("@supports", "@layer", "@scope", "@starting-style"):
        return not query.strip().startswith("not")
    return kind == "@media" and any(map(_always, query.split(",")))


def _always(query: str) -> bool:
    for name, value in _CONDITION.findall(query):
        if said := re.fullmatch(r"([<>])=?\s*(\S{1,20})", value):  # (width >= 1px)
            name, value = ("min-" if said[1] == ">" else "max-") + name, said[2]
        size = _far(value)
        wide = (
            name in ("min-width", "min-device-width", "min-height")
            and size is not None
            and size <= 320
        )
        narrow = (
            name in ("max-width", "max-device-width", "max-height")
            and size is not None
            and size >= 1920
        )
        if not (
            wide or narrow or name.endswith("min-device-pixel-ratio") and value.startswith("0")
        ):
            return False
    words = set(re.findall(r"[a-z-]+", _CONDITION.sub(" ", query)))
    if "not" in words:
        return bool(words & {"print", "speech"}) and len(words) == 2
    return words <= {"only", "all", "screen", "and"}
