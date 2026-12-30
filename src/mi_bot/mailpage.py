"""What a reader sees of a mail that is a page of HTML (docs/sdlc/mail/spec.md E6).

A mail is written by a stranger, and an agent reads all of what it is given. Orders to an agent are put
where a person doesn't see them, so what HTML and CSS hide by the usual ways is left out here.

mi reads the page itself: Python's parser takes quadratic time for some broken pages in the versions
people have, and its reading of comments and scripts has changed between them. This one goes through
the text once, as a browser does (https://html.spec.whatwg.org/multipage/parsing.html), and knows as
much of it as showing the text takes.

**One mail must not cost more than a mail.** Every step ends further on in the text. A setting is read
into a number or a colour once, and only those that matter here are kept, so a style sheet can't grow
in memory. What an element is compared with is counted. **Past any limit nothing more is shown,** since
what mi hasn't understood may be hidden.
"""

from __future__ import annotations

import colorsys
import dataclasses
import html
import re
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any

STEPS = 60_000  # tags and stretches of text that mi reads. Long newsletters have 10,000
WORK = 1_000_000  # comparisons of elements with rules, and elements that are opened again
RULES = 5_000  # selectors. Mails have some hundred
DEEP = 256  # elements inside each other. Browsers stop near 512, mails have about 60
VALUE = 200  # characters of a setting's value, of a selector and of a name in it
NO_FURTHER = "(mi read no further)"
LINKS = 500


class _TooMuch(Exception):
    """More than mi reads of one page."""


# ------------------------------------------------------------------------------- the tags

_TAG_NAME = re.compile(r"[a-zA-Z][^\s/>]*")
_ATTRIBUTE = re.compile(r"[\s/]*([^\s/>=][^\s/>=]*)\s*(=?)\s*")
_BARE = re.compile(r"[^\s>]*")
_COMMENT_ENDS, _TAG_ENDS, _NO_COMMENT = re.compile("--!?>"), re.compile(">"), re.compile("-?>")
# text, whatever is in it
_RAW = {name: re.compile(rf"</{name}(?=[\s/>])", re.I)
        for name in ("script", "style", "title", "textarea", "xmp", "iframe", "noembed", "noframes")}  # fmt: skip
_VOID = frozenset({"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param",
                   "source", "track", "wbr"})  # fmt: skip
_BLOCKS = frozenset({"address", "article", "aside", "blockquote", "center", "dd", "div", "dl", "dt", "fieldset",
                     "footer", "form", "h1", "h2", "h3", "h4", "h5", "h6", "header", "hr", "li", "main", "nav",
                     "ol", "p", "pre", "section", "table", "tr", "ul"})  # fmt: skip
# what a start tag ends without a word: (these, but not past those)
_ENDS = {"li": ({"li"}, {"ul", "ol"}), "dd": ({"dd", "dt"}, {"dl"}), "dt": ({"dd", "dt"}, {"dl"}),
         "tr": ({"tr", "td", "th"}, {"table"}), "td": ({"td", "th"}, {"table", "tr"}),
         "th": ({"td", "th"}, {"table", "tr"})}  # fmt: skip
_P_ENDS = ({"p"}, {"table", "td", "th", "caption", "button", "object"})
# These go on after the end of a block that they were opened in: <p><font hidden></p> hides what follows
_GO_ON = frozenset(
    {
        "a",
        "b",
        "big",
        "code",
        "em",
        "font",
        "i",
        "nobr",
        "s",
        "small",
        "strike",
        "strong",
        "tt",
        "u",
    }
)
_BOUNDS = frozenset(
    {"applet", "caption", "marquee", "object", "td", "template", "th"}
)  # but not past these
# never drawn, or only where the thing itself can't be
_UNDRAWN = frozenset({"applet", "audio", "canvas", "datalist", "math", "meter", "object", "progress", "rp", "svg",
                      "template", "video"})  # fmt: skip
# Python reads no number of over 4,300 digits, and no letter has one of over seven
_LONG_NUMBER = re.compile(r"&#(?:[0-9]{8,}|[xX][0-9a-fA-F]{8,});?")


def _unescaped(text: str) -> str:
    return html.unescape(_LONG_NUMBER.sub("\ufffd", text)) if "&" in text else text


def _tokens(raw: str) -> Iterator[tuple[str, str, dict[str, str]]]:
    """("text", ...), ("start", name, attributes), ("end", name, {}), and ("raw", name, what is in it as
    `text`). Each step ends further on, or ends it all."""
    at = 0
    while True:
        tag = raw.find("<", at)
        if tag < 0:
            yield "text", raw[at:], {}
            return
        if tag > at:
            yield "text", raw[at:tag], {}
        after = raw[tag + 1 : tag + 2]
        if raw.startswith("<!--", tag):
            short = _NO_COMMENT.match(raw, tag + 4)  # <!--> is a whole comment
            end = short.end() if short else _past(raw, tag + 4, _COMMENT_ENDS)
        elif after and after in "!?":
            end = _past(raw, tag + 2, _TAG_ENDS)
        elif name := _TAG_NAME.match(raw, tag + (2 if after == "/" else 1)):
            end, attributes = _attributes(raw, name.end())
            word = name[0].lower()
            if end >= 0 and after == "/":
                yield "end", word, {}
            elif end >= 0:
                yield "start", word, attributes
                if close := _RAW.get(word):
                    found = close.search(raw, end)
                    stop = found.start() if found else len(raw)
                    yield "raw", word, {**attributes, "text": raw[end:stop]}
                    end = stop
        elif after == "/":
            end = _past(raw, tag + 2, _TAG_ENDS)
        else:
            yield "text", "<", {}
            end = tag + 1
        if end < 0:
            return  # it never closes, so a browser shows nothing of the rest
        at = end


def _past(raw: str, at: int, mark: re.Pattern[str]) -> int:
    found = mark.search(raw, at)
    return found.end() if found else -1


def _attributes(raw: str, at: int) -> tuple[int, dict[str, str]]:
    """Where the tag ends, and its attributes, the first of each name; -1 if it never ends."""
    found: dict[str, str] = {}
    while True:
        one = _ATTRIBUTE.match(raw, at)
        if one is None:
            end = raw.find(">", at)
            return (end + 1 if end >= 0 else -1), found
        at, value = one.end(), ""
        if one[2]:
            quote = raw[at : at + 1]
            if quote and quote in "\"'":
                end = raw.find(quote, at + 1)
                if end < 0:
                    return -1, found
                value, at = raw[at + 1 : end], end + 1
            else:
                bare = _BARE.match(raw, at)
                value, at = bare[0], bare.end()
        found.setdefault(one[1].lower(), _unescaped(value))


# ------------------------------------------------------------------------ colours and lengths

Color = tuple[int, int, int]
CLEAR: Color = (-1, -1, -1)
SAME = "same"  # as around it
WHITE, BLACK, LINK = (255, 255, 255), (0, 0, 0), (0, 0, 238)
_ALIKE = 16  # of 255: how close two colours are when nobody can read one on the other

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


def _color(word: str) -> Color | str | None:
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
    if said := _FUNCTION.fullmatch(word):
        parts = [(float(n), unit) for n, unit in _NUMBER.findall(said[2])][:4]
        if len(parts) < 3:
            return None
        if len(parts) > 3 and parts[3][0] < (10 if parts[3][1] == "%" else 0.1):
            return CLEAR
        if said[1] == "rgb":
            of = [n * 2.55 if unit == "%" else n for n, unit in parts[:3]]
        else:
            hue, full, light = parts[0][0] / 360 % 1, _part(parts[1][0]), _part(parts[2][0])
            of = [255 * x for x in colorsys.hls_to_rgb(hue, light, full)]
        red, green, blue = (round(max(0.0, min(255.0, x))) for x in of)
        return red, green, blue
    return None


def _part(percent: float) -> float:
    return max(0.0, min(100.0, percent)) / 100


_PIXELS = {"": 1, "px": 1, "pt": 4 / 3, "pc": 16, "in": 96, "cm": 37.8, "mm": 3.78, "q": 0.945, "rem": 16,
           "vw": 10, "vh": 8, "vmin": 8, "vmax": 10, "em": 16, "ex": 8, "ch": 8, "%": 1}  # fmt: skip


def _number(word: str) -> tuple[float, str] | None:
    """A length as it is written: calc(0px) too, and any other sum isn't understood."""
    inside = re.fullmatch(r"calc\(\s*([^()\s]+)\s*\)", word)
    said = _NUMBER.fullmatch(inside[1] if inside else word)
    return (float(said[1]), said[2]) if said and said[2] in _PIXELS else None


def _length(word: str) -> float | None:
    """In pixels, near enough: whether it is nothing at all, or far off the page."""
    said = _number(word)
    return said[0] * _PIXELS[said[1]] if said else None


_SIZES = {"xx-small": 9, "x-small": 10, "small": 13, "medium": 16, "large": 18, "x-large": 24, "xx-large": 32,
          "xxx-large": 48, "initial": 16}  # fmt: skip


def _size(word: str) -> tuple[str, float] | None:
    """A size of letters: ("is", pixels), or ("times", of the size around it)."""
    if word in _SIZES:
        return "is", _SIZES[word]
    if word in ("smaller", "larger", "inherit", "unset"):
        return "times", {"smaller": 0.83, "larger": 1.2}.get(word, 1)
    said = _number(word)
    if said is None or said[0] < 0:
        return None
    of = {"em": 1, "%": 0.01, "ex": 0.5, "ch": 0.5}.get(said[1])
    return ("times", said[0] * of) if of else ("is", said[0] * _PIXELS[said[1]])


# --------------------------------------------------------------------------------- settings

_DISPLAYS = frozenset({
    "none", "block", "inline", "inline-block", "flex", "inline-flex", "grid", "inline-grid", "table", "inline-table",
    "table-row", "table-cell", "table-column", "table-caption", "table-row-group", "table-header-group",
    "table-footer-group", "table-column-group", "list-item", "contents", "flow-root", "run-in", "ruby", "inherit",
    "initial", "unset", "revert", "-webkit-box", "-webkit-flex", "-ms-flexbox", "-webkit-inline-box",
})  # fmt: skip
_OVERFLOWS = frozenset(
    {"hidden", "clip", "scroll", "auto", "visible", "inherit", "initial", "unset", "overlay"}
)
_SIDES = ("left", "right", "top", "bottom", "margin-left", "margin-right", "margin-top")
_BOXES = ("height", "max-height", "width", "max-width")
_KNOWN = frozenset({
    "display", "visibility", "opacity", "font", "font-size", "color", "-webkit-text-fill-color", "background",
    "background-color", "background-image", "text-indent", "overflow", "overflow-x", "overflow-y", "position", "clip",
    "clip-path", "transform", "filter", "content-visibility", "mso-hide", *_SIDES, *_BOXES,
})  # fmt: skip


def _meaning(name: str, value: str) -> dict[str, Any] | None:
    """What a setting says of the things that matter here. None for a value a browser wouldn't take:
    then the one before it holds."""
    words = _WORDS.findall(value)
    if not words:
        return None
    first, alone = words[0], len(words) == 1
    if name == "display":
        return {"display": first} if first in _DISPLAYS else None
    if name == "visibility":
        ok = alone and first in ("visible", "hidden", "collapse", "inherit", "initial", "unset")
        return {"visibility": first} if ok else None
    if name == "content-visibility":
        return {"skipped": first == "hidden"} if first in ("hidden", "visible", "auto") else None
    if name == "opacity":
        said = _NUMBER.fullmatch(first)
        return (
            {"opacity": float(said[1]) * (0.01 if said[2] == "%" else 1)}
            if said and alone
            else None
        )
    if name == "font-size":
        size = _size(first) if alone else None
        return {"size": size} if size else None
    if (
        name == "font"
    ):  # the size is before the family, and maybe with the height of a line behind it
        for at, word in enumerate(words[:-1]):
            if (size := _size(word.partition("/")[0])) and word not in (
                "inherit",
                "unset",
                "initial",
            ):
                return {"size": size} if at < 6 else None
        return None
    if name in ("color", "-webkit-text-fill-color"):
        color = _color(first) if alone else None
        return {"color" if name == "color" else "fill": color} if color else None
    if name == "background-image":
        return {"image": first != "none"}
    if name in ("background", "background-color"):
        colors = [color for word in words if (color := _color(word))]
        if name == "background-color":
            return {"back": colors[0]} if colors and alone else None
        image = (
            any("(" in word and not _FUNCTION.fullmatch(word) for word in words) or "url(" in value
        )
        return {"back": colors[-1] if colors else CLEAR, "image": image or "gradient" in value}
    if name == "text-indent":
        said = _number(first)
        return {"indent": said[0] * (_PIXELS[said[1]] if said[1] != "%" else 6)} if said else None
    if name in ("overflow", "overflow-x", "overflow-y"):
        return {name: first} if first in _OVERFLOWS else None
    if name in _SIDES or name in _BOXES:
        size = _length(first) if alone else None
        return (
            {name: size if size is not None else 1000.0}
            if size is not None or first == "auto"
            else None
        )
    if name == "position":
        return {"position": first}
    if name == "mso-hide":
        return None  # only Outlook knows it
    hidden = {"clip": ("rect(0", "rect(1px"), "clip-path": ("inset(50%", "inset(100%", "circle(0", "polygon(0 0,0 0", "polygon(0 0, 0 0"),
              "transform": ("scale(0", "scalex(0", "scaley(0", "scale3d(0"), "filter": ("opacity(0",)}[name]  # fmt: skip
    small = any(word.startswith(hidden) and not re.search(r"\(0?\.[1-9]", word) for word in words)
    moved = name == "transform" and any(
        abs(float(n)) > 400
        for word in words
        if word.startswith("translate")
        for n, _ in _NUMBER.findall(word)
    )
    return {name: small or moved}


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


# (whether it is !important, how much its selector says, which comes later): the higher one holds
Rank = tuple[bool, int, int]
Settings = dict[str, tuple[bool, int, Any]]  # what it is about -> (important, order, meaning)


def _settings(css: str, order: int) -> Settings:
    """The settings of one rule, or of a style attribute, that say something about being seen."""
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


# ------------------------------------------------------------------------------ style sheets


@dataclass(frozen=True)
class _Compound:
    """What a selector says of one element: `td.note[align=left]`."""

    tag: str = ""
    names: frozenset[str] = frozenset()  # .class and #id
    tests: tuple[tuple[str, str, str], ...] = ()  # of attributes: (name, how, value)

    def takes(self, element: _Element) -> bool:
        if self.tag and self.tag != element.name or not self.names <= element.names:
            return False
        return all(
            _has(element.attributes.get(name), how, value) for name, how, value in self.tests
        )


def _has(given: str | None, how: str, value: str) -> bool:
    if given is None:
        return False
    given = given[: VALUE * 10].lower()
    return {
        "": True, "=": given == value, "~=": value in given.split(), "^=": given.startswith(value),
        "$=": given.endswith(value), "*=": value in given, "|=": given == value or given.startswith(value + "-"),
    }[how]  # fmt: skip


@dataclass
class _Rule:
    chain: tuple[_Compound, ...]  # the element itself, and then what it has to be inside of
    weight: int
    settings: Settings  # shared by every selector of a rule, and never changed


_SIMPLE = re.compile(
    r"([a-z][a-z0-9-]*|\*)|([.#][\w-]+)"
    r"|\[\s*([a-z][\w-]*)\s*(?:([~|^$*]?=)\s*(?:\"([^\"]*)\"|'([^']*)'|([^\]\s]+))\s*[is]?\s*)?\]"
    r"|(::?[a-z-]+(?:\([^()]*\))?)"
)
_JOINT = re.compile(r"\s*([>+~])\s*|\s+")
# true of an element only at times, or not of the element
_PASSING = ("::", ":hover", ":active", ":focus", ":visited", ":target", ":checked", ":before", ":after", ":first-l",
            ":selection", ":placeholder", ":disabled", ":invalid", ":required", ":empty")  # fmt: skip


def _selector(text: str) -> tuple[tuple[_Compound, ...], int] | None:
    """A selector as what the element is, and what it is inside of. None for one that isn't about every
    reader, or that mi can't read. What isn't looked at (`:first-child`, `h1 + p`) is taken to be so."""
    chain: list[_Compound] = []
    tag, names, tests, at, weight = "", set(), [], 0, 0

    def done() -> None:
        nonlocal tag, names, tests
        chain.append(_Compound(tag, frozenset(names), tuple(tests)))
        tag, names, tests = "", set(), []

    while at < len(text):
        joint = _JOINT.match(text, at)
        if joint and at:
            if joint[1] in ("+", "~"):  # what stands beside it isn't looked at
                tag, names, tests = "", set(), []
            else:
                done()
            at = joint.end()
            continue
        one = _SIMPLE.match(text, at)
        if one is None or one.end() == at:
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
            weight += 100
    done()
    return tuple(reversed(chain)), weight


class _Sheet:
    """The rules of all of a page's style sheets, found by what an element is called."""

    def __init__(self):
        self.rules: dict[str, list[_Rule]] = {}
        self._same: dict[str, _Rule] = {}  # by the selector's text: the later one goes on top
        self._order = 0

    def read(self, css: str) -> None:
        css, at = _uncommented(css.replace("<!--", " ").replace("-->", " ")), 0
        while (brace := css.find("{", at)) >= 0:
            heads = css[at:brace].rpartition(";")[2].rpartition("}")[2].strip().lower()
            if heads.startswith("@"):
                if _for_everybody(heads):
                    at = brace + 1  # so its rules count
                    continue
                at = _closing(css, brace + 1)
                continue
            end = css.find("}", brace)
            end = end if end >= 0 else len(css)
            self._order += 1
            if settings := _settings(css[brace + 1 : end], self._order):
                for text in heads.split(","):
                    self._add(text.strip(), settings)
            at = end + 1

    def _add(self, text: str, settings: Settings) -> None:
        if not text:
            return
        if len(text) > VALUE * 2 or len(self._same) >= RULES:
            raise _TooMuch
        if there := self._same.get(text):
            there.settings = _on_top(there.settings, settings)
            return
        if (read := _selector(text)) is None:
            return
        self._same[text] = rule = _Rule(*read, settings)
        first = rule.chain[0]
        key = next(iter(sorted(first.names)), first.tag or "*")
        self.rules.setdefault(key, []).append(rule)


def _on_top(below: Settings, above: Settings) -> Settings:
    return below | {k: v for k, v in above.items() if k not in below or v[0] >= below[k][0]}


def _closing(css: str, at: int) -> int:
    """Past the brace that closes the one before `at`."""
    depth = 1
    for mark in re.compile("[{}]").finditer(css, at):
        depth += 1 if mark[0] == "{" else -1
        if not depth:
            return mark.end()
    return len(css)


_CONDITION = re.compile(r"\(\s*([a-z-]+)\s*:?\s*([^()]{0,40}?)\s*\)")


def _for_everybody(head: str) -> bool:
    """Whether what an @-rule holds is for every reader: on a screen of 320 pixels and on one of 1920."""
    kind, _, query = head[: VALUE * 5].partition(" ")
    kind, mark, more = kind.partition("(")
    query = mark + more + " " + query
    if kind in ("@supports", "@layer", "@scope", "@starting-style"):
        return not query.strip().startswith("not")
    return kind == "@media" and any(map(_always, query.split(",")))


def _always(query: str) -> bool:
    for name, value in _CONDITION.findall(query):
        size = _length(value)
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
        if name in ("width", "height") and (said := re.fullmatch(r"([<>])=?\s*(\S{1,20})", value)):
            size = _length(said[2])
            wide = said[1] == ">" and size is not None and size <= 320
            narrow = said[1] == "<" and size is not None and size >= 1920
        if not (
            wide or narrow or name.endswith("min-device-pixel-ratio") and value.startswith("0")
        ):
            return False
    words = set(re.findall(r"[a-z-]+", _CONDITION.sub(" ", query)))
    if "not" in words:
        return bool(words & {"print", "speech"}) and len(words) == 2
    return words <= {"only", "all", "screen", "and"}


# ---------------------------------------------------------------------- how an element looks


@dataclass(frozen=True)
class _Look:
    """How text at this place is drawn, as far as it matters to whether anyone sees it."""

    gone: bool = False  # with all that is inside
    unseen: bool = False  # visibility: what is inside can take it back
    aside: bool = False  # by its indent
    size: float = 16.0  # of the letters
    opacity: float = 1.0
    color: Color = BLACK
    fill: Color | None = None  # in place of the colour, where a browser knows it
    back: Color | None = WHITE  # None: a picture, or something else that mi doesn't know
    link: Color = LINK

    @property
    def seen(self) -> bool:
        color = self.color if self.fill is None else self.fill
        if (
            self.gone
            or self.unseen
            or self.aside
            or self.size < 3
            or self.opacity < 0.05
            or color == CLEAR
        ):
            return False
        return (
            self.back is None
            or max(abs(a - b) for a, b in zip(color, self.back, strict=True)) > _ALIKE
        )


@dataclass(frozen=True)
class _Element:
    name: str
    attributes: dict[str, str]
    names: frozenset[str]
    look: _Look = field(default_factory=_Look)


def _legacy(value: str) -> Color | None:
    """A colour in an attribute: #ffffff, ffffff or white."""
    word = value.strip().lower()[:VALUE]
    color = _color(word) or (_color(f"#{word}") if len(word) == 6 else None)
    return color if isinstance(color, tuple) and color != CLEAR else None


def _drawn(element: _Element, around: _Look, own: dict[str, Any]) -> _Look:
    """How an element looks, inside of something that looks like `around`. `own`: what the rules and
    its style say of it."""
    name, attributes = element.name, element.attributes
    color = around.color
    if name == "a" and "href" in attributes:
        color = around.link  # it doesn't take the colour around it
    if name in ("font", "body"):
        color = _legacy(attributes.get("color" if name == "font" else "text", "")) or color
    back = _legacy(attributes.get("bgcolor", "")) or around.back
    said = own.get("color", color)
    color = around.color if said == SAME else said
    fill = own.get("fill", around.fill)
    fill = around.fill if fill == SAME else fill
    if (paper := own.get("back")) not in (None, SAME, CLEAR):
        back = paper
    if own.get("image") or attributes.get("background"):
        back = None
    how, of = own.get("size", ("times", 1))
    visibility = own.get("visibility", "inherit")
    indent = own.get("indent")
    cut = {own.get(key) for key in ("overflow", "overflow-x", "overflow-y")} & {
        "hidden",
        "clip",
        "scroll",
        "auto",
    }
    return _Look(
        gone=around.gone or _gone(name, attributes, own, bool(cut)),
        unseen=around.unseen if visibility in ("inherit", "unset") else visibility in ("hidden", "collapse"),
        aside=around.aside if indent is None else indent < -400 or bool(cut) and indent > 400,
        size=min(1000.0, of if how == "is" else around.size * of),
        opacity=around.opacity * min(1.0, own.get("opacity", 1.0)), color=color, fill=fill, back=back,
        link=_legacy(attributes.get("link", "")) or around.link if name == "body" else around.link,
    )  # fmt: skip


def _gone(name: str, attributes: dict[str, str], own: dict[str, Any], cut: bool) -> bool:
    if name in _UNDRAWN or own.get("display") == "none" or own.get("skipped"):
        return True
    if (
        "hidden" in attributes
        and "display" not in own
        or name == "dialog"
        and "open" not in attributes
    ):
        return True
    if cut and any(abs(own.get(side, 1000.0)) < 2 for side in _BOXES):
        return True
    placed = own.get("position") in ("absolute", "fixed", "relative", "sticky")
    if (
        own.get("clip-path")
        or own.get("transform")
        or own.get("filter")
        or own.get("clip")
        and placed
    ):
        return True
    return any(own.get(side, 0.0) < -400 for side in (_SIDES if placed else _SIDES[4:]))


# --------------------------------------------------------------------------------- the page


class _Page:
    def __init__(self, sheet: _Sheet):
        self.sheet = sheet
        self.stack: list[_Element] = []
        self.opened: Counter[str] = Counter()
        self.work = WORK

    @property
    def look(self) -> _Look:
        return self.stack[-1].look if self.stack else _Look()

    def open(self, name: str, attributes: dict[str, str]) -> None:
        if len(self.stack) >= DEEP:  # nobody writes this, and mi can't tell what is seen inside it
            raise _TooMuch
        named, style = attributes.get("class", ""), attributes.get("style", "")
        self._pay(1 + (len(named) + len(style)) // 16)  # one that goes on is opened many times
        names = {f".{word}" for word in named.lower().split()}
        if word := attributes.get("id", "").strip().lower():
            names.add(f"#{word}")
        element = _Element(name, attributes, frozenset(names))
        look = _drawn(element, self.look, self._own(element))
        self.stack.append(dataclasses.replace(element, look=look))
        self.opened[name] += 1

    def _pay(self, work: int) -> None:
        self.work -= work
        if self.work < 0:
            raise _TooMuch

    def _own(self, element: _Element) -> dict[str, Any]:
        """What holds for this element, of all that its style and the rules say."""
        best: dict[str, tuple[Rank, Any]] = {}

        def add(settings: Settings, weight: int) -> None:
            for what, (important, order, meaning) in settings.items():
                rank = (important, weight, order)
                if what not in best or rank >= best[what][0]:
                    best[what] = (rank, meaning)

        for key in (element.name, "*", *element.names):
            for rule in self.sheet.rules.get(key, ()):
                self._pay(5 if rule.chain[0].tests else 1)
                if rule.chain[0].takes(element) and self._inside(rule.chain[1:]):
                    self._pay(len(rule.settings))
                    add(rule.settings, rule.weight)
        if style := element.attributes.get("style"):
            add(_settings(_uncommented(style), 0), 1_000_000_000)
        return {what: meaning for what, (_, meaning) in best.items()}

    def _inside(self, chain: tuple[_Compound, ...]) -> bool:
        """Whether what is open around it is what the selector wants, from the inside out."""
        at = len(self.stack)
        for compound in chain:
            while True:
                at -= 1
                self._pay(5 if compound.tests else 1)
                if at < 0:
                    return False
                if compound.takes(self.stack[at]):
                    break
        return True

    def close(self, to: int) -> None:
        """End the element at `to` and all inside it. Those that go on, go on."""
        ended = self.stack[to:]
        del self.stack[to:]
        for element in ended:
            self.opened[element.name] -= 1
        again = []
        for n, element in enumerate(ended):
            if element.name in _BOUNDS:
                break
            if n and element.name in _GO_ON:
                again.append(element)
        for element in again:
            self._pay(20)
            self.open(element.name, element.attributes)

    def end(self, names: Iterable[str], bounds: Iterable[str]) -> None:
        """Close the outermost of `names` that is open and not past one of `bounds`."""
        if not any(self.opened[name] for name in names):
            return
        place = None
        self._pay(len(self.stack) // 8)
        for n in range(len(self.stack) - 1, -1, -1):
            if self.stack[n].name in names:
                place = n
            elif self.stack[n].name in bounds:
                break
        if place is not None:
            self.close(place)


def read(raw: str) -> tuple[list[str], list[str], bool]:
    """The texts of a page that a reader sees, in order, where its links go, and whether mi read it to
    its end. A link is in the text by its words alone: its address can say anything, and nobody sees it."""
    raw = raw.replace("\0", "")
    out: list[str] = []
    links: list[str] = []
    sheet = _Sheet()
    page, last = _Page(sheet), ""
    try:
        for kind, name, more in _tokens(raw) if "<style" in raw.lower() else ():
            if (
                kind == "raw"
                and name == "style"
                and more.get("type", "").strip().lower() in ("", "text/css")
            ):
                if _for_everybody(f"@media {more.get('media', '').lower()}"):
                    sheet.read(more["text"])
        for step, (kind, name, more) in enumerate(_tokens(raw)):
            if step >= STEPS:
                raise _TooMuch
            if kind == "text":
                if page.look.seen:
                    last = _add(out, name, last)
            elif kind == "start":
                _start(page, out, links, name, more)
            elif kind == "end":
                if name in _BLOCKS:
                    out.append("\n")
                if page.opened[name]:
                    place = len(page.stack) - 1
                    while page.stack[place].name != name:
                        place -= 1
                    page.close(place)
    except _TooMuch:
        return [*out, f"\n{NO_FURTHER}"], links, False
    return out, links, True


def _add(out: list[str], text: str, last: str) -> str:
    """One more stretch of text; gives it back to compare the next one with."""
    from mi_bot.scrub import is_label

    text = re.sub(r"\s+", " ", _unescaped(text))
    if not text.strip():
        out.append(text)
        return last
    # "API key" in a cell of its own, and then the key: the scrubber looks for this mark
    if len(last) < VALUE and is_label(last) and not text.lstrip().startswith(":"):
        out.append(": ")
    out.append(text)
    return text.strip()


def _start(
    page: _Page, out: list[str], links: list[str], name: str, attributes: dict[str, str]
) -> None:
    if name in _BLOCKS or name == "br":
        out.append("\n")
    if name in ("td", "th"):
        out.append(" ")
    if name in _ENDS:
        page.end(*_ENDS[name])
    elif name in _BLOCKS:
        page.end(*_P_ENDS)
    link = attributes.get("href", "").strip()
    if len(links) < LINKS and link[:8].lower().startswith(("http://", "https://")):
        links.append(link)
    if name in _VOID or name in _RAW:
        return
    page.open(name, attributes)
    if name == "li" and page.look.seen:
        out.append("- ")
