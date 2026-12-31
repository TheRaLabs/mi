"""What a reader sees of a mail that is a page of HTML (docs/sdlc/mail/spec.md E6).

A mail is written by a stranger, and an agent reads all of what it is given. Orders to an agent are put
where a person doesn't see them, so what HTML and CSS hide by the usual ways is left out here.

mi reads the page itself: Python's parser takes quadratic time for some broken pages in the versions
people have, and knows nothing of what is inside what. This one makes a tree of the tags as a browser
does (https://html.spec.whatwg.org/multipage/parsing.html), also of tags that are missing or crossed,
since that decides what is hidden. It was compared with a browser on some thousand random pages
(tests/test_mail_text.py has what came of it), and it still only guesses where things are on the page.

**One mail must not cost more than a mail.** Every step ends further on in the text, and what an element
is compared with is counted. **Past any limit nothing more is shown,** since it may be hidden.
"""

from __future__ import annotations

import dataclasses
import html
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from html.entities import html5
from itertools import chain, combinations
from typing import Any

from mi_bot.mailstyle import (
    ALL,
    BLACK,
    BLANKS,
    BREAKS,
    CLEAR,
    CUTS,
    FIRST,
    FREE,
    HIDERS,
    KINDS,
    LINK,
    MARGINS,
    MAYBE,
    OWN,
    SAME,
    SIDES,
    STRANGE,
    SURE,
    VALUE,
    WHITE,
    As,
    Color,
    Compound,
    Settings,
    Sheet,
    TooMuch,
    for_whom,
    is_own,
    is_wide,
    legacy_color,
    lower,
    of_style,
    room_of,
)

STEPS = 60_000  # tags and stretches of text that mi reads. Long newsletters have 10,000
WORK = (
    3_000_000  # for all of a mail: comparisons of elements with rules, and elements that are drawn
)
DEEP = 256  # elements inside each other. Browsers stop near 512, mails have about 60
LINKS = 500
NO_FURTHER = "(mi read no further)"
# In what `read` gives: a text ends here before its end, and a space and a line that are part of a text.
# None of the three is in a mail's own text
CUT, SPACE, LINE = "\0", "\uf8f0", "\uf8f1"
_NOTHING = "\uf8f2"  # where the page has a NUL, which is no letter, and makes a word another one
_MARKS = dict.fromkeys(map(ord, (CUT, SPACE, LINE, _NOTHING)))
_HEAD = frozenset(
    {
        "base",
        "basefont",
        "bgsound",
        "link",
        "meta",
        "noframes",
        "noscript",
        "script",
        "style",
        "template",
        "title",
    }
)
# what a <style> in one of these holds for isn't plain
_APART = frozenset({"template", "select", "svg", "math", "frameset", "object", "noscript"})
_KEPT = {**dict.fromkeys(map(ord, " \t\xa0"), SPACE), ord("\n"): LINE}

# ------------------------------------------------------------------------------- the tags

# (its spaces are these five. A name may begin with =, and U+2003 is a letter as any other)
_TAG_NAME = re.compile(rf"[a-zA-Z][^{BLANKS}/>]*")
_ATTRIBUTE = re.compile(rf"[{BLANKS}/]*([^{BLANKS}/>][^{BLANKS}/>=]*)[{BLANKS}]*(=?)[{BLANKS}]*")
_BARE = re.compile(rf"[^{BLANKS}>]*")
_COMMENT_ENDS, _TAG_ENDS, _NO_COMMENT = re.compile("--!?>"), re.compile(">"), re.compile("-?>")
# text, whatever is in it
_RAW = {name: re.compile(rf"</{name}(?=[{BLANKS}/>])", re.I | re.A)
        for name in ("script", "style", "title", "textarea", "xmp", "iframe", "noembed", "noframes")}  # fmt: skip
_VOID = frozenset({"area", "base", "basefont", "bgsound", "br", "col", "embed", "frame", "hr", "img", "input", "keygen", "link", "meta", "param",
                   "source", "track", "wbr"})  # fmt: skip
_BLOCKS = frozenset({"address", "article", "aside", "blockquote", "center", "dd", "details", "dialog", "dir", "div", "dl", "dt",
                     "fieldset", "figcaption", "figure", "footer", "form", "h1", "h2", "h3", "h4", "h5", "h6",
                     "header", "hgroup", "hr", "li", "listing", "main", "menu", "nav", "ol", "p", "plaintext", "pre", "search", "section",
                     "summary", "table", "tr", "ul", "xmp"})  # fmt: skip
# a line apart from what is above
_AIRY = frozenset(
    {"blockquote", "dl", "figure", "h1", "h2", "h3", "h4", "h5", "h6", "ol", "p", "pre", "ul"}
)
_HEADINGS = frozenset({"h1", "h2", "h3", "h4", "h5", "h6"})
# Formats go on after the block they were begun in: what follows <p><font hidden></p> is hidden too
_FORMATS = frozenset(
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
# In these stands nothing but parts of a table. What is there all the same is drawn before the table
_ROWS = frozenset({"table", "tbody", "tfoot", "thead", "tr"})
_CELLS = _ROWS | {"td", "th"}
_PARTS = {"caption": {"table"}, "colgroup": {"table"}, "tbody": {"table"}, "tfoot": {"table"}, "thead": {"table"},
          "tr": {"table", "tbody", "tfoot", "thead"}, "td": _ROWS, "th": _ROWS}  # fmt: skip
_FORGET = frozenset(
    {"applet", "caption", "marquee", "object", "td", "template", "th"}
)  # no format goes on past these
_SCOPE = _FORGET | {"html", "table"}
_SPECIAL = _BLOCKS | _SCOPE | _ROWS | {"body", "button", "colgroup", "frameset", "listing", "noscript", "plaintext", "select"}  # fmt: skip
# never drawn, or only where the thing itself can't be. Of a list to choose from one line is seen, and
# <noscript> is seen in some mail programs and in others not
_UNDRAWN = frozenset({"applet", "audio", "canvas", "datalist", "math", "meter", "noscript", "object", "progress", "rp",
                      "select", "svg", "template", "video"})  # fmt: skip
_NO_BOX = ("none", "table-column", "table-column-group")
# Nothing but their own end ends these. (Whether something else does is up to the mail program)
_HOLDS = frozenset({"math", "noscript", "select", "svg"})
_OF_LINES = frozenset({"listing", "pre"})
_LETTERS = {"small": 0.83, "sub": 0.83, "sup": 0.83, "big": 1.2, "h1": 2, "h2": 1.5, "h3": 1.17, "h5": 0.83, "h6": 0.67}  # fmt: skip
# Python reads no number of over 4,300 digits, and no letter has one of over seven
_LONG_NUMBER = re.compile(r"&#(?:[0-9]{8,}|[xX][0-9a-fA-F]{8,});?")
_SPACED = (" ", "\t", "\n", "\r", "\f")  # what a browser takes for one space
_SPACES = re.compile(r"[ \t\n\r\f]+")

Step = tuple[str, str, dict[str, str]]
# How many letters of a text a reader sees, -1 where a box is cut off before the first, and what is kept of
# its spaces. For a tag whether what it opens is seen
Seen = tuple[int, str]


def _spaced(text: str, kept: str) -> str:
    """The text with the spaces and the lines that a browser leaves in it."""
    if kept == ALL:
        return text
    if kept == BREAKS and "\n" in text:
        first, *between, last = (_SPACES.sub(" ", line) for line in text.split("\n"))
        return "\n".join(
            [first.rstrip(" "), *(line.strip(" ") for line in between), last.lstrip(" ")]
        )
    return _SPACES.sub(" ", text)


def _unescaped(text: str) -> str:
    return html.unescape(_LONG_NUMBER.sub("\ufffd", text)) if "&" in text else text


def _in_attribute(value: str) -> str:
    """There &quotx is no quote: a name without its ; ends the word, or it is none."""
    if "&" not in value:
        return value

    def letter(said: re.Match[str]) -> str:
        if said[1]:
            return _unescaped(said[0])
        name, ends = said[2], said[3]
        known = f"{name}{ends}" in html5 and (ends or not value.startswith("=", said.end()))
        return html5[name + ends] if known else said[0]

    return _CHARACTER.sub(letter, value)


_CHARACTER = re.compile(r"&(?:(#(?:[xX][0-9a-fA-F]+|[0-9]+);?)|([a-zA-Z0-9]+)(;?))")


def _tokens(raw: str) -> Iterator[Step]:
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
            word = lower(name[0])
            word = "img" if word == "image" else word
            if end >= 0 and after == "/":
                yield "end", word, {}
            elif end >= 0:
                yield "start", word, attributes
                if word == "plaintext":  # and no tag ends that
                    yield "text", raw[end:].replace("&", "&amp;"), {}
                    return
                if close := _RAW.get(word):
                    if word == "script":
                        stop = _script_ends(raw, end)
                    else:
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


_IN_SCRIPT = re.compile(rf"<!--|-->|<(/?)script(?=[{BLANKS}/>])", re.I | re.A)


def _script_ends(raw: str, at: int) -> int:
    """Where a script ends. One in <!-- and <script> isn't its own, and with none of its own it never does."""
    noted = inner = False
    for mark in _IN_SCRIPT.finditer(raw, at):
        if mark[0] == "<!--":
            noted = True
        elif mark[0] == "-->":
            noted = inner = False
        elif mark[1]:
            if not inner:
                return mark.start()
            inner = False
        else:
            inner = noted
    return len(raw)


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
        found.setdefault(lower(one[1]), _in_attribute(value))


# ---------------------------------------------------------------------- how an element looks


@dataclass(frozen=True)
class _Look:
    """How text at this place is drawn, as far as it matters to whether anyone sees it."""

    gone: bool = False  # with all that is inside
    shut: bool = False  # in a <details> that is closed, of which only the first <summary> is seen
    unseen: bool = False  # visibility: what is inside can take it back
    aside: bool = False  # pushed off the page by what stands before it
    indented: bool = False  # off the page
    block: bool = True  # and not a part of a line. Where it is drawn as none, it is no block
    size: float = 16.0  # of the letters
    scale: float = 1.0  # and by how much all of it is made smaller
    opacity: float = 1.0
    color: Color = BLACK
    fill: Color | None = None  # in place of the colour, where a browser knows it
    paper: tuple[Color, ...] | None = (WHITE,)  # the colours behind it. None: a picture
    link: Color = LINK
    line: float | None = None  # the height of one, where it is set
    spacing: float = 0.0  # between two letters
    words: float = 0.0  # and more of it between two words
    room: float = 1200.0  # how wide it can be
    nowrap: bool = False
    kept: str = ""  # of the spaces and lines of a text
    cut: bool = False  # what is too wide is cut off
    tight: bool = False  # and the box is small, so what is moved in it may be out of it
    left: bool = False  # it is written to the left, and what is too wide goes over that edge
    flat: bool = False  # in a box that is cut off, and only as high as what stands in it
    odd: bool = False  # something is said of it that may change how much room it has or takes, and isn't read here
    wide: bool = False  # its letters may be wider than those of most fonts
    tall: float = FREE  # how high it is made, where it is

    @property
    def seen(self) -> bool:
        color = self.color if self.fill is None else self.fill
        if (
            self.gone
            or self.shut
            or self.unseen
            or self.aside
            or self.indented
            or self.opacity < 0.05
            or color == CLEAR
        ):
            return False
        if self.size * self.scale < 3 or min(self.spacing, self.words) < -0.3 * self.size:
            return False
        return self.paper is None or any(
            back != STRANGE and _apart(color, back) for back in self.paper
        )

    @property
    def high(self) -> float:
        """The height of a line."""
        return 1.2 * self.size if self.line is None else self.line


def _apart(one: Color, other: Color) -> bool:
    """Whether anybody can read a text in one of these on the other."""
    return max(abs(a - b) for a, b in zip(one, other, strict=True)) > 16


_PIXELS = re.compile(r"\s*(\d{1,4})(?:px)?\s*")
_RUNS = re.compile(rf"([^ {SPACE}]*)[ {SPACE}]*")
# up to which letter -> how wide they are at most, for their height. Of the others nobody knows
_WIDTHS = ((0x02FF, 0.0), (0x036F, 0.0), (0x06FF, 1.1), (0x1FFF, 1.6), (0x200A, 1.0), (0x200F, 0.0), (0x2BFF, 1.5), (0x2E7F, None),
           (0xA4CF, 1.1), (0xABFF, None), (0xD7FF, 1.1), (0xF8EF, None), (0xF8F2, 0.62), (0xFAFF, None), (0xFB06, 1.1), (0xFDFF, None),
           (0xFE0F, 0.0), (0xFEFF, None), (0xFFEF, 1.1), (0x1EFFF, None), (0x1FAFF, 1.6))  # fmt: skip
_NARROW = frozenset("abcdefghijklnopqrstuvxyz0123456789 .,:;!?'\"()[]{}/\\|-_*^`~$#\xa0")


def _width(sign: str, look: _Look) -> float:
    """How wide a letter is, at most."""
    if sign in _NARROW:
        wide: float | None = 0.64
    elif sign < "\u0300":
        wide = 1.05
    else:
        wide = next((wide for last, wide in _WIDTHS if ord(sign) <= last), None)
    if wide is None:
        return FREE
    more = look.spacing + (look.words if sign in f" \xa0{SPACE}" else 0.0)
    return wide * look.size * (1.8 if look.wide else 1) + max(0.0, more)


@dataclass(eq=False)
class _Element:
    name: str
    attributes: dict[str, str]
    names: frozenset[str]
    low: frozenset[str]  # the same in small letters
    before: tuple[_Element, ...] = ()  # what may stand right before it
    last: _Element | None = None  # of what is in it
    own: dict[str, Any] = field(default_factory=dict)  # what its style and the rules say
    parent: _Element | None = None
    since: int = 0  # the step that opened it
    columns: list[float] = field(default_factory=list)  # of a table: how narrow each can be made
    column: int = -1  # and which of them is written
    summed: bool = False  # a <details> whose <summary> has come
    look: _Look = field(default_factory=_Look)
    limit: float = FREE  # the height that a box is cut off at
    used: float = 0.0  # and how much of that is taken by what stands in it, near enough


def _drawn(element: _Element, around: _Look, own: dict[str, Any]) -> _Look:
    """How an element looks, inside of something that looks like `around`. `own`: what the rules and
    its style say of it."""
    name, attributes = element.name, element.attributes
    how, of = own.get("size", ("times", _LETTERS.get(name, 1)))
    size = min(1000.0, of if how == "is" else around.size * of)
    how, of = own.get("line", ("is", around.line))
    line = of if how == "is" else of * size
    cut, wide, high = _box(name, own)
    odd = around.odd or _is_odd(own)
    cut |= odd and name in _CELLS and _is_cut(own)  # by `table-layout: fixed`, say
    room = around.room if wide >= FREE else min(around.room, wide)
    tall = min(high, around.tall * own["tall"]) if "tall" in own and around.tall < FREE else high
    if cut or around.cut:
        room *= own.get("share", 1.0)
    if (cut or around.cut) and _is_block(name, own):
        room = max(0.0, room - _beside(name, own))
    indent = own.get("indent")
    push = max(own.get("padding-left", 0.0), own.get("margin-left", 0.0), indent or 0.0)
    grows = own.get("height", FREE) >= FREE or name in _CELLS  # as high as what stands in it
    nothing = min(room, high) < 4 or grows and line is not None and line < 2 or push > room - 2  # fmt: skip
    visibility = own.get("visibility", "inherit")
    gone = (
        around.gone
        or _gone(name, attributes, own)
        or around.flat
        and own.get("position") == "absolute"
        or cut
        and nothing
        or around.cut
        and (
            name == "button"  # its text is in its middle, wherever that is
            or _given(name, attributes, own)
            > around.room + 3  # it goes on where the box is cut off
        )
    )
    left = (
        own.get("direction", lower(attributes.get("dir", "")) or ("rtl" if around.left else ""))
        == "rtl"
    )
    pushed = sum(
        max(0.0, own.get(what, 0.0)) for what in ("padding-left", "margin-left", "border-left")
    ) + max(0.0, indent or 0.0)
    if around.cut or cut:
        gone = gone or pushed > 0 and pushed + 30 > room
    if around.cut:
        gone = gone or _moved(own) > (3 if around.tight else 40)
        gone = gone or around.tight and own.get("margin-right", 0.0) > 60
    gone = gone or left and min(wide, room) < 40
    block = not gone and _is_block(name, own)
    away = indent is not None and (
        indent + max(0.0, own.get("margin-left", 0.0)) + max(0.0, own.get("padding-left", 0.0))
        < -100
        or (cut or around.cut)
        and indent > min(400.0, room)
    )
    return _Look(
        gone=gone, shut=around.shut or name == "details" and "open" not in attributes, block=block, aside=around.aside,
        unseen=around.unseen if visibility == "inherit" else visibility in ("hidden", "collapse"),
        indented=away or around.indented and (indent is None or not block),  # it counts for a block alone
        size=size, scale=around.scale * min(1, own.get("scale", 1) * own.get("shrink", 1) * own.get("zoom", 1)), line=line, spacing=own.get("spacing", around.spacing), words=own.get("words", around.words), room=room,
        opacity=around.opacity * min(1.0, own.get("opacity", 1.0)), color=_text_color(name, attributes, around, own),
        fill={SAME: around.fill, OWN: None}.get(said := own.get("fill", SAME), said), paper=_paper(name, attributes, around, own),
        link=legacy_color(attributes.get("link", "")) or around.link if name == "body" else around.link,
        nowrap=_as_said(own.get("nowrap"), _unwrapped(name, attributes) or around.nowrap, around.nowrap),
        kept=_as_said(own.get("kept"), ALL if name in _OF_LINES else around.kept, around.kept), cut=cut or around.cut, tight=around.tight or cut and min(high, wide) < 200, left=left, flat=grows if cut else around.flat,
        odd=odd, tall=tall, wide=around.wide or own.get("wide", False) or name == "font" and is_wide(attributes.get("face", "arial")),
    )  # fmt: skip


def _is_block(name: str, own: dict[str, Any]) -> bool:
    display = own.get("display")
    if own.get("all") or display == "contents":
        return False
    return (
        name in _BLOCKS or name in _CELLS if display is None else not display.startswith("inline")
    )


def _as_said(said: Any, usual: Any, around: Any) -> Any:
    return usual if said is None else around if said == SAME else said


def _unwrapped(name: str, attributes: dict[str, str]) -> bool:
    if name in ("td", "th"):
        return "nowrap" in attributes
    return name == "nobr" or name in _OF_LINES and "wrap" not in attributes


def _text_color(name: str, attributes: dict[str, str], around: _Look, own: dict[str, Any]) -> Color:
    said = own.get("color")
    if said == SAME:
        return around.color
    if said is not None and said != As.USUAL.name:
        return said
    if name == "a" and "href" in attributes:
        return around.link  # it doesn't take the colour around it
    legacy = legacy_color(attributes.get({"font": "color", "body": "text"}.get(name, ""), ""))
    return legacy if legacy and said is None else around.color


_PAINTED = _CELLS | {"body"}  # those that have a paper of their own in an attribute


def _paper(
    name: str, attributes: dict[str, str], around: _Look, own: dict[str, Any]
) -> tuple[Color, ...] | None:
    painted = attributes if name in _PAINTED else {}
    if own.get("image", ()) != ():
        return own["image"]  # None for a picture
    if "image" not in own and painted.get("background"):
        return None
    if (back := own.get("back")) not in (None, SAME, CLEAR):
        return (back,)
    legacy = legacy_color(painted.get("bgcolor", ""))
    return (legacy,) if legacy and back is None else around.paper


_SHAPES = (
    "transform",
    "shrink",
    "shifted",
    "translate",
    "moved",
    "rotate",
    "scale",
    "zoom",
    "indent",
)
_PLAIN = frozenset(
    {"none", "contents", "block", "inline", "inline-block", "list-item", "flow-root"}
)
_ASIDE = (
    "padding-left",
    "padding-right",
    "margin-left",
    "margin-right",
    "border-left",
    "border-left",
)
_LISTS = frozenset({"ul", "ol", "menu", "dir", "dd", "blockquote", "figure"})
# what has a size of its own, or one that depends on more than its text
_THINGS = frozenset(
    "img image picture video audio canvas svg math iframe object embed applet input textarea select button meter progress table hr "
    "fieldset marquee frameset".split()
)


def _is_odd(own: dict[str, Any]) -> bool:
    """Whether mi can't tell how much room there is in it, or how much its text takes."""
    display = own.get("display", "block")
    if display == "-webkit-box" and "line-clamp" in own:
        display = "block"
    return (
        own.get("odd", False)
        or display not in _PLAIN
        and not display.startswith("table")
        or any(own.get(what, FIRST[what]) not in (FIRST[what], None) for what in _SHAPES)
    )


def _beside(name: str, own: dict[str, Any]) -> float:
    """How much of a line is taken by what is left free at both ends of it."""
    usual = 40.0 * (name in _LISTS) * (1 + (name in ("blockquote", "figure")))
    return usual + sum(max(0.0, own.get(what, 0.0)) for what in _ASIDE)


def _is_simple(attributes: dict[str, str], own: dict[str, Any]) -> bool:
    """Whether an image is as large as it is made, and stands where a word would."""
    around = attributes.keys() & {"hspace", "vspace", "border", "align"}
    return (
        all(attributes[each] == "0" for each in around)
        and not _is_odd(own)
        and _beside("", own) <= 6
        and own.keys().isdisjoint(("share", "tall"))
    )


def _given(name: str, attributes: dict[str, str], own: dict[str, Any]) -> float:
    """How wide something is made that may be wider than what it stands in."""
    if name in ("table", "td", "th", "img") and "width" not in own:
        wide = re.match(r"\s*(\d{1,6})(?![\d.]*%)", attributes.get("width", ""))
        return min(float(wide[1]) if wide else 0.0, own.get("max-width", FREE))
    wide = min(own.get("width", FREE), own.get("max-width", FREE))
    return 0.0 if wide >= FREE or "width" not in own else wide


def _is_cut(own: dict[str, Any]) -> bool:
    return not {own.get(key) for key in ("overflow-x", "overflow-y")}.isdisjoint(CUTS)


def _box(name: str, own: dict[str, Any]) -> tuple[bool, float, float]:
    """Whether a box is cut off, and how wide and how high it is made. A cell of a table is never
    smaller than what is in it."""
    cut = _is_cut(own)
    if name in _CELLS and own.get("display", "table-cell").startswith("table"):
        return cut and "max-width" in own, own.get("max-width", FREE), FREE
    wide, high = (
        min(own.get(side, FREE), own.get(f"max-{side}", FREE)) for side in ("width", "height")
    )
    return cut, wide, min(high, own.get("line-clamp", FREE))


def _moved(own: dict[str, Any]) -> float:
    """How far something is drawn from where it would be, in pixels, and near enough."""
    placed = own.get("position", "static") != "static"
    back = max(-own.get(side, 0.0) for side in (*MARGINS, "margin-bottom"))
    sides = max(abs(own.get(side, 0.0)) for side in SIDES) if placed else 0.0
    grown = (own.get("scale", 1.0) - 1) * 300
    return max(back, sides, grown, *(own.get(what, 0.0) for what in ("moved", "shifted", "raised")))


def _gone(name: str, attributes: dict[str, str], own: dict[str, Any]) -> bool:
    if name in _UNDRAWN or own.get("display") in _NO_BOX or own.get("skipped") == "hidden":
        return True
    if lower(attributes.get("hidden", "")) == "until-found":
        return True
    if ("hidden" in attributes or "popover" in attributes) and "display" not in own:
        return True
    if name == "dialog" and "open" not in attributes:
        return True
    placed = own.get("position") in ("absolute", "fixed", "relative", "sticky")
    if any(own.get(key) for key in HIDERS):
        return True
    if placed and (own.get("clip") or max(own.get("right", 0.0), own.get("bottom", 0.0)) > 900):
        return True
    if any(own.get(side, 0.0) < -400 for side in (*MARGINS, *(SIDES if placed else ()))):
        return True
    # mi can't tell where a box stands. Such a one stands at the edge of the page, or of another
    left = own.get("margin-left", 0.0) + (own.get("left", 0.0) if placed else 0.0)
    if own.get("position") in ("absolute", "fixed"):
        return left < -20 or own.get("top", 0.0) + own.get("margin-top", 0.0) < -8
    if placed and max(-own.get("top", 0.0), own.get("bottom", 0.0)) > 40:
        return True
    return left < -150 or placed and own.get("right", 0.0) > 150


# --------------------------------------------------------------------------------- the page


_Best = dict[str, tuple[tuple[bool, int, int], Any]]
STYLE = 1_000_000_000  # how much an element's own style says: more than any selector


def _add(best: _Best, settings: Settings, weight: int) -> None:
    for what, (important, order, meaning) in settings.items():
        if meaning is As.LAYER:
            if weight == STYLE:
                continue
            meaning = As.USUAL
        rank = (important, weight, order)  # the highest one holds
        if what not in best or rank >= best[what][0]:
            best[what] = (rank, meaning)


_COLORS = ("color", "fill", "back", "image")
_LEAST = ("opacity", "scale", "shrink", "zoom", "spacing", "indent", "height", "max-height", "width", "max-width", "line-clamp",
          "left", "top", *MARGINS, "margin-bottom")  # fmt: skip


def _badness(what: str, said: Any, around: _Look) -> float:
    """How much a setting hides, to compare it with another of its kind."""
    if what == "size":
        return -said[1] * (1 if said[0] == "is" else around.size)
    if what == "visibility":
        return float(
            around.unseen if said in ("inherit", "unset") else said in ("hidden", "collapse")
        )
    if what in _LEAST:
        return -said
    if what in ("right", "bottom"):
        return abs(said)
    if what in HIDERS or what == "clip":
        return float(said)
    return float(said in ("none", "hidden", "clip", "absolute", "fixed"))


def _worst(sure: _Best, doubted: list[tuple[int, Settings]], around: _Look) -> dict[str, Any]:
    """Of each thing that rules say which may hold and may not, what hides most. Each of them can be the only
    one, and there can be none: then it is as around it."""
    worst: dict[str, tuple[float, Any]] = {}
    usual = {"size": ("times", 1), "visibility": "inherit"}
    for weight, settings in doubted:
        for what, (important, order, said) in settings.items():
            if what in _COLORS or what in ("line", "kept", "nowrap"):
                continue
            there = sure.get(what)
            if there and there[0] > (important, weight, order):
                continue
            before = there[1] if there and not isinstance(there[1], As) else usual.get(what)
            for one in (before, said):
                if one is not None and (
                    what not in worst or _badness(what, one, around) > worst[what][0]
                ):
                    worst[what] = _badness(what, one, around), one
    return {what: said for what, (_, said) in worst.items()}


def _of(best: _Best, parent: dict[str, Any]) -> dict[str, Any]:
    own = {what: meaning for what, (_, meaning) in best.items() if meaning is not As.USUAL}
    for what, meaning in own.items():
        if meaning is As.PARENT:
            own[what] = parent.get(what, FIRST[what])
    return own


def _firm(settings: Settings, parent: dict[str, Any]) -> Settings:
    """Of a rule that may hold and may not, what it says itself, and not what it takes back."""
    return {
        what: (important, order, parent.get(what, FIRST[what]) if meaning is As.PARENT else meaning)
        for what, (important, order, meaning) in settings.items()
        if meaning not in (As.USUAL, As.LAYER)
    }


class Budget:
    """What one mail may cost, for all its parts and for everybody who may read it. `check` raises when the
    call that waits for it is over."""

    def __init__(self, check: Callable[[], None] | None = None):
        self.left, self._check, self._next = WORK, check, WORK

    def pay(self, work: int) -> None:
        self.left -= work
        if self.left < 0:
            raise TooMuch
        if self.left <= self._next:
            self._next = self.left - 50_000  # some hundredths of a second
            if self._check:
                self._check()


class _Page:
    """What is open at a place in the text, as a browser has it. `old`: as browsers read a page without
    a <!doctype>, where a table can stand in a <p>. Which it is, is up to the mail program. `maybe`:
    with the rules that may hold and may not."""

    def __init__(
        self,
        sheet: Sheet,
        tops: dict[str, dict[str, str]],
        reader: int,
        old: bool,
        maybe: bool,
        budget: Budget,
    ):
        self.reader, self._pay = 1 << reader, budget.pay
        self.looks: dict[tuple[str, int], tuple[_Look, _Look]] = {}  # of plain elements
        self.sheet, self.old, self.maybe, self.unsure = sheet, old, maybe, False
        self.doubted = False  # whether a rule was met that may hold and may not
        self.awaited = set(sheet.before)  # what some rules want to stand before, and is yet to come
        self.at = 0  # the step that is read
        self.begun = False  # whether anything came that isn't a part of the head
        self.said = False  # or any text
        self.texts: list[tuple[int, _Element]] = []  # those that were seen, and what they are in
        self.taken: set[int] = set()  # and that aren't any more, since a later tag moved them
        self.latest: _Element | None = None  # that was opened
        self.ended: _Element | None = None
        self.stack: list[_Element] = []
        # the formats that were begun and not ended, also those whose block has ended. None: a cell begins
        self.formats: list[_Element | None] = []
        self.boxes: list[_Element] = []  # the open ones that are cut off at some height
        self.across = 0.0  # how far the line that is being written has come
        self.pushed = False  # and whether that is somewhere off the page
        # the last step with something in a box that is cut off that takes room, and nobody knows how much
        self.odd, self.odd_line = -1, False  # and whether that is in this line
        self.floats = False  # whether anything stands beside the lines
        self.tables: list[_Element] = []  # the open ones in a box that is cut off
        self._open("html", tops["html"])  # they are there without their tags too
        self._open("body", tops["body"])

    @property
    def here(self) -> _Element:
        """What a text is in that comes now. In a table and in no cell, it is drawn before the table."""
        at = len(self.stack)
        while at > 1 and self.stack[at - 1].name in _ROWS:
            at -= 1
        return self.stack[at - 1]

    @property
    def look(self) -> _Look:
        return self.here.look

    # -- text, and where it is in a box that is cut off

    def text(self, text: str) -> Seen:
        """What a reader sees of a text here."""
        self._go_on()
        self.said |= bool(text.strip(BLANKS))
        self.begun |= self.said
        look = self.look
        if look.kept and "\t" in text:
            self.odd, self.odd_line = self.at, True
        text = _spaced(text, look.kept)
        if self.pushed or not look.seen or not (look.kept or text.strip()):
            return 0, look.kept
        seen, whole = 0, True
        for n, line in enumerate(text.split("\n") if look.kept else [text]):
            if n:
                self.across = 0.0
                self._down(look.high)
                seen += whole
            fits = self._fits(line, look)
            seen += fits if whole else 0
            whole = whole and fits == len(line)
        return seen or (0 if whole else -1), look.kept

    def _fits(self, line: str, look: _Look) -> int:
        """How many of these letters surely fit. In a box that is cut off, a reader sees what fits, and there are
        many ways to make that less than it seems. So mi takes the letters for wide ones, and where anything in the box
        takes room that it can't tell, it shows no more of it."""
        narrow = look.cut and look.nowrap
        if look.cut and not self._has_room(line, look):
            return 0
        if not narrow and not self.boxes:
            if look.cut and self.across > look.room and line[:1] not in (" ", SPACE):
                return 0  # it can't begin a line after what was too long for the last one
            self.across = (self.across + len(line) * 0.55 * look.size) % max(look.room, 1.0)
            return len(line)
        if (
            look.odd
            or self.floats
            or self.sheet.adds
            or narrow
            and (self.odd_line or look.left)
            or self.boxes
            and self.odd > self.boxes[0].since
        ):
            self.across = FREE if narrow else self.across  # and so is what comes right after it
            return 0
        self._pay(len(line) // 8)
        rows = 1.0 if narrow else FREE  # as many lines as there is room for
        for box in self.boxes:
            left = box.limit - 4 - box.used - max(0.0, look.high - look.size) / 2
            rows = min(rows, left // max(look.high, 1.0) + 1 if left >= 0 else 0)
        row, fits = 0, len(line)
        for word in _RUNS.finditer(line):
            wide = [_width(sign, look) for sign in word[0]]
            if (
                not look.nowrap
                and self.across
                and self.across + sum(wide[: len(word[1])]) > look.room
            ):
                row, self.across = row + 1, 0.0
            if row >= rows:
                fits = word.start()
                break
            if self.across + sum(wide) > look.room:
                for n, one in enumerate(wide):
                    self.across += one
                    if self.across > look.room and n < len(word[1]):
                        fits = word.start() + n
                        break
                if fits < len(line):
                    break
            else:
                self.across += sum(wide)
        self._down(row * look.high)
        return fits

    def _has_room(self, line: str, look: _Look) -> bool:
        """Whether the tables that this is in are as wide as there is room for, and no wider. Nothing makes a column
        narrower than its longest word, so words in one can push the next one out of the box."""
        if not self.tables:
            return True
        words = [line] if look.nowrap else line.replace(SPACE, " ").split(" ")
        self._pay(len(line) // 8)
        longest = max(words, key=len)
        wide = 0.8 * sum(_width(sign, look) for sign in longest[:400])
        return self._widen(wide + self.across * look.nowrap)

    def _widen(self, wide: float) -> bool:
        """Something so wide is in the cell that is written."""
        for table in reversed(self.tables):
            if table.column < 0:
                continue
            columns = table.columns
            if wide > columns[table.column]:
                columns[table.column] = wide
            wide = sum(columns)
            self._pay(1 + len(columns) // 8)
            if wide > table.look.room + 3 and table.look.cut and len(columns) > 1:
                self._take_back(table)
                for one in self.stack[self._place(table) :]:
                    one.look = dataclasses.replace(one.look, gone=True)
                self._pay(len(self.stack))
                return False
        return True

    def _place(self, element: _Element) -> int:
        return next((n for n, one in enumerate(self.stack) if one is element), len(self.stack))

    def _down(self, height: float) -> None:
        for box in self.boxes:
            self._pay(1)
            box.used += max(0.0, height)

    def line(self, always: bool) -> None:
        """A new line: a block begins or ends, or <br>, which makes an empty one too."""
        if self.boxes and (always or self.across):
            self._down(self.look.high)
        self.across, self.odd_line = 0.0, False

    # -- elements

    def _open(self, name: str, attributes: dict[str, str]) -> _Element:
        if len(self.stack) >= DEEP:  # nobody writes this, and mi can't tell what is seen inside it
            raise TooMuch
        element = self._new(name, attributes)
        self._draw(element)
        self._came(element)
        if name in _FORGET:
            self.formats.append(None)
        return element

    def _named(self, attributes: dict[str, str]) -> tuple[frozenset[str], frozenset[str]]:
        named, style = attributes.get("class", ""), attributes.get("style", "")
        self._pay(1 + (len(named) + len(style)) // 16)  # a format is opened many times
        names = {f".{word}" for word in _SPACES.split(named) if word}
        if word := attributes.get("id", ""):
            names.add(f"#{word}")
        return frozenset(names), frozenset(map(lower, names))

    def _draw(self, element: _Element) -> None:
        around = self.stack[-1].look if self.stack else _Look()
        if element.name not in _PARTS and self.stack:
            around = self.look
        above = self.stack[-1] if self.stack else None
        if element.name == "summary" and above and above.name == "details" and not above.summed:
            above.summed = True
            around = dataclasses.replace(around, shut=self.stack[-2].look.shut)
        own = self._own(element, around)
        known = None if own or element.attributes else self.looks.get((element.name, id(around)))
        if known is None:
            self._pay(20)
            known = around, _drawn(element, around, own)
            if not own and not element.attributes:  # each <b> looks alike in the same place
                self.looks[element.name, id(around)] = known
        element.look, element.own = known[1], own
        self._measure(element, around)
        element.parent = self.stack[-1] if self.stack else None
        self.pushed &= not element.look.block
        if (
            (own.get("position") not in ("absolute", "fixed") or own.get("all"))
            and (own.get("display") != "none" or own.get("all"))
            and self.stack
        ):
            # <b style="margin-left:-9999px"></b> draws the rest of the line off the page, too
            self.pushed |= (
                not element.look.block and min(own.get(side, 0.0) for side in MARGINS[:2]) < -400
            )
            # and this all that is below it
            if min(own.get("margin-top", 0.0), own.get("margin-bottom", 0.0)) < -400:
                for one in self.stack:  # and below what it stands in, where it comes first there
                    one.look = dataclasses.replace(one.look, aside=True)
                self._pay(len(self.stack))
                # and what is there already, if it comes first in the page, or in a box that it pulls shut
                self._take_back(self.stack[0])
        space = own.get("margin-top", element.look.size if element.name in _AIRY else 0.0)
        space = max(0.0, space) + max(0.0, own.get("padding-top", 0.0)) + own.get("border-top", 0.0)
        self._down(space + own.get("height", 0.0) % FREE)
        cut, _, high = _box(element.name, own)
        high = min(high, element.look.tall)
        element.limit, element.used = high if cut else FREE, max(0.0, own.get("padding-top", 0.0))
        if element.limit < FREE:
            self.boxes.append(element)
        self.stack.append(element)

    def _measure(self, element: _Element, around: _Look) -> None:
        """What it takes of a line, or that nobody knows that."""
        name, attributes, own = element.name, element.attributes, element.own
        if around.cut and name == "table":
            self.tables.append(element)
        elif self.tables and name in ("tr", "td", "th"):
            table = self.tables[-1]
            table.column = table.column + 1 if name != "tr" else -1
            if table.column >= len(table.columns):
                table.columns.append(0.0)
            if name != "tr":
                self._widen(_beside("", own))
        display = own.get("display", "block")
        if around.gone or display == "none":
            return
        aligned = name in _THINGS and lower(attributes.get("align", "")) in ("left", "right")
        self.floats |= aligned or own.get("float", False)
        if not around.cut:
            return
        # what is a block by its name ends the line here, and by its style it may stand in it
        in_line = display.startswith("inline") and (name in _BLOCKS or name in _CELLS)
        self.floats |= in_line or name == "button"
        size = [
            own.get(
                side, room_of(attributes.get(side, "").strip(BLANKS)[:VALUE] or "auto", old=True)
            )
            for side in ("width", "height")
        ]
        if (
            name == "img"
            and _is_simple(attributes, own)
            and all(one is not None and one < FREE for one in size)
        ):
            self.across += size[0]
            self._down(size[1])
            self._widen(size[0])
        elif (
            name in _THINGS
            or _is_odd(own)
            or not _is_block(name, own)
            and _beside("", own) > 0
            or display not in ("block", "inline", "list-item", "contents")
        ):
            self.odd, self.odd_line = self.at, True

    def _take_back(self, element: _Element) -> None:
        """What was seen in it so far isn't."""
        while self.texts and self.texts[-1][0] >= element.since:
            self.taken.add(self.texts.pop()[0])

    def _own(self, element: _Element, around: _Look | None = None) -> dict[str, Any]:
        """What holds for this element, of all that its style and the rules say. Where some of them may hold
        and may not, it is what hides it, if any one of them does, or all together."""
        sure: _Best = {}
        doubted: list[tuple[int, Settings]] = []
        parent = self.stack[-1].own if self.stack else {}
        for key in (element.name, "*", *element.low):
            for rule in self.sheet.rules.get(key, ()):
                self._pay(5 if rule.chain[0].tests else 1)
                if rule.maybe and not self.maybe or not rule.readers & self.reader:
                    continue
                holds = self._takes(rule.chain[0], element)
                if holds and len(rule.chain) > 1:
                    holds = min(holds, self._inside(rule.chain))
                if holds == SURE and not rule.maybe:
                    self._pay(len(rule.settings))
                    _add(sure, rule.settings, rule.weight)
                elif holds:
                    self.doubted = True
                    doubted.append((rule.weight, _firm(rule.settings, parent)))
        if style := element.attributes.get("style"):
            _add(sure, of_style(style), STYLE)
        if not doubted or not self.maybe:
            return _of(sure, parent)
        every = dict(sure)
        for weight, settings in doubted:
            self._pay(2 * len(settings))
            _add(every, settings, weight)
        own = _of(every, parent) | _worst(sure, doubted, around or _Look())
        if around is not None and _drawn(element, around, own).seen:
            rest = {what: said for what, said in own.items() if what not in _COLORS}
            # A colour is no worse than another. It is so on some paper. What a text is written in is one
            # setting, and what it is written on another, so two rules can make it all there is
            inks = [each for each in doubted if not each[1].keys().isdisjoint(_COLORS)]
            if len(inks) > 40:
                raise TooMuch
            for some in chain([()], combinations(inks, 1), combinations(inks, 2)):
                self._pay(25 + len(sure))
                one = dict(sure)
                for weight, settings in some:
                    _add(one, settings, weight)
                colors = rest | {
                    what: said for what, said in _of(one, parent).items() if what in _COLORS
                }
                if not _drawn(element, around, colors).seen:
                    return colors
        return own

    def _takes(self, compound: Compound, one: _Element) -> int:
        holds = compound.takes(one.name, one.names, one.low, one.attributes)
        if not holds or compound.after is None:
            return holds
        if not compound.near:
            return 0 if compound.after in self.awaited else MAYBE
        first = compound.after
        self._pay(3)
        near = any(first.takes(e.name, e.names, e.low, e.attributes) for e in one.before)
        return MAYBE if near else 0

    def _new(self, name: str, attributes: dict[str, str]) -> _Element:
        """An element, with what comes right before it. That is the last in the same place, or, where mi has
        the place wrong, the last of all."""
        element = _Element(name, attributes, *self._named(attributes), since=self.at)
        if self.sheet.before:
            beside = self.stack[-1].last if self.stack else None
            element.before = tuple(one for one in (beside, self.latest, self.ended) if one)
        return element

    def _came(self, element: _Element) -> None:
        self.latest = element
        if len(self.stack) > 1:
            self.stack[-2 if self.stack[-1] is element else -1].last = element
        if self.awaited:
            self._pay(len(self.awaited))
            self.awaited = {one for one in self.awaited if not one.takes(element.name, element.names, element.low, element.attributes)}  # fmt: skip

    def _inside(self, chain: tuple[Compound, ...]) -> int:
        """Whether what is open around it is what the selector wants, from the inside out: SURE, MAYBE or 0.
        `a > b` is looked for in the nearest b alone, and if its a isn't there, there may be another."""
        at, holds, right_above = len(self.stack), SURE, chain[0].child
        for compound in chain[1:]:
            first = True
            while True:
                at -= 1
                self._pay(5 if compound.tests else 1)
                if at < 0:
                    return 0
                one = self.stack[at]
                if took := self._takes(compound, one):
                    holds = min(holds, took if first or not right_above else MAYBE)
                    break
                first = False
            right_above = compound.child
        return holds

    # -- tags (HTML, 13.2.6.4.7: "in body")

    def _find(self, names: Iterable[str], bounds: Iterable[str]) -> int:
        """Where the nearest of `names` is open, if none of `bounds` is nearer; 0 if there is none."""
        for at in range(len(self.stack) - 1, 1, -1):
            name = self.stack[at].name
            if name in names or name in bounds:
                self._pay((len(self.stack) - at) // 8)
                return at if name in names else 0
        self._pay(len(self.stack) // 8)
        return 0

    def _take(self, to: int) -> list[_Element]:
        ended = self.stack[to:]
        del self.stack[to:]
        self.pushed &= not any(element.look.block for element in ended)
        self.ended = ended[0] if ended else self.ended
        for one in ended if self.boxes else ():
            below = one.own.get("margin-bottom", one.look.size if one.name in _AIRY else 0.0)
            self._down(max(0.0, below) + max(0.0, one.own.get("padding-bottom", 0.0)))
        if self.tables:
            self.tables = [table for table in self.tables if not any(table is one for one in ended)]
        if self.boxes:
            self.boxes = [box for box in self.boxes if not any(box is one for one in ended)]
        return ended

    def _cut(self, to: int, own: bool = False) -> None:
        """End what is open from `to` on. With a cell, the formats that were begun in it end too. `own`: by its
        own end."""
        for n in range(len(self.stack) - 1, to - (not own), -1):
            if self.stack[n].name in _HOLDS:
                to = n + 1
                break
        for _ in range(sum(element.name in _FORGET for element in self._take(to))):
            while self.formats and self.formats.pop() is not None:
                pass

    def _go_on(self) -> None:
        """Open those formats again whose block has ended: what comes now is in them too."""
        at = len(self.formats)
        while at and (last := self.formats[at - 1]) is not None and not self._is_open(last):
            at -= 1
        for n in range(at, len(self.formats)):
            self._pay(20)
            before = self.formats[n]
            self.formats[n] = self._open(before.name, before.attributes)

    def _is_open(self, element: _Element) -> bool:
        self._pay(1 + len(self.stack) // 16)
        return any(one is element for one in reversed(self.stack))

    def _end_format(self, name: str) -> None:
        """The end of a format ("adoption agency"). Blocks that were opened in it stay."""
        for _ in range(8):
            at = next((n for n in range(len(self.formats) - 1, -1, -1)
                       if self.formats[n] is None or self.formats[n].name == name), None)  # fmt: skip
            if at is None or self.formats[at] is None:
                self._end_other(name)
                return
            it = self.formats[at]
            self._pay(20 + len(self.stack) // 8 + len(self.formats) // 8)
            place = next((n for n, one in enumerate(self.stack) if one is it), None)
            if place is None:
                del self.formats[at]
                return
            if any(one.name in _SCOPE for one in self.stack[place + 1 :]):
                return
            block = next((n for n in range(place + 1, len(self.stack)) if self.stack[n].name in _SPECIAL), None)  # fmt: skip
            if block is None:
                self._cut(place)
                del self.formats[at]
                return
            going = [
                one for one in self.stack[place + 1 : block] if any(one is f for f in self.formats)
            ]
            for one in going[:-3]:
                self.formats = [f for f in self.formats if f is not one]
            again = _Element(it.name, it.attributes, it.names, it.low, it.before, since=it.since)
            self.formats[next(n for n, f in enumerate(self.formats) if f is it)] = again
            rest = [*going[-3:], self.stack[block], again, *self.stack[block + 1 :]]
            self._take(place)
            self._pay(20 * len(rest))
            for one in rest:  # each is inside of something else now
                self._draw(one)
            self._look_again(rest[len(going[-3:])], again)

    def _look_again(self, block: _Element, again: _Element) -> None:
        """`<b hidden><div>x</b>`: the end of the <b> puts what the block has so far into a <b> of its own. So
        texts that were seen may be hidden now."""
        looks: dict[int, _Look] = {id(block): again.look}
        for n in range(len(self.texts) - 1, -1, -1):
            step, element = self.texts[n]
            if step < block.since:
                break
            inside: list[_Element] = []
            one: _Element | None = element
            while one is not None and id(one) not in looks and len(inside) < DEEP:
                inside.append(one)
                one = one.parent
            self._pay(1 + len(inside) // 4)
            if one is None or id(one) not in looks:
                continue
            look = looks[id(one)]
            for each in reversed(inside):
                self._pay(20)
                look = looks[id(each)] = _drawn(each, look, each.own)
                if each.parent is block:
                    each.parent = again
            if element is block:
                self.texts[n] = step, again
            if not look.seen:
                self.taken.add(step)

    def _end_other(self, name: str) -> None:
        if at := self._find({name}, _SPECIAL - {name}):
            self._cut(at, own=True)

    def start(self, name: str, attributes: dict[str, str]) -> bool:
        """Open an element, with all that its tag ends. False for a tag that a browser passes over."""
        if (
            name in ("html", "head", "body")
            or name in _PARTS
            and not self._find({"table"}, {"template"})
        ):
            return False  # `read` has looked for the first three
        if name == "frameset" and not self.said:  # it comes in place of the body
            raise TooMuch
        if (
            name == "template" and "shadowrootmode" in attributes
        ):  # it says what is seen of what it is in
            self._take_back(self.stack[-1])
            raise TooMuch
        if name == "form" and any(one.name == "form" for one in self.stack):
            return False
        self.begun |= name not in _HEAD
        self._make_room(name)
        if name in _RAW:
            return True
        if name not in _SPECIAL:
            self._go_on()
        if name == "nobr" and self._find({"nobr"}, _SCOPE):
            self._end_format(name)
            self._go_on()
        if name == "br" and self.pushed:
            own = self._own(_Element(name, attributes, *self._named(attributes)))
            self.pushed = (
                self.look.gone
                or "hidden" in attributes
                or bool(own.keys() - {"line", "clear", "size"})
            )
        if name in _VOID and self.sheet.before:
            self._came(self._new(name, attributes))
        if name in _VOID:
            if name == "hr":
                self._down(20.0)
            elif name in _THINGS:
                self.thing(name, attributes)
            return True
        element = self._open(name, attributes)
        if name in _FORMATS:
            alike = [f for f in self._since_cell() if f.name == name and f.attributes == attributes]
            if len(alike) > 2:  # no more than three of a kind go on
                self.formats = [f for f in self.formats if f is not alike[0]]
            self.formats.append(element)
        return True

    def thing(self, name: str, attributes: dict[str, str]) -> None:
        """An image, or a field: there is no text in it to read, but it takes room."""
        element = _Element(name, attributes, *self._named(attributes))
        element.own = self._own(element)
        element.look = _drawn(element, self.look, element.own)
        self._measure(element, self.look)

    def _make_room(self, name: str) -> None:
        """End what a tag ends without a word."""
        if name in _PARTS:
            to = len(self.stack)
            while self.stack[to - 1].name not in _PARTS[name]:
                to -= 1
            self._cut(to)
        elif name == "table" and self.stack[-1].name in _ROWS:  # in no cell: the one before it ends
            self._cut(self._find({"table"}, ()))
        if (
            name in _BLOCKS
            and name not in _PARTS
            and (at := self._find({"p"}, _SCOPE | {"button"}))
        ):
            self.unsure |= name == "table"
            if name != "table" or not self.old:
                self._cut(at)
        if name in _HEADINGS and self.stack[-1].name in _HEADINGS:
            self._cut(len(self.stack) - 1)
        same = {"li": {"li"}, "dd": {"dd", "dt"}, "dt": {"dd", "dt"}}.get(name)
        if same and (at := self._find(same, _SPECIAL - same - {"address", "div", "p"})):
            self._cut(at)
        if name == "button" and (at := self._find({"button"}, _SCOPE)):
            self._cut(at)
        if name == "a" and any(one.name == "a" for one in self._since_cell()):
            self._end_format(name)

    def _since_cell(self) -> list[_Element]:
        """The formats that can go on here, in the order they were begun."""
        out: list[_Element] = []
        for one in reversed(self.formats):
            if one is None:
                break
            out.append(one)
        self._pay(1 + len(out) // 8)
        return out[::-1]

    def end(self, name: str) -> None:
        if name in ("html", "head", "body"):
            return
        if name in _FORMATS:
            self._end_format(name)
        elif name not in _SPECIAL:
            self._end_other(name)
        else:
            bounds = {"p": _SCOPE | {"button"}, "li": _SCOPE | {"ol", "ul"}}.get(
                name, _SCOPE - {name}
            )
            if name in _PARTS or name in _ROWS:
                bounds = {"table", "template"} - {name}
            if at := self._find(_HEADINGS if name in _HEADINGS else {name}, bounds):
                if (
                    name == "form" and at < len(self.stack) - 1
                ):  # what is open in it stays open, and in it
                    del self.stack[at]
                else:
                    self._cut(at, own=True)
            elif name == "p" and self.begun:  # to a browser that is a whole one, with nothing in it
                self._open(name, {})
                self._cut(len(self.stack) - 1)


def _seen(steps: list[Step], page: _Page) -> list[Seen]:
    """What a reader sees of each step. Shorter than `steps` where it got too much."""
    out: list[Seen] = []
    try:
        for page.at, (kind, name, more) in enumerate(steps):
            seen = _NONE
            if kind == "text":
                seen = page.text(name)
                if seen[0]:
                    page.texts.append((page.at, page.here))
            elif kind == "raw":
                if name in _THINGS:
                    page.thing(name, more)
            else:
                if name in _BLOCKS or name == "br":
                    page.line(always=name == "br" or name == "li" and kind == "start")
                if kind == "start":
                    seen = _SOME if page.start(name, more) and page.look.seen else _NONE
                else:
                    page.end(name)
            out.append(seen)
    except TooMuch:
        pass
    for n in page.taken:
        if n < len(out):
            out[n] = (0, out[n][1])
    return out


_NONE, _SOME = (0, ""), (1, "")


def _least(one: Seen, other: Seen) -> Seen:
    """What two ways to read a page both show."""
    letters = min(one[0], other[0])
    if letters > 0 and one[1] != other[1]:  # not even the same letters
        return -1, one[1]
    return letters, one[1]


def _for_reader(
    steps: list[Step], sheet: Sheet, tops: dict[str, dict[str, str]], reader: int, budget: Budget
) -> list[Seen]:
    """What is shown is what all ways to read it show."""
    page = _Page(sheet, tops, reader, old=False, maybe=True, budget=budget)
    seen = _seen(steps, page)
    for old in (False, True) if page.unsure else (False,):
        for maybe in (True, False) if page.doubted else (True,):
            if old or not maybe:
                other = _seen(steps, _Page(sheet, tops, reader, old, maybe, budget))
                seen = [_least(a, b) for a, b in zip(seen, other, strict=False)]
    return seen


def read(raw: str, budget: Budget | None = None) -> tuple[list[str], list[str], list[str]]:
    """The texts of a page that a reader sees, in order, and where its links go. A link is in the text by
    its words alone: its address can say anything, and nobody sees it. The last text is NO_FURTHER if mi
    didn't read the page to its end. CUT, SPACE and LINE are marks for `mailtext.from_html`. Third is all that is in
    the page, seen or not: what mi leaves out in doubt can be what says that the rest is a code."""
    budget = budget or Budget()
    sheet, tops = Sheet(), {"html": {}, "body": {}}
    steps: list[Step] = []
    apart = False  # in something whose styles may be only its own, or nobody's
    try:
        for kind, name, more in _tokens(
            raw.replace("\0", _NOTHING).replace("\r\n", "\n").replace("\r", "\n")
        ):
            if len(steps) <= STEPS:
                text = _unescaped(name).translate(_MARKS) if kind == "text" else name
                if (
                    kind == "text"
                    and steps
                    and steps[-1][0] == "start"
                    and steps[-1][1] in _OF_LINES
                ):
                    text = text.removeprefix("\n")  # the one after <pre> isn't part of its text
                steps.append((kind, text, more))
            if kind == "start" and name in tops:
                if apart and more:  # in a <template>, say, it is nobody's, and elsewhere it isn't
                    raise TooMuch
                for (
                    key,
                    value,
                ) in more.items():  # they hold for all of the page, wherever they stand
                    tops[name].setdefault(key, value)
            elif kind == "start":
                apart |= name in _APART
                if name == "link" and "stylesheet" in lower(more.get("rel", "")) and is_own(more.get("href", "")):  # fmt: skip
                    raise TooMuch
            elif kind == "raw" and name == "style" and lower(more.get("type", "")) in ("", "text/css"):  # fmt: skip
                sure, unsure = for_whom(f"@media {more.get('media', '')}")
                # with a title, only the first of them counts
                sheet.read(more["text"], sure, maybe=apart or bool(more.get("title")))
                sheet.read(more["text"], unsure, maybe=True)
        seen: list[Seen] = []
        known: dict[tuple[bool, ...], list[Seen]] = {}  # many readers have the same rules
        for kind_of in KINDS:  # what one kind of reader sees is there to be seen
            both: list[Seen] = []
            for n in kind_of:
                rules = tuple(bool(group >> n & 1) for group in sorted(sheet.groups))
                if rules not in known:
                    known[rules] = _for_reader(steps[:STEPS], sheet, tops, n, budget)
                both = (
                    [_least(a, b) for a, b in zip(both, known[rules], strict=False)]
                    if both
                    else known[rules]
                )
            seen = [max(a, b) for a, b in zip(seen, both, strict=False)] if seen else both
    except TooMuch:
        return [NO_FURTHER], *_whole(steps)
    out, links = _written(zip(steps, seen, strict=False))
    everything = _whole(steps)[1]
    return out if len(seen) == len(steps) else [*out, CUT, f"\n{NO_FURTHER}"], links, everything


def _whole(steps: list[Step]) -> tuple[list[str], list[str]]:
    """Where all links go, and all texts."""
    out, links = _written((step, (len(step[1]), "")) for step in steps)
    return links, out


def _written(steps: Iterable[tuple[Step, Seen]]) -> tuple[list[str], list[str]]:
    from mi_bot.scrub import is_label

    out: list[str] = []
    links: list[str] = []
    last = ""
    for (kind, name, more), (seen, kept) in steps:
        if kind == "text":
            whole = _spaced(name, kept)
            text = whole[: max(0, seen)]
            text = text if kept else re.sub(r"\s+", " ", text)
            if text.strip():
                # "API key" in a cell of its own, and then the key: the scrubber looks for this mark
                if len(last) < VALUE and is_label(last) and not text.lstrip().startswith(":"):
                    out.append(": ")
                last = text.strip()
            out.append((text.translate(_KEPT) if kept else text) or " " * (name[:1] in _SPACED))
            if seen and seen < len(whole):
                out.append(CUT)
        elif kind != "raw":
            if name in _BLOCKS or name == "br":
                out.append("\n")
            if name in ("td", "th"):
                out.append(" ")
            if name == "li" and seen:
                out.append("- ")
            link = more.get("href", "").strip()
            if len(links) < LINKS and link[:8].lower().startswith(("http://", "https://")):
                links.append(link)
    return out, links
