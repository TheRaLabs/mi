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
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any

from mi_bot.mailstyle import (
    ALL,
    BLACK,
    BREAKS,
    CLEAR,
    CUTS,
    FREE,
    LINK,
    MARGINS,
    SAME,
    SIDES,
    STRANGE,
    VALUE,
    WHITE,
    Color,
    Compound,
    Settings,
    Sheet,
    TooMuch,
    color_of,
    for_everybody,
    of_style,
    room_of,
)

STEPS = 60_000  # tags and stretches of text that mi reads. Long newsletters have 10,000
WORK = 1_000_000  # comparisons of elements with rules, and elements that are opened again
DEEP = 256  # elements inside each other. Browsers stop near 512, mails have about 60
LINKS = 500
NO_FURTHER = "(mi read no further)"
# In what `read` gives: a text ends here before its end, and a space and a line that are part of a text.
# None of the three is in a mail's own text
CUT, SPACE, LINE = "\0", "\uf8f0", "\uf8f1"
_MARKS = dict.fromkeys(map(ord, (CUT, SPACE, LINE)))
_KEPT = {**dict.fromkeys(map(ord, " \t\xa0"), SPACE), ord("\n"): LINE}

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
_BLOCKS = frozenset({"address", "article", "aside", "blockquote", "center", "dd", "details", "dir", "div", "dl", "dt",
                     "fieldset", "figcaption", "figure", "footer", "form", "h1", "h2", "h3", "h4", "h5", "h6",
                     "header", "hgroup", "hr", "li", "main", "menu", "nav", "ol", "p", "pre", "search", "section",
                     "summary", "table", "tr", "ul"})  # fmt: skip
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


# ---------------------------------------------------------------------- how an element looks


@dataclass(frozen=True)
class _Look:
    """How text at this place is drawn, as far as it matters to whether anyone sees it."""

    gone: bool = False  # with all that is inside
    unseen: bool = False  # visibility: what is inside can take it back
    aside: bool = False  # by an indent, or pushed off the page by what stands before it
    size: float = 16.0  # of the letters
    scale: float = 1.0  # and by how much all of it is made smaller
    opacity: float = 1.0
    color: Color = BLACK
    fill: Color | None = None  # in place of the colour, where a browser knows it
    paper: tuple[Color, ...] | None = (WHITE,)  # the colours behind it. None: a picture
    link: Color = LINK
    line: float | None = None  # the height of one, where it is set
    spacing: float = 0.0  # between two letters
    room: float = 1200.0  # how wide it can be
    nowrap: bool = False
    kept: str = ""  # of the spaces and lines of a text
    cut: bool = False  # what is too wide is cut off
    flat: bool = False  # in a box that is cut off, and only as high as what stands in it

    @property
    def seen(self) -> bool:
        color = self.color if self.fill is None else self.fill
        if self.gone or self.unseen or self.aside or self.opacity < 0.05 or color == CLEAR:
            return False
        if self.size * self.scale < 3 or self.spacing < -0.3 * self.size:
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


@dataclass(eq=False)
class _Element:
    name: str
    attributes: dict[str, str]
    names: frozenset[str]
    look: _Look = field(default_factory=_Look)
    limit: float = FREE  # the height that a box is cut off at
    used: float = 0.0  # and how much of that is taken by what stands in it, near enough


def _legacy(value: str) -> Color | None:
    """A colour in an attribute: #ffffff, ffffff or white."""
    word = value.strip().lower()[:VALUE]
    color = color_of(word) or (color_of(f"#{word}") if len(word) == 6 else None)
    return color if isinstance(color, tuple) and color != CLEAR else None


def _drawn(element: _Element, around: _Look, own: dict[str, Any]) -> _Look:
    """How an element looks, inside of something that looks like `around`. `own`: what the rules and
    its style say of it."""
    name, attributes = element.name, element.attributes
    how, of = own.get("size", ("times", _LETTERS.get(name, 1)))
    size = min(1000.0, of if how == "is" else around.size * of)
    how, of = own.get("line", ("is", around.line))
    line = of if how == "is" else of * size
    cut, wide, high = _box(name, own)
    room = around.room if wide >= FREE else min(around.room, wide)
    indent = own.get("indent")
    push = max(own.get("padding-left", 0.0), own.get("margin-left", 0.0), indent or 0.0)
    grows = own.get("height", FREE) >= FREE or name in _CELLS  # as high as what stands in it
    nothing = min(room, high) < 2 or grows and line is not None and line < 2 or push > room - 2  # fmt: skip
    visibility = own.get("visibility", "inherit")
    return _Look(
        gone=around.gone or _gone(name, attributes, own) or around.flat and own.get("position") == "absolute" or cut and nothing,
        unseen=around.unseen if visibility in ("inherit", "unset") else visibility in ("hidden", "collapse"),
        aside=around.aside if indent is None else indent < -400 or (cut or around.cut) and indent > min(400.0, room),
        size=size, scale=around.scale * min(1, own.get("scale", 1) * own.get("shrink", 1) * own.get("zoom", 1)), line=line, spacing=own.get("spacing", around.spacing), room=room,
        opacity=around.opacity * min(1.0, own.get("opacity", 1.0)), color=_text_color(name, attributes, around, own),
        fill=around.fill if own.get("fill", SAME) == SAME else own["fill"], paper=_paper(attributes, around, own),
        link=_legacy(attributes.get("link", "")) or around.link if name == "body" else around.link,
        nowrap=_as_said(own.get("nowrap"), _unwrapped(name, attributes) or around.nowrap, around.nowrap),
        kept=_as_said(own.get("kept"), ALL if name in _OF_LINES else around.kept, around.kept), cut=cut or around.cut, flat=grows if cut else around.flat,
    )  # fmt: skip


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
    if said is not None:
        return said
    if name == "a" and "href" in attributes:
        return around.link  # it doesn't take the colour around it
    legacy = _legacy(attributes.get({"font": "color", "body": "text"}.get(name, ""), ""))
    return legacy or around.color


def _paper(
    attributes: dict[str, str], around: _Look, own: dict[str, Any]
) -> tuple[Color, ...] | None:
    image = own.get("image", ())
    if image != () or attributes.get("background"):
        return image or None
    if (back := own.get("back")) not in (None, SAME, CLEAR):
        return (back,)
    legacy = _legacy(attributes.get("bgcolor", ""))
    return (legacy,) if legacy and back is None else around.paper


def _box(name: str, own: dict[str, Any]) -> tuple[bool, float, float]:
    """Whether a box is cut off, and how wide and how high it is made. A cell of a table is never
    smaller than what is in it."""
    cut = not {own.get(key) for key in ("overflow", "overflow-x", "overflow-y")}.isdisjoint(CUTS)
    if name in _CELLS and own.get("display", "table-cell").startswith("table"):
        return cut and "max-width" in own, own.get("max-width", FREE), FREE
    wide, high = (
        min(own.get(side, FREE), own.get(f"max-{side}", FREE)) for side in ("width", "height")
    )
    return cut, wide, high


def _gone(name: str, attributes: dict[str, str], own: dict[str, Any]) -> bool:
    if name in _UNDRAWN or own.get("display") == "none" or own.get("skipped"):
        return True
    if "hidden" in attributes and "display" not in own:
        return True
    if name in ("details", "dialog") and "open" not in attributes:
        return True
    placed = own.get("position") in ("absolute", "fixed", "relative", "sticky")
    if any(own.get(key) for key in ("clip-path", "transform", "translate", "filter")):
        return True
    if placed and own.get("clip"):
        return True
    return any(own.get(side, 0.0) < -400 for side in (*MARGINS, *(SIDES if placed else ())))


# --------------------------------------------------------------------------------- the page


class _Page:
    """What is open at a place in the text, as a browser has it. `old`: as browsers read a page without
    a <!doctype>, where a table can stand in a <p>. Which it is, is up to the mail program. `maybe`:
    with the rules that may hold and may not."""

    def __init__(self, sheet: Sheet, tops: dict[str, dict[str, str]], old: bool, maybe: bool):
        self.sheet, self.old, self.maybe, self.unsure, self.work = sheet, old, maybe, False, WORK
        self.stack: list[_Element] = []
        # the formats that were begun and not ended, also those whose block has ended. None: a cell begins
        self.formats: list[_Element | None] = []
        self.boxes: list[_Element] = []  # the open ones that are cut off at some height
        self.across = 0.0  # how far the line that is being written has come
        self.pushed = False  # and whether that is somewhere off the page
        self._open("html", tops["html"])  # they are there without their tags too
        self._open("body", tops["body"])

    @property
    def look(self) -> _Look:
        """How something looks that comes here. In a table and in no cell, it is drawn before the table."""
        at = len(self.stack)
        while at > 1 and self.stack[at - 1].name in _ROWS:
            at -= 1
        return self.stack[at - 1].look

    def _pay(self, work: int) -> None:
        self.work -= work
        if self.work < 0:
            raise TooMuch

    # -- text, and where it is in a box that is cut off

    def text(self, text: str) -> Seen:
        """What a reader sees of a text here."""
        self._go_on()
        look = self.look
        text = _spaced(text, look.kept)
        if self.pushed or not look.seen or not (look.kept or text.strip()):
            return 0, look.kept
        seen, whole = 0, True
        for n, line in enumerate(text.split("\n") if look.kept else [text]):
            if n:
                self.across = 0.0
                self._down(look.high)
                seen += whole
            fits = self._fits(len(line), look)
            seen += fits if whole else 0
            whole = whole and fits == len(line)
        return seen or (0 if whole else -1), look.kept

    def _fits(self, size: int, look: _Look) -> int:
        """How many of these letters fit. A box that is cut off shows what does, and mi can only guess
        that: letters are taken for about half as wide as they are high."""
        letter, fits = 0.55 * look.size, float(size)
        room = max(look.room, letter)
        if look.cut and look.nowrap:
            fits = min(fits, (room - self.across) / letter)
        for box in self.boxes:
            self._pay(1)
            left = box.limit - 4 - box.used - max(0.0, look.high - look.size) / 2
            lines = left // max(look.high, 1.0) + 1 if left >= 0 else 0
            fits = min(fits, (lines * room - self.across) / letter)
        self.across += size * letter
        if not look.nowrap:
            down, self.across = divmod(self.across, room)
            self._down(down * look.high)
        return size if fits >= size else max(0, int(fits))

    def _down(self, height: float) -> None:
        for box in self.boxes:
            self._pay(1)
            box.used += max(0.0, height)

    def line(self, always: bool) -> None:
        """A new line: a block begins or ends, or <br>, which makes an empty one too."""
        if self.boxes and (always or self.across):
            self._down(self.look.high)
        self.across, self.pushed = 0.0, False

    # -- elements

    def _open(self, name: str, attributes: dict[str, str]) -> _Element:
        if len(self.stack) >= DEEP:  # nobody writes this, and mi can't tell what is seen inside it
            raise TooMuch
        element = _Element(name, attributes, self._named(attributes))
        self._draw(element)
        if name in _FORGET:
            self.formats.append(None)
        return element

    def _named(self, attributes: dict[str, str]) -> frozenset[str]:
        named, style = attributes.get("class", ""), attributes.get("style", "")
        self._pay(1 + (len(named) + len(style)) // 16)  # a format is opened many times
        names = {f".{word}" for word in named.lower().split()}
        if word := attributes.get("id", "").strip().lower():
            names.add(f"#{word}")
        return frozenset(names)

    def _draw(self, element: _Element) -> None:
        around = self.stack[-1].look if self.stack else _Look()
        if element.name not in _PARTS and self.stack:
            around = self.look
        if (
            element.name == "summary" and self.stack[-1].name == "details"
        ):  # it is what one sees of that
            around = self.stack[-2].look
        own = self._own(element)
        element.look = _drawn(element, around, own)
        if (
            own.get("position") not in ("absolute", "fixed")
            and own.get("display") != "none"
            and self.stack
        ):
            # <b style="margin-left:-9999px"></b> draws the rest of the line off the page, too
            self.pushed |= (
                element.name not in _SPECIAL
                and min(own.get(side, 0.0) for side in MARGINS[:2]) < -400
            )
            if own.get("margin-top", 0.0) < -400:  # and this all that is below it
                self.stack[-1].look = dataclasses.replace(self.stack[-1].look, aside=True)
        above = own.get("margin-top", element.look.size if element.name in _AIRY else 0.0)
        above = max(0.0, above) + max(0.0, own.get("padding-top", 0.0))
        self._down(above + own.get("height", 0.0) % FREE)
        cut, _, high = _box(element.name, own)
        element.limit, element.used = high if cut else FREE, max(0.0, own.get("padding-top", 0.0))
        if element.limit < FREE:
            self.boxes.append(element)
        self.stack.append(element)

    def _own(self, element: _Element) -> dict[str, Any]:
        """What holds for this element, of all that its style and the rules say."""
        best: dict[str, tuple[tuple[bool, int, int], Any]] = {}

        def add(settings: Settings, weight: int) -> None:
            for what, (important, order, meaning) in settings.items():
                rank = (important, weight, order)  # the highest one holds
                if what not in best or rank >= best[what][0]:
                    best[what] = (rank, meaning)

        name, names, attributes = element.name, element.names, element.attributes
        for key in (name, "*", *names):
            for rule in self.sheet.rules.get(key, ()):
                self._pay(5 if rule.chain[0].tests else 1)
                if rule.maybe and not self.maybe:
                    continue
                if rule.chain[0].takes(name, names, attributes) and self._inside(rule.chain[1:]):
                    self._pay(len(rule.settings))
                    add(rule.settings, rule.weight)
        if style := attributes.get("style"):
            add(of_style(style), 1_000_000_000)
        return {what: meaning for what, (_, meaning) in best.items()}

    def _inside(self, chain: tuple[Compound, ...]) -> bool:
        """Whether what is open around it is what the selector wants, from the inside out."""
        at = len(self.stack)
        for compound in chain:
            while True:
                at -= 1
                self._pay(5 if compound.tests else 1)
                if at < 0:
                    return False
                one = self.stack[at]
                if compound.takes(one.name, one.names, one.attributes):
                    break
        return True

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
        if self.boxes:
            self.boxes = [box for box in self.boxes if not any(box is one for one in ended)]
        return ended

    def _cut(self, to: int) -> None:
        """End what is open from `to` on. With a cell, the formats that were begun in it end too."""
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
            again = _Element(it.name, it.attributes, it.names)
            self.formats[next(n for n, f in enumerate(self.formats) if f is it)] = again
            rest = [*going[-3:], self.stack[block], again, *self.stack[block + 1 :]]
            self._take(place)
            self._pay(20 * len(rest))
            for one in rest:  # each is inside of something else now
                self._draw(one)

    def _end_other(self, name: str) -> None:
        if at := self._find({name}, _SPECIAL - {name}):
            self._cut(at)

    def start(self, name: str, attributes: dict[str, str]) -> bool:
        """Open an element, with all that its tag ends. False for a tag that a browser passes over."""
        if (
            name in ("html", "head", "body")
            or name in _PARTS
            and not self._find({"table"}, {"template"})
        ):
            return False  # `read` has looked for the first three
        self._make_room(name)
        if name in _RAW:
            return True
        if name not in _SPECIAL:
            self._go_on()
        if name == "nobr" and self._find({"nobr"}, _SCOPE):
            self._end_format(name)
            self._go_on()
        if name in _VOID:
            if name == "img" and self.boxes:  # what stands beside it is as low as it is high
                own = self._own(_Element(name, attributes, self._named(attributes)))
                said = room_of(attributes.get("height", "").strip().lower()[:VALUE] or "auto")
                self._down(min(own.get("height", FREE), FREE if said is None else said) % FREE)
            return True
        element = self._open(name, attributes)
        if name in _FORMATS:
            alike = [f for f in self._since_cell() if f.name == name and f.attributes == attributes]
            if len(alike) > 2:  # no more than three of a kind go on
                self.formats = [f for f in self.formats if f is not alike[0]]
            self.formats.append(element)
        return True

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
                self._cut(at)


def _seen(steps: list[Step], page: _Page) -> list[Seen]:
    """What a reader sees of each step. Shorter than `steps` where it got too much."""
    out: list[Seen] = []
    try:
        for kind, name, more in steps:
            seen = _NONE
            if kind == "text":
                seen = page.text(name)
            elif kind != "raw":
                if name in _BLOCKS or name == "br":
                    page.line(always=name == "br" or name == "li" and kind == "start")
                if kind == "start":
                    seen = _SOME if page.start(name, more) and page.look.seen else _NONE
                else:
                    page.end(name)
            out.append(seen)
    except TooMuch:
        pass
    return out


_NONE, _SOME = (0, ""), (1, "")


def _least(one: Seen, other: Seen) -> Seen:
    """What two ways to read a page both show."""
    letters = min(one[0], other[0])
    if letters > 0 and one[1] != other[1]:  # not even the same letters
        return -1, one[1]
    return letters, one[1]


def read(raw: str) -> tuple[list[str], list[str]]:
    """The texts of a page that a reader sees, in order, and where its links go. A link is in the text by
    its words alone: its address can say anything, and nobody sees it. The last text is NO_FURTHER if mi
    didn't read the page to its end. CUT, SPACE and LINE are marks for `mailtext.from_html`."""
    sheet, tops = Sheet(), {"html": {}, "body": {}}
    steps: list[Step] = []
    try:
        for kind, name, more in _tokens(
            raw.replace("\0", "").replace("\r\n", "\n").replace("\r", "\n")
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
                tops[name] = more | tops[name]  # it holds for all of the page, wherever it stands
            elif kind == "raw" and name == "style" and more.get("type", "").strip().lower() in ("", "text/css"):  # fmt: skip
                if for_everybody(f"@media {more.get('media', '').lower()}"):  # so does a style
                    sheet.read(more["text"])
        page = _Page(sheet, tops, old=False, maybe=True)
        seen = _seen(steps[:STEPS], page)
        # what is shown is what all ways to read it show
        for old in (False, True) if page.unsure else (False,):
            for maybe in (True, False) if sheet.maybe else (True,):
                if old or not maybe:
                    other = _seen(steps[:STEPS], _Page(sheet, tops, old, maybe))
                    seen = [_least(a, b) for a, b in zip(seen, other, strict=False)]
    except TooMuch:
        return [NO_FURTHER], []
    out, links = _written(zip(steps, seen, strict=False))
    return out if len(seen) == len(steps) else [*out, CUT, f"\n{NO_FURTHER}"], links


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
