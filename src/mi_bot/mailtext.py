"""What a person would read of a mail, from the bytes of one (docs/sdlc/mail/spec.md E2 and E6).

A mail is written by a stranger, and an agent reads all of what it is given. So what a reader
doesn't see is left out here: characters that show as nothing, and what HTML hides by the usual ways.
That is where orders to an agent are put. The names and the text that are left are still a
stranger's words.

mi reads the HTML itself: Python's parser takes quadratic time for some broken pages in the versions
people have, and its reading of comments and scripts has changed between them. This one goes
through the text once, as a browser does (https://html.spec.whatwg.org/multipage/parsing.html), and
knows as much of it as showing the text takes.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import dataclasses
import html
import re
import unicodedata
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from email.utils import decode_params, getaddresses

from mi_bot.confirm import _BLANK, _UNSEEN
from mi_bot.scrub import is_label

PARTS = 100  # of one mail that mi looks at
NAMES = 20  # of what is attached
LONG = 4000  # characters of a name or a subject. They are cut for good once values are taken out
STEPS = 60_000  # tags and stretches of text of one page that mi reads. Long newsletters have 10,000
DEEP = 256  # elements of HTML inside each other. Browsers stop near 512, mails have about 60


# ------------------------------------------------------------------- what can be seen of a text


def visible(text: str) -> str:
    """The text without the characters nobody sees. A joiner stays where a script needs it: one,
    between two letters that aren't ASCII."""
    out: list[str] = []
    size = len(text)
    for n, char in enumerate(text):
        code = ord(char)
        if 0x20 <= code < 0x7F or char == "\n":
            out.append(char)
        elif char in "\u200c\u200d":
            before, after = text[n - 1] if n else " ", text[n + 1] if n + 1 < size else " "
            if before > "\x7f" and after > "\x7f" and _shows(before) and _shows(after):
                out.append(char)
        elif char in "\u2028\u2029\x85\x0b\x0c":
            out.append("\n")
        elif char == "\t" or unicodedata.category(char) == "Zs":
            out.append(" ")
        elif _shows(char):
            out.append(char)
    return "".join(out)


def _shows(char: str) -> bool:
    code = ord(char)
    if code in _UNSEEN or code in _BLANK or char.isspace():
        return False
    return unicodedata.category(char) not in ("Cc", "Cf", "Cs")


def one_line(text: str, most: int = LONG) -> str:
    """A subject, a name: seen, on one line, and not endless."""
    text = " ".join(visible(text).split())
    return text if len(text) <= most else f"{text[:most]}..."


def tidy(text: str) -> str:
    """A mail's text, without spaces at the ends of lines and without a page of empty ones."""
    lines = [
        line.strip(" ")
        for line in visible(text.replace("\r\n", "\n").replace("\r", "\n")).split("\n")
    ]
    return re.sub(
        r"\n{3,}", "\n\n", "\n".join(re.sub(" {3,}", "  ", line) for line in lines)
    ).strip()


# ------------------------------------------------------------------------- letters from bytes

_ALIASES = {  # names seen in mails, for the codec that reads what such mails have
    "iso-8859-1": "cp1252", "latin1": "cp1252", "latin-1": "cp1252", "gb2312": "gb18030", "gbk": "gb18030",
    "x-gbk": "gb18030", "ks_c_5601-1987": "cp949", "euc-kr": "cp949", "shift_jis": "cp932", "shift-jis": "cp932",
    "x-sjis": "cp932", "iso-8859-8-i": "iso-8859-8", "iso-8859-6-i": "iso-8859-6", "windows-874": "cp874",
    "unicode-1-1-utf-7": "utf-7", "utf8mb4": "utf-8", "iso-2022-jp": "iso2022_jp_ext",
}  # fmt: skip
# Not every codec of Python's is an alphabet: some read escapes, and "idna" takes quadratic time
_ALPHABET = re.compile(
    r"utf-?(?:7|8|16|32).*|iso8859-\d+|cp\d+|gb18030|big5.*|euc_.*|iso2022_.*|koi8.*|mac-.*|tis-620|hz|johab"
)


def letters(raw: bytes, charset: str = "", *, cut: bool = False) -> str:
    """Bytes as text, by the charset they are said to be in, or by what they look like when that is
    missing, unknown or plain ASCII. `cut`: there was more, so half a letter at the end is dropped."""
    name = charset.strip(" '\"").lower()
    try:
        name = codecs.lookup(_ALIASES.get(name, name)).name if name else ""
    except (LookupError, ValueError):
        name = ""
    if name and _ALPHABET.fullmatch(name):
        try:
            return codecs.getincrementaldecoder(name)("replace").decode(raw, not cut)
        except (LookupError, ValueError, ArithmeticError):
            pass
    if b"\x1b$" in raw or b"\x1b(" in raw:
        return codecs.getincrementaldecoder("iso2022_jp_ext")("replace").decode(raw, not cut)
    try:
        return codecs.getincrementaldecoder("utf-8-sig")("strict").decode(raw, not cut)
    except UnicodeDecodeError:
        return raw.decode("cp1252", "replace")


def _from_base64(raw: bytes) -> bytes:
    """Whatever of it can be read: the lines of a mail, perhaps cut off in the middle."""
    out = []
    for piece in re.split(b"=+", re.sub(rb"[^A-Za-z0-9+/=]", b"", raw)):
        piece = piece[: len(piece) - 1] if len(piece) % 4 == 1 else piece
        out.append(base64.b64decode(piece + b"=" * (-len(piece) % 4)))
    return b"".join(out)


# --------------------------------------------------------------------------------- headers

_WORD = re.compile(rb"=\?([^?\s*]{1,60})(?:\*[^?\s]*)?\?([bBqQ])\?([^?]*)\?=")


def header_text(raw: bytes) -> str:
    """A header's value with its encoded words read (RFC 2047), as mails have them: also inside
    quotes, with spaces in them, or with a letter cut in two between two of them."""
    out: list[str] = []
    held, charset, at = b"", b"", 0

    def flush() -> None:
        nonlocal held
        if held:
            out.append(letters(held, charset.decode("latin-1")))
        held = b""

    for word in _WORD.finditer(raw):
        between = raw[at : word.start()]
        if between.strip() or not at or word[1].lower() != charset.lower():
            flush()
            if between.strip() or not at:
                out.append(letters(between))
        charset, at = word[1], word.end()
        if word[2] in b"bB":
            held += _from_base64(word[3])
        else:
            held += binascii.a2b_qp(word[3], header=True)
    flush()
    return "".join([*out, letters(raw[at:])])


def headers(raw: bytes) -> dict[str, bytes]:
    """The first of each header, by its name in lower case, on one line."""
    found: dict[str, bytes] = {}
    for line in re.sub(rb"\r?\n[ \t]+", b" ", raw).splitlines():
        name, colon, value = line.partition(b":")
        if colon:
            found.setdefault(name.strip().decode("latin-1").lower(), value.strip())
    return found


def addresses(raw: bytes, most: int = 10) -> list[str]:
    """Who a header names, each as `Name <address>`. The names are read after the header is taken
    apart, so none can pass for a second address."""
    if not raw:
        return []
    try:
        pairs = getaddresses([raw.decode("utf-8", "surrogateescape")])
    except (ValueError, IndexError, TypeError):
        pairs = []
    pairs = pairs if any("@" in address for _, address in pairs) else []
    found, before = [], b""
    for name, address in pairs:
        name = name.encode("utf-8", "surrogateescape")
        if "@" not in address and not name and len(pairs) > 1:
            # Doe, Jane <jane@example.com>, without the quotes it needs: one person, not two
            before += address.encode("utf-8", "surrogateescape") + b", "
            continue
        name, before = header_text(before + name), b""
        name = one_line(re.sub(r'[<>"]', " ", name))
        address = one_line(letters(address.encode("utf-8", "surrogateescape")), 254)
        if name or address:
            found.append(f"{name} <{address}>" if name and address else address or name)
    # not as it should be: then it is only words, and nothing in it looks like an address
    found = found or [one_line(re.sub("[<>]", " ", header_text(raw)))]
    more = len(found) - most
    return [*found[:most], f"and {more} more"] if more > 0 else found


# ---------------------------------------------------------------------- how a mail is built


@dataclass(frozen=True)
class Part:
    """A text in a mail: where it is, and how to read its bytes."""

    section: str  # as FETCH names it: "1.2"
    html: bool
    charset: str
    encoding: str
    size: int

    def read(self, raw: bytes) -> str:
        cut = len(raw) < self.size
        if self.encoding == "base64":
            raw = _from_base64(raw)
        elif self.encoding == "quoted-printable":
            raw = binascii.a2b_qp(raw)
        charset = self.charset
        if self.html and not charset and (said := _META.search(raw[:2048])):
            charset = said[1].decode("latin-1")
        return letters(raw, charset, cut=cut)


_META = re.compile(rb"""<meta[^>]{0,200}charset\s*=\s*["']?([\w.:-]{1,40})""", re.I)


@dataclass
class Piece:
    """One stretch of the text, in the forms it comes in: a reader sees one of them."""

    plain: list[Part] = field(default_factory=list)
    html: list[Part] = field(default_factory=list)


@dataclass
class Layout:
    pieces: list[Piece] = field(default_factory=list)
    attached: list[str] = field(default_factory=list)  # names, as the sender wrote them

    def parts(self) -> list[Part]:
        return [part for piece in self.pieces for part in (*piece.plain, *piece.html)]


def layout(structure: list | None) -> Layout:
    """What a BODYSTRUCTURE says (RFC 3501, 7.4.2). One that isn't as it should be gives what could
    be read of it."""
    found, budget = Layout(), [PARTS]
    if structure:
        nested = isinstance(structure[0], list)
        found.pieces = _walk(structure, "" if nested else "1", found, budget)
    more = len(found.attached) - NAMES
    if more > 0:
        found.attached = [*found.attached[:NAMES], f"and {more} more"]
    return found


def _walk(node: list, section: str, found: Layout, budget: list[int]) -> list[Piece]:
    budget[0] -= 1
    if budget[0] < 0 or not node:
        return []
    if isinstance(node[0], list):  # several parts, and then what kind of several
        children = []
        while len(children) < len(node) and isinstance(node[len(children)], list):
            children.append(node[len(children)])
        kind = _word(node, len(children))
        pieces = [_walk(child, f"{section}.{n}".lstrip("."), found, budget)
                  for n, child in enumerate(children, 1)]  # fmt: skip
        if kind != "alternative":
            return [piece for each in pieces for piece in each]
        whole = Piece()  # each child is the same text again
        for piece in (piece for each in pieces for piece in each):
            whole.plain += piece.plain
            whole.html += piece.html
        return [whole] if whole.plain or whole.html else []
    kind, subtype, settings = _word(node, 0), _word(node, 1), _settings(node, 2)
    placed, saying = _disposition(node[3:])
    name = saying.get("filename") or settings.get("name", "")
    if (
        kind == "text"
        and subtype in ("plain", "html")
        and placed != "attachment"
        and not (name and placed)
    ):
        size = node[6] if len(node) > 6 and isinstance(node[6], bytes) else b""
        part = Part(section, subtype == "html", settings.get("charset", ""), _word(node, 5),
                    int(size) if re.fullmatch(rb"[0-9]{1,12}", size) else 0)  # fmt: skip
        return [Piece(html=[part])] if part.html else [Piece(plain=[part])]
    if name or placed == "attachment" or kind == "message":
        shown = one_line(header_text(name.encode("utf-8", "surrogateescape")))
        found.attached.append(shown or f"(no name, {one_line(f'{kind}/{subtype}', 60)})")
    return []


def _word(node: list, at: int) -> str:
    value = node[at] if at < len(node) else None
    return value.decode("latin-1").strip().lower() if isinstance(value, bytes) else ""


def _settings(node: list, at: int) -> dict[str, str]:
    """A list of names and values. A long one, or one that isn't ASCII, comes in numbered pieces and
    percent-encoded (RFC 2231)."""
    pairs = node[at] if at < len(node) else None
    if (
        not isinstance(pairs, list)
        or len(pairs) % 2
        or not all(isinstance(p, bytes) for p in pairs)
    ):
        return {}
    named = [(name.decode("latin-1").lower(), value.decode("utf-8", "surrogateescape"))
             for name, value in zip(pairs[::2], pairs[1::2], strict=True)]  # fmt: skip
    if not any("*" in name for name, _ in named):
        return dict(reversed(named))
    try:
        read = decode_params([("", ""), *named])[1:]
    except (ValueError, LookupError, TypeError, AttributeError):
        return dict(reversed(named))
    out = {}
    for name, value in read:
        if isinstance(value, tuple):  # the charset, the language, and the text byte for letter
            charset, _, text = value
            value = letters(text.encode("latin-1", "replace"), charset or "")
        out.setdefault(name, value.strip('"'))
    return out


def _disposition(rest: list) -> tuple[str, dict[str, str]]:
    """`("attachment" ("filename" "x.pdf"))`, wherever in the rest of a part it is."""
    for item in rest:
        if isinstance(item, list) and len(item) == 2 and isinstance(item[0], bytes):
            word = item[0].decode("latin-1").lower()
            if word in ("attachment", "inline"):
                return word, _settings(item, 1)
    return "", {}


# ------------------------------------------------------------------------------------ HTML

_TAG_NAME = re.compile(r"[a-zA-Z][^\s/>]*")
_ATTRIBUTE = re.compile(r"[\s/]*([^\s/>=][^\s/>=]*)[\s]*(=?)[\s]*")
_BARE = re.compile(r"[^\s>]*")
_RAW = (
    "script",
    "style",
    "title",
    "textarea",
    "xmp",
    "iframe",
    "noembed",
    "noframes",
)  # text, whatever is in it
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


def _tokens(raw: str) -> Iterator[tuple[str, str, dict[str, str]]]:
    """("text", ...), ("start", name, attributes) and ("end", name, {}), and ("raw", name, text as
    `text`) for what is in a style sheet. Each step ends further on, or ends it all."""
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
            short = re.compile("-?>").match(raw, tag + 4)  # <!--> is a whole comment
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
                if word in _RAW:
                    close = re.compile(rf"</{word}(?=[\s/>])", re.I).search(raw, end)
                    stop = close.start() if close else len(raw)
                    yield "raw", word, {"text": raw[end:stop]}
                    end = stop
        elif after == "/":
            end = _past(raw, tag + 2, _TAG_ENDS)
        else:
            yield "text", "<", {}
            end = tag + 1
        if end < 0:
            return  # it never closes, so a browser shows nothing of the rest
        at = end


_COMMENT_ENDS, _TAG_ENDS = re.compile("--!?>"), re.compile(">")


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
        found.setdefault(one[1].lower(), html.unescape(value))


@dataclass(frozen=True)
class _Look:
    """How the text at this place is drawn, as far as it matters to whether anyone sees it."""

    gone: bool = False  # with all that is inside
    unseen: bool = False  # visibility: what is inside can take it back, as it can the next two
    tiny: bool = False
    aside: bool = False
    color: tuple[int, int, int] | None = None  # None: mi doesn't know
    back: tuple[int, int, int] | None = (255, 255, 255)


_COLORS = {"white": (255, 255, 255), "snow": (255, 250, 250), "ivory": (255, 255, 240), "ghostwhite": (248, 248, 255),
           "floralwhite": (255, 250, 240), "whitesmoke": (245, 245, 245), "mintcream": (245, 255, 250),
           "azure": (240, 255, 255), "black": (0, 0, 0)}  # fmt: skip
_COLOR = re.compile(
    r"#([0-9a-f]{8}|[0-9a-f]{6}|[0-9a-f]{3,4})\b|rgba?\(([^)]{1,60})\)|\b([a-z]{3,20})\b(?!\()"
)
_CLEAR = (-1, -1, -1)
_LENGTH = re.compile(r"(-?\d*\.?\d+)\s*(px|pt|em|rem|ex|%|vw|vh|)")
_ALIKE = 16  # of 255: how close two colours are when nobody can read one on the other


def _color(text: str) -> tuple[int, int, int] | None:
    for said in _COLOR.finditer(text):
        digits, numbers, name = said.groups()
        if digits:
            if len(digits) < 6:
                digits = "".join(c * 2 for c in digits)
            if digits[6:] and int(digits[6:], 16) < 13:
                return _CLEAR
            return tuple(int(digits[i : i + 2], 16) for i in (0, 2, 4))
        if numbers:
            values = [float(n) for n in re.findall(r"\d*\.?\d+", numbers)]
            if len(values) < 3:
                return None
            if len(values) > 3 and values[3] < 0.05:
                return _CLEAR
            return tuple(min(255, int(v)) for v in values[:3])
        if name == "transparent":
            return _CLEAR
        if name in _COLORS:
            return _COLORS[name]
    return None


def _length(text: str) -> float | None:
    """In pixels, near enough: whether it is nothing at all, or far off the page."""
    said = _LENGTH.match(text.strip())
    if said is None:
        return None
    try:
        return float(said[1]) * {
            "em": 16,
            "rem": 16,
            "ex": 8,
            "pt": 1.33,
            "%": 0.16,
            "vw": 8,
            "vh": 8,
        }.get(said[2], 1)
    except ValueError:
        return None


def _declared(css: str) -> dict[str, str]:
    """A style's settings. One that is !important is there as `name!`, too."""
    out: dict[str, str] = {}
    for setting in css.lower().split(";"):
        name, colon, value = setting.partition(":")
        if colon:
            value, important, _ = value.partition("!")
            out[name.strip()] = value.strip()
            if important:
                out[name.strip() + "!"] = value.strip()
    return out


def _sheet(css: str) -> dict[str, dict[str, str]]:
    """The rules for one element by itself: `p`, `.note`, `p.note`, `#top`. What is under a condition
    (@media with a size) isn't for every reader, so it says nothing here."""
    rules: dict[str, dict[str, str]] = {}
    css = css.replace("<!--", " ").replace("-->", " ")
    plain, at = [], 0
    while (start := css.find("/*", at)) >= 0:
        plain.append(css[at:start])
        end = css.find("*/", start + 2)
        at = end + 2 if end >= 0 else len(css)
    css, at = "".join([*plain, css[at:]]), 0
    while (brace := css.find("{", at)) >= 0:
        selectors = css[at:brace].rpartition(";")[2].rpartition("}")[2].strip().lower()
        if selectors.startswith("@"):
            if re.fullmatch(r"@media\s+(?:only\s+)?(?:all|screen)", selectors):
                at = brace + 1  # it is for everybody, so its rules count
                continue
            depth, at = 1, brace + 1
            for mark in re.compile("[{}]").finditer(css, at):
                depth += 1 if mark[0] == "{" else -1
                if not depth:
                    break
            else:
                return rules
            at = mark.end()
            continue
        end = css.find("}", brace)
        if end < 0:
            end = len(css)
        settings = _declared(css[brace + 1 : end])
        for selector in selectors.split(","):
            if re.fullmatch(r"\s*(?:[a-z][a-z0-9]*|(?:[a-z][a-z0-9]*)?[.#][\w-]+)\s*", selector):
                rules.setdefault(selector.strip(), {}).update(settings)
        at = end + 1
    return rules


def _drawn(name: str, attributes: dict[str, str], rules: dict, around: _Look) -> _Look:
    """How an element looks, inside one that looks like `around`."""
    style: dict[str, str] = {}
    if rules:
        named = [f".{word}" for word in attributes.get("class", "").lower().split()[:20]]
        if attributes.get("id"):
            named.append(f"#{attributes['id'].lower()}")
        for key in (name, *named, *(name + word for word in named)):
            style.update(rules.get(key, {}))
    own = _declared(attributes.get("style", ""))
    strong = {k[:-1]: v for k, v in style.items() if k[-1:] == "!"}
    style.update({k: v for k, v in own.items() if k not in strong or k + "!" in own})
    look = around
    if name == "font" or name == "body":
        if color := _color(
            re.sub(
                r"^([0-9a-f]{6})$",
                r"#\1",
                attributes.get("color", attributes.get("text", "")).lower(),
            )
        ):
            look = dataclasses.replace(look, color=color)
    paper = re.sub(r"^([0-9a-f]{6})$", r"#\1", attributes.get("bgcolor", "").lower())
    paper = style.get("background-color") or style.get("background") or paper
    if (
        "url(" in paper
        or "gradient" in paper
        or attributes.get("background")
        or (style.get("background-image", "none") != "none")
    ):
        look = dataclasses.replace(look, back=None)
    elif paper and (back := _color(paper)) != _CLEAR:
        look = dataclasses.replace(look, back=back)
    if color := _color(style.get("color", "")):
        look = dataclasses.replace(look, color=color)
    if said := style.get("visibility"):
        look = dataclasses.replace(look, unseen=said in ("hidden", "collapse"))
    size = _length(style.get("font-size", ""))
    if size is None and (
        short := re.search(
            r"(?:^|\s)(-?\d*\.?\d+(?:px|pt|em|rem|%)?)\s*(?:/|\s)", style.get("font", "")
        )
    ):
        size = _length(short[1])
    if size is not None:
        look = dataclasses.replace(look, tiny=size < 3)
    if (indent := _length(style.get("text-indent", ""))) is not None:
        look = dataclasses.replace(look, aside=indent < -400)
    return dataclasses.replace(look, gone=True) if _hides(name, attributes, style) else look


def _hides(name: str, attributes: dict[str, str], style: dict[str, str]) -> bool:
    if (
        name in ("template", "svg", "math", "object")
        or "hidden" in attributes
        or style.get("display") == "none"
    ):
        return True
    if (clear := re.match(r"(\d*\.?\d+)(%?)", style.get("opacity", ""))) and float(clear[1]) < (
        5 if clear[2] else 0.05
    ):
        return True
    if style.get("overflow", "").startswith(("hidden", "clip")) and any(
        (size := _length(style.get(side, ""))) is not None and abs(size) < 2
        for side in ("height", "max-height", "width", "max-width")
    ):
        return True
    if style.get("position") in ("absolute", "fixed") and (
        "rect(0" in style.get("clip", "")
        or "rect(1px" in style.get("clip", "")
        or "inset(" in style.get("clip-path", "")
    ):
        return True
    placed = (
        ("left", "right", "top", "bottom")
        if style.get("position") in ("absolute", "fixed", "relative")
        else ()
    )
    return any(
        (far := _length(style.get(side, ""))) is not None and far < -400
        for side in (*placed, "margin-left", "margin-top")
    )


def _seen(look: _Look) -> bool:
    if look.gone or look.unseen or look.tiny or look.aside or look.color == _CLEAR:
        return False
    if look.color is None or look.back is None:
        return True
    return max(abs(a - b) for a, b in zip(look.color, look.back, strict=True)) > _ALIKE


def from_html(raw: str) -> tuple[str, list[str]]:
    """What a reader sees of a page, and where its links go. A link is in the text by its words
    alone: its address can say anything, and nobody sees it."""
    raw = raw.replace("\0", "")
    rules: dict[str, dict[str, str]] = {}
    for kind, name, more in _tokens(raw) if re.search("<style", raw, re.I) else ():
        if kind == "raw" and name == "style":
            rules.update(_sheet(more["text"]))
    out: list[str] = []
    links: list[str] = []
    stack: list[tuple[str, _Look]] = []
    opened: Counter[str] = Counter()
    look, last = _Look(), ""

    def cut(to: int) -> None:
        nonlocal look
        for name, _ in stack[to:]:
            opened[name] -= 1
        del stack[to:]
        look = stack[-1][1] if stack else _Look()

    def end(names: Iterable[str], bounds: Iterable[str]) -> None:
        """Close the outermost of `names` that is open and not past one of `bounds`."""
        if not any(opened[name] for name in names):
            return
        place = None
        for n in range(len(stack) - 1, -1, -1):
            if stack[n][0] in names:
                place = n
            elif stack[n][0] in bounds:
                break
        if place is not None:
            cut(place)

    for step, (kind, name, more) in enumerate(_tokens(raw)):
        if step == STEPS:
            out.append("\n(mi read no further)")
            break
        if kind == "text":
            if not _seen(look):
                continue
            text = re.sub(r"\s+", " ", html.unescape(name))
            if text.strip():
                # "API key" in a cell of its own, and then the key: the scrubber looks for this mark
                if is_label(last) and not text.lstrip().startswith(":"):
                    out.append(": ")
                last = text.strip()
            out.append(text)
        elif kind == "start":
            if name in _BLOCKS or name == "br":
                out.append("\n")
            if name in ("td", "th"):
                out.append(" ")
            if name in _ENDS:
                end(*_ENDS[name])
            elif name in _BLOCKS:
                end(*_P_ENDS)
            if (
                more.get("href", "").lower().lstrip().startswith(("http://", "https://"))
                and len(links) < 500
            ):
                links.append(more["href"].strip())
            if name in _VOID or name in _RAW:
                continue
            look = _drawn(name, more, rules, look)
            if (
                len(stack) >= DEEP
            ):  # nobody writes this, and nobody can say what a reader sees of it
                look = dataclasses.replace(look, gone=True)
                continue
            stack.append((name, look))
            opened[name] += 1
            if name == "li" and _seen(look):
                out.append("- ")
        elif kind == "end":
            if name in _BLOCKS:
                out.append("\n")
            if opened[name]:
                place = len(stack) - 1
                while stack[place][0] != name:
                    place -= 1
                cut(place)
    return tidy("".join(out)), links
