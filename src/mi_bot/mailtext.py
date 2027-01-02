"""What a person would read of a mail, from the bytes of one (docs/sdlc/mail/spec.md E2 and E6).

A mail is written by a stranger, and an agent reads all of what it is given. So what a reader
doesn't see is left out: characters that show as nothing, and all of its HTML, which can hide a text in
more ways than anybody knows. The names and the text that are left are still a stranger's words.

Anybody can send one mail, so none may cost more than a mail: nothing here takes more than linear
time or memory, whatever is in it.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import html
import re
import unicodedata
from dataclasses import dataclass, field
from email.utils import decode_params

from mi_bot.confirm import _BLANK, _UNSEEN

PARTS = 100  # of one mail that mi looks at
NAMES = 20  # of what is attached
MARKS = 8  # accents and the like on one letter. Real scripts have four at most


# ------------------------------------------------------------------- what can be seen of a text


def visible(text: str) -> str:
    """The text without the characters nobody sees. A joiner stays where a script needs it: one,
    between two letters that aren't ASCII."""
    text = calm(text)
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


def calm(text: str) -> str:
    """The text with at most MARKS accents on a letter. Python sorts a letter's accents in quadratic
    time when it brings a text into a normal form, and nobody reads a tower of them."""
    if text.isascii():
        return text
    out, height, only = [], 0, {}
    for char in text:
        if char < "\u0300":
            height = 0
        else:
            if (mark := only.get(char)) is None:  # nothing but accents, once it is taken apart
                apart = unicodedata.normalize("NFKD", char)
                mark = only[char] = all(map(unicodedata.combining, apart))
            height = height + 1 if mark else 0
        if height <= MARKS:
            out.append(char)
    return "".join(out)


def _shows(char: str) -> bool:
    code = ord(char)
    if code in _UNSEEN or code in _BLANK or char.isspace():
        return False
    return unicodedata.category(char) not in ("Cc", "Cf", "Cs")


def one_line(text: str) -> str:
    """A subject, a name: what is seen of it, on one line. Nothing here cuts it off: half a value is no
    match for the scrubber, so who takes the values out cuts it then."""
    return " ".join(visible(text).split())


_WIDE = "，。；：！？、（）【】「」『』《》"
# A link as mail programs know one: https://example.com/x, or example.com/x, if something follows the domain, since a
# token would be there. It goes on to the next space, `"`, `<` or `>` (RFC 3986, appendix C). A name
# in it is whatever isn't a sign: a rule that asks for letters knows no vowel signs, as in `.भारत`. And a value of the
# user's, which is taken out before this, can be in one. No domain ends in .js or .txt, and people write Node.js/React
_SIGN = rf"""\s<>"/?#@:.,;!'`*|\\=&%+$^~(){{}}\[\]{_WIDE}"""
_NAME = rf"(?:[^{_SIGN}]|\[REDACTED\]){{1,63}}"
_NO_DOMAIN = r"(?:js|jsx|ts|tsx|txt|json|html?|php|css|pdf|docx?|xlsx?|csv|xml|ya?ml)\b"
_TOP = rf"(?:[xX][nN]--[A-Za-z0-9-]{{2,59}}|[^{_SIGN}\d]{{2,63}}|\[REDACTED\])"
_A_LINK = re.compile(
    rf"""(?:[A-Za-z][A-Za-z0-9+.-]{{0,30}}://|(?<![^{_SIGN}])(?<![@.])(?=(?:{_NAME}\.){{1,126}}(?!{_NO_DOMAIN}){_TOP}\.?(?::[0-9]*+)?[/?#]))[^\s<>"]*"""
)
_SCHEME = re.compile(r"\A[A-Za-z][A-Za-z0-9+.-]{0,30}://")


def without_links(text: str) -> str:
    """The text with each link's domain in its place. A link in a mail can open an account, and what opens it stands
    behind the domain. In a text that is written without spaces nobody can say
    where one ends, so the words go too, and it says that there were some."""
    return _A_LINK.sub(_domain_of, text)


def _domain_of(link: re.Match[str]) -> str:
    url = link[0].rstrip(".,;:!?)]}'" + _WIDE)
    after = link[0][len(url) :]  # the end of the sentence, and not of the link
    for opens, closes in ("()", "[]", "{}"):
        after = after.replace(closes, "", max(0, url.count(opens) - url.count(closes)))
    # a browser takes `。` for a dot, so what is behind one can be the real domain
    place, *rest = re.split(rf"[/?#\\{_WIDE.replace('。', '')}]", _SCHEME.sub("", url), maxsplit=1)
    host = re.sub(r":[0-9]*\Z", "", place.rpartition("@")[2])
    to = f"link to {host}" if 0 < len(host) <= 100 else "link"
    return f"[{to}{'' if ''.join(rest).isascii() else ', and the words right behind it'}]{after}"


_SIGNS = "".join(map(chr, range(0x21, 0x7F)))


def whole_words(text: str) -> str:
    """A text that a limit cut off, without the ASCII word it was cut in: half a key looks like none. In other
    scripts a word can be the whole text. The start of a value in one is for `Scrubber.whole_tail`, which comes after."""
    return text.rstrip(_SIGNS)


def last_header(raw: bytes) -> str:
    """The name of the last header: of the one that was cut off, if they were."""
    lines = [line for line in raw.splitlines() if line[:1] not in (b" ", b"\t")]
    return lines[-1].partition(b":")[0].strip().decode("latin-1").lower() if lines else ""


def tidy(text: str) -> str:
    """A mail's text, without spaces at the ends of lines and without a page of empty ones."""
    lines = [
        line.strip(" ")
        for line in visible(text.replace("\r\n", "\n").replace("\r", "\n")).split("\n")
    ]
    return re.sub(
        r"\n{3,}", "\n\n", "\n".join(re.sub(" {3,}", "  ", line) for line in lines)
    ).strip()


def tidied(value: str) -> set[str]:
    """What the ways of this file to tidy a text can make of a value in it. A mail may have the password of its
    own mailbox, and `5KNm<Q7r` in a name comes out as `5KNm Q7r`, which is no match for that."""
    named = [people(f"{written} <a@b.example>".encode()) for written in (value, f'"{value}"')]
    runs = re.findall(r"[^\W_]+", value)
    forms = {visible(value), one_line(value), tidy(value), "".join(runs), " ".join(runs)}
    forms |= {name for each in named for name, _ in each}
    forms |= {one_line(re.sub(signs, by, value)) for signs, by in (('[<>"]', " "), ("[<>]", ""))}
    return {form for form in forms if form != value and len(form) >= max(8, len(value) // 2)}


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


def people(raw: bytes) -> list[tuple[str, str]]:
    """Who a header names, each as (name, address). The names are read after the header is taken apart,
    so none can pass for a second address. A header without an address is one name."""
    found, before = [], b""
    pairs = _people(raw)
    if not any(b"@" in address for _, address in pairs):
        words = one_line(re.sub('[<>"]', " ", header_text(raw)))
        return [(words, "")] if words and not raw.rstrip().endswith(b":;") else []
    for name, address in pairs:
        if b"@" not in address:
            # Doe, Jane <jane@example.com>, without the quotes it needs: one person, not two
            before += (name or address) + b", "
            continue
        name, before = header_text(before + name), b""
        name = one_line(re.sub('[<>"]', " ", name))
        found.append((name, one_line(re.sub("[<>]", "", letters(address)))))
    return found


_SPOT = rb"""[^\x00-\x20<>@"(),;:\\\[\]]{1,254}"""
_ASIDE_BY = rb"""\([^()"\\<>]*\)"""  # a remark
_QUOTED = re.compile(rb'"(?:[^"\\]++|\\.)*+"', re.S)
# `++` and `*+` never give anything back, so that a long line costs its length, in time and in memory
_ONE = re.compile(
    rb"""(?:(?:"(?:[^"\\<>\x00-\x08\x0a-\x1f]++|\\[^<>\x00-\x1f])*+"(?:[ \t]*+%(by)b)?[ \t]*+|((?:[^<>"();:\\\[\]\x00-\x08\x0a-\x1f]++|%(by)b)*+))"""
    rb"""<[ \t]*+(%(at)b@%(at)b)[ \t]*+>|(%(at)b@%(at)b))(?:[ \t]*+%(by)b)?"""
    % {b"by": _ASIDE_BY, b"at": _SPOT},
    re.S,
)


def wrote(raw: bytes) -> bytes | None:
    """The address of who these headers say a mail is from, byte for byte. None if they don't say it in one of the two
    ways that mail programs write: Ann Lee <ann@example.com>, or the address alone. `people` is for showing, and makes
    the best of what it gets. This is for a decision, and `<eve@bad.example> <ann@example.com>` is Eve to one program
    and Ann to another."""
    fields = (field.partition(b":") for field in re.split(rb"\r?\n(?![ \t])", raw))
    said = [value.strip() for name, _, value in fields if name.strip().lower() == b"from"]
    if len(said) != 1:
        return None
    # with an address between its quotes and a line that ends there, Python's own reader gives that address
    quoted = _QUOTED.match(said[0])
    if quoted and b"\n" in quoted[0] and b"@" in quoted[0]:
        return None
    one = _ONE.fullmatch(re.sub(rb"\r?\n", b"", said[0]))
    if one is None:
        return None
    address, name = one[2] or one[3], (one[1] or b"").lower().split()
    # a name that is an address, without the quotes it needs, has to be this one and nothing else
    return None if b"@" in b"".join(name) and name != [address.lower()] else address


_PIECES = re.compile(
    rb'"([^"\\]*(?:\\.[^"\\]*)*)"?|<([^<>]*)>?|([()])|([,;:])|([^"<>(),;:\\]+|\\.?)|.', re.S
)


def _people(raw: bytes) -> list[tuple[bytes, bytes]]:
    """A header with addresses, apart (RFC 5322, 3.4): (name, address) for each. Python's own reader
    follows brackets inside brackets by calling itself, and so can be made to fail."""
    found: list[tuple[bytes, bytes]] = []
    words: list[bytes] = []
    inside, depth = None, 0  # the address between < and >, and how deep in ( )
    said: list[bytes] = []  # a remark

    def done() -> None:
        nonlocal inside, said, words
        remark = b"".join(said).strip()
        text = b"".join(words).strip()
        if inside is not None:
            found.append((text, inside.strip()))
        elif b"@" in text:  # ann@example.com (Ann), or Ann ann@example.com
            *others, address = sorted(text.split(), key=lambda word: b"@" in word)
            found.append((b" ".join(others) or remark, address))
        elif text:
            found.append((b"", text))
        inside, said, words = None, [], []

    for piece in _PIECES.finditer(raw):
        quoted, address, bracket, mark, plain = piece.groups()
        if bracket:
            depth = max(0, depth + (1 if bracket == b"(" else -1))
        elif depth:
            said.append(piece[0])
        elif quoted is not None:
            words.append(re.sub(rb"\\(.)", rb"\1", quoted, flags=re.S))
        elif address is not None:
            inside = address
        elif mark == b":" and inside is None:  # Friends: ann@example.com, bob@example.com;
            words = []
        elif mark:
            done()
        elif plain:
            words.append(plain)
    done()
    return found


# ---------------------------------------------------------------------- how a mail is built


@dataclass(frozen=True)
class Part:
    """A text in a mail: where it is, and how to read its bytes."""

    section: str  # as FETCH names it: "1.2"
    html: bool
    charset: str
    encoding: str
    size: int

    def read(self, raw: bytes, *, cut: bool = False) -> str:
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
    partly: bool = False  # there are more parts than mi looks at
    alone: bool = False  # it is one plain text and nothing else, not even something without a name

    def parts(self) -> list[Part]:
        return [part for piece in self.pieces for part in (*piece.plain, *piece.html)]


def layout(structure: list | None) -> Layout:
    """What a BODYSTRUCTURE says (RFC 3501, 7.4.2). One that isn't as it should be gives what could
    be read of it."""
    found, budget = Layout(), [PARTS]
    if structure:
        nested = isinstance(structure[0], list)
        found.pieces = _walk(structure, "" if nested else "1", found, budget)
        found.alone = not nested and not found.attached and any(p.plain for p in found.pieces)
    more = len(found.attached) - NAMES
    if more > 0:
        found.attached = [*found.attached[:NAMES], f"and {more} more"]
    return found


def _walk(
    node: list, section: str, found: Layout, budget: list[int], around: str = ""
) -> list[Piece]:
    """`around`: the kind of several parts that this is one of."""
    budget[0] -= 1
    if budget[0] < 0 or not node:
        found.partly = True
        return []
    if isinstance(node[0], list):  # several parts, and then what kind of several
        children = []
        while len(children) < len(node) and isinstance(node[len(children)], list):
            children.append(node[len(children)])
        kind = _word(node, len(children))
        placed, saying = _disposition(node[len(children) + 2 :])
        if _is_attached(placed, name := saying.get("filename", "")):  # as one: no text of the mail
            found.attached.append(_name(name, f"multipart/{kind}"))
            return []
        pieces = [_walk(child, f"{section}.{n}".lstrip("."), found, budget, kind)
                  for n, child in enumerate(children, 1)]  # fmt: skip
        if kind in ("related", "signed"):  # one of them is the text, and the others belong to it
            root = _root(children, _settings(node, len(children) + 1).get("start", ""))
            for n, each in enumerate(pieces):
                if n != root and each:
                    found.attached.append(_name("", f"text/{'html' if each[0].html else 'plain'}"))
            return pieces[root] if children else []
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
    # older programs only give a file its name. A version of the text can have one too, or all there is
    attached = _is_attached(placed, name) or name and around not in _VERSIONS
    if kind == "text" and subtype in ("plain", "html") and not attached:
        size = node[6] if len(node) > 6 and isinstance(node[6], bytes) else b""
        part = Part(section, subtype == "html", settings.get("charset", ""), _word(node, 5),
                    int(size) if re.fullmatch(rb"[0-9]{1,12}", size) else 0)  # fmt: skip
        return [Piece(html=[part])] if part.html else [Piece(plain=[part])]
    if name or placed == "attachment" or kind in ("message", "text"):  # a calendar's, say
        found.attached.append(_name(name, f"{kind}/{subtype}"))
    return []


def _root(children: list[list], start: str) -> int:
    """Which part of a multipart/related is shown (RFC 2387): the one with this Content-ID, or the first."""
    for n, child in enumerate(children):
        if (
            start
            and len(child) > 3
            and isinstance(child[3], bytes)
            and child[3].decode("latin-1").strip() == start.strip()
        ):
            return n
    return 0


_VERSIONS = ("", "alternative", "related", "signed")


def _is_attached(placed: str, name: str) -> bool:
    return placed == "attachment" or bool(placed and name)


def _name(name: str, kind: str) -> str:
    shown = one_line(header_text(name.encode("utf-8", "surrogateescape")))
    return shown or f"(no name, {one_line(kind)})"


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


# --------------------------------------------------------------------------------- HTML

# Not each way to hide a text on a page can be known, so mi shows nothing of one. All that is in it is read
# for one purpose: to tell whether the mail brings a code or a link that opens an account (mailcodes.py).
_ASIDE = re.compile(r"<!--[\s\S]*?(?:-->|\Z)|<(style|script)\b[\s\S]*?(?:</\1[^<>]*>?|\Z)", re.I)
_TAG = re.compile(r"</?([a-zA-Z][a-zA-Z0-9]{0,15})?[^<>]*>")
_LINES = frozenset(
    "address article aside blockquote br center dd div dl dt fieldset figure footer form h1 h2 h3 h4 h5 h6 header hr li main nav "
    "ol p pre section table title tr ul".split()
)
_LINK = re.compile(r"""\bhref\s{0,9}=\s{0,9}["']?\s{0,9}(https?://[^\s"'<>]{1,4000})""", re.I)
_LONG_NUMBER = re.compile(
    r"&#(?:[0-9]{8,}|[xX][0-9a-fA-F]{8,});?"
)  # Python takes its square to read it


def words_of(page: str) -> tuple[str, list[str]]:
    """All words of a page, seen or not, and where its links go. Never for an agent."""
    page = _ASIDE.sub(" ", page)
    links = [html.unescape(link) for link in _LINK.findall(page)]

    def instead(tag: re.Match[str]) -> str:
        name = (tag[1] or "").lower()
        return "\n" if name in _LINES else " " if name in ("td", "th") else ""

    text = html.unescape(_LONG_NUMBER.sub(" ", _TAG.sub(instead, re.sub(r"\s+", " ", page))))
    return tidy(text), links
