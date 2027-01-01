"""The text of an answer, in the letters its site wrote it in.

Read in another charset than its own, a value the site repeats isn't the value any more to mi, but
it still is to whoever gets the text and turns it back. An agent can ask for that (`?charset=`), so
what mi can't read for certain isn't shown at all.
"""

from __future__ import annotations

import codecs
import re
from collections.abc import Callable
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from mi_bot.scrub import Scrubber

_DECLARED = re.compile(r"""charset\s*=\s*["']?([\w.:+-]{1,40})""", re.I)
# in the page itself, which its first bytes say (HTML's meta, XML's first line)
_IN_PAGE = re.compile(rb"""<(?:meta\b[^>]{0,200}?\bcharset|\?xml\b[^>]{0,100}?\bencoding)\s*=\s*["']?\s*([\w.:-]{1,40})""", re.I)  # fmt: skip
_MARKS = [
    (codecs.BOM_UTF8, "utf-8"),
    (codecs.BOM_UTF32_LE, "utf-32-le"),  # before UTF-16's, which it begins with
    (codecs.BOM_UTF32_BE, "utf-32-be"),
    (codecs.BOM_UTF16_LE, "utf-16-le"),
    (codecs.BOM_UTF16_BE, "utf-16-be"),
]
_WIDE = ("utf-16", "utf-32")
_PACKED = ("gzip", "x-gzip", "deflate", "br", "zstd", "compress", "x-compress")
MOST_BAD = 50  # one letter in so many may be wrong in UTF-8: then it is still that
# text in which each byte is its own letter, whatever the page says. Not so for EBCDIC or UTF-7
_PLAIN = bytes(n for n in range(0x20, 0x7F) if n != 0x5C) + rb"\n\u0041"
# what a browser reads for ISO-8859-1 and ASCII too. Five of its bytes have no letter
_WINDOWS = {n: bytes([n]).decode("cp1252", "ignore") or chr(n) for n in range(0x80, 0xA0)}


NO_TEXT = "it has bytes that are no text"


class Unreadable(ValueError):
    """mi can't be sure what the text says. The message is mi's own, for the agent."""


def text_of(
    data: bytes,
    content_type: str = "",
    encoding: str = "",
    *,
    cut: bool = False,
    known: Callable[[str], int] = lambda text: 0,
    spoiled: Callable[[str], bool] = lambda text: False,
) -> str:
    """What an answer says, or `Unreadable`. `cut`: it ends anywhere, in half a letter too. `known`:
    how many places of a text have a value of the user's: one that is there only when the bytes are
    read as UTF-8 was written in that, whatever the site says. `spoiled`: whether a wrong letter may
    be one of a value's. Shown so, it would be the value to anyone who knows the charset."""
    if not data:
        return ""
    _not_packed(encoding)
    charset, start = _charset(data, content_type)
    text = _decoded(data[start:], charset, cut)
    if "\0" in text:
        raise Unreadable(NO_TEXT)
    if spoiled(text):
        raise _not_in(charset)
    if charset != "utf-8" and known(data.decode("utf-8", "replace")) > known(text):
        raise Unreadable("it isn't in the charset it says it is in")
    return text


def of(result, scrubber: Scrubber | None = None, *, cut: bool = False) -> str:
    """`text_of` an answer (net.HttpResult), where `scrubber` has the values."""
    _not_a_part(result)
    said = [result.header(name) or "" for name in ("content-type", "content-encoding")]
    if scrubber is None:
        return text_of(result.body, *said, cut=cut)

    def spoiled(text: str) -> bool:  # the start of a value that the end cuts off is no wrong one
        return scrubber.spoiled(scrubber.whole_tail(text) if cut else text)

    return text_of(result.body, *said, cut=cut, known=lambda text: len(scrubber.spans(text)),
                   spoiled=spoiled)  # fmt: skip


def only_utf8(result) -> None:
    """For an answer that has to be UTF-8 (MCP's) and is read as it comes: `Unreadable` if its head
    (net.HttpResult) says anything else, in any of its lines. `utf8` is for what comes then."""
    _not_a_part(result)
    for name, value in result.headers:
        if name.lower() == "content-encoding":
            _not_packed(value)
        elif name.lower() == "content-type":
            if any(_name(said) != "utf-8" for said in _DECLARED.findall(value)):
                raise Unreadable("it is in another charset than UTF-8")


def utf8(data: bytes, spoiled: Callable[[str], bool] = lambda text: False) -> str:
    """What it says, all of it or one whole message, without the mark that it may begin with. Not a
    letter may be wrong. `spoiled`: as for `text_of`."""
    if b"\0" in data:
        raise Unreadable(NO_TEXT)
    try:
        text = data.removeprefix(codecs.BOM_UTF8).decode("utf-8")
    except UnicodeDecodeError:
        raise _not_in("utf-8") from None
    if spoiled(text):
        raise _not_in("utf-8")
    return text


def _not_a_part(result) -> None:
    """Some bytes out of the middle can end in the middle of a value. mi asks no site for that, so one that
    does it was asked in a way mi doesn't know. (Not `items 0-24/3000`, which is a page of a list.)"""
    for name, value in result.headers:
        odd = name.lower() == "content-range" and value.strip().lower().startswith("bytes")
        if (
            odd
            or name.lower() == "content-type"
            and value.strip().lower().startswith("multipart/byteranges")
        ):
            raise Unreadable("it is only some bytes of an answer, which mi didn't ask for")


def _not_packed(encoding: str) -> None:
    if (packed := encoding.strip().lower()) in ("", "identity"):
        return
    if packed in _PACKED:
        raise Unreadable("it is compressed, though mi asked for it as it is")
    raise Unreadable("it has a content encoding that mi doesn't know")


def _charset(data: bytes, content_type: str) -> tuple[str, int]:
    """Python's name for the charset, and how many bytes at the start only say which it is."""
    for mark, name in _MARKS:
        if data.startswith(mark):
            return name, len(mark)
    found = _DECLARED.search(content_type)
    said = found[1] if found else ""
    if not said and (inside := _IN_PAGE.search(data[:1024])):
        said = inside[1].decode("ascii", "replace")
        if said.lower().startswith(_WIDE):  # it couldn't have been found
            said = ""
    name = _name(said or "utf-8")
    if name.startswith(_WIDE):  # with no mark, which end comes first is left open
        return name if name[-3:] in ("-le", "-be") else _wide(data) or f"{name}-be", 0
    if not _is_plain(name):
        raise Unreadable("it is in a charset that mi doesn't read")
    return (b"\0" in data and _wide(data)) or name, 0


def _name(said: str) -> str:
    """Python's own name for a charset, or "" for none it has."""
    try:
        return codecs.lookup(said).name
    except LookupError:
        return ""


def _is_plain(name: str) -> bool:
    """Not Python's own ways to write a text either, such as unicode_escape."""
    try:
        return _PLAIN.decode(name) == _PLAIN.decode()
    except (LookupError, UnicodeError):
        return False


def _wide(data: bytes) -> str:
    """UTF-16 or UTF-32, by where the empty half of each letter is; "" if it is neither."""
    sample = data[:65536]
    empty = [sample[n::4].count(0) * 4 / max(len(sample), 1) for n in range(4)]
    for name, where in (("utf-32-le", (2, 3)), ("utf-32-be", (0, 1))):
        if all(empty[n] > 0.9 for n in where):
            return name
    ends = (empty[1] + empty[3]) - (empty[0] + empty[2])
    return "" if abs(ends) < 0.1 else "utf-16-le" if ends > 0 else "utf-16-be"


def _not_in(charset: str) -> Unreadable:
    return Unreadable(f"it isn't text in {charset.upper()}, which it says or seems to be")


def _decoded(data: bytes, charset: str, cut: bool) -> str:
    if charset in ("cp1252", "iso8859-1", "ascii"):
        return data.decode("latin-1").translate(_WINDOWS)
    try:
        return codecs.getincrementaldecoder(charset)("strict").decode(data, final=not cut)
    except UnicodeError:
        # a diff or a log often has a few letters of an older charset
        if charset == "utf-8":
            text = data.decode("utf-8", "replace")
            if text.count("\ufffd") * MOST_BAD <= len(text):
                return text
        raise _not_in(charset) from None


def of_output(data: bytes, known: Callable[[str], int]) -> str:
    """The charset of what a program printed: UTF-8, or UTF-16 where that shows. Text can have empty
    bytes for other reasons (`env -0`), so not where that would hide a value that UTF-8 shows."""
    wide = next((name for mark, name in _MARKS if data.startswith(mark)), "")
    wide = wide or (_wide(data) if b"\0" in data else "")
    if wide and known(data.decode(wide, "replace")) >= known(data.decode("utf-8", "replace")):
        return wide
    return "utf-8"
