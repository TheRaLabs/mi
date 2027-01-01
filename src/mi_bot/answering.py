"""What a script of `mi with` may have of an answer (docs/sdlc/scripts/spec.md W6, W7): all of it, to the
letter, but for the keys. What mi can't clean or can't read for certain is `Unreadable`."""

from __future__ import annotations

import bz2
import contextlib
import dataclasses
import io
import lzma
import re
import zipfile
import zlib
from collections.abc import Iterator
from typing import Any

from mi_bot import attaching, decoding, keyshapes, net
from mi_bot.scrub import REDACTED, Scrubber

MOST = 64 * 1024 * 1024  # bytes in a request, in an answer, and in one event of a stream
SMALL = 200_000  # bytes of a file in which mi looks for escapes too, whatever it is
_PRINTED = bytes(range(0x20, 0x7F)) + b"\t\r\n"
# what is read as text, whatever it says. Of the rest, a file passes if it has no key in its bytes
TEXT = re.compile(
    r"text/.*|[^/]*/(?:.*[.+-])?(?:jsonl?|ndjson|xml|yaml|javascript|graphql|x-www-form-urlencoded)(?:[+-].*)?|"
)


class Cleaner:
    """Takes the keys out of what goes back. One for each answer: it counts what it took."""

    def __init__(self, scrubber: Scrubber):
        self.scrubber, self.count = scrubber, 0

    def text(self, text: str) -> str:
        """The text itself if there is nothing in it, to the letter."""
        before, written = text.count(REDACTED), self.scrubber.holds(text)
        clean = attaching.cleaned(self.scrubber, text, written)  # JSON stays JSON
        if (written or clean is not text) and self.scrubber.holds(clean):
            clean = self.scrubber.scrub_text(clean)
        data = clean.encode("utf-8", "surrogatepass")
        kept, last = [], 0
        for one in keyshapes.find(data):  # of keys that mi doesn't have
            kept += (data[last : one.start], REDACTED.encode())
            last = one.end
        if kept:
            clean = (b"".join(kept) + data[last:]).decode("utf-8", "surrogatepass")
        self.count += max(0, clean.count(REDACTED) - before)
        return clean

    def utf8(self, data: bytes) -> bytes:
        """Whole letters, or Unreadable."""
        text = decoding.utf8(data, self.scrubber.spoiled)
        clean = self.text(text)
        return data if clean == text else clean.encode()

    def whole(self, head: net.HttpResult, data: bytes, kind: str) -> tuple[bytes, str]:
        """A body that is all there, and the charset it is in now if that is another."""
        if not data:
            return data, ""
        for (
            name,
            value,
        ) in head.headers:  # each such line: a script can take any of them at its word
            if name.lower() == "content-encoding":
                decoding.text_of(b" ", encoding=value)
        if not TEXT.fullmatch(kind):
            decoding.only_utf8(head)
            with contextlib.suppress(decoding.Unreadable):
                return self.utf8(data), ""  # a text file, sent as one
            self._file(data)
            return data, ""
        text = decoding.of(dataclasses.replace(head, body=data), self.scrubber)
        clean = self.text(text)
        if not mostly_text(data):  # whatever it says it is
            self._file(data, packed=clean != text)
        return (data, "") if clean == text else (clean.encode(), "utf-8")

    def _file(self, data: bytes, packed: bool = False) -> None:
        """A picture, a sound or an archive can't be cleaned, so one with a key in it isn't passed on. `packed`:
        only what is packed in it counts, since the rest has been cleaned."""
        for part in (*([] if packed else [data]), *unpacked(data)):
            # without its empty bytes, text in UTF-16 or UTF-32 reads as any other
            text, letters = (
                part.replace(b"\0", b"").decode("latin-1"),
                part.decode("utf-8", "replace"),
            )
            has = self.scrubber.stands(text)
            words = mostly_text(part)
            # it may have escapes: too slow for a big one
            if not has and (words or len(part) <= SMALL):
                has = self.scrubber.holds(text)
            if not has and words and part is data:  # and keys that mi doesn't have
                has = bool(keyshapes.find(text.encode("latin-1")))
            if has or self.scrubber.stands(letters) or self.scrubber.spoiled(letters):
                raise decoding.Unreadable("it is a file with a key in it")


def mostly_text(data: bytes) -> bool:
    data = data.replace(b"\0", b"")
    return len(data.translate(None, _PRINTED)) * 10 <= len(data)


_BROKEN = (
    zlib.error,
    lzma.LZMAError,
    zipfile.BadZipFile,
    OSError,
    EOFError,
    ValueError,
    RuntimeError,
)
_TOO_MUCH = "it is a file that holds more than mi can look through for a key"
_LOCKED = "it is an archive with something in it that mi can't open, to look for a key"
_PACKED = (
    b"\x1f\x8b",
    b"PK\x03\x04",
    b"BZh",
    b"\xfd7zXZ",
    b"\x78\x01",
    b"\x78\x5e",
    b"\x78\x9c",
    b"\x78\xda",
)
_MAGIC = {bz2.BZ2Decompressor: b"BZh", lzma.LZMADecompressor: b"\xfd7zXZ"}
DEEP = 4  # files in files


def unpacked(data: bytes, left: list[int] | None = None, deep: int = DEEP) -> Iterator[bytes]:
    """What is in a compressed file or an archive that Python can open, and in those that are in it: a site
    could make one of what it was sent. `Unreadable` if that is more than MOST in all, or if a part of an
    archive can't be opened, since a key in it would be unseen. `left`: how much more may come."""
    left = [MOST] if left is None else left
    for part in _parts(data, left):
        yield part
        if part.startswith(_PACKED):
            if not deep:
                raise decoding.Unreadable(_TOO_MUCH)
            yield from unpacked(part, left, deep - 1)


def _parts(data: bytes, left: list[int]) -> Iterator[bytes]:
    def less(part: bytes) -> bytes:
        left[0] -= len(part)
        if left[0] < 0:
            raise decoding.Unreadable(_TOO_MUCH)
        return part

    view = memoryview(data)
    for start in (lambda: zlib.decompressobj(47), lambda: zlib.decompressobj(-15), bz2.BZ2Decompressor,
                  lzma.LZMADecompressor):  # fmt: skip
        at = 0
        for _ in range(1000):  # one can stand behind another
            part, at = _opened(start(), view, at, left[0])
            if less(part):
                yield part
            if at >= len(view):
                break
        else:
            raise decoding.Unreadable(_TOO_MUCH)
    if not zipfile.is_zipfile(io.BytesIO(data)):
        if data.startswith(b"PK\x03\x04"):  # its end is missing, and what it holds is not
            raise decoding.Unreadable(_LOCKED)
        return
    small = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for info in archive.infolist():
                with archive.open(info) as file:
                    part = less(file.read(left[0] + 1))
                # each by itself but for the texts, since what isn't text is looked at another way
                if part.startswith(_PACKED) or not mostly_text(part):
                    yield part
                else:
                    small.append(part)
    except decoding.Unreadable:
        raise
    except (*_BROKEN, NotImplementedError):
        raise decoding.Unreadable(_LOCKED) from None
    yield b"\n".join(small)


def _opened(one: Any, data: memoryview, at: int, left: int) -> tuple[bytes, int]:
    """What comes out, at most a byte more than `left`, and where the next one may begin. A file that breaks
    off, has a wrong checksum or only begins like one has given something by then, which counts."""
    out, before, piece = bytearray(), None, b""
    magic = _MAGIC.get(type(one))
    begins = magic is not None and bytes(data[at : at + 9]).startswith(magic)
    try:
        while at < len(data):
            piece, before = data[at : at + 65536], one.copy() if hasattr(one, "copy") else None
            out += one.decompress(piece, left + 1 - len(out))
            at += len(piece)
            if len(out) > left:
                return bytes(out), len(data)
            if one.eof:
                return bytes(out), at - len(one.unused_data)
    except _BROKEN:
        with contextlib.suppress(*_BROKEN):  # up to the very byte that is wrong
            for n in range(len(piece) if before else 0):
                if len(out) <= left:
                    out += before.decompress(piece[n : n + 1], left + 1 - len(out))
    if begins:  # these two give nothing of a block that isn't whole
        raise decoding.Unreadable(_LOCKED)
    return bytes(out), len(data)
