"""IMAP, as much of it as reading a few mails and leaving a draft needs (docs/sdlc/mail/spec.md).
What an agent may ask is mailing.py's to say. This module only speaks.

From RFC 3501 (IMAP4rev1), which every server still has. Python's own imaplib isn't used. It has no
deadline, only a wait for each read, and no limit for what a server sends: a literal is read at the
size the server names, and lines pile up for as long as they come. It puts the words of a search
into the command as they are, so a line break in one starts a second command, and takes one literal
for each command where a search needs several. And it can do everything: delete, move, mark.

Here a command is one of COMMANDS, a value goes in as a literal or was checked, and the server is
taken for hostile: every wait ends, each length is checked before anything is read, and what is too
long is read past, so that one strange mail can't close a mailbox.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import dataclasses
import queue
import re
import socket
import ssl
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone

from mi_bot import net
from mi_bot.tools.base import Cancelled

PORT = 993
# All mi ever sends. FETCH is only of BODY.PEEK, and EXAMINE opens a folder to read: SELECT, STORE,
# COPY, MOVE and EXPUNGE aren't here, and neither is what makes, renames or removes a folder
COMMANDS = frozenset({"CAPABILITY", "LOGIN", "AUTHENTICATE", "LIST", "EXAMINE", "UID SEARCH",
                      "UID FETCH", "APPEND", "LOGOUT"})  # fmt: skip
POLL = 0.1  # how soon a cancelled call is noticed
SMALL = 256 * 1024  # bytes a server may send in answer to a command that has little to say
LISTS = 4 * 1024 * 1024  # and for a list of folders or of message numbers
ONE_ANSWER = 128 * 1024  # one answer, but for the text of a mail. A longer one is read past
PASSED_OVER = 64 * 1024 * 1024  # and of those, no more than this in one command
DEPTH = 40  # how deep a list may be nested

_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


class MailError(Exception):
    """Nothing more can be read. The message is mi's own, and names no host, user or value."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class Refused(Exception):
    """The server said NO or BAD to a command. `said` is its own text."""

    def __init__(self, command: str, code: str, said: str):
        super().__init__("the mail server refused a command")
        self.command, self.code, self.said = command, code, said


def _odd(what: str) -> MailError:
    return MailError("protocol_error", f"the mail server sent {what}, so mi hung up")


# ------------------------------------------------------------------------- names of folders


def encoded(name: str) -> bytes:
    """A folder's name as IMAP writes it: modified UTF-7 (RFC 3501, 5.1.3)."""
    out = []
    for part in re.findall(r"[ -~]+|[^ -~]+", name):
        if part[0] < " " or part[0] > "~":
            wide = base64.b64encode(part.encode("utf-16-be")).rstrip(b"=").replace(b"/", b",")
            out.append(b"&" + wide + b"-")
        else:
            out.append(part.encode().replace(b"&", b"&-"))
    return b"".join(out)


def decoded(raw: bytes) -> str | None:
    """The name, or None for one that mi couldn't write back the same."""

    def wide(match: re.Match[bytes]) -> str:
        text = match[1].replace(b",", b"/")
        return base64.b64decode(text + b"=" * (-len(text) % 4)).decode("utf-16-be") or "&"

    try:
        parts = re.split(rb"(&[A-Za-z0-9+,]*-)", raw)
        name = "".join(wide(m) if (m := re.fullmatch(rb"&([A-Za-z0-9+,]*)-", part)) else part.decode("ascii")
                       for part in parts)  # fmt: skip
        return name if name.isprintable() and encoded(name) == raw else None
    except (UnicodeError, binascii.Error):
        return None


@dataclass(frozen=True)
class Folder:
    name: str
    flags: frozenset[str]  # in lower case: \noselect, \drafts


# ------------------------------------------------------------------------------ a command


PIECE = 16 * 1024  # sent at once, as much as TLS puts in one record


class Literal(bytes):
    """Text that is never read as IMAP: its length goes ahead of it, and the server counts."""


def quoted(text: str | bytes) -> bytes | Literal:
    """A value of the user's config. Between quotes where that can hold it, since some servers don't
    take a literal everywhere they should."""
    raw = text.encode() if isinstance(text, str) else text
    if re.fullmatch(rb"[ -~]*", raw) is None:
        return Literal(raw)
    return b'"' + raw.replace(b"\\", b"\\\\").replace(b'"', b'\\"') + b'"'


def day(when: date) -> bytes:
    """A date as SEARCH takes it. (strftime would write the month in the user's language.)"""
    return f"{when.day}-{_MONTHS[when.month - 1]}-{when.year:04}".encode()


# --------------------------------------------------------------------- reading an answer


class Atom(bytes):
    """A word of the protocol's, and not one of a mail's."""


@dataclass
class Answer:
    """One answer, in the pieces it came in: a line, and between two of them a literal."""

    pieces: list[bytes] = field(default_factory=list)

    @property
    def line(self) -> bytes:
        return self.pieces[0]


# What a list has. A quoted text ends at a quote that no backslash is before
_TOKEN = re.compile(rb'[ \t]*(?:([()])|"([^"\\]*(?:\\.[^"\\]*)*)"|([^\s()"]+))', re.S)
_LITERAL = re.compile(rb"~?\{(\d{1,20})\+?\}\Z")


def parsed(answer: Answer) -> list:
    """An answer as nested lists of Atom and bytes; None stands for NIL. ValueError for a text that
    isn't well formed: then it is this one answer that says nothing."""
    stack: list[list] = [[]]
    last = len(answer.pieces) - 1
    for n, piece in enumerate(answer.pieces):
        if n % 2:
            stack[-1].append(piece)
            continue
        text = _LITERAL.sub(b"", piece) if n < last else piece
        at, end = 0, len(text.rstrip())
        while at < end:
            token = _TOKEN.match(text, at)
            if token is None:
                raise ValueError
            at = token.end()
            if token[1] == b"(":
                if len(stack) > DEPTH:
                    raise ValueError
                stack.append([])
            elif token[1] == b")":
                done = stack.pop()
                if not stack:
                    raise ValueError
                stack[-1].append(done)
            elif token[2] is not None:
                stack[-1].append(re.sub(rb"\\(.)", rb"\1", token[2], flags=re.S))
            else:
                word = token[3]
                if b"[" in word and b"]" not in word:  # BODY[HEADER.FIELDS (FROM TO)] is one word
                    close = text.find(b"]", at)
                    if close < 0:
                        raise ValueError
                    rest = re.compile(rb"[^\s()]*").match(text, close)
                    word, at = text[token.start(3) : rest.end()], rest.end()
                stack[-1].append(None if word.upper() == b"NIL" else Atom(word))
    if len(stack) != 1:
        raise ValueError
    return stack[0]


@dataclass
class Fetched:
    """What the server said of one message. Nothing here has been believed yet."""

    uid: int
    flags: frozenset[str] | None = None  # in lower case
    arrived: datetime | None = None  # by the server's clock, not the sender's
    size: int = 0
    structure: list | None = None  # BODYSTRUCTURE
    header: bytes = b""
    texts: dict[str, bytes] = field(default_factory=dict)  # section -> its first bytes
    asked: dict[str, int] = field(default_factory=dict)  # and how many mi asked for

    def with_more(self, more: Fetched) -> Fetched:
        """With what another answer says of the same message."""
        said = {
            name: value for name, value in vars(more).items() if value not in (None, 0, b"", {})
        }
        return dataclasses.replace(self, **{**said, "texts": self.texts | more.texts})

    def whole(self, section: str, size: int) -> bool:
        """Whether all of a text came. `size` is the server's own count, and some count wrong."""
        came = len(self.texts.get(section, b""))
        return size <= came < self.asked.get(section, came + 1)


_INTERNAL = re.compile(
    rb" ?(\d{1,2})-([A-Za-z]{3})-(\d{4}) (\d\d):(\d\d):(\d\d) ([+-])(\d\d)(\d\d)"
)


def _arrived(raw: object) -> datetime | None:
    said = _INTERNAL.fullmatch(raw) if isinstance(raw, bytes) else None
    try:
        zone = timedelta(hours=int(said[8]), minutes=int(said[9])) * (-1 if said[7] == b"-" else 1)
        month = _MONTHS.index(said[2].decode().capitalize()) + 1
        return datetime(
            int(said[3]), month, *map(int, said.group(1, 4, 5, 6)), tzinfo=timezone(zone)
        )
    except (TypeError, ValueError):
        return None


# what comes after the numbers can't be a number too, or a long one would take its length squared
_SECTION = re.compile(rb"BODY\[(?:HEADER\.FIELDS [^\]]*|([0-9.]{1,200}))\](?:<[0-9]+>)?")


def _fetched(answer: Answer) -> Fetched | None:
    """A FETCH answer; None for any other, and for one that mi can't read."""
    if re.match(rb"\* \d+ FETCH[ (]", answer.line, re.I) is None:
        return None
    try:
        items = parsed(answer)[3]
        pairs = dict(zip(map(_name, items[::2]), items[1::2], strict=True))
        found = Fetched(int(pairs[b"UID"]))
    except (ValueError, TypeError, KeyError, IndexError):
        return None
    if isinstance(flags := pairs.get(b"FLAGS"), list):
        found.flags = frozenset(f.decode("latin-1").lower() for f in flags if isinstance(f, bytes))
    found.arrived = _arrived(pairs.get(b"INTERNALDATE"))
    if isinstance(size := pairs.get(b"RFC822.SIZE"), Atom) and re.fullmatch(rb"\d{1,12}", size):
        found.size = int(size)
    if isinstance(pairs.get(b"BODYSTRUCTURE"), list):
        found.structure = pairs[b"BODYSTRUCTURE"]
    for name, value in pairs.items():
        section = _SECTION.fullmatch(name)
        if section and isinstance(value, bytes):
            if section[1] is None:
                found.header = value
            else:
                found.texts[section[1].decode()] = value
    return found


def _name(item: object) -> bytes:
    if not isinstance(item, Atom):
        raise ValueError
    return bytes(item).upper()


# ------------------------------------------------------------------------ the connection


@dataclass
class Way:
    """How to reach a server. Always by TLS, on this machine too."""

    host: str
    port: int
    addresses: list[str]
    pin: str | None = None
    context: ssl.SSLContext | None = None

    def open(self, until: float) -> socket.socket:
        """The connection, once the server has shown a certificate mi takes."""
        failed: OSError = ConnectionRefusedError("no address")
        for n, address in enumerate(self.addresses):
            left = (until - time.monotonic()) / (len(self.addresses) - n)
            if left <= 0:
                raise TimeoutError("the mail server took too long")
            try:
                raw = socket.create_connection((address, self.port), left)
            except OSError as exc:
                failed = exc
                continue
            # a socket's timeout is for each read, and a handshake is many
            share = time.monotonic() + max(
                0.1, (until - time.monotonic()) / (len(self.addresses) - n)
            )
            watchdog = net._Watchdog(share)
            try:
                raw.settimeout(max(0.1, share - time.monotonic()))
                raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                watchdog.watch(raw)
                return net.secured(raw, self.host, self.pin, self.context)
            except BaseException as exc:
                raw.close()
                # another address may do better. But not after a certificate that mi doesn't take
                if not isinstance(exc, OSError) or isinstance(exc, net.CertUntrusted):
                    raise
                failed = TimeoutError("the mail server took too long") if watchdog.fired else exc
            finally:
                watchdog.close()
        raise failed


def _opened(way: Way, until: float, cancel: threading.Event) -> socket.socket:
    """The connection, or Cancelled as soon as nobody wants it. A connect and a handshake wait for the server in one
    go, so that is left to a thread, which hangs up by itself if it is too late."""
    came: queue.SimpleQueue[tuple[socket.socket | None, BaseException | None]] = queue.SimpleQueue()
    unwanted = threading.Event()

    def hang_up() -> None:
        with contextlib.suppress(queue.Empty):
            if sock := came.get_nowait()[0]:
                sock.close()

    def work() -> None:
        try:
            came.put((way.open(until), None))
        except BaseException as exc:  # noqa: BLE001 - raised again by who waits for it
            came.put((None, exc))
        if unwanted.is_set():
            hang_up()

    threading.Thread(target=work, daemon=True).start()
    while True:
        try:
            sock, failed = came.get(timeout=POLL)
        except queue.Empty:
            if cancel.is_set():
                unwanted.set()
                hang_up()
                raise Cancelled() from None
            continue
        if failed is not None:
            raise failed
        return sock


class Connection:
    """One session. `until` is when the wait for the server ends, whatever it sends."""

    def __init__(self, way: Way, until: float, cancel: threading.Event):
        self.until, self._cancel = until, cancel
        self._buffer, self._at, self._room, self._count = bytearray(), 0, SMALL, 0
        self._over = 0  # bytes of answers that were read past, in this command
        self.capabilities: frozenset[str] = frozenset()
        self.idle = True  # whether it has the whole answer to the last command, and can ask again
        self.uidvalidity = 0  # of the folder that is open
        self._sock = _opened(way, until, cancel)
        try:
            self._greeted()
        except BaseException:
            self._sock.close()
            raise

    # -- bytes, lines and answers

    def _more(self) -> None:
        """Some more bytes, before the deadline."""
        while True:
            if self._cancel.is_set():
                raise Cancelled()
            left = self.until - time.monotonic()
            if left <= 0:
                raise TimeoutError("the mail server took too long")
            self._sock.settimeout(min(POLL, left))
            try:
                chunk = self._sock.recv(65536)
            except TimeoutError:
                continue
            if not chunk:
                raise ConnectionResetError("the server hung up")
            del self._buffer[: self._at]
            self._at = 0
            self._buffer += chunk
            return

    def _spend(self, size: int, keep: bool) -> None:
        """Count what is read: against what mi asked for, or against what it reads past."""
        if keep:
            self._room -= size
            if self._room < 0:
                raise _odd("more than mi asked for")
            return
        self._over += size
        if self._over > PASSED_OVER:
            raise _odd("more than mi asked for")

    def _line(self, most: int) -> bytes | None:
        """A line without its end; None for one over `most`, which is read past. Its last bytes are
        in `_tail` then, since they can say that a literal follows."""
        kept, self._tail = bytearray(), b""
        while True:
            end = self._buffer.find(b"\n", self._at)
            part = self._buffer[self._at : end + 1 if end >= 0 else len(self._buffer)]
            self._at += len(part)
            self._spend(len(part), len(kept) <= most)
            self._tail = (self._tail + part)[-64:]
            if len(kept) <= most:
                kept += part
            if end >= 0:
                self._tail = self._tail.rstrip(b"\r\n")
                return bytes(kept).rstrip(b"\r\n") if len(kept) <= most else None
            self._more()

    def _take(self, size: int, keep: bool) -> bytes:
        """The next `size` bytes, or b"" when they aren't kept."""
        out = bytearray()
        self._spend(size, keep)  # before any of it is read
        while size:
            if self._at == len(self._buffer):
                self._more()
            part = self._buffer[self._at : self._at + size]
            self._at += len(part)
            size -= len(part)
            if keep:
                out += part
        return bytes(out)

    def _answer(self, most: int) -> Answer | None:
        """The next answer, whole; None for one that is longer than `most`, which is read past."""
        answer, room = Answer(), most
        while True:
            line = self._line(room if answer else -1)
            if answer is not None and line is not None:
                answer.pieces.append(line)
                room -= len(line)
            else:
                answer = None
            literal = _LITERAL.search(line if line is not None else bytes(self._tail))
            if literal is None:
                return answer
            size = int(literal[1])
            if size > room:
                answer = None
            raw = self._take(size, answer is not None)
            if answer is not None:
                answer.pieces.append(raw)
                room -= size

    # -- commands

    def _send(self, data: bytes, checked: bool = True) -> None:
        """In pieces: a socket's timeout is for each write, and a server may take a little at a time."""
        left = memoryview(data)
        while left:
            if checked:
                self.check()
            elif time.monotonic() > self.until:
                raise TimeoutError("the mail server took too long")
            self._sock.settimeout(POLL)
            try:
                left = left[self._sock.send(left[:PIECE]) :]
            except (TimeoutError, ssl.SSLWantWriteError):  # it takes nothing now: the same again
                continue

    def _command(
        self, name: str, *parts: bytes, room: int = SMALL, most: int = ONE_ANSWER,
        replies: Iterable[bytes] = (), leaves: Callable[[], None] | None = None,
    ) -> Iterator[Answer | None]:  # fmt: skip
        """Send one command and give each answer to it, up to its end. Raises Refused for a NO or a
        BAD. `parts` are mi's own words, or a Literal for any text that isn't. `replies`: what else to
        say each time the server asks for more. `leaves` is told right before a Literal goes out."""
        if name not in COMMANDS:
            raise AssertionError("not one of mi's commands")
        self._room, self._over, self._count = room, 0, self._count + 1
        tag, replies = f"m{self._count}".encode(), iter(replies)
        line = tag + b" " + name.encode()
        waiting: list[bytes] = []  # what goes out once the server has said that it is ready
        for part in parts:
            if isinstance(part, Literal):
                waiting.append(line + b" {%d}\r\n" % len(part))
                line = bytes(part)
                continue
            if re.fullmatch(rb"[ -~]*", part) is None:
                raise AssertionError("a value that wasn't checked")
            line += b" " + part
        waiting.append(line + b"\r\n")
        self.idle = False
        self._send(waiting.pop(0), checked=name != "LOGOUT")  # which goes out after a cancel too
        while True:
            answer = self._answer(most)
            if answer is None:
                yield None
            elif answer.line[:1] == b"+":
                said = waiting.pop(0) if waiting else next(replies, None)
                if said is None:
                    raise _odd("a question mi can't place")
                self.check()  # a cancel may have come while the server got ready
                if leaves:
                    leaves()
                self._send(said)
            elif answer.line[:2] == b"* ":
                if answer.line[:6].upper() == b"* BYE " and name != "LOGOUT":
                    raise MailError("server_busy", "the mail server ended the connection. It may be too "
                                    "busy, or have too many connections of this user")  # fmt: skip
                yield answer
            elif answer.line.startswith(tag + b" "):
                said, self.idle = answer.line[len(tag) + 1 :], True
                if said[:2].upper() != b"OK":
                    raise _refused(name, said)
                if waiting:
                    raise _odd("an answer before it had the whole command")
                yield Answer([said])
                return
            else:
                raise _odd("an answer mi can't place")

    def _greeted(self) -> None:
        answer = self._answer(ONE_ANSWER)
        said = answer.line.upper() if answer else b""
        if said.startswith(b"* BYE"):
            raise MailError("server_busy", "the mail server takes no connection now")
        if not said.startswith(b"* OK"):  # PREAUTH too: mi has shown nobody a password yet
            raise _odd("something else than an IMAP server's greeting")
        words: set[str] = set()
        for answer in self._command("CAPABILITY"):
            if answer and answer.line.upper().startswith(b"* CAPABILITY "):
                words |= set(answer.line.upper().decode("latin-1").split()[2:])
        self.capabilities = frozenset(words)
        if "IMAP4REV1" not in words:
            raise _odd("no word that it speaks IMAP4rev1")

    # -- signing in

    def login(self, user: str, password: str) -> None:
        if "LOGINDISABLED" in self.capabilities:
            raise MailError("no_password_login", "the mail server takes no password. It wants a sign-in "
                            "with a browser: sign_in in place of password")  # fmt: skip
        for _ in self._command("LOGIN", quoted(user), quoted(password)):
            pass

    def authenticate(self, user: str, token: str) -> None:
        """With an OAuth token (XOAUTH2, as Microsoft and Google describe it)."""
        if "AUTH=XOAUTH2" not in self.capabilities:
            raise MailError("no_token_login", "the mail server takes no OAuth token (XOAUTH2). It wants a "
                            "password: password in place of sign_in")  # fmt: skip
        said = base64.b64encode(f"user={user}\1auth=Bearer {token}\1\1".encode())
        # after a refusal the server says why, and then waits for an empty line
        first = [said] if "SASL-IR" in self.capabilities else []
        rest = [b"\r\n"] if first else [said + b"\r\n", b"\r\n"]
        for _ in self._command("AUTHENTICATE", b"XOAUTH2", *first, replies=rest):
            pass

    # -- folders and messages

    def folders(self) -> list[Folder]:
        found = []
        for answer in self._command("LIST", b'""', b'"*"', room=LISTS):
            if answer is None or not answer.line.upper().startswith(b"* LIST "):
                continue
            try:
                _, _, flags, _, name = parsed(answer)
                flags = frozenset(flag.decode("latin-1").lower() for flag in flags)
            except (ValueError, TypeError, AttributeError):
                continue
            if isinstance(name, bytes) and (said := decoded(bytes(name))) is not None:
                found.append(Folder(said, flags))
        return found

    def examine(self, folder: str) -> int:
        """Open a folder to read only, and how many messages it has."""
        self.uidvalidity, count = 0, 0
        for answer in self._command("EXAMINE", quoted(encoded(folder))):
            line = answer.line if answer else b""
            if said := re.match(rb"\* OK \[UIDVALIDITY (\d{1,10})\]", line, re.I):
                self.uidvalidity = int(said[1])
            elif said := re.match(rb"\* (\d{1,10}) EXISTS", line, re.I):
                count = int(said[1])
            elif re.match(rb"OK \[READ-WRITE\]", line, re.I):
                raise _odd("word that the folder is open to be written")
        if not self.uidvalidity:
            raise _odd("no word of which messages the folder's numbers are for (UIDVALIDITY)")
        return count

    def search(self, *criteria: bytes) -> list[int]:
        """The numbers of the messages that match, the newest first."""
        found: set[int] = set()
        unicode = any(isinstance(c, Literal) and not c.isascii() for c in criteria)
        charset = [b"CHARSET", b"UTF-8"] if unicode else []
        for answer in self._command("UID SEARCH", *charset, *criteria, room=LISTS, most=LISTS):
            if answer and answer.line[:8].upper() == b"* SEARCH":
                found |= {
                    int(n) for n in answer.line[8:].split() if re.fullmatch(rb"[0-9]{1,10}", n)
                }
        return sorted(found, reverse=True)

    def fetch(self, uids: Iterable[int], *items: bytes, room: int, most: int = ONE_ANSWER) -> dict[int, Fetched]:  # fmt: skip
        """What the server says of these messages. One is missing if it is gone, if its answer was
        over `most`, or if mi can't read that."""
        wanted, found = set(uids), {}
        if not wanted:
            return {}
        if any(re.search(rb"BODY\[|RFC822(?!\.SIZE)", item) for item in items):
            raise AssertionError("this would mark the message as read")
        numbers = ",".join(map(str, sorted(wanted))).encode()
        for answer in self._command("UID FETCH", numbers, b"(UID", *items[:-1], items[-1] + b")",
                                    room=room, most=most):  # fmt: skip
            one = _fetched(answer) if answer else None
            if one and one.uid in wanted:
                # a server also tells of what another program changed meanwhile, in an answer of its own
                found[one.uid] = found[one.uid].with_more(one) if one.uid in found else one
        return found

    def dates(self, uids: list[int]) -> dict[int, datetime]:
        """When each of these arrived. Some hundred at a time, since a server takes no endless line."""
        found: dict[int, datetime] = {}
        for at in range(0, len(uids), 500):
            some = uids[at : at + 500]
            got = self.fetch(some, b"INTERNALDATE", room=len(some) * 300 + SMALL)
            found |= {uid: one.arrived for uid, one in got.items() if one.arrived}
        return found

    def senders(self, uids: list[int], most: int) -> dict[int, Fetched]:
        """Of each of these its From header alone, and no more of it than `most`."""
        found: dict[int, Fetched] = {}
        for at in range(0, len(uids), 500):
            some = uids[at : at + 500]
            found |= self.fetch(some, b"BODY.PEEK[HEADER.FIELDS (FROM)]<0.%d>" % most,
                                room=len(some) * (most + 300) + SMALL)  # fmt: skip
        return found

    def check(self) -> None:
        """Between two mails that mi reads: there is time left, and nobody cancelled."""
        if self._cancel.is_set():
            raise Cancelled()
        if time.monotonic() > self.until:
            raise TimeoutError("the mail server took too long")

    def append(self, folder: str, message: bytes, leaves: Callable[[], None]) -> None:
        """Leave a draft in a folder. The one command that writes. `leaves` is told when it does: before that,
        the server has nothing of it."""
        for _ in self._command(
            "APPEND", quoted(encoded(folder)), b"(\\Draft)", Literal(message), leaves=leaves
        ):
            pass

    def close(self) -> None:
        """Say goodbye and hang up. In the middle of an answer mi only hangs up."""
        self.until = min(self.until, time.monotonic() + 1)
        with contextlib.suppress(OSError, MailError, Refused, Cancelled):
            if self.idle:
                for _ in self._command("LOGOUT"):
                    pass
        self._sock.close()


def _refused(name: str, said: bytes) -> Refused:
    text = said.decode("utf-8", "replace")
    code = re.match(r"(?:NO|BAD) \[([A-Z-]+)", text, re.I)
    return Refused(name, code[1].upper() if code else "", text)
