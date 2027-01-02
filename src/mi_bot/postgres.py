"""Postgres's wire protocol, as much of it as one read needs (docs/sdlc/next-asks/spec.md Q).
What an agent may ask is querying.py's to say. This module only speaks.

From https://www.postgresql.org/docs/current/protocol.html, version 3.0, which every server and
pooler has. The server is taken for hostile until it has shown who it is, and for broken after
that: each length is checked before anything is read, all of a read together has a limit, every
wait has an end, and a message that doesn't belong where it came ends the connection.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import ipaddress
import re
import secrets
import socket
import ssl
import stringprep
import struct
import threading
import time
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, unquote, urlsplit

from mi_bot import net
from mi_bot.policy import norm_host
from mi_bot.tools.base import Cancelled

PORT = 5432
VERSION, SSL_REQUEST, CANCEL_REQUEST = 196608, 80877103, 80877102
LOGIN_BYTES = 256 * 1024  # all a server may send before it is ready for a query
OWN_BYTES = 1024 * 1024  # and in answer to a query of mi's own
POLL = 0.1  # how soon a cancelled call is noticed

TLS_MODES = ("require", "verify-ca", "verify-full")
MODES = ("disable", "allow", "prefer", *TLS_MODES)
# Settings of other programs, which say nothing of where a connection goes or how safe it is
_IGNORED = {"application_name", "connect_timeout", "pgbouncer", "connection_limit", "pool_timeout"}
_SIGNS = ("In the password, a sign that isn't a letter or a digit has to be percent-encoded, such as "
          "%40 for @ and %2F for /")  # fmt: skip


class PgError(Exception):
    """Nothing more can be read. The message is mi's own and names no host, user or value."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class ServerError(Exception):
    """An ErrorResponse: `fields` is what the server says of it, by the letter of each field."""

    def __init__(self, fields: dict[str, str]):
        super().__init__("the server answered with an error")
        self.fields = fields

    @property
    def state(self) -> str:
        """Its SQLSTATE, or "" for a text that isn't one."""
        code = self.fields.get("C", "")
        return code if re.fullmatch(r"[0-9A-Z]{5}", code) else ""


class TooMuch(Exception):
    """The answer is over the limit. The rest of it was not read."""


def _odd(what: str) -> PgError:
    return PgError("protocol_error", f"the database's server sent {what}, so mi hung up")


# --------------------------------------------------------------------------- the URL


@dataclass(frozen=True)
class Target:
    """What a connection URL says."""

    host: str
    port: int
    user: str
    password: str = field(repr=False)
    database: str
    sslmode: str = "prefer"
    channel_binding: str = "prefer"

    @property
    def here(self) -> bool:
        """Whether it names this machine. By the name alone: what a DNS server says of another
        one decides nothing about whether the connection needs TLS."""
        try:
            return ipaddress.ip_address(self.host).is_loopback
        except ValueError:
            return self.host == "localhost"

    @property
    def server(self) -> str:
        """`host:port`, as [tools.certs] names it."""
        return f"[{self.host}]:{self.port}" if ":" in self.host else f"{self.host}:{self.port}"


def parse_url(url: str) -> Target:
    """The parts of a `postgres://` URL. Whatever mi can't honour is refused and never ignored:
    without a word, sslmode=verify-full or a second host would be another connection than the one
    the user wrote. No message has any of the URL in it."""

    def bad(why: str) -> PgError:
        return PgError("database_url", why)

    if not re.match(r"postgres(ql)?://", url):
        raise bad("it doesn't start with postgres://")
    if not url.isprintable() or " " in url:  # urlsplit would drop some of these without a word
        raise bad("it has a space, a line break or a control character in it")
    try:
        parts = urlsplit(url)
        host, port = parts.hostname or "", parts.port
        user, password, database = (
            unquote(text or "", errors="strict")
            for text in (parts.username, parts.password, parts.path[1:])
        )
        settings = parse_qsl(parts.query, keep_blank_values=True, strict_parsing=bool(parts.query))
    except ValueError:  # its message quotes the URL
        raise bad(f"mi can't read it. {_SIGNS}") from None
    if "#" in url or not (user and password):
        raise bad(f"it needs a user, a password and a host. {_SIGNS}")
    if not host or "%" in host:
        raise bad("it has no host mi can connect to by TCP (mi uses no sockets of this machine)")
    if "," in parts.netloc.rpartition("@")[2]:
        raise bad("it names several hosts, and mi connects to one")
    if port == 0 or "\0" in user + password + database:
        raise bad("mi can't read it")
    said = dict(settings)
    if len(said) < len(settings):
        raise bad("it has a setting twice")
    if said.keys() - _IGNORED - {"sslmode", "channel_binding"}:
        raise bad("it has a setting mi doesn't know after the question mark. It knows sslmode and "
                  "channel_binding, and has no use for " + ", ".join(sorted(_IGNORED)))  # fmt: skip
    sslmode, binding = said.get("sslmode", "prefer"), said.get("channel_binding", "prefer")
    if sslmode not in MODES or binding not in ("disable", "prefer", "require"):
        raise bad("its sslmode or channel_binding isn't one that Postgres has")
    try:
        host = str(ipaddress.ip_address(host))  # an IPv6 address has many spellings
    except ValueError:
        host = norm_host(host)
    target = Target(host, port or PORT, user, password, database or user, sslmode, binding)
    if sslmode == "disable" and not target.here:
        raise bad("it says sslmode=disable, and mi connects without TLS to this machine only")
    return target


# ------------------------------------------------------------------------ signing in


def _prepared(password: str) -> bytes:
    """SASLprep (RFC 4013), as Postgres does it: a password it doesn't allow is used as it is."""
    if password.isascii():
        return password.encode()
    text = "".join(
        " " if stringprep.in_table_c12(c) else c for c in password if not stringprep.in_table_b1(c)
    )
    text = unicodedata.normalize("NFKC", text)
    right = [stringprep.in_table_d1(c) for c in text]
    mixed = any(right) and (
        any(map(stringprep.in_table_d2, text)) or not (right[0] and right[-1])
    )  # fmt: skip
    if not text or mixed or any(map(_forbidden, text)):
        return password.encode()
    return text.encode()


def _forbidden(char: str) -> bool:
    return any(
        table(char)
        for table in (
            stringprep.in_table_a1,
            stringprep.in_table_c12,
            stringprep.in_table_c21_c22,
            stringprep.in_table_c3,
            stringprep.in_table_c4,
            stringprep.in_table_c5,
            stringprep.in_table_c6,
            stringprep.in_table_c7,
            stringprep.in_table_c8,
            stringprep.in_table_c9,
        )  # fmt: skip
    )


class Scram:
    """The client's side of SCRAM-SHA-256 (RFC 5802 and RFC 7677): the server learns that mi knows
    the password and not the password itself, and has to show that it knows it too. `flag` and
    `bound`: the GS2 header and what it binds the exchange to, for SCRAM-SHA-256-PLUS."""

    def __init__(self, password: str, *, flag: str = "n,,", bound: bytes = b"",
                 user: str = "", nonce: str = ""):  # fmt: skip
        self._password = _prepared(password)
        self._nonce = nonce or base64.b64encode(secrets.token_bytes(18)).decode()
        self._bare = f"n={user},r={self._nonce}"
        self.first = (flag + self._bare).encode()
        self._binding = base64.b64encode(flag.encode() + bound).decode()
        self._expected = b""
        self.bound = bool(bound)
        self.verified = False

    def answer(self, challenge: bytes) -> bytes:
        """What to send for the server's first message."""
        said = re.fullmatch(r"r=([!-+\--~]+),s=([A-Za-z0-9+/=]+),i=([1-9][0-9]{0,6})",
                            challenge.decode("latin-1"))  # fmt: skip
        if self._expected or said is None:
            raise _odd("a SCRAM message mi can't read")
        nonce, rounds = said[1], int(said[3])
        if not nonce.startswith(self._nonce) or nonce == self._nonce:
            raise _odd("a SCRAM message that isn't an answer to mi's")
        if not 4096 <= rounds <= 1_000_000:  # RFC 7677 has the first: fewer are easier to undo
            raise _odd("a SCRAM message with too few rounds, or too many")
        try:
            salt = base64.b64decode(said[2], validate=True)
        except binascii.Error:
            raise _odd("a SCRAM message mi can't read") from None
        salted = hashlib.pbkdf2_hmac("sha256", self._password, salt, rounds)
        final = f"c={self._binding},r={nonce}"
        signed = ",".join((self._bare, said[0], final)).encode("latin-1")
        key = _mac(salted, b"Client Key")
        proof = _mac(hashlib.sha256(key).digest(), signed)
        self._expected = _mac(_mac(salted, b"Server Key"), signed)
        both = bytes(a ^ b for a, b in zip(key, proof, strict=True))
        return f"{final},p={base64.b64encode(both).decode()}".encode()

    def check(self, final: bytes) -> None:
        """Whether the server knows the password too, from its last message."""
        expected = b"v=" + base64.b64encode(self._expected)
        if not self._expected or not hmac.compare_digest(final, expected):
            raise _odd("no proof that it knows the password itself")
        self.verified = True


def _mac(key: bytes, text: bytes) -> bytes:
    return hmac.digest(key, text, "sha256")


def _md5(user: str, password: str, salt: bytes) -> bytes:
    def digest(data: bytes) -> bytes:
        return hashlib.md5(data, usedforsecurity=False).hexdigest().encode()

    return b"md5" + digest(digest(password.encode() + user.encode()) + salt)


# ---------------------------------------------------------------------- the connection


def ask_for_tls(raw: socket.socket) -> None:
    """Before the handshake. Exactly one byte of the answer is read, so what someone in between
    may have put after it goes to the TLS library, which takes it for no handshake
    (CVE-2021-23222). The text of an error isn't shown, since nobody has vouched for the
    server yet (CVE-2024-10977)."""
    raw.sendall(struct.pack("!II", 8, SSL_REQUEST))
    answer = raw.recv(1)
    if answer == b"N":
        raise PgError("no_tls", "the database's server offers no TLS, which mi needs for any server but "
                      "one on this machine")  # fmt: skip
    if answer != b"S":
        raise _odd("something else than an answer when it was asked for TLS")


@dataclass
class Way:
    """How to reach a server: for the connection itself, and once more to cancel what it does."""

    target: Target
    addresses: list[str]
    pin: str | None = None
    context: ssl.SSLContext | None = None

    @property
    def tls(self) -> bool:
        """Always, but on this machine: there, when the URL or a pin asks for it. A local server
        seldom has a certificate that anyone could check."""
        asked = self.target.sslmode in TLS_MODES or self.pin is not None
        return asked or not self.target.here

    def open(self, until: float) -> socket.socket:
        raw = self._connected(until)
        try:
            raw.settimeout(max(0.1, until - time.monotonic()))  # for the handshake as a whole
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if self.tls:
                ask_for_tls(raw)
                return net.secured(raw, self.target.host, self.pin, self.context)
            return raw
        except BaseException:
            raw.close()
            raise

    def _connected(self, until: float) -> socket.socket:
        failed: OSError = ConnectionRefusedError("no address")
        for n, address in enumerate(self.addresses):
            left = (until - time.monotonic()) / (len(self.addresses) - n)
            if left <= 0:
                raise TimeoutError("the database's server took too long")
            try:
                raw = socket.create_connection((address, self.target.port), left)
            except OSError as exc:
                failed = exc
                continue
            self.addresses = [address]  # one name can be several servers, and only this one knows
            return raw  # the query there would be to cancel
        raise failed


@dataclass(frozen=True)
class Column:
    name: str
    type: int  # its type's OID


@dataclass
class Answer:
    columns: list[Column]
    rows: list[list[bytes | None]]
    cut: bool = False  # it was over the size limit, and the connection is of no more use


class Connection:
    """One session, signed in once it is made. `until` is when the wait for the server ends."""

    def __init__(
        self,
        way: Way,
        until: float,
        cancel: threading.Event,
        leaves: Callable[[], None] = lambda: None,
    ):
        """`leaves` is called once the server is there, before it is told who wants in, and may raise."""
        self._way, self.target, self.until, self._cancel = way, way.target, until, cancel
        self._buffer, self._room, self._key = bytearray(), LOGIN_BYTES, b""
        self.status = b""  # I: no transaction, T: in one, E: in one that failed
        self.ready = False  # whether it has read all of the last answer, so that it can ask again
        self._sock = way.open(until)
        try:
            leaves()
            self._sign_in()
        except TooMuch:
            self._sock.close()
            raise _odd("more than a sign-in takes") from None
        except BaseException:
            self._sock.close()
            raise

    # -- bytes and messages

    def _take(self, size: int) -> bytes:
        while len(self._buffer) < size:
            if self._cancel.is_set():
                raise Cancelled()
            left = self.until - time.monotonic()
            if left <= 0:
                raise TimeoutError("the database's server took too long")
            self._sock.settimeout(min(POLL, left))
            try:
                chunk = self._sock.recv(65536)
            except TimeoutError:
                continue
            if not chunk:
                raise ConnectionResetError("the server hung up")
            self._buffer += chunk
        taken = bytes(self._buffer[:size])
        del self._buffer[:size]
        return taken

    def _next(self) -> tuple[bytes, bytes]:
        """The next message: its type and what it holds. Those that a server may send at any time,
        a notice, a setting or a notification, are passed over, and count toward the limit."""
        while True:
            kind, size = struct.unpack("!cI", self._take(5))
            if size < 4:
                raise _odd("a message mi can't read")
            if size > self._room:
                if kind not in b"TDNSAE":  # the messages that may be long
                    raise _odd("a message mi can't read")
                raise TooMuch()
            self._room -= size + 1
            body = self._take(size - 4)
            if kind not in (b"N", b"S", b"A"):
                return kind, body

    def _send(self, *messages: tuple[bytes, bytes]) -> None:
        data = b"".join(kind + struct.pack("!I", len(body) + 4) + body for kind, body in messages)
        self._sock.settimeout(max(0.1, self.until - time.monotonic()))
        self._sock.sendall(data)

    # -- signing in

    def _sign_in(self) -> None:
        target = self.target
        said = {"user": target.user, "database": target.database, "client_encoding": "UTF8",
                "application_name": "mi"}  # fmt: skip
        body = struct.pack("!I", VERSION) + _texts(*(x for pair in said.items() for x in pair), "")
        self._send_raw(body)
        proof: Scram | None = None
        asked = signed_in = False
        while True:
            kind, body = self._next()
            if kind == b"E":
                raise ServerError(_fields(body))
            if kind == b"R" and not signed_in and len(body) >= 4:
                what, rest = int.from_bytes(body[:4], "big"), body[4:]
                if what == 0:
                    if proof is not None and not proof.verified:
                        raise _odd("no proof that it knows the password itself")
                    self._bound_if_required(proof)
                    signed_in = True
                elif what == 10 and not asked:
                    name, proof = self._scram(rest)
                    self._send((b"p", _texts(name) + _counted(proof.first)))
                elif what == 11 and proof is not None:
                    self._send((b"p", proof.answer(rest)))
                elif what == 12 and proof is not None:
                    proof.check(rest)
                elif what in (3, 5) and not asked:
                    self._password(what, rest)
                else:
                    raise PgError("login_refused", "the database's server asks for a way to sign in "
                                  "that mi doesn't have")  # fmt: skip
                asked = True
            elif kind == b"K" and signed_in and 8 <= len(body) <= 260:
                self._key = body
            elif kind == b"Z" and signed_in:
                self.status, self.ready = body, True
                return
            else:
                raise _odd("a message mi can't place while signing in")

    def _send_raw(self, body: bytes) -> None:
        """The start-up message, the only one with no type."""
        self._sock.settimeout(max(0.1, self.until - time.monotonic()))
        self._sock.sendall(struct.pack("!I", len(body) + 4) + body)

    def _bound_if_required(self, proof: Scram | None) -> None:
        if self.target.channel_binding == "require" and not (proof and proof.bound):
            raise PgError("login_refused", "the URL says channel_binding=require, and the server has no "
                          "such way to sign in")  # fmt: skip

    def _password(self, what: int, salt: bytes) -> None:
        """The password as text, or with MD5, which is as good as the text to whoever reads it. So
        neither goes out unless TLS has shown whose server this is."""
        target = self.target
        self._bound_if_required(None)
        if not self._way.tls:
            raise PgError("login_refused", "the database's server asks for the password as text or with "
                          "MD5, which mi sends only inside TLS. Set the role's password again with "
                          "password_encryption = 'scram-sha-256'")  # fmt: skip
        if what == 5 and len(salt) != 4:
            raise _odd("a message mi can't read")
        word = _md5(target.user, target.password, salt) if what == 5 else target.password.encode()
        self._send((b"p", word + b"\0"))

    def _scram(self, offered: bytes) -> tuple[str, Scram]:
        """The better of the ways the server offers: with the exchange bound to the certificate it
        showed, where there is one. Its own offer is part of what is signed, so nobody in
        between can take that way out of the list unnoticed."""
        names, binding = offered.split(b"\0"), self.target.channel_binding
        mark = b""
        if self._way.tls and binding != "disable":
            mark = certificate_mark(self._sock.getpeercert(binary_form=True))
        if mark and b"SCRAM-SHA-256-PLUS" in names:
            flag, bound, name = "p=tls-server-end-point,,", mark, "SCRAM-SHA-256-PLUS"
        elif b"SCRAM-SHA-256" in names:
            # y: mi could have bound it, and the server didn't offer to
            flag, bound, name = "y,," if mark else "n,,", b"", "SCRAM-SHA-256"
        else:
            raise PgError("login_refused", "the database's server asks for a way to sign in that mi "
                          "doesn't have")  # fmt: skip
        return name, Scram(self.target.password, flag=flag, bound=bound)

    # -- queries

    def own(self, sql: str) -> list[list[bytes | None]]:
        """The rows of a query of mi's own, which may be several statements. Never an agent's
        text: a server runs every statement in it."""
        self._room = OWN_BYTES
        self._send((b"Q", _texts(sql)))
        answer = self._answer(None)
        if answer.cut:
            raise _odd("more than mi asked for")
        return answer.rows

    def read(self, sql: str, values: list[str | None], most: int, size: int) -> Answer:
        """The first `most` rows of one statement, in `size` bytes. The server refuses a text with
        two (it can't be parsed as one), and counts the rows itself. A name is given to nothing,
        so a pooler can hand the connection on."""
        self._room = size
        bind = _texts("", "") + struct.pack("!hh", 0, len(values))  # every value is a text
        bind += b"".join(_counted(None if v is None else v.encode()) for v in values)
        self._send(
            (b"P", _texts("", sql) + struct.pack("!h", 0)), (b"B", bind + struct.pack("!h", 0)),
            (b"D", b"P" + _texts("")), (b"E", _texts("") + struct.pack("!I", most)), (b"S", b""),
        )  # fmt: skip
        return self._answer(most)

    def _answer(self, most: int | None) -> Answer:
        """What comes back until the server is ready again, as rows. Raises its error, if it is
        one. `most`: how many rows were asked for, in an answer that has one set of them."""
        answer, described, failed, self.ready = Answer([], []), False, None, False
        while True:
            try:
                kind, body = self._next()
            except TooMuch:
                answer.cut = True
                return answer
            if kind == b"Z":
                self.status, self.ready = body, True
                break
            if kind == b"E":
                failed = failed or ServerError(_fields(body))
            elif kind == b"T" and not (described and most is not None):
                answer.columns, answer.rows, described = _described(body), [], True
            elif kind == b"D" and len(answer.rows) != most:
                answer.rows.append(_row(body, len(answer.columns)))
            # ParseComplete, BindComplete, NoData, CommandComplete, PortalSuspended, an empty query
            elif kind not in (b"1", b"2", b"n", b"C", b"s", b"I"):
                raise _odd("a message mi can't place in an answer")
        if failed:
            raise failed
        return answer

    def stop(self, seconds: float = 3.0) -> None:
        """Tell the server to stop what it does. That takes a connection of its own, opened and
        checked as the first one was. It answers nothing, and neither does a failure."""
        if not self._key:
            return
        try:
            with self._way.open(time.monotonic() + seconds) as sock:
                sock.sendall(struct.pack("!II", len(self._key) + 8, CANCEL_REQUEST) + self._key)
                sock.recv(1)  # until the server hangs up: it has read it then
        except (OSError, PgError):
            pass

    def close(self) -> None:
        try:
            self._send((b"X", b""))
        except OSError:
            pass
        self._sock.close()


def certificate_mark(der: bytes | None) -> bytes:
    """What `tls-server-end-point` (RFC 5929) says of a certificate: its hash, by the algorithm it
    was signed with. b"" for one with a signature that has no such hash."""
    from mi_bot.certs import signed_with

    name = signed_with(der) if der else ""
    return hashlib.new(name, der).digest() if name else b""


# ------------------------------------------------------------------- reading messages


def _texts(*texts: str) -> bytes:
    return b"".join(text.encode() + b"\0" for text in texts)


def _counted(data: bytes | None) -> bytes:
    return struct.pack("!i", -1) if data is None else struct.pack("!i", len(data)) + data


def _reads(parse: Callable) -> Callable:
    """A message that ends too soon, or says a length that isn't there."""

    def read(*args):
        try:
            return parse(*args)
        except (struct.error, ValueError, IndexError):
            raise _odd("a message mi can't read") from None

    return read


@_reads
def _fields(body: bytes) -> dict[str, str]:
    """An error's fields, by letter."""
    parts = body.split(b"\0")
    return {p[:1].decode("latin-1"): p[1:].decode("utf-8", "replace") for p in parts if p}


@_reads
def _described(body: bytes) -> list[Column]:
    (count,), at, columns = struct.unpack_from("!H", body), 2, []
    for _ in range(count):
        end = body.index(b"\0", at)
        _, _, kind, _, _, form = struct.unpack_from("!IhIhih", body, end + 1)
        if form != 0:  # mi asks for text
            raise ValueError
        columns.append(Column(body[at:end].decode("utf-8", "replace"), kind))
        at = end + 19
    if at != len(body):
        raise ValueError
    return columns


@_reads
def _row(body: bytes, width: int) -> list[bytes | None]:
    (count,), at, row = struct.unpack_from("!H", body), 2, []
    for _ in range(count):
        (size,) = struct.unpack_from("!i", body, at)
        at += 4
        if size < -1 or at + size > len(body):
            raise ValueError
        row.append(None if size == -1 else body[at : at + size])
        at += max(size, 0)
    if count != width or at != len(body):
        raise ValueError
    return row
