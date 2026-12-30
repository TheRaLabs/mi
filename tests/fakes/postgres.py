"""A Postgres server for tests: it speaks the protocol, keeps all it is sent, and can be told to
misbehave at any point. It runs no SQL: `rows` says what a query gets."""

import base64
import contextlib
import hashlib
import hmac
import json
import secrets
import socket
import ssl
import struct
import threading

from fakes.tls import der
from mi_bot.certs import signed_with

PASSWORD = "made-up/p@ss word-0001"  # one that a URL has to write in another way
SAFE = {"read_only": "on", "limits": 3, "superuser": False, "replication": False, "roles": [],
        "functions": []}  # fmt: skip


def msg(kind: str, body: bytes = b"") -> bytes:
    return kind.encode() + struct.pack("!I", len(body) + 4) + body


def text(*parts: str) -> bytes:
    return b"".join(p.encode() + b"\0" for p in parts)


def columns(*named: tuple[str, int]) -> bytes:
    each = (text(name) + struct.pack("!IhIhih", 0, 0, oid, -1, -1, 0) for name, oid in named)
    return msg("T", struct.pack("!H", len(named)) + b"".join(each))


def row(*cells: str | bytes | None) -> bytes:
    out = struct.pack("!H", len(cells))
    for cell in cells:
        data = cell.encode() if isinstance(cell, str) else cell
        out += struct.pack("!i", -1) if data is None else struct.pack("!i", len(data)) + data
    return msg("D", out)


def error(code: str, message: str, **fields: str) -> bytes:
    parts = {"S": "ERROR", "C": code, "M": message, **fields}
    return msg("E", b"".join(k.encode() + text(v) for k, v in parts.items()) + b"\0")


def ready(status="T") -> bytes:
    return msg("Z", status.encode())


def auth(code: int, data: bytes = b"") -> bytes:
    return msg("R", struct.pack("!I", code) + data)


class Hangup(Exception):
    pass


class Client:
    """One connection of mi's, as the server sees it."""

    def __init__(self, sock):
        self.sock, self.mark = sock, b""

    def read(self, size: int) -> bytes:
        data = b""
        while len(data) < size:
            chunk = self.sock.recv(size - len(data))
            if not chunk:
                raise Hangup
            data += chunk
        return data

    def message(self) -> tuple[str, bytes]:
        kind, size = struct.unpack("!cI", self.read(5))
        return kind.decode(), self.read(size - 4)

    def send(self, *data: bytes) -> None:
        self.sock.sendall(b"".join(data))


class FakePostgres:
    """`sign_in`: "scram", "scram-plus", "md5", "text", "trust", or a function of the client that
    does it all. `answer`: what follows a read, a function of (sql, values, most) that gives raw
    messages. `powers` is what mi's own look at the role finds, `own` what it gets for any other
    question of its own."""

    def __init__(self, password=PASSWORD, sign_in="scram", tls=None):
        self.password, self.sign_in, self.tls = password, sign_in, tls
        self.tls_answer = b"S" if tls else b"N"
        self.powers, self.status = dict(SAFE), "T"
        self.answer = lambda sql, values, most: table([("n", 23)], ["1"])
        self.own = lambda sql: table([("t", 25)], ["mood"])
        self.startups, self.reads, self.queries, self.cancels = [], [], [], []
        self.said = []  # every message a client sent once it had signed in, but for a password's
        self.raw = b""  # and what it sent of its password's
        self.connections = 0
        self.waiting, self.cancelled = threading.Event(), threading.Event()
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.threads = []
        threading.Thread(target=self._accept, daemon=True).start()

    def close(self):
        with contextlib.suppress(OSError):  # on Linux only this ends an accept that waits
            self.sock.shutdown(socket.SHUT_RDWR)
        self.sock.close()

    def wait(self) -> None:
        """Until every connection has ended: nothing can still be on its way."""
        for thread in list(self.threads):
            thread.join(10)
            assert not thread.is_alive()

    def _accept(self):
        while True:
            try:
                raw, _ = self.sock.accept()
            except OSError:
                return  # closed
            self.connections += 1
            self.threads.append(threading.Thread(target=self._serve, args=(raw,), daemon=True))
            self.threads[-1].start()

    def _serve(self, raw):
        raw.settimeout(20)
        client = Client(raw)
        with contextlib.suppress(OSError, Hangup, struct.error):
            self._begin(client)
        with contextlib.suppress(OSError):
            client.sock.close()

    def _begin(self, client):
        size, code = struct.unpack("!II", client.read(8))
        if code == 80877103:
            client.send(self.tls_answer)
            if self.tls_answer != b"S":
                if self.tls_answer != b"N":
                    client.read(1)  # until it hangs up
                    return
            else:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(self.tls)
                client.sock = context.wrap_socket(client.sock, server_side=True)
                shown = der(self.tls)
                client.mark = hashlib.new(signed_with(shown), shown).digest()
            size, code = struct.unpack("!II", client.read(8))
        if code == 80877102:
            self.cancels.append(client.read(size - 8))
            self.cancelled.set()
            return
        said = client.read(size - 8).split(b"\0")
        self.startups.append({k.decode(): v.decode() for k, v in zip(said[::2], said[1::2], strict=False) if k})  # fmt: skip
        if callable(self.sign_in):
            self.sign_in(client)
        else:
            getattr(self, "_" + self.sign_in.replace("-", "_"))(client)
        client.send(auth(0), msg("S", text("server_version", "17.0")), msg("K", b"pid!key!"), ready("I"))  # fmt: skip
        self._session(client)

    # -- signing in, and what every way of it gives a hostile server

    def _trust(self, client):
        pass

    def _text(self, client):
        client.send(auth(3))
        self._same(client, self.password.encode() + b"\0")

    def _md5(self, client):
        client.send(auth(5, b"salt"))

        def digest(data: bytes) -> bytes:
            return hashlib.md5(data, usedforsecurity=False).hexdigest().encode()

        inner = digest(self.password.encode() + b"reader")
        self._same(client, b"md5" + digest(inner + b"salt") + b"\0")

    def _same(self, client, wanted):
        kind, body = client.message()
        self.raw += body
        if kind != "p" or body != wanted:
            client.send(error("28P01", 'password authentication failed for user "reader"'))
            raise Hangup

    def _scram(self, client, names=("SCRAM-SHA-256",)):
        self.scram(client, names)

    def _scram_plus(self, client):
        self.scram(client, ("SCRAM-SHA-256-PLUS", "SCRAM-SHA-256"))

    def scram(self, client, names, *, first=None, final=None, rounds=4096):
        """The server's side. `first` and `final` change what it sends, given what it should."""
        client.send(auth(10, text(*names) + b"\0"))
        kind, body = client.message()
        self.raw += body
        name, rest = body.split(b"\0", 1)
        self.mechanism, start = name.decode(), rest[4:].decode()
        self.flag = start[: start.index("n=")]
        bare = start[len(self.flag) :]
        salt = secrets.token_bytes(16)
        nonce = bare.partition("r=")[2] + "server"
        challenge = f"r={nonce},s={base64.b64encode(salt).decode()},i={rounds}"
        challenge = first(challenge) if first else challenge
        client.send(auth(11, challenge.encode()))
        kind, body = client.message()
        self.raw += body
        said, _, proof = body.decode().rpartition(",p=")
        salted = hashlib.pbkdf2_hmac("sha256", self.password.encode(), salt, rounds)
        signed = f"{bare},{challenge},{said}".encode()
        key = hmac.digest(salted, b"Client Key", "sha256")
        mask = hmac.digest(hashlib.sha256(key).digest(), signed, "sha256")
        bound = client.mark if self.mechanism.endswith("PLUS") else b""
        right = base64.b64encode(self.flag.encode() + bound).decode()
        wanted = bytes(a ^ b for a, b in zip(key, mask, strict=True))
        if base64.b64decode(proof) != wanted or said != f"c={right},r={nonce}":
            client.send(error("28P01", 'password authentication failed for user "reader"'))
            raise Hangup
        signature = hmac.digest(hmac.digest(salted, b"Server Key", "sha256"), signed, "sha256")
        last = b"v=" + base64.b64encode(signature)
        last = final(last) if final else last
        if last is not None:
            client.send(auth(12, last))

    # -- the session

    def _session(self, client):
        sql, values, most = "", [], 0
        while True:
            kind, body = client.message()
            self.said.append((kind, body))
            if kind == "X":
                return
            if kind == "Q":
                self.queries.append(body[:-1].decode())
                self._query(client, self.queries[-1])
            elif kind == "P":
                assert body[:1] == b"\0"  # the unnamed statement: a pooler keeps no other
                sql = body[1:].split(b"\0")[0].decode()
            elif kind == "B":
                values = bound(body)
            elif kind == "E":
                most = struct.unpack("!I", body[-4:])[0]
            elif kind == "S":
                self.reads.append((sql, values, most))
                self.waiting.set()
                client.send(self.answer(sql, values, most))

    def _query(self, client, sql):
        if sql.startswith("BEGIN READ ONLY"):
            client.send(msg("C", text("BEGIN")), columns(("json_build_object", 114)),
                        row(json.dumps(self.powers)), msg("C", text("SELECT 1")), ready(self.status))  # fmt: skip
        elif sql.startswith("ROLLBACK"):
            client.send(msg("C", text("ROLLBACK")), columns(("u", 2278)), row(""), ready("I"))
        else:
            client.send(self.own(sql))


def bound(body: bytes) -> list[str | None]:
    """The values in a Bind."""
    assert body[:4] == b"\0\0\0\0"  # unnamed, and no formats: all of them text
    (count,), at, values = struct.unpack_from("!h", body, 4), 6, []
    for _ in range(count):
        (size,) = struct.unpack_from("!i", body, at)
        at += 4
        values.append(None if size == -1 else body[at : at + size].decode())
        at += max(size, 0)
    return values


def table(named, *rows, more=False, status="T") -> bytes:
    """A whole answer: the columns, each row, and how it ended."""
    ends = msg("s") if more else msg("C", text(f"SELECT {len(rows)}"))
    return b"".join([msg("1"), msg("2"), columns(*named), *(row(*r) for r in rows), ends, ready(status)])  # fmt: skip


def failed(code: str, message: str, **fields) -> bytes:
    return error(code, message, **fields) + ready("E")
