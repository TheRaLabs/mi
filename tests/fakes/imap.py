"""An IMAP server for tests, over TLS: it holds made-up mails, keeps all it is sent, and can be told to
misbehave at any command. It searches and describes mails as RFC 3501 says, near enough. What a real
one does is in docs/sdlc/mail/spec.md, under "As built"."""

import contextlib
import email
import email.message
import email.policy
import email.utils
import re
import socket
import ssl
import threading
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from email.header import decode_header, make_header

PASSWORD = "made-up abcd-efgh"  # one with a space, as app passwords are shown
USER = "ann@example.test"
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
LOGIN = "CAPABILITY LOGIN AUTHENTICATE".split()


@dataclass
class Held:
    uid: int
    raw: bytes
    arrived: datetime
    flags: set = field(default_factory=set)


def quoted(text: str | bytes | None) -> bytes:
    if text is None:
        return b"NIL"
    raw = text if isinstance(text, bytes) else text.encode("utf-8", "surrogateescape")
    if re.fullmatch(rb"[ -~]*", raw):
        return b'"' + raw.replace(b"\\", b"\\\\").replace(b'"', b'\\"') + b'"'
    return b"{%d}\r\n%s" % (len(raw), raw)


def structure(part) -> bytes:
    """A BODYSTRUCTURE, from how Python's own parser reads the mail."""
    main, sub = part.get_content_maintype().upper(), part.get_content_subtype().upper()
    if part.is_multipart() and main == "MULTIPART":
        children = b"".join(structure(child) for child in part.get_payload())
        params = _params(_settings(part, "content-type"))
        return (
            b"(" + children + b" " + quoted(sub) + b" " + params + b" " + _placed(part) + b" NIL)"
        )
    raw = body(part)
    params = _params(_settings(part, "content-type"))
    encoding = quoted(str(part.get("content-transfer-encoding", "7bit")).upper())
    known_as = quoted(part.get("content-id"))
    out = [quoted(main), quoted(sub), params, known_as, b"NIL", encoding, b"%d" % len(raw)]
    if main == "TEXT":
        out.append(b"%d" % raw.count(b"\n"))
    out += [b"NIL", _placed(part), b"NIL"]
    return b"(" + b" ".join(out) + b")"


def _placed(part) -> bytes:
    placed = _settings(part, "content-disposition")
    return b"(%s %s)" % (quoted(placed[0][0].upper()), _params(placed)) if placed else b"NIL"


def _params(pairs) -> bytes:
    rest = [(name, value) for name, value in pairs[1:] if name]
    if not rest:
        return b"NIL"
    return (
        b"(" + b" ".join(quoted(name.upper()) + b" " + quoted(value) for name, value in rest) + b")"
    )


def _settings(part, name: str) -> list:
    """A header's value and its settings as they were written: a server decodes none of them."""
    raw = next((value for key, value in part._headers if key.lower() == name), "")
    pieces = email.message._parseparam(";" + re.sub(r"\r?\n", "", raw)) if raw else []
    pieces = [piece for piece in pieces if piece]
    pairs = [piece.partition("=") for piece in pieces]
    return [(key.strip(), email.utils.unquote(value.strip())) for key, _, value in pairs]


def body(part) -> bytes:
    payload = part._payload  # as it came: get_payload reads letters that aren't ASCII
    if isinstance(payload, list):
        return b"".join(child.as_bytes() for child in payload)
    return (payload or "").encode("ascii", "surrogateescape")


def section(message, number: str):
    if not message.is_multipart():
        return message
    for step in number.split("."):
        message = message.get_payload()[int(step) - 1]
    return message


def day(text: str) -> date:
    d, m, y = text.split("-")
    return date(int(y), MONTHS.index(m) + 1, int(d))


class Hangup(Exception):
    pass


def hang_up(client, tag, words):
    """For `on`: the connection ends here."""
    raise Hangup


class Client:
    def __init__(self, sock, server):
        self.sock, self.server, self.file = sock, server, sock.makefile("rb")

    def line(self) -> bytes:
        line = self.file.readline()
        self.server.raw += line
        if not line.endswith(b"\n"):
            raise Hangup
        return line.rstrip(b"\r\n")

    def read(self, size: int) -> bytes:
        data = self.file.read(size)
        self.server.raw += data
        if len(data) < size:
            raise Hangup
        return data

    def send(self, *data: bytes) -> None:
        self.sock.sendall(b"".join(data))


class FakeImap:
    """`on`: what to do instead at a command, by its name: a function of (client, tag, words), where the
    words are texts, and bytes for a literal. `folders`: name -> mails, the name as the wire has it."""

    capabilities = b"IMAP4rev1 AUTH=PLAIN"

    def __init__(self, cert, *, password=PASSWORD, tokens=()):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(cert)
        self.password, self.tokens = password, set(tokens)
        self.folders: dict[str, list[Held]] = {"INBOX": []}
        self.flags = {"Drafts": b"\\Drafts"}
        self.on, self.greeting, self.validity = {}, b"* OK ready\r\n", 7
        self.commands: list[tuple[str, list]] = []  # each command after its tag, and its words
        self.appended: list[tuple[str, str, bytes]] = []
        self.raw, self.connections = b"", 0  # all it was ever sent inside TLS
        self.now: datetime | None = None  # what `days` count back from
        self.config: set[str] = (
            set()
        )  # texts of the user's config: these alone may come between quotes
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.threads: list[threading.Thread] = []
        threading.Thread(target=self._accept, daemon=True).start()

    def add(self, raw, folder="INBOX", *, days=1, flags=()) -> int:
        if not isinstance(raw, bytes):
            raw = raw.as_bytes(policy=email.policy.SMTP)
        mails = self.folders.setdefault(folder, [])
        uid = 100 + len(mails)
        now = self.now or datetime.now(UTC)
        mails.append(Held(uid, raw, now - timedelta(days=days), set(flags)))
        return uid

    def close(self):
        with contextlib.suppress(OSError):
            self.sock.shutdown(socket.SHUT_RDWR)
        self.sock.close()

    def wait(self) -> None:
        for thread in list(self.threads):
            thread.join(10)
            assert not thread.is_alive()

    def names(self) -> list[str]:
        """The commands it got, in order."""
        self.wait()
        return [name for name, _ in self.commands]

    def _accept(self):
        while True:
            try:
                raw, _ = self.sock.accept()
            except OSError:
                return
            self.connections += 1
            self.threads.append(threading.Thread(target=self._serve, args=(raw,), daemon=True))
            self.threads[-1].start()

    def _serve(self, raw):
        raw.settimeout(20)
        try:
            with self.context.wrap_socket(raw, server_side=True) as sock:
                client = Client(sock, self)
                try:
                    client.send(self.greeting)
                    self._session(client)
                finally:
                    client.file.close()  # it keeps the connection open
                    sock.shutdown(socket.SHUT_RDWR)
        except (OSError, Hangup):
            pass

    def _session(self, client):
        self.folder = None
        while True:
            line, words = client.line(), []
            tag, _, rest = line.partition(b" ")
            while True:  # a literal ends a line, and the command goes on after it
                literal = re.search(rb"\{(\d+)\}\Z", rest)
                words += [
                    rest[: literal.start()].decode("latin-1") if literal else rest.decode("latin-1")
                ]
                if not literal:
                    break
                client.send(b"+ go on\r\n")
                words.append(client.read(int(literal[1])))
                rest = client.line()
            name = " ".join(words[0].split()[: 2 if words[0].startswith("UID ") else 1]).upper()
            words[0] = words[0][len(name) :].strip()
            words = [w for w in _split(words)]
            self.commands.append((name, words))
            hook = self.on.get(name)
            if hook is not None and hook(client, tag, words) is not True:
                continue
            handler = getattr(self, "_" + name.lower().replace(" ", "_"), None)
            if handler is None:
                client.send(tag, b" BAD unknown command\r\n")
                continue
            handler(client, tag, words)
            if name == "LOGOUT":
                return

    # -- what each command does

    def _capability(self, client, tag, words):
        client.send(b"* CAPABILITY ", self.capabilities, b"\r\n", tag, b" OK done\r\n")

    def _login(self, client, tag, words):
        user, password = (w.decode() if isinstance(w, bytes) else w for w in words)
        if (user, password) == (USER, self.password):
            client.send(tag, b" OK in\r\n")
        else:
            client.send(tag, b" NO [AUTHENTICATIONFAILED] wrong password for ann@example.test\r\n")

    def _authenticate(self, client, tag, words):
        import base64

        given = words[1] if len(words) > 1 else None
        if given is None:
            client.send(b"+ \r\n")
            given = client.line().decode()
        said = base64.b64decode(given).decode()
        ok = any(said == f"user={USER}\1auth=Bearer {token}\1\1" for token in self.tokens)
        if ok:
            client.send(tag, b" OK in\r\n")
            return
        client.send(b"+ eyJzdGF0dXMiOiI0MDAifQ==\r\n")
        assert client.line() == b""
        client.send(tag, b" NO [AUTHENTICATIONFAILED] no\r\n")

    def _list(self, client, tag, words):
        for name in self.folders:
            client.send(
                b"* LIST (",
                self.flags.get(name, b"\\HasNoChildren"),
                b') "/" ',
                quoted(name),
                b"\r\n",
            )
        client.send(tag, b" OK done\r\n")

    def _examine(self, client, tag, words):
        if words[0] not in self.folders:
            client.send(tag, b" NO [NONEXISTENT] no such folder\r\n")
            return
        self.folder = words[0]
        client.send(b"* FLAGS (\\Seen)\r\n* %d EXISTS\r\n* OK [UIDVALIDITY %d] ok\r\n" % (
            len(self.folders[self.folder]), self.validity), tag, b" OK [READ-ONLY] done\r\n")  # fmt: skip

    def _uid_search(self, client, tag, words):
        if words and words[0] == "CHARSET":
            words = words[2:]
        found = []
        for held in self.folders[self.folder]:
            left, ok = list(words), True
            while left:
                ok &= _matches(held, left, self.config)
            if ok:
                found.append(held.uid)
        client.send(b"* SEARCH", *(b" %d" % uid for uid in found), b"\r\n", tag, b" OK done\r\n")

    def _uid_fetch(self, client, tag, words):
        wanted = {int(n) for n in words[0].split(",")}
        items = " ".join(w for w in words[1:])
        for n, held in enumerate(self.folders[self.folder], 1):
            if held.uid in wanted:
                client.send(b"* %d FETCH (" % n, described(held, items), b")\r\n")
        client.send(tag, b" OK done\r\n")

    def _append(self, client, tag, words):
        folder, flags, message = words
        if folder not in self.folders:
            client.send(tag, b" NO [TRYCREATE] no such folder\r\n")
            return
        self.appended.append((folder, flags, message))
        client.send(tag, b" OK [APPENDUID 1 1] done\r\n")

    def _logout(self, client, tag, words):
        client.send(b"* BYE bye\r\n", tag, b" OK done\r\n")


def described(held: Held, items: str) -> bytes:
    """The answer to a FETCH of these items."""
    message, out = email.message_from_bytes(held.raw), [b"UID %d" % held.uid]
    if "FLAGS" in items:
        out.append(b"FLAGS (" + " ".join(sorted(held.flags)).encode() + b")")
    if "INTERNALDATE" in items:
        at = held.arrived
        out.append(
            f'INTERNALDATE "{at.day:2}-{MONTHS[at.month - 1]}-{at:%Y %H:%M:%S} +0000"'.encode()
        )
    if "RFC822.SIZE" in items:
        out.append(b"RFC822.SIZE %d" % len(held.raw))
    if "BODYSTRUCTURE" in items:
        out.append(b"BODYSTRUCTURE " + structure(message))
    for name, most in re.findall(r"BODY\.PEEK\[([^\]]+)\]<0\.(\d+)>", items):
        if fields := re.fullmatch(r"HEADER\.FIELDS \((.*)\)", name):
            wanted = {f.lower() for f in fields[1].split()}
            head = re.split(rb"\r?\n\r?\n", held.raw, maxsplit=1)[0] + b"\r\n"
            lines = re.findall(rb"[^\r\n]+(?:\r?\n[ \t][^\r\n]*)*\r?\n", head)
            data = (
                b"".join(
                    x for x in lines if x.partition(b":")[0].decode("latin-1").lower() in wanted
                )
                + b"\r\n"
            )
        else:
            data = body(section(message, name))
        data = data[: int(most)]
        out.append(f"BODY[{name}]<0> ".encode() + b"{%d}\r\n%s" % (len(data), data))
    return b" ".join(out)


def _split(words: list) -> list:
    """The words between a command's literals: atoms, quoted texts without their quotes."""
    for word in words:
        if isinstance(word, bytes):
            yield word
            continue
        for text, atom in re.findall(r'"((?:[^"\\]|\\.)*)"|([^\s"]+)', word):
            yield atom or re.sub(r"\\(.)", r"\1", text)


def _matches(held: Held, left: list, config: set[str]) -> bool:
    """Whether the next criterion is met, which it takes off the list."""
    key = left.pop(0)
    if key == "OR":
        return _matches(held, left, config) | _matches(held, left, config)
    if key in ("UNDELETED", "UNSEEN"):
        return ("\\Deleted" if key == "UNDELETED" else "\\Seen") not in held.flags
    value = left.pop(0)
    if key in ("SINCE", "BEFORE"):
        there = held.arrived.date()
        return there >= day(value) if key == "SINCE" else there < day(value)
    if value in config and isinstance(value, str):
        value = value.encode()
    assert isinstance(value, bytes), "an agent's words that aren't a literal"
    message, word = email.message_from_bytes(held.raw), value.decode().casefold()
    if key == "BODY":
        texts = [p.get_payload(decode=True).decode(p.get_content_charset() or "utf-8", "replace")
                 for p in message.walk() if p.get_content_maintype() == "text"]  # fmt: skip
        return any(word in text.casefold() for text in texts)
    value = message.get(key.lower())
    return value is not None and word in str(make_header(decode_header(str(value)))).casefold()
