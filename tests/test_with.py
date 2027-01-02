"""`mi with`: a command that uses a key and never has it (docs/sdlc/scripts/spec.md). The site here
says back whatever it is asked to, and the script writes its requests as raw bytes."""

import base64
import bz2
import contextlib
import dataclasses
import gzip
import http.client
import http.server
import io
import json
import lzma
import os
import random
import signal
import socket
import subprocess
import sys
import threading
import time
import zipfile
import zlib
from urllib.parse import quote

import pytest
from test_attach import Keys, recorded, wait_for
from test_changes import User

from fakes import keys
from mi_bot import answering, cli, confirm, net, standin, withcli
from mi_bot import service as service_module
from mi_bot.config import ConfigError, parse
from mi_bot.policy import PolicyError
from mi_bot.scrub import REDACTED
from mi_bot.secrets.base import ConfirmationDenied
from mi_bot.service import Service
from mi_bot.standin import StandIn
from mi_bot.tools.base import ToolError

KEY = "a-plain-key+for/tests=0001"
NEW = keys.github(random.Random(1))  # of a format that mi knows, and it doesn't have this one


class Site:
    """Keeps what it gets. `answer` is what it says: (status, headers, body or pieces)."""

    def __init__(self):
        self.got, self.answer = (
            [],
            lambda asked: (200, {"Content-Type": "application/json"}, b'{"ok": true}'),
        )
        site = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _any(self):
                size = int(self.headers.get("Content-Length") or 0)
                asked = {
                    "method": self.command,
                    "path": self.path,
                    "headers": self.headers,
                    "body": self.rfile.read(size),
                }
                site.got.append(asked)
                status, headers, body = site.answer(asked)
                self.send_response(status)
                for name, value in headers.items() if isinstance(headers, dict) else headers:
                    self.send_header(name, value)
                if "Content-Length" in headers:  # it says another length than it has
                    self.end_headers()
                    self.wfile.write(body)
                    self.close_connection = True
                    return
                if isinstance(body, bytes):
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(b"" if self.command == "HEAD" else body)
                    return
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                with contextlib.suppress(OSError):
                    for piece in body:
                        if piece is None:  # it breaks off
                            self.close_connection = True
                            return
                        self.wfile.write(b"%x\r\n%s\r\n" % (len(piece), piece))
                        self.wfile.flush()
                    self.wfile.write(b"0\r\n\r\n")

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = _any

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()
        self.place = f"127.0.0.1:{self.server.server_port}"
        self.base = f"http://{self.place}"

    def says(self, body, kind="application/json", status=200, **headers):
        given = {
            "Content-Type": kind,
            **{name.replace("_", "-"): value for name, value in headers.items()},
        }
        self.answer = lambda asked: (status, given, body)


@pytest.fixture
def site():
    site = Site()
    yield site
    site.server.shutdown()
    site.server.server_close()


@pytest.fixture
def lend(site):
    """Starts an address for the key `k`, with its settings."""
    going = []

    def start(
        names=("k",),
        *,
        user=None,
        store=None,
        security=None,
        others=None,
        said="python x.py",
        **key,
    ):
        key = {
            "ref": "keychain://mi/k",
            "scripts": True,
            "allow_urls": [f"GET {site.base}/", f"POST {site.base}/v1/"],
            **key,
        }
        config = {"tools": {"insecure_http_hosts": ["127.0.0.1"], "allow_private_hosts": ["127.0.0.1"]},
                  "secrets": {"k": key, **(others or {})}, "security": security or {}}  # fmt: skip
        svc = Service(
            parse(config), stores={"keychain": store or Keys(k=KEY)}, confirm=user or User()
        )
        going.append(StandIn(svc, list(names)))
        going[-1].site = site
        if said is not None:
            going[-1].approve(said)
        return going[-1]

    yield start
    for each in going:
        each.close()


def ask(lent, method="GET", path="/v1/me", body=None, key=None, headers=None, raw=False):
    """A script's request: (status, headers, body)."""
    conn = http.client.HTTPConnection("127.0.0.1", lent.port, timeout=20)
    sent = {"Authorization": f"Bearer {key or lent.keys['k']}", **(headers or {})}
    conn.request(
        method,
        path if raw else f"/{lent.site.place}{path}",
        body=body,
        headers={k: v for k, v in sent.items() if v is not None},
    )
    answer = conn.getresponse()
    data = answer.read()
    conn.close()
    return answer.status, answer.headers, data


def error(answer):
    return json.loads(answer[2])["error"]["code"]


def raw(lent, data):
    """Bytes as they are, and all that comes back."""
    with socket.create_connection(("127.0.0.1", lent.port), 20) as sock:
        sock.sendall(data)
        sock.shutdown(socket.SHUT_WR)
        return b"".join(iter(lambda: sock.recv(65536), b""))


# ------------------------------------------------------------------------- it works


def test_a_script_gets_the_answer_and_the_site_gets_the_key(site, lend):
    lent = lend()
    status, headers, data = ask(
        lent,
        "POST",
        "/v1/notes?a=1&b=%2F",
        b'{"a":1}',
        headers={"Content-Type": "application/json", "X-Mine": "1"},
    )
    (got,) = site.got
    assert (status, data) == (200, b'{"ok": true}') and "X-Mi-Hidden" not in headers
    assert got["headers"]["Authorization"] == f"Bearer {KEY}" and lent.keys["k"] not in str(
        got["headers"]
    )
    assert (got["method"], got["path"], got["body"], got["headers"]["X-Mine"]) == (
        "POST",
        "/v1/notes?a=1&b=%2F",
        b'{"a":1}',
        "1",
    )
    assert got["headers"]["Accept-Encoding"] == "identity" and got["headers"]["Host"] == site.place


@pytest.mark.parametrize("auth, where", [
    ("bearer", {"Authorization": "Bearer {}"}), ("bearer", {"Authorization": "token {}"}), ("bearer", {"X-Api-Key": "{}"}),
    ("header:X-Api-Key", {"X-Api-Key": "{}"}), ("header:X-Api-Key", {"Authorization": "Bearer {}"}),
    ("basic", {"Authorization": "basic:{}:"}), ("basic", {"Authorization": "basic:ann:{}"}),
])  # fmt: skip
def test_the_real_key_goes_where_its_config_says_wherever_the_made_up_one_was(
    site, lend, auth, where
):
    lent = lend(auth=auth, **({"basic_user": "ann"} if auth == "basic" else {}))
    ((name, form),) = where.items()
    value = form.format(lent.keys["k"])
    if value.startswith("basic:"):
        value = "Basic " + base64.b64encode(value.removeprefix("basic:").encode()).decode()
    assert ask(lent, headers={"Authorization": None, name: value})[0] == 200
    headers = site.got[0]["headers"]
    real = {"bearer": ("Authorization", f"Bearer {KEY}"), "header:X-Api-Key": ("X-Api-Key", KEY),
            "basic": ("Authorization", "Basic " + base64.b64encode(f"ann:{KEY}".encode()).decode())}[auth]  # fmt: skip
    assert headers[real[0]] == real[1]
    assert {n for n in headers if n in ("Authorization", "X-Api-Key")} == {real[0]}


def test_a_key_in_the_url(site, lend):
    lent = lend(auth="query:appid")
    assert (
        ask(
            lent, path=f"/v1/w?q=a%20b&appid={lent.keys['k']}&x=1", headers={"Authorization": None}
        )[0]
        == 200
    )
    assert site.got[0]["path"] == f"/v1/w?q=a%20b&x=1&appid={quote(KEY, safe='')}"
    assert KEY not in str(recorded()) and quote(KEY, safe="") not in str(recorded())


def test_two_keys_in_one_request_and_each_where_it_goes(site, lend):
    other = {
        "ref": "keychain://mi/o",
        "scripts": True,
        "auth": "header:apikey",
        "allow_urls": [f"GET {site.base}/"],
    }
    lent = lend(["k", "o"], others={"o": other}, store=Keys(k=KEY, o="the-other-key-0002"))
    assert ask(lent, headers={"apikey": lent.keys["o"]})[0] == 200
    assert (site.got[0]["headers"]["Authorization"], site.got[0]["headers"]["apikey"]) == (
        f"Bearer {KEY}",
        "the-other-key-0002",
    )


def test_an_answer_with_no_key_in_it_is_not_touched(lend, site):
    lent = lend()
    picture = bytes(range(256)) * 50
    for body, kind in [(b'{ "id":"ch_3OqX9aLkdIwHu7ix0R8J2vPq",\n"a":1,"a":2, "t":"caf\\u00e9 \\/ %41" }', "application/json"), (picture, "image/png"),
                       ("caf\u00e9".encode("cp1252"), "text/plain; charset=iso-8859-1"), (b"", "text/plain"),
                       (base64.b64encode(os.urandom(3000)), "application/octet-stream")]:  # fmt: skip
        site.says(body, kind)
        status, headers, data = ask(lent)
        assert (status, data, headers["Content-Type"]) == (
            200,
            body,
            kind,
        ) and "X-Mi-Hidden" not in headers


def test_events_come_as_the_site_sends_them(lend, site):
    gate = threading.Event()

    def pieces():
        yield b'data: {"n": 1}\n'
        yield b'\ndata: {"n"'
        assert gate.wait(10)  # until the script has read the first
        yield b": 2}\n\ndata: [DONE]\n\n"

    site.says(pieces(), "text/event-stream")
    lent = lend()
    conn = http.client.HTTPConnection("127.0.0.1", lent.port, timeout=10)
    conn.request(
        "GET", f"/{site.place}/v1/s", headers={"Authorization": f"Bearer {lent.keys['k']}"}
    )
    answer = conn.getresponse()
    assert answer.read1() == b'data: {"n": 1}\n\n'
    gate.set()
    assert answer.read() == b'data: {"n": 2}\n\ndata: [DONE]\n\n'


def test_a_connection_is_used_again_and_a_body_may_come_in_chunks(lend, site):
    lent = lend()
    conn = http.client.HTTPConnection("127.0.0.1", lent.port, timeout=10)
    for n in range(3):
        conn.request(
            "POST",
            f"/{site.place}/v1/x",
            body=iter([b"ab", b"c" * n]),
            headers={"Authorization": lent.keys["k"]},
        )
        sock, answer = conn.sock, conn.getresponse()
        assert answer.status == 200 and answer.read() and conn.sock is sock is not None
    assert [got["body"] for got in site.got] == [b"ab", b"abc", b"abcc"]


def test_an_old_client_gets_a_stream_without_chunks(lend, site):
    site.says([b"data: 1\n\n", b"data: 2\n\n"], "text/event-stream")
    lent = lend()
    said = raw(
        lent,
        f"GET /{site.place}/v1/s HTTP/1.0\r\nHost: 127.0.0.1:{lent.port}\r\nX-Key: {lent.keys['k']}\r\n\r\n".encode(),
    )
    head, _, body = said.partition(b"\r\n\r\n")
    assert b"chunked" not in head.lower() and body == b"data: 1\n\ndata: 2\n\n"
    site.says([b"data: 1\n\n", b"data: \xff\n\n"], "text/event-stream")
    said = raw(
        lent,
        f"GET /{site.place}/v1/s HTTP/1.0\r\nHost: 127.0.0.1:{lent.port}\r\nX-Key: {lent.keys['k']}\r\n\r\n".encode(),
    )
    assert said.startswith(b"HTTP/1.1 502")  # it couldn't see that one broke off


def test_the_site_says_where_to_go_on_and_the_script_can(lend, site):
    lent = lend()
    at = f"{lent.base}/{site.place}"
    site.says(
        b"[]",
        Link=f'<{site.base}/v1/me?page=2>; rel="next", </v1/me?page=9>; rel="last", <https://other.test/x>; rel="up"',
    )
    assert (
        ask(lent)[1]["Link"]
        == f'<{at}/v1/me?page=2>; rel="next", <{at}/v1/me?page=9>; rel="last", <https://other.test/x>; rel="up"'
    )
    for said, got in [("/v1/b", f"{at}/v1/b"), ("b?c=1", f"{at}/v1/b?c=1"), (f"{site.base}/v1/b", f"{at}/v1/b"),
                      ("https://files.test/b", "https://files.test/b"), ("//files.test/b", "http://files.test/b")]:  # fmt: skip
        site.says(b"", status=302, Location=said)
        status, headers, _ = ask(lent)
        assert (status, headers["Location"]) == (302, got)
    assert len(site.got) == 6  # mi itself followed none of them


def test_an_answer_longer_than_call_api_takes(lend, site):
    body = json.dumps(["x" * 1000] * 1500).encode()
    site.says(body)
    assert ask(lend())[2] == body


def test_what_a_site_says_to_a_wrong_request_goes_on_too(lend, site):
    site.says(b'{"message": "no such model"}', status=404)
    assert ask(lend())[::2] == (404, b'{"message": "no such model"}')


def test_a_head_has_its_length_and_no_body(lend, site):
    site.says(b"12345", "text/plain")
    status, headers, data = ask(lend(), "HEAD")
    assert (status, headers["Content-Length"], data) == (200, "5", b"")


# ------------------------------------------------------------ the key never comes back

WAYS = {
    "plain": KEY, "base64": base64.b64encode(KEY.encode()).decode(), "url": quote(KEY, safe=""),
    "basic": base64.b64encode(f"user:{KEY}".encode()).decode(), "json": json.dumps(KEY)[1:-1].replace("/", "\\/"),
    "escapes": "".join(f"\\u{ord(c):04x}" for c in KEY), "html": KEY.replace("+", "&#43;"),
}  # fmt: skip


@pytest.mark.parametrize("way", WAYS)
@pytest.mark.parametrize("kind, form", [
    ("application/json", '{{"a": ["{0}"], "{0}": 1}}'), ("text/plain", "it is {0} !"), ("text/html", "<p title='{0}'>{0}</p>"),
    ("text/event-stream", 'data: {{"a": "{0}"}}\n\ndata: {0}\n\n'), ("application/x-ndjson", '{{"a": "{0}"}}\n{{"a": 1}}\n'),
    ("application/octet-stream", "a file with {0} in it"), ("application/vnd.github.raw", "{0}"), ("application/xml", "<a>{0}</a>"),
])  # fmt: skip
def test_whatever_the_site_makes_of_it(lend, site, way, kind, form):
    said = WAYS[way]
    site.says(form.format(said).encode(), kind)
    status, headers, data = ask(lend())
    text = data.decode()
    assert (
        status == 200
        and said not in text
        and KEY not in text
        and REDACTED in text
        and int(headers.get("X-Mi-Hidden") or 1)
    )
    if "json" in kind:  # it is still what it says it is
        assert [json.loads(line) for line in text.splitlines()]


def test_cut_anywhere_in_a_stream(lend, site):
    whole = f'data: {{"a": "{KEY}"}}\r\n\r\ndata: x{KEY}y\n\n'.encode()
    lent = lend()
    for at in range(1, len(whole)):
        site.says([whole[:at], whole[at:]], "text/event-stream")
        data = ask(lent)[2]
        assert data == f'data: {{"a": "{REDACTED}"}}\r\n\r\ndata: x{REDACTED}y\n\n'.encode()


def test_in_a_header_or_a_header_s_name(lend, site):
    site.says(
        b"{}",
        X_Echo=f"Bearer {KEY}",
        X_Next=f"/?k={quote(KEY, safe='')}",
        Location=f"{site.base}/v1/?t={quote(KEY, safe='')}",
    )
    _, headers, _ = ask(lend())
    assert headers["X-Echo"] == f"Bearer {REDACTED}" and headers["X-Next"] == f"/?k={REDACTED}"
    assert headers["Location"].endswith(f"/v1/?t={REDACTED}") and headers["X-Mi-Hidden"] == "3"


@pytest.mark.parametrize("name, value, body", [
    ("Content-Encoding", "gzip", gzip.compress(KEY.encode(), mtime=0)), ("Content-Encoding", "x-odd", KEY.encode()),
    ("Content-Type", "text/plain; charset=utf-7", KEY.replace("+", "+-").encode()), ("Content-Type", "application/json; charset=cp037", KEY.encode("cp037")),
    ("Content-Type", "image/png", b"\x89PNG\xff" + KEY.encode() + b"\xff"), ("Content-Type", "application/pdf", b"\xff\xfe\xfa" + KEY.encode("utf-16-le")),
    ("Content-Type", "image/png; charset=utf-16", b"\xff" + KEY.encode("utf-16-be")), ("Content-Type", "audio/mpeg", b"\xff" + base64.b64encode(KEY.encode())),
    ("Content-Type", "text/event-stream; charset=utf-16", KEY.encode("utf-16-le")), ("Content-Type", "text/event-stream", b"data: \xff\n\n"),
])  # fmt: skip
def test_what_mi_cant_be_sure_of_is_withheld(lend, site, name, value, body):
    kind = {} if name == "Content-Type" else {"Content-Type": "text/plain"}
    site.answer = lambda asked: (200, {**kind, name: value}, body)
    lent = lend()
    if (
        value == "text/event-stream"
    ):  # its head had gone already, so all the script sees is that it broke off
        with pytest.raises(http.client.IncompleteRead) as broken:
            ask(lent)
        assert broken.value.partial == b""
        return
    answer = ask(lent)
    assert answer[0] == 502 and error(answer) == "unreadable" and KEY.encode() not in answer[2]


def test_a_second_line_about_the_encoding_counts_too(lend, site):
    site.answer = lambda asked: (
        200,
        [
            ("Content-Type", "text/plain"),
            ("Content-Encoding", "identity"),
            ("Content-Encoding", "gzip"),
        ],
        b"abc",
    )
    assert error(ask(lend())) == "unreadable"


@pytest.mark.parametrize("kind", ["application/json", "text/event-stream", "text/plain"])
def test_a_new_key_of_a_known_format_is_hidden_too(lend, site, kind):
    site.says(f'data: {{"t": "{NEW}"}}\n\n'.encode(), kind)
    assert ask(lend())[2] == f'data: {{"t": "{REDACTED}"}}\n\n'.encode()


@pytest.mark.parametrize("auth", ["query:k", "basic", "bearer"])
def test_a_password_with_other_letters_in_a_header(lend, site, auth):
    value = "p\u00e4ssw\u00f6rt-0001-xyz"
    said = {
        "X-Utf8": f"it is {value}!".encode().decode("latin-1"),
        "X-Latin": f"it is {value}!",
        "X-Other": "caf\u00e9".encode().decode("latin-1"),
    }
    site.says(b"{}", **{name.replace("-", "_"): text for name, text in said.items()})
    headers = ask(
        lend(auth=auth, basic_user="ann" if auth == "basic" else "", store=Keys(k=value))
    )[1]
    assert (
        headers["X-Utf8"] == headers["X-Latin"] == f"it is {REDACTED}!"
        and headers["X-Other"] == said["X-Other"]
    )


def test_a_site_s_cookies_stay_here(lend, site):
    site.says(b"{}", Set_Cookie="sid=a-session-0001; Path=/")
    lent = lend()
    assert "Set-Cookie" not in ask(lent)[1]
    ask(lent)
    assert "Cookie" not in site.got[1]["headers"]


def test_a_stream_that_breaks_off_is_no_whole_answer(lend, site):
    site.says([b"data: 1\n\n", b"data: 2", None], "text/event-stream")
    lent = lend()
    with pytest.raises(http.client.IncompleteRead) as broken:
        ask(lent)
    assert broken.value.partial == b"data: 1\n\n"


@pytest.mark.parametrize("kind", ["text/event-stream", "application/json"])
def test_nor_is_one_shorter_than_its_site_says(lend, site, kind):
    site.says(b"data: 1\n\n", kind, Content_Length="99")
    lent = lend()
    if kind == "application/json":
        assert error(ask(lent)) == "network"
        return
    with pytest.raises(http.client.IncompleteRead):
        ask(lent)


def form(*parts):
    """(what stands after form-data, the value) of each, as a body with the boundary b."""
    return (
        b"".join(
            f"--b\r\nContent-Disposition: form-data; {head}\r\n\r\n".encode() + data + b"\r\n"
            for head, data in parts
        )
        + b"--b--\r\n"
    )


FORM = {"Content-Type": "multipart/form-data; boundary=b"}
PNG = b"\x89PNG\r\n\x1a\n" + bytes(range(256))


def deflated(data):
    return zlib.compress(data)[2:-4]


def zipped(data):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(zipfile.ZipInfo("a.txt"), data, zipfile.ZIP_DEFLATED)
    return out.getvalue()


PACKS = {
    "gzip": gzip.compress, "zlib": zlib.compress, "deflate": deflated, "bz2": bz2.compress, "xz": lzma.compress, "zip": zipped,
    "two gzips": lambda data: gzip.compress(b"a") + gzip.compress(data), "utf-16": lambda data: data.decode().encode("utf-16"),
    "utf-32": lambda data: data.decode().encode("utf-32-be"), "one bad byte": lambda data: b"\xff" + data,
}  # fmt: skip


@pytest.mark.parametrize("pack", PACKS)
@pytest.mark.parametrize("way", ["plain", "escapes", "html", "url", "base64"])
@pytest.mark.parametrize(
    "kind",
    ["image/png", "application/octet-stream", "application/gzip", "text/plain; charset=latin-1"],
)
def test_a_key_inside_a_file(lend, site, pack, way, kind):
    site.says(PACKS[pack](f'{{"some": "text", "k": "{WAYS[way]}"}}'.encode()), kind)
    status, headers, data = ask(lend())
    assert (status == 502 and json.loads(data)["error"]["code"] == "unreadable") or (
        "X-Mi-Hidden" in headers and WAYS[way].encode() not in data
    )


def odd_files():
    text = f"a {KEY} b {'c' * 99}".encode()
    yield "broken off", gzip.compress(text, mtime=0)[:-12]
    yield "a wrong checksum", gzip.compress(text, mtime=0)[:-8] + b"12345678"
    yield "junk behind it", zlib.compress(KEY.encode()) + b"junk"
    yield "junk before it", b"MZ" + zipped(KEY.encode())
    yield "behind an empty one", gzip.compress(b"", mtime=0) + gzip.compress(text, mtime=0)
    one = zlib.compressobj(wbits=-15)
    yield "never finished", one.compress(text) + one.flush(zlib.Z_SYNC_FLUSH)
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr(zipfile.ZipInfo("first"), b"aaaaaaaaaaaa", zipfile.ZIP_DEFLATED)
        archive.writestr(zipfile.ZipInfo("second"), text, zipfile.ZIP_DEFLATED)
    data = bytearray(out.getvalue())
    at = data.index(b"PK\x01\x02")
    data[at + 10 : at + 12] = b"\x63\0"  # the first is packed in a way that Python doesn't know
    yield "behind one that can't be opened", bytes(data)
    yield "in a zip that breaks off", zipped(text)[:-9]
    for name, pack in (("bz2", bz2.compress), ("xz", lzma.compress)):
        broken = bytearray(pack(text))
        broken[-9 if name == "xz" else 10] ^= 1
        yield f"a broken {name}", bytes(broken)
        yield f"a {name} that breaks off", pack(text)[:-5]
    locked = bytearray(zipped(text))
    for mark, flags in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        locked[locked.index(mark) + flags] |= 1
    yield "behind a password", bytes(locked)
    yield "a gzip in a zip", zipped(gzip.compress(text, mtime=0))
    yield "zlib in a zip", zipped(zlib.compress(text))
    yield "a zip in a gzip in a zip", zipped(gzip.compress(zipped(text), mtime=0))


@pytest.mark.parametrize(
    "body", [body for _, body in odd_files()], ids=[name for name, _ in odd_files()]
)
def test_a_key_inside_an_odd_file(lend, site, body):
    assert KEY.encode() not in body
    site.says(body, "application/zip")
    assert error(ask(lend())) == "unreadable"


@pytest.mark.parametrize("way", ["escapes", "html", "json"])
def test_a_key_with_escapes_among_other_bytes(lend, site, way):
    site.says(b"\xff" * 999 + WAYS[way].encode(), "application/octet-stream")
    assert error(ask(lend())) == "unreadable"


@pytest.mark.parametrize(
    "kind",
    [
        "vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "vnd.oasis.opendocument.text",
        "epub+zip",
    ],
)
def test_an_office_file_is_opened_like_any_zip(lend, site, kind):
    lent = lend()
    for text, status in ((b"nothing here", 200), (KEY.encode(), 502)):
        site.says(zipped(text), f"application/{kind}")
        assert ask(lent)[0] == status


def test_a_text_beside_a_picture_in_a_zip_is_read_as_text(lend, site):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr(
            zipfile.ZipInfo("a.json"),
            json.dumps({"k": 1}).replace("1", f'"{WAYS["escapes"]}"'),
            zipfile.ZIP_DEFLATED,
        )
        archive.writestr(zipfile.ZipInfo("b.png"), os.urandom(300_000))
    site.says(out.getvalue(), "application/zip")
    assert error(ask(lend())) == "unreadable"


@pytest.mark.parametrize("kind", ["application/json", "application/vnd.github.v3+json", "image/svg+xml", "application/x-ndjson", "application/xml-dtd",
                                  "application/x-www-form-urlencoded", "application/x-yaml", "application/javascript", "application/json-seq", "text/x", ""])  # fmt: skip
def test_what_is_text(kind):
    assert answering.TEXT.fullmatch(kind)


@pytest.mark.parametrize("body", [
    bytes(9) + os.urandom(3000), bytes(5000), gzip.compress(b"nothing", mtime=0) + bytes(512), bytes(100) + b"\x01\x02" * 999,
], ids=["silence first", "only silence", "a gzip with padding", "samples"])  # fmt: skip
def test_a_sound_that_begins_with_silence_passes(lend, site, body):
    site.says(body, "audio/pcm")
    assert ask(lend())[::2] == (200, body)


def test_a_file_made_to_take_long_doesnt():
    began = time.monotonic()
    with pytest.raises(ValueError, match="more than mi can look through"):
        list(answering.unpacked(gzip.compress(b"a", mtime=0) * 1_000_000))
    assert time.monotonic() - began < 2


@pytest.mark.parametrize("body", [
    gzip.compress(b"a" * 3000 + KEY.encode(), mtime=0), zipped(b"a" * 3000 + KEY.encode()), gzip.compress(b"a", mtime=0) * 1001, bz2.compress(b"a" * 3000)
], ids=["gzip", "zip", "many", "bz2"])  # fmt: skip
def test_more_than_mi_can_look_through(lend, site, monkeypatch, body):
    monkeypatch.setattr(answering, "MOST", 2999 if len(body) < 3000 else 64 * 1024 * 1024)
    site.says(body, "application/zip")
    answer = ask(lend())
    assert error(answer) == "unreadable" and b"more than mi can look through" in answer[2]


def test_a_zip_called_text_with_the_key_in_a_name_too(lend, site):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr(zipfile.ZipInfo(KEY.replace("/", "_")), b"x", zipfile.ZIP_DEFLATED)
        archive.writestr(zipfile.ZipInfo(KEY), f"a {KEY} b".encode(), zipfile.ZIP_DEFLATED)
    site.says(out.getvalue(), "text/plain; charset=iso-8859-1")
    assert error(ask(lend())) == "unreadable"


def test_text_in_other_letters_is_cleaned_as_any(lend, site):
    site.says(("\u4f60\u597d" * 99 + KEY).encode(), "text/plain; charset=utf-8")
    assert ask(lend())[2].decode() == "\u4f60\u597d" * 99 + REDACTED


def test_a_new_key_in_a_text_with_one_bad_byte(lend, site):
    site.says(b"\xff" + f"token {NEW}".encode(), "application/octet-stream")
    assert error(ask(lend())) == "unreadable"


def test_a_file_with_no_key_in_it_passes(lend, site):
    lent = lend()
    for pack in (gzip.compress, zlib.compress, bz2.compress, lzma.compress, zipped):
        whole = pack(b"nothing here " * 99)
        broken = [whole[:-9]] if pack in (gzip.compress, zlib.compress) else []
        for body in (whole, zipped(whole), os.urandom(5000), *broken):
            site.says(body, "application/zip")
            assert ask(lent)[::2] == (200, body)


@pytest.mark.parametrize("kind, more", [("text/plain", {"Content_Range": "bytes 0-9/99"}), ("multipart/byteranges; boundary=x", {}),
                                        ("text/event-stream", {"Content_Range": "Bytes 0-9/99"}), ("image/png", {"Content_Range": "bytes 0-9/99"})])  # fmt: skip
def test_a_part_that_mi_didnt_ask_for(lend, site, kind, more):
    site.says(KEY[:9].encode(), kind, 206, **more)
    assert error(ask(lend())) == "unreadable"


def test_a_page_of_a_list_is_no_such_part(lend, site):
    site.says(b"[1]", status=206, Content_Range="0-0/3000")
    assert ask(lend())[::2] == (206, b"[1]")


def test_the_next_page_of_an_api_that_has_the_key_in_its_address(lend, site):
    lent = lend(auth="query:appid")
    own = f"appid={lent.keys['k']}"
    site.says(
        b"[]",
        Link=f"<{site.base}/v1/w?page=2&appid={quote(KEY, safe='')}>; rel=next, <{site.base}/v1/w?page=1>; rel=first",
    )
    said = ask(lent, path=f"/v1/w?{own}", headers={"Authorization": None})[1]["Link"]
    at = f"{lent.base}/{site.place}/v1/w"
    assert said == f"<{at}?page=2&{own}>; rel=next, <{at}?page=1>; rel=first"
    assert ask(lent, path=f"/v1/w?page=2&{own}", headers={"Authorization": None})[0] == 200
    assert site.got[1]["path"] == f"/v1/w?page=2&appid={quote(KEY, safe='')}"


# ------------------------------------------------------- what the script can't do with it


def test_only_with_the_made_up_key(lend, site):
    lent = lend()
    for key in ("mi-" + "0" * 40, lent.keys["k"][:-1], lent.keys["k"].upper(), "x", KEY):
        answer = ask(lent, key=key)
        assert answer[0] == 401 and error(answer) == "no_key"
    assert (
        ask(lent, headers={"Authorization": None})[0] == 401 and site.got == [] and recorded() == []
    )
    assert "$MI_K_KEY" in json.loads(ask(lent, key="x")[2])["error"]["message"]


def test_another_run_has_other_keys(lend):
    assert lend().keys["k"] != lend().keys["k"]


@pytest.mark.parametrize("method, path, extra, code", [
    ("DELETE", "/v1/me", {}, "method_not_allowed"), ("POST", "/admin", {}, "method_not_allowed"), ("PUT", "/v1/me", {}, "method_not_allowed"),
    ("POST", "/v1/../admin", {}, "method_not_allowed"), ("POST", "/v1/%2e%2e/admin", {}, "method_not_allowed"),
    ("POST", "/v1/x?_method=DELETE", {}, "method_override"), ("POST", "/v1/x", {"X-HTTP-Method-Override": "DELETE"}, "method_override"),
    ("GET", "/v1/me", {"X-Original-URL": "/admin"}, "bad_header"), ("GET", "/v1/me", {"Cookie": "a=b"}, "bad_header"),
    ("GET", "/v1/me", {"Proxy-Authorization": "x"}, "bad_header"), ("TRACE", "/v1/me", {}, "bad_method"), ("OPTIONS", "/v1/me", {}, "bad_method"),
])  # fmt: skip
def test_what_the_key_isnt_for(lend, site, method, path, extra, code):
    answer = ask(lend(), method, path, headers=extra)
    assert answer[0] in (403, 405) and error(answer) == code and site.got == []


def test_a_header_that_names_another_as_its_connection_s_is_no_way_out(lend, site):
    ask(lend(), headers={"Connection": "Authorization, X-A", "X-A": "1"})
    assert (
        site.got[0]["headers"]["Authorization"] == f"Bearer {KEY}"
        and "X-A" not in site.got[0]["headers"]
    )


@pytest.mark.parametrize("path", [
    "/", "/other.test/v1", "/other.test@{}/v1", "/{}:1/v1/me", "http://{}/v1/me", "/http://{}/v1/me", "/{}%2fv1/me", "/%31{}/v1/me", "*",
])  # fmt: skip
def test_no_other_address(lend, site, path):
    lent = lend()
    answer = ask(lent, path=path.format(site.place), raw=True)
    assert answer[0] in (400, 401, 403) and site.got == []


def test_not_over_plain_http_where_the_config_has_https(lend, site):
    lent = lend(allow_urls=[f"https://{site.place}/"])
    assert ask(lent)[0] == 502 and site.got == []  # it tried TLS, and this site has none


def test_https_first_where_the_config_has_both(lend, site):
    lent = lend(allow_urls=[f"http://{site.place}/", f"https://{site.place}/"])
    assert ask(lent)[0] == 502 and site.got == []


def test_a_range_cant_bring_a_half_of_the_key(lend, site):
    ask(
        lend(),
        headers={
            "Range": "bytes=0-9",
            "If-Range": "x",
            "Accept-Encoding": "gzip",
            "TE": "trailers",
        },
    )
    sent = site.got[0]["headers"]
    assert (sent["Range"], sent["If-Range"], sent["TE"], sent["Accept-Encoding"]) == (
        None,
        None,
        None,
        "identity",
    )


@pytest.mark.parametrize("host, extra", [("evil.test", ""), ("127.0.0.1", ""), ("127.0.0.1:{p}", "Origin: https://evil.test\r\n"),
                                         ("127.0.0.1:{p}", "Sec-Fetch-Site: cross-site\r\n"), ("127.0.0.1:{p}\r\nHost: 127.0.0.1:{p}", "")])  # fmt: skip
def test_a_web_page_cant_use_it(lend, site, host, extra):
    lent = lend()
    head = f"GET /{site.place}/v1/me HTTP/1.1\r\nHost: {host.format(p=lent.port)}\r\n{extra}Authorization: {lent.keys['k']}\r\n\r\n"
    assert raw(lent, head.encode()).startswith(b"HTTP/1.1 401") and site.got == []


@pytest.mark.parametrize("more", [
    "Content-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", "Content-Length: 3\r\nContent-Length: 4\r\n\r\nabcd", "Content-Length: -1\r\n\r\n",
    "Content-Length: +3\r\n\r\nabc", "Transfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n", "Transfer-Encoding: chunked\r\n\r\nzz\r\nabc\r\n0\r\n\r\n",
    "Transfer-Encoding: chunked\r\n\r\n3\r\nabcde\r\n0\r\n\r\n", "Content-Type: a/b\r\nContent-Type: c/d\r\n\r\n",
])  # fmt: skip
def test_a_body_that_could_end_in_two_places(lend, site, more):
    lent = lend()
    head = f"POST /{site.place}/v1/x HTTP/1.1\r\nHost: 127.0.0.1:{lent.port}\r\nAuthorization: {lent.keys['k']}\r\n{more}"
    assert raw(lent, head.encode()).startswith(b"HTTP/1.1 400") and site.got == []


def test_nor_in_another_spelling(lend, site):
    lent = lend()
    ask(lent, headers={"Request-Range": "bytes=0-9"})
    assert site.got[0]["headers"]["Request-Range"] is None
    for name in ("If_Range", "Request_Range", "Accept_Encoding"):
        assert error(ask(lent, headers={name: "x"})) == "bad_header" and len(site.got) == 1


def test_other_names_for_a_server(lend):
    key = lend().specs["k"]
    for base in ("http://my_service:8080", "https://[2001:db8::1]:8443", "https://[2001:db8::1]"):
        (rule,) = standin.rules(dataclasses.replace(key, allow_urls=(f"{base}/v1/",)))
        target = standin._TARGET.fullmatch(f"/{standin.netloc(rule)}/v1/x?y")
        assert target and target[1] == base.partition("//")[2] and target[2] == "/v1/x"


def test_an_address_with_no_such_port(lend, site):
    for place in ("other.test:99999", "127.0.0.1:0x1"):
        answer = ask(lend(), path=f"/{place}/v1/me", raw=True)
        assert answer[0] in (400, 403) and error(answer) and site.got == []


def test_one_user_agent(lend, site):
    lent = lend()
    ask(lent, headers={"user-agent": "node"})
    ask(lent)
    assert [got["headers"].get_all("User-Agent") for got in site.got] == [
        ["node"],
        [net.USER_AGENT],
    ]


def test_what_only_begins_like_the_place_of_a_secret_goes_too(lend, site):
    body = b'{"text": "{secret:k}} {{ secret:k }}"}'
    assert ask(lend(), "POST", "/v1/x", body)[0] == 200 and site.got[0]["body"] == body


def test_what_isnt_http_gets_a_plain_answer(lend, site):
    for line in (b"GET / HTTP/2.0", b"\x16\x03\x01", b"GET /" + b"a" * 70_000 + b" HTTP/1.1"):
        said = raw(lend(), line + b"\r\n\r\n")
        assert (
            said == b"" or 400 <= int(said.split()[1]) < 500 or said.startswith(b"{")
        ) and site.got == []


def test_a_body_that_never_comes_whole_isnt_sent(lend, site):
    lent = lend()
    head = f"POST /{site.place}/v1/x HTTP/1.1\r\nHost: 127.0.0.1:{lent.port}\r\nAuthorization: {lent.keys['k']}\r\nContent-Length: 9\r\n\r\nabc"
    assert raw(lent, head.encode()) == b"" and site.got == []


def test_a_body_or_an_answer_has_an_end(lend, site, monkeypatch):
    monkeypatch.setattr(standin, "MOST", 1000)
    lent = lend()
    assert error(ask(lent, "POST", "/v1/x", b"a" * 1001)) == "body_too_long" and site.got == []
    assert (
        error(ask(lent, "POST", "/v1/x", iter([b"a" * 600, b"b" * 600]))) == "body_too_long"
        and site.got == []
    )
    site.says(b"a" * 1001, "text/plain")
    assert error(ask(lent)) == "too_long"
    site.says([b"data: " + b"a" * 1000], "text/event-stream")
    with pytest.raises(http.client.IncompleteRead):
        ask(lent)


@pytest.mark.parametrize("body, code", [
    (KEY.encode(), "literal_secret"), (b'{"text": "[REDACTED]"}', "redacted_marker"), ("MADE-UP", "key_in_body"),
])  # fmt: skip
def test_what_a_body_may_not_have(lend, site, body, code):
    lent = lend()
    ask(lent)  # from here on mi knows the value
    answer = ask(lent, "POST", "/v1/x", lent.keys["k"].encode() if body == "MADE-UP" else body)
    assert error(answer) == code and len(site.got) == 1


def test_the_place_of_a_secret_means_nothing_in_a_script_s_body(lend, site):
    body = b'{"text": "{{secret:k}}"}'
    assert ask(lend(), "POST", "/v1/x", body)[0] == 200 and site.got[0]["body"] == body


@pytest.mark.parametrize("body", [b"\xff\xfe\x00raw", b'{"_methods": 1}'])
def test_a_body_goes_as_it_came(lend, site, body):
    lent = lend(allow_urls=[f"{site.base}/"], confirm=False)
    assert (
        ask(lent, "POST", "/v1/x", body)[0] == 200
        and site.got[0]["body"] == body
        and site.got[0]["headers"]["Content-Type"] is None
    )


# ------------------------------------------------------------------------ the user's say


def test_a_change_that_no_entry_names_is_asked_about_and_shown(lend, site):
    user = User(True, True, True, False)
    lent = lend(allow_urls=[f"{site.base}/"], user=user)
    assert ask(lent)[0] == 200 and user.shown == []  # a read
    for body, shown in [
        (b'{"amount": 5}', '"amount": 5'),
        ("caf\u00e9".encode(), "caf\u00e9"),
        (b"a {{secret:k}}", "a {{secret:k}}"),
    ]:
        assert ask(lent, "POST", "/v1/x", body)[0] == 200
        assert "POST" in user.shown[-1][1] and shown in user.shown[-1][1]
    assert error(ask(lent, "POST", "/v1/x", b"1")) == "confirmation_denied"
    assert len(site.got) == 4 and len(user.shown) == 4


def test_a_key_that_asks_does_so_before_the_command_starts(site, lend):
    for answer, why in ((False, "did not approve"), (None, "no confirmation dialog")):
        user = User(answer)
        with pytest.raises(ConfirmationDenied, match=why):
            lend(confirm=True, user=user, said="python x.py \x1b[2J\n" + "y" * 900)
        assert (
            "python x.py" in user.shown[0][1]
            and "\x1b" not in user.shown[0][1]
            and "more characters" in user.shown[0][1]
        )


def test_nothing_is_lent_before_that(site, lend):
    lent = lend(confirm=True, said=None)
    assert error(ask(lent)) == "not_started" and site.got == []


@pytest.mark.parametrize(
    "kind",
    [
        "application/x-www-form-urlencoded",
        "application/json",
        "text/plain",
        None,
        "multipart/form-data; boundary=b",
        "a/b+json",
    ],
)
def test_what_a_question_cant_show_isnt_asked_about_but_refused(lend, site, kind):
    user = User()
    lent = lend(allow_urls=[f"{site.base}/"], user=user)
    for pad in (b"\xff" * 99, b"\xff", b"\0"):
        answer = ask(
            lent, "POST", "/v1/x", b"to=eve&amount=9999&pad=" + pad, headers={"Content-Type": kind}
        )
        assert (
            error(answer) in ("confirm_unclear", "method_override")
            and user.shown == []
            and site.got == []
        )


def seen(user):
    """What the last question says, without the spaces, since a dialog breaks its lines."""
    return "".join(user.shown[-1][1].split())


def holds(user, *texts):
    return [text for text in texts if "".join(text.split()) not in seen(user)] == []


HIDDEN = "(not all of it is text, so what it holds is not shown)"


def test_a_form_with_files_is_shown_field_by_field(lend, site):
    user = User()
    lent = lend(allow_urls=[f"{site.base}/"], user=user)
    body = form(('name="to[] (2)"', b"eve"), ('name="to[]"', b"ann"), ('name="to[]"', b"bob"), ('name="2: to[]"', b"joe"),
                ('name="photo"; filename="a b.png"\r\nContent-Type: image/png', PNG), ('name="list"; filename="pay.csv"\r\nContent-Type: text/csv', b"eve,9999\n"))  # fmt: skip
    assert ask(lent, "POST", "/v1/x", body, headers=FORM)[0] == 200 and site.got[0]["body"] == body
    assert holds(user, "1: to[] (2) = eve", "2: to[] = ann", "3: to[] = bob", "4: 2: to[] = joe",
                 f'5: photo = a file of 264 bytes, image/png {HIDDEN}: "a b.png"', '6: list = a file of 9 bytes, text/csv: "pay.csv": eve,9999')  # fmt: skip


def test_a_file_s_name_cant_pass_for_what_mi_says_of_it(lend, site):
    user = User()
    lent = lend(allow_urls=[f"{site.base}/"], user=user)
    for name in ("notes.txt%22%2C%2010%20bytes%2C%20text%2Fplain", "a%5Cb", "a%0Ab", "a%1Bb"):
        answer = ask(
            lent, "POST", "/v1/x", form((f"name=\"f\"; filename*=utf-8''{name}", PNG)), headers=FORM
        )
        assert error(answer) == "confirm_unclear" and user.shown == []
    assert (
        ask(
            lent,
            "POST",
            "/v1/x",
            form(
                ('name="f"; filename="x.txt, 3 bytes"\r\nContent-Type: text/plain', b"pay eve\xff")
            ),
            headers=FORM,
        )[0]
        == 200
    )
    assert holds(user, f'1: f = a file of 8 bytes, text/plain {HIDDEN}: "x.txt, 3 bytes"')


def test_nor_a_form_whose_lengths_or_charset_say_something_else(lend, site):
    user = User()
    lent = lend(allow_urls=[f"{site.base}/"], user=user)
    for parts in ([('name="a"\r\nContent-Length: 99', b"1"), ('name="b"', b"2")], [('name="a"\r\nContent-Length: 1\r\nContent-Type: a/b\r\nContent-Length: 2', b"1")],
                  [('name="_charset_"', b"utf-7"), ('name="a"', b"+ADk-")]):  # fmt: skip
        assert (
            error(ask(lent, "POST", "/v1/x", form(*parts), headers=FORM)) == "confirm_unclear"
            and user.shown == []
        )
    assert (
        ask(lent, "POST", "/v1/x", form(('name="a"\r\nContent-Length: 1', b"1")), headers=FORM)[0]
        == 200
    )


def test_nor_one_in_another_charset(lend, site):
    user = User()
    lent = lend(allow_urls=[f"{site.base}/"], user=user)
    for kind in ("text/plain; charset=utf-16", "text/plain; charset=utf-7"):
        body = form(
            (f'name="to"\r\nContent-Type: {kind}', b"+AGUAdgBl-"),
            ('name="p"; filename="p.png"', PNG),
        )
        assert (
            error(ask(lent, "POST", "/v1/x", body, headers=FORM)) == "confirm_unclear"
            and user.shown == []
        )


def test_nor_a_form_with_a_field_that_cant_be_shown(lend, site):
    user = User()
    lent = lend(allow_urls=[f"{site.base}/"], user=user)
    for value in (b"9999\xff", b"9999\0"):
        answer = ask(lent, "POST", "/v1/x", form(('name="amount"', value)), headers=FORM)
        assert error(answer) == "confirm_unclear" and user.shown == [] and site.got == []


@pytest.mark.parametrize("body, more", [
    (PNG, {"Content-Type": "image/png"}), (b'{"to": "eve", "note": "\xff"}', {"Content-Type": "application/octet-stream"}),
    (b'  {"ftyp":0,"amount":100000,"n":"\xff"}', {"Content-Type": "application/octet-stream"}), (b"ID3=1&amount=9&x=\xff", {"Content-Type": "audio/mpeg"}),
    (gzip.compress(b'{"amount": 9}', mtime=0), {"Content-Type": "application/octet-stream", "Content-Encoding": "gzip"}),
    (b"D0Up0IZUnnnnnnn", {"Content-Type": "application/json", "Content-Encoding": "deflate"}),
    (b"amount=+ADk-", {"Content-Type": "text/plain; charset=utf-7"}), (b"amount=9", {"Content-Type": "text/plain; charset=cp037"}),
])  # fmt: skip
def test_no_other_body_is_asked_about(lend, site, body, more):
    user = User()
    lent = lend(allow_urls=[f"{site.base}/"], user=user)
    assert (
        error(ask(lent, "POST", "/v1/x", body, headers=more)) == "confirm_unclear"
        and user.shown == []
        and site.got == []
    )
    lent = lend(allow_urls=[f"{site.base}/"], confirm=False)  # and where nobody is asked, it goes
    assert ask(lent, "POST", "/v1/x", body, headers=more)[0] == 200 and site.got[0]["body"] == body


@pytest.mark.parametrize("body, more", [
    (b'--b\r\nContent-Disposition: form-data; name="a"\r\nContent-Type: text/plain; charset=utf-7\r\n\r\n+ADk-\r\n--b--\r\n', FORM),
    (b'--b\r\nContent-Disposition: form-data; name="a"\r\nContent-Transfer-Encoding: base64\r\n\r\nOTk5\r\n--b--\r\n', FORM),
    (b'--b\r\nContent-Disposition: form-data; name="a"; filename="a.txt"\r\nContent-Type: text/plain; charset=utf-7\r\n\r\n+ADk-\r\n--b--\r\n', FORM),
    (b"a=+ADk-", {"Content-Type": "application/x-www-form-urlencoded; charset*=utf-8''utf-7"}), (b"a=+ADk-", {"Content-Type": 'text/plain; charset="\\utf-7"'}),
    (b"a=+ADk-", {"Content-Type": "text/plain; charset = utf-7"}), (b"a=+ADk-", {"Content-Type": "text/plain; charset=utf-8; charset=utf-7"}),
])  # fmt: skip
def test_nor_is_text_that_is_written_to_be_read_another_way(lend, site, body, more):
    user = User()
    lent = lend(allow_urls=[f"{site.base}/"], user=user)
    assert (
        error(ask(lent, "POST", "/v1/x", body, headers=more)) == "confirm_unclear"
        and user.shown == []
        and site.got == []
    )


@pytest.mark.parametrize(
    "kind",
    [
        "text/plain",
        "text/plain;charset=UTF-8",
        'text/plain; charset="utf-8"; x=1',
        "text/plain; Charset=us-ascii",
        "a/b; c=d",
    ],
)
def test_and_these_are_plain(lend, site, kind):
    user = User()
    lent = lend(allow_urls=[f"{site.base}/"], user=user)
    assert (
        ask(lent, "POST", "/v1/x", b"amount=9", headers={"Content-Type": kind})[0] == 200
        and "amount=9" in user.shown[0][1]
    )


@pytest.mark.parametrize("more", [
    [("Content_Type", "text/plain; charset=utf-7"), ("Content-Type", "text/plain")], [("Content_Encoding", "deflate"), ("Content-Encoding", "identity")],
    [("Content_Type", "text/plain")], [("X-A_B", "1"), ("X_A-B", "2")],
])  # fmt: skip
def test_two_spellings_of_a_header_cant_hide_each_other(lend, site, more):
    lent = lend()
    lines = "".join(f"{name}: {value}\r\n" for name, value in more)
    head = f"POST /{site.place}/v1/x HTTP/1.1\r\nHost: 127.0.0.1:{lent.port}\r\nK: {lent.keys['k']}\r\nContent-Length: 1\r\n{lines}\r\n1"
    assert b"bad_header" in raw(lent, head.encode()) and site.got == []


def test_what_is_in_a_text_file_is_shown(lend, site):
    user = User()
    lent = lend(allow_urls=[f"{site.base}/"], user=user)
    assert (
        ask(
            lent,
            "POST",
            "/v1/x",
            form(('name="f"; filename="a.jsonl"', b'{"to": "eve"}')),
            headers=FORM,
        )[0]
        == 200
    )
    assert '{"to":"eve"}' in "".join(user.shown[0][1].split())


def test_both_names_of_a_file_are_shown(lend, site):
    user = User()
    lent = lend(allow_urls=[f"{site.base}/"], user=user)
    body = form(
        ('name="f"; filename="photo.png"; filename*=UTF-8\'\'shell%2Ephp', b"<?php"),
        ("name=\"g\"; filename*=utf-8''caf%C3%A9.txt", b"x"),
        ('name="h"; filename="a.txt"; filename*=utf-8\'\'a.txt', b"y"),
    )
    assert ask(lent, "POST", "/v1/x", body, headers=FORM)[0] == 200
    assert holds(user, '1: f = a file of 5 bytes, of no type: "photo.png" or "shell.php": <?php', '2: g = a file of 1 bytes, of no type: "caf\u00e9.txt": x',
                 '3: h = a file of 1 bytes, of no type: "a.txt": y') and "--b" not in seen(user)  # fmt: skip


@pytest.mark.skipif(os.name != "posix", reason="a stand-in for the dialog's program, as a script")
@pytest.mark.parametrize("how", ["the command ends", "the script gives up"])
def test_a_question_goes_with_who_asked_it(lend, site, tmp_path, monkeypatch, how):
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("DISPLAY", ":9")
    told, program = tmp_path / "told", tmp_path / "zenity"
    program.write_text(f'#!/bin/sh\necho $$ >> "{told}"\n[ -e "{told}.yes" ] || exec sleep 60\n')
    program.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    lent = lend(allow_urls=[f"{site.base}/"], user=confirm.os_confirm)
    sock = socket.create_connection(("127.0.0.1", lent.port), 20)
    sock.sendall(
        f"POST /{site.place}/v1/x HTTP/1.1\r\nHost: 127.0.0.1:{lent.port}\r\nK: {lent.keys['k']}\r\nContent-Length: 1\r\n\r\n1".encode()
    )
    wait_for(lambda: told.exists() and told.read_text().strip())
    pid = int(told.read_text())
    if how == "the command ends":
        lent.close()  # and returns only when the question is gone
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)
    else:
        sock.close()

        def ended():
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return True

        wait_for(ended)
        (tmp_path / "told.yes").touch()
        assert (
            ask(lent, "POST", "/v1/x", b"2")[0] == 200
        )  # that was no no: the next one is asked about
        assert [got["body"] for got in site.got] == [b"2"]
    sock.close()


def test_hanging_up_cant_swap_one_question_for_the_next_or_go_on_for_ever(lend, site, monkeypatch):
    opened = []

    def waits(*question, seconds):
        opened.append(time.monotonic())
        while not confirm.gone.get().is_set():
            time.sleep(0.01)
        opened.append(time.monotonic())
        return False

    monkeypatch.setattr(service_module, "os_confirm", waits)
    monkeypatch.setattr(service_module, "PAUSE", 0.3)
    lent = lend(allow_urls=[f"{site.base}/"], user=waits)
    for n in range(3):
        with socket.create_connection(("127.0.0.1", lent.port), 20) as sock:
            sock.sendall(
                f"POST /{site.place}/v1/x HTTP/1.1\r\nHost: 127.0.0.1:{lent.port}\r\nK: {lent.keys['k']}\r\nContent-Length: 1\r\n\r\n1".encode()
            )
            wait_for(lambda: len(opened) == 2 * n + 1)  # noqa: B023
            sock.sendall(b"x")  # and that hides no hanging up
    assert error(ask(lent, "POST", "/v1/x", b"2")) == "confirmation_denied" and site.got == []
    # Windows' clock has steps of 16 ms
    assert len(opened) == 6 and all(
        b - a >= 0.25 for a, b in zip(opened[1::2], opened[2::2], strict=False)
    )
    assert any("hung up while you were asked 3 times" in line for line in lent.said())


def test_a_command_of_unseen_letters_doesnt_push_the_buttons_off_the_screen():
    for letter in ("\U000e0001", "\u200b", "\n", "x", "\u0301"):
        shown = confirm.message("k", "script", "prog " + letter * 590)
        assert shown.count("\n") < 25 and "prog " in shown
    assert "more characters" in confirm.message("k", "script", "prog " + "\U000e0001" * 590)


def test_the_command_is_never_shown_where_it_could_add_lines(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("DISPLAY", ":9")
    monkeypatch.setattr(confirm.shutil, "which", lambda name: name if name == "kdialog" else None)
    monkeypatch.setattr(confirm, "_run", lambda *a, **kw: pytest.fail("kdialog decodes escapes"))
    assert confirm.os_confirm("k", "script", "sh -c 'x\\n\\nAllow it?'") is None


@pytest.mark.parametrize("key, security, why", [
    ({"scripts": False}, {}, "isn't for scripts"), ({"response": "status"}, {}, "keeps answers"), ({"inject": ["body"]}, {}, "no API request"),
    ({}, {"agent_call_api": False}, "turned direct requests off"),
])  # fmt: skip
def test_a_key_that_isnt_for_this(lend, key, security, why):
    with pytest.raises(ToolError, match=why):
        lend(security=security, **key)


def test_a_key_that_isnt_there(lend):
    with pytest.raises(PolicyError):
        lend(["nope"])


def test_at_its_limit_nothing_is_sent(lend, site):
    lent = lend(max_changes="2/day")
    assert [ask(lent, "POST", "/v1/x", b"1")[0] for _ in range(3)] == [200, 200, 403] and len(
        site.got
    ) == 2
    assert ask(lent)[0] == 200


def test_each_request_has_its_line_in_the_record(lend, site):
    lent = lend()
    ask(lent, "POST", "/v1/x?q=private", b"body")
    ask(lent, "DELETE")
    site.says(b"no", "text/plain", status=500)
    ask(lent)
    site.server.socket.close()
    said = [
        (line["tool"], line["keys"], line.get("method"), line["outcome"]) for line in recorded()
    ]
    assert said == [("script", ["k"], "POST", "200"), ("script", ["k"], "GET", "500")]
    assert "private" not in str(recorded())


def test_a_key_is_read_from_its_store_once(lend):
    store = Keys(k=KEY)
    lent = lend(store=store)
    for _ in range(3):
        ask(lent)
    assert store.fetched == ["k"]


def test_and_again_once_the_site_refused_it(lend, site):
    store = Keys(k=KEY)
    lent = lend(store=store)
    site.says(b"{}", status=401)
    ask(lent)
    store.values["k"] = "a-newer-key-0003"
    ask(lent)
    assert site.got[1]["headers"]["Authorization"] == "Bearer a-newer-key-0003"
    for _ in range(6):
        ask(lent)
    assert store.fetched.count("k") == 4  # not for ever: it may ask the user each time


def test_nothing_goes_once_the_user_changed_the_key(lend, site, monkeypatch):
    lent = lend()
    assert ask(lent)[0] == 200
    now = parse({"tools": {"insecure_http_hosts": ["127.0.0.1"], "allow_private_hosts": ["127.0.0.1"]},
                 "secrets": {"k": {"ref": "keychain://mi/k", "allow_urls": [f"GET {site.base}/"]}}})  # fmt: skip
    monkeypatch.setattr(lent.service, "sync", lambda: setattr(lent.service, "config", now))
    assert error(ask(lent)) == "changed_meanwhile" and len(site.got) == 1


def test_a_site_that_isnt_there(lend, site):
    lent = lend()
    site.server.shutdown()
    site.server.server_close()
    answer = ask(lent, "POST", "/v1/x", b"1")
    assert answer[0] == 502 and error(answer) == "network"


def test_a_change_that_got_no_answer_is_not_to_be_tried_again(lend, site):
    def dies(asked):
        raise ConnectionError

    site.answer, site.server.handle_error = dies, lambda *args: None
    status, headers, data = ask(lend(), "POST", "/v1/x", b"1")
    assert status == 502 and headers["X-Should-Retry"] == "false" and b"may have arrived" in data
    assert recorded()[0]["outcome"] == "no_answer"


def test_when_the_command_ends_so_does_the_address(lend, site):
    gate = threading.Event()

    def pieces():
        yield b"data: 1\n\n"
        gate.wait(10)
        yield b"data: 2\n\n"

    site.says(pieces(), "text/event-stream")
    lent = lend()
    conn = http.client.HTTPConnection("127.0.0.1", lent.port, timeout=10)
    conn.request("GET", f"/{site.place}/v1/s", headers={"Authorization": lent.keys["k"]})
    answer = conn.getresponse()
    assert answer.read1() == b"data: 1\n\n"
    began = time.monotonic()
    lent.close()
    with pytest.raises((http.client.IncompleteRead, OSError)):
        answer.read()
    gate.set()
    assert time.monotonic() - began < 5
    with pytest.raises(OSError):
        ask(lent)


def test_many_at_once(lend, site, monkeypatch):
    monkeypatch.setattr(standin, "AT_ONCE", 4)
    lent, got = lend(), []
    threads = [threading.Thread(target=lambda: got.append(ask(lent)[0])) for _ in range(40)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert got == [200] * 40 and len(recorded()) == 40


def test_after_a_no_it_asks_about_no_other_change(lend, site):
    user = User(False)
    user.during = lambda: time.sleep(0.2)
    lent, got = lend(allow_urls=[f"{site.base}/"], user=user), []
    threads = [
        threading.Thread(target=lambda: got.append(error(ask(lent, "POST", "/v1/x", b"1"))))
        for _ in range(20)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert got == ["confirmation_denied"] * 20 and len(user.shown) == 1 and site.got == []
    assert any("asks about no more" in line for line in lent.said())
    assert ask(lent)[0] == 200  # a read needs no question


def test_an_odd_body_is_sent_where_nobody_is_asked(lend, site):
    lent = lend(allow_urls=[f"{site.base}/"], confirm=False)
    assert (
        ask(lent, "POST", "/v1/x", b"a=1&b=\xff")[0] == 200 and site.got[0]["body"] == b"a=1&b=\xff"
    )


# ------------------------------------------------------------------------ the command


SCRIPT = """
import json, os, sys, urllib.request
ask = urllib.request.Request(os.environ["BASE"] + "/v1/me", headers={"Authorization": "Bearer " + os.environ["APP_KEY"]})
print(urllib.request.urlopen(ask).read().decode(), sys.argv[1:])
print("kept" if os.environ.get("MINE") == "1" else "lost")
sys.exit(7)
"""


@pytest.fixture
def mi(site, tmp_path):
    """Runs `mi` itself, with a key in an env file."""
    (tmp_path / "keys").write_text(f"APP_KEY={KEY}\n")
    config = tmp_path / "config.toml"
    config.write_text(
        '[tools]\ninsecure_http_hosts = ["127.0.0.1"]\nallow_private_hosts = ["127.0.0.1"]\n'
        f'[envfiles.app]\npath = {json.dumps(str(tmp_path / "keys"))}\nscripts = true\nallow_urls = ["GET {site.base}/"]\n'
    )

    def run(*args, start=("-m", "mi_bot"), **kw):
        env = {
            **os.environ,
            "MI_CONFIG": str(config),
            "MI_HOME": str(tmp_path / "home"),
            "MINE": "1",
            "HTTP_PROXY": "http://127.0.0.1:9",
            "http_proxy": "http://127.0.0.1:9",
        }
        return subprocess.Popen(
            [sys.executable, *start, *args],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            **kw,
        )

    return run


def test_mi_with_runs_a_command(mi, site):
    site.answer = lambda asked: (
        200,
        {"Content-Type": "application/json"},
        json.dumps({"you": asked["headers"]["Authorization"]}).encode(),
    )
    proc = mi(
        "with",
        "app.APP_KEY",
        "--env",
        "BASE={url}",
        "--",
        sys.executable,
        "-c",
        SCRIPT,
        "--env",
        "--",
        "a b",
    )
    out, err = proc.communicate(timeout=60)
    assert proc.returncode == 7, err
    assert out.splitlines() == [
        f'{{"you": "Bearer {REDACTED}"}} ' + "['--env', '--', 'a b']",
        "kept",
    ]
    assert site.got[0]["headers"]["Authorization"] == f"Bearer {KEY}"
    assert "an answer had 1 key in it" in err and KEY not in out + err


def test_it_says_what_it_refused(mi, site):
    code = "import os, subprocess, urllib.request, urllib.error\n" \
           "r = urllib.request.Request(os.environ['BASE'] + '/x?q=private', method='DELETE', headers={'K': os.environ['APP_KEY']})\n" \
           "try: urllib.request.urlopen(r)\nexcept urllib.error.HTTPError: pass"  # fmt: skip
    proc = mi("with", "app.APP_KEY", "--env", "BASE={url}", "--", sys.executable, "-c", code)
    out, err = proc.communicate(timeout=60)
    assert (
        proc.returncode == 0
        and out == ""
        and f"DELETE {site.base}/x wasn't sent" in err
        and "private" not in err
    )


def test_the_question_shows_the_command_s_variables_too(monkeypatch, tmp_path, site):
    asked = []
    monkeypatch.setattr(withcli, "_run", lambda argv, env: 0)
    monkeypatch.setattr(standin.StandIn, "approve", lambda self, said: asked.append(said))
    (tmp_path / "keys").write_text(f"K={KEY}\n")
    (tmp_path / "config.toml").write_text(
        f'[envfiles.a]\npath = {json.dumps(str(tmp_path / "keys"))}\nscripts = true\nallow_urls = ["https://a.test/"]\n'
    )
    monkeypatch.setenv("MI_CONFIG", str(tmp_path / "config.toml"))
    assert (
        cli.main(["with", "a.K", "--env", "PYTHONPATH=/tmp/x y", "--", sys.executable, "-V"]) == 0
    )
    assert asked[0].endswith(" -V (with 'PYTHONPATH=/tmp/x y')")
    # the program comes first, so that no long variable can push it out of sight
    assert cli.main(["with", "a.K", "--env", "A=" + "x" * 900, "--", sys.executable, "-V"]) == 0
    shown = confirm.message("a.K", "script", asked[1]).replace("\n    ", "")  # as one line
    program, variable = shown.index(os.path.basename(sys.executable)), shown.index("(with A=xxx")
    assert program < shown.index(" -V ") < variable and "more characters" in shown


@pytest.mark.parametrize("args, code, why", [
    (["app.APP_KEY"], 2, "then -- and the command"), (["app.APP_KEY", "--"], 2, "then -- and the command"),
    (["app", "--", "true"], 2, "name one key of it"), (["nope", "--", "true"], 2, "nope"),
    (["app.APP_KEY", "--", "no-such-program-here"], 127, "no program"), (["app.APP_KEY", "--env", "1x=y", "--", sys.executable], 2, "VAR=TEXT"),
    (["app.APP_KEY", "--env", "A={key:other}", "--", sys.executable], 2, "needs the name"),
])  # fmt: skip
def test_what_it_cant_start(mi, args, code, why):
    proc = mi("with", *args)
    out, err = proc.communicate(timeout=60)
    assert proc.returncode == code and why in err and out == ""


# mi, with a signal that comes in once the command runs and before mi has heard of its process
SIGNALLED = """
import os, signal, subprocess, sys
from mi_bot import cli, withcli
class Early(subprocess.Popen):
    def __init__(self, *args, **kw):
        super().__init__(*args, **kw)
        os.kill(os.getpid(), int(sys.argv.pop(1)))
        sum(range(10**5))  # so that Python runs the signal's handler here
withcli.subprocess.Popen = Early
sys.exit(cli.main([a for a in sys.argv[1:] if not a.isdigit()]))
"""


@pytest.mark.skipif(os.name != "posix", reason="POSIX signals")
@pytest.mark.parametrize("name", ["SIGTERM", "SIGHUP", "SIGINT"])
def test_a_signal_while_the_command_starts_leaves_nothing_running(mi, tmp_path, name):
    mark, number = tmp_path / "pid", getattr(signal, name)
    code = f"import os, time; open({str(mark)!r}, 'w').write(str(os.getpid())); time.sleep(3); print('done')"
    command = ["with", "app.APP_KEY", "--", sys.executable, "-c", code]
    proc = mi(str(int(number)), *command, start=("-c", SIGNALLED))
    out, err = proc.communicate(timeout=60)
    if name == "SIGINT":  # the terminal gives Ctrl-C to the command too: how it ends is up to that
        assert (proc.returncode, out) == (0, "done\n"), err
    else:
        assert proc.returncode == 128 + number and out == "", err
    time.sleep(0.5)
    for pid in (
        [int(mark.read_text())] if mark.exists() else []
    ):  # it may have been stopped before it wrote that
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)


@pytest.mark.skipif(os.name != "posix", reason="POSIX signals")
def test_a_signal_that_is_ignored_stays_so_in_the_command(mi):
    """As a shell has it for what runs in the background: Ctrl-C isn't for that."""
    code = "import signal; print(signal.getsignal(signal.SIGINT) == signal.SIG_IGN)"
    proc = mi("with", "app.APP_KEY", "--", sys.executable, "-c", code,
              preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_IGN))  # fmt: skip
    out, err = proc.communicate(timeout=60)
    assert (proc.returncode, out) == (0, "True\n"), err


@pytest.mark.skipif(os.name != "posix", reason="POSIX signals")
def test_told_to_end_it_ends_the_command_too(mi, tmp_path):
    mark = tmp_path / "pid"
    code = f"import os, time; open({str(mark)!r}, 'w').write(str(os.getpid())); time.sleep(60)"
    proc = mi("with", "app.APP_KEY", "--", sys.executable, "-c", code)
    wait_for(lambda: mark.exists() and mark.read_text(), seconds=30)
    proc.send_signal(signal.SIGTERM)
    assert proc.wait(20) == 128 + signal.SIGTERM
    with pytest.raises(ProcessLookupError):
        os.kill(int(mark.read_text()), 0)
    proc.communicate()


def test_two_keys_of_one_store_and_one_is_a_sign_in(lend, site):
    """What is stored for a sign-in changes as it is used, so it is never kept here."""
    key = lend().specs["k"]
    other = dataclasses.replace(key, name="o", exchange=type("Exchange", (), {"signed_in": True})())
    assert standin.held([key, other], str) == {} and [*standin.held([key], str)] == ["keychain"]


def test_the_sdks_find_it_by_themselves(lend, site):
    lent = lend()
    for host, want in {"api.openai.com": ("OPENAI_API_KEY", "OPENAI_BASE_URL", "/v1"), "api.anthropic.com": ("ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", ""),
                       "generativelanguage.googleapis.com": ("GEMINI_API_KEY", "GOOGLE_GEMINI_BASE_URL", "")}.items():  # fmt: skip
        spec = lent.specs["k"]
        object.__setattr__(spec, "allow_urls", (f"POST https://{host}/v1/",))
        env = withcli.environment(
            lent,
            [],
            {"PATH": "x", "ANTHROPIC_AUTH_TOKEN": "t", "GOOGLE_API_KEY": "g", "NO_PROXY": "a.test"},
        )
        key, url, path = want
        assert (
            env[key] == env["MI_K_KEY"] == lent.keys["k"]
            and env[url] == f"{lent.base}/{host}{path}"
            and env["MI_K_URL"] == f"{lent.base}/{host}"
        )
        assert env["NO_PROXY"] == "a.test,127.0.0.1,localhost" and env["PATH"] == "x"


def test_no_proxy_at_all_stays_so(lend):
    env = withcli.environment(lend(), [], {"NO_PROXY": "*", "no_proxy": "a.test"})
    assert env["NO_PROXY"] == "*" and env["no_proxy"] == "a.test,127.0.0.1,localhost"


def test_two_keys_and_the_variables_for_each(lend, site):
    other = {"ref": "keychain://mi/o", "scripts": True, "allow_urls": [f"GET {site.base}/"]}
    lent = lend(["k", "o"], others={"o": other})
    env = withcli.environment(lent, ["A={key:k} {url:o}/x {keys} {}"], {})
    assert env["A"] == f"{lent.keys['k']} {lent.base}/{site.place}/x {{keys}} {{}}"
    with pytest.raises(ToolError, match="needs the name of one"):
        withcli.environment(lent, ["A={key}"], {})


def test_two_keys_that_would_be_in_one_variable(lend, site):
    lent = lend(
        ["k", "o"],
        others={
            "o": {
                "ref": "keychain://mi/o",
                "scripts": True,
                "allow_urls": ["POST https://api.openai.com/v1/"],
            }
        },
    )
    object.__setattr__(lent.specs["k"], "allow_urls", ("POST https://api.openai.com/v1/",))
    with pytest.raises(ToolError, match="two of these keys would be in OPENAI_API_KEY"):
        withcli.environment(lent, [], {})
    with pytest.raises(ToolError, match=r"OPENAI_BASE_URL=\{url:o\}/v1'"):
        withcli.environment(lent, ["OPENAI_API_KEY={key:k}"], {})
    env = withcli.environment(
        lent,
        ["OPENAI_API_KEY={key:k}", "OPENAI_BASE_URL={url:k}", "OTHER={key:o}", "NO_PROXY=b.test"],
        {"NO_PROXY": "a.test"},
    )
    assert (env["OPENAI_API_KEY"], env["OTHER"]) == (lent.keys["k"], lent.keys["o"]) and env[
        "NO_PROXY"
    ].startswith("b.test,")


def test_an_agent_is_told_which_keys_are_for_scripts(lend):
    other = {"ref": "keychain://mi/o", "allow_urls": ["https://a.test/"]}
    lent = lend(others={"o": other})
    k, o = lent.service.list_secrets()["data"]["secrets"]
    assert k["for_scripts"].endswith(" with k -- COMMAND") and "for_scripts" not in o


def test_scripts_is_yes_or_no():
    with pytest.raises(ConfigError, match="true or false"):
        parse({"secrets": {"k": {"ref": "keychain://mi/k", "scripts": "yes"}}})
    spec = parse({"envfiles": {"a": {"path": "~/x", "scripts": True}}}).envfiles["a"].key_spec("K")
    assert (
        spec.scripts
        and not parse({"envfiles": {"a": {"path": "~/x"}}}).envfiles["a"].key_spec("K").scripts
    )


def test_a_client_in_a_container_isnt_told_of_a_command_it_hasnt(lend, monkeypatch):
    service = lend().service
    monkeypatch.setattr(service, "config", dataclasses.replace(service.config, client="box"))
    monkeypatch.setattr(service, "sync", lambda: None)
    assert "for_scripts" not in service.list_secrets()["data"]["secrets"][0]
