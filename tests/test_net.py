import http.server
import os
import shutil
import socket
import ssl
import subprocess
import threading
import time

import pytest

from mi_bot.net import Cut, WasCut, exchange, unread

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl CLI")


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "https://evil.example/steal")
            self.end_headers()
            return
        body = b"x" * 5000 if self.path == "/big" else b"hello " + self.headers["Host"].encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture(scope="module")
def tls_server(tmp_path_factory):
    d = tmp_path_factory.mktemp("tls")
    key, cert = d / "key.pem", d / "cert.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-keyout", str(key), "-out", str(cert), "-subj", "/CN=api.mi.test",
         "-addext", "subjectAltName=DNS:api.mi.test"],
        check=True, capture_output=True,
    )  # fmt: skip
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(cert, key)
    server.socket = sctx.wrap_socket(server.socket, server_side=True)
    threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    ).start()
    cctx = ssl.create_default_context(cafile=str(cert))
    yield server.server_address[1], cctx
    server.shutdown()


def test_pinned_https_verifies_hostname_not_ip(tls_server):
    port, ctx = tls_server
    res = exchange("GET", f"https://api.mi.test:{port}/", "127.0.0.1", context=ctx)
    assert res.status == 200 and res.body == f"hello api.mi.test:{port}".encode()


def test_wrong_hostname_fails_verification(tls_server):
    port, ctx = tls_server
    with pytest.raises(ssl.SSLCertVerificationError):
        exchange("GET", f"https://other.mi.test:{port}/", "127.0.0.1", context=ctx)


def test_proxy_env_is_ignored(tls_server, monkeypatch):
    port, ctx = tls_server
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("https_proxy", "http://127.0.0.1:9")
    assert exchange("GET", f"https://api.mi.test:{port}/", "127.0.0.1", context=ctx).status == 200


def test_redirects_are_not_followed(tls_server):
    port, ctx = tls_server
    res = exchange("GET", f"https://api.mi.test:{port}/redirect", "127.0.0.1", context=ctx)
    assert res.status == 302 and res.header("location") == "https://evil.example/steal"


def test_body_is_capped(tls_server):
    port, ctx = tls_server
    res = exchange(
        "GET", f"https://api.mi.test:{port}/big", "127.0.0.1", context=ctx, max_bytes=100
    )
    assert res.truncated and len(res.body) == 100


def trickle_server(send_headers: bool, prefix: bytes = b""):
    """A server that answers one byte at a time, each well inside the socket timeout."""
    import socket
    import time

    srv = socket.create_server(("127.0.0.1", 0))
    stop = threading.Event()

    def serve():
        try:
            conn, _ = srv.accept()
        except OSError:
            return  # closed without a connection: mi refused before connecting
        with conn:
            try:
                conn.recv(65536)
                if prefix:  # e.g. a TLS record header whose body never finishes arriving
                    conn.sendall(prefix)
                if send_headers:
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n")
            except OSError:
                return
            data = b"x" if send_headers else b"HTTP/1.1 200 OK\r\nX-Slow: "
            while not stop.is_set():
                try:
                    conn.sendall(data[:1] if send_headers else b"a")
                except OSError:
                    return
                time.sleep(0.05)

    threading.Thread(target=serve, daemon=True).start()
    return srv, stop


@pytest.mark.parametrize(
    "send_headers, scheme, prefix, budget",
    [
        (True, "http", b"", 0.4),
        (False, "http", b"", 0.4),
        # Self-review: a timer that fired before the socket existed disarmed itself, so an
        # exchange started at the deadline (a redirect hop) ran on unbounded.
        (True, "http", b"", 0.0),
        # The TLS handshake is covered too: a ServerHello record that never completes.
        (False, "https", b"\x16\x03\x03\x40\x00", 0.4),
    ],
    ids=["body", "headers", "at-deadline", "tls-handshake"],
)
def test_a_trickling_server_cannot_outlive_the_deadline(send_headers, scheme, prefix, budget):
    # Codex review: the deadline was checked only between whole reads, and a socket timeout
    # only measures inactivity, so one byte per 50 ms held the task (its lock and secrets).
    import time

    srv, stop = trickle_server(send_headers, prefix)
    port = srv.getsockname()[1]
    outcome = {}

    def call():
        start = time.monotonic()
        try:
            exchange("GET", f"{scheme}://127.0.0.1:{port}/", "127.0.0.1", timeout=2.0,
                     deadline=start + budget)  # fmt: skip
            outcome["result"] = "returned"
        except Exception as exc:  # noqa: BLE001
            outcome["result"] = type(exc).__name__
        outcome["seconds"] = time.monotonic() - start

    worker = threading.Thread(target=call, daemon=True)
    worker.start()
    worker.join(timeout=5)
    stop.set()
    srv.close()
    assert not worker.is_alive(), "exchange() was still reading 5 s after a 0.4 s deadline"
    assert outcome["result"] == "TimeoutError"
    assert outcome["seconds"] < 1.5


def test_a_read_ends_at_the_deadline_even_where_shutdown_cannot_wake_it(monkeypatch):
    # Windows CI: there, shutdown() does not wake a read blocked on an idle peer (only data
    # arriving later resets the connection), so a read that began just before the deadline
    # waited one more full timeout. Model that on every OS by disarming the shutdown.
    import socket
    import time

    from mi_bot import net

    monkeypatch.setattr(net._Watchdog, "_shutdown", lambda self: None)
    srv = socket.create_server(("127.0.0.1", 0))
    stop = threading.Event()

    def serve():
        try:
            conn, _ = srv.accept()
        except OSError:
            return
        with conn:
            try:
                conn.recv(65536)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n")
                quiet = time.monotonic() + 0.8
                while time.monotonic() < quiet:
                    conn.sendall(b"x")
                    time.sleep(0.05)
            except OSError:
                return
            stop.wait(5)  # then idle, with the connection held open

    threading.Thread(target=serve, daemon=True).start()
    start = time.monotonic()
    try:
        with pytest.raises(TimeoutError):
            exchange("GET", f"http://127.0.0.1:{srv.getsockname()[1]}/", "127.0.0.1",
                     timeout=5.0, deadline=start + 1.0)  # fmt: skip
        assert time.monotonic() - start < 1.5  # not 0.8 s plus one more full 1 s timeout
    finally:
        stop.set()
        srv.close()


def test_a_watchdog_that_fired_before_the_socket_existed_still_cuts_it():
    # Self-review: when the timer fired during connect (no socket yet), it marked itself
    # fired and returned; the socket registered after that was never cut.
    import socket
    import time

    from mi_bot.net import _Watchdog

    dog = _Watchdog(time.monotonic())  # already due
    deadline = time.monotonic() + 2
    while not dog.fired and time.monotonic() < deadline:
        time.sleep(0.01)
    assert dog.fired
    ours, theirs = socket.socketpair()
    try:
        ours.settimeout(2)
        theirs.settimeout(2)
        dog.watch(ours)
        assert theirs.recv(1) == b""  # shut down at once, not left to the inactivity timeout
        if os.name == "posix":  # Windows' shutdown() leaves a local read to _Reads
            assert ours.recv(1) == b""
    finally:
        dog.close()
        ours.close()
        theirs.close()


# ------------------------------------------------------------ an answer that is read as it comes


class Slow:
    """A plain server that writes the pieces it is given, each when `go` says so or after its pause."""

    def __init__(
        self, pieces, head=b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n", pause=0.0
    ):
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port, self.go, self.gone = (
            self.sock.getsockname()[1],
            threading.Event(),
            threading.Event(),
        )

        def serve():
            conn, _ = self.sock.accept()
            with conn:
                conn.settimeout(10)
                conn.recv(65536)
                try:
                    conn.sendall(head)
                    for piece in pieces:
                        if piece is None:
                            assert self.go.wait(10)
                            continue
                        conn.sendall(piece)
                        time.sleep(pause)
                    if conn.recv(1) == b"":
                        self.gone.set()
                except OSError:
                    self.gone.set()

        self.thread = threading.Thread(target=serve, daemon=True)
        self.thread.start()

    def ask(self, **kw):
        return exchange("GET", f"http://slow.test:{self.port}/", "127.0.0.1", **kw)


CHUNKED = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"


@pytest.mark.parametrize("deadline", [None, 10])
def test_a_streamed_answer_arrives_piece_by_piece(deadline):
    server, got, heads = Slow([b"3\r\none\r\n", None, b"3\r\ntwo\r\n0\r\n\r\n"], CHUNKED), [], []

    def take(piece):
        got.append(piece)
        server.go.set()  # the second piece waits until the first is here

    result = server.ask(stream=lambda head: heads.append(head) or take,
                        deadline=deadline and time.monotonic() + deadline)  # fmt: skip
    assert got == [b"one", b"two"] and result.body == b"" and not result.truncated
    assert heads[0].status == 200 and heads[0].header("transfer-encoding") == "chunked"


def test_a_streamed_answer_ends_with_its_length_or_when_its_reader_has_enough():
    head = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n"  # and the connection stays open
    server, got = Slow([b"one", b"two"], head, pause=0.05), []
    assert not server.ask(stream=lambda head: got.append, timeout=5).truncated
    assert b"".join(got) == b"onetwo" and server.gone.wait(5)
    server = Slow([b"one", b"two"] * 100, pause=0.05)
    start = time.monotonic()
    server.ask(stream=lambda head: lambda piece: True, timeout=5)
    assert time.monotonic() - start < 2 and server.gone.wait(5)


def test_a_streamed_answer_that_stops_short_says_so():
    server = Slow([b"one"], b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n")
    threading.Timer(0.3, server.sock.close).start()
    with pytest.raises(TimeoutError):
        server.ask(stream=lambda head: lambda piece: None, silence=0.5)


def test_a_body_that_isnt_wanted_isnt_waited_for():
    server = Slow([None])
    start = time.monotonic()
    assert server.ask(stream=lambda head: unread, timeout=5).status == 200
    assert time.monotonic() - start < 2
    server.go.set()


def test_without_a_reader_a_stream_is_read_as_before():
    server = Slow([b"3\r\none\r\n0\r\n\r\n"], CHUNKED)
    assert server.ask(stream=lambda head: None, max_bytes=2).body == b"on"


@pytest.mark.parametrize("cut", [None, Cut()])
def test_silence_counts_from_the_last_byte_and_not_the_first(cut):
    server, got = Slow([b"."] * 8, pause=0.2), []  # 1.6 seconds in all
    start = time.monotonic()
    with pytest.raises(TimeoutError):  # and then nothing
        server.ask(stream=lambda head: got.append, silence=0.7, timeout=5, cut=cut)
    assert time.monotonic() - start < 5
    assert b"".join(got) == b"." * 8


@pytest.mark.parametrize(
    "pieces, head", [([None], b"HTTP/1.1 200 OK\r\n\r\n"), ([None], b"HTTP/1.1 2")]
)
@pytest.mark.parametrize("deadline", [None, 10])
def test_another_thread_can_end_it_at_any_time(pieces, head, deadline):
    server, cut = Slow(pieces, head), Cut()
    threading.Timer(0.3, cut.cut).start()
    start = time.monotonic()
    with pytest.raises(WasCut):
        server.ask(stream=lambda head: lambda piece: None, cut=cut, silence=9,
                   deadline=deadline and time.monotonic() + deadline)  # fmt: skip
    assert time.monotonic() - start < 3
    server.go.set()


def test_what_was_cut_before_it_began_sends_nothing_to_wait_for():
    server, cut = Slow([]), Cut()
    cut.cut()
    with pytest.raises(WasCut):
        server.ask(cut=cut, timeout=5)


@pytest.mark.parametrize("deadline", [None, 10])
def test_a_cut_ends_an_idle_read_where_a_shutdown_wakes_none(monkeypatch, deadline):
    """As on Windows, where this runs too."""
    monkeypatch.setattr(Cut, "_shutdown", lambda self: None)
    for head in (b"HTTP/1.1 2", b"HTTP/1.1 200 OK\r\n\r\n"):
        server, cut = Slow([None], head), Cut()
        threading.Timer(0.3, cut.cut).start()
        start = time.monotonic()
        with pytest.raises(WasCut):
            server.ask(stream=lambda head: lambda piece: None, cut=cut, silence=6,
                       deadline=deadline and time.monotonic() + deadline)  # fmt: skip
        assert time.monotonic() - start < 3
        server.go.set()


@pytest.mark.parametrize("head", [b"HTTP/1.1 ", b"HTTP/1.1 200 OK\r\n\r\n"])
def test_a_drip_ends_at_the_deadline_where_a_shutdown_wakes_no_read(monkeypatch, head):
    monkeypatch.setattr(Cut, "_shutdown", lambda self: None)
    server, start = Slow([b"x"] * 200, head, pause=0.05), time.monotonic()
    with pytest.raises(TimeoutError):
        server.ask(deadline=time.monotonic() + 1, timeout=9)
    assert time.monotonic() - start < 3


@pytest.mark.skipif(
    os.name != "posix", reason="there it takes until `timeout`: the threat model says so"
)
def test_a_cut_ends_a_connection_that_is_still_being_made():
    server, cut = Slow([None], head=b""), Cut()  # it says nothing to a TLS hello
    threading.Timer(0.3, cut.cut).start()
    start = time.monotonic()
    with pytest.raises(WasCut):
        exchange("GET", f"https://slow.test:{server.port}/", "127.0.0.1", timeout=9, cut=cut)
    assert time.monotonic() - start < 3
    server.go.set()
