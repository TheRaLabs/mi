import http.server
import os
import shutil
import ssl
import subprocess
import threading

import pytest

from mi_bot.net import exchange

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
        if os.name == "posix":  # Windows' shutdown() leaves a local read to _DeadlineReads
            assert ours.recv(1) == b""
    finally:
        dog.close()
        ours.close()
        theirs.close()
