import http.server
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
    threading.Thread(target=server.serve_forever, daemon=True).start()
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
