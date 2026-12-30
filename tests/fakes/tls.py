"""An HTTPS server for tests that keeps every byte it reads, and whose certificate can change."""

import json
import socket
import ssl
import subprocess
import threading
from pathlib import Path


def certificate(folder: Path, name: str, *, subject="/CN=pve.lan", san="DNS:pve.lan", days=30):
    """A new key and the certificate it signed itself, in one PEM file."""
    file, key = folder / f"{name}.pem", folder / f"{name}.key"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", str(days),
         "-keyout", str(key), "-out", str(file), "-subj", subject,
         "-addext", f"subjectAltName={san}"],
        check=True, capture_output=True,
    )  # fmt: skip
    file.write_text(file.read_text() + key.read_text())
    return file


def der(file: Path) -> bytes:
    return ssl.PEM_cert_to_DER_cert(file.read_text().split("-----BEGIN PRIVATE")[0])


class TlsSite:
    """`pages`: path -> (status, headers, body), a function of the request's bytes that gives them, or
    None to hang up without an answer. A body in bytes goes as it is. `got` is all it was ever sent
    inside TLS."""

    def __init__(self, cert: Path, host="127.0.0.1"):
        self.pages, self.got, self.connections = {}, b"", 0
        self.before = lambda: None  # runs once a request is read, before the answer
        self.use(cert)
        self.sock = socket.create_server((host, 0), family=socket.getaddrinfo(host, 0)[0][0])
        self.port = self.sock.getsockname()[1]
        self.threads: list[threading.Thread] = []
        threading.Thread(target=self._accept, daemon=True).start()

    def use(self, cert: Path) -> None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert)
        self.context, self.cert = context, cert

    def shows(self) -> bytes:
        return der(self.cert)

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
        raw.settimeout(5)
        try:
            with self.context.wrap_socket(raw, server_side=True) as conn:
                self._answer(conn)
        except OSError:
            pass  # it hung up, as mi does on a certificate it doesn't take

    def _answer(self, conn):
        seen = b""
        while b"\r\n\r\n" not in seen or len(seen.split(b"\r\n\r\n", 1)[1]) < _length(seen):
            chunk = conn.recv(65536)
            if not chunk:
                return
            self.got += chunk
            seen += chunk
        self.before()
        path = seen.split(b" ")[1].decode().split("?")[0]
        page = self.pages.get(path, (200, {}, {"path": path}))
        page = page(seen) if callable(page) else page
        if page is None:
            return
        status, headers, body = page
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        lines = [f"HTTP/1.1 {status} OK", "Content-Type: application/json", "Connection: close",
                 f"Content-Length: {len(data)}", *(f"{k}: {v}" for k, v in headers.items())]  # fmt: skip
        conn.sendall("\r\n".join(lines).encode() + b"\r\n\r\n" + data)

    def received(self) -> bytes:
        """All it was sent, once every connection has ended: nothing can still be on its way."""
        for thread in list(self.threads):
            thread.join(10)
            assert not thread.is_alive()
        return self.got

    def close(self):
        self.sock.close()


def _length(seen: bytes) -> int:
    for line in seen.split(b"\r\n\r\n", 1)[0].lower().split(b"\r\n"):
        if line.startswith(b"content-length:"):
            return int(line.split(b":")[1])
    return 0
