"""One HTTP exchange over a connection pinned to an already-checked IP.

Built on http.client rather than urllib on purpose: urllib follows redirects by itself
(forwarding headers to wherever the redirect points) and honours HTTP(S)_PROXY from the
environment, which would hand secret-bearing requests to a proxy. Here there are no
redirects and no proxies; the caller decides every hop.
"""

from __future__ import annotations

import http.client
import socket
import ssl
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from mi_bot import PROJECT_URL, __version__

USER_AGENT = f"mi/{__version__} (+{PROJECT_URL})"


@dataclass
class HttpResult:
    status: int
    reason: str
    headers: list[tuple[str, str]]
    body: bytes
    truncated: bool = False
    url: str = ""
    redirects: list[str] = field(default_factory=list)
    sent_cookies: bool = False

    def header(self, name: str) -> str | None:
        for key, value in self.headers:
            if key.lower() == name.lower():
                return value
        return None


class _PinnedHTTP(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, ip: str, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self._ip = ip

    def connect(self):
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, ip: str, timeout: float, context: ssl.SSLContext):
        super().__init__(host, port, timeout=timeout, context=context)
        self._ip = ip

    def connect(self):
        raw = socket.create_connection((self._ip, self.port), self.timeout)
        # SNI and certificate verification use the hostname, not the pinned IP.
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


_default_ctx: ssl.SSLContext | None = None


def default_context() -> ssl.SSLContext:
    global _default_ctx
    if _default_ctx is None:
        _default_ctx = ssl.create_default_context()
    return _default_ctx


def exchange(
    method: str,
    url: str,
    ip: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    *,
    timeout: float = 20.0,
    max_bytes: int = 1024 * 1024,
    deadline: float | None = None,
    context: ssl.SSLContext | None = None,
) -> HttpResult:
    parts = urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    if deadline is not None:
        timeout = max(0.1, min(timeout, deadline - time.monotonic()))
    if parts.scheme == "https":
        conn: http.client.HTTPConnection = _PinnedHTTPS(
            parts.hostname or "", port, ip, timeout, context or default_context()
        )
    else:
        conn = _PinnedHTTP(parts.hostname or "", port, ip, timeout)
    target = parts.path or "/"
    if parts.query:
        target += "?" + parts.query
    send_headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity"}
    send_headers.update(headers or {})
    try:
        conn.request(method, target, body=body, headers=send_headers)
        resp = conn.getresponse()
        chunks, total, truncated = [], 0, False
        while True:
            if deadline is not None and time.monotonic() > deadline:
                raise TimeoutError("task deadline reached while reading the response")
            chunk = resp.read(min(65536, max_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                truncated = True
                break
        data = b"".join(chunks)[:max_bytes]
        return HttpResult(resp.status, resp.reason, resp.getheaders(), data, truncated, url)
    finally:
        conn.close()
