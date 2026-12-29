"""One HTTP exchange over a connection pinned to an already-checked IP.

Built on http.client rather than urllib on purpose: urllib follows redirects by itself
(forwarding headers to wherever the redirect points) and honours HTTP(S)_PROXY from the
environment, which would hand secret-bearing requests to a proxy. Here there are no
redirects and no proxies; the caller decides every hop.
"""

from __future__ import annotations

import functools
import http.client
import io
import socket
import ssl
import threading
import time
from collections.abc import Callable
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


class _Watchdog:
    """Shuts the connection down at the wall-clock deadline.

    A socket timeout only measures inactivity: a server sending a byte just inside each
    timeout would keep a read (and the task's lock and fetched secrets) going for hours.
    On POSIX the shutdown wakes whatever read is blocked, from the TLS handshake to the last
    byte. On Windows it does not wake a read whose peer is idle (data arriving later resets
    the connection), so the response is also read through _DeadlineReads.
    It works on its own dup() of the socket, so it never touches an fd number that
    http.client has closed and the process has since reused.
    """

    def __init__(self, deadline: float):
        self.fired = False
        self._sock: socket.socket | None = None
        self._lock = threading.Lock()
        self._timer = threading.Timer(max(0.0, deadline - time.monotonic()), self._cut)
        self._timer.daemon = True
        self._timer.start()

    def watch(self, sock: socket.socket) -> None:
        with self._lock:
            self._sock = sock.dup()
            if self.fired:  # the deadline passed while connecting: cut it now
                self._shutdown()

    def _cut(self) -> None:
        with self._lock:
            self.fired = True
            if self._sock is not None:
                self._shutdown()

    def _shutdown(self) -> None:
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def close(self) -> None:
        self._timer.cancel()
        with self._lock:
            if self._sock is not None:
                self._sock.close()


class _DeadlineReads(io.RawIOBase):
    """The response's reads, each waiting no longer than the time left before the deadline."""

    def __init__(self, sock: socket.socket, deadline: float, timeout: float):
        self._sock, self._deadline, self._timeout = sock, deadline, timeout
        self._io = sock.makefile("rb", buffering=0)  # holds the fd open, as http.client's does

    def readable(self) -> bool:
        return True

    def readinto(self, buf) -> int | None:
        left = self._deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("task deadline reached while reading the response")
        self._sock.settimeout(min(self._timeout, left))
        return self._io.readinto(buf)

    def close(self) -> None:
        if not self.closed:
            self._io.close()
        super().close()


class _DeadlineResponse(http.client.HTTPResponse):
    def __init__(self, sock, *args, deadline: float, timeout: float, **kwargs):
        super().__init__(sock, *args, **kwargs)
        self.fp.close()
        self.fp = io.BufferedReader(_DeadlineReads(sock, deadline, timeout))


class _PinnedHTTP(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, ip: str, timeout: float, watchdog=None):
        super().__init__(host, port, timeout=timeout)
        self._ip, self._watchdog = ip, watchdog

    def connect(self):
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)
        if self._watchdog:
            self._watchdog.watch(self.sock)


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, ip: str, timeout: float, context: ssl.SSLContext,
                 watchdog=None):  # fmt: skip
        super().__init__(host, port, timeout=timeout, context=context)
        self._ip, self._watchdog = ip, watchdog

    def connect(self):
        raw = socket.create_connection((self._ip, self.port), self.timeout)
        if self._watchdog:
            self._watchdog.watch(raw)  # same fd after wrapping: covers the handshake too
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
    answered: Callable[[int], None] | None = None,
) -> HttpResult:
    """One request. `answered` is told the status as soon as it is here: the body may never come."""
    parts = urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    watchdog = None
    if deadline is not None:
        if deadline <= time.monotonic():
            raise TimeoutError("task deadline reached before the HTTP exchange")
        timeout = max(0.1, min(timeout, deadline - time.monotonic()))
        watchdog = _Watchdog(deadline)
    if parts.scheme == "https":
        conn: http.client.HTTPConnection = _PinnedHTTPS(
            parts.hostname or "", port, ip, timeout, context or default_context(), watchdog
        )
    else:
        conn = _PinnedHTTP(parts.hostname or "", port, ip, timeout, watchdog)
    if deadline is not None:
        conn.response_class = functools.partial(
            _DeadlineResponse, deadline=deadline, timeout=timeout
        )
    target = parts.path or "/"
    if parts.query:
        target += "?" + parts.query
    send_headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity"}
    send_headers.update(headers or {})
    try:
        conn.request(method, target, body=body, headers=send_headers)
        resp = conn.getresponse()
        if answered is not None:
            answered(resp.status)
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
        # fewer bytes than the site said, and a clean end: Python takes that for the whole
        truncated = truncated or bool(resp.length)
        data = b"".join(chunks)[:max_bytes]
    except (OSError, http.client.HTTPException) as exc:
        if watchdog is not None and watchdog.fired:
            raise TimeoutError("task deadline reached during the HTTP exchange") from exc
        raise
    finally:
        if watchdog is not None:
            watchdog.close()
        conn.close()
    if watchdog is not None and watchdog.fired:  # a cut can also look like a clean end
        raise TimeoutError("task deadline reached during the HTTP exchange")
    return HttpResult(resp.status, resp.reason, resp.getheaders(), data, truncated, url)
