"""One HTTP exchange over a connection pinned to an already-checked IP.

Built on http.client rather than urllib on purpose: urllib follows redirects by itself
(forwarding headers to wherever the redirect points) and honours HTTP(S)_PROXY from the
environment, which would hand secret-bearing requests to a proxy. Here there are no
redirects and no proxies; the caller decides every hop.
"""

from __future__ import annotations

import functools
import hashlib
import hmac
import http.client
import io
import select
import selectors
import socket
import ssl
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any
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


LOOK = 0.25  # seconds between two looks at whether an exchange was ended


def hung_up(stream: Any) -> bool | None:
    """Whether the other end of a pipe or a connection is closed, also where something is left to read. None:
    Windows can't say."""
    if not hasattr(select, "poll"):
        return None
    # on Linux a socket says so in another way, if only the other end of it is closed
    half = getattr(select, "POLLRDHUP", 0)
    poll = select.poll()
    poll.register(stream, select.POLLIN | half)  # with no event to look for, macOS tells nothing
    return any(what & (select.POLLHUP | select.POLLERR | half) for _, what in poll.poll(0))


def pipe_ended(stream: Any) -> bool:
    """`hung_up` for a pipe, on Windows too. There it can't be seen while something is left to read."""
    if (gone := hung_up(stream)) is not None:
        return gone
    import ctypes
    import msvcrt

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    try:
        handle = ctypes.c_void_p(msvcrt.get_osfhandle(stream.fileno()))
    except (OSError, ValueError):
        return True  # it is closed on this side
    there = kernel.PeekNamedPipe(handle, None, 0, None, None, None)
    return not there and ctypes.get_last_error() == 109  # ERROR_BROKEN_PIPE


class WasCut(OSError):
    """Another thread ended the exchange (`Cut`)."""


class Cut:
    """Lets another thread end one exchange, whatever that is waiting for.

    On POSIX the shutdown wakes whatever read is blocked, from the TLS handshake to the last
    byte. On Windows it does not wake a read whose peer is idle (data arriving later resets
    the connection), so the response is also read through _Reads.
    It works on its own dup() of the socket, so it never touches an fd number that
    http.client has closed and the process has since reused.
    """

    def __init__(self) -> None:
        self.fired = False
        self._sock: socket.socket | None = None
        self._lock = threading.Lock()

    def watch(self, sock: socket.socket) -> None:
        with self._lock:
            self._sock = sock.dup()
            if self.fired:  # it was cut while connecting
                self._shutdown()

    def cut(self) -> None:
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
        with self._lock:
            if self._sock is not None:
                self._sock.close()
                self._sock = None


class _Watchdog(Cut):
    """Shuts the connection down at the wall-clock deadline.

    A socket timeout only measures inactivity: a server sending a byte just inside each
    timeout would keep a read (and the task's lock and fetched secrets) going for hours.
    `also`: what else can cut this connection. `cancel`: once it is set, that does.
    """

    def __init__(
        self, deadline: float, also: Cut | None = None, cancel: threading.Event | None = None
    ):
        super().__init__()
        self._also, self._cancel = also, cancel
        self._done = threading.Event()
        threading.Thread(target=self._wait, args=(deadline,), daemon=True).start()

    def _wait(self, deadline: float) -> None:
        most = threading.TIMEOUT_MAX if self._cancel is None else LOOK
        while (left := deadline - time.monotonic()) > 0:
            if self._done.wait(min(left, most)):
                return
            if self._cancel is not None and self._cancel.is_set():
                self._also.cut()
                return
        self.cut()

    def watch(self, sock: socket.socket) -> None:
        super().watch(sock)
        if self._also is not None:
            self._also.watch(sock)

    def close(self) -> None:
        self._done.set()
        super().close()


class _Reads(io.RawIOBase):
    """The response's reads. None waits longer than `timeout`, or than what is left before the deadline,
    and a cut ends each, also where a shutdown wakes no read (Windows): mi looks up now and then."""

    def __init__(
        self, sock: socket.socket, deadline: float | None, timeout: float, cut: Cut | None
    ):
        self._sock, self._deadline, self._timeout, self._cut = sock, deadline, timeout, cut
        self._io = sock.makefile("rb", buffering=0)  # holds the fd open, as http.client's does
        self._ready = selectors.DefaultSelector()
        self._ready.register(sock, selectors.EVENT_READ)

    def readable(self) -> bool:
        return True

    def readinto(self, buf) -> int | None:
        ends = time.monotonic() + self._timeout
        if self._deadline is not None:
            ends = min(ends, self._deadline)
        self._sock.settimeout(0)
        while True:
            if self._cut is not None and self._cut.fired:
                raise WasCut("the exchange was ended")
            try:
                return self._sock.recv_into(buf)
            except (BlockingIOError, ssl.SSLWantReadError, ssl.SSLWantWriteError):
                left = ends - time.monotonic()  # nothing whole is here yet
            if left <= 0:
                raise TimeoutError("no more of the response came in time")
            self._ready.select(min(left, LOOK))

    def close(self) -> None:
        if not self.closed:
            self._ready.close()
            self._io.close()
        super().close()


MAX_INTERIM = 20  # answers before the answer (100 Continue, 103 Early Hints) that mi reads past


class _Response(http.client.HTTPResponse):
    """Python skips 100 only, and takes 102 or 103 for the answer: a change that failed looks done."""

    def _read_status(self):
        for _ in range(MAX_INTERIM + 1):
            version, status, reason = super()._read_status()
            if status == 101 or not 100 <= status < 200:  # 101 is the last: what follows isn't HTTP
                return version, status, reason
            http.client.parse_headers(self.fp)
        raise http.client.HTTPException("too many interim answers")


class _DeadlineResponse(_Response):
    def __init__(
        self, sock, *args, deadline: float | None, timeout: float, cut: Cut | None, **kwargs
    ):
        super().__init__(sock, *args, **kwargs)
        self.fp.close()
        self.fp = io.BufferedReader(_Reads(sock, deadline, timeout, cut))


def _connected(addresses: Sequence[str], port: int, timeout: float) -> socket.socket:
    """A connection to the first of these addresses that takes one, with `timeout` for all of them. Only this is
    tried more than once: nothing is sent before it is done, so no request can arrive twice."""
    until, failed = time.monotonic() + timeout, ConnectionRefusedError("no address")
    for n, address in enumerate(addresses):
        share = (until - time.monotonic()) / (len(addresses) - n)
        try:
            sock = socket.create_connection((address, port), max(0.1, share))
        except OSError as exc:
            failed = exc
            continue
        sock.settimeout(timeout)
        return sock
    raise failed


class _PinnedHTTP(http.client.HTTPConnection):
    def __init__(
        self, host: str, port: int, addresses: Sequence[str], timeout: float, watchdog=None
    ):
        super().__init__(host, port, timeout=timeout)
        self._addresses, self._watchdog = addresses, watchdog

    def connect(self):
        self.sock = _connected(self._addresses, self.port, self.timeout)
        if self._watchdog:
            self._watchdog.watch(self.sock)


class CertUntrusted(ssl.SSLCertVerificationError):
    """The server's certificate isn't one mi accepts; the argument says why. Only connecting
    raises it, so the server was sent nothing."""


class CertChanged(CertUntrusted):
    """It isn't the one pinned for this server. `shown` is the one it showed, in DER."""

    shown = b""


def fingerprint(der: bytes) -> str:
    """A certificate as [tools.certs] names it."""
    return "sha256:" + hashlib.sha256(der).hexdigest()


def _pinned_tls(raw: socket.socket, host: str, pin: str) -> ssl.SSLSocket:
    """The connection, if the server shows exactly the pinned certificate; else CertChanged.

    Whoever ends the handshake holds the key of the certificate it showed, whoever signed
    that, so its fingerprint is all there is to check. This is the only place that doesn't ask
    Python to verify a certificate, and nothing gets a connection from it without the check."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    sock = context.wrap_socket(raw, server_hostname=host)
    shown = sock.getpeercert(binary_form=True)
    if not hmac.compare_digest(fingerprint(shown), pin):
        sock.close()
        changed = CertChanged("it isn't the pinned one")
        changed.shown = shown
        raise changed
    return sock


def secured(
    raw: socket.socket, host: str, pin: str | None = None, context: ssl.SSLContext | None = None
) -> ssl.SSLSocket:
    """The connection inside TLS, once the server has shown a certificate mi takes: the pinned one,
    in place of the usual check whatever context there is, or one that `context` verifies."""
    if pin is not None:
        return _pinned_tls(raw, host, pin)
    # SNI and certificate verification use the hostname, not the pinned IP.
    try:
        return (context or default_context()).wrap_socket(raw, server_hostname=host)
    except ssl.SSLCertVerificationError as exc:
        raise CertUntrusted(exc.verify_message) from None


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, addresses: Sequence[str], timeout: float, context: ssl.SSLContext,
                 watchdog=None, pin: str | None = None):  # fmt: skip
        super().__init__(host, port, timeout=timeout, context=context)
        self._addresses, self._watchdog, self._pin = addresses, watchdog, pin

    def connect(self):
        raw = _connected(self._addresses, self.port, self.timeout)
        if self._watchdog:
            self._watchdog.watch(raw)  # same fd after wrapping: covers the handshake too
        self.sock = secured(raw, self.host, self._pin, self._context)


_default_ctx: ssl.SSLContext | None = None


def default_context() -> ssl.SSLContext:
    global _default_ctx
    if _default_ctx is None:
        _default_ctx = ssl.create_default_context()
    return _default_ctx


def shown_certificate(
    host: str,
    port: int,
    ip: str,
    timeout: float,
    before: Callable[[socket.socket], None] = lambda raw: None,
) -> bytes:
    """The certificate a server shows, in DER, for a person to judge. It is asked with a pin
    that nothing matches, so mi hangs up after the handshake and has sent no request. `before`:
    what a server that isn't a web server has to be told first, to start TLS."""
    watchdog = _Watchdog(time.monotonic() + timeout)
    try:
        with socket.create_connection((ip, port), timeout) as raw:
            watchdog.watch(raw)
            before(raw)
            _pinned_tls(raw, host, pin="")
    except CertChanged as exc:
        return exc.shown
    finally:
        watchdog.close()
    raise AssertionError("a certificate matched an empty pin")


def unread(_piece: bytes) -> bool:
    """For a `Stream` that wants no body: it isn't even waited for."""
    return True


# Told the head of an answer. What it returns gets each piece of the body as it arrives, and may
# say, with True, that this was all of it. None: the body is read whole, as any other
Stream = Callable[[HttpResult], Callable[[bytes], bool | None] | None]


def exchange(
    method: str,
    url: str,
    ip: str | Sequence[str],
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    *,
    timeout: float = 20.0,
    max_bytes: int = 1024 * 1024,
    deadline: float | None = None,
    context: ssl.SSLContext | None = None,
    answered: Callable[[int], None] | None = None,
    pin: str | None = None,
    leaving: Callable[[], None] | None = None,
    stream: Stream | None = None,
    silence: float | None = None,
    cut: Cut | None = None,
    cancel: threading.Event | None = None,
) -> HttpResult:
    """One request, to the server at `ip`: an address that was checked, or several to try in turn until one takes
    the connection. `answered` is told the status as soon as it is here: the body may never come.
    `leaving` is called once the server is there, before it gets a byte of the request, and may raise.
    With `pin`, https goes only to a server that shows that certificate, and `context` isn't used.

    For an answer that is read as it comes, however long that takes: `stream`, which has the limit on
    its size too, and `silence`, how many seconds may pass without a byte once connected (else
    `timeout`). `cut`: with it, another thread can end this, which then raises WasCut. So does `cancel`, once it
    is set: it needs a `deadline`."""
    parts = urlsplit(url)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    addresses = [ip] if isinstance(ip, str) else ip
    watchdog, waits = None, silence or timeout
    if deadline is not None:
        if deadline <= time.monotonic():
            raise TimeoutError("task deadline reached before the HTTP exchange")
        timeout = max(0.1, min(timeout, deadline - time.monotonic()))
        waits = max(0.1, min(waits, deadline - time.monotonic()))
        cut = cut or (Cut() if cancel is not None else None)
        watchdog = _Watchdog(deadline, cut, cancel)
    if parts.scheme == "https":
        conn: http.client.HTTPConnection = _PinnedHTTPS(
            parts.hostname or "",
            port,
            addresses,
            timeout,
            context or default_context(),
            watchdog or cut,
            pin,
        )
    else:
        conn = _PinnedHTTP(parts.hostname or "", port, addresses, timeout, watchdog or cut)
    if deadline is not None or cut is not None:
        conn.response_class = functools.partial(
            _DeadlineResponse, deadline=deadline, timeout=waits, cut=cut
        )
    else:
        conn.response_class = _Response
    target = parts.path or "/"
    if parts.query:
        target += "?" + parts.query
    send_headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity"}
    if any(name.lower() == "user-agent" for name in headers or {}):
        del send_headers["User-Agent"]  # else there are two, in two spellings
    send_headers.update(headers or {})
    try:
        if leaving is not None or silence is not None:
            conn.connect()
            conn.sock.settimeout(waits)
        if leaving is not None:
            leaving()
        conn.request(method, target, body=body, headers=send_headers)
        resp = conn.getresponse()
        if answered is not None:
            answered(resp.status)
        head = HttpResult(resp.status, resp.reason, resp.getheaders(), b"", url=url)
        take = stream(head) if stream is not None else None
        chunks, total, truncated = [], 0, False
        while take not in (None, unread):
            if deadline is not None and time.monotonic() > deadline:
                raise TimeoutError("task deadline reached while reading the response")
            chunk = resp.read1(65536)
            if not chunk:
                truncated = bool(resp.length)
                break
            if take(chunk):
                break
        while take is None:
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
        if take is None:
            # fewer bytes than the site said, and a clean end: Python takes that for the whole
            truncated = truncated or bool(resp.length)
        data = b"".join(chunks)[:max_bytes]
    except (OSError, http.client.HTTPException) as exc:
        if cut is not None and cut.fired:
            raise WasCut("the exchange was ended") from exc
        if watchdog is not None and watchdog.fired:
            raise TimeoutError("task deadline reached during the HTTP exchange") from exc
        raise
    finally:
        for guard in filter(None, (watchdog, cut)):
            guard.close()
        conn.close()
    if cut is not None and cut.fired:  # a cut can also look like a clean end
        raise WasCut("the exchange was ended")
    if watchdog is not None and watchdog.fired:
        raise TimeoutError("task deadline reached during the HTTP exchange")
    return HttpResult(resp.status, resp.reason, resp.getheaders(), data, truncated, url)
