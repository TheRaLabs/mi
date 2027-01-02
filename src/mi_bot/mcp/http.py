"""Local HTTP server: MCP Streamable HTTP at /mcp, plus a small REST API at /v1.

    POST /mcp          JSON-RPC (both MCP eras); notifications get 202
    POST /v1/tasks     {"task", "context"?, "secrets"?, "max_steps"?} -> contract
    POST /v1/command   {"command", "args"?, "reason"?} -> contract, with no model
    GET  /v1/secrets   names and descriptions
    GET  /v1/health

Every request must come to 127.0.0.1 (the only address bound), carry a Host header naming
it, carry the bearer token, and, if it has an Origin, an Origin naming this server. That
blocks other machines, DNS rebinding, and web pages in the user's browser. No CORS headers
are ever sent.

A client's token (clients.py) gets a part of this: what `ForClient` has. A container reaches
mi by another name (`mi serve --allow-host`), and through that one only such a token works.
"""

from __future__ import annotations

import http.server
import json
import select
import socket
import threading
from collections.abc import Callable, Collection
from typing import Any

from mi_bot import auth, clients, confirm, net, saving, who
from mi_bot.mcp.protocol import PARSE_ERROR, Dispatcher, Session, _error

MAX_BODY = 1024 * 1024


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, *args) -> None:
        self.closing = threading.Event()
        super().__init__(*args)

    def server_close(self) -> None:
        self.closing.set()
        super().server_close()


class _Left:
    """Whether who sent a request no longer waits for its answer: then a question about it goes. What has been
    sent to a site goes on, as MCP asks: a connection that ends is no cancel. (On Windows it isn't seen while there
    is something on the connection that mi hasn't read.)"""

    def __init__(self, closing: threading.Event, connection: socket.socket):
        self._closing, self._connection = closing, connection

    def is_set(self) -> bool:
        if self._closing.is_set():
            return True
        try:
            if (gone := net.hung_up(self._connection)) is not None:
                return gone
            ready = select.select([self._connection], [], [], 0)[0]
            return bool(ready) and not self._connection.recv(1, socket.MSG_PEEK)
        except (OSError, ValueError):
            return True


def make_server(
    service,
    token: str | Callable[[], str],
    port: int,
    host: str = "127.0.0.1",
    allow_hosts: Collection[str] = (),
) -> http.server.ThreadingHTTPServer:
    """`token`: mi's main one, or what reads it, for a server that must notice a new one."""
    if host not in ("127.0.0.1", "localhost"):
        raise ValueError("mi only listens on loopback")
    host = "127.0.0.1"  # always the IPv4 loopback address, whatever the spelling
    saving.tidy(service.paths)
    sessions: dict[str, Session] = {}  # by client, "" for the main token
    sessions_lock = threading.Lock()

    def is_main(header: str | None) -> bool:
        try:
            return auth.check(header, token if isinstance(token, str) else token())
        except (auth.TokenError, OSError):  # gone, or open to others: `mi doctor` says which
            return False

    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "mi"
        sys_version = ""
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def _send(self, code: int, obj: Any | None = None, session_id: str = "") -> None:
            text = "" if obj is None else json.dumps(obj, ensure_ascii=False)
            body = text.encode("utf-8", "replace")  # as stdio.py does
            self.send_response(code)
            if obj is not None:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if session_id:
                self.send_header("Mcp-Session-Id", session_id)
            self.end_headers()
            self.wfile.write(body)

        def _caller(self):
            """What this request may use: all of mi, or a client's part. None: it was refused."""
            port = self.server.server_address[1]
            names = {f"127.0.0.1:{port}", f"localhost:{port}"}
            host = (self.headers.get("Host") or "").lower()
            if host not in names and host not in {f"{n}:{port}" for n in allow_hosts}:
                return self._send(403, {"error": "bad host"})
            origin = self.headers.get("Origin")  # mi serves no page, so no extra name has one
            if origin is not None and origin not in {f"http://{n}" for n in names}:
                return self._send(403, {"error": "bad origin"})
            header = self.headers.get("Authorization")
            if client := clients.holding(service.paths.clients_file, header):
                return clients.ForClient(service, client)
            if host in names and is_main(header):
                return service
            service.log.event("auth_fail", status="denied")
            needs = "" if host in names else ": this address takes a client's (`mi clients add`)"
            return self._send(401, {"error": f"missing or wrong bearer token{needs}"})

        def _body(self) -> Any:
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                raise ValueError("body too large")
            raw = self.rfile.read(length) if length else b""
            return json.loads(raw) if raw else None

        def do_GET(self):
            if (caller := self._caller()) is None:
                return
            if self.path == "/v1/health":
                return self._send(200, caller.health())
            if self.path == "/v1/secrets":
                return self._send(200, caller.list_secrets())
            if self.path == "/mcp":
                return self._send(405, {"error": "this server has no GET stream; POST JSON-RPC"})
            return self._send(404, {"error": "not found"})

        def do_DELETE(self):
            if self._caller() is not None:
                self._send(405, {"error": "no sessions to delete"})

        def do_POST(self):
            if (caller := self._caller()) is None:
                return
            try:
                body = self._body()
            except ValueError:
                if self.path == "/mcp":
                    return self._send(400, _error(None, PARSE_ERROR, "parse error"))
                return self._send(400, {"error": "invalid JSON body"})
            cancel = threading.Event()
            left = _Left(self.server.closing, self.connection)
            asking = confirm.gone.set(confirm.Waiting(cancel, left))
            try:
                self._do(caller, body, cancel)
            finally:  # the next request on this connection has its own
                confirm.gone.reset(asking)

        def _do(self, caller, body: Any, cancel: threading.Event) -> None:
            if self.path == "/v1/tasks":
                return self._send(200, caller.run_task(body, cancel))
            if self.path == "/v1/command" and caller.offers("call_command"):
                return self._send(200, caller.call_command(body, cancel))
            if self.path != "/mcp":
                return self._send(404, {"error": "not found"})
            with sessions_lock:  # one client can't cancel what another asked for
                session = sessions.setdefault(caller.config.client, Session())
            headers = {k.lower(): v for k, v in self.headers.items()}
            reply = Dispatcher(caller).handle(body, session, transport="http", headers=headers)
            if reply is None:
                return self._send(202)
            status = reply.pop("_http_status", 200)
            new = ""
            if "result" in reply and body["method"] == "initialize":
                new = who.new_session((body.get("params") or {}).get("clientInfo"))
            return self._send(status, reply, new)

    return _Server((host, port), Handler)
