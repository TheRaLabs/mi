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
"""

from __future__ import annotations

import http.server
import json
import threading
from typing import Any

from mi_bot import auth, who
from mi_bot.mcp.protocol import PARSE_ERROR, Dispatcher, Session, _error

MAX_BODY = 1024 * 1024


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False


def make_server(
    service, token: str, port: int, host: str = "127.0.0.1"
) -> http.server.ThreadingHTTPServer:
    if host not in ("127.0.0.1", "localhost"):
        raise ValueError("mi only listens on loopback")
    host = "127.0.0.1"  # always the IPv4 loopback address, whatever the spelling
    dispatcher = Dispatcher(service)
    sessions: dict[str, Session] = {}
    sessions_lock = threading.Lock()

    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "mi"
        sys_version = ""
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def _send(self, code: int, obj: Any | None = None, session_id: str = "") -> None:
            body = b"" if obj is None else json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            if obj is not None:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if session_id:
                self.send_header("Mcp-Session-Id", session_id)
            self.end_headers()
            self.wfile.write(body)

        def _allowed(self) -> bool:
            port = self.server.server_address[1]
            names = {f"127.0.0.1:{port}", f"localhost:{port}"}
            if (self.headers.get("Host") or "") not in names:
                self._send(403, {"error": "bad host"})
                return False
            origin = self.headers.get("Origin")
            if origin is not None and origin not in {f"http://{n}" for n in names}:
                self._send(403, {"error": "bad origin"})
                return False
            if not auth.check(self.headers.get("Authorization"), token):
                service.log.event("auth_fail", status="denied")
                self._send(401, {"error": "missing or wrong bearer token"})
                return False
            return True

        def _body(self) -> Any:
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                raise ValueError("body too large")
            raw = self.rfile.read(length) if length else b""
            return json.loads(raw) if raw else None

        def do_GET(self):
            if not self._allowed():
                return
            if self.path == "/v1/health":
                return self._send(200, service.health())
            if self.path == "/v1/secrets":
                return self._send(200, service.list_secrets())
            if self.path == "/mcp":
                return self._send(405, {"error": "this server has no GET stream; POST JSON-RPC"})
            return self._send(404, {"error": "not found"})

        def do_DELETE(self):
            if self._allowed():
                self._send(405, {"error": "no sessions to delete"})

        def do_POST(self):
            if not self._allowed():
                return
            try:
                body = self._body()
            except ValueError:
                if self.path == "/mcp":
                    return self._send(400, _error(None, PARSE_ERROR, "parse error"))
                return self._send(400, {"error": "invalid JSON body"})
            if self.path == "/v1/tasks":
                return self._send(200, service.run_task(body))
            if self.path == "/v1/command":
                return self._send(200, service.call_command(body))
            if self.path != "/mcp":
                return self._send(404, {"error": "not found"})
            client = self.headers.get("Authorization", "")
            with sessions_lock:
                session = sessions.setdefault(client, Session())
            headers = {k.lower(): v for k, v in self.headers.items()}
            reply = dispatcher.handle(body, session, transport="http", headers=headers)
            if reply is None:
                return self._send(202)
            status = reply.pop("_http_status", 200)
            new = ""
            if "result" in reply and body["method"] == "initialize":
                new = who.new_session((body.get("params") or {}).get("clientInfo"))
            return self._send(status, reply, new)

    return _Server((host, port), Handler)
