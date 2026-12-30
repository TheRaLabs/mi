"""A web server for tests that answers each path as it is told, on two hosts and one port."""

import http.server
import json
import threading
from types import SimpleNamespace

from fakes.model import ScriptedRuntime, act
from mi_bot.config import parse
from mi_bot.secrets.base import SecretValue
from mi_bot.service import Service

HOSTS = ["api.mock.test", "other.test"]
VALUE = "tok-a-key-that-works-0001"


class Site:
    """`pages`: path -> (status, headers, body), or a function of the request that gives them; a
    path that isn't there answers {}. Every request is in `seen`, whoever asked."""

    def __init__(self):
        self.pages, self.seen = {}, []
        self.before = lambda: None  # runs when a request arrives
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _any(self):
                outer.before()
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                outer.seen.append(SimpleNamespace(
                    method=self.command, host=self.headers["Host"].split(":")[0], path=self.path,
                    headers={k.lower(): v for k, v in self.headers.items()}, body=body))  # fmt: skip
                page = outer.pages.get(self.path.split("?")[0], (200, {}, {}))
                status, headers, text = page(outer.seen[-1]) if callable(page) else page
                kind = "application/json" if isinstance(text, dict | list) else "text/html"
                text = json.dumps(text) if isinstance(text, dict | list) else text
                data = text if isinstance(text, bytes) else text.encode()
                self.send_response(status)
                for k, v in {
                    "Content-Type": kind,
                    "Content-Length": str(len(data)),
                    **headers,
                }.items():
                    self.send_header(k, v)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)

            do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = _any

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = self.httpd.server_address[1]
        self.base, self.other = (f"http://{h}:{port}" for h in HOSTS)
        threading.Thread(target=self.httpd.serve_forever, args=(0.01,), daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def did(self):
        return [f"{r.method} {r.path}" for r in self.seen]


class Store:
    """The same value for every reference."""

    def fetch(self, ref):
        return SecretValue(VALUE)


def service(steps=(), *, security=None, confirm=lambda *a: True, stores=None, **secrets):
    """mi on that server, over plain http, with a scripted local model."""
    tools = {"insecure_http_hosts": HOSTS, "allow_private_hosts": HOSTS}
    secrets = {n: {"ref": f"keychain://mi/{n}", **s} for n, s in secrets.items()}
    cfg = parse({"security": security or {}, "tools": tools, "secrets": secrets})
    runtime = ScriptedRuntime([*steps, act("finish", summary="done")])
    return Service(cfg, runtime=runtime, stores=stores or {"keychain": Store()}, confirm=confirm,
                   resolver=lambda host, port: ["127.0.0.1"])  # fmt: skip
