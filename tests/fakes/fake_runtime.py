"""Impersonates llama-server (`-m <config.json> --host <sock|ip> [--port N]`) or `ollama serve`.

llama-server mode is configured through the -m "model" path, a JSON file, because mi
scrubs the environment it starts llama-server with:
    {"responses": [...], "startup_delay": 0, "exit_code": null}
It records its argv and environment *names* to <socket dir>/record.json (the only place
the macOS sandbox lets it write).

ollama mode is configured through $OLLAMA_MODELS/fake.json:
    {"remote": false, "responses": [...]}
"""

import http.server
import json
import os
import socketserver
import sys
import time


def make_handler(cfg, api_key, mode):
    state = {"i": 0}

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def address_string(self):
            return "local"

        def reply(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def authed(self):
            if not api_key:
                return True
            return self.headers.get("Authorization") == f"Bearer {api_key}"

        def body(self):
            n = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(n) or b"{}")

        def do_GET(self):
            if self.path == "/health":
                return self.reply(200, {"status": "ok"})
            if self.path == "/api/version":
                return self.reply(200, {"version": "0.0-fake"})
            return self.reply(404, {"error": "not found"})

        def do_POST(self):
            req = self.body()
            if mode == "llama" and not self.authed():
                return self.reply(401, {"error": {"message": "Invalid API Key", "code": 401}})
            if self.path == "/apply-template":
                text = "".join(f"<{m['role']}>{m['content']}" for m in req["messages"])
                return self.reply(200, {"prompt": text})
            if self.path == "/tokenize":
                return self.reply(200, {"tokens": [0] * (len(req["content"].encode()) // 3 + 1)})
            if self.path == "/api/show":
                info = {"details": {"family": "fake"}}
                if cfg.get("remote"):
                    info.update(remote_host="https://ollama.com", remote_model="x")
                return self.reply(200, info)
            if self.path == "/api/chat":
                content = sum(len(m["content"].encode()) for m in req["messages"])
                return self.reply(
                    200,
                    {
                        "prompt_eval_count": content + 10 + 4 * len(req["messages"]),
                        "message": {"content": "ok"},
                    },
                )
            if self.path == "/v1/chat/completions":
                responses = cfg.get("responses") or [
                    '{"action":"finish","summary":"done","done":true}'
                ]
                content = responses[min(state["i"], len(responses) - 1)]
                state["i"] += 1
                return self.reply(
                    200,
                    {
                        "choices": [{"message": {"role": "assistant", "content": content}}],
                        "usage": {"prompt_tokens": 50, "completion_tokens": 10},
                        "timings": {"predicted_per_second": 42.0},
                    },
                )
            return self.reply(404, {"error": "not found"})

    return Handler


if hasattr(socketserver, "UnixStreamServer"):  # absent without AF_UNIX (Windows)

    class UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True


class TCPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def main():
    argv = sys.argv[1:]
    if argv and argv[0] == "serve":
        host, _, port = os.environ["OLLAMA_HOST"].rpartition(":")
        cfg_path = os.path.join(os.environ.get("OLLAMA_MODELS", ""), "fake.json")
        cfg = json.load(open(cfg_path)) if os.path.exists(cfg_path) else {}
        with open(os.path.join(os.environ["OLLAMA_MODELS"], "record.json"), "w") as fh:
            json.dump(
                {
                    "argv": argv,
                    "env": {k: v for k, v in os.environ.items() if k.startswith("OLLAMA")},
                },
                fh,
            )
        server = TCPServer((host, int(port)), make_handler(cfg, None, "ollama"))
        server.serve_forever()
        return
    opts = {argv[i]: argv[i + 1] for i in range(len(argv) - 1) if argv[i].startswith("-")}
    cfg = json.load(open(opts["-m"]))
    host = opts["--host"]
    record_dir = os.path.dirname(host) if host.endswith(".sock") else os.getcwd()
    with open(os.path.join(record_dir, "record.json"), "w") as fh:
        json.dump(
            {
                "argv": argv,
                "pid": os.getpid(),
                "env_names": sorted(os.environ),
                "home": os.environ.get("HOME"),
                "path": os.environ.get("PATH"),
            },
            fh,
        )
    if cfg.get("record_copy"):
        # Tests read the record after the run, from a path outside the sandbox: ask mi's
        # test to copy it. (We cannot write there ourselves under containment.)
        pass
    if cfg.get("exit_code") is not None:
        sys.exit(cfg["exit_code"])
    time.sleep(cfg.get("startup_delay", 0))
    handler = make_handler(cfg, os.environ.get("LLAMA_API_KEY"), "llama")
    if host.endswith(".sock"):
        server = UnixServer(host, handler)
    else:
        server = TCPServer((host, int(opts["--port"])), handler)
    server.serve_forever()


if __name__ == "__main__":
    main()
