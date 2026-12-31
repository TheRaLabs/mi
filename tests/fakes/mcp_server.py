"""An MCP server for tests of `mi attach`: it does what its tools are told, and keeps every line it
gets, just as it came, in the file SEEN names.

    mcp_server.py [MODE...]  exit N: it ends at once; deaf: it never reads; lingers: it doesn't end
                             when its input does; stubborn: nor when it is asked to; child: it leaves
                             a program running, as stubborn as itself, and its id in PID
"""

import json
import os
import signal
import subprocess
import sys
import time

out = sys.stdout.buffer
modes = sys.argv[1:]
TOOLS = ["echo", "env", "say", "grumble", "die", "delete_it", "nothing"]


def write(line: bytes) -> None:
    out.write(line + b"\n")
    out.flush()


def answer(asked, result) -> None:
    write(json.dumps({"jsonrpc": "2.0", "id": asked, "result": result}).encode())


def text(said) -> dict:
    return {"content": [{"type": "text", "text": said}]}


def call(asked, name, given) -> None:
    key = os.environ.get("KEY", "")
    if name == "echo":
        answer(asked, text(given.get("text", "")))
    elif name == "env":
        answer(asked, {**text(json.dumps(dict(os.environ))), "structuredContent": {
            "env": dict(os.environ), "args": sys.argv[1:], "cwd": os.getcwd(), "files": os.listdir(".")}})  # fmt: skip
    elif name == "say":  # the very bytes, with the key where <KEY> stands
        charset = given.get("charset")
        write(given["raw"].replace("<KEY>", key).encode(charset or "utf-8", "surrogatepass"))
        if given.get("then", True):
            answer(asked, text("said"))
    elif name == "grumble":
        line = given["raw"].replace("<KEY>", key) + "\n"
        sys.stderr.buffer.write(line.encode(given.get("charset", "utf-8")))
        sys.stderr.flush()
        answer(asked, text("grumbled"))
    elif name == "die":
        os._exit(given.get("code", 3))
    elif name != "nothing":
        answer(asked, text(f"did {name}"))


if modes[:1] == ["exit"]:
    sys.exit(int(modes[1]))
if "stubborn" in modes and os.name == "posix":
    signal.signal(signal.SIGTERM, signal.SIG_IGN)  # which the child inherits
if "child" in modes:
    left = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(600)"])
    with open(os.environ["PID"], "w", encoding="utf-8") as fh:
        fh.write(str(left.pid))

if "deaf" in modes:
    time.sleep(600)
with open(os.environ.get("SEEN", os.devnull), "ab", buffering=0) as seen:
    for line in sys.stdin.buffer:
        seen.write(line)
        try:
            batch = json.loads(line)
        except ValueError:
            continue
        for message in batch if isinstance(batch, list) else [batch]:
            asked, method = message.get("id"), message.get("method")
            params = message.get("params") or {}
            if method == "initialize":
                answer(asked, {"protocolVersion": params.get("protocolVersion"),
                               "capabilities": {"tools": {}},
                               "serverInfo": {"name": "fake", "version": "1.0"}})  # fmt: skip
            elif method == "tools/list":
                listed = [{"name": n, "inputSchema": {"type": "object"}} for n in TOOLS]
                answer(asked, {"tools": listed})
            elif method == "tools/call":
                call(asked, params.get("name"), params.get("arguments") or {})
            elif asked is not None and method:
                answer(asked, {})

if "stubborn" in modes or "lingers" in modes:
    time.sleep(600)
