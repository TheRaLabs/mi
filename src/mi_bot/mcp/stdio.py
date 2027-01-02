"""MCP over stdio: newline-delimited JSON-RPC on stdin/stdout.

Requests run on worker threads, so a long run_task does not block ping or
notifications/cancelled. stdout carries only MCP messages; everything else goes to
stderr or the event log.
"""

from __future__ import annotations

import json
import threading
from typing import BinaryIO

from mi_bot import saving
from mi_bot.mcp.protocol import PARSE_ERROR, Dispatcher, Session, _error


def serve(service, stdin: BinaryIO, stdout: BinaryIO) -> None:
    dispatcher = Dispatcher(service)
    session = Session()
    write_lock = threading.Lock()
    saving.tidy(service.paths)
    workers: list[threading.Thread] = []

    def write(obj) -> None:
        if obj is None:
            return
        if isinstance(obj, dict):
            obj.pop("_http_status", None)
        # "replace": a site's JSON can hold half a letter, which has no bytes, and an answer that
        # can't be written would leave the caller waiting for good
        text = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
        data = text.encode("utf-8", "replace") + b"\n"
        with write_lock:
            stdout.write(data)
            stdout.flush()

    def handle(msg) -> None:
        if isinstance(msg, list):  # JSON-RPC batch (legacy 2025-03-26 only)
            replies = [r for r in (dispatcher.handle(m, session) for m in msg) if r is not None]
            for r in replies:
                r.pop("_http_status", None)
            if replies:
                write(replies)
            return
        write(dispatcher.handle(msg, session, transport="stdio"))
        # a tool that was hidden can be of use by now. Behind an answer, since mi learns of a new config at a call
        if (
            isinstance(msg, dict)
            and msg.get("method") == "tools/call"
            and dispatcher.tools_changed(session)
        ):
            write({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})

    try:
        for line in stdin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                write(_error(None, PARSE_ERROR, "parse error"))
                continue
            method = msg.get("method") if isinstance(msg, dict) else None
            if isinstance(method, str) and method.startswith(("notifications/", "initialize")):
                handle(msg)  # cheap; keep ordering: a call right behind the handshake has its name
                continue
            worker = threading.Thread(target=handle, args=(msg,), daemon=True)
            worker.start()
            workers.append(worker)
            workers[:] = [w for w in workers if w.is_alive()]
    except (SystemExit, KeyboardInterrupt):
        service.close()  # terminated: free the model's RAM now, don't wait for tasks
        raise
    for worker in workers:
        worker.join(timeout=service.config.limits.task_seconds + 5)
    service.close()
