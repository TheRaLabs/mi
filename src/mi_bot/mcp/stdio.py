"""MCP over stdio: newline-delimited JSON-RPC on stdin/stdout.

Requests run on worker threads, so a long run_task does not block ping or
notifications/cancelled. stdout carries only MCP messages; everything else goes to
stderr or the event log.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from typing import BinaryIO

from mi_bot import confirm, saving
from mi_bot.mcp.protocol import PARSE_ERROR, Dispatcher, Session, _error

LET_GO = 5  # seconds for what an agent had asked, once it has closed mi's input


def serve(
    service, stdin: BinaryIO, stdout: BinaryIO, listed: Callable[[], None] | None = None
) -> None:
    """`listed`: runs once, when the agent has its list of tools, and before its next message is read. For one
    that knows them from before, or asks in a batch, it runs ahead of the first message that may be a call."""
    dispatcher = Dispatcher(service)
    session = Session()
    write_lock = threading.Lock()
    saving.tidy(service.paths)
    workers: list[threading.Thread] = []
    left = threading.Event()  # the agent is gone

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

    def work(msg) -> None:
        confirm.gone.set(left)  # for this thread. Each call adds its own cancel to it
        handle(msg)

    def wait(seconds: float) -> None:
        until = time.monotonic() + seconds
        for worker in workers:
            worker.join(max(0, until - time.monotonic()))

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
            if listed is not None and method not in ("tools/list", "ping"):  # a batch has no method
                listed()
                listed = None
            worker = threading.Thread(target=work, args=(msg,), daemon=True)
            worker.start()
            workers.append(worker)
            if method == "tools/list" and listed is not None:
                worker.join()
                listed()
                listed = None
            workers[:] = [w for w in workers if w.is_alive()]
        # An agent that closes this is done. A question that is open goes at once, and its call with it, so
        # that no yes counts any more. Another call has a moment first: who pipes requests in closes this
        # right behind them, and still reads the answers
        left.set()
        wait(LET_GO)
        session.cancel_all()
        # each ends by itself now, and its record says how
        wait(service.config.limits.task_seconds + 5)
    finally:  # terminated: free the model's RAM now, and don't wait for tasks
        left.set()
        service.close()
