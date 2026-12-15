"""An in-process scripted model: replays canned actions and records every prompt it saw."""

from __future__ import annotations

import contextlib
import json
from collections.abc import Callable

from mi_bot.runtime import sandbox
from mi_bot.runtime.client import ChatResult


class ScriptedClient:
    def __init__(self, script: list, exact: bool = True):
        self.script = list(script)
        self.calls: list[list[dict]] = []
        self.schemas: list[dict] = []
        self.exact = exact
        self.prompt_tokens = 100  # what the "runtime" reports it actually evaluated

    def chat(self, messages, schema, *, max_tokens=384, timeout=60) -> ChatResult:
        self.calls.append([dict(m) for m in messages])
        self.schemas.append(schema)
        if not self.script:
            content = json.dumps({"action": "finish", "summary": "script exhausted", "done": True})
        else:
            step = self.script.pop(0)
            if callable(step):
                step = step(messages)
            content = step if isinstance(step, str) else json.dumps(step)
        return ChatResult(content, self.prompt_tokens, 20, 0.01, 50.0)

    def count_tokens(self, messages):
        if not self.exact:
            return None
        return sum(len(m["content"]) for m in messages) // 4 + 10


class ScriptedRuntime:
    name = "scripted"
    containment = sandbox.NONE

    def __init__(self, script: list | None = None, exact: bool = True):
        self.client = ScriptedClient(script or [], exact)
        self.running = False

    @contextlib.contextmanager
    def session(self):
        self.running = True
        yield self.client

    def stop(self):
        self.running = False

    def prompts_text(self) -> str:
        return json.dumps(self.client.calls)


def act(action: str, **kw) -> dict:
    if action == "finish":
        kw.setdefault("done", True)
    return {"action": action, **kw}


def http(method: str, url: str, **args) -> dict:
    return {"action": "http_request", "args": {"method": method, "url": url, **args}}


Step = dict | str | Callable
