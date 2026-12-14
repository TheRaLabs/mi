"""The one inference interface: OpenAI-compatible chat completions with a JSON schema.

Works over a Unix socket (llama-server on POSIX) or loopback TCP (llama-server on
Windows, Ollama). Every request is schema-constrained: llama-server compiles the schema
into a grammar, Ollama into its structured-output format.
"""

from __future__ import annotations

import http.client
import json
import socket
import time
from dataclasses import dataclass
from typing import Any


class ModelError(Exception):
    """`code`: timeout | unavailable | http_error | bad_response | context_overflow."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._path)
        self.sock = sock


@dataclass(frozen=True)
class Endpoint:
    unix_path: str | None = None
    host: str = "127.0.0.1"
    port: int = 0
    api_key: str | None = None

    def request(
        self, method: str, path: str, body: dict | None = None, timeout: float = 60
    ) -> tuple[int, Any]:
        if self.unix_path:
            conn: http.client.HTTPConnection = _UnixHTTPConnection(self.unix_path, timeout)
        else:
            conn = http.client.HTTPConnection(self.host, self.port, timeout=timeout)
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        try:
            conn.request(method, path, json.dumps(body) if body is not None else None, headers)
            resp = conn.getresponse()
            raw = resp.read()
        except TimeoutError:
            raise ModelError("timeout", "the model did not answer in time") from None
        except OSError as exc:
            raise ModelError(
                "unavailable", f"cannot reach the model runtime ({type(exc).__name__})"
            ) from None
        finally:
            conn.close()
        try:
            return resp.status, json.loads(raw) if raw else None
        except ValueError:
            return resp.status, None


@dataclass
class ChatResult:
    content: str
    prompt_tokens: int
    completion_tokens: int
    seconds: float
    tokens_per_second: float | None


class OpenAIClient:
    def __init__(self, endpoint: Endpoint, model: str = "local", exact_tokens: bool = False):
        self.endpoint = endpoint
        self.model = model
        self.exact_tokens = exact_tokens  # llama-server: /apply-template + /tokenize

    def chat(
        self,
        messages: list[dict[str, str]],
        schema: dict[str, Any] | None,
        *,
        max_tokens: int = 384,
        timeout: float = 60,
    ) -> ChatResult:
        body: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": 0,
            "max_tokens": max_tokens,
            "stream": False,
            # Reuse the KV cache for a matching prefix: within a task each step re-sends the
            # same system prompt + task, so this saves re-processing it on CPU. Across tasks
            # only the identical system prompt can match; task text is never shared. (The
            # cells hold the last prompt either way until overwritten or the model unloads.)
            "cache_prompt": True,
        }
        if schema is not None:
            body["response_format"] = {
                "type": "json_schema",
                "json_schema": {"name": "step", "strict": True, "schema": schema},
            }
        started = time.monotonic()
        status, data = self.endpoint.request("POST", "/v1/chat/completions", body, timeout)
        elapsed = time.monotonic() - started
        if status == 400 and _mentions_context(data):
            raise ModelError("context_overflow", "the prompt does not fit in the model's context")
        if status != 200 or not isinstance(data, dict):
            raise ModelError("http_error", f"the model runtime answered HTTP {status}")
        try:
            content = data["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError):
            raise ModelError(
                "bad_response", "the model runtime sent an unexpected response"
            ) from None
        usage = data.get("usage") or {}
        timings = data.get("timings") or {}
        completion = int(usage.get("completion_tokens") or 0)
        tps = timings.get("predicted_per_second")
        if tps is None and completion and elapsed > 0:
            tps = completion / elapsed
        return ChatResult(content, int(usage.get("prompt_tokens") or 0), completion, elapsed, tps)

    def count_tokens(self, messages: list[dict[str, str]], timeout: float = 30) -> int | None:
        """Exact prompt size as the model will see it, or None if the backend can't say."""
        if not self.exact_tokens:
            return None
        status, data = self.endpoint.request(
            "POST", "/apply-template", {"messages": messages}, timeout
        )
        if status != 200 or not isinstance(data, dict) or "prompt" not in data:
            return None
        status, data = self.endpoint.request(
            "POST", "/tokenize", {"content": data["prompt"], "parse_special": True}, timeout
        )
        if status != 200 or not isinstance(data, dict):
            return None
        return len(data.get("tokens") or [])

    def health(self, timeout: float = 5) -> bool:
        try:
            status, data = self.endpoint.request("GET", "/health", None, timeout)
        except ModelError:
            return False
        return status == 200 and isinstance(data, dict) and data.get("status") == "ok"


def _mentions_context(data: Any) -> bool:
    text = json.dumps(data).lower() if data is not None else ""
    return "context" in text and ("exceed" in text or "too long" in text or "size" in text)
