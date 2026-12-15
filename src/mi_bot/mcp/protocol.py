"""A dual-era MCP server: the 2026-07-28 stateless protocol and the earlier
initialize-based revisions (2025-11-25, 2025-06-18, 2025-03-26, 2024-11-05).

Era selection follows the spec's backward-compatibility rules: a request carrying
`_meta["io.modelcontextprotocol/protocolVersion"]` is served statelessly under the modern
revision; an `initialize` request selects legacy semantics for that stdio process or HTTP
client. Only three tools are exposed: run_task, list_secrets, health.
"""

from __future__ import annotations

import json
import threading
from typing import Any

from mi_bot import __version__

MODERN = "2026-07-28"
LEGACY = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
SUPPORTED = (MODERN, *LEGACY)
META_VERSION = "io.modelcontextprotocol/protocolVersion"
META_SERVER = "io.modelcontextprotocol/serverInfo"
SERVER_INFO = {"name": "mi", "title": "mi: local sensitive-data subagent", "version": __version__}

PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS, INTERNAL = (
    -32700, -32600, -32601, -32602, -32603,
)  # fmt: skip
HEADER_MISMATCH, UNSUPPORTED_VERSION = -32020, -32022

INSTRUCTIONS = (
    "mi runs a small model on the user's own machine for tasks that need the user's "
    "passwords, API tokens or personal details. Call run_task with a plain-language task "
    "instead of asking the user for a secret; mi uses the secret locally and returns a "
    "scrubbed result. Call list_secrets to see which secrets exist (names only)."
)

CONTRACT_SCHEMA = {
    "type": "object",
    "properties": {
        "status": {"enum": ["ok", "error", "needs_user"]},
        "summary": {"type": "string"},
        "data": {"type": "object"},
    },
    "required": ["status", "summary", "data"],
}

TOOLS = [
    {
        "name": "run_task",
        "title": "Run a sensitive task locally",
        "description": (
            "Hand a task that needs the user's secrets (API tokens, passwords, personal "
            "details) to a local model. It calls APIs, fills web forms or runs configured "
            "commands with the secrets injected locally, and returns a scrubbed result. "
            "Never include secret values in the task; refer to secrets by name."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "task": {
                    "type": "string",
                    "maxLength": 4000,
                    "description": "What to do, in plain language.",
                },
                "context": {
                    "type": "object",
                    "description": "Non-secret data the task needs (URLs, IDs, text).",
                },
                "secrets": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": (
                        "Names of the secrets this task may use (default: all configured). "
                        "If you name any, the task is only reported ok once one was used, "
                        "reached every site in the task that mi tried to send it to, and the "
                        "summary names no site in the task that mi never called."
                    ),
                },
                "max_steps": {"type": "integer", "minimum": 1, "maximum": 12},
            },
            "required": ["task"],
            "additionalProperties": False,
        },
        "outputSchema": CONTRACT_SCHEMA,
        "annotations": {"readOnlyHint": False, "openWorldHint": True, "idempotentHint": False},
    },
    {
        "name": "list_secrets",
        "title": "List configured secrets",
        "description": (
            "Names, descriptions and allowed destinations of the configured secrets, and "
            "what each use_in slot means. Never values."
        ),
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "outputSchema": CONTRACT_SCHEMA,
        "annotations": {"readOnlyHint": True, "openWorldHint": False},
    },
    {
        "name": "health",
        "title": "mi status",
        "description": "Backend, model, exposure mode and runtime containment.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "outputSchema": CONTRACT_SCHEMA,
        "annotations": {"readOnlyHint": True, "openWorldHint": False},
    },
]


class McpError(Exception):
    def __init__(self, code: int, message: str, data: Any = None, http_status: int = 200):
        super().__init__(message)
        self.code, self.data, self.http_status = code, data, http_status


def negotiate_legacy(requested: Any) -> str:
    return requested if requested in LEGACY else LEGACY[0]


class Session:
    """Per stdio process or per HTTP client: legacy-era state and in-flight cancellation."""

    def __init__(self):
        self.legacy_version: str | None = None
        self.cancels: dict[Any, threading.Event] = {}
        self.lock = threading.Lock()


class Dispatcher:
    def __init__(self, service):
        self.service = service

    def handle(
        self,
        msg: Any,
        session: Session,
        *,
        transport: str = "stdio",
        headers: dict[str, str] | None = None,
    ) -> dict | None:
        """Handle one JSON-RPC message; returns the response, or None for notifications."""
        if (
            not isinstance(msg, dict)
            or msg.get("jsonrpc") != "2.0"
            or not isinstance(msg.get("method"), str)
        ):
            return _error(
                msg.get("id") if isinstance(msg, dict) else None, INVALID_REQUEST, "invalid request"
            )
        req_id = msg.get("id")
        is_request = "id" in msg
        try:
            result = self._dispatch(msg, session, transport, headers or {}, is_request)
        except McpError as exc:
            if not is_request:
                return None
            resp = _error(req_id, exc.code, str(exc), exc.data)
            resp["_http_status"] = exc.http_status
            return resp
        except Exception as exc:  # noqa: BLE001 - never crash the server; never echo details
            return (
                _error(req_id, INTERNAL, f"internal error ({type(exc).__name__})")
                if is_request
                else None
            )
        if not is_request:
            return None
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def _dispatch(self, msg, session: Session, transport: str, headers, is_request) -> Any:
        method = msg["method"]
        params = msg.get("params") or {}
        if not isinstance(params, dict):
            raise McpError(INVALID_PARAMS, "params must be an object")
        meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
        version = meta.get(META_VERSION)
        header_version = headers.get("mcp-protocol-version")
        if transport == "http" and header_version and version and header_version != version:
            raise McpError(
                HEADER_MISMATCH, "MCP-Protocol-Version header does not match _meta", http_status=400
            )
        if transport == "http" and version and headers.get("mcp-method") not in (None, method):
            raise McpError(
                HEADER_MISMATCH, "Mcp-Method header does not match the method", http_status=400
            )

        # -- notifications ---------------------------------------------------------------
        if method == "notifications/initialized":
            return None
        if method == "notifications/cancelled":
            event = session.cancels.get(params.get("requestId"))
            if event is not None:
                event.set()
            return None
        if not is_request:
            return None

        # -- legacy handshake -----------------------------------------------------------------
        if method == "initialize":
            negotiated = negotiate_legacy(params.get("protocolVersion"))
            session.legacy_version = negotiated
            return {
                "protocolVersion": negotiated,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": SERVER_INFO,
                "instructions": INSTRUCTIONS + f" (This server also speaks MCP {MODERN}.)",
            }

        modern = version is not None
        if modern and version != MODERN:
            raise McpError(
                UNSUPPORTED_VERSION, "Unsupported protocol version",
                {"supported": list(SUPPORTED), "requested": version}, http_status=400,
            )  # fmt: skip
        if not modern and transport == "http" and header_version == MODERN:
            raise McpError(
                INVALID_REQUEST,
                "modern requests need _meta with the protocol version",
                http_status=400,
            )

        if method == "ping" and not modern:
            return {}
        if method == "server/discover":
            return self._modern({
                "supportedVersions": list(SUPPORTED),
                "capabilities": {"tools": {}},
                "instructions": INSTRUCTIONS,
                "ttlMs": 3_600_000,
                "cacheScope": "private",
            })  # fmt: skip
        if method == "tools/list":
            result = {"tools": TOOLS}
            if modern:
                result.update(ttlMs=3_600_000, cacheScope="private")
                return self._modern(result)
            return result
        if method == "tools/call":
            out = self._call_tool(params, session, msg.get("id"))
            return self._modern(out) if modern else out
        raise McpError(
            METHOD_NOT_FOUND, f"method not found: {method}", http_status=404 if modern else 200
        )

    def _modern(self, result: dict) -> dict:
        return {"resultType": "complete", **result, "_meta": {META_SERVER: SERVER_INFO}}

    def _call_tool(self, params: dict, session: Session, req_id) -> dict:
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "run_task":
            cancel = threading.Event()
            with session.lock:
                session.cancels[req_id] = cancel
            try:
                payload = self.service.run_task(args, cancel)
            finally:
                with session.lock:
                    session.cancels.pop(req_id, None)
        elif name == "list_secrets":
            payload = self.service.list_secrets()
        elif name == "health":
            payload = self.service.health()
        else:
            raise McpError(INVALID_PARAMS, f"unknown tool: {name}")
        return {
            "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
            "structuredContent": payload,
            "isError": payload.get("status") == "error",
        }


def _error(req_id, code: int, message: str, data: Any = None) -> dict:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}
