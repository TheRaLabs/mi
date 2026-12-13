"""http_request: call a web API, optionally authenticated with a configured secret."""

from __future__ import annotations

import json
from typing import Any

from mi_bot.tools import web
from mi_bot.tools.base import Catalog, Tool, ToolContext


class HttpRequest(Tool):
    name = "http_request"
    description = (
        "Call a web API. Args: method, url, optional auth (a secret name), headers, and "
        "json (an object) or body (text). Put {{secret:NAME}} in json/body only where allowed."
    )
    accepts_secrets = True

    def schema(self, catalog: Catalog) -> dict[str, Any]:
        props: dict[str, Any] = {
            "method": {"enum": ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"]},
            "url": {"type": "string", "maxLength": 2000},
            "headers": {
                "type": "object",
                "additionalProperties": {"type": "string", "maxLength": 500},
            },
            "json": {"type": "object"},
            "body": {"type": "string", "maxLength": 20000},
        }
        auth = catalog.for_slot("auth")
        if auth:
            props["auth"] = {"enum": auth}
        return {
            "type": "object",
            "properties": props,
            "required": ["method", "url"],
            "additionalProperties": False,
        }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        body_text, ctype, render = None, None, None
        if args.get("json") is not None:
            body_text, ctype = json.dumps(args["json"]), "application/json"
            # Substitute into the parsed values, then serialize, so a secret containing a
            # quote or backslash is escaped like any other string.
            render = lambda values: json.dumps(web.substitute_obj(args["json"], values)).encode()  # noqa: E731
        elif args.get("body") is not None:
            body_text, ctype = args["body"], "text/plain; charset=utf-8"
        req = web.prepare(
            ctx, self.name, args["method"], args["url"],
            headers=args.get("headers"), body_text=body_text, content_type=ctype,
            auth=args.get("auth"), render=render,
        )  # fmt: skip
        result = web.send(ctx, req)
        return web.observe(ctx, result, status_only=web.response_status_only(ctx, req), req=req)
