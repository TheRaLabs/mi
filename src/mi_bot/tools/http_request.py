"""http_request: call a web API, optionally authenticated with a configured secret."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any
from urllib.parse import quote_plus

from mi_bot.tools import web
from mi_bot.tools.base import Catalog, Tool, ToolContext, ToolError


def body_encoder(media_type: str) -> Callable[[str], str] | None:
    """How a secret is encoded to sit in a body of this type; None if mi can't encode it.

    Raw, a secret's '&' or '=' would end its form field and start another, and a '"' its
    JSON string: the server would get a corrupt value, and the rest of the secret in a
    field it may echo, where the scrubber (which matches whole values) can't see it.
    Plain text has no syntax to break, so it takes the value as is. Any other type is
    refused rather than sent raw: escaping XML is right in an element or attribute but
    wrong in a CDATA section or comment, which only parsing the template could tell, and a
    multipart part ends wherever its boundary appears. A type nobody wrote an encoder for
    is refused too.
    """
    if media_type == "application/x-www-form-urlencoded":
        return quote_plus  # what urlencode, and so fill_form, sends
    if media_type == "application/json" or media_type.endswith("+json"):
        return lambda value: json.dumps(value)[1:-1]  # placed inside a JSON string
    if media_type == "text/plain":
        return lambda value: value
    return None


# A body template that reads as XML or other markup: what an XML parser would sniff.
_MARKUP = re.compile(r"\s*<(?:\?xml|!DOCTYPE|[A-Za-z_][\w.:-]*[\s/>])", re.I)


def untyped_structure(body_text: str) -> str:
    """What an untyped body template looks like to a server that sniffs it: "form data",
    "XML" or "" for plain text. Placeholders are judged as the values they stand for."""
    shape = web.PLACEHOLDER.sub("x", body_text)
    if web._URLENCODED.match(shape.strip()):
        return "form data"
    return "XML" if _MARKUP.match(shape) else ""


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
            declared = web.declared_type(args.get("headers"))
            encode = body_encoder(declared or "text/plain")
            looks = "" if declared else untyped_structure(body_text)
            names = web.placeholders(body_text)
            if names and (encode is None or looks):  # refused for its type, before any fetch
                for name in names:  # but a secret that may not go here at all is a policy block
                    ctx.policy.check_slot(name, "body", args["url"])
                if looks:
                    # Sent as plain text, a server that parses it as form data or XML anyway
                    # would split the secret at its '&' or '<'. Say which it is, so mi encodes
                    # the secret for it (or refuses the type), or that it is plain text.
                    raise ToolError(
                        "body_type",
                        f"this body looks like {looks} but has no Content-Type; set the header "
                        "(application/x-www-form-urlencoded, or text/plain to send it as written)",
                    )
                raise ToolError(
                    "body_type",
                    f"mi can't encode a secret for a {declared} body; put {{{{secret:NAME}}}} "
                    "in `json`, or in a form-encoded, JSON or plain-text `body`",
                )
            if encode is not None:
                render = lambda values: web.substitute(  # noqa: E731
                    body_text, {name: encode(value) for name, value in values.items()}
                ).encode()
        req = web.prepare(
            ctx, self.name, args["method"], args["url"],
            headers=args.get("headers"), body_text=body_text, content_type=ctype,
            auth=args.get("auth"), render=render,
        )  # fmt: skip
        result = web.send(ctx, req)
        return web.observe(ctx, result, status_only=web.response_status_only(ctx, req), req=req)
