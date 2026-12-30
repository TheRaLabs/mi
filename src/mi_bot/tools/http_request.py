"""http_request: call a web API, optionally authenticated with a configured secret."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any
from urllib.parse import quote_plus

from mi_bot.config import METHODS
from mi_bot.tools import attach, web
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
    # "never Authorization": asked to use a secret "as the Authorization header", Qwen3.5-4B
    # wrote that header itself ("Bearer echo_token"), was refused with bad_header and retried
    # with auth (eval args-auth-header, 2026-12-21). Say only what not to do: "mi sets the
    # Authorization header from it" made Gemma 4 E2B write {"Authorization": "auth:github"}
    # when fetching a profile, and a hint beside the secret's line fixed too few phrasings.
    description = (
        "Call a web API. Args: method, url, optional auth (a secret name), headers (never "
        "Authorization: use auth), and json (an object) or body (text). Put {{secret:NAME}} in "
        "json/body only where allowed."
    )
    accepts_secrets = True

    def schema(self, catalog: Catalog) -> dict[str, Any]:
        props: dict[str, Any] = {
            "method": {"enum": list(METHODS)},
            "url": {"type": "string", "maxLength": 2000},
        }
        # auth right after url. llama.cpp's grammar keeps optional properties in the
        # order declared here, so with auth after json a model that wrote auth first could
        # no longer write a body: it created issues with no title (eval, 2026-12-17).
        auth = catalog.for_slot("auth")
        if auth:
            props["auth"] = {"enum": auth}
        props |= {
            "headers": {
                "type": "object",
                "additionalProperties": {"type": "string", "maxLength": 500},
            },
            "json": {"type": "object"},
            "body": {"type": "string", "maxLength": 20000},
        }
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
                    ctx.policy.check_slot(name, "body", args["method"], args["url"])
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
        # the one secret allowed here, left out
        filled = attach.auth_for(ctx, args, ctype, body_text)
        if filled:
            args = {**args, "auth": filled}
        req = web.prepare(
            ctx, self.name, args["method"], args["url"],
            headers=args.get("headers"), body_text=body_text, content_type=ctype,
            auth=args.get("auth"), render=render,
        )  # fmt: skip
        if args.get("auth") and not filled:  # the model's own: a retry without it is its choice
            ctx.state.setdefault("sent_with_auth", set()).add((args["method"], args["url"]))
        if filled:  # recorded once the request passed its checks, so it is what went out
            ctx.attached.append({"secret": filled, "tool": self.name, "to": "auth"})
        result = web.send(ctx, req)
        return web.observe(ctx, result, status_only=web.response_status_only(ctx, req), req=req)
