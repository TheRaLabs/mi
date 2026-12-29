"""`call_api`: one request with a key, for an agent that knows the request it wants
(docs/sdlc/direct-calls/spec.md C). No model runs, so it works before `mi init` and takes as
long as the site does.

The request goes through `http_request`'s own code, so every check is the one a task has:
the slot, the method and URL, literal values, addresses, redirects, the record and the
scrubber. What is new is who writes it. An agent may be prompt-injected and here it controls
the exact request, so a change asks the user first where the config doesn't say otherwise.
"""

from __future__ import annotations

import json
import secrets as pysecrets
import ssl
import threading
import time
from http.client import HTTPException
from typing import Any

from mi_bot import confirm
from mi_bot.checking import rejected, rejected_sentence
from mi_bot.config import METHODS, READ_METHODS, Config, split_key
from mi_bot.policy import EgressPolicy, PolicyError
from mi_bot.scrub import Scrubber, ScrubResult
from mi_bot.secrets.base import SecretError
from mi_bot.secrets.broker import SecretBroker
from mi_bot.tools import web
from mi_bot.tools.base import Cancelled, ToolContext, ToolError
from mi_bot.tools.http_request import HttpRequest

ARGS = {"method", "url", "secret", "headers", "json", "body"}
MAX_URL, MAX_BODY = 2000, 200_000


class CallApi(HttpRequest):
    name = "call_api"  # what the record of uses and a dialog call it


class ChangedMeanwhile(SecretError):
    code = "changed_meanwhile"


def call(service, args: Any, cancel: threading.Event | None = None) -> dict[str, Any]:
    from mi_bot.service import contract

    config, scrub = service.config, Scrubber(service.config.security.scrub_high_entropy)
    hidden = Scrubber("off")
    status, summary, data = _call(service, config, scrub, hidden, args, cancel or threading.Event())
    result = ScrubResult()
    clean = scrub.scrub({"summary": summary, "data": data}, result)
    if status != "ok":
        clean["data"]["error"] = data["error"]  # mi's own word, whatever a value happens to be
    if "status" in data or data.get("error") == "outcome_unknown":
        clean["data"].setdefault("mi", {})["redactions"] = result.count + hidden.tally.count
    return contract(status, clean["summary"], clean["data"])


def _call(
    service, config: Config, scrub: Scrubber, hidden: Scrubber, args: Any, cancel: threading.Event
) -> tuple[str, str, dict[str, Any]]:
    from mi_bot.agent import RESULT_CHARS, _site_of, authorize

    broker = ctx = None
    try:
        request = _checked(config, args)
        name, url = request["auth"], request["url"]
        _, specs, entries = authorize(config, [name])
        task_id, kw = pysecrets.token_hex(8), service.runner_kw
        broker = SecretBroker(config, service.stores, {name}, scrub, _asks(service, config, name),
                              service.log, task_id, hidden=hidden, specs=specs, entries=entries,
                              record=service.uses)  # fmt: skip
        policy = EgressPolicy(config, scrub, {name}, kw.get("resolver"), specs)
        limits = config.limits  # a dialog may wait for another one, and then for the user
        waits = limits.queue_seconds + confirm.TIMEOUT + 5
        deadline = time.monotonic() + waits + limits.queue_seconds + 2 * limits.http_seconds
        ctx = ToolContext(config, policy, broker, scrub, hidden, deadline, task_id, service.uses,
                          cancel, service.log, kw.get("ssl_context"))  # fmt: skip
        ctx.state.update(direct=True, in_flight=service.in_flight)
        answer = CallApi().run(request, ctx)
    except (PolicyError, ToolError) as exc:
        return "error", str(exc), {"error": exc.code}
    except SecretError as exc:
        return "needs_user" if exc.needs_user else "error", str(exc), {"error": exc.code}
    except Cancelled:
        return "error", "the call was cancelled, and nothing was sent", {"error": "cancelled"}
    except (TimeoutError, OSError, HTTPException) as exc:  # its text may quote what was sent
        return _no_answer(exc, ctx)
    except Exception as exc:  # noqa: BLE001 - a bug must not leak a message or kill the server
        return "error", f"internal error ({type(exc).__name__})", {"error": "internal"}
    finally:
        if broker is not None:
            broker.wipe()
    site = _site_of(url)
    answer = scrub.scrub(answer)  # before the cut: after it, half a value would match nothing
    if len(json.dumps(answer.get("body"), ensure_ascii=False, default=str)) > RESULT_CHARS:
        text = json.dumps(answer["body"], ensure_ascii=False, default=str)
        answer |= {"body": text[:RESULT_CHARS], "truncated": True}
    said, refused = f"{site} answered {answer['status']}", rejected(ctx.answers, config)
    if answer["status"] < 400:
        return "ok", said, answer
    if refused:
        answer["mi"] = {"rejected": refused}
        said = rejected_sentence(refused, config, service.caller == "person")
    return "error", said, {**answer, "error": "http_status"}


def _checked(config: Config, args: Any) -> dict[str, Any]:
    """The arguments as `http_request` takes them, or why not."""

    def bad(why: str, code: str = "bad_args") -> ToolError:
        return ToolError(code, why)

    if not isinstance(args, dict):
        raise bad("arguments must be an object")
    if unknown := set(args) - ARGS:
        raise bad(f"unknown argument(s): {', '.join(sorted(map(str, unknown)))}")
    method, url, name = (args.get(k) for k in ("method", "url", "secret"))
    if method not in METHODS:
        raise bad(f"`method` is one of {', '.join(METHODS)}")
    if not isinstance(url, str) or not 0 < len(url) <= MAX_URL:
        raise bad(f"`url` is the whole address, at most {MAX_URL} characters")
    if not isinstance(name, str) or not name.strip():
        raise bad("`secret` is the name of the key to use, as list_secrets shows it. mi only "
                  "makes calls that need one")  # fmt: skip
    if name in config.envfiles:
        raise bad(f"{name} is an env file: name one key, {name}.KEY", "unknown_secret")
    headers = args.get("headers") or {}
    if not isinstance(headers, dict) or not all(isinstance(v, str) for v in headers.values()):
        raise bad("`headers` is an object of text values")
    data, body = args.get("json"), args.get("body")
    if data is not None and body is not None:
        raise bad("give `json` or `body`, not both")
    if data is not None and not isinstance(data, dict | list):
        raise bad("`json` is an object or a list")
    if body is not None and not isinstance(body, str):
        raise bad("`body` is text")
    text = json.dumps(data) if data is not None else body or ""
    if len(text) > MAX_BODY:
        raise bad(f"the body is over {MAX_BODY:,} characters", "body_too_long")
    if web.placeholders(text):
        # a site that sends a body back would make a fast way to test guesses at a short value
        raise bad("call_api puts the key where its config says, in a header; run_task can put one "
                  "in a body", "secret_in_body")  # fmt: skip
    return {"method": method, "url": url, "auth": name.strip(), "headers": headers,
            **({"json": data} if data is not None else {}),
            **({"body": body} if body is not None else {})}  # fmt: skip


def _asks(service, config: Config, name: str):
    """The user's dialog, and after a yes one more look at the config: the user may have taken
    the key away, or changed what it may do, while the question was open."""

    def settings(now: Config) -> tuple:
        key = split_key(name)
        return now.security, now.envfiles.get(key[0]) if key else now.secrets.get(name)

    def ask(*question) -> bool | None:
        answer = service.confirm(*question) if service.confirm else None
        if answer is True and (service.sync() or settings(service.config) != settings(config)):
            raise ChangedMeanwhile("mi's config changed while the dialog was open, so nothing was "
                                   "sent; try again")  # fmt: skip
        return answer

    return ask


def _no_answer(exc: Exception, ctx: ToolContext) -> tuple[str, str, dict[str, Any]]:
    """What is known when an exchange got no answer: the last one, which a redirect may have
    made another request than the agent's, or the same change once more (307, 308)."""
    late = isinstance(exc, TimeoutError)
    code = "timeout" if late else "network"
    how = "didn't answer in time" if late else f"gave no answer ({type(exc).__name__})"
    # refused or not trusted: the request was never on its way
    unsent = isinstance(exc, ConnectionRefusedError | ssl.SSLCertVerificationError)
    method, data = ctx.state.get("last_sent", "GET"), {}
    if ctx.answers:
        data["redirected_with"] = ctx.answers[0].status
        how = f"answered {ctx.answers[0].status}, and the address it redirects to {how}"
    if method in READ_METHODS or unsent:
        return "error", f"the site {how}", {"error": code, **data}
    return "error", (f"the site {how}, so this {method} may have arrived or not: check before you "
                     "repeat it"), {"error": "outcome_unknown", **data}  # fmt: skip
