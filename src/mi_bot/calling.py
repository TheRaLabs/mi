"""`call_api`: one request with a key, for an agent that knows the request it wants
(docs/sdlc/direct-calls/spec.md C). No model runs, so it works before `mi init` and takes as
long as the site does.

The request goes through `http_request`'s own code, so every check is the one a task has:
the slot, the method and URL, literal values, addresses, redirects, the record and the
scrubber. What is new is who writes it. An agent may be prompt-injected and here it controls
the exact request, so a change asks the user first where the config doesn't say otherwise.
"""

from __future__ import annotations

import functools
import json
import secrets as pysecrets
import threading
import time
from http.client import HTTPException
from typing import Any

from mi_bot import faults, picking
from mi_bot.checking import rejected, rejected_sentence
from mi_bot.config import METHODS, READ_ENTRIES, Config
from mi_bot.locking import Thing
from mi_bot.policy import EgressPolicy, PolicyError
from mi_bot.scrub import Scrubber, ScrubResult
from mi_bot.secrets.base import GivenUp, SecretError
from mi_bot.secrets.broker import SecretBroker
from mi_bot.tools import web
from mi_bot.tools.base import Answer, Cancelled, ToolContext, ToolError
from mi_bot.tools.http_request import HttpRequest

ARGS = {"method", "url", "secret", "headers", "json", "body", "fields"}
MAX_URL, MAX_BODY, MAX_KEYS = 2000, 200_000, 3


class CallApi(HttpRequest):
    name = "call_api"  # what the record of uses and a dialog call it


class ChangedMeanwhile(SecretError):
    code = "changed_meanwhile"


def call(service, args: Any, cancel: threading.Event | None = None) -> dict[str, Any]:
    from mi_bot.service import contract

    config, scrub = service.config, Scrubber(service.config.security.scrub_high_entropy)
    hidden, result = Scrubber("off"), ScrubResult()  # `result` counts what is taken out
    status, summary, data = _call(service, config, scrub, hidden, result, args,
                                  cancel or threading.Event())  # fmt: skip
    clean = scrub.scrub({"summary": summary, "data": data}, result)
    if status != "ok":
        clean["data"]["error"] = data["error"]  # mi's own word, whatever a value happens to be
    if "status" in data or data.get("error") == "outcome_unknown":
        clean["data"].setdefault("mi", {})["redactions"] = result.count + hidden.tally.count
    return contract(status, clean["summary"], clean["data"])


def _call(
    service,
    config: Config,
    scrub: Scrubber,
    hidden: Scrubber,
    result: ScrubResult,
    args: Any,
    cancel: threading.Event,
) -> tuple[str, str, dict[str, Any]]:
    from mi_bot.agent import _site_of, authorize

    broker = ctx = failed = None
    try:
        request = _checked(config, args)
        names, url = request["auth"], request["url"]
        _, specs, entries = authorize(config, names, service.caller == "person")
        task_id, kw = pysecrets.token_hex(8), service.runner_kw
        broker = SecretBroker(config, service.stores, {*names}, scrub, _asks(service, config, names),
                              service.log, task_id, hidden=hidden, specs=specs, entries=entries,
                              record=service.uses, tokens=service.tokens)  # fmt: skip
        policy = EgressPolicy(config, scrub, {*names}, kw.get("resolver"), specs)
        limits = config.limits  # a dialog may wait for another one, and then for the user
        waits = len(names) * (limits.queue_seconds + limits.confirm_seconds + 5)  # each key can ask
        requests = 2 + 2 * sum(1 for name in names if specs[name].exchange)  # and can be swapped
        deadline = time.monotonic() + waits + limits.queue_seconds + requests * limits.http_seconds
        ctx = ToolContext(config, policy, broker, scrub, hidden, deadline, task_id, service.uses,
                          cancel, service.log, kw.get("ssl_context"))  # fmt: skip
        ctx.state.update(direct=True, in_flight=service.in_flight,
                         unchanged=functools.partial(check_unchanged, service, config, names))  # fmt: skip
        with ctx.on_time():
            answer = CallApi().run(request, ctx)
            answer = scrub.scrub(answer, result)  # before the cut: half a value is no match
        # an error is shown whole: it has none of the fields, and says why
        wanted = (args.get("fields") or []) if ctx.answers[-1].status < 400 else []
        answer, note = _part(answer, wanted)
    except (PolicyError, ToolError) as exc:
        failed = "error", str(exc), exc.code
    except (Cancelled, GivenUp):
        sent = ctx.answers or ctx.state.get("unanswered")
        nothing = "" if sent else ", and nothing was sent"
        if nothing and ctx.state.get("swapped"):  # a key went for a token by then
            nothing = ", and your request was not sent"
        failed = "error", f"the call was cancelled{nothing}", "cancelled"
    except SecretError as exc:
        failed = "needs_user" if exc.needs_user else "error", str(exc), exc.code
    except TimeoutError:
        hint = "" if ctx.answers else faults.no_proxy()
        failed = "error", f"time ran out before the site's whole answer came{hint}", "timeout"
    except (OSError, HTTPException) as exc:  # its text may quote what was sent
        if isinstance(exc, ConnectionRefusedError):  # the request was never on its way
            ctx.state["unanswered"] = None
        failed = (
            "error",
            f"the connection failed before the site's whole answer came ({faults.why(exc)})"
            + ("" if ctx.answers else faults.no_proxy()),
            "network",
        )
    except Exception as exc:  # noqa: BLE001 - a bug must not leak a message or kill the server
        failed = "error", f"internal error ({type(exc).__name__})", "internal"
    finally:
        if broker is not None:
            broker.wipe()
    if failed:
        return _failed(ctx, *failed)
    site = _site_of(url)
    # not the answer's own: scrubbed, it is no number when the key is that number
    status = ctx.answers[-1].status
    said, refused = f"{site} answered {status}", rejected(ctx.answers, config)
    if redirected := len(ctx.answers) > 1:  # so the status may not be the change's own answer
        answer["redirected_with"], said = _redirected(ctx.answers[:-1]), _each(ctx.answers)
    if status < 400:
        return "ok", said + note, answer
    if refused:
        answer.setdefault("mi", {})["rejected"] = refused
        why = rejected_sentence(refused, config, service.caller == "person", together=True)
        said = f"{said}: {why}" if redirected else why
    return "error", said + note, {**answer, "error": "http_status"}


def _part(answer: dict[str, Any], fields: list[str]) -> tuple[dict[str, Any], str]:
    """The answer with only `fields` of its body, if any are asked for, and no longer than a result may
    be. And a sentence for each thing that was left out."""
    from mi_bot.agent import RESULT_CHARS

    body, said, notes = answer.get("body"), "", {}
    if answer.get("truncated"):  # what there is of it is no JSON any more
        said = (". It is longer than mi reads (http_max_bytes), so this is only its start: ask the site for less at "
                "once")  # fmt: skip
    elif fields and isinstance(body, dict | list):
        there, missing = picking.names(body), []
        try:
            errors = (
                {k: v for k, v in body.items() if k == "errors" and v}
                if isinstance(body, dict)
                else {}
            )
            body, missing = picking.pick(body, fields)
            body = {**body, **errors} if errors else body  # GraphQL's come with a 200
        except RecursionError:
            said = ". `fields` did nothing, since this answer is nested too deep"
        if missing:
            notes["no_such_fields"] = missing
            which = (
                "one of the `fields`" if len(missing) == 1 else f"{len(missing)} of the `fields`"
            )
            said = (f". It doesn't have {which} (no_such_fields counts them from 1). In it are: "
                    f"{', '.join(there) or 'none'}")  # fmt: skip
    elif fields and body is not None:
        said = ". `fields` did nothing, since this answer isn't JSON"
    text = body if isinstance(body, str) else json.dumps(body, ensure_ascii=False, default=str)
    if len(text) > RESULT_CHARS:
        body, cuts = (
            picking.fit(body, RESULT_CHARS) if isinstance(body, dict | list) else (None, [])
        )
        if body is None:  # it is text, or nothing in it can be left out
            body = text[:RESULT_CHARS]
            if not answer.get("truncated"):
                said += ". It was too long, so mi shows its start"
        else:
            notes["cut"] = cuts[: picking.MOST_CUTS]
            if more := len(cuts) - picking.MOST_CUTS:
                notes |= {"more_cuts": more} if more > 0 else {}
            parts = [f"the first {cut['shown']:,} of {cut['of']:,} {'characters' if 'text' in cut else 'items'}"
                     + (f" of {cut['at'][:100]}" if cut["at"] else "") for cut in cuts[:3]]  # fmt: skip
            if more := len(cuts) - len(parts):
                parts.append(f"less of {more:,} more place{'s' if more > 1 else ''}")
            said += (f". It was too long, so mi shows {' and '.join(parts)}. To see the rest, ask the site for fewer "
                     "at once, or name the `fields` you need")  # fmt: skip
        answer = {**answer, "truncated": True}
    if "body" in answer:
        answer = {**answer, "body": body}
    if notes:
        answer = {**answer, "mi": {**answer.get("mi", {}), **notes}}
    return answer, said


def _checked(config: Config, args: Any) -> dict[str, Any]:
    """The arguments as `http_request` takes them, or why not."""

    def bad(why: str, code: str = "bad_args") -> ToolError:
        return ToolError(code, why)

    if not isinstance(args, dict):
        raise bad("arguments must be an object")
    if unknown := set(args) - ARGS:
        raise bad(f"unknown argument(s): {', '.join(sorted(map(str, unknown)))}")
    method, url, names = (args.get(k) for k in ("method", "url", "secret"))
    if method not in METHODS:
        raise bad(f"`method` is one of {', '.join(METHODS)}")
    if not isinstance(url, str) or not 0 < len(url) <= MAX_URL:
        raise bad(f"`url` is the whole address, at most {MAX_URL} characters")
    names = names if isinstance(names, list) else [names]
    if not 1 <= len(names) <= MAX_KEYS or not all(isinstance(n, str) and n.strip() for n in names):
        raise bad("`secret` is the name of the key to use, as list_secrets shows it, or a list of up "
                  f"to {MAX_KEYS} for an API that wants several. mi only makes calls that need one")  # fmt: skip
    names = [name.strip() for name in names]
    if len({*names}) < len(names):
        raise bad("`secret` names a key twice")
    for name in names:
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
    fields = args.get("fields")
    if fields is not None and not (
        isinstance(fields, list) and 1 <= len(fields) <= picking.MAX_FIELDS
        and all(isinstance(f, str) and f.strip() and len(f) <= picking.MAX_FIELD for f in fields)
    ):  # fmt: skip
        raise bad('`fields` is a list of names in a JSON answer, such as ["number", "user.login"], of at most '
                  f"{picking.MAX_FIELDS}")  # fmt: skip
    text = json.dumps(data) if data is not None else body or ""
    if len(text) > MAX_BODY:
        raise bad(f"the body is over {MAX_BODY:,} characters", "body_too_long")
    if web.placeholders(text):
        # a site that sends a body back would make a fast way to test guesses at a short value
        raise bad("call_api puts the key where its config says, in a header or the URL; run_task can "
                  "put one in a body", "secret_in_body")  # fmt: skip
    return {"method": method, "url": url, "auth": names, "headers": headers,
            **({"json": data} if data is not None else {}),
            **({"body": body} if body is not None else {})}  # fmt: skip


def _asks(service, config: Config, names: list[str]):
    """The user's dialog, and after a yes one more look at the config."""

    def ask(*question) -> bool | None:
        answer = service.confirm(*question) if service.confirm else None
        if answer is True:
            check_unchanged(service, config, names, "sent")
        return answer

    return ask


def check_unchanged(
    service, config: Config, names: list[str], done: str, command: str = ""
) -> None:
    """The user may have taken a key away, or the command that gets it, or a server's
    certificate, or changed what one may do, or locked it, since this call read the config: while a dialog was open, say. `names`: secrets, keys of
    env files and whole entries, databases and mailboxes."""

    def settings(now: Config) -> list:
        sources = {**now.secrets, **now.envfiles, **now.databases, **now.mail}
        used = [sources.get(name.partition(".")[0]) for name in names]
        return [now.security, now.tools, now.commands.get(command), *used]

    broken = service.sync()
    if broken and broken["data"]["error"] == "client_changed":
        from mi_bot.clients import ClientChanged

        raise ClientChanged("the user changed what this client may use, so this wasn't sent")
    if broken or settings(service.config) != settings(config):
        raise ChangedMeanwhile(f"mi's config changed meanwhile, so nothing was {done}; try again")
    service.uses.may(names, of=Thing("commands", command) if command else None)


def _each(answers: list[Answer]) -> str:
    """Every answer, with the method it was to: after a 307 the change is sent again, and after a
    303 only a page is asked for, so one status alone can't say whether the change was made."""
    return "the site answered " + ", then ".join(f"the {a.method} with {a.status}" for a in answers)


def _redirected(answers: list[Answer]) -> int:
    """How the request itself was last sent on: 303, say, once a change has been made."""
    return [a.status for a in answers if a.method == answers[0].method][-1]


def _failed(ctx: ToolContext | None, status: str, why: str, code: str):
    """A call that ended with no answer to return, and what is known of what it sent. An agent
    that is told nothing was sent may send it again, so that has to be true."""
    answers = ctx.answers if ctx is not None else []
    data: dict[str, Any] = {"error": code}
    if answers and 300 <= answers[-1].status < 400:  # it was on its way to somewhere else
        data["redirected_with"] = _redirected(answers)
        why = f"{_each(answers)}, which sends on to another address, and then: {why}"
    elif answers and ctx.state.get("renewing"):  # a read, to be sent again with a new token
        why = f"{_each(answers)}, so mi tried again with a new token, and then: {why}"
    elif answers:  # it arrived, whatever broke while mi read the answer
        why = f"{_each(answers)}, and mi couldn't read the answer: {why}"
    pending = ctx.state.get("unanswered") if ctx is not None else None
    if pending and pending not in READ_ENTRIES:
        data["error"] = "outcome_unknown"
        why += f". So this {pending} may have arrived or not: check before you repeat it"
        status = "error"
    return status, why, data
