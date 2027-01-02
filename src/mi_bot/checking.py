"""Whether a site still accepts a secret (docs/sdlc/ask-for-a-key/spec.md K2).

Two ways to know: what the sites a task called answered to the requests that carried it
(`rejected`), and one request made to find out (`check`). Only verdicts, names and HTTP
status codes come out of either, never a value or a response's text.
"""

from __future__ import annotations

import functools
import secrets as pysecrets
import threading
import time
from typing import Any

from mi_bot import asking, exchange, faults
from mi_bot.config import Config, split_entry
from mi_bot.policy import EgressPolicy, PolicyError
from mi_bot.scrub import Scrubber
from mi_bot.secrets.base import GivenUp, SecretError
from mi_bot.secrets.broker import SecretBroker
from mi_bot.tools import web
from mi_bot.tools.base import Answer, Cancelled, ToolContext, ToolError

REFUSED = (401, 403)
HIDDEN = (401, 403, 404)  # what a site answers without a key: GitHub's private pages are 404s


def rejected(answers: list[Answer], config: Config) -> list[dict[str, Any]]:
    """The secrets a site refused, judged by each request that carried one, each redirect hop
    its own: a site that answers 401 after a redirect dropped the secret never saw it. A
    later success with it at that site clears it. A request with a credential in its auth
    slot is refused for that one, not for an address in its body."""
    from mi_bot.agent import _site_of

    found: dict[tuple[str, str], int] = {}
    for answer in answers:
        site = _site_of(answer.url)
        names = {n for n, _ in answer.carried if not n.startswith("issued_")}
        if answer.status in REFUSED:
            auth = {n for n, slot in answer.carried if slot == "auth"}
            found.update({(n, site): answer.status for n in (names & auth if auth else names)})
        elif answer.status < 400:
            for name in names:
                found.pop((name, site), None)
    return [{"secret": n, "site": s, "status": code} for (n, s), code in sorted(found.items())]


def rejected_sentence(
    refused: list[dict[str, Any]], config: Config, person: bool, *, together: bool = False
) -> str:
    """What a result that isn't ok says about `rejected`: the first one, and what to do.
    `together`: one request carried them all, so nobody can tell which of them it was."""
    first = refused[0]
    names = [r["secret"] for r in (refused if together else refused[:1])]
    may = "may have expired" if first["status"] == 401 else "may have expired or lack permission"
    which = "one of which" if len(names) > 1 else "which"
    renew = {name: _what_helps(config, name, first["status"], person) for name in names}
    how = [*dict.fromkeys(renew.values())]
    if len(how) > 1:
        how = [f"for {name}, {way}" for name, way in renew.items()]
    return (f"{first['site']} answered {first['status']} to a request with {' and '.join(names)}, "
            f"{which} {may}: {'; '.join(how)}.")  # fmt: skip


def _what_helps(config: Config, name: str, status: int, person: bool) -> str:
    spec = config.secrets.get(name)  # none for a key of an env file
    if spec is None or spec.exchange is None:
        return asking.renew_with(config, name, person=person)
    # the site was sent a token, so the key itself still works
    may = "what the token may do is set where the key was issued, and in mi's config"
    if status == 401:
        return f"mi gets a new token for the next request, so try once more. If it fails too, {may}"
    return may


def check(service, args: Any, cancel: threading.Event | None = None) -> dict[str, Any]:
    """`check_secret`: one GET with the secret and one without, compared. No model runs."""
    config = service.config
    scrub = Scrubber(config.security.scrub_high_entropy)
    result = _check(service, config, scrub, args, cancel or threading.Event())
    # a secret's name or its site can hold the value too (`password`); the rest is mi's own
    result["summary"] = scrub.scrub_text(result["summary"])
    for key in {"name", "site"} & result["data"].keys():
        result["data"][key] = scrub.scrub_text(result["data"][key])
    return result


def _check(service, config, scrub: Scrubber, args: Any, cancel: threading.Event) -> dict[str, Any]:
    from mi_bot.agent import _site_of, authorize
    from mi_bot.service import contract

    if not isinstance(args, dict) or not isinstance(args.get("name"), str):
        return contract("error", "`name` is a secret's name, as list_secrets shows it",
                        {"error": "bad_args"})  # fmt: skip
    name, url, with_it = args["name"].strip(), args.get("url"), None
    try:
        if name in config.envfiles:
            raise PolicyError("unknown_secret", f"{name} is an env file: name one key, {name}.KEY")
        _, specs, entries = authorize(config, [name], service.caller == "person")
        spec = specs[name]
        if "auth" not in spec.inject:
            raise PolicyError("slot_not_allowed", f"{name} isn't sent as a request's credential, "
                              "so a request can't tell whether it is accepted")  # fmt: skip
        readable = [u for method, u in map(split_entry, spec.allow_urls) if method in (None, "GET")]
        if spec.allow_urls and not readable:
            raise PolicyError("method_not_allowed", f"mi checks a key with a GET, and {name} may "
                              f"not be sent with one (allowed: {', '.join(spec.allow_urls)})")  # fmt: skip
        if url is None and len(readable) == 1:
            url = readable[0]
        if not isinstance(url, str):
            raise PolicyError("url_needed", f"give `url`: a page that needs {name}, under one of "
                              "its allowed_urls")  # fmt: skip
        with_it = _status(service, config, scrub, name, url, specs, entries, cancel, auth=name)
        without = _status(service, config, scrub, name, url, specs, entries, cancel, auth=None)
    except (PolicyError, ToolError) as exc:
        return contract("error", str(exc), {"error": exc.code})
    except (Cancelled, GivenUp):
        return contract("error", "the call was cancelled", {"error": "cancelled"})
    except SecretError as exc:
        said = str(exc)
        if exc.code == "exchange_refused":  # the key's own server said no: that is the answer
            return contract("ok", said, {"name": name, "site": _site_of(spec.exchange.url),
                                         "verdict": "rejected", "exchange": "refused"})  # fmt: skip
        if with_it is not None:  # the second request failed, and the first one had the key
            said += f". Before that, it answered the GET with {name} with {with_it}"
        return contract("needs_user" if exc.needs_user else "error", said, {"error": exc.code})
    except TimeoutError:
        return contract("error", "the site didn't answer in time", {"error": "timeout"})
    except OSError as exc:
        return contract("error", f"the request failed ({faults.why(exc)})",
                        {"error": "network"})  # fmt: skip
    except Exception as exc:  # noqa: BLE001 - http.client's quote what the site sent, key included
        return contract("error", f"the site's answer couldn't be read ({faults.why(exc)})",
                        {"error": "network"})  # fmt: skip
    site, person = _site_of(url), service.caller == "person"
    if with_it == 401 or (with_it == 403 and without != 403):
        verdict = "rejected"
        said = (
            f"{site} refused {name} ({with_it}): {asking.renew_with(config, name, person=person)}"
        )
        if spec.exchange:
            said = (f"{_site_of(spec.exchange.url)} gave mi a token for {name}, so the key works, but {site} "
                    f"refused the token ({with_it}): {_what_helps(config, name, 403, person)}")  # fmt: skip
    elif 200 <= with_it < 300 and without in HIDDEN:
        verdict, said = "accepted", f"{site} accepts {name} ({with_it} with it, {without} without)"
    else:
        verdict = "unclear"
        said = (f"can't tell: {site} answered {with_it} with {name} and {without} without it. Use "
                "a URL that only answers with the key, such as one for the account's details")  # fmt: skip
    return contract("ok", said, {"name": name, "site": site, "verdict": verdict,
                                 "with": with_it, "without": without,
                                 **({"exchange": "ok"} if spec.exchange else {})})  # fmt: skip


def swap(service, name: str) -> None:
    """One exchange for `mi secrets test NAME`, and nothing sent to an API. Raises what says why
    there is no token."""
    config, scrub = service.config, Scrubber("off")
    ctx = _context(service, config, scrub, name, config.secrets, set(), auth=name)
    try:
        ctx.broker.get(name, "check_secret", "")
    finally:
        ctx.broker.wipe()


def redeem(service, name: str, code: str, verifier: str, redirect: str) -> str:
    """What the browser of `mi secrets login NAME` brought, for the refresh token to store."""
    config = service.config
    ctx = _context(service, config, Scrubber("off"), name, config.secrets, set(), auth=name)
    try:
        return exchange.redeem(ctx, config.secrets[name], code, verifier, redirect)
    finally:
        ctx.broker.wipe()


def _status(
    service,
    config,
    scrub_all,
    name: str,
    url: str,
    specs,
    entries,
    cancel: threading.Event,
    *,
    auth: str | None,
) -> int:
    """How `url` answers a GET, through a task's own checks: the allowlist, the confirmation,
    the pinned address, and no redirect that would take the secret off its URLs. `scrub_all`
    learns the value."""
    ctx = _context(service, config, scrub_all, name, specs, entries, auth=auth, cancel=cancel)
    if auth:  # the question, and a token, take a while
        from mi_bot.calling import check_unchanged

        ctx.state["unchanged"] = functools.partial(check_unchanged, service, config, [auth])
    try:
        return web.send(ctx, web.prepare(ctx, "check_secret", "GET", url, auth=auth)).status
    finally:
        ctx.broker.wipe()


def _context(
    service,
    config,
    scrub_all,
    name: str,
    specs,
    entries,
    *,
    auth: str | None,
    cancel: threading.Event | None = None,
) -> ToolContext:
    kw = service.runner_kw
    task_id, allowed = pysecrets.token_hex(8), {name} if auth else set()
    scrub_hidden = Scrubber("off")
    broker = SecretBroker(config, service.stores, allowed, scrub_all, service.confirm, service.log,
                          task_id, hidden=scrub_hidden, specs=specs, entries=entries,
                          record=service.uses, tokens=service.tokens)  # fmt: skip
    policy = EgressPolicy(config, scrub_all, allowed, kw.get("resolver"), specs)
    # a confirmation may wait for another dialog first
    waits = config.limits.queue_seconds + config.limits.confirm_seconds
    deadline = time.monotonic() + 2 * config.limits.http_seconds + waits
    ctx = ToolContext(config, policy, broker, scrub_all, scrub_hidden, deadline, task_id,
                      service.uses, cancel or threading.Event(), service.log, kw.get("ssl_context"))  # fmt: skip
    ctx.state["fresh_token"] = True  # one that mi has says nothing of the key itself
    return ctx
