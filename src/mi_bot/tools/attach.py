"""mi's fill: the secret a call left out, when exactly one fits.

A small model sometimes forgets the one thing mi is for. It calls the API without `auth`,
or submits a form without the secret's field. When exactly one secret may go there, mi
adds it as if the model had written it.

What keeps the fill from doing more than the model could:
- The egress policy is asked first (`permits`). The fill only puts a secret where the
  model itself could have put it, and every check after it runs as usual.
- Every secret that may go there competes: issued handles and `confirm` secrets too.
  When the task names one, only that one may be filled.
- Some secrets are never filled: an issued handle, a `confirm` secret (one with
  destructive power stays one the model must ask for), and for `auth`, a
  `response = "status"` one.
- An `http_request` that already carries a secret placeholder is left alone, and so is
  a call the model retries without the `auth` it first sent. That is how the model
  makes an unauthenticated call on purpose. No secret value is ever consulted: whether
  mi fills (a 200 rather than a 401) would then answer a guess at it.
- A write is filled only when the task names the secret or points at that URL. Writes
  are POST, PUT, PATCH and DELETE, and every form submit, but not a GraphQL query, to a
  secret with a GRAPHQL-READ entry there. A forgotten secret on a write the task never
  asked for stays harmless.

The tool records each fill in `ctx.attached` once the request has passed its checks.
From there it reaches the result's `data.mi.attached`.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from mi_bot.config import SecretSpec
from mi_bot.policy import PolicyError, path_within
from mi_bot.tools import web
from mi_bot.tools.base import ToolContext

# Fields a person types a value into. Hidden fields, choices and buttons are never filled.
TEXT_FIELDS = {"text", "password", "email", "tel", "search", "url", "textarea"}


def _competitors(ctx: ToolContext, slot: str, method: str, url: str) -> list[str]:
    """Every secret this task may put in `slot` at `url`, issued and `confirm` ones too."""
    return sorted(n for n in ctx.policy.authorized if ctx.policy.permits(n, slot, method, url))


def _named(ctx: ToolContext, slot: str) -> set[str]:
    """The configured secrets for this slot that the task names (agent._named_in_task)."""
    secrets = ctx.config.secrets
    return {n for n in ctx.state.get("named") or () if n in secrets and slot in secrets[n].inject}


def _fillable(
    ctx: ToolContext, slot: str, method: str, url: str, competitors: list[str]
) -> list[str]:
    """The competitors mi may add: only named ones if the task names any for this slot,
    and never an issued handle or a `confirm` secret, but for a read with one that asks only
    before changes."""
    secrets = ctx.config.secrets
    named = _named(ctx, slot)
    picks = [n for n in competitors if n in named] if named else competitors
    return [
        n
        for n in picks
        if n in secrets
        and (
            not secrets[n].confirm
            or (secrets[n].confirm == "changes" and ctx.policy.reads(n, method, url))
        )
    ]


def _strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def _placed(value: Any) -> set[str]:
    """The secrets the model already put in, by placeholder. Never by value: matching a
    value, even a visible one (a hidden value overlapping it masks it), would let the
    fill's outcome answer a guess at a hidden one."""
    return {name for text in _strings(value) for name in web.placeholders(text)}


def _points_at(urls: list[str], task_urls: list[str]) -> bool:
    """Whether a URL in the task or its context is one of these URLs, or a path above it.
    A bare origin points at nothing: an API base URL in a context is not a request to
    write anywhere under it."""
    for url in urls:
        for given in task_urls:
            try:  # origins as the policy reads them: API.github.com:443 is api.github.com
                call, g = urlsplit(url), urlsplit(given)
                same = web.origin(url) == web.origin(given)
            except ValueError:  # "http://[::1" from a caller's text
                continue
            prefix = g.path.rstrip("/")
            if prefix and same and path_within(call.path, prefix):
                return True
    return False


def _write_asked(ctx: ToolContext, name: str, urls: list[str]) -> bool:
    """Whether the task asked for a write with this secret here: it names the secret, or
    points at one of these URLs."""
    named = name in (ctx.state.get("named") or ())
    return named or _points_at(urls, ctx.state.get("task_urls") or [])


def _header(spec: SecretSpec) -> str:
    """The request header a secret's auth sets, lowercased."""
    return spec.auth.split(":", 1)[1].lower() if ":" in spec.auth else "authorization"


def _acts_as(ctx: ToolContext, args: dict[str, Any], kind: str | None, body: str | None) -> str:
    """`web.acts_as` for a call with no secret in it yet, whichever would be added."""
    headers = dict(args.get("headers") or {})
    if kind and not web.declared_type(headers):
        headers["Content-Type"] = kind
    slots = [(name, "auth") for name in ctx.policy.authorized]
    try:
        return web.acts_as(ctx, slots, args["method"], args["url"], headers, (body or "").encode())
    except (PolicyError, ValueError):  # not a read: a key that may only read isn't added to it
        return args["method"]


def auth_for(
    ctx: ToolContext, args: dict[str, Any], kind: str | None, body: str | None
) -> str | None:
    """The secret to put in `auth` for an `http_request` the model sent without one. `kind` and
    `body`: how its body is sent, if the model's headers don't say, and its text."""
    method, url = args["method"], args["url"]
    if args.get("auth") is not None or _placed(args):
        return None
    if (method, url) in ctx.state.get("sent_with_auth", ()):
        return None  # the model sent auth here itself, and now retries without: its choice
    method = _acts_as(ctx, args, kind, body)
    competitors = _competitors(ctx, "auth", method, url)
    taken = {key.lower() for key in args.get("headers") or {}}
    if any(_header(ctx.policy.specs[n]) in taken for n in competitors):
        return None  # the model set that header itself
    # one answer: the one competitor the task names, or else the only competitor at all
    deciding = [n for n in competitors if n in _named(ctx, "auth")] or competitors
    picks = _fillable(ctx, "auth", method, url, competitors)
    if len(deciding) != 1 or picks != deciding:
        return None
    name = picks[0]
    if ctx.config.secrets[name].response == "status":
        return None  # it would hide the reply of a read the model may have meant as public
    if not ctx.policy.reads(name, method, url) and not _write_asked(ctx, name, [url]):
        return None  # a write the task didn't point at stays the model's own
    return name


def _words(text: str) -> set[str]:
    """Lowercase words, with camelCase and punctuation split: streetAddress, E-mail:"""
    return set(re.findall(r"[a-z0-9]+", re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text).lower()))


def _page_ok(ctx: ToolContext, name: str, form: Any, page_url: str) -> bool:
    """Whether a form on this page may have `name` matched to its fields.

    The page must be one the secret is allowed for, or the action must sit under the
    page's own path (/checkout posting to /checkout/submit). A page elsewhere, even on
    the same site, could post to an allowed action and label a field to attract a secret.
    """
    if web.origin(page_url) != web.origin(form.action):
        return False
    if ctx.policy.permits(name, "form", "POST", page_url):
        return True
    page = urlsplit(page_url).path.rstrip("/")
    # as the policy compares paths: a "../" or an encoded separator never sits under it
    return bool(page) and path_within(urlsplit(form.action).path, page + "/")


def _target(form: Any, fields: dict[str, str], rivals: list[str], name: str) -> str | None:
    """The one open field secret `name` matches, if that field matches no rival.

    A secret matches a field when every word of its name is among the words of the
    field's name and label ("address" and "Street address"). A field is open when it
    takes typed text and neither the page nor the model gave it a value.
    """
    open_fields = [
        f
        for f in form.fields
        if f["type"] in TEXT_FIELDS and not f["value"] and not fields.get(f["name"], "").strip()
    ]
    need = set(name.split("_"))
    found = [f for f in open_fields if need <= _words(f"{f['name']} {f['label']}")]
    if len(found) != 1:
        return None
    words = _words(f"{found[0]['name']} {found[0]['label']}")
    if [n for n in rivals if set(n.split("_")) <= words] != [name]:
        return None
    return found[0]["name"]


def form_fills(
    ctx: ToolContext, form: Any, fields: dict[str, str], page_url: str
) -> tuple[dict[str, str], list[dict[str, str]]]:
    """The fields to submit, the model's plus each secret's field it left out when the
    match is one-to-one, and what mi added. Run once the model's field names are known
    to be the form's. A form submit is a write, so the task must name the secret or point
    at the page or its action."""
    if form.method != "POST":
        return fields, []
    rivals = _competitors(ctx, "form", "POST", form.action)
    placed = _placed(fields)
    out, fills = dict(fields), []
    for name in _fillable(ctx, "form", "POST", form.action, rivals):
        if name in placed or not _page_ok(ctx, name, form, page_url):
            continue
        if not _write_asked(ctx, name, [page_url, form.action]):
            continue
        if field := _target(form, out, rivals, name):
            out[field] = f"{{{{secret:{name}}}}}"
            # the page's own field name: agent.py shortens an odd one for the caller
            fills.append({"secret": name, "tool": "fill_form", "to": f"field:{field}"})
    return out, fills


def field_hints(ctx: ToolContext, form: Any, fields: dict[str, str], page_url: str) -> list[str]:
    """For a field name the form doesn't have whose value is a lone {{secret:NAME}}: where
    that secret goes. It is said in the error rather than moved, so the model still reads
    the form's fields. Moving it silently let an order go out without the city (eval,
    2026-12-17). The model chose the secret, so a `confirm` one gets a hint too."""
    if form.method != "POST":
        return []
    rivals = _competitors(ctx, "form", "POST", form.action)
    known = {f["name"] for f in form.fields}
    hints = []
    for key, value in fields.items():
        m = web.PLACEHOLDER.fullmatch(value.strip())
        if key in known or not m or m.group(1) not in rivals:
            continue
        name = m.group(1)
        if _page_ok(ctx, name, form, page_url) and (field := _target(form, fields, rivals, name)):
            hints.append(f"{{{{secret:{name}}}}} goes in {field!r}")
    return hints
