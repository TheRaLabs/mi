"""Shared HTTP machinery for http_request, inspect_form and fill_form.

Responsibilities, in order of a request:

1. Placeholders `{{secret:NAME}}` are found and each is checked against the slot it sits
   in and the destination URL (policy.check_slot) *before* any secret is fetched.
2. Model-written content is scanned for literal secret values (policy.check_literals).
   Once the task has used a secret limited to some methods, every later write must be one
   that secret allows (policy.check_limits), and no request may hide another method.
   A POST where a GRAPHQL-READ entry applies is judged by its body (`acts_as`).
3. Secrets are fetched (broker: confirmation, just in time) and substituted. One that goes in
   the URL's query isn't added here: `_send` does that as the request leaves, and every other
   address (the record's, a dialog's, a result's) is the one without it. A key with an exchange
   is swapped for a token at this step (exchange.py), so never for a request that is refused.
4. The host is resolved once, checked, and the connection pinned (net.exchange).
5. Redirects are followed by hand: a secret-bearing request is only re-sent if the new
   URL passes the same slot checks (an https->http downgrade never does); otherwise the
   redirect is reported, not followed.
6. Responses: Set-Cookie goes into a per-task, per-origin cookie jar the model never
   sees; credential-looking JSON values are replaced by a handle (`issued_N`) the model
   can use but not read; the rest is scrubbed of everything the model must not see.
"""

from __future__ import annotations

import contextlib
import dataclasses
import functools
import html.parser
import json
import math
import re
import secrets
from collections.abc import Callable, Collection, Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, quote, quote_plus, unquote, unquote_plus, urljoin, urlsplit

from mi_bot import certs, cursors, decoding, graphql, heads, ids, net
from mi_bot.config import (
    GRAPHQL_READ,
    READ_ENTRIES,
    READ_METHODS,
    REROUTES,
    SecretSpec,
    split_entry,
)
from mi_bot.ids import SENSITIVE_KEY
from mi_bot.locking import Locked
from mi_bot.policy import PolicyError, UrlRule, origin, split_url
from mi_bot.scrub import Distinct, Scrubber, is_credential, is_label
from mi_bot.tools import changes
from mi_bot.tools.base import Answer, Cancelled, ToolContext, ToolError
from mi_bot.uses import Use

# A secret's name, or an [envfiles] key's: NAME.KEY
# Spaces only, never \s: the checks read JSON as text, where a newline is a backslash and an n,
# and the value is put into the parsed data, where it is a newline. A placeholder that only one
# of the two could see would put a secret where no check had looked.
PLACEHOLDER = re.compile(
    r"\{\{ *secret:([a-z][a-z0-9_]{0,31}(?:\.[A-Za-z_][A-Za-z0-9_]{0,63})?) *\}\}"
)
# For numbers, only a key that *ends* in a credential word: otp, pin, session_token...
# but not total_tokens, prompt_tokens or session_count.
CREDENTIAL_WORD_KEY = re.compile(
    r"(^|[_-])(otp|pin|code|token|secret|password|passcode|passwd|session|session_?id|key|jwt)$",
    re.I,
)
STRIP_RESPONSE_HEADERS = {"set-cookie", "authorization", "www-authenticate", "proxy-authenticate"}
FORBIDDEN_REQUEST_HEADERS = {
    "authorization", "proxy-authorization", "host", "cookie", "content-length",
    "transfer-encoding", "connection", "upgrade", "te", "expect",
    # these would let a reflected credential come back sliced, compressed or in other letters, past
    # the scrubber. A site can take the same from elsewhere (`?charset=`): decoding.py is for that
    "accept-encoding", "accept-charset", "range", "if-range", "request-range",
}  # fmt: skip
MAX_REDIRECTS = 5
# Ways to ask a server for another method than the request's own: these headers, or a field
# with such a name in the query, a form or a JSON body (Rails, Laravel, Symfony, Express).
# With any punctuation around it: PHP reads ".method" as "_method", and Rack "[_method]".
_OVERRIDE = re.compile(
    r"(?:[^a-z0-9]+method"
    r"|[^a-z0-9]*x[^a-z0-9](?:http[^a-z0-9]method(?:[^a-z0-9]override)?|method[^a-z0-9]override))"
    r"(?![a-z0-9_])"
)
_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")  # a header's name (RFC 9110)
_FIELD_VALUE = re.compile(r"[\t\x20-\x7e\x80-\xff]*")  # and its value, as http.client writes it
_UNFOLLOWED = {  # why a redirect wasn't, by the code of what refused it
    "not_approved": "it would send the change to another address, and the user is asked before each one",
    "bad_url": "its address can't be sent as the site wrote it",
    "key_in_url": "its address has the key, or another value under its name, where mi didn't put it",
}
_HALF_ESCAPE = re.compile(r"(?:%[0-9A-Fa-f]?|&#?\w*)$")  # at the end of an answer that was cut
# JSON's escapes, or half of one at the end of a text that was cut off
_JSON_ESCAPES = re.compile(r'((?:\\u[0-9A-Fa-f]{4}|\\["\\/bfnrt])+)|\\(?:u[0-9A-Fa-f]{0,3})?\Z')
_JSON_TYPE = re.compile(r"[\w.-]+/(?:json|[\w.-]+\+json)")
_URLENCODED = re.compile(r"^[\w.\-]+=[^&\s]*(?:&[\w.\-]+=[^&\s]*)*$")


# What is left of a placeholder the model got wrong, once the right ones are taken out:
# a brace missing, a capital letter, a space. Sent as written, it would reach the site as
# text, and the task would report success with the wrong data (eval, 2026-12-17).
# Its whole shape is required, with a doubled brace on at least one side, so a GraphQL
# alias ("{ secret: viewer }") or a YAML mapping ("{secret: abc}") is sent as written.
# "secrets:" is a likely slip ("the Secrets list"); "secrets." is not matched, since a
# GitHub Actions workflow in a body says ${{ secrets.TOKEN }}.
BROKEN_PLACEHOLDER = re.compile(r"\{\{?\s*secrets?\s*:\s*\w+\s*\}\}?", re.I)


# Once the valid placeholders are out, an opening "{{secret:" is never ordinary text, however
# it ends: a cut-off "{{secret:address", or a name mi can't read ("street-address").
_BROKEN_OPENING = re.compile(r"\{\{\s*secrets?\s*:", re.I)


def broken_placeholder(text: str) -> bool:
    """Whether `text` holds a placeholder the model got wrong, once the right ones are out."""
    rest = PLACEHOLDER.sub("", text)
    if _BROKEN_OPENING.search(rest):
        return True
    return any("{{" in m[0] or "}}" in m[0] for m in BROKEN_PLACEHOLDER.finditer(rest))


def placeholders(text: str) -> list[str]:
    return PLACEHOLDER.findall(text)


def substitute(text: str, values: dict[str, str]) -> str:
    return PLACEHOLDER.sub(lambda m: values[m.group(1)], text)


def declared_type(headers: dict[str, str] | None) -> str:
    """The media type a request's own headers declare, lowercased; "" if none."""
    for key, value in (headers or {}).items():
        if key.lower() == "content-type":
            return value.split(";", 1)[0].strip().lower()
    return ""


def substitute_obj(data: Any, values: dict[str, str]) -> Any:
    if isinstance(data, str):
        return substitute(data, values)
    if isinstance(data, dict):
        return {substitute(k, values): substitute_obj(v, values) for k, v in data.items()}
    if isinstance(data, list):
        return [substitute_obj(v, values) for v in data]
    return data


def _pair_names(text: str) -> list[str]:
    """The field names of a query or a form body. Some servers split at ";" too."""
    return [unquote_plus(pair.split("=", 1)[0]) for pair in re.split("[&;]", text)]


_ESCAPED = {a + b: chr(int(a + b, 16)) for a in "01234567" for b in "0123456789abcdefABCDEF"}


def _unescaped(text: str, plus: Callable[[str], str] = unquote_plus) -> str:
    """`text` with its %-escapes read, and those that this makes, until there are none: a proxy may have
    read it once already. In one pass, since whoever wrote it says how often: `%3%3%35` is a 5."""
    if "%" in text:
        out: list[str] = []
        for letter in text:
            out.append(letter)
            while len(out) > 2 and out[-3] == "%" and (one := _ESCAPED.get(out[-2] + out[-1])):
                out[-3:] = [one]
        text = "".join(out)
    return plus(text)  # and the bytes of other letters, which make no escape


def _alike(name: str, other: str) -> bool:
    """Whether some server could take one name for the other, in a query or among the headers.
    Not every server minds case, PHP reads "api.key", "api key" and "api[key" as "api_key", CGI
    does the same to a header, and "api_key[]" is a list of that name."""

    def plain(text: str) -> str:
        return re.sub(r"[^a-z0-9]+", "", text.casefold())

    other = _unescaped(other)
    return plain(name) in (plain(other), plain(other.partition("[")[0]))


def filled(spec: SecretSpec, headers: dict[str, str], url: str) -> str:
    """The header or query name of a request that is already where mi would put this key; "" when
    the place is free."""
    kind, name = spec.place
    names = list(headers) if kind == "header" else _pair_names(urlsplit(url).query)
    return next((other for other in names if _alike(name, other)), "")


# only letters that no parser ends a boundary at, as PHP does at a comma
_MULTIPART = re.compile(r"""multipart/form-data; ?boundary=(?:([0-9A-Za-z_-]{1,70})|"([0-9A-Za-z_-]{1,70})")""", re.I)  # fmt: skip
# no `;` or `=` in a name, nor a `;` in a file's: Rack 2 takes `name="a; name=_method"` for _method
_PART = re.compile(
    rb"""\r\nContent-Disposition: form-data; name="([^"\\\r\n%;=]*)"(?:; filename="([^"\\\r\n;]*)")?(?:; filename\*=utf-8''([A-Za-z0-9!#$&+.^_`|~%-]*))?"""
    rb"""(?:\r\nContent-Length: ([0-9]{1,15}))?(?:\r\nContent-Type: (?!multipart)([\w.+-]+/[\w.+-]+(?:; ?[\w-]+="?[\w.+/:-]*"?){0,3}))?(?:\r\nContent-Length: ([0-9]{1,15}))?\r\n\r\n""", re.I)  # fmt: skip


@dataclass(frozen=True)
class Part:
    """One field of a form with files."""

    name: str
    file: str | None  # what it is called, if it is a file
    kind: str  # the type it says it has
    data: bytes


_ODD = re.compile(r'["\\\\\x00-\x1f\x7f-\x9f]')


def form_parts(kind: str, body: bytes) -> list[Part] | None:
    """The fields of a form with files, if it is written the one way that every parser reads alike: as browsers,
    curl and the HTTP clients of Python and Node write it. None for any other way, and if the boundary is
    anywhere but between two parts, or a length isn't the part's: where a part ends would be up to the server."""
    if (said := _MULTIPART.fullmatch(kind.strip())) is None:
        return None
    first, *parts = body.split(b"--" + (said[1] or said[2]).encode())
    if first or not parts or parts.pop() not in (b"--", b"--\r\n"):
        return None
    fields = []
    for part in parts:
        if (head := _PART.match(part)) is None or not part.endswith(b"\r\n", head.end()):
            return None
        name, file, again, one, kind_of, two = head.groups()
        data = part[head.end() : -2]
        if any(length is not None and int(length) != len(data) for length in (one, two)):
            return None
        try:
            name = name.decode("utf-8")
        except UnicodeDecodeError:
            return None
        file = None if file is None else file.decode("utf-8", "replace")
        if _ODD.search(name) or _ODD.search(file or ""):  # PHP ends either at a NUL
            return None
        if again is not None:  # its name once more, as RFC 8187 writes it, or another one
            more = unquote(again.decode("ascii"))
            if _ODD.search(more):  # what the other can't have either
                return None
            file = more if file in (None, more) else f'{file}" or "{more}'
        fields.append(Part(name, file, (kind_of or b"").decode("ascii").strip(), data))
    return fields


def _multipart_names(kind: str, body: bytes) -> list[str] | None:
    fields = form_parts(kind, body)
    return None if fields is None else [field.name for field in fields]


def _body_names(headers: dict[str, str], body: bytes) -> list[str] | None:
    """The field names a server may find in a body, or None if mi can't tell: then the caller
    refuses it. Guessing what another parser makes of an odd body is a game mi would lose."""
    for key, value in headers.items():
        if key.lower() == "content-encoding" and value.strip().lower() != "identity":
            return None
        if key.lower() == "content-type" and not changes.plain_charset(value):
            return None
    if "multipart/" in (ctype := declared_type(headers)):
        return _multipart_names(
            next(v for k, v in headers.items() if k.lower() == "content-type"), body
        )
    text = body.decode("utf-8-sig", "replace").strip()
    if "\0" in text:  # UTF-16 to a server that detects it, and the end of a name to PHP
        return None
    is_json, data = _JSON_TYPE.fullmatch(ctype) is not None, None
    if is_json or text.startswith("{"):
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            return None  # another parser may take it (comments, deeper nesting, longer numbers)
    names = list(data) if isinstance(data, dict) else []
    # Unless its type says JSON, it may be read as a form, even when it parses as JSON
    return names if is_json else names + _pair_names(text)


def overrides_method(
    url: str, headers: dict[str, str], body: bytes | None, *, unsure: bool = True
) -> bool:
    """Whether a request, as it will be sent, asks the server for another method. `unsure`:
    the answer for a body in which mi can't tell."""
    if any(_OVERRIDE.match(n.lower()) for n in [*headers, *_pair_names(urlsplit(url).query)]):
        return True
    names = _body_names(headers, body) if body else []
    if names is None:
        return unsure
    return any(_OVERRIDE.match(name.lower()) for name in names)


Slots = Collection[tuple[str, str]]  # (secret name, slot), for each that a request carries


def acts_as(ctx: ToolContext, carried: Slots, method: str, url: str, headers, body) -> str:
    """What the policy judges a request as: its method, or GRAPHQL-READ for a POST that mi has
    read as a query (next-asks G). Only where a key it carries, or a limited one in play, has
    such an entry for the URL. A POST that isn't one is refused where that is all a key allows."""
    names = {*ctx.policy.limited, *(name for name, _ in carried)}
    keys = ctx.policy.graphql_keys(names, url) if method == "POST" else []
    if not keys:
        return method
    if any(slot != "auth" for _, slot in carried):  # what mi reads isn't what it would send
        why = "it has a secret in its body"
    elif any(ctx.policy.specs[name].place[0] == "query" for name, _ in carried):
        why = "another key goes in its URL, which some servers go by before the body"
    else:
        why = graphql.not_a_read(url, headers, body)
    if not why:
        return GRAPHQL_READ
    for name in keys:
        if not any(UrlRule.parse(e).allows(method, url) for e in ctx.policy.specs[name].allow_urls):
            raise PolicyError(
                "not_a_graphql_read",
                f"{name!r} may only read at this address (GRAPHQL-READ), and mi can't tell that "
                f"this request does: {why}",
            )
    return method


def _check_limits(ctx: ToolContext, carried: Slots, method: str, url: str, headers, body) -> str:
    """What the task's limited secrets leave it: run before a secret is fetched, and again
    on what is sent, before every hop. Returns what the request acts as."""
    acts = acts_as(ctx, carried, method, url, headers, body)
    ctx.policy.check_limits(acts, url)
    if ctx.policy.limited and overrides_method(url, headers, body):
        raise PolicyError(
            "method_override",
            "this request asks the server for another method (a _method field or an override "
            "header), or has a body mi can't check for that (an odd form with files, compressed, not UTF-8, "
            "or broken JSON), and "
            f"{', '.join(map(repr, sorted(ctx.policy.limited)))} limits the methods "
            "this task may use",
        )
    # The user is asked before each change, so nothing may pass as a read, or as another change
    # than the one the dialog names. A change with a body mi can't check is theirs to judge.
    asks = changes.asking(ctx, ctx.policy.in_play)
    if asks and overrides_method(url, headers, body, unsure=method in READ_METHODS):
        raise PolicyError(
            "method_override",
            "this request asks the server for another method (a _method field or an override "
            f"header), and the user is asked before a change with {', '.join(map(repr, asks))}; send "
            "the method itself",
        )
    return acts


@dataclass
class Live:
    """What sets a message to an attached MCP server apart from other requests (attaching_site.py): its
    answer is read as it comes, however long that takes, no redirect is followed, and the caller
    has its line in the record of uses, one for each message in it."""

    uses: list[Use]
    stream: net.Stream
    cut: net.Cut
    silence: float

    def __post_init__(self) -> None:
        if not self.uses:
            raise ValueError("no key leaves without a record of it")


@dataclass
class Prepared:
    method: str
    url: str
    headers: dict[str, str]
    body: bytes | None
    secrets: dict[str, set[str]]  # secret name -> every slot it was used in
    tool: str = ""  # which tool sends it, for the record of uses
    written: tuple[str, ...] = ()  # each part of it that somebody wrote, with no value in it
    # secret name -> (query name, value), for those that go in the URL. `url` never has them
    in_url: dict[str, tuple[str, str]] = field(default_factory=dict, repr=False)
    live: Live | None = None


def prepare(
    ctx: ToolContext,
    tool: str,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body_text: str | None = None,
    body_slot: str = "body",
    content_type: str | None = None,
    auth: str | list[str] | None = None,
    render: Callable[[dict[str, str]], bytes] | None = None,
    literal_parts: list[tuple[str, str]] | None = None,
    form: dict[str, str] | None = None,
    typed: dict[str, str] | None = None,
    preset: dict[str, str] | None = None,
) -> Prepared:
    """Validate and build a request. Nothing is fetched or sent until every check passes.
    `auth`: the secret that goes where its own config says, or several (call_api)."""
    url = _sendable(url)
    keys = [auth] if auth and isinstance(auth, str) else list(auth or ())
    headers, seen = dict(headers or {}), set()
    for key, value in headers.items():
        plain = key.lower().replace("_", "-")  # as CGI and WSGI read it
        if not (_TOKEN.fullmatch(key) and _FIELD_VALUE.fullmatch(value)):
            raise ToolError(
                "bad_header",
                f"HTTP can't carry the header {key!r}: a name is letters, digits and -, and a value "
                "is one line of Latin letters",
            )
        if plain in seen or (plain != key.lower() and plain.startswith("content-")):
            raise ToolError(
                "bad_header",
                f"some servers would read the {key} header as another one: write each header once, with -",
            )
        seen.add(plain)
        if plain in FORBIDDEN_REQUEST_HEADERS:
            raise ToolError("bad_header", _not_yours(key, plain, tool, bool(ctx.config.client)))
        if REROUTES.fullmatch(plain):
            raise ToolError(
                "bad_header",
                f"some servers go to the address in the {key} header, another than the one mi checks: "
                "leave it out, and give the address you want as the URL",
            )
        if placeholders(headers[key]) or placeholders(key):
            raise ToolError("bad_header", f"secrets cannot go in headers; {_names_a_key(tool)}")
    if sum(key.lower() == "content-type" for key in headers) > 1:
        raise ToolError("bad_header", "set Content-Type once")
    # literal_parts: a GET form's values, before urlencoding hides their braces
    parts = [
        value for value, where in literal_parts or [] if where != "body"
    ]  # bytes, with no place in them
    for text in (url, body_text or "", *headers.values(), *parts):
        if broken_placeholder(text):
            raise ToolError(
                "bad_placeholder", "write a secret as {{secret:NAME}}: two braces on each side"
            )
    if placeholders(url):
        raise ToolError("secret_in_url", "secrets cannot go in URLs")

    def build(values: dict[str, str]) -> tuple[dict[str, str], bytes | None]:
        out, body = dict(headers), None
        if render is not None:
            body = render(values)
        elif body_text is not None:
            body = substitute(body_text, values).encode("utf-8")
        if content_type and body is not None and not declared_type(out):
            out["Content-Type"] = content_type  # the model's own, in any case, wins
        return out, body

    in_body = placeholders(body_text or "")
    slots = {(name, body_slot) for name in in_body} | {(name, "auth") for name in keys}
    # "0" stands for each: JSON with or without quotes around it.
    unfilled = build(dict.fromkeys(in_body, "0"))
    acts = acts_as(ctx, slots, method, url, *unfilled)
    used: dict[str, set[str]] = {}
    for name in in_body:
        ctx.policy.check_slot(name, body_slot, acts, url)
        used.setdefault(name, set()).add(body_slot)
    placed: dict[str, SecretSpec] = {}
    for name in keys:
        spec = ctx.policy.check_slot(name, "auth", acts, url)
        used.setdefault(name, set()).add("auth")
        _check_place(name, spec, headers, url, placed)
        placed[name] = spec
    # Literal values typed by the model (never the substituted ones) are checked here.
    literals = ctx.policy.check_literals(
        literal_parts
        if literal_parts is not None
        else [(url, "url"), (json.dumps(headers), "header"), (body_text or "", body_slot)],
        method,
        url,
    )
    if used and ctx.broker is None:
        raise ToolError("no_secrets", "this tool cannot receive secrets")
    # Literals the policy tolerated travel like placeholders: re-checked on every hop.
    carried = {name: set(where) for name, where in used.items()}
    for name, slot in literals:
        carried.setdefault(name, set()).add(slot)
    # Before a secret is fetched, so nobody is asked to confirm what won't be sent.
    ctx.policy.use(carried)
    slots.update(literals)
    acts = _check_limits(ctx, slots, method, url, *unfilled)
    # nobody is asked about what is locked
    ctx.uses.may([name for name, _ in slots] + _used_before(ctx))
    ctx.uses.caps.check(_counted(ctx, slots, acts))  # nor about what a limit refuses
    kind = declared_type(headers) or content_type or ""
    approved = changes.ask_first(ctx, changes.Asked(
        method, url, frozenset(n for n in carried if not _issued(n)), headers, body_text or "",
        kind, form, typed or {}, preset or {}, acts))  # fmt: skip
    host = urlsplit(url).hostname or ""
    if ctx.broker is not None:
        for name, _slot in literals:
            ctx.broker.note_use(name)
    for name in used:  # every question before any value: a no to one key is a no to the request
        if name not in approved and not _issued(name):
            ctx.broker.approve(name, tool, host)
    if any(spec.exchange for spec in placed.values()):
        ctx.policy.pin(url)  # `_send` checks both again. An address that mi won't go to is no
        ctx.policy.resolve(url)  # reason to get a token
    values = {}
    for name in used:
        values[name] = _secret_value(ctx, name, tool, host, name in approved)
    # a body that somebody else puts together (`render`) is that person's text too
    whole = body_text or (unfilled[1] or b"").decode("utf-8", "replace")
    written = (url, json.dumps(headers), whole, *parts)
    tokens = {name: values[name] for name, spec in placed.items() if spec.exchange}
    _without_tokens(tokens, written)
    headers, body = build(values)
    req = Prepared(method, url, headers, body, carried, tool, written)
    for name, spec in placed.items():
        _place(req, name, spec, values[name])
    return req


def _without_tokens(tokens: dict[str, str], texts: tuple[str, ...]) -> None:
    """Refuse a request that has the token its key was swapped for in its own text. Nobody who wrote
    that knew the token. But a token server can give one that is a piece of an address, and mi takes
    a token out of everything: the record wouldn't say where the request went."""
    known = Scrubber("off")
    for name, value in tokens.items():
        known.add(name, value)
    for name in sorted(set().union(*map(known.find, texts))):
        raise ToolError("token_in_request", f"the token that {name} was swapped for is also a part of this "
                        "request's own text, so mi couldn't record it whole; nothing was sent to the API")  # fmt: skip


def _place(req: Prepared, name: str, spec: SecretSpec, value: str) -> None:
    """Put a key where its config says it goes."""
    kind, where = spec.place
    if kind == "query":
        req.in_url[name] = where, value
        return
    req.headers[where] = auth_value(spec, value)
    if not carries(spec, value):
        raise ToolError(
            "bad_header",
            f"HTTP can't carry the value stored for {name}: it holds a line break or a letter "
            "beyond Latin ones, such as a curly quote. Store it again",
        )


def _not_yours(key: str, plain: str, tool: str, elsewhere: bool) -> str:
    """Why a header isn't the writer's to set, and what to do."""
    if plain in ("range", "if-range", "request-range"):
        more = "Ask for all of it" + (
            ", with save: true if it is long" if tool == "call_api" and not elsewhere else ""
        )
        return f"mi doesn't send {key}: a key that a site sends back could come in two halves, and mi wouldn't see it. {more}"
    if plain.startswith("accept-"):
        return f"mi doesn't send {key}: it has to read an answer as it is, to find your user's keys in it. Leave it out"
    if plain in ("authorization", "proxy-authorization"):
        return f"mi sets the {key} header itself; {_names_a_key(tool)}"
    return f"mi sets the {key} header itself: leave it out"


def _names_a_key(tool: str) -> str:
    """How a request says which key it is sent with: call_api's argument has another name."""
    if tool == "script":
        return "`mi with` puts the key in itself, in place of the made-up one"
    return f"use `{'secret' if tool == 'call_api' else 'auth'}` for credentials"


def carries(spec: SecretSpec, value: str) -> bool:
    """Whether a request can carry the value: in a URL it is percent-encoded, whatever it is."""
    return spec.place[0] == "query" or bool(_FIELD_VALUE.fullmatch(auth_value(spec, value)))


def _check_place(
    name: str, spec: SecretSpec, headers: dict[str, str], url: str, placed: dict[str, SecretSpec]
) -> None:
    """Refuse a key whose place in the request its writer filled, or another key takes: which of
    the two counts would be up to the server."""
    kind, where = spec.place
    if there := filled(spec, headers, url):
        if kind == "header":
            raise ToolError("bad_header", f"mi sets the {there} header, from {name}: leave it out")
        raise ToolError("key_in_url", f"mi puts {name} in the URL itself, as {where}: leave that name "
                        "out of the URL")  # fmt: skip
    for other, its in placed.items():
        if its.place[0] == kind and _alike(where, its.place[1]):
            said = f"the {where} header" if kind == "header" else f"{where} in the URL"
            raise ToolError("same_place", f"{other} and {name} both go in {said}, so one request "
                            "can't have both")  # fmt: skip


def _sendable(url: str) -> str:
    """The URL as it is sent, for all that is checked, shown and recorded: without its fragment, which
    stays with whoever has the URL, so in a dialog it would only mislead. Refuses one that http.client
    couldn't write, before anyone is asked about it."""
    parts = split_url(url)
    rest = parts.path + parts.query
    if not (rest.isascii() and rest.isprintable()):
        raise PolicyError(
            "bad_url",
            "percent-encode what isn't a printable ASCII character in the URL's path and query",
        )
    return parts._replace(fragment="").geturl()


def _joined(url: str, location: str) -> str:
    """Where a redirect goes, or a PolicyError if that is no address (`http://[x/`)."""
    try:
        return urljoin(url, location)
    except ValueError:
        raise PolicyError("bad_url", "the address it sends on to can't be read") from None


def _issued(name: str) -> bool:
    return name.startswith("issued_")  # a name the config can't use


def _secret_value(ctx: ToolContext, name: str, tool: str, host: str, approved: bool) -> str:
    issued = ctx.state.get("issued_values", {})
    if name in issued:
        return issued[name]
    return ctx.broker.get(name, tool, host, approved=approved)


def auth_value(spec: SecretSpec, value: str) -> str:
    """What the key's header says."""
    import base64

    if spec.auth == "bearer":
        return f"Bearer {value}"
    if spec.auth == "basic":
        token = base64.b64encode(f"{spec.basic_user}:{value}".encode()).decode()
        return f"Basic {token}"
    return spec.auth_prefix + value


def _with_keys(url: str, in_url: list[tuple[str, str]]) -> str:
    """The URL as it is sent, with the keys that go in its query. For net.exchange alone: this
    text is never kept."""
    if not in_url:
        return url
    parts = urlsplit(url)
    pairs = [f"{name}={quote(value, safe='')}" for name, value in in_url]
    return parts._replace(query="&".join(filter(None, (parts.query, *pairs)))).geturl()


def _without_keys(url: str, in_url: list[tuple[str, str]]) -> str:
    """A redirect's address without the keys mi had put in this request's URL, which a site often
    repeats. mi adds them again once the address passed its checks. An address that still has
    one, or another value under its name, isn't followed: mi can't say what it would send."""
    if not in_url:
        return url

    def ours(pair: str) -> bool:
        name, _, said = pair.partition("=")
        return any(
            _alike(where, name) and value in (said, unquote(said), unquote_plus(said))
            for where, value in in_url
        )

    parts = urlsplit(url)
    pairs = parts.query.split("&")
    if any(map(ours, pairs)):
        url = parts._replace(query="&".join(p for p in pairs if not ours(p))).geturl()
    known = Scrubber("off")
    for _, value in in_url:
        known.add("key", value)
    names = _pair_names(urlsplit(url).query)
    if known.spans(url) or any(_alike(where, name) for where, _ in in_url for name in names):
        raise PolicyError("key_in_url", "the address has the key where mi didn't put it")
    return url


def _cookie_jar(ctx: ToolContext) -> dict[tuple, dict[str, str]]:
    return ctx.state.setdefault("cookies", {})


def send(ctx: ToolContext, req: Prepared) -> net.HttpResult:
    """`_send`, once it is this request's turn: call_api has only so many at once (C6).

    A 401 to a token that mi had from an earlier request may only mean that it was withdrawn. mi
    forgets that token, and a read is sent once more with a new one (next-asks X6)."""
    turn, before = ctx.state.get("in_flight", contextlib.nullcontext), len(ctx.answers)
    with turn():
        _still_allowed(ctx, "sent to the API" if ctx.state.get("swapped") else "sent")
        result = _send(ctx, req)
    if result.status != 401 or ctx.broker is None:
        return result
    refused = [name for name in req.secrets if ctx.broker.refused(name)]
    if not refused or req.method not in READ_METHODS:
        return result
    first, ctx.state["renewing"] = len(ctx.answers), True
    again = dataclasses.replace(req, headers=dict(req.headers), in_url=dict(req.in_url))
    for name in refused:
        token = ctx.broker.get(name, req.tool, urlsplit(req.url).hostname or "")
        _without_tokens({name: token}, req.written)
        _place(again, name, ctx.policy.specs[name], token)
    with turn():  # not held while mi gets the token, which takes a turn too
        _still_allowed(ctx, "sent again")
        result = _send(ctx, again)
    if result.status == 401:  # nor is this one any use
        for name in refused:
            ctx.broker.refused(name)
    del ctx.answers[before:first]  # what the caller is told is how the second try went
    return result


def _still_allowed(ctx: ToolContext, done: str) -> None:
    """After every wait (a dialog, a token, a turn) and before the request leaves: is the key's config
    what it was? For a direct call. A task keeps the config it began with."""
    if unchanged := ctx.state.get("unchanged"):
        unchanged(done)


def _send(ctx: ToolContext, req: Prepared) -> net.HttpResult:
    """Send with manual, policy-checked redirects and the per-origin cookie jar.

    `req` is never modified. Per hop: a body survives only a 307/308, and then every
    body/form secret in it is re-checked against the new URL; auth never crosses an
    origin and is re-checked on same-origin hops. A hop that fails a check is reported,
    not followed.
    """
    method, url, headers, body = req.method, req.url, dict(req.headers), req.body
    live = {(name, slot) for name, slots in req.secrets.items() for slot in slots}
    redirects: list[str] = []
    in_url = [*req.in_url.values()]  # on every hop: none with a key leaves the first one's origin
    acts = _check_limits(ctx, live, method, url, headers, body)
    for _ in range(MAX_REDIRECTS + 1):
        ctx.require_time()
        pin, ips = ctx.policy.pin(url), ctx.policy.resolve(url)
        jar = _cookie_jar(ctx).get(origin(url), {})
        sent = list(jar.values())  # snapshot: the response may replace these cookies
        send_headers = dict(headers)
        if jar:
            send_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in jar.items())
        limits = ctx.config.limits
        carried = frozenset((name, slot) for name, slot in live if name != "__body__")
        use, how = None, {"cancel": ctx.cancel}
        ctx.require_time()  # looking the site up can wait: cancelled meanwhile?
        ctx.uses.caps.take(_counted(ctx, carried, acts))
        if req.live is None:
            use = _recorded(ctx, req.tool, method, url, {n for n, _ in carried if not _issued(n)})
        else:
            how = {k: getattr(req.live, k) for k in ("stream", "cut", "silence")}
        before = len(ctx.answers)
        # once the server is there, which can take a while: does anybody still wait, and is all of it still
        # open? With no key too
        may = functools.partial(ctx.uses.may, [name for name, _ in carried] + _used_before(ctx), of=ctx.state.get("of"))  # fmt: skip
        try:
            ctx.require_time()  # looking the site up and recording can wait: cancelled meanwhile?
            ctx.sent_to.append(url)
            ctx.state["unanswered"] = acts  # for a caller that has to say what may have arrived
            result = net.exchange(
                method, _with_keys(url, in_url), ips, send_headers, body,
                timeout=min(limits.http_seconds, max(ctx.remaining(), 0.1)),
                max_bytes=ctx.state.get("most", limits.http_max_bytes), context=ctx.ssl_context,
                deadline=ctx.deadline if math.isfinite(ctx.deadline) else None,
                answered=functools.partial(_answered, ctx, use, method, url, carried), pin=pin, leaving=functools.partial(_leaving, ctx, may), **how,
            )  # fmt: skip
        except BaseException as exc:
            untrusted = isinstance(exc, net.CertUntrusted)
            # mi hung up before it wrote the request
            if untrusted or isinstance(exc, Locked | Cancelled):
                ctx.state["unanswered"] = None
            if use and len(ctx.answers) == before:
                use.end("no_answer" if ctx.state.get("unanswered") else "not_sent")
            if ctx.state.get("unanswered"):
                ctx.state.setdefault("no_answer", []).append((method, url))
            if untrusted:
                raise certs.not_taken(exc, url) from None
            if isinstance(exc, net.WasCut) and req.live is None:
                raise Cancelled() from None
            raise
        result.url = url  # not the one that was sent, which may have a key in it
        if req.live is not None:  # nor are its cookies kept: a session of MCP's has its own id
            return result
        _store_cookies(ctx, url, result)
        # one that looks like a credential, or any, once a key was used: `sid=alice` can be the
        # session the key began
        registered = ctx.state.get("credential_cookies", set())
        result.sent_cookies = any(v in registered or ctx.policy.in_play for v in sent)
        location = result.header("location")
        if result.status not in (301, 302, 303, 307, 308) or not location:
            result.redirects = redirects
            return result
        try:
            target = _sendable(_without_keys(_joined(url, location), in_url))
            origin(target)  # validates the port too
        except PolicyError as exc:
            result.redirects = redirects
            result.headers.append(("x-mi-redirect-blocked", exc.code))
            return result
        if result.status in (307, 308) and body is not None and origin(target) != origin(url):
            # A 307/308 would resend the body; a body (even one with no placeholders, which
            # may hold model-visible literals allowed only for the first URL) never crosses
            # an origin.
            live.add(("__body__", "body"))
        if result.status not in (307, 308):
            # Only 307/308 resend the body; everything else becomes a body-less request.
            if method not in ("GET", "HEAD"):
                method = "GET"
            body = None
            headers.pop("Content-Type", None)
            live = {(n, slot) for n, slot in live if slot == "auth"}
        if origin(target) != origin(url) and live:
            # A request that carried a secret is never followed to another origin: reported.
            result.redirects = redirects
            result.headers.append(("x-mi-redirect-blocked", "destination not allowed"))
            return result
        if origin(target) != origin(url):
            # Defence in depth: no credential header crosses an origin.
            places = [spec.place for spec in ctx.policy.specs.values()]
            auth_names = {name.lower() for kind, name in places if kind == "header"}
            for key in list(headers):
                if key.lower() in ("authorization", *auth_names):
                    headers.pop(key)
            live = {(n, slot) for n, slot in live if slot != "auth"}
        try:
            acts = _check_limits(ctx, live, method, target, headers, body)
            for name, slot in live:
                if name == "__body__":
                    raise PolicyError(
                        "url_not_allowed",
                        "a request body never follows a redirect to another origin",
                    )
                ctx.policy.check_slot(name, slot, acts, target)
            changes.ask_first(ctx, changes.Asked(method, target, acts=acts), hop=True)
        except PolicyError as exc:
            result.redirects = redirects
            result.headers.append(("x-mi-redirect-blocked", exc.code))
            return result
        redirects.append(target)
        url = target
    raise ToolError("too_many_redirects", "too many redirects")


def _leaving(ctx: ToolContext, may: Callable[[], None]) -> None:
    if ctx.cancel.is_set():
        raise Cancelled()
    may()


def _answered(ctx: ToolContext, use, method: str, url: str, carried, status: int) -> None:
    """The site has answered, whatever comes of the rest of it."""
    ctx.state["unanswered"] = None
    ctx.answers.append(Answer(method, url, status, carried))
    if use:
        use.end(str(status))


def _counted(ctx: ToolContext, carried: Slots, acts: str) -> list[tuple[SecretSpec, str]]:
    """What one exchange counts against (key-caps C2): a use of each key it carries, and where it changes
    something also a change of each, and of each that the task used before."""
    names = {name for name, _ in carried if name != "__body__" and not _issued(name)}
    used = set(_used_before(ctx))
    changing = (
        set() if acts in READ_ENTRIES else {name for name in names | used if not _issued(name)}
    )
    specs = ctx.policy.specs
    counts = [(name, "changes") for name in sorted(changing)] + [
        (name, "uses") for name in sorted(names)
    ]
    return [(specs[name], kind) for name, kind in counts if name in specs]


def _used_before(ctx: ToolContext) -> list[str]:
    """The keys that this task has had a request with: what came back may carry their power."""
    return [*ctx.policy.in_play.intersection(ctx.broker.uses if ctx.broker is not None else ())]


def _recorded(ctx: ToolContext, tool: str, method: str, url: str, keys: set[str]):
    """The entry for one exchange, before it happens (direct-calls U1, U2): one that carries a
    key, or that comes after one in the same task. None for a task that has used no key."""
    # a key whose request was refused was never fetched, so nothing of it is in play, and its
    # name can't be scrubbed if it is the value
    in_play = _used_before(ctx)
    if not (keys or in_play):
        return None
    return ctx.uses.start(tool, keys, ctx.scrub_all, method=method, url=url, in_play=in_play)


def _store_cookies(ctx: ToolContext, url: str, result: net.HttpResult) -> None:
    jar = _cookie_jar(ctx).setdefault(origin(url), {})
    for key, value in result.headers:
        if key.lower() != "set-cookie":
            continue
        pair = value.split(";", 1)[0]
        name, sep, val = pair.partition("=")
        if sep and name.strip():
            jar[name.strip()] = val.strip()
            if is_credential(val.strip()):
                # Sent back automatically to this origin by the jar; never usable by the model.
                # Short values (consent=true, theme=light) are preferences, not credentials.
                ctx.state.setdefault("credential_cookies", set()).add(val.strip())
                _withhold(ctx, url, "cookie", val.strip())


def _withhold(ctx: ToolContext, url: str, name: str, value: str) -> None:
    """Keep a value a site gave out of what the model and the caller see, and note which site
    it was: a dialog may leave it out of that site's address only (changes._address)."""
    ctx.scrub_all.tick()  # an answer can have thousands
    ctx.state.setdefault("site_values", {}).setdefault(origin(url), set()).add(value)
    if (found := ctx.state.get("found")) is not None:
        found.append((name, value))
    else:
        _withhold_now(ctx, name, value)


def _withhold_now(ctx: ToolContext, name: str, value: str) -> None:
    ctx.scrub_all.add(name, value, kind_override="issued")
    ctx.scrub_hidden.add(name, value, kind_override="issued")


@contextlib.contextmanager
def finding(ctx: ToolContext) -> Iterator[None]:
    """What `_withhold` gets in here is registered at the end, all at once. With each new value the
    scrubber has to set itself up again, and an answer can have thousands, and as many texts to
    look through between them."""
    ctx.state["found"] = found = []
    try:
        yield
    finally:
        del ctx.state["found"]
        for name, value in found:
            _withhold_now(ctx, name, value)


def _register_issued(ctx: ToolContext, url: str, value: str, scope: tuple[str, ...] = ()) -> str:
    """A credential the response handed us: usable by handle, never readable.

    The handle is auth-only, and no broader than the secret whose request produced it:
    its URLs are that secret's allowed URLs on this origin (or the origin itself when the
    request carried no secret).
    """
    issued = ctx.state.setdefault("issued_values", {})
    by_value = ctx.state.setdefault("issued_by_value", {})
    if value in by_value:
        _withhold(ctx, url, by_value[value], value)  # this site gave it too
        return by_value[value]
    if len(issued) >= MAX_ISSUED:
        return ""  # over the cap: _handle_text shows a plain [REDACTED], never usable
    handle = f"issued_{len(issued) + 1}"
    by_value[value] = handle
    scheme, host, port = origin(url)
    default = 443 if scheme == "https" else 80
    base = f"{scheme}://{host}" + ("" if port == default else f":{port}") + "/"
    # an entry keeps its method, so what a limited secret was given is limited as it is
    allow = tuple(e for e in scope if origin(split_entry(e)[1]) == origin(url)) or (base,)
    spec = SecretSpec(name=handle, ref="memory://issued", description=f"credential issued by {host}",
                      allow_urls=allow, inject=("auth",))  # fmt: skip
    ctx.policy.register_issued(spec)
    issued[handle] = value
    _withhold(ctx, url, handle, value)
    return handle


def _handle_text(ctx: ToolContext, url: str, value: str, scope: tuple[str, ...]) -> str:
    ctx.scrub_hidden.note("issued")  # every path below withholds the value
    # An echo of a configured secret keeps its own slot rules, and an env file's value stays
    # out of the literal check: neither comes back as a handle. A file value counts only
    # whole, since it can be a plain word ("access-production-..." is a new credential).
    configured = ctx.scrub_all.find(value) & set(ctx.config.secrets)
    if configured or ctx.scrub_all.unchecked_label(value):
        return "[REDACTED]"
    # call_api is one request: a handle would mean nothing in the next one
    handle = "" if ctx.state.get("direct") else _register_issued(ctx, url, value, scope)
    if not handle:
        _withhold(ctx, url, "overflow", value)
        return "[REDACTED]"
    return f"[REDACTED:{handle}]"


def _is_sensitive(key: Any) -> bool:
    return SENSITIVE_KEY.search(str(key)) is not None and not ids.names_a_page(str(key))


def _is_code(key: Any, value: Any) -> bool:
    """A number under a credential's name: {"otp": 482913}, {"session_token": <int>}. Not counters like
    total_tokens, nor the number of the next page."""
    return (
        _is_number(value)
        and bool(CREDENTIAL_WORD_KEY.search(str(key)))
        and not ids.names_a_page(str(key))
    )


def _is_number(value: Any) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _leaf(ctx: ToolContext, url: str, value: Any, scope: tuple[str, ...]) -> Any:
    """A value somewhere under a credential key: a handle if it looks like a credential."""
    text = json.dumps(value) if _is_number(value) else value
    if isinstance(text, str) and text and is_credential(text):
        return _handle_text(ctx, url, text, scope)
    return value


_UUID_OR_HEX = re.compile(
    r"^(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{24,})$"
)


def _key(ctx: ToolContext, url: str, key: Any, scope: tuple[str, ...]) -> Any:
    """Keys are judged by shape (token-like, UUID, long hex), not by length: a long
    ordinary name such as refresh_token_expires_in must stay a readable key."""
    from mi_bot.scrub import credential_spans

    if isinstance(key, str) and (credential_spans(key) or _UUID_OR_HEX.match(key)):
        return _handle_text(ctx, url, key, scope)
    return key


def _subtree(ctx: ToolContext, url: str, data: Any, scope: tuple[str, ...]) -> Any:
    """Everything under a credential key ({"tokens": [...]}, {"session": {...}}): every
    key and leaf is judged, UUIDs and hex included; plain values (expires_in: 3600) stay.
    Nested credential keys keep their own (stricter) rules."""
    if isinstance(data, dict):
        out = Distinct()
        for k, v in data.items():
            if _is_sensitive(k) or (_is_number(v) and CREDENTIAL_WORD_KEY.search(str(k))):
                value = redact_issued(ctx, url, {k: v}, scope, inside=True)[k]
            else:
                value = _subtree(ctx, url, v, scope)
            out.put(_key(ctx, url, k, scope), value)  # {"<token>": {...}}
        return dict(out)
    if isinstance(data, list):
        return [_subtree(ctx, url, v, scope) for v in data]
    return _leaf(ctx, url, data, scope)


def redact_issued(
    ctx: ToolContext, url: str, data: Any, scope: tuple[str, ...] = (), *, inside: bool = False
) -> Any:
    """`inside`: under a credential's name, where a `key` is one whatever it reads as."""
    if isinstance(data, dict):
        out = {}
        for key, value in data.items():
            sensitive = _is_sensitive(key)
            if sensitive and isinstance(value, dict | list):
                out[key] = _subtree(ctx, url, value, scope)
            elif sensitive and isinstance(value, str) and value:
                if not inside and ids.names_a_thing(str(key), value):
                    out[key] = value
                elif is_credential(value):
                    out[key] = _handle_text(ctx, url, value, scope)
                else:
                    # trivial values ("Bearer", "1") are hidden but never registered: as
                    # secrets they would poison every later "1" in a URL
                    ctx.scrub_hidden.note("issued")
                    out[key] = "[REDACTED]"
            elif _is_code(key, value):
                text = json.dumps(value)
                if is_credential(text):
                    out[key] = _handle_text(ctx, url, text, scope)
                else:
                    ctx.scrub_hidden.note("issued")
                    out[key] = "[REDACTED]"
            else:
                out[key] = redact_issued(ctx, url, value, scope)
        return out
    if isinstance(data, list):
        return [redact_issued(ctx, url, v, scope) for v in data]
    return data


MAX_ISSUED = 64


def capture_by_shape(ctx: ToolContext, url: str, data: Any, scope: tuple[str, ...]) -> Any:
    """Replace credential-shaped substrings with auth-only handles.

    Uses the scrubber's tokenizer (scrub.credential_spans), so what the model is shielded
    from and what the caller is shielded from are judged by the same rules. A value the model
    may see can look like a credential only in part. Without that part the last scrub, on the
    way out, wouldn't know the rest of it, so it is taken out whole.
    """
    from mi_bot.scrub import credential_spans

    if isinstance(data, str):
        out, last = [], 0
        found = credential_spans(data, ctx.scrub_all.public, ctx.scrub_all.shut)
        known, n = ctx.scrub_all.spans(data) if found else [], 0
        for start, end, _kind in found:
            if start < last or data[start:end].startswith("[REDACTED"):
                continue
            while n < len(known) and known[n][1] <= start:  # both are in order
                n += 1
            while n < len(known) and known[n][0] < end:
                start, end = max(last, min(start, known[n][0])), max(end, known[n][1])
                n += 1
            n = max(0, n - 1)  # it may reach into the next one too
            out.append(data[last:start])
            out.append(_handle_text(ctx, url, data[start:end], scope))
            last = end
        out.append(data[last:])
        return "".join(out)
    if isinstance(data, dict):
        # keys too: a credential can be a key ({"tokens": {"<token>": {...}}})
        out = Distinct()
        for k, v in data.items():
            value = capture_by_shape(ctx, url, v, scope)
            out.put(capture_by_shape(ctx, url, k, scope), value)
        return dict(out)
    if isinstance(data, list):
        return [capture_by_shape(ctx, url, v, scope) for v in data]
    return data


class PageParser(html.parser.HTMLParser):
    """Python's, and `tick` is called as it goes on: older ones take very long over some pages."""

    def __init__(self, tick: Callable[[], None]):
        super().__init__(convert_charrefs=True)
        self._tick = tick

    def updatepos(self, i, j):
        self._tick()
        return super().updatepos(i, j)


class _TextExtractor(PageParser):
    SKIP = {"script", "style", "noscript", "svg", "head"}

    def __init__(self, tick: Callable[[], None]):
        super().__init__(tick)
        self.parts: list[str] = []
        self.titles: list[str] = []
        self._skip = 0
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self._skip += 1
        if tag == "title":
            self._in_title = True

    def handle_endtag(self, tag):
        if tag in self.SKIP and self._skip:
            self._skip -= 1
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.titles.append(data)
        elif not self._skip and data.strip():
            self.parts.append(data.strip())


# What ends a text, a tag or an attribute in HTML, a name or a value in a form, and a text in JSON
IN_HTML, IN_FORM, IN_JSON = r"""[<>"'=`\s]""", "[&=]", r'(?<!\\)"'


def uncut(
    ctx: ToolContext, text: str, syntax: str, read: Callable[[str], str] = str
) -> tuple[str, Callable[[Any], Any]]:
    """`text` with a word in place of each value that reading it would cut in pieces, since nothing
    knows a piece: a SAS token (`sv=1&sig=x`) is a form by itself, and in a page that escapes nothing
    a password can end a tag. And what puts the values back into what was read, where the scrubber
    finds them whole, and a form has them to send. `read`: what the format makes of a piece of text."""
    word, held, out, at = f"mi{secrets.token_hex(8)}", [], [], 0
    for start, end in ctx.scrub_all.spans(text):
        if re.search(syntax, text[start:end]):
            out += [text[at:start], f"{word}x{len(held)}x"]
            held.append(read(text[start:end]))
            at = end
    if not held:
        return text, lambda data: data
    mark = re.compile(f"{word}x([0-9]+)x")

    def whole(data: Any) -> Any:
        if isinstance(data, str):
            return mark.sub(lambda m: held[int(m[1])], data)
        if isinstance(data, dict):
            return {whole(k): whole(v) for k, v in data.items()}
        return [whole(v) for v in data] if isinstance(data, list) else data

    return "".join([*out, text[at:]]), whole


def html_text(raw: str, tick: Callable[[], None] = lambda: None) -> tuple[str, str]:
    parser = _TextExtractor(tick)
    parser.feed(raw)
    # A label in an element of its own (<th>API key</th><td>...</td>, <dt>Token</dt>) is
    # joined to what follows by ": ", so the scrubber's label rule sees the pair. Joined
    # by a space, "API key 3f2a..." reads as prose and a hex key would go through.
    parts = parser.parts[:1]
    for before, part in zip(parser.parts, parser.parts[1:], strict=False):
        parts += (": " if is_label(before) else " ", part)
    return "".join(parser.titles).strip(), "".join(parts)


def _usual_escapes(text: str) -> str:
    """JSON mi can't parse is kept as text, and there a site may write any letter as an escape.
    Each is written as JSON.stringify would, a letter as itself: the scrubber knows a value in
    that form. Half an escape, where the text was cut off, is left out."""

    def usual(match: re.Match[str]) -> str:
        said = json.loads(f'"{match[1]}"') if match[1] else ""
        said = said.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
        return json.dumps(said, ensure_ascii=False)[1:-1]

    return _JSON_ESCAPES.sub(usual, text)


def observe(
    ctx: ToolContext,
    result: net.HttpResult,
    *,
    status_only: bool = False,
    req: Prepared | None = None,
) -> dict:
    """Turn a response into what the model and the caller may see."""
    scope = tuple(
        u for name in (req.secrets if req else {}) for u in ctx.policy.specs[name].allow_urls
    )
    ctype = (result.header("content-type") or "").split(";")[0].strip().lower()
    obs: dict[str, Any] = {"status": result.status, "content_type": ctype}
    if result.redirects:
        obs["redirected_to"] = [urlsplit(u).hostname for u in result.redirects]
    if blocked := [v for k, v in result.headers if k == "x-mi-redirect-blocked"]:
        obs["note"] = "redirect not followed: " + _UNFOLLOWED.get(
            blocked[-1], "its destination is not allowed for the secret used"
        )
        with contextlib.suppress(ValueError):  # it may be no address at all
            obs["location_host"] = urlsplit(
                urljoin(result.url, result.header("location") or "")
            ).hostname
    obs |= heads.numbers(result, ctx.scrub_all.holds, content=not status_only)
    # Parse first, so structure (and the key rules) survive; the scrubber already knows each
    # secret's JSON-unescaped and form-decoded forms, so the post-parse scrub still matches exactly.
    try:
        text = decoding.of(result, ctx.scrub_all, cut=result.truncated)
    except decoding.Unreadable as exc:
        ctx.state["unread"] = result  # for a file of it (calling._file)
        if status_only:
            obs["keys"] = []
        else:
            link, _ = _next_link(ctx, result, req)
            obs |= {**_next_page(ctx, result, link, scope), "body": None}
        if result.truncated:
            obs["truncated"] = True
        obs["withheld"] = f"mi doesn't show what this answer says: {exc}"
        return ctx.scrub_hidden.scrub(obs) | {"status": result.status}
    # an answer cut at the limit may end in the start of a key, as it is written there and as it
    # reads once it is decoded, where half an escape at the end would hide it
    tail = ctx.scrub_all.whole_tail if result.truncated else str
    ctx.state["json"] = False
    with finding(ctx):
        body = _read(ctx, result, ctype, tail(text), tail, scope)
    if (req is not None and req.secrets) or getattr(result, "sent_cookies", False):
        # A credentialed response (a secret, or the session cookie, was sent) can mint new credentials under any key, in lists, or in
        # non-JSON bodies. Known secrets are redacted first (an echoed token must not become
        # a new handle); anything else credential-shaped becomes an auth-only handle.
        body = ctx.scrub_hidden.scrub(body)
        ctx.scrub_all.learn(body)  # by now what came under a credential's name is out of it
        link, lines = _next_link(ctx, result, req)
        _learn_cursors(ctx, result, link, lines, text)
        with finding(ctx):
            body = capture_by_shape(ctx, result.url, body, scope)
    else:
        link, lines = _next_link(ctx, result, req)
        _learn_cursors(ctx, result, link, lines, text)
    if status_only:
        obs["keys"] = sorted(body) if isinstance(body, dict) else []
    else:  # the page first: a task's model sees only the start of a long answer
        obs |= {**_next_page(ctx, result, link, scope), "body": body}
    if result.truncated:
        obs["truncated"] = True
    # the status stays a number, also when a key is that number: what follows depends on it
    return ctx.scrub_hidden.scrub(obs) | {"status": result.status}


MOST_IN_A_TASK = 500  # letters of an address, of the 1,500 of an answer that a task's model sees


def _next_link(
    ctx: ToolContext, result: net.HttpResult, req: Prepared | None
) -> tuple[str | None, str]:
    """The address of the next page that `Link` names, "" if it names none, and None if mi can't give it (agent-answers H5 and
    H6). And those headers, without a key that mi puts in an address."""
    in_url, lines = [*req.in_url.values()] if req else [], heads.links(result)
    for name, value in in_url:  # sites repeat the whole query, and mi puts the key in again itself
        for said in {value, quote(value, safe=""), quote(value), quote_plus(value)}:
            lines = re.sub(rf"(?<=[?&]){re.escape(f'{name}={said}')}(?=[&>])&?", "", lines)
        lines = re.sub(r"(?<![?&])[?&]+(?=>)", "", lines)
    if not (target := heads.next_link(lines, not ctx.scrub_all.holds(lines))):
        return target, lines
    try:
        url = _without_keys(_sendable(_joined(result.url, target)), in_url)
    except PolicyError:
        return None, lines
    if url == result.url:  # the same page again, for ever
        return "", lines
    most = heads.MOST_URL if ctx.state.get("direct") else MOST_IN_A_TASK
    return url if len(url) <= most else None, lines


def _learn_cursors(
    ctx: ToolContext, result: net.HttpResult, link: str | None, lines: str, body: str
) -> None:
    """Note what in the next page's address, or in a header for it, is a cursor (H7). Before the body is looked through for
    what is random, since the same one can be there, and after mi learned what the body calls a credential."""
    if result.truncated:  # what isn't there could have it too
        return
    parts = (part.partition("=") for part in urlsplit(link or "").query.split("&"))
    found = [value for name, _, value in parts if ids.begins_a_page(name, value)]
    for way in heads.next_by_hand(result, ctx.scrub_all.holds):
        if (said := way.get("next_cursor")) and ids.begins_a_page("cursor", said):
            found.append(said)
    plain = functools.partial(_unescaped, plus=unquote)
    for value in cursors.among(
        found, result, lines, body, ctx.state["json"], plain, ctx.scrub_all.tick
    ):
        ctx.scrub_all.learn([{"next_cursor": value}, {"next_cursor": plain(value)}])


def _next_page(
    ctx: ToolContext, result: net.HttpResult, link: str | None, scope: tuple[str, ...]
) -> dict[str, Any]:
    """Where the next page is, scrubbed as the body is. None where there is one and mi can't give it (H2, H8). `link`: what
    `_next_link` gave."""

    def hidden(said: str | int) -> bool:
        """Whether something in it would be taken out, as it is written or as it reads: with a letter of it escaped, what is
        random are two short texts."""
        ways = [said, _unescaped(said, unquote)] if isinstance(said, str) else [said]
        with finding(ctx):
            clean = [
                capture_by_shape(ctx, result.url, ctx.scrub_hidden.scrub(way), scope)
                for way in ways
            ]
        return any("[REDACTED" in str(way) for way in clean)

    ways, out = heads.next_by_hand(result, ctx.scrub_all.holds), {}
    for where in [{"next_url": link}, *ways] if link != "" else ways:
        ((name, said),) = where.items()
        if said is not None and not hidden(said):
            return where
        out = out or {name: None}
    return out


def _read(
    ctx: ToolContext, result: net.HttpResult, ctype: str, text: str, tail: Callable[[str], str],
    scope: tuple[str, ...],
) -> Any:  # fmt: skip
    """The body as what it is: JSON, a form, a page, or text. `tail` is for the end of each part."""
    body: Any = text
    stripped = text.lstrip()
    if "json" in ctype or (stripped[:1] in ("{", "[") and "html" not in ctype):
        # JSON by type or by look: key rules must not depend on a server's Content-Type
        held, whole = uncut(ctx, text, IN_JSON)
        try:
            data = whole(json.loads(held))
            # First: a text that is hidden whole may name what is no id elsewhere. And as it is written, since
            # a name can be there twice, and `data` has only the last one
            ctx.scrub_all.learn(text)
            body = redact_issued(ctx, result.url, data, scope)
            ctx.state["json"] = isinstance(data, dict | list)  # a text alone has no field
        except (ValueError, RecursionError):  # not JSON, or nested past what Python reads
            body = tail(_usual_escapes(text))
    elif "x-www-form-urlencoded" in ctype or _URLENCODED.match(stripped):
        # OAuth token endpoints often answer access_token=...&token_type=bearer
        coded = _HALF_ESCAPE.sub("", stripped) if result.truncated else stripped
        held, whole = uncut(ctx, coded, IN_FORM)
        pairs = parse_qsl(held, keep_blank_values=True) if "=" in held else []
        pairs = [tuple(map(whole, pair)) for pair in pairs]
        pairs[-1:] = [tuple(map(tail, pair)) for pair in pairs[-1:]]
        ctx.scrub_all.learn([{name: value} for name, value in pairs])  # a name can be there twice
        body = redact_issued(ctx, result.url, dict(pairs), scope) if pairs else coded
    elif "html" in ctype:
        page = _HALF_ESCAPE.sub("", text) if result.truncated else text
        held, whole = uncut(ctx, page, IN_HTML, html.unescape)
        title, plain = map(whole, html_text(held, ctx.scrub_all.tick))
        body = {"title": tail(title), "text": tail(plain)}
    return body


def response_status_only(ctx: ToolContext, req: Prepared) -> bool:
    return any(
        ctx.policy.specs[name].response == "status"
        for name in req.secrets
        if name in ctx.policy.specs
    )
