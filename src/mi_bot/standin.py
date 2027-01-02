"""`mi with`: an address on this machine that stands in for an API, for a script that needs a key
(docs/sdlc/scripts/spec.md).

The script has a made-up key. It sends its request here, and mi sends it on with the real one through
the code that sends every other request with a key (tools/web.py), so every check is the one that a
`call_api` has. What the site answers goes back as it came, but for the keys in it.

The script is an agent's, so it is taken for hostile: it writes the whole request, and it reads the whole
answer.
"""

from __future__ import annotations

import base64
import contextlib
import dataclasses
import functools
import hmac
import http.server
import json
import math
import os
import re
import secrets as pysecrets
import select
import socket
import socketserver
import threading
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from http.client import HTTPException
from typing import Any
from urllib.parse import unquote_plus, urljoin, urlsplit

from mi_bot import attaching, calling, confirm, decoding, faults, net
from mi_bot.answering import MOST, Cleaner
from mi_bot.attaching_site import _Held
from mi_bot.config import (
    METHODS,
    READ_ENTRIES,
    Config,
    SecretSpec,
    scripts_setting,
    split_entry,
    split_key,
)
from mi_bot.policy import EgressPolicy, PolicyError, UrlRule, norm_host, port_of, split_url
from mi_bot.scrub import REDACTED, Scrubber
from mi_bot.secrets.base import ConfirmationDenied, GivenUp, SecretError
from mi_bot.secrets.broker import SecretBroker
from mi_bot.tools import changes, web
from mi_bot.tools.base import Cancelled, ToolContext, ToolError

# What the SDKs of these read by themselves: (variable, text), and what would win over it
SDKS: dict[str, tuple[dict[str, str], tuple[str, ...]]] = {
    "api.openai.com": ({"OPENAI_API_KEY": "{key}", "OPENAI_BASE_URL": "{url}/v1"}, ()),
    "api.anthropic.com": ({"ANTHROPIC_API_KEY": "{key}", "ANTHROPIC_BASE_URL": "{url}"}, ("ANTHROPIC_AUTH_TOKEN",)),
    "generativelanguage.googleapis.com": (
        {"GEMINI_API_KEY": "{key}", "GOOGLE_GEMINI_BASE_URL": "{url}"}, ("GOOGLE_API_KEY",)),
}  # fmt: skip
TOOL = "script"  # for the dialogs and the record of uses
SILENCE = 300  # seconds without a byte, from the site or the script
AT_ONCE = 32  # requests on their way to sites. Others wait for their turn
REFUSALS = 3  # of a key by its site, after each of which mi asks its store again
LEAVES = 3  # questions whose asker hung up, until mi asks no more
NOTES = 5  # different things that the end of the command says

# What belongs to the connection between the script and mi, or would have the site send the key back in a
# way that mi can't read (web.FORBIDDEN_REQUEST_HEADERS). A site may ignore each of them, so mi does
_DROPPED = frozenset({
    "host", "connection", "proxy-connection", "keep-alive", "te", "trailer", "transfer-encoding", "upgrade",
    "content-length", "expect", "accept-encoding", "accept-charset", "range", "if-range", "request-range",
})  # fmt: skip
# And of the answer: cookies would be keys of the site's own
_KEPT_BACK = frozenset({
    "connection", "proxy-connection", "keep-alive", "te", "trailer", "transfer-encoding", "upgrade",
    "content-length", "content-encoding", "set-cookie", "set-cookie2", "alt-svc", "strict-transport-security",
    "proxy-authenticate", "proxy-authentication-info",
})  # fmt: skip
_ADDRESSES = frozenset({"location", "content-location", "link"})
_MADE_UP = re.compile(r"mi-[0-9a-f]{40}")
_TARGET = re.compile(
    r"/((?:[A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?)(/[^?#]*)?(?:\?([^#]*))?"
)
_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_EVENTS, _LINES = (
    "text/event-stream",
    ("application/x-ndjson", "application/jsonl", "application/ndjson"),
)
_END_OF_EVENT = re.compile(rb"\n\r?\n|\r\r")


class _Long(Exception):
    """An answer, or one event of it, is over MOST."""


class No(Exception):
    """mi's own answer to the script, in place of a site's."""

    def __init__(self, status: int, code: str, message: str, *, again: bool = True):
        super().__init__(message)
        self.status, self.code, self.again = status, code, again


class _Gone(Exception):
    """The script no longer reads the answer."""


# ------------------------------------------------------------------ which keys may be lent


def lendable(config: Config, name: str, person: bool = False) -> SecretSpec:
    """The key as `mi with` may use it, or ToolError, which says what the user can change."""
    from mi_bot.agent import authorize

    if name in config.envfiles:
        raise ToolError("unknown_secret", f"{name} is an env file: name one key of it, {name}.KEY")
    _, specs, _ = authorize(config, [name], person)
    spec, where = (
        specs[name],
        f"[envfiles.{name.partition('.')[0]}]" if split_key(name) else f"[secrets.{name}]",
    )
    if not config.security.agent_call_api:
        raise ToolError("not_allowed", "the user turned direct requests off (agent_call_api = false under "
                        "[security] in mi's config), and a script's are such")  # fmt: skip
    if not spec.scripts:
        raise ToolError("not_allowed", f"{name} isn't for scripts. The user can allow it: {scripts_setting(name)}")  # fmt: skip
    if spec.response == "status":
        raise ToolError("not_allowed", f'{name} has response = "status", which keeps answers from an agent, and a '
                        "script would read them")  # fmt: skip
    if "auth" not in spec.inject or not spec.allow_urls:
        raise ToolError("not_allowed", f"mi sends no API request with {name}: it needs `allow_urls`, and \"auth\" in "
                        f"`inject`, under {where}")  # fmt: skip
    return spec


def rules(spec: SecretSpec) -> list[UrlRule]:
    return [UrlRule.parse(entry) for entry in spec.allow_urls]


def stands_for(spec: SecretSpec) -> str:
    """The first address that a key may go to, as a script would write it: with no `/` at its end."""
    return split_entry(spec.allow_urls[0])[1].rstrip("/")


def netloc(rule: UrlRule) -> str:
    usual = {"https": 443, "http": 80}[rule.scheme]
    host = f"[{rule.host}]" if ":" in rule.host else rule.host
    return host if rule.port == usual else f"{host}:{rule.port}"


# --------------------------------------------------------------------------- the answer


def held(specs: Iterable[SecretSpec], store: Callable[[str], Any]) -> dict[str, _Held]:
    """The stores to ask only once. Not one that has a sign-in among these keys: others of the user's mi
    replace what is stored for it at any time (exchange.py)."""
    specs = [spec for spec in specs if not split_key(spec.name)]
    changing = {spec.scheme for spec in specs if spec.exchange and spec.exchange.signed_in}
    return {
        scheme: _Held(functools.partial(store, scheme))
        for scheme in {s.scheme for s in specs} - changing
    }


def _shown(asked: Asked) -> dict[str, str] | None:
    """A form with files for the user to judge, field by field. None for what can't be shown so: a server may
    read more in it than the user would see."""
    kind = next(
        (value for name, value in asked.headers.items() if name.lower() == "content-type"), ""
    )
    shown = {}
    for n, field in enumerate(web.form_parts(kind, asked.body or b"") or (), 1):
        text = "\ufffd" if b"\0" in field.data else field.data.decode("utf-8", "replace")
        what, readable = [text], "\ufffd" not in text
        # a browser says with a field of this name how the others are written
        if not changes.plain_charset(field.kind) or field.name.lower() == "_charset_":
            return None
        if field.file is not None:  # what mi knows of it comes before what the script calls it
            said = f"a file of {len(field.data):,} bytes, {field.kind or 'of no type'}"
            said += "" if readable else " (not all of it is text, so what it holds is not shown)"
            what = [said, f'"{field.file}"', *what[:readable]]
        elif not readable:
            return None
        # the number first: no name can look like another one's
        shown[f"{n}: {field.name}"] = ": ".join(what)
    return shown or None


class _Whole:
    def __init__(self) -> None:
        self.data = bytearray()

    def __call__(self, chunk: bytes) -> None:
        self.data += chunk
        if len(self.data) > MOST:
            raise _Long()


class _Pieces:
    """A stream, passed on as it comes, and cut only between its events or its lines: a key could lie across
    any other cut."""

    def __init__(self, ends: re.Pattern[bytes], write: Callable[[bytes], None], cleaner: Cleaner):
        self._ends, self._write, self._cleaner = ends, write, cleaner
        self._kept, self._seen = bytearray(), 0

    def __call__(self, chunk: bytes) -> None:
        self._kept += chunk
        end = 0
        for match in self._ends.finditer(self._kept, max(0, self._seen - 2)):
            end = match.end()
        if end:
            piece = bytes(self._kept[:end])
            del self._kept[:end]
            self._write(self._cleaner.utf8(piece))
        self._seen = len(self._kept)
        if self._seen > MOST:
            raise _Long()

    def finish(self) -> None:
        if self._kept:
            self._write(self._cleaner.utf8(bytes(self._kept)))


# ------------------------------------------------------------------------- the address


@dataclasses.dataclass
class Asked:
    """A script's request, without what belongs to its connection and without the made-up keys."""

    names: list[str]
    method: str
    url: str
    headers: dict[str, str]
    body: bytes | None


class StandIn:
    """The address, for as long as a command runs. Nothing is sent until `approve`."""

    def __init__(self, service, names: list[str], person: bool = False):
        self.service, self.config = service, service.config
        self.names = list(dict.fromkeys(names))
        self.specs = {name: lendable(self.config, name, person) for name in self.names}
        self.keys = {name: f"mi-{pysecrets.token_hex(20)}" for name in self.names}
        self.scrubber = attaching._Shared()
        self.notes: Counter[str] = Counter()
        self.asked = False  # whether anything came with a made-up key
        self._closing = threading.Event()
        self._asking, self._denied, self._left = threading.Lock(), "", 0
        self._refused = 0
        self._cuts: set[net.Cut] = set()
        self._lock, self._turns = threading.Lock(), threading.BoundedSemaphore(AT_ONCE)
        self._held, self._lent = held(self.specs.values(), self._store), False
        self._server = _Server(("127.0.0.1", 0), _Handler)
        self._server.standin = self
        self.port = self._server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self._server.serve_forever, args=(0.05,), daemon=True).start()

    def url(self, name: str) -> str:
        """Where the script finds the first site of this key."""
        return f"{self.base}/{netloc(rules(self.specs[name])[0])}"

    def api(self, name: str) -> str:
        """What stands for the first address that this key may go to, with the path it has there."""
        return f"{self.url(name)}{urlsplit(stands_for(self.specs[name])).path}"

    def close(self) -> None:
        self._closing.set()
        with self._lock:
            for cut in self._cuts:
                cut.cut()
        self._server.shutdown()
        self._server.server_close()
        if self._asking.acquire(timeout=3):  # an open question goes too, before mi does
            self._asking.release()
        for held in self._held.values():
            held.forget()

    def said(self) -> list[str]:
        """What the user should know once the command is over."""
        with self._lock:
            notes = self.notes.most_common(NOTES)
        return [
            self.scrubber.scrub_text(what) + (f" ({n} times)" if n > 1 else "") for what, n in notes
        ]

    def note(self, what: str) -> None:
        with self._lock:
            self.notes[what] += 1

    def _store(self, scheme: str):
        return self.service.stores[scheme]

    def approve(self, said: str) -> None:
        """`said`: the command, for a dialog. A key with `confirm = true` has its question now. One before each request of a script is one that
        nobody reads. Changes have theirs all the same, where the config doesn't name the method."""
        self.service.uses.may(self.names)
        for name in self.names:
            spec = self.specs[name]
            if spec.confirm is not True and not self.config.security.confirm_all:
                continue
            answer = self.service.confirm(name, TOOL, said) if self.service.confirm else None
            if answer is not True:
                raise ConfirmationDenied(
                    "the user did not approve this use of a secret" if answer is False
                    else "this secret needs confirmation, but no confirmation dialog is available"
                )  # fmt: skip
            # as their own config may have changed while the dialog was open
            calling.check_unchanged(self.service, self.config, self.names, "started")
        self._lent = True

    @contextlib.contextmanager
    def _turn(self) -> Iterator[None]:
        while not self._turns.acquire(timeout=0.2):
            if self._closing.is_set():
                raise Cancelled()
        try:
            yield
        finally:
            self._turns.release()

    def _context(self, names: list[str], left: confirm.Gone) -> ToolContext:
        from mi_bot.agent import authorize

        was, service, kw = self.config, self.service, self.service.runner_kw
        config = dataclasses.replace(
            was, security=dataclasses.replace(was.security, confirm_all=False)
        )
        authorized, specs, entries = authorize(config, names)
        for name in names:
            if specs[name].confirm is True or was.security.confirm_all:  # asked when it started
                specs[name] = dataclasses.replace(specs[name], confirm="changes")
        broker = SecretBroker(config, {**service.stores, **self._held}, authorized, self.scrubber, functools.partial(self._ask, left),
                              service.log, pysecrets.token_hex(8), specs=specs, entries=entries,
                              record=service.uses, tokens=service.tokens)  # fmt: skip
        policy = EgressPolicy(config, self.scrubber, authorized, kw.get("resolver"), specs)
        unchanged = functools.partial(calling.check_unchanged, service, was, names)
        return ToolContext(config, policy, broker, self.scrubber, Scrubber("off"), math.inf, broker.task_id,
                           service.uses, self._closing, service.log, kw.get("ssl_context"),
                           state={"direct": True, "in_flight": self._turn, "unchanged": unchanged})  # fmt: skip

    def _ask(self, left: confirm.Gone, *question) -> bool | None:
        """One question at a time, and none after a no: a script can send hundreds of changes at once. `left`:
        whether nobody waits for the answer any more. Then the question goes, and that was no no."""
        with self._asking:
            if self._denied or left.is_set():
                return False
            asking = confirm.gone.set(left)
            try:
                answer = self.service.confirm(*question) if self.service.confirm else None
            except GivenUp:
                answer = False
            finally:
                confirm.gone.reset(asking)
            if left.is_set():
                self._left += 1
                if self._left >= LEAVES:  # a script could go on so for ever
                    self._denied = f"the command hung up while you were asked {LEAVES} times"
                answer = False
            elif answer is False:
                self._denied = "you didn't approve a change"
        if self._denied:
            self.note(
                f"{self._denied}, so mi asks about no more of this command's changes, and refuses those it would ask about"
            )
        return answer

    # ------------------------------------------------------------------ one request

    def read(self, handler: _Handler) -> Asked:
        """What the script asks, or `No`. Its body is read only once it has shown a made-up key."""
        said = handler.headers
        here = {f"{host}:{self.port}" for host in ("127.0.0.1", "localhost")}
        if (said.get_all("Host") or []) not in [[host] for host in here]:
            raise No(401, "not_here", "this address is for the command that `mi with` started")
        if said.get("Origin") or said.get("Sec-Fetch-Site"):
            raise No(401, "web_page", "a web page can't use this address")
        target = _TARGET.fullmatch(handler.path)
        pairs = [(name.lower(), name, value) for name, value in said.items()]
        query = [pair for pair in ((target and target[3]) or "").split("&") if pair]
        names = self._shown(
            [value for _, _, value in pairs] + [unquote_plus(pair) for pair in query]
        )
        if not names:
            raise No(401, "no_key", "send the made-up key that mi gave this command where the real one would go: "
                     + ", ".join(f"${key_variable(name)}" for name in self.names))  # fmt: skip
        self.asked = True
        if not self._lent:
            raise No(403, "not_started", "the command hasn't started yet")
        if handler.command not in METHODS:
            raise No(405, "bad_method", f"mi sends {', '.join(METHODS)}")
        if target is None:
            raise No(
                400,
                "bad_address",
                f"write the real address after mi's, without https:// : {self.url(names[0])}/…",
            )
        ends = {
            part.strip().lower()
            for value in said.get_all("Connection") or []
            for part in value.split(",")
        }
        headers: dict[str, str] = {}
        for lower, name, value in pairs:
            if lower in _DROPPED or lower in ends or self._shown([value]):
                continue
            if before := next((each for each in headers if each.lower() == lower), None):
                if lower == "content-type":
                    raise No(400, "bad_header", "set Content-Type once")
                headers[before] += f", {value}"
            else:
                headers[name] = value
        kept = "&".join(pair for pair in query if not self._shown([unquote_plus(pair)]))
        url = f"{self._scheme(names, target[1])}://{target[1]}{target[2] or '/'}" + (
            f"?{kept}" if kept else ""
        )
        body = handler.body()
        handler.unread = False
        if body and any(self.keys[name].encode() in body for name in names):
            raise No(400, "key_in_body", "the made-up key is in the body, and mi puts the real one only where its "
                     "config says, in a header or the URL")  # fmt: skip
        return Asked(names, handler.command, url, headers, body)

    def _shown(self, texts: list[str]) -> list[str]:
        """The keys whose made-up one is in these."""
        for text in [*texts]:  # Basic, whichever of the two parts has it
            if text[:6].lower() == "basic ":
                with contextlib.suppress(ValueError):
                    texts = [*texts, base64.b64decode(text[6:].strip()).decode("latin-1")]
        seen = {found for text in texts for found in _MADE_UP.findall(text)}
        return [name for name, key in self.keys.items()
                if any(hmac.compare_digest(key, each) for each in seen)]  # fmt: skip

    def _scheme(self, names: list[str], place: str) -> str:
        """Plain http only where a key's own config has that for this very server, and not https too."""
        known = {
            (rule.scheme, rule.host, rule.port)
            for name in names
            for rule in rules(self.specs[name])
        }
        for scheme in ("https", "http"):
            try:
                parts = split_url(f"{scheme}://{place}")
                server = norm_host(parts.hostname or ""), port_of(parts)
            except (PolicyError, ValueError):
                raise No(400, "bad_address", "there is no such address") from None
            if (scheme, *server) in known:
                return scheme
        return "https"

    def send(self, asked: Asked, handler: _Handler) -> None:
        """Send it on and pass the answer back. It raises `No` when there is none, and nothing has gone to
        the script yet."""
        cleaner, cut, ctx, use, came = Cleaner(self.scrubber), net.Cut(), None, None, []
        # The user may be asked about a change, and sees its body. What is no text can't be shown, and in what
        # reads as the place of a secret there is none: both go as they came
        text, sent, shown = "", {}, {}
        if asked.body is not None:
            text = asked.body.decode("utf-8", "replace")
            whole = "\0" not in text and text.encode("utf-8") == asked.body
            form = _shown(asked)
            files = web.declared_type(asked.headers).startswith("multipart/")
            shown = form or ({"body": text} if whole and not files else None)
            if (
                whole
                and not form
                and not web.placeholders(text)
                and not web.broken_placeholder(text)
            ):
                sent = {"body_text": text}
            else:
                sent = {"typed": shown or {}, "form": {}, "render": lambda _: asked.body}
        try:
            with self._lock:
                self._cuts.add(cut)
            ctx = self._context(asked.names, _Left(self._closing, handler.connection))
            ctx.state["unshown"] = shown is None
            parts = [(asked.url, "url"), (json.dumps(asked.headers), "header"), (text, "body")]
            req = web.prepare(ctx, TOOL, asked.method, asked.url, headers=asked.headers, auth=asked.names,
                              literal_parts=parts, **sent)  # fmt: skip
            use = self.service.uses.start(
                TOOL, asked.names, self.scrubber, method=asked.method, url=asked.url
            )
            local = functools.partial(self._local, asked, req.in_url)

            def stream(head: net.HttpResult):
                if not 200 <= head.status < 300 or head.status == 204 or asked.method == "HEAD":
                    return None
                kind = media_type(head)
                # an old client couldn't see that one broke off
                if (kind == _EVENTS or kind in _LINES) and handler.request_version != "HTTP/1.0":
                    decoding.only_utf8(head)
                    handler.begin(head, cleaner, local)
                    ends = _END_OF_EVENT if kind == _EVENTS else re.compile(rb"\n")
                    came.append(_Pieces(ends, handler.piece, cleaner))
                else:
                    came.append(_Whole())
                return came[0]

            req.live = web.Live([use], stream, cut, SILENCE)
            result = web.send(ctx, req)
            use.end(str(result.status))
            use = None  # its line is done, whatever comes of the rest
            self._answered(result, came[0] if came else None, asked, handler, cleaner, local)
        except _Gone:
            self._ended(use, ctx)
            handler.close_connection = True
        except Exception as exc:  # noqa: BLE001 - `_failed` says no more of it than may be said
            self._ended(use, ctx)
            no = self._failed(exc, ctx, asked)
            # half of an answer has gone: the script has to see that it isn't whole
            if handler.begun:
                self.note(str(no))
                handler.close_connection = True
                return
            raise no from None
        finally:
            if ctx is not None:
                ctx.broker.wipe()
            with self._lock:
                self._cuts.discard(cut)

    def _answered(self, result: net.HttpResult, came: _Whole | _Pieces | None, asked: Asked, handler: _Handler,
                  cleaner: Cleaner, local: Callable[[str], str]) -> None:  # fmt: skip
        if isinstance(came, _Pieces):
            if result.truncated:
                raise HTTPException("the stream ended early")
            came.finish()
            handler.finish_pieces(cleaner)
            return
        if result.truncated:
            raise _Long() if came is None else HTTPException("the answer ended early")
        if result.status in (401, 403):
            if (
                self._refused < REFUSALS
            ):  # it may have been replaced in its store, which may ask for a finger
                self._refused += 1
                for name in asked.names:
                    if store := self._held.get(self.specs[name].scheme):
                        store.forget()
            self.note(f"{split_url(asked.url).hostname} answered {result.status} to {asked.method}")
        data = bytes(came.data) if came is not None else result.body
        data, charset = cleaner.whole(result, data, media_type(result))
        handler.begin(result, cleaner, local, data, charset)

    def _local(self, asked: Asked, in_url: dict[str, tuple[str, str]], address: str) -> str:
        """An address of the site's as the script can follow it: mi's, if the key may go there, and otherwise
        the whole of it, since half an address would be one of mi's."""
        try:
            whole = urljoin(asked.url, address)
            without = web._without_keys(whole, [*in_url.values()])
            if without != whole:  # the site put it in, as for the next page: the script has its own
                own = "&".join(f"{where}={self.keys[name]}" for name, (where, _) in in_url.items())
                whole = f"{without}{'&' if '?' in without else '?'}{own}"
            parts = split_url(whole)
            server = parts.scheme, norm_host(parts.hostname or ""), port_of(parts)
        except (PolicyError, ValueError):
            return address
        known = [rule for name in asked.names for rule in rules(self.specs[name])
                 if (rule.scheme, rule.host, rule.port) == server]  # fmt: skip
        if not known:
            return whole
        rest = f"{parts.path or '/'}{'?' + parts.query if parts.query else ''}"
        return f"{self.base}/{netloc(known[0])}{rest}"

    def _ended(self, use, ctx: ToolContext | None) -> None:
        """How a request that failed ended, for the record."""
        if use is not None and ctx.answers:
            use.end(str(ctx.answers[-1].status))
        elif use is not None:
            use.end("no_answer" if ctx.state.get("unanswered") else "not_sent")

    def _failed(self, exc: BaseException, ctx: ToolContext | None, asked: Asked) -> No:
        """Why there is no answer, and what is known of what was sent: a script's SDK tries a request again
        when it isn't told that it may have arrived."""
        from mi_bot.agent import _site_of

        site = _site_of(asked.url)
        pending = ctx.state.get("unanswered") if ctx is not None else None
        unsure = bool(ctx and ctx.answers) or bool(pending)
        change = unsure and asked.method not in READ_ENTRIES
        after = ". It may have arrived, so check before you repeat it" if change else ""
        status = 502
        if getattr(exc, "code", "") == "redacted_marker":
            status, code = 403, "redacted_marker"
            why = (f"this request has {REDACTED} in it, which stands for a key that mi took out of an answer. Sent "
                   "on, it would take the place of the real one")  # fmt: skip
        elif isinstance(exc, PolicyError | ToolError | SecretError):
            what = f"{asked.method} {asked.url.partition('?')[0]}"
            status, code = 403, exc.code
            why = f"{what[:200]} wasn't sent: {str(exc).removesuffix('; public URLs need no auth')}"
        elif isinstance(exc, decoding.Unreadable):
            code, why = "unreadable", f"what {site} answered isn't shown: {exc}"
        elif isinstance(exc, _Long):
            code, why = "too_long", f"{site}'s answer is longer than mi passes on"
        elif isinstance(exc, Cancelled | net.WasCut):
            code, why = "cancelled", "the command ended"
        elif isinstance(exc, TimeoutError):
            code, why = "timeout", f"{site} didn't answer in time"
        elif isinstance(exc, OSError | HTTPException):  # its text may quote what was sent
            code, why = "network", f"the connection to {site} failed ({faults.why(exc)})"
        else:
            code, why = "internal", f"internal error ({type(exc).__name__})"
        return No(status, code, why + after, again=not change)


def media_type(head: net.HttpResult) -> str:
    return (head.header("content-type") or "").partition(";")[0].strip().lower()


def variable(name: str) -> str:
    """What the variables of a key begin with."""
    return "MI_" + re.sub(r"[^A-Z0-9]", "_", name.upper())


def key_variable(name: str) -> str:
    """The one with the made-up key: for a key of an env file, the name it has there."""
    key = split_key(name)
    return key[1] if key else f"{variable(name)}_KEY"


def sends_to(spec: SecretSpec) -> str:
    """For an agent that writes the command: which of its variables is the address, and which the key. The made-up key is
    worth nothing at the site itself, and three of four agents sent it there (2027-01-02)."""
    site, key = stands_for(spec), key_variable(spec.name)
    address = f"{variable(spec.name)}_API"
    first = rules(spec)[0]
    for var, text in SDKS.get(netloc(first), ({}, ()))[0].items():
        if text == "{key}":
            key = var
        else:
            address, site = var, text.replace("{url}", f"{first.scheme}://{netloc(first)}")
    return (
        f"${address} in place of {site}, with ${key} as the key. The site itself refuses that key"
    )


@dataclasses.dataclass(frozen=True)
class _Left:
    """Whether nobody waits for a request's answer: the command has ended, or the script hung up."""

    closing: threading.Event
    connection: socket.socket

    def is_set(self) -> bool:
        if self.closing.is_set():
            return True
        try:
            ready = select.select([self.connection], [], [], 0)[0]
            # its end, or what nobody asked for, behind which an end would be unseen
            return bool(ready)
        except (OSError, ValueError):
            return True


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128
    allow_reuse_address = os.name != "nt"  # where it would let another program have the port too
    standin: StandIn

    def server_bind(self) -> None:
        """Without http.server's own, which asks DNS for this machine's name."""
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def handle_error(self, request, client_address) -> None:
        """A script that hangs up is no news, and a trace could quote it."""


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = SILENCE
    server: _Server
    begun = unread = False  # whether an answer has begun; whether some of the request may be left

    def log_message(self, *args) -> None:
        pass

    def version_string(self) -> str:
        return "mi"

    def __getattr__(self, name: str):
        if name.startswith("do_"):  # each method: a wrong one gets mi's own answer
            return self._any
        raise AttributeError(name)

    def _any(self) -> None:
        standin = self.server.standin
        self.begun = self.chunked = False
        self.unread = bool(
            self.headers.get("Transfer-Encoding") or self.headers.get("Content-Length", "0") != "0"
        )
        try:
            standin.send(standin.read(self), self)
        except _Gone:
            self.close_connection = True
        except No as no:
            said = standin.scrubber.scrub_text(f"mi: {no}")
            standin.note(said.removeprefix("mi: "))
            self._say(no.status, no.code, said, again=no.again)

    def send_error(self, code, message=None, explain=None) -> None:
        """What http.server can't read at all."""
        self._say(
            code if code < 500 else 400, "bad_request", "mi: this isn't a request that mi can read"
        )

    def _say(self, status: int, code: str, message: str, *, again: bool = True) -> None:
        # OpenAI's, Anthropic's and Stripe's SDKs each find the message here
        data = json.dumps(
            {"type": "error", "error": {"type": "mi", "code": code, "message": message}}
        ).encode()
        self.close_connection = True
        if self.unread:
            self._leave_unread()
        # OpenAI's and Anthropic's SDKs heed it
        more = [] if again else [("X-Should-Retry", "false")]
        with contextlib.suppress(_Gone):
            self._head(status, [("Content-Type", "application/json"), ("Connection", "close"), *more,
                                ("Content-Length", str(len(data)))])  # fmt: skip
            self._write(b"" if getattr(self, "command", "") == "HEAD" else data)

    # ------------------------------------------------------------------- what it asks

    def body(self) -> bytes | None:
        said = self.headers
        lengths, coded = (
            said.get_all("Content-Length") or [],
            said.get_all("Transfer-Encoding") or [],
        )
        if coded:
            if lengths or [each.strip().lower() for each in coded] != ["chunked"]:
                raise No(400, "bad_request", "mi can't tell how long this request's body is")
            return self._chunks()
        if not lengths:
            return None
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,15}", lengths[0].strip()):
            raise No(400, "bad_request", "mi can't tell how long this request's body is")
        if (size := int(lengths[0])) > MOST:
            raise self._too_long()
        return self._exactly(size)

    def _leave_unread(self) -> None:
        """Take in what may be left of a body, up to a point: closed over it, a connection is reset, and the
        script wouldn't see why."""
        with contextlib.suppress(OSError, ValueError):
            self.connection.settimeout(0.2)
            for _ in range(64):
                if not self.rfile.read1(65536):
                    break
            self.connection.settimeout(self.timeout)

    def _too_long(self) -> No:
        return No(
            413, "body_too_long", f"mi sends at most {MOST // 1024 // 1024} MB in one request"
        )

    def _exactly(self, size: int) -> bytes:
        try:
            data = self.rfile.read(size)
        except OSError:
            raise _Gone() from None
        if len(data) != size:
            raise _Gone()
        return data

    def _chunks(self) -> bytes:
        data = bytearray()
        while True:
            line = self._line()
            if not re.fullmatch(rb"[0-9A-Fa-f]{1,8}", size := line.partition(b";")[0].strip()):
                raise No(400, "bad_request", "mi can't tell how long this request's body is")
            if not int(size, 16):
                break
            if len(data) + int(size, 16) > MOST:
                raise self._too_long()
            data += self._exactly(int(size, 16))
            if self._exactly(2) != b"\r\n":
                raise No(400, "bad_request", "mi can't tell how long this request's body is")
        for _ in range(100):  # what may come after the last one means nothing to mi
            if not self._line().strip():
                return bytes(data)
        raise No(400, "bad_request", "mi can't tell where this request ends")

    def _line(self) -> bytes:
        try:
            line = self.rfile.readline(4097)
        except OSError:
            raise _Gone() from None
        if not line.endswith(b"\n"):
            raise _Gone()
        return line

    # --------------------------------------------------------------- what it is answered

    def begin(self, head: net.HttpResult, cleaner: Cleaner, local: Callable[[str], str],
              data: bytes | None = None, charset: str = "") -> None:  # fmt: skip
        """The head of an answer, and with `data` all of it. Without, `piece` is called for each part."""
        ends = {part.strip().lower() for name, value in head.headers if name.lower() == "connection"
                for part in value.split(",")}  # fmt: skip
        headers = []
        for name, value in head.headers:
            lower = name.lower()
            if lower in _KEPT_BACK or lower in ends or not _NAME.fullmatch(name):
                continue
            if lower in _ADDRESSES:
                value = (re.sub(r"<([^<>]*)>", lambda found: f"<{local(found[1])}>", value) if lower == "link"
                         else local(value))  # fmt: skip
            if lower == "content-type" and charset:
                value = f"{media_type(head)}; charset={charset}"
            with contextlib.suppress(UnicodeError):  # read as Latin-1, which a site's UTF-8 isn't
                value = cleaner.text(value.encode("latin-1").decode("utf-8"))
                value = value.encode("utf-8").decode("latin-1")
            clean = [
                cleaner.text(text).replace("\r", " ").replace("\n", " ") for text in (name, value)
            ]
            if clean[0] == name:  # else the name had a key in it
                headers.append((name, clean[1]))
        bodyless = self.command == "HEAD" or head.status in (204, 304)
        if data is None:
            self.chunked = self.request_version != "HTTP/1.0"
            headers += [("Transfer-Encoding", "chunked")] if self.chunked else []
            if not self.chunked:
                self.close_connection = True
        elif bodyless:
            headers += (
                [("Content-Length", size)]
                if (size := head.header("content-length") or "").isdigit()
                else []
            )
        else:
            headers.append(("Content-Length", str(len(data))))
        if cleaner.count:
            headers.append(("X-Mi-Hidden", str(cleaner.count)))
        if self.close_connection:
            headers.append(("Connection", "close"))
        self.begun = True
        self._head(head.status, headers)
        if data and not bodyless:
            self._write(data)
        if data is not None and cleaner.count:
            self.server.standin.note(_hid(cleaner.count))

    def piece(self, data: bytes) -> None:
        if data:
            self._write(b"%x\r\n%s\r\n" % (len(data), data) if self.chunked else data)

    def finish_pieces(self, cleaner: Cleaner) -> None:
        if self.chunked:
            self._write(b"0\r\n\r\n")
        if cleaner.count:
            self.server.standin.note(_hid(cleaner.count))

    def _head(self, status: int, headers: list[tuple[str, str]]) -> None:
        if self.request_version == "HTTP/0.9":  # which has none
            raise _Gone()
        self.send_response_only(status)
        for name, value in headers:
            self._headers_buffer.append(f"{name}: {value}\r\n".encode("latin-1", "replace"))
        try:
            self.end_headers()
        except OSError:
            raise _Gone() from None

    def _write(self, data: bytes) -> None:
        try:
            self.wfile.write(data)
            self.wfile.flush()
        except OSError:
            raise _Gone() from None


def _hid(count: int) -> str:
    return f"an answer had {count} key{'s' * (count > 1)} in it, which the command didn't get"
