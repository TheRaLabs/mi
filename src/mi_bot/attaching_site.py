"""An attached MCP server at an address: MCP's Streamable HTTP (docs/sdlc/mcp-servers/spec.md, part 2).

Each message of the agent is a POST of its own, on a connection of its own, and goes through the
code that sends every other request with a key (tools/web.py): where the key may go, the address,
the certificate, and a token in place of a key that has an exchange. Its answer is JSON or a stream
of events, and each event goes to the agent as it arrives, through the `Relay` that a program's
messages go through.

What the site says when it takes no message (a page, a login form, its reasons) isn't MCP, so the
agent gets mi's own words and the status in its place.
"""

from __future__ import annotations

import base64
import dataclasses
import json
import math
import re
import secrets as pysecrets
import threading
import time
from collections.abc import Callable
from http.client import HTTPException
from typing import Any

from mi_bot import attaching, faults, net
from mi_bot.attaching import CALL, TOOL, Message, Relay
from mi_bot.checking import REFUSED, rejected, rejected_sentence
from mi_bot.config import Config, McpServerSpec
from mi_bot.mcp.protocol import META_VERSION
from mi_bot.policy import EgressPolicy, PolicyError
from mi_bot.scrub import Scrubber
from mi_bot.secrets.base import SecretError, SecretValue
from mi_bot.secrets.broker import SecretBroker
from mi_bot.tools import web
from mi_bot.tools.base import Cancelled, ToolContext, ToolError
from mi_bot.uses import Use

# Seconds without a byte, a comment in a stream included, before mi gives up on an answer. As long as
# Node's own fetch waits, which many agents would use here. The agent can give up sooner: it cancels
SILENCE = 300
BRIEF = 2  # and for the last word to a server, when the agent is gone
AT_ONCE = 32  # requests of the agent that the server hasn't answered
JSON, EVENTS = "application/json", "text/event-stream"
INITIALIZED = b'{"jsonrpc":"2.0","method":"notifications/initialized"}'

_VISIBLE = re.compile(r"[!-~]{1,4096}")  # a session's id, as the standard has it
_VERSION = re.compile(r"[0-9A-Za-z.-]{1,32}")
_PLAIN = re.compile(r"[!-~](?:[ -~]*[!-~])?")  # what a header carries as it is
_HEADER = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,100}")
_NAMED = {CALL: "name", "prompts/get": "name", "resources/read": "uri"}  # for Mcp-Name


class TooLong(Exception):
    """The server's message is over the limit. Nobody could answer that request any more."""


class Events:
    """A text/event-stream, read as it comes (by WHATWG's rules). `hear` gets the data of each whole
    event, never a part of one: a key may lie across two pieces of what arrives. What the stream ends
    in the middle of is no event. It returns what `hear` does."""

    def __init__(self, hear: Callable[[bytes], bool]):
        self._hear = hear
        self._kept: list[bytes] = []  # of a line that isn't whole yet
        self._data: list[bytes] = []  # of an event that isn't
        self._size, self._kind = 0, b""
        self._first, self._half = True, False  # half: a CR came last, and its LF may follow

    def __call__(self, chunk: bytes) -> bool:
        if self._half and chunk[:1] == b"\n":
            chunk = chunk[1:]
        self._half = chunk.endswith(b"\r")
        *ended, rest = re.split(rb"\r\n|\n|\r", chunk)
        for part in ended:
            line = b"".join([*self._kept, part])
            self._kept = []
            self._size += len(part)
            if self._line(line):
                return True
        if rest:
            self._kept.append(rest)
            self._size += len(rest)
        if self._size > attaching.MAX_MESSAGE:
            raise TooLong()
        return False

    def _line(self, line: bytes) -> bool:
        if self._first:
            self._first, line = False, line.removeprefix(b"\xef\xbb\xbf")
        if not line:
            data, kind = b"\n".join(self._data), self._kind
            self._data, self._size, self._kind = [], 0, b""
            # an event of another kind, or with no data (a server may begin with one), is no message
            return bool(data) and kind in (b"", b"message") and self._hear(data)
        name, _, value = line.partition(b":")  # with no name, it is a comment
        value = value.removeprefix(b" ")
        if name == b"data":
            self._data.append(value)
        elif name == b"event":
            self._kind = value
        if name != b"data":
            self._size -= len(line)  # comments may go on for days
        return False


class _Whole:
    """An answer that is one JSON document."""

    def __init__(self) -> None:
        self._chunks: list[bytes] = []
        self._size = 0

    def __call__(self, chunk: bytes) -> None:
        self._chunks.append(chunk)
        self._size += len(chunk)
        if self._size > attaching.MAX_MESSAGE:
            raise TooLong()

    def data(self) -> bytes:
        return b"".join(self._chunks)


class _Held:
    """The store of the server's key, asked once and then again only when the site refused the key. A
    password manager can take a second or a fingerprint, and a session has many messages."""

    def __init__(self, store: Callable[[], Any]):
        self._store, self._lock = store, threading.Lock()
        self._values: dict[str, bytes] = {}

    def fetch(self, ref: str) -> SecretValue:
        with self._lock:  # one question for the first messages, and not one for each
            if ref not in self._values:
                self._values[ref] = self._store().fetch(ref).reveal().encode("utf-8")
            return SecretValue(self._values[ref])

    def forget(self) -> None:
        with self._lock:
            self._values.clear()


@dataclasses.dataclass(eq=False)
class _Going:
    """A message on its way, and what ends that."""

    asks: list[Any] = dataclasses.field(default_factory=list)
    modern: bool = False
    cancel: threading.Event = dataclasses.field(default_factory=threading.Event)
    cut: net.Cut = dataclasses.field(default_factory=net.Cut)
    ctx: ToolContext | None = None

    @property
    def left(self) -> bool:
        """Whether it is on its way to the server, or was."""
        return self.ctx is not None and bool(self.ctx.sent_to)

    def stop(self) -> None:
        self.cancel.set()
        self.cut.cut()


def _modern(said: Any) -> str:
    """The version that a request names itself, since 2026-07-28; "" for an earlier one, which goes by
    the `initialize` before it."""
    params = said.get("params") if isinstance(said, dict) else None
    meta = params.get("_meta") if isinstance(params, dict) else None
    version = meta.get(META_VERSION) if isinstance(meta, dict) else None
    return version if isinstance(version, str) and _VERSION.fullmatch(version) else ""


def _encoded(value: Any) -> str:
    """A value of the agent's as a header can carry it (2026-07-28, "Value Encoding")."""
    text = value if isinstance(value, str) else json.dumps(value)
    # and what web.py would take for the place of a secret
    marked = (text.startswith("=?base64?") and text.endswith("?=")) or "{" in text
    if _PLAIN.fullmatch(text) and not marked:
        return text
    return f"=?base64?{base64.b64encode(text.encode('utf-8', 'replace')).decode()}?="


def _mirrored(schema: Any, path: tuple[str, ...] = ()) -> dict[str, tuple[str, ...]]:
    """Which arguments of a tool its server wants in headers too, by the header (`x-mcp-header`)."""
    found: dict[str, tuple[str, ...]] = {}
    members = schema.get("properties") if isinstance(schema, dict) else None
    for name, member in members.items() if isinstance(members, dict) and len(path) < 20 else ():
        header = member.get("x-mcp-header") if isinstance(member, dict) else None
        if isinstance(header, str) and _HEADER.fullmatch(header):
            found[f"Mcp-Param-{header}"] = (*path, name)
        found |= _mirrored(member, (*path, name))
    return found


class Site:
    """The server's side, for one at an address."""

    ended = False  # it never does by itself

    def __init__(self, relay: Relay, spec: McpServerSpec):
        from mi_bot.agent import _site_of

        self.relay, self.url, self.key = relay, spec.url, spec.secret
        self.site = _site_of(spec.url)
        self._going: list[_Going] = []
        self._lock = threading.Lock()
        self._sending: float | None = None  # since when, for `stuck`
        self._session = self._version = ""
        self._begun = True  # whether the last session that mi began itself is one
        self._hello = b""  # the agent's own `initialize`, to begin a session again with
        self._renewing = threading.Lock()
        self._mirrors: dict[str, dict[str, tuple[str, ...]]] = {}  # tool -> header -> argument
        self._held = _Held(lambda: relay.service.stores[self._scheme])

    @staticmethod
    def check(relay: Relay, spec: McpServerSpec) -> None:
        """What would stop every message, said before the user is asked for anything."""
        ctx = _context(relay, spec.secret, {}, _Going(), math.inf)
        secret = ctx.policy.check_slot(spec.secret, "auth", "POST", spec.url)
        if secret.response == "status":
            raise ToolError("slot_not_allowed", f'{spec.secret} has response = "status", which keeps answers '
                            "from the agent, and an MCP server is of no use without them")  # fmt: skip

    @property
    def _scheme(self) -> str:
        return self.relay.service.config.secrets[self.key].scheme

    # ------------------------------------------------------------------ from the agent

    def send(self, message: Message) -> None:
        """A request goes on a thread of its own, so that a long one holds up no other. What is no
        request, and the `initialize` that begins the session, goes before what comes after it."""
        said, asks = message.said, message.asks
        method = said.get("method") if isinstance(said, dict) else None
        # The agent no longer wants an answer. A request that waits for its token doesn't leave any
        # more. Of one that has, a server since 2026-07-28 takes the end of the connection for a
        # cancel, and before, it has to be told as well
        unwanted = self._unwanted(said) if method == "notifications/cancelled" else []
        for going in unwanted:
            if going.modern or not going.left:
                going.stop()
        if unwanted and all(going.modern or not going.left for going in unwanted):
            self.relay.fail(message, "", "not_sent")
            return
        going = _Going(asks, bool(_modern(said)))
        with self._lock:
            # a cancel always gets through: it is what makes room
            full = bool(asks) and sum(bool(each.asks) for each in self._going) >= AT_ONCE
            if not full:
                self._going.append(going)
        if full:
            self.relay.fail(message, f"the MCP server {self.relay.name} has {AT_ONCE} requests of yours that it "
                            "hasn't answered, so mi didn't pass this one on", "not_sent")  # fmt: skip
        elif asks and method != "initialize":
            threading.Thread(target=self._post, args=(message, going), daemon=True).start()
        else:
            self._sending = time.monotonic()
            try:
                self._post(message, going)
            finally:
                self._sending = None
                for each in unwanted:
                    each.stop()

    def stuck(self) -> bool:
        """Whether the server keeps mi from reading the agent, so that it wouldn't see it leave."""
        since = self._sending
        return since is not None and time.monotonic() - since > attaching.LET_GO

    def _unwanted(self, said: dict[str, Any]) -> list[_Going]:
        params = said.get("params")
        asked = json.dumps(params.get("requestId") if isinstance(params, dict) else None)
        with self._lock:
            return [going for going in self._going if asked in map(json.dumps, going.asks)]

    def _post(self, message: Message, going: _Going) -> None:
        """One message and its answer. Whatever happens, each request in it ends with one."""
        why, outcome = "", "no_answer"
        try:
            why, outcome = self._talk(message, going)
        except Exception as exc:  # noqa: BLE001 - a bug mustn't quote what the site said, or be a hang
            why = f"internal error ({type(exc).__name__})"
        finally:
            with self._lock:
                self._going.remove(going)
            self.relay.fail(message, why, outcome)

    # ----------------------------------------------------------------- one request

    def _talk(self, message: Message, going: _Going) -> tuple[str, str]:
        """Send it and pass on what comes back: why what is still unanswered has no answer, and how it
        ended, for the record."""
        relay, asks = self.relay, message.asks
        first = isinstance(message.said, dict) and message.said.get("method") == "initialize"
        if first:
            self._session = self._version = ""
        session = "" if _modern(message.said) else self._session

        def hear(data: bytes) -> bool:
            # a message is one line to the agent, and JSON has a line's end only between its parts
            line = data.replace(b"\r", b" ").replace(b"\n", b" ")
            if not relay.pass_on(line, lambda answer: self._learn(answer, first)):
                relay.say(data.decode("utf-8", "replace"))
            return bool(asks) and not relay.waits(message)

        try:
            ctx = going.ctx = _context(relay, self.key, self._stores(), going, math.inf)
        except (PolicyError, SecretError) as exc:  # its env file can't be read, say
            return str(exc), "not_sent"
        # what isn't a request keeps mi from reading the agent, and is answered with no more than a status
        silence = SILENCE if asks else ctx.config.limits.http_seconds
        headers = self._headers(message, session)
        result, came = None, []
        try:
            result = self._exchange(ctx, "POST", message.line, headers, message.uses, going, silence,
                                    self._reader(first, hear, came, wanted=bool(asks)))  # fmt: skip
            if came and isinstance(came[0], _Whole) and not result.truncated:
                hear(came[0].data())
        except Exception as exc:  # noqa: BLE001 - `_failed` says no more of it than may be said
            return self._failed(exc, ctx, message)
        finally:
            ctx.broker.wipe()
        if first and result.status < 300 and not relay.waits(message):
            self._hello = message.line
        return self._said(ctx, result, message, session, bool(came))

    def _reader(
        self, first: bool, hear: Callable[[bytes], bool], came: list, *, wanted: bool
    ) -> net.Stream:
        """How to read an answer, by what its head says it is. Where none is `wanted`, only the status
        counts: mi reads nothing of the agent until it is here, and a body may never end."""

        def stream(head: net.HttpResult):
            if not wanted:
                return net.unread
            if not 200 <= head.status < 300:
                return None
            given = head.header("mcp-session-id") or ""
            if first and _VISIBLE.fullmatch(given):
                self._session = given
            kind = (head.header("content-type") or "").partition(";")[0].strip().lower()
            if kind in (JSON, EVENTS):
                came.append(_Whole() if kind == JSON else Events(hear))
            return came[0] if came else None

        return stream

    def _exchange(self, ctx: ToolContext, method: str, body: bytes | None, headers: dict[str, str],
                  uses: list[Use | None], going: _Going, silence: float, stream: net.Stream) -> net.HttpResult:  # fmt: skip
        """The request itself, checked and sent as any other with a key (web.py). The agent's words are
        its body, just as they came: no placeholder in them means anything."""
        render = (lambda _: body) if body is not None else None
        with self.relay.asking():
            req = web.prepare(ctx, TOOL, method, self.url, headers=headers, auth=self.key,
                              literal_parts=[], content_type=JSON, render=render)  # fmt: skip
            req.live = web.Live([u for u in uses if u is not None], stream, going.cut, silence)
            return web.send(ctx, req)

    def _stores(self) -> dict[str, Any]:
        """The service's, but for the key's own. Not for a sign-in: others of the user's mi replace
        what is stored for it at any time (exchange.py)."""
        stores, secret = self.relay.service.stores, self.relay.service.config.secrets.get(self.key)
        if secret is None or (secret.exchange and secret.exchange.signed_in):
            return stores
        return {**stores, secret.scheme: self._held}

    def _headers(self, message: Message, session: str) -> dict[str, str]:
        headers, said = {"Accept": f"{JSON}, {EVENTS}"}, message.said
        if version := _modern(said):
            params = said["params"]
            headers |= {"MCP-Protocol-Version": version, "Mcp-Method": said.get("method", "")}
            if isinstance(named := params.get(_NAMED.get(said.get("method"), "")), str):
                headers["Mcp-Name"] = _encoded(named)
            if said.get("method") == CALL:
                for header, path in self._mirrors.get(params["name"], {}).items():
                    value: Any = params.get("arguments")
                    for name in path:
                        value = value.get(name) if isinstance(value, dict) else None
                    if isinstance(value, str | int):
                        headers[header] = _encoded(value)
            return headers
        if session:
            headers["Mcp-Session-Id"] = session
        if self._version:
            headers["MCP-Protocol-Version"] = self._version
        return headers

    def _learn(self, answer: dict[str, Any], first: bool) -> None:
        """What later messages need of an answer."""
        result = answer.get("result")
        if not isinstance(result, dict):
            return
        version, tools = result.get("protocolVersion"), result.get("tools")
        if first and isinstance(version, str) and _VERSION.fullmatch(version):
            self._version = version
        for tool in tools if isinstance(tools, list) else ():
            if isinstance(tool, dict) and isinstance(tool.get("name"), str):
                self._mirrors[tool["name"]] = _mirrored(tool.get("inputSchema"))

    # ---------------------------------------------------------- what became of it

    def _said(self, ctx: ToolContext, result: net.HttpResult, message: Message, session: str,
              read: bool) -> tuple[str, str]:  # fmt: skip
        """What an answer that is no message, or not a whole one, means for what is still unanswered."""
        relay, status, said = self.relay, result.status, str(result.status)
        if status < 300:
            if not message.asks:
                return "", said
            why = "ended its answer before it was whole" if read else "answered with no MCP message"
            return f"{self.site} {why}{_unsure(message)}", "no_answer"
        config, person = relay.service.config, relay.service.caller == "person"
        if status in REFUSED:
            self._held.forget()  # it may have been replaced since
            refused = rejected(ctx.answers, config)
            return rejected_sentence(refused, config, person, together=True), said
        if status == 404 and session:
            return self._again(session), said
        if self._own_error(result, message):
            return "", said
        if status < 400:
            return (f"{self.site} answered {said}, which sends on to another address, and mi sends a key to "
                    "no other than the one in its config"), said  # fmt: skip
        return f"{self.site} answered {said}{_unsure(message) if status >= 500 else ''}", said

    def _own_error(self, result: net.HttpResult, message: Message) -> bool:
        """Whether the server said what is wrong in MCP's own terms, which the agent may need: it can't
        agree on a version without. Only an error, for the very request that this was."""
        try:
            error = json.loads(result.body.decode("utf-8"))
            mine = isinstance(error["error"]["code"], int) and "result" not in error
            mine = mine and "method" not in error and error["jsonrpc"] == "2.0"
        except (ValueError, KeyError, TypeError, RecursionError):
            return False
        if not mine or result.truncated or message.asks != [error.get("id")]:
            return False
        line = result.body.replace(b"\r", b" ").replace(b"\n", b" ")
        return self.relay.pass_on(line)

    def _again(self, old: str) -> str:
        """The server ended the session, and the standard wants a new one begun. The message isn't sent
        again by mi: what the server knew of the old session is gone, and that is for the agent."""
        ended = f"{self.site} had ended its session with you, so this wasn't done."
        with self._renewing:
            if (
                self._session == old
            ):  # else another request of the agent was the first to hear of it
                self._session = self._version = ""
                self._begun = self._begin()
            if self._begun:
                return f"{ended} mi began a new one, so try once more; what the server kept in the old one is gone"
        return f"{ended} mi couldn't begin a new one: connect to it again"

    def _begin(self) -> bool:
        """Say the agent's own hello again. Its answer is mi's to read, since the agent has had one."""
        relay = self.relay
        if not self._hello or relay.now() is None:
            return False

        def talk(line: bytes, method: str) -> bool:
            going = _Going()
            with self._lock:
                self._going.append(going)
            came: list[Any] = []
            heard: list[bool] = []
            ctx = use = None
            first = method == "initialize"

            def hear(data: bytes) -> bool:
                answer = json.loads(data)
                if isinstance(answer, dict) and "result" in answer:
                    self._learn(answer, first)
                    heard.append(True)
                return bool(heard)

            try:
                ctx = _context(relay, self.key, self._stores(), going, math.inf)
                use = relay.record(method, f"{relay.name}: {method}")
                headers = {"Accept": f"{JSON}, {EVENTS}"}
                headers |= {"Mcp-Session-Id": self._session} if self._session else {}
                headers |= {"MCP-Protocol-Version": self._version} if self._version else {}
                result = self._exchange(ctx, "POST", line, headers, [use], going, ctx.config.limits.http_seconds,
                                        self._reader(first, hear, came, wanted=first))  # fmt: skip
                if came and isinstance(came[0], _Whole):
                    hear(came[0].data())
                use.end(str(result.status))
                return result.status < 300 and (bool(heard) or not first)
            except Exception:  # noqa: BLE001 - there is no session, then, and `_again` says that
                if use is not None:
                    use.end("no_answer")
                return False
            finally:
                if ctx is not None:
                    ctx.broker.wipe()
                with self._lock:
                    self._going.remove(going)

        return talk(self._hello, "initialize") and talk(INITIALIZED, "notifications/initialized")

    def _failed(self, exc: Exception, ctx: ToolContext, message: Message) -> tuple[str, str]:
        """No answer, and what is known of what was sent. An agent that is told nothing was may send it
        again, so that has to be true."""
        outcome = "no_answer" if ctx.state.get("unanswered") or ctx.answers else "not_sent"
        unsure = _unsure(message) if outcome == "no_answer" else ""
        if isinstance(exc, PolicyError | ToolError | SecretError):
            return str(exc), outcome
        if isinstance(exc, Cancelled | net.WasCut):
            return f"this was cancelled{unsure}", outcome
        if isinstance(exc, TooLong):
            return f"{self.site} sent a message over 64 MB{unsure}", outcome
        if isinstance(exc, TimeoutError):
            return f"{self.site} didn't answer in time{unsure}", outcome
        if isinstance(exc, ConnectionRefusedError):
            return f"{self.site} takes no connection", "not_sent"
        if isinstance(exc, OSError | HTTPException):  # its text may quote what was sent
            return f"the connection to {self.site} failed ({faults.why(exc)}){unsure}", outcome
        return f"internal error ({type(exc).__name__})", outcome

    # -------------------------------------------------------------------------- the end

    def close(self, now: bool = False) -> int:
        """The agent is gone. What it had asked has 5 seconds to come, and none with `now`. Then the
        connections end, and so does the session."""
        until = time.monotonic() + (0 if now else attaching.LET_GO)
        while self._going and time.monotonic() < until:
            time.sleep(0.02)
        for going in list(self._going):
            going.stop()
        until = time.monotonic() + 1  # each writes how it ended
        while self._going and time.monotonic() < until:
            time.sleep(0.02)
        if self._session:
            ends = threading.Thread(target=self._end_session, daemon=True)
            ends.start()
            ends.join(BRIEF)
        self._held.forget()
        return 0

    def _end_session(self) -> None:
        relay, going = self.relay, _Going()
        secret = relay.service.config.secrets.get(self.key)
        # not worth a new token, which for a sign-in may replace what is stored just as mi ends
        if relay.now() is None or (
            secret and secret.exchange and not relay.service.tokens.has(self.key)
        ):
            return
        ctx, use = _context(relay, self.key, self._stores(), going, time.monotonic() + BRIEF), None
        try:
            if not ctx.policy.permits(self.key, "auth", "DELETE", self.url):
                return  # the config lets this key POST only, and a session ends by itself, too
            use = relay.record("DELETE", f"{relay.name}: ends its session")
            headers = {"Mcp-Session-Id": self._session}
            headers |= {"MCP-Protocol-Version": self._version} if self._version else {}
            result = self._exchange(ctx, "DELETE", None, headers, [use], going, BRIEF,
                                    lambda head: net.unread)  # fmt: skip
            use.end(str(result.status))
        except Exception:  # noqa: BLE001 - nobody is left to tell
            if use is not None:
                use.end("no_answer")
        finally:
            ctx.broker.wipe()


def _unsure(message: Message) -> str:
    """What to add when a call may have been made."""
    called = any(each.get("method") == CALL for each in message.batch)
    return ". It may have been done or not, so check before you repeat it" if called else ""


def _context(
    relay: Relay, key: str, stores: dict[str, Any], going: _Going, deadline: float
) -> ToolContext:
    """What one request runs in, as a task's or a `call_api`'s does. The user was asked about the key when
    the server started, and a question before each message would be one nobody reads, so here none is
    asked."""
    from mi_bot.agent import authorize

    service, kw = relay.service, relay.service.runner_kw
    config: Config = service.config
    config = dataclasses.replace(
        config, security=dataclasses.replace(config.security, confirm_all=False)
    )
    names, specs, entries = authorize(config, [key])
    specs[key] = dataclasses.replace(specs[key], confirm=False)
    broker = SecretBroker(config, stores or service.stores, names, relay.scrubber, None, service.log,
                          pysecrets.token_hex(8), specs=specs, entries=entries, record=service.uses,
                          tokens=service.tokens)  # fmt: skip
    policy = EgressPolicy(config, relay.scrubber, names, kw.get("resolver"), specs)
    return ToolContext(config, policy, broker, relay.scrubber, Scrubber("off"), deadline, broker.task_id,
                       service.uses, going.cancel, service.log, kw.get("ssl_context"))  # fmt: skip
