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

from mi_bot import attaching, calling, decoding, faults, net
from mi_bot.attaching import CALL, TOOL, Later, Message, Relay
from mi_bot.checking import REFUSED, rejected, rejected_sentence
from mi_bot.config import Config, McpServerSpec
from mi_bot.locking import Thing
from mi_bot.mcp.protocol import META_VERSION
from mi_bot.policy import EgressPolicy, PolicyError
from mi_bot.scrub import Scrubber
from mi_bot.secrets.base import SecretError, SecretValue
from mi_bot.secrets.broker import SecretBroker
from mi_bot.tools import web
from mi_bot.tools.base import Cancelled, ToolContext, ToolError

# Seconds without a byte, a comment in a stream included, before mi gives up on an answer. As long as
# Node's own fetch waits, which many agents would use here. The agent can give up sooner: it cancels
SILENCE = 300
HELLO = 120  # seconds in all for the answer to `initialize`: a server may have to wake up first
BRIEF = 2  # and for the last word to a server, when the agent is gone
AT_ONCE = 32  # requests of the agent that the server hasn't answered, and as many other messages
MIRRORED = 500  # tools whose arguments a server may want in headers
JSON, EVENTS = "application/json", "text/event-stream"
ACCEPT = {"Accept": f"{JSON}, {EVENTS}"}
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
        if b"\0" in name:  # UTF-16, say, in which nothing would ever be heard
            raise decoding.Unreadable(decoding.NO_TEXT)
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
        self._store, self._asking = store, threading.Lock()
        self._values: dict[str, bytes] = {}

    def fetch(self, ref: str) -> SecretValue:
        with self._asking:  # one question for the first messages, and not one for each
            values = self._values
            if ref not in values:
                values[ref] = self._store().fetch(ref).reveal().encode("utf-8")
            return SecretValue(values[ref])

    def forget(self) -> None:
        """It doesn't wait for a store that is being asked, which may never answer. What that one says
        then isn't kept."""
        self._values = {}


@dataclasses.dataclass(eq=False)
class _Session:
    """What the server said when the session began, and wants back with each later message."""

    id: str = ""
    version: str = ""

    def learn(self, result: dict[str, Any]) -> None:
        version = result.get("protocolVersion")
        if isinstance(version, str) and _VERSION.fullmatch(version):
            self.version = version

    def headers(self) -> dict[str, str]:
        said = {"Mcp-Session-Id": self.id, "MCP-Protocol-Version": self.version}
        return {name: text for name, text in said.items() if text}


@dataclasses.dataclass(eq=False)
class _Going:
    """A message on its way, and what ends that."""

    message: Message | None = None  # none: it is one of mi's own
    modern: bool = False
    cancel: threading.Event = dataclasses.field(default_factory=threading.Event)
    cut: net.Cut = dataclasses.field(default_factory=net.Cut)
    done: threading.Event = dataclasses.field(default_factory=threading.Event)
    ctx: ToolContext | None = None
    session: _Session | None = None  # the one that this begins, or that it belongs to

    @property
    def asks(self) -> list[Any]:
        return self.message.asks if self.message else []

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


def _mirrored(
    schema: Any, path: tuple[str, ...] = (), found: dict[str, tuple[str, ...]] | None = None
) -> dict[str, tuple[str, ...]]:
    """Which arguments of a tool its server wants in headers too, by the header (`x-mcp-header`). At
    most 32 of them, on all levels together, and none with a name that is longer than any name."""
    found = {} if found is None else found
    members = schema.get("properties") if isinstance(schema, dict) else None
    for name, member in members.items() if isinstance(members, dict) and len(path) < 20 else ():
        if len(found) >= 32:
            break
        header = member.get("x-mcp-header") if isinstance(member, dict) else None
        if isinstance(header, str) and _HEADER.fullmatch(header) and len(name) <= 200:
            found[f"Mcp-Param-{header}"] = (*path, name)
        _mirrored(member, (*path, name), found)
    return found


def refused_there(config: Config, key: str, url: str) -> str:
    """Why a server at `url` can't have this key, and what to write so that it can; or "". The one check of
    it, for `mi servers add`, `mi doctor` and an agent that connects."""
    entry, _, name = key.partition(".")
    spec = config.envfiles[entry].key_spec(name) if name else config.secrets[key]
    policy = EgressPolicy(config, Scrubber("off"), [key], specs={key: spec})
    try:
        policy.check_slot(key, "auth", "POST", url)
    except PolicyError as exc:
        fix = f'. In mi\'s config, add "POST {url.partition("?")[0]}" to its allow_urls' if exc.code in (
            "url_not_allowed", "method_not_allowed") else ""  # fmt: skip
        return f"{str(exc).removesuffix('; public URLs need no auth')}{fix}"
    if spec.response == "status":
        return (f'{key} has response = "status", which keeps answers from the agent, and an MCP server is of '
                "no use without them")  # fmt: skip
    return ""


class Site:
    """The server's side, for one at an address."""

    ended = False  # it never does by itself

    def __init__(self, relay: Relay, spec: McpServerSpec, started: Later):
        from mi_bot.agent import _site_of

        self.relay, self.url, self.key = relay, spec.url, spec.secret
        self.site = _site_of(spec.url)
        self._started = started  # the line for that
        self._going: list[_Going] = []
        self._lock = threading.Lock()
        self._opening: _Going | None = (
            None  # what the session begins with, which the rest waits for
        )
        self._session = _Session()
        self._hello = b""  # the agent's own `initialize`, to begin a session again with
        self._renewing, self._tries = threading.Lock(), 0
        self._mirrors: dict[str, dict[str, tuple[str, ...]]] = {}  # tool -> header -> argument
        self._held = _Held(lambda: relay.service.stores[self._scheme])

    @property
    def _scheme(self) -> str:
        return self.relay.service.config.secrets[self.key].scheme

    # ------------------------------------------------------------------ from the agent

    def send(self, message: Message) -> None:
        """Nothing here waits for the server: this is the thread that reads the agent, and a cancel has to
        get through. So each message has a thread and a connection of its own, and waits only for
        what the session begins with, which has a deadline."""
        said, asks = message.said, message.asks
        method = said.get("method") if isinstance(said, dict) else None
        # The agent no longer wants an answer, so its connection ends, and one that waits for its token
        # doesn't leave. A server since 2026-07-28 takes that for a cancel. Before, it has to be told
        cancels = [
            each for each in message.batch if each.get("method") == "notifications/cancelled"
        ]
        unwanted = [going for each in cancels for going in self._unwanted(each)]
        told = any(going.left and not going.modern for going in unwanted)
        for going in unwanted:
            if not self.relay.waits(going.message):  # or it is a batch, with more in it
                going.stop()
        if unwanted and not told and len(cancels) == len(message.batch):
            self.relay.fail(message, "", "not_sent")
            return
        if cancels and asks and not self.relay.waits(message):
            self.relay.fail(
                message, "a batch that cancels all that it asks wasn't passed on", "not_sent"
            )
            return
        going = _Going(message, bool(_modern(said)))
        with self._lock:
            # Each kind has places of its own: what asks nothing takes none from what does. One that is
            # answered takes none either, though it isn't over yet: the agent may send the next at once.
            # But if the agent reads no answers, they aren't kept without end
            kind = [each for each in self._going if bool(each.asks) == bool(asks)]
            waits = [each for each in kind if not asks or self.relay.waits(each.message)]
            full = len(waits) >= AT_ONCE or len(kind) >= 2 * AT_ONCE
            before = None if unwanted and not asks else self._opening
            if method == "initialize":
                going.session = _Session()
            elif not any("method" in each for each in message.batch):
                # an answer to the server, which may have asked before the session has begun, and wait
                before = None
                begun = [
                    each.session for each in self._going if each.session and not each.done.is_set()
                ]
                going.session = begun[-1] if begun else None
            if not full:
                self._going.append(going)
                if method in ("initialize", "notifications/initialized"):
                    self._opening = going
        if full:
            what = "requests" if asks else "messages"
            self.relay.fail(message, f"the MCP server {self.relay.name} has {AT_ONCE} {what} of yours that it "
                            "hasn't answered, so mi didn't pass this one on", "not_sent")  # fmt: skip
        else:
            threading.Thread(target=self._post, args=(message, going, before), daemon=True).start()

    def _unwanted(self, said: dict[str, Any]) -> list[_Going]:
        params = said.get("params")
        asked = json.dumps(params.get("requestId") if isinstance(params, dict) else None)
        with self._lock:
            return [going for going in self._going if asked in map(json.dumps, going.asks)]

    def _post(self, message: Message, going: _Going, before: _Going | None) -> None:
        """One message and its answer. Whatever happens, each request in it ends with one."""
        why, outcome = "", "no_answer"
        try:
            while before is not None and not before.done.wait(0.05):
                if going.cancel.is_set():
                    break
            why, outcome = self._talk(message, going)
        except Exception as exc:  # noqa: BLE001 - a bug mustn't quote what the site said, or be a hang
            why = f"internal error ({type(exc).__name__})"
        finally:
            going.done.set()
            try:
                self.relay.fail(message, why, outcome)  # which waits, if the agent reads nothing
            finally:
                with self._lock:
                    self._going.remove(going)

    # ----------------------------------------------------------------- one request

    def _talk(self, message: Message, going: _Going) -> tuple[str, str]:
        """Send it and pass on what comes back: why what is still unanswered has no answer, and how it
        ended, for the record."""
        relay, asks = self.relay, message.asks
        asked = {
            json.dumps(each["id"]): each
            for each in message.batch
            if "method" in each and "id" in each
        }
        first = isinstance(message.said, dict) and message.said.get("method") == "initialize"
        # one that names its version itself has no session
        session = going.session or (_Session() if going.modern else self._session)

        def learn(answer: dict[str, Any]) -> None:
            """What later messages need of an answer, if it is one to this very message."""
            question = asked.pop(json.dumps(answer.get("id")), {})
            result = answer.get("result")
            if not isinstance(result, dict):
                return
            if question.get("method") == "initialize":
                session.learn(result)
            elif question.get("method") == "tools/list" and going.modern:
                self._mirror(question, result)

        def hear(data: bytes) -> bool:
            text = decoding.utf8(data, relay.scrubber.spoiled)
            if not relay.pass_on(_one_line(text), learn):
                relay.say(text)
            return bool(asks) and not relay.waits(message)

        try:
            # The agent ends a request by itself, and only it knows how long one may take. Nobody ends
            # the rest, and others wait for some of it, so that has a time by which it is over
            limit = HELLO if first else math.inf if asks else self._brief()
            until = time.monotonic() + limit
            ctx = going.ctx = _context(relay, self.key, self._stores(), going, until, message.batch)
        except (PolicyError, SecretError) as exc:  # its env file can't be read, say
            return str(exc), "not_sent"
        result, came = None, []
        try:
            stream = self._reader(session if first else None, hear, came, wanted=bool(asks))
            result = self._exchange(ctx, "POST", message.line, self._headers(message), session,
                                    message.uses, going, stream)  # fmt: skip
            if came and isinstance(came[0], _Whole) and not result.truncated:
                hear(came[0].data())
        except Exception as exc:  # noqa: BLE001 - `_failed` says no more of it than may be said
            return self._failed(exc, ctx, message)
        finally:
            ctx.broker.wipe()
        if first and result.status < 300 and not relay.waits(message):
            self._session, self._hello = session, message.line
        return self._said(ctx, result, message, session, going, bool(came))

    def _brief(self) -> float:
        return self.relay.service.config.limits.http_seconds

    def _reader(
        self, begins: _Session | None, hear: Callable[[bytes], bool], came: list, *, wanted: bool
    ) -> net.Stream:
        """How to read an answer, by what its head says it is. Where none is `wanted`, only the status
        counts. `begins`: the session that this one gives an id."""

        def stream(head: net.HttpResult):
            if not wanted:
                return net.unread
            if not 200 <= head.status < 300:
                return None
            given = head.header("mcp-session-id") or ""
            if begins is not None and _VISIBLE.fullmatch(given):
                begins.id = given
            kind = (head.header("content-type") or "").partition(";")[0].strip().lower()
            if kind in (JSON, EVENTS):
                decoding.only_utf8(head)
                came.append(_Whole() if kind == JSON else Events(hear))
            return came[0] if came else None

        return stream

    def _exchange(self, ctx: ToolContext, method: str, body: bytes | None, headers: dict[str, str],
                  session: _Session, uses: list[Later], going: _Going, stream: net.Stream) -> net.HttpResult:  # fmt: skip
        """The request itself, checked and sent as any other with a key (web.py). The agent's words are
        its body, just as they came: no placeholder in them means anything."""
        render = (lambda _: body) if body is not None else None
        # A swap is recorded before its token is there. So its line goes without the agent's name, which
        # may have the token in it: the next line has the name
        with self.relay.asking(""):
            req = web.prepare(ctx, TOOL, method, self.url, headers=headers, auth=self.key,
                              literal_parts=[], content_type=JSON, render=render)  # fmt: skip
        self.relay.known = True
        self._keep_back(ctx, body or b"", headers)
        with self.relay.asking():
            for use in (self._started, *uses):
                use.begin()
            # the server's own text, put in where nobody looks for a placeholder any more
            req.headers |= session.headers()
            req.live = web.Live(uses, stream, going.cut, SILENCE)
            return web.send(ctx, req)

    def _keep_back(self, ctx: ToolContext, body: bytes, headers: dict[str, str]) -> None:
        """Refuse what has the stored value in it of a key that mi swaps for a token, or an older token. The
        server gets the token alone, whoever wrote the rest. (A plain key it has anyway.)"""
        if ctx.policy.specs[self.key].exchange is None:
            return
        if any(
            map(self.relay.scrubber.holds, (body.decode("utf-8", "replace"), *headers.values()))
        ):
            raise ToolError("literal_secret", f"this has what is stored for {self.key} in it, or a token it was "
                            "swapped for. That stays with mi. Nothing was sent")  # fmt: skip

    def _stores(self) -> dict[str, Any]:
        """The service's, but for the key's own. Not for a sign-in: others of the user's mi replace
        what is stored for it at any time (exchange.py)."""
        stores, secret = self.relay.service.stores, self.relay.service.config.secrets.get(self.key)
        if secret is None or (secret.exchange and secret.exchange.signed_in):
            return stores
        return {**stores, secret.scheme: self._held}

    def _headers(self, message: Message) -> dict[str, str]:
        """Those that an agent's words are in, each checked or encoded."""
        headers, said = dict(ACCEPT), message.said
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
                    # The standard has no header for a `number`, only for an integer, which JSON may
                    # write as 42.0 too, and which has to be one that JavaScript can hold
                    if isinstance(value, float) and value.is_integer() and abs(value) < 2**53:
                        value = int(value)
                    if isinstance(value, str | int):
                        headers[header] = _encoded(value)
        return headers

    def _mirror(self, question: dict[str, Any], result: dict[str, Any]) -> None:
        """Which arguments of its tools the server wants in headers, from its list of them. A new list takes
        the place of the old one, and has no more than so many."""
        params, tools = question.get("params"), result.get("tools")
        more = isinstance(params, dict) and bool(params.get("cursor"))
        found = dict(self._mirrors) if more else {}
        for tool in tools if isinstance(tools, list) else ():
            name = tool.get("name") if isinstance(tool, dict) else None
            if (
                len(found) >= MIRRORED
                or not isinstance(name, str)
                or len(name) > attaching.MAX_NAME
            ):
                continue
            if headers := _mirrored(tool.get("inputSchema")):
                found[name] = headers
        self._mirrors = found

    # ---------------------------------------------------------- what became of it

    def _said(self, ctx: ToolContext, result: net.HttpResult, message: Message, session: _Session,
              going: _Going, read: bool) -> tuple[str, str]:  # fmt: skip
        """What an answer that is no message, or not a whole one, means for what is still unanswered."""
        relay, status, said = self.relay, result.status, str(result.status)
        if status < 300:
            if not relay.waits(message):  # it asked nothing, or has all its answers
                return "", said
            why = "ended its answer before it was whole" if read else "answered with no MCP message"
            return f"{self.site} {why}{_unsure(message)}", "no_answer"
        config, person = relay.service.config, relay.service.caller == "person"
        if status in REFUSED:
            self._held.forget()  # it may have been replaced since
            refused = rejected(ctx.answers, config)
            return rejected_sentence(refused, config, person, together=True), said
        if status == 404 and session.id:
            # What asks nothing has no answer in which the agent could hear that a new session has begun, and
            # that what the server kept in the old one is gone. So that is left to the next one that asks
            return self._again(session, going) if message.asks else "", said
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
            decoding.only_utf8(result)
            text = decoding.utf8(result.body, self.relay.scrubber.spoiled)
            error = json.loads(text)
            mine = isinstance(error["error"]["code"], int) and "result" not in error
            mine = mine and "method" not in error and error["jsonrpc"] == "2.0"
        except (ValueError, KeyError, TypeError, RecursionError):
            return False
        if not mine or result.truncated or message.asks != [error.get("id")]:
            return False
        return self.relay.pass_on(_one_line(text))

    def _again(self, old: _Session, going: _Going) -> str:
        """The server ended the session, and the standard wants a new one begun. The message isn't sent
        again by mi: what the server knew of the old session is gone, and that is for the agent."""
        ended, tries = (
            f"{self.site} had ended its session with you, so this wasn't done.",
            self._tries,
        )
        while not self._renewing.acquire(timeout=0.1):
            if going.cancel.is_set():
                return ended
        try:
            # one try for all that heard of it at once: each takes a while with a server that hangs
            if self._session is old and self._tries == tries:
                self._tries += 1
                self._begin()
            begun = self._session is not old
        finally:
            self._renewing.release()
        if begun:
            return f"{ended} mi began a new one, so try once more; what the server kept in the old one is gone"
        return f"{ended} mi couldn't begin a new one: connect to it again"

    def _begin(self) -> None:
        """Say the agent's own hello again. Its answer is mi's to read, since the agent has had one, and so
        nobody answers what the server asks meanwhile. Both messages are over within `http_seconds` each,
        whatever the server does."""
        session = _Session()
        if not self._hello or self.relay.now() is None:
            return
        if self._tell(self._hello, "initialize", session, begins=True) and self._tell(
            INITIALIZED, "notifications/initialized", session
        ):
            self._session = session

    def _tell(self, line: bytes, method: str, session: _Session, *, begins: bool = False) -> bool:
        """A message of mi's own, and whether the server took it."""
        relay, going = self.relay, _Going()
        came: list[Any] = []
        heard: list[bool] = []
        ctx = use = None

        def hear(data: bytes) -> bool:
            answer = json.loads(data)
            if isinstance(answer, dict) and isinstance(answer.get("result"), dict):
                session.learn(answer["result"])
                heard.append(True)
            return bool(heard)

        with self._lock:
            self._going.append(going)
        try:
            until = time.monotonic() + self._brief()
            ctx = _context(relay, self.key, self._stores(), going, until, [])
            use = relay.record(method, f"{relay.name}: {method}")
            stream = self._reader(session if begins else None, hear, came, wanted=begins)
            result = self._exchange(ctx, "POST", line, dict(ACCEPT), session, [use], going, stream)
            if came and isinstance(came[0], _Whole):
                hear(came[0].data())
            use.end(str(result.status))
            return result.status < 300 and (bool(heard) or not begins)
        except Exception:  # noqa: BLE001 - there is no session, then, and `_again` says that
            if use is not None:
                use.end(_came_of(ctx))
            return False
        finally:
            if ctx is not None:
                ctx.broker.wipe()
            with self._lock:
                self._going.remove(going)

    def _failed(self, exc: Exception, ctx: ToolContext, message: Message) -> tuple[str, str]:
        """No answer, and what is known of what was sent. An agent that is told nothing was may send it
        again, so that has to be true."""
        outcome = _came_of(ctx)
        unsure = _unsure(message) if outcome == "no_answer" else ""
        if isinstance(exc, PolicyError | ToolError | SecretError):
            return str(exc), outcome
        if isinstance(exc, Cancelled | net.WasCut):
            return f"this was cancelled{unsure}", outcome
        if isinstance(exc, decoding.Unreadable):
            return f"what {self.site} answered isn't shown: {exc}{unsure}", outcome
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
        if self._session.id:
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
        until, use = time.monotonic() + BRIEF, None
        ctx = _context(relay, self.key, self._stores(), going, until, [])
        try:
            if not ctx.policy.permits(self.key, "auth", "DELETE", self.url):
                return  # the config lets this key POST only, and a session ends by itself, too
            use = relay.record("DELETE", f"{relay.name}: ends its session")
            result = self._exchange(ctx, "DELETE", None, {}, self._session, [use], going,
                                    lambda head: net.unread)  # fmt: skip
            use.end(str(result.status))
        except Exception:  # noqa: BLE001 - nobody is left to tell
            if use is not None:
                use.end(_came_of(ctx))
        finally:
            ctx.broker.wipe()


def _came_of(ctx: ToolContext) -> str:
    """What became of a request that failed, for the record."""
    return "no_answer" if ctx.state.get("unanswered") or ctx.answers else "not_sent"


def _one_line(text: str) -> bytes:
    """A message as the agent reads one. JSON has a line's end only between its parts."""
    return text.replace("\r", " ").replace("\n", " ").encode()


def _unsure(message: Message) -> str:
    """What to add when a call may have been made."""
    called = any(each.get("method") == CALL for each in message.batch)
    return ". It may have been done or not, so check before you repeat it" if called else ""


def _context(
    relay: Relay, key: str, stores: dict[str, Any], going: _Going, deadline: float, batch: list[Any]
) -> ToolContext:
    """What one request runs in, as a task's or a `call_api`'s does. The user was asked about the key when
    the server started, and a question before each message would be one nobody reads, so here none is
    asked. `batch`: what the agent says in it, if it is the agent's."""
    from mi_bot.agent import authorize

    service, kw = relay.service, relay.service.runner_kw
    was: Config = service.config
    config = dataclasses.replace(was, security=dataclasses.replace(was.security, confirm_all=False))

    def unchanged(done: str) -> None:
        """After each wait (the hello, a token, a password manager), and before anything leaves."""
        problem = relay.changed() or next(filter(None, map(relay.problem, batch)), None)
        if problem is not None:
            raise calling.ChangedMeanwhile(problem[1])
        calling.check_unchanged(service, was, [key], done)

    names, specs, entries = authorize(config, [key])
    specs[key] = dataclasses.replace(specs[key], confirm=False)
    broker = SecretBroker(config, stores or service.stores, names, relay.scrubber, None, service.log,
                          pysecrets.token_hex(8), specs=specs, entries=entries, record=service.uses,
                          tokens=service.tokens)  # fmt: skip
    policy = EgressPolicy(config, relay.scrubber, names, kw.get("resolver"), specs)
    return ToolContext(config, policy, broker, relay.scrubber, Scrubber("off"), deadline, broker.task_id,
                       service.uses, going.cancel, service.log, kw.get("ssl_context"),
                       state={"unchanged": unchanged, "server": Thing("mcp_servers", relay.name)})  # fmt: skip
