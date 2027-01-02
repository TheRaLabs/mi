"""`mi attach NAME`: another MCP server, started with a key that the agent never has
(docs/sdlc/mcp-servers/spec.md).

The agent's config names mi in place of the server, and mi stands between the two:

- What the server says goes on to the agent with the keys it was given taken out. A message with
  none in it goes on byte for byte.
- What the agent says goes on to the server just as it came, or not at all. The agent is taken for
  hostile here, and the server's parser isn't mi's. So a message that two parsers could read in
  two ways isn't passed on: the call that mi looked at has to be the one the server makes.

`Relay` is the agent's side, whatever the server is. `Program` is a server that mi starts. One at an
address is a `Site` (attaching_site.py).
"""

from __future__ import annotations

import contextlib
import dataclasses
import functools
import json
import os
import queue
import re
import secrets as pysecrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from itertools import chain
from typing import TYPE_CHECKING, Any

from mi_bot import __version__, confirm, faults, net, who
from mi_bot.config import Config, McpServerSpec, split_key
from mi_bot.locking import Locked, Thing
from mi_bot.mcp.protocol import (
    INTERNAL,
    INVALID_PARAMS,
    INVALID_REQUEST,
    LEGACY,
    META_CLIENT,
    PARSE_ERROR,
    _error,
)
from mi_bot.policy import PolicyError
from mi_bot.scrub import REDACTED, Scrubber
from mi_bot.secrets.base import SecretError
from mi_bot.secrets.broker import SecretBroker
from mi_bot.tools.base import ToolError
from mi_bot.tools.run_command import _stop, _where, environment
from mi_bot.uses import NotRecorded, Use

if TYPE_CHECKING:
    from mi_bot.attaching_site import Site

TOOL = "mcp_server"  # for the dialogs and the record of uses
CALL = "tools/call"
LET_GO = 5  # seconds a server has to end once its input is closed
LAST = 1  # and then, once it is asked to with SIGTERM, before it is killed
MAX_MESSAGE = 64 * 1024 * 1024
MAX_NAME = 256  # of a tool. The protocol says 128
CHECK_SECONDS = 120  # `mi servers check`: npx or uvx may have to download the server first

# What the protocol calls the members that decide what a message does
_ENVELOPE = frozenset({"jsonrpc", "id", "method", "params", "result", "error"})
_PARAMS = frozenset({"name", "arguments", "_meta", "task"})
_PLAIN = re.compile(r"[!-~]+")
# every text and number of a JSON document. A quote in one begins or ends a text, or is escaped. A text
# with no end goes on to the end of all: it would be looked for again from each quote in it
_TOKEN = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*(?:"|\\?\Z)|-?[0-9][0-9.eE+-]*', re.S)

UNREADABLE = "mi can't tell for sure what this message says, so it wasn't passed on"


def lines(stream) -> Iterator[tuple[bytes | None, bool]]:
    """Each line of a raw stream, without its end, and whether it had one. None in place of a line
    over MAX_MESSAGE, of which no more than that is ever kept."""
    kept: list[bytes] = []
    size, limit = 0, MAX_MESSAGE
    while chunk := stream.read(65536):
        *ended, rest = chunk.split(b"\n")
        for part in ended:
            size += len(part)
            yield (b"".join([*kept, part]) if size <= limit else None), True
            kept, size = [], 0
        size += len(rest)
        if size > limit:
            kept = []
        elif rest:
            kept.append(rest)
    if size:
        yield (b"".join(kept) if size <= limit else None), False


def _write_all(stream, data: bytes) -> None:
    view = memoryview(data)
    while view:  # a raw stream may take only some of it
        view = view[stream.write(view) :]


def _number(text: str) -> int | str:
    """Python refuses to read a very long number, and nothing here needs its value."""
    return int(text) if len(text) <= 100 else text


def _read(line: bytes) -> tuple[Any, bool]:
    """A message of the agent's as strictly as JSON can be read, and whether an object in it has a
    member twice. The encoding is given: Python would guess at UTF-16, and the server wouldn't."""
    twice = []

    def members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        found = dict(pairs)
        if len(found) != len(pairs):
            twice.append(True)
        return found

    def no(word: str):
        raise ValueError(f"{word} isn't JSON")

    # White space to JSON, and the end of a line to some readers, Python's text files among them:
    # they would find another message after it
    if b"\r" in line.removesuffix(b"\r"):
        raise ValueError("a carriage return")
    said = json.loads(line.decode("utf-8"), object_pairs_hook=members, parse_constant=no)
    return said, bool(twice)


def _disguised(members: dict[str, Any], known: frozenset[str]) -> bool:
    """Whether a server could take one of these names for a known one that mi doesn't see there: Go's
    parser, for one, reads "Method" as "method", and the later of the two wins."""
    return any(
        not _PLAIN.fullmatch(name) or (name not in known and name.lower() in known)
        for name in members
    )


def _is_id(value: Any) -> bool:
    return isinstance(value, str | int | float) and not isinstance(value, bool)


def _given(config: Config, name: str) -> list | None:
    """What a server is started with: its entry but for the parts that can change while it runs, and
    the entries of its keys."""
    spec = config.mcp_servers.get(name)
    if spec is None:
        return None
    sources = {**config.secrets, **config.envfiles}
    fixed = dataclasses.replace(spec, allow_tools=(), deny_tools=(), description="")
    return [fixed, *(sources[key.partition(".")[0]] for key in spec.takes)]


class _Shared(Scrubber):
    """A scrubber that learns a new token while other threads read with it: one of them at a time.
    Exact values only: a guess at what looks like a key would break page cursors and pictures."""

    def __init__(self) -> None:
        super().__init__("off")
        self.reading = threading.RLock()


def _alone(method: Callable) -> Callable:
    @functools.wraps(method)
    def alone(self: _Shared, *args, **kw):
        with self.reading:
            return method(self, *args, **kw)

    return alone


for _name, _method in vars(Scrubber).items():  # all that others call, so a new one isn't forgotten
    if callable(_method) and not _name.startswith("_"):
        setattr(_Shared, _name, _alone(_method))


def cleaned(scrubber: Scrubber, text: str, written: bool | None = None) -> str:
    """`Relay.clean`, for any scrubber. `written`: whether it `holds` the text, if the caller knows."""
    written = scrubber.holds(text) if written is None else written
    if not written and "\\" not in text:
        return text
    if not written:  # all at once first: one by one takes seconds for each megabyte
        escaped = []
        for token in _TOKEN.finditer(text):
            if "\\" in token[0]:
                with contextlib.suppress(ValueError):
                    escaped.append(str(json.loads(token[0])))
        if not scrubber.holds("\n".join(escaped)):
            return text

    def one(token: re.Match[str]) -> str:
        raw = token[0]
        if "\\" not in raw and not written:
            return raw
        try:
            said = json.loads(raw) if "\\" in raw else raw.strip('"')
        except ValueError:  # it isn't JSON, and the scrubber reads escapes by itself
            return raw
        if not scrubber.holds(said):
            return raw
        return json.dumps(scrubber.scrub_text(said) if raw[0] == '"' else REDACTED)

    return _TOKEN.sub(one, text)


class Later:
    """A site's line in the record of uses. It is written once mi has the key, and its token, and before
    the message leaves: what the agent calls itself, or a tool, may have either in it."""

    def __init__(self, start: Callable[[], Use], known: Callable[[], bool]):
        self._start, self._known = start, known
        self._lock = threading.RLock()
        self._use: Use | None = None
        self._ended = ""

    def begin(self) -> None:
        with self._lock:
            if self._use is None:
                self._use = self._start()
                if self._ended:  # cancelled meanwhile
                    self._use.end(self._ended)

    def end(self, outcome: str) -> None:
        """What never left has a line too, unless mi hasn't had the key yet."""
        with self._lock:
            if self._use is not None:
                self._use.end(outcome)
                return
            self._ended = outcome
            if self._known():
                with contextlib.suppress(NotRecorded, Locked):  # and nothing was sent
                    self.begin()


@dataclass(frozen=True)
class Message:
    """What the agent said and the server may have: as it came, as mi read it, and the line in the
    record of uses that each message in it has, if it has one."""

    line: bytes
    said: Any
    uses: list[Use | Later | None]

    @property
    def batch(self) -> list[dict[str, Any]]:
        return self.said if isinstance(self.said, list) else [self.said]

    @property
    def parts(self) -> list[tuple[dict[str, Any], Use | Later | None]]:
        return list(zip(self.batch, self.uses, strict=True))

    @property
    def asks(self) -> list[Any]:
        """The ids of the requests in it: what waits for an answer."""
        return [each["id"] for each in self.batch if "method" in each and "id" in each]


class Relay:
    """The agent's side: what may pass, and what is taken out of it. One thread calls `admit`, and
    any may call the rest."""

    def __init__(self, service, name: str, out, err):
        self.service, self.name = service, name
        self.scrubber = _Shared()
        spec = service.config.mcp_servers.get(name)
        self.each = bool(spec and spec.url)  # each message carries the key, so each is recorded
        self.known = False  # whether mi has had a site's key, and its token, so what it scrubs
        self.whole_list = False  # `mi servers check` wants the tools an agent doesn't get, too
        self.woken = threading.Event()  # something ended: the agent, or the server
        self.gone = False  # the agent closed one of its ends
        self.writing = False  # to the agent, which may be slow to read
        self.at_one: float | None = None  # since when mi has been at one message of the agent's
        self._given, self._uses = _given(service.config, name), service.uses
        self._out, self._out_lock = out, threading.Lock()
        self._err, self._err_lock = err, threading.Lock()
        self._client = ""  # what the agent calls itself
        # the requests that the server has not answered yet, by id, and the record of each call
        self._waiting: dict[str, Use | Later | None] = {}
        self._lock = threading.Lock()

    def now(self) -> McpServerSpec | None:
        """The server as the config has it now, so a tool that the user takes away is gone at the next
        call. None once anything else of it changed, or a key it has, or mi can't read the config:
        the server still runs with what it was started with, and the user may have withdrawn that."""
        if self.service.sync() is not None:
            return None
        config = self.service.config
        same = self._given is not None and _given(config, self.name) == self._given
        return config.mcp_servers[self.name] if same else None

    # ------------------------------------------------------------- from the agent

    def admit(self, line: bytes | None) -> Message | None:
        """The message, if the server may have it. If not, the agent has its answer from here. A
        batch goes whole or not at all, since mi passes on only what it was given."""
        if line is None:
            self._send(self._failure(None, INVALID_REQUEST, "a message over 64 MB isn't passed on"))
            return None
        try:
            said, twice = _read(line)
        except (ValueError, RecursionError):
            self._send(self._failure(None, PARSE_ERROR, UNREADABLE))
            return None
        batch = said if isinstance(said, list) else [said]
        problem = (INVALID_REQUEST, UNREADABLE) if twice or not batch else None
        problem = problem or next(filter(None, map(self.problem, batch)), None)
        uses: list[Use | Later | None] = []
        if problem is None:
            try:
                for message in batch:
                    self.meet(message)
                    uses.append(self._recorded(message))
            except (NotRecorded, Locked) as exc:
                problem = INTERNAL, str(exc)
        if problem is not None:
            for use in filter(None, uses):
                use.end("not_sent")
            self._turn_down(said, *problem)
            return None
        for message, use in zip(batch, uses, strict=True):
            self._await(message, use)
        return Message(line, said, uses)

    def problem(self, message: Any) -> tuple[int, str] | None:
        """Why the server may not have this, or None."""
        unreadable = INVALID_REQUEST, UNREADABLE
        if not isinstance(message, dict) or _disguised(message, _ENVELOPE):
            return unreadable
        if "method" not in message:  # an answer to something the server asked
            readable = "result" in message or "error" in message
            return (self.changed() if self.each else None) if readable else unreadable
        method, params, tool = message["method"], message.get("params"), None
        if not isinstance(method, str) or not _PLAIN.fullmatch(method) or len(method) > MAX_NAME:
            return unreadable
        if "id" in message and not _is_id(message["id"]):
            return unreadable
        if method.lower() == CALL:
            if method != CALL or not isinstance(params, dict) or _disguised(params, _PARAMS):
                return unreadable
            tool = params.get("name")
            if not isinstance(tool, str) or not tool.isprintable() or not 0 < len(tool) <= MAX_NAME:
                return unreadable
        elif "id" not in message and not self.each:
            return None  # a notification
        if changed := self.changed():
            return changed
        spec = self.now()
        if tool is not None and not (spec and spec.allows(tool)):  # not repeated: it may hold a key
            return INVALID_PARAMS, (f"the user's mi config doesn't allow this tool of {self.name} "
                                    "(allow_tools, deny_tools), so it wasn't called")  # fmt: skip
        return None

    def locked(self) -> str:
        """Why the server may not be used now: it is locked, or a key of it, or everything is. "" when it may. By the config as it
        is now, since `locked = true` may be new in it, and by the one it was started with, whose keys it has. (One that can't
        be read changes nothing here: `now` is for that.)"""
        self.service.sync()
        try:
            for uses in (self._uses, self.service.uses):
                uses.may(of=Thing("mcp_servers", self.name))
        except Locked as exc:
            return str(exc)
        return ""

    def changed(self) -> tuple[int, str] | None:
        if self.now() is not None:
            return (INTERNAL, why) if (why := self.locked()) else None
        return INTERNAL, (f"the user changed {self.name} or a key of it in mi's config, or mi can't "
                          "read that now, so this wasn't passed on. Connecting again starts it as "
                          "the config has it")  # fmt: skip

    def _await(self, message: dict[str, Any], use: Use | Later | None) -> None:
        """Remember a request that the server gets, until it is answered or cancelled."""
        with self._lock:
            if "method" in message and "id" in message:
                self._waiting[json.dumps(message["id"])] = use
                return
            params, cancelled = message.get("params"), None
            if message.get("method") == "notifications/cancelled" and isinstance(params, dict):
                cancelled = self._waiting.pop(json.dumps(params.get("requestId")), None)
        if cancelled is not None:
            cancelled.end("cancelled")
        if use is not None and not self.each:  # a call sent as a notification: nobody will say how
            use.end("no_answer")  # it went. Of a site mi knows the status, and `fail` says it

    def meet(self, message: Any) -> None:
        """Who the agent says it is: in `initialize`, or since 2026-07-28 in any request."""
        params = message.get("params") if isinstance(message, dict) else None
        if not isinstance(params, dict):
            return
        meta = params.get("_meta")
        if message.get("method") == "initialize":
            self._client = who.given(params.get("clientInfo"))
        elif isinstance(meta, dict) and META_CLIENT in meta:
            self._client = who.given(meta[META_CLIENT])

    def _recorded(self, message: dict[str, Any]) -> Use | Later | None:
        method = message.get("method", "answer")
        if method == CALL:
            return self.record(CALL, f"{self.name}: {message['params']['name']}")
        return self.record(method, f"{self.name}: {method}") if self.each else None

    def record(self, tool: str, what: str) -> Use | Later:
        """A line in the record of uses. It raises NotRecorded, and then nothing may go on."""
        keys, client = self.service.config.mcp_servers[self.name].takes, self._client

        def start() -> Use:
            with self.asking(client):
                return self.service.uses.start(
                    tool, keys, self.scrubber, command=what, program=self.name
                )

        return Later(start, lambda: self.known) if self.each else start()

    @contextlib.contextmanager
    def asking(self, client: str | None = None) -> Iterator[None]:
        """In it, what is recorded has the agent's name: a swap for a token that it needed, too."""
        before = who.client.set(self._client if client is None else client)
        try:
            yield
        finally:
            who.client.reset(before)

    def turn_down(self, line: bytes | None, why: str) -> bool:
        """Answer what the agent asks with `why`, when there is no server. Whether it asked."""
        try:
            said = _read(line or b"")[0]
        except (ValueError, RecursionError):
            return False
        return self._turn_down(said, INTERNAL, why)

    def _turn_down(self, said: Any, code: int, why: str) -> bool:
        batch = said if isinstance(said, list) and said else [said]
        failures = []
        for message in batch:
            asked = None
            if isinstance(message, dict):
                if "id" not in message and isinstance(message.get("method"), str):
                    continue  # a notification gets no answer
                if "method" not in message and ("result" in message or "error" in message):
                    continue  # nor does an answer
                asked = message.get("id") if _is_id(message.get("id")) else None
            failures.append(self._failure(asked, code, why))
        if not failures:
            self.say(f"mi: a message of the agent that asks nothing: {why}")
            return False
        self._send(failures if batch is said else failures[0])
        return True

    # --------------------------------------------------------------- to the agent

    def pass_on(
        self, line: bytes, learn: Callable[[dict[str, Any]], None] = lambda answer: None
    ) -> bool:
        """Give the agent a message of the server. False when it isn't one. `learn` gets each answer
        before the agent can act on it."""
        try:
            text = line.decode("utf-8")
            said = json.loads(text, parse_int=_number)
        except (ValueError, RecursionError):
            return False
        if not isinstance(said, dict | list):
            return False
        batch = said if isinstance(said, list) else [said]
        answers = [m for m in batch if isinstance(m, dict) and "method" not in m]
        for answer in answers:
            learn(answer)
        if any([self._unlist(answer) for answer in answers]):
            text = json.dumps(said)
        clean = self._own_ids(batch, text, self.clean(text))
        with self._lock:  # before the agent has them: it may use an id again at once
            uses = [self._waiting.pop(json.dumps(answer.get("id")), None) for answer in answers]
        self._write(clean.encode())
        for answer, use in zip(answers, uses, strict=True):
            if use is not None:
                result = answer.get("result")
                failed = "error" in answer or (isinstance(result, dict) and result.get("isError"))
                use.end("error" if failed else "answered")
        return True

    def _unlist(self, answer: dict[str, Any]) -> bool:
        """Take the tools that the agent doesn't get out of a list of them: whether there were any.
        This only keeps it from trying: `admit` stops a call, whatever a list said."""
        result = answer.get("result")
        tools = result.get("tools") if isinstance(result, dict) else None
        if not isinstance(tools, list) or self.whole_list:
            return False
        spec = self.now()
        if spec is not None and not (spec.allow_tools or spec.deny_tools):
            return False
        result["tools"] = [
            tool for tool in tools
            if spec is not None and isinstance(tool, dict) and spec.allows(tool.get("name"))
        ]  # fmt: skip
        return len(result["tools"]) < len(tools)

    def clean(self, text: str) -> str:
        """JSON with the keys taken out of its texts, names and numbers, and not a byte of the rest
        changed. It goes by what is written, not by what a parser makes of it: a member that is
        there twice is looked at twice."""
        return cleaned(self.scrubber, text)

    def _own_ids(self, batch: list[Any], text: str, clean: str) -> str:
        """The id of an answer is the agent's own word. It would wait for good for an answer whose id
        was taken out, because a key happens to be that number."""
        if clean == text:
            return clean
        now, put_back = json.loads(clean, parse_int=_number), False
        for message, cleaned in zip(batch, now if isinstance(now, list) else [now], strict=True):
            if not isinstance(message, dict) or "method" in message or "id" not in message:
                continue
            with self._lock:
                mine = json.dumps(message["id"]) in self._waiting
            if mine and cleaned.get("id") != message["id"]:
                cleaned["id"], put_back = message["id"], True
        return json.dumps(now) if put_back else clean

    def waits(self, message: Message) -> bool:
        """Whether the agent still has no answer to a request in it."""
        return any(self._waits(each, use) for each, use in message.parts)

    def _waits(self, each: dict[str, Any], use: Use | Later | None) -> bool:
        """By its line in the record too: an agent may give a later request the same id."""
        with self._lock:
            waiting = self._waiting.get(json.dumps(each.get("id")))
        return "method" in each and "id" in each and use is not None and waiting is use

    def fail(self, message: Message, why: str, outcome: str) -> None:
        """The server is done with this message. What it asks and has no answer to gets `why`; and
        `outcome` is how it ended, for the record."""
        for each, use in message.parts:
            if "method" in each and "id" in each:
                if not self._waits(each, use):  # answered, or cancelled
                    continue
                with self._lock:
                    self._waiting.pop(json.dumps(each["id"]), None)
            if use is not None:
                use.end(outcome)
            if not ("method" in each and "id" in each):
                if why:
                    self.say(f"mi: {why}")
            elif not self.gone:
                self._send(self._failure(each["id"], INTERNAL, why or "it got no answer"))

    def unanswered(self, why: str) -> None:
        """The server is gone: end every request it still had."""
        with self._lock:
            left, self._waiting = self._waiting, {}
        for asked, use in left.items():
            if not self.gone:
                self._send(self._failure(json.loads(asked), INTERNAL, why))
            if use is not None:
                use.end("no_answer")

    def _failure(self, asked: Any, code: int, why: str) -> dict[str, Any]:
        return _error(asked, code, self.scrubber.scrub_text(f"mi: {why}"))

    def stuck(self) -> bool:
        """Whether one message of the agent's has kept mi for long: the server doesn't take it, or the
        agent doesn't read that it was refused. mi reads no other meanwhile, so it doesn't see it leave."""
        since = self.at_one
        return since is not None and time.monotonic() - since > LET_GO

    def _send(self, message: Any) -> None:
        self._write(json.dumps(message, separators=(",", ":")).encode())

    def _write(self, data: bytes) -> None:
        with self._out_lock:  # one whole message at a time. A slow agent slows all of this down
            self.writing = True
            try:
                _write_all(self._out, data + b"\n")
            except (OSError, ValueError):  # it no longer reads
                self.gone = True
                self.woken.set()
            finally:
                self.writing = False

    def say(self, text: str) -> None:
        """A line for the user, where an agent keeps what its servers write to stderr."""
        if self.scrubber.spoiled(text):
            text = f"mi: a line of {self.name} was left out: it may have a key in it, in another charset"
        data = self.scrubber.scrub_text(text).encode("utf-8", "replace") + b"\n"
        with self._err_lock, contextlib.suppress(OSError, ValueError):
            _write_all(self._err, data)
            self._err.flush()  # `mi servers check` gives a stream that has a buffer


class Program:
    """A server that mi started."""

    def __init__(self, spec: McpServerSpec, env: dict[str, str], folder: str, relay: Relay):
        posix = os.name == "posix"
        self.relay = relay
        self.too_long = False
        self.locked = ""  # why it was stopped, if it was for that
        self._in_lock = threading.Lock()
        # no buffer of its own (bufsize=0): what isn't read yet stays in the pipe, and holds the
        # server up when the agent is slow
        self.proc = subprocess.Popen(
            [spec.path, *spec.args], env=env, cwd=folder, bufsize=0, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=posix,
            creationflags=0 if posix else subprocess.CREATE_NEW_PROCESS_GROUP,
        )  # fmt: skip
        try:
            self._out = threading.Thread(target=self._read, daemon=True)
            self._err = threading.Thread(target=self._read_errors, daemon=True)
            self._out.start()
            self._err.start()
        except BaseException:  # SIGTERM too, which raises: nobody has this yet to end the program
            _stop(self.proc)
            raise

    def send(self, message: Message) -> None:
        try:
            with self._in_lock:
                _write_all(self.proc.stdin, message.line + b"\n")
        except (OSError, ValueError):
            self.relay.woken.set()  # it no longer reads, so nobody would answer the next one either

    @property
    def ended(self) -> bool:
        """Whether it did by itself: something it started may still hold its output open."""
        return self.proc.poll() is not None

    @property
    def code(self) -> str:
        code = self.proc.returncode or 0
        return f" (exit code {code if code >= 0 else 128 - code})"

    def _read(self) -> None:
        try:
            for line, whole in lines(self.proc.stdout):
                if line is None:
                    self.too_long = True
                    break
                if line.strip() and not self.relay.pass_on(line):
                    self._say(line, whole)
        except Exception as exc:  # noqa: BLE001 - its text may quote what the server said
            self.relay.say(f"mi: internal error ({type(exc).__name__})")
        finally:
            self.relay.woken.set()
        while self.proc.poll() is None:  # `close` sees to it
            time.sleep(0.02)
        how = "was stopped, since it sent a message over 64 MB," if self.too_long else (
            f"was stopped ({self.locked})" if self.locked else f"ended{self.code}")  # fmt: skip
        self.relay.unanswered(f"the MCP server {self.relay.name} {how} before it answered. It may have "
                              "done part of its work. What it said about it is in the agent's log for "
                              "this server")  # fmt: skip

    def _read_errors(self) -> None:
        for line, whole in lines(self.proc.stderr):
            if line is not None:
                self._say(line, whole)

    def _say(self, line: bytes, whole: bool) -> None:
        text = line.decode("utf-8", "replace").rstrip("\r")
        # a line that was cut off may end in the first part of a key
        self.relay.say(text if whole else self.relay.scrubber.whole_tail(text))

    def lock(self, why: str) -> None:
        """Take its key away, which it has for as long as it runs: it is asked to end, and killed a second later. Nothing
        here waits for the agent, which may read nothing. What it asked is answered as when the server ends."""
        self.locked, until = why, time.monotonic() + LAST
        self._signal("SIGTERM")
        while self.proc.poll() is None and time.monotonic() < until:
            time.sleep(0.02)
        _stop(self.proc)

    def close(self, now: bool = False) -> int | None:
        """End it: its input closes, which tells it to. What it still writes is passed on. After 5
        seconds it is asked to with SIGTERM, and then killed, with what it started. `now`: it is
        asked at once. An agent that is still there gets all of what the server wrote, however
        slowly it reads. The exit code, or None if the server didn't end by itself."""
        own, asked, start = None, False, time.monotonic()
        try:
            if self._in_lock.acquire(timeout=0.1):  # else a write is stuck in it
                try:
                    self.proc.stdin.close()
                finally:
                    self._in_lock.release()
            while self.proc.poll() is None or self._out.is_alive():
                if own is None and not asked and self.proc.returncode is not None:
                    own = self.proc.returncode
                    self._signal("SIGKILL")  # what it left running may hold its output open
                passed = time.monotonic() - start
                if self.proc.poll() is None and (why := self.relay.locked()):
                    self.lock(why)
                    break
                if passed > LET_GO + LAST and (self.relay.gone or not self.relay.writing):
                    break
                if own is None and not asked and (now or self.too_long or passed > LET_GO):
                    asked = True
                    self._signal("SIGTERM")
                time.sleep(0.02)
            if own is None and not asked:
                own = self.proc.returncode
        finally:
            _stop(self.proc)  # and what it left running
        self._out.join(1)
        self._err.join(1)
        return None if self.locked else own

    def _signal(self, name: str) -> None:
        """To the server and what it started. Windows has no such groups, and no gentle way."""
        if os.name == "posix":
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(self.proc.pid, getattr(signal, name))


def attach(service, name: str, stdin, stdout, stderr, *, problem: str = "") -> int:
    """Stand in for the server `name` until the agent or the server ends: the exit code. The three
    are raw streams, since a buffer's lock could be held by a thread that never comes back.
    `problem`: why it can't be started, which the agent is told as it is of any other reason."""
    relay = Relay(service, name, stdout, stderr)
    messages = (line for line, _ in lines(stdin))
    # the first says who the agent is, which the record of the start has
    first = next((line for line in messages if line is None or line.strip()), b"")
    if first == b"":
        return 0
    with contextlib.suppress(ValueError, RecursionError):
        relay.meet(_read(first or b"")[0])
    messages = chain([first], messages)
    folder, server, use, own = tempfile.mkdtemp(prefix="mi-mcp-"), None, None, None
    left = False
    try:
        try:
            if problem:
                raise ToolError("config_error", problem)
            asking = confirm.gone.set(_Left(stdin))
            try:
                server, use = _start(relay, folder)
            finally:
                confirm.gone.reset(asking)
        except Exception as exc:  # noqa: BLE001 - `_why` says no more of it than may be said
            why = f"the MCP server {name} wasn't started: {_why(exc)}"
            relay.say(f"mi: {why}")
            any(relay.turn_down(line, why) for line in messages)  # up to the first that asks
            return 1
        threading.Thread(target=_listen, args=(relay, server, messages), daemon=True).start()
        now = True  # Ctrl-C and SIGTERM end the loop by raising, and a second one ends `close`
        try:
            while not relay.woken.wait(1):
                if server.ended:
                    break
                if isinstance(server, Program) and (why := relay.locked()):
                    server.lock(why)  # before a word to the agent, which may read none
                    relay.say(f"mi: the MCP server {name} was stopped: {why}")
                    break
                if relay.stuck() and net.hung_up(stdin):
                    relay.gone = True
                    break
            now = False
        finally:
            relay.gone = relay.gone or now  # nobody waits for an agent that said stop
            own = server.close(now)
    finally:
        # from here on nothing waits for the agent. What the server's own thread didn't get to
        # answer only has its record closed
        left, relay.gone = relay.gone, True
        relay.unanswered("")
        if use is not None:
            use.end(_outcome(relay, own))
        shutil.rmtree(folder, ignore_errors=True)
    if own is None:
        return 0 if left else 1
    return own if own >= 0 else 128 - own


def _outcome(relay: Relay, own: int | None) -> str:
    return "closed" if relay.each else "stopped" if own is None else f"exit {own}"


def _listen(relay: Relay, server: Program | Site, messages: Iterable[bytes | None]) -> None:
    try:
        for line in messages:
            relay.at_one = time.monotonic()
            if (line is None or line.strip()) and (message := relay.admit(line)):
                server.send(message)
            relay.at_one = None
    except Exception as exc:  # noqa: BLE001 - its text may quote what the agent said
        relay.say(f"mi: internal error ({type(exc).__name__})")
    finally:
        relay.gone = True
        relay.woken.set()


class _Left:
    """For the question before a server starts, when nothing of the agent's is read yet."""

    def __init__(self, stream):
        self._stream = stream

    def is_set(self) -> bool:
        return net.pipe_ended(self._stream)


def _start(relay: Relay, folder: str) -> tuple[Program | Site, Use | Later]:
    """Start the server with its keys: each yes first, then the values, the record and the program.
    The key of a site is read with each message."""
    from mi_bot.agent import authorize
    from mi_bot.attaching_site import Site, refused_there

    service, name = relay.service, relay.name
    config, spec = service.config, service.config.mcp_servers.get(name)
    if spec is None:
        raise ToolError("unknown_server", f"mi has no MCP server with the name {name}; the user can "
                        "see them with `mi servers list`")  # fmt: skip
    if spec.url:
        if refused := refused_there(config, spec.secret, spec.url):  # before anybody is asked
            raise ToolError("not_allowed", refused)
    elif not os.path.isfile(spec.path):
        raise ToolError("program_gone", "its program isn't there any more; `mi doctor` says which")
    service.uses.may(of=Thing("mcp_servers", name))  # nobody is asked about what is locked
    names, specs, entries = authorize(config, spec.takes)
    broker = SecretBroker(config, service.stores, names, relay.scrubber, service.confirm, service.log,
                          pysecrets.token_hex(8), specs=specs, entries=entries, record=service.uses)  # fmt: skip
    try:
        for key in spec.takes:
            broker.approve(key, TOOL, name)
        values = {key: broker.get(key, TOOL, name) for key in spec.takes if not spec.url}
    finally:
        broker.wipe()
    if relay.now() is None:  # a dialog may have been open for a while
        raise ToolError("config_changed", "mi's config changed meanwhile; connect again")
    if spec.url:
        use = relay.record(TOOL, f"{name} starts: {spec.url.partition('?')[0]}")
        return Site(relay, spec, use), use
    for key, value in values.items():
        if split_key(key) is None:  # the broker does this for a key of an env file
            # a private key has lines, and stderr goes on line by line
            parts = [line.strip() for line in value.splitlines()]
            for part in [value.strip(), *(part for part in parts if len(part) >= 8)]:
                relay.scrubber.add(key, part, literal=False)
    env = environment(spec, folder) | spec.set_env
    env |= {var: values[key] for var, key in spec.env.items()}
    line = _where([os.path.basename(spec.path), *spec.args], relay.scrubber)
    # an argument that looks like a key is one the user wrote there in place of `env`
    use = relay.record(TOOL, f"{name} starts: {Scrubber('redact').scrub_text(line)}")
    try:
        # the user, a password manager and the record took a while: is it still open?
        service.uses.may(of=Thing("mcp_servers", name))
        return Program(spec, env, folder, relay), use
    except Locked:
        use.end("not_started")
        raise
    except (OSError, ValueError) as exc:
        use.end("not_started")
        raise ToolError("not_run", f"its program can't be run ({faults.why(exc)})") from None
    except BaseException:
        use.end("stopped")
        raise


def _why(exc: Exception) -> str:
    if isinstance(exc, PolicyError | ToolError | SecretError):
        return str(exc)
    return f"internal error ({type(exc).__name__})"


# ------------------------------------------------------------------- `mi servers check`


def look(service, name: str, stderr) -> dict[str, Any]:
    """Start the server, say hello, ask for its tools and end it, as an agent would: {"server": what it
    calls itself, "protocol": the version, "tools": every name}. It raises ToolError or SecretError."""
    heard: queue.Queue[bytes] = queue.Queue()
    relay = Relay(service, name, _Lines(heard), stderr)
    relay.whole_list = True
    folder, server, use, own = tempfile.mkdtemp(prefix="mi-mcp-"), None, None, None
    until = time.monotonic() + CHECK_SECONDS

    def say(method: str, **more: Any) -> None:
        message = relay.admit(json.dumps({"jsonrpc": "2.0", "method": method, **more}).encode())
        if message is not None:  # else the answer says why
            server.send(message)

    def ask(number: int, method: str, params: dict[str, Any]) -> dict[str, Any]:
        say(method, id=number, params=params)
        ends = until
        while time.monotonic() < ends:
            if isinstance(server, Program) and (why := relay.locked()):
                server.lock(why)
                raise ToolError("locked", why)
            if relay.woken.is_set():  # it ended, perhaps before it was asked: then nobody says so
                ends = min(ends, time.monotonic() + 1)
            try:
                answer = json.loads(heard.get(timeout=0.1), parse_int=_number)
            except queue.Empty:
                continue
            if not isinstance(answer, dict) or answer.get("id") != number or "method" in answer:
                continue
            if isinstance(answer.get("result"), dict):
                return answer["result"]
            if server.ended:
                raise ToolError("ended", f"{name} ended before it answered {method}{server.code}")
            error = answer.get("error")
            why = str(error.get("message") if isinstance(error, dict) else "") or "an error"
            raise ToolError("refused", f"no answer to {method}: {why.removeprefix('mi: ')}")
        if ends < until:
            raise ToolError("ended", f"{name} ended before it answered {method}")
        raise ToolError("no_answer", f"{name} didn't answer {method} within {CHECK_SECONDS} s")

    try:
        server, use = _start(relay, folder)
        hello = ask(1, "initialize", {"protocolVersion": LEGACY[0], "capabilities": {},
                    "clientInfo": {"name": "mi", "version": __version__}})  # fmt: skip
        say("notifications/initialized")
        tools: list[Any] = []
        page: dict[str, Any] = {}
        for number in range(2, 102):  # a list with no end isn't one
            cursor = page.get("nextCursor")
            page = ask(number, "tools/list", {"cursor": cursor} if cursor else {})
            tools += page["tools"] if isinstance(page.get("tools"), list) else []
            if not page.get("nextCursor"):
                break
        info = hello.get("serverInfo")
        info = info if isinstance(info, dict) else {}
        return {
            "server": " ".join(str(info[k]) for k in ("name", "version") if info.get(k)),
            "protocol": str(hello.get("protocolVersion", "")),
            "tools": [str(tool.get("name")) for tool in tools if isinstance(tool, dict)],
        }
    finally:
        relay.gone = True
        if server is not None:
            own = server.close(now=sys.exc_info()[0] is not None)  # nothing more is asked of it
        relay.unanswered("")
        if use is not None:
            use.end(_outcome(relay, own))
        shutil.rmtree(folder, ignore_errors=True)


class _Lines:
    """What an agent would read, in a queue: each write is one line."""

    def __init__(self, heard: queue.Queue[bytes]):
        self._heard = heard

    def write(self, data) -> int:
        self._heard.put(bytes(data))
        return len(data)
