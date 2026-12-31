"""`mi attach NAME`: another MCP server, started with a key that the agent never has
(docs/sdlc/mcp-servers/spec.md).

The agent's config names mi in place of the server, and mi stands between the two:

- What the server says goes on to the agent with the keys it was given taken out. A message with
  none in it goes on byte for byte.
- What the agent says goes on to the server just as it came, or not at all. The agent is taken for
  hostile here, and the server's parser isn't mi's. So a message that two parsers could read in
  two ways isn't passed on: the call that mi looked at has to be the one the server makes.

`Relay` is the agent's side, whatever the server is. `Program` is a server that mi starts.
"""

from __future__ import annotations

import contextlib
import dataclasses
import io
import json
import os
import queue
import re
import secrets as pysecrets
import select
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from itertools import chain
from typing import Any

from mi_bot import __version__, faults, who
from mi_bot.config import Config, McpServerSpec, split_key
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


class Relay:
    """The agent's side: what may pass, and what is taken out of it. One thread calls `admit`, and
    any may call the rest."""

    def __init__(self, service, name: str, out, err):
        self.service, self.name = service, name
        # exact values only. A guess at what looks like a key would break page cursors and pictures
        self.scrubber = Scrubber("off")
        self.woken = threading.Event()  # something ended: the agent, or the server
        self.gone = False  # the agent closed one of its ends
        self.writing = False  # to the agent, which may be slow to read
        self._given = _given(service.config, name)
        self._out, self._out_lock = out, threading.Lock()
        self._err, self._err_lock = err, threading.Lock()
        self._client = ""  # what the agent calls itself
        # the requests that the server has not answered yet, by id, and the record of each call
        self._waiting: dict[str, Use | None] = {}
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

    def admit(self, line: bytes | None) -> bool:
        """Whether the server may have this message. If not, the agent has its answer from here. A
        batch goes whole or not at all, since mi passes on only what it was given."""
        if line is None:
            self._send(self._failure(None, INVALID_REQUEST, "a message over 64 MB isn't passed on"))
            return False
        try:
            said, twice = _read(line)
        except (ValueError, RecursionError):
            self._send(self._failure(None, PARSE_ERROR, UNREADABLE))
            return False
        batch = said if isinstance(said, list) else [said]
        problem = (INVALID_REQUEST, UNREADABLE) if twice or not batch else None
        problem = problem or next(filter(None, map(self._problem, batch)), None)
        uses: list[Use | None] = []
        if problem is None:
            try:
                for message in batch:
                    self.meet(message)
                    called = message.get("method") == CALL
                    uses.append(self._record_call(message["params"]["name"]) if called else None)
            except NotRecorded as exc:
                problem = INTERNAL, str(exc)
        if problem is not None:
            for use in filter(None, uses):
                use.end("not_sent")
            self._turn_down(said, *problem)
            return False
        for message, use in zip(batch, uses, strict=True):
            self._await(message, use)
        return True

    def _problem(self, message: Any) -> tuple[int, str] | None:
        """Why the server may not have this, or None."""
        unreadable = INVALID_REQUEST, UNREADABLE
        if not isinstance(message, dict) or _disguised(message, _ENVELOPE):
            return unreadable
        if "method" not in message:  # an answer to something the server asked
            return None if "result" in message or "error" in message else unreadable
        method, params, tool = message["method"], message.get("params"), None
        if not isinstance(method, str) or not _PLAIN.fullmatch(method):
            return unreadable
        if "id" in message and not _is_id(message["id"]):
            return unreadable
        if method.lower() == CALL:
            if method != CALL or not isinstance(params, dict) or _disguised(params, _PARAMS):
                return unreadable
            tool = params.get("name")
            if not isinstance(tool, str) or not tool.isprintable() or not 0 < len(tool) <= MAX_NAME:
                return unreadable
        elif "id" not in message:
            return None  # a notification
        spec = self.now()
        if spec is None:
            return INTERNAL, (f"the user changed {self.name} or a key of it in mi's config, or mi can't "
                              "read that now, so this wasn't passed on. Connecting again starts it as "
                              "the config has it")  # fmt: skip
        if tool is not None and not spec.allows(tool):  # not repeated here: it could hold a key
            return INVALID_PARAMS, (f"the user's mi config doesn't allow this tool of {self.name} "
                                    "(allow_tools, deny_tools), so it wasn't called")  # fmt: skip
        return None

    def _await(self, message: dict[str, Any], use: Use | None) -> None:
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
        if use is not None:  # a call sent as a notification: nobody will say how it went
            use.end("no_answer")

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

    def _record_call(self, tool: str) -> Use:
        return self.record(CALL, f"{self.name}: {tool}")

    def record(self, tool: str, what: str) -> Use:
        """A line in the record of uses. It raises NotRecorded, and then nothing may go on."""
        asking = who.client.set(self._client)
        try:
            keys = self.service.config.mcp_servers[self.name].takes
            return self.service.uses.start(
                tool, keys, self.scrubber, command=what, program=self.name
            )
        finally:
            who.client.reset(asking)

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
                asked = message.get("id") if _is_id(message.get("id")) else None
            failures.append(self._failure(asked, code, why))
        if not failures:
            self.say(f"mi: a notification of the agent: {why}")
            return False
        self._send(failures if batch is said else failures[0])
        return True

    # --------------------------------------------------------------- to the agent

    def pass_on(self, line: bytes) -> bool:
        """Give the agent a message of the server. False when it isn't one."""
        try:
            text = line.decode("utf-8")
            said = json.loads(text, parse_int=_number)
        except (ValueError, RecursionError):
            return False
        if not isinstance(said, dict | list):
            return False
        batch = said if isinstance(said, list) else [said]
        answers = [m for m in batch if isinstance(m, dict) and "method" not in m]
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
        if not isinstance(tools, list):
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
        written = self.scrubber.holds(text)
        if not written and "\\" not in text:
            return text

        def one(token: re.Match[str]) -> str:
            raw = token[0]
            if "\\" not in raw and not written:
                return raw
            said = json.loads(raw) if "\\" in raw else raw.strip('"')
            if not self.scrubber.holds(said):
                return raw
            return json.dumps(self.scrubber.scrub_text(said) if raw[0] == '"' else REDACTED)

        return _TOKEN.sub(one, text)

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
        data = self.scrubber.scrub_text(text).encode("utf-8", "replace") + b"\n"
        with self._err_lock, contextlib.suppress(OSError, ValueError):
            _write_all(self._err, data)
            self._err.flush()  # `mi servers check` gives a stream that has a buffer


class Program:
    """A server that mi started. `hear` gets each line it writes to stdout, and says whether that
    was a message."""

    def __init__(self, spec: McpServerSpec, env: dict[str, str], folder: str, relay: Relay,
                 hear: Callable[[bytes], bool]):  # fmt: skip
        posix = os.name == "posix"
        self.relay, self.hear = relay, hear
        self.too_long = False
        self._sending: float | None = None  # since when, for `stuck`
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

    def send(self, line: bytes) -> None:
        self._sending = time.monotonic()
        try:
            with self._in_lock:
                _write_all(self.proc.stdin, line + b"\n")
        except (OSError, ValueError):
            self.relay.woken.set()  # it no longer reads, so nobody would answer the next one either
        finally:
            self._sending = None

    def stuck(self) -> bool:
        """Whether the server has left a message unread for long. mi doesn't read the agent
        meanwhile, so it doesn't see it leave."""
        since = self._sending
        return since is not None and time.monotonic() - since > LET_GO

    def _read(self) -> None:
        try:
            for line, whole in lines(self.proc.stdout):
                if line is None:
                    self.too_long = True
                    break
                if line.strip() and not self.hear(line):
                    self._say(line, whole)
        except Exception as exc:  # noqa: BLE001 - its text may quote what the server said
            self.relay.say(f"mi: internal error ({type(exc).__name__})")
        finally:
            self.relay.woken.set()
        while self.proc.poll() is None:  # `close` sees to it
            time.sleep(0.02)
        code = self.proc.returncode
        how = "was stopped, since it sent a message over 64 MB," if self.too_long else (
            f"ended (exit code {code if code >= 0 else 128 - code})")  # fmt: skip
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
        return own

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
    folder, program, use, own = tempfile.mkdtemp(prefix="mi-mcp-"), None, None, None
    left = False
    try:
        try:
            if problem:
                raise ToolError("config_error", problem)
            program, use = _start(relay, folder, relay.pass_on)
        except Exception as exc:  # noqa: BLE001 - `_why` says no more of it than may be said
            why = f"the MCP server {name} wasn't started: {_why(exc)}"
            relay.say(f"mi: {why}")
            any(relay.turn_down(line, why) for line in messages)  # up to the first that asks
            return 1
        threading.Thread(target=_listen, args=(relay, program, messages), daemon=True).start()
        now = True  # Ctrl-C and SIGTERM end the loop by raising, and a second one ends `close`
        try:
            while not relay.woken.wait(1):
                if program.proc.poll() is not None:
                    break  # something it started may hold its output open
                if program.stuck() and _hung_up(stdin):
                    relay.gone = True
                    break
            now = False
        finally:
            relay.gone = relay.gone or now  # nobody waits for an agent that said stop
            own = program.close(now)
    finally:
        # from here on nothing waits for the agent. What the program's own thread didn't get to
        # answer only has its record closed
        left, relay.gone = relay.gone, True
        relay.unanswered("")
        if use is not None:
            use.end("stopped" if own is None else f"exit {own}")
        shutil.rmtree(folder, ignore_errors=True)
    if own is None:
        return 0 if left else 1
    return own if own >= 0 else 128 - own


def _listen(relay: Relay, server: Program, messages: Iterable[bytes | None]) -> None:
    try:
        for line in messages:
            if (line is None or line.strip()) and relay.admit(line):
                server.send(line)
    except Exception as exc:  # noqa: BLE001 - its text may quote what the agent said
        relay.say(f"mi: internal error ({type(exc).__name__})")
    finally:
        relay.gone = True
        relay.woken.set()


def _hung_up(stream) -> bool:
    """Whether the agent closed the pipe that mi hasn't read to its end. Windows can't say."""
    if not hasattr(select, "poll"):
        return False
    poll = select.poll()
    poll.register(stream, select.POLLIN)  # with no event to look for, macOS tells nothing
    return any(what & select.POLLHUP for _, what in poll.poll(0))


def _start(relay: Relay, folder: str, hear: Callable[[bytes], bool]) -> tuple[Program, Use]:
    """Start the server with its keys: each yes first, then the values, the record and the program."""
    from mi_bot.agent import authorize

    service, name = relay.service, relay.name
    config, spec = service.config, service.config.mcp_servers.get(name)
    if spec is None:
        raise ToolError("unknown_server", f"mi has no MCP server with the name {name}; the user can "
                        "see them with `mi servers list`")  # fmt: skip
    if not os.path.isfile(spec.path):
        raise ToolError("program_gone", "its program isn't there any more; `mi doctor` says which")
    names, specs, entries = authorize(config, spec.takes)
    broker = SecretBroker(config, service.stores, names, relay.scrubber, service.confirm, service.log,
                          pysecrets.token_hex(8), specs=specs, entries=entries, record=service.uses)  # fmt: skip
    try:
        for key in spec.takes:
            broker.approve(key, TOOL, name)
        values = {key: broker.get(key, TOOL, name) for key in spec.takes}
    finally:
        broker.wipe()
    if relay.now() is None:  # a dialog may have been open for a while
        raise ToolError("config_changed", "mi's config changed meanwhile; connect again")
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
        return Program(spec, env, folder, relay, hear), use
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
    """Start the server, say hello, ask for its tools and end it: {"server": what it calls itself,
    "protocol": the version, "tools": every name}. It raises ToolError or SecretError."""
    relay = Relay(service, name, io.BytesIO(), stderr)
    heard: queue.Queue[dict[str, Any]] = queue.Queue()
    folder, program, use, own = tempfile.mkdtemp(prefix="mi-mcp-"), None, None, None
    until = time.monotonic() + CHECK_SECONDS

    def hear(line: bytes) -> bool:
        try:
            said = json.loads(relay.clean(line.decode("utf-8")), parse_int=_number)
        except (ValueError, RecursionError):
            return False
        if isinstance(said, dict) and "method" not in said:  # an answer
            heard.put(said)
        return isinstance(said, dict | list)

    def ask(number: int, method: str, params: dict[str, Any]) -> dict[str, Any]:
        request = {"jsonrpc": "2.0", "id": number, "method": method, "params": params}
        program.send(json.dumps(request).encode())
        while time.monotonic() < until:
            over = (
                relay.woken.is_set()
            )  # before the queue is looked at: it may hold the last answer
            try:
                answer = heard.get(timeout=0.1)
            except queue.Empty:
                if over:
                    raise ToolError("ended", f"{name} ended before it answered {method}") from None
                continue
            if answer.get("id") != number:
                continue
            if not isinstance(answer.get("result"), dict):
                raise ToolError("refused", f"{name} answered {method} with an error")
            return answer["result"]
        raise ToolError(
            "no_answer", f"{name} didn't answer {method} within {CHECK_SECONDS} seconds"
        )

    try:
        program, use = _start(relay, folder, hear)
        hello = ask(1, "initialize", {"protocolVersion": LEGACY[0], "capabilities": {},
                    "clientInfo": {"name": "mi", "version": __version__}})  # fmt: skip
        program.send(b'{"jsonrpc":"2.0","method":"notifications/initialized"}')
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
        if program is not None:
            own = program.close()
        if use is not None:
            use.end("stopped" if own is None else f"exit {own}")
        shutil.rmtree(folder, ignore_errors=True)
