"""Another MCP server, with a key that mi holds (docs/sdlc/mcp-servers/spec.md): `mi attach` between
an agent and a real program (fakes/mcp_server.py), on real pipes."""

import base64
import contextlib
import inspect
import io
import json
import os
import queue
import select
import signal
import subprocess
import sys
import threading
import time
import tracemalloc
from urllib.parse import quote

import pytest
from test_changes import User

from fakes import HERE
from mi_bot import attaching
from mi_bot.config import parse
from mi_bot.history import append_line
from mi_bot.paths import get_paths
from mi_bot.scrub import REDACTED, Scrubber
from mi_bot.secrets.base import SecretNotFound, SecretValue
from mi_bot.service import Service
from mi_bot.uses import Uses

SERVER = HERE / "mcp_server.py"
VALUE = 'tok/a+key "that" works-0001'  # it differs in JSON, in a URL and in base64
posix = pytest.mark.skipif(os.name != "posix", reason="signals and process groups")


class Keys:
    """A keychain. `fetched` says which values were read, in order."""

    scheme = "keychain"

    def __init__(self, **values):
        self.values, self.fetched = {"tok": VALUE, **values}, []

    def available(self):
        return True

    def fetch(self, ref):
        name = ref.rpartition("/")[2]
        self.fetched.append(name)
        if name not in self.values:
            raise SecretNotFound("no such keychain item")
        return SecretValue(self.values[name])


def server(tmp_path, *args, **kw):
    """An entry of [mcp_servers]: the fake server, which keeps in `seen` what reaches it."""
    given = {"env": {"KEY": "tok"}, "set_env": {}, **kw}
    given["set_env"] = {"SEEN": str(tmp_path / "seen"), **given["set_env"]}
    return {"path": sys.executable, "args": [str(SERVER), *args], **given}


def service(spec, *, keys=None, confirm=None, secrets=None, **config):
    secrets = secrets or {"tok": {"ref": "keychain://mi/tok"}}
    table = {"secrets": secrets, "mcp_servers": {"s": spec}, **config}
    return Service(parse(table), stores={"keychain": keys or Keys()}, confirm=confirm or User())


def said(method, asked=None, **params):
    message = {"jsonrpc": "2.0", "method": method, "params": params}
    return message if asked is None else {**message, "id": asked}


def calls(tool, asked=1, **arguments):
    return said("tools/call", asked, name=tool, arguments=arguments)


class Piecemeal:
    """A raw stream that takes a little of each write, as any may, and lets others go first."""

    def __init__(self, stream):
        self.stream, self.close = stream, stream.close

    def write(self, data):
        time.sleep(0.0001)
        return self.stream.write(data[:5000])


class Agent:
    """An agent, with `mi attach` in a thread. `reads=False`: it leaves what it is sent unread."""

    def __init__(self, svc, name="s", reads=True, piecemeal=False):
        ends = [os.pipe() for _ in range(3)]
        mine = [open(ends[0][1], "wb", buffering=0), *(open(r, "rb") for r, _ in ends[1:])]
        its = [open(ends[0][0], "rb", buffering=0),
               *(open(w, "wb", buffering=0) for _, w in ends[1:])]  # fmt: skip
        its[1] = Piecemeal(its[1]) if piecemeal else its[1]
        self.to, self.out, self.err = mine
        self.heard, self.errors, self.code = queue.Queue(), [], None
        self.over = threading.Event()  # mi is done. Closing a pipe can take longer on Windows

        def run():
            try:
                self.code = attaching.attach(svc, name, *its)
            finally:
                self.over.set()
                for stream in reversed(its):  # the first last: Windows waits for who still reads it
                    stream.close()

        self.thread = threading.Thread(target=run, daemon=True)
        self.readers = [threading.Thread(target=self._hear, daemon=True),
                        threading.Thread(target=self._log, daemon=True)]  # fmt: skip
        for thread in (self.thread, self.readers[1], *([self.readers[0]] if reads else [])):
            thread.start()

    def _hear(self):
        for line in self.out:
            self.heard.put(line)
        self.heard.put(b"")

    def _log(self):
        for line in self.err:
            self.errors.append(line.decode())

    def send(self, message):
        self.to.write(
            (message if isinstance(message, bytes) else json.dumps(message).encode()) + b"\n"
        )

    def read(self, timeout=20):
        """The next line, as it came; b"" at the end."""
        return self.heard.get(timeout=timeout)

    def ask(self, message):
        self.send(message)
        return json.loads(self.read())

    def hello(self):
        info = {"name": "agent-x", "version": "2"}
        return self.ask(said("initialize", 0, protocolVersion="2025-11-25", capabilities={},
                             clientInfo=info))  # fmt: skip

    def end(self):
        """Close what it writes to, and wait: the exit code, and the lines it hasn't read."""
        self.to.close()
        self.thread.join(20)
        assert not self.thread.is_alive(), "mi attach goes on"
        left = []
        while self.readers[0].ident and (line := self.read()):
            left.append(line)
        self.readers[1].join(5)
        return self.code, left


@pytest.fixture
def attach(tmp_path):
    """attach(**entry): an agent on the fake server, which has said hello."""
    agents = []

    def start(*args, svc=None, reads=True, piecemeal=False, **entry):
        svc = svc or service(server(tmp_path, *args, **entry))
        agent = Agent(svc, reads=reads, piecemeal=piecemeal)
        agents.append(agent)
        return agent

    yield start
    for agent in agents:
        if not agent.to.closed:
            agent.to.close()
        agent.thread.join(20)


def seen(tmp_path):
    """Every line that reached the server."""
    file = tmp_path / "seen"
    return file.read_bytes().splitlines() if file.exists() else []


def recorded():
    return Uses(get_paths().state_dir, "you").read()


def wait_for(what, why="it never came", seconds=15):
    until = time.monotonic() + seconds
    while not what():
        assert time.monotonic() < until, why
        time.sleep(0.02)


# ------------------------------------------------------------------ M4, what the server says


@pytest.mark.parametrize("line", [
    b'{"jsonrpc":"2.0","method":"n","params":{"b":1.10,"a":1E5,"n":-0.0,"big":1e999}}',
    b' { "z" : [ 1 , 2.50 ] ,\t"a":12345678901234567890123, "method" : "n" } ',
    b'{"method":"n","params":{"a":1,"a":2}}',
    b'{"method":"n","params":' + b"9" * 5000 + b"}",
    '{"method":"n","t":"é \\u00e9 \u2028 \\ud83d\\ude00 \\ud800 \\/ \\" \\\\"}'.encode(),
    b'{"method":"n","cursor":"ghp_9f8Kq2LmZx7Tb4WnA1sD3fG5hJ6kL","p":"100%25"}',
    b'{"method":"n","params":[]}\r',
    b'[{"method":"n"},{"method":"m"}]',
])  # fmt: skip
def test_a_message_with_no_key_goes_on_byte_for_byte(attach, line):
    agent = attach()
    agent.send(calls("say", raw=line.decode(), then=False))
    assert agent.read() == line + b"\n"


def escaped(value):
    return "".join(f"\\u{ord(c):04x}" for c in value)


@pytest.mark.parametrize("raw", [
    json.dumps({"t": VALUE}), json.dumps({"a": {VALUE: [1.50]}}), json.dumps({"a": f"x{VALUE}y"}),
    '{"t": "' + escaped(VALUE) + '"}', '{"' + escaped(VALUE) + '": 1.50}',
    json.dumps({"t": quote(VALUE, safe="")}), json.dumps({"t": quote(quote(VALUE, safe=""), safe="")}),
    json.dumps({"t": base64.b64encode(VALUE.encode()).decode()}),
    json.dumps({"t": base64.b64encode(b"user:" + VALUE.encode() + b":x").decode()}),
    json.dumps({"t": base64.urlsafe_b64encode(b"u" + VALUE.encode()).decode()}),
    json.dumps({"t": VALUE.encode().hex()}), json.dumps({"t": json.dumps({"deep": VALUE})}),
    '{"t": ' + json.dumps(VALUE) + ', "t": "the later one hides it"}',
    json.dumps([{"method": "n"}, {"method": "n", "t": VALUE}]),
])  # fmt: skip
def test_the_key_is_taken_out_however_it_is_written(attach, raw):
    raw = raw.replace('{"', '{"method": "n", "keep": 1.50, "', 1) if raw[0] == "{" else raw
    agent = attach()
    agent.send(calls("say", raw=raw, then=False))
    line = agent.read().decode()
    assert REDACTED in line
    for form in (VALUE, json.dumps(VALUE)[1:-1], quote(VALUE, safe=""), VALUE.encode().hex(),
                 "key", "a2V5"):  # fmt: skip
        assert form not in line.replace(REDACTED, "")
    for name, value in json.loads(line).items() if raw[0] == "{" else ():
        assert VALUE not in (name, value)
    assert "1.50" in line or raw[0] == "["  # the rest is as it was


def test_a_key_that_is_a_number_is_taken_out_but_not_the_agents_own_id(tmp_path, attach):
    svc = service(server(tmp_path), keys=Keys(tok="20231"))
    agent = attach(svc=svc)
    agent.send(calls("say", raw='{"method":"n","account":20231,"other":7}', then=False))
    assert json.loads(agent.read()) == {"method": "n", "account": REDACTED, "other": 7}
    assert agent.ask(calls("echo", 20231, text="pin 20231")) == {
        "jsonrpc": "2.0", "id": 20231,
        "result": {"content": [{"type": "text", "text": f"pin {REDACTED}"}]},
    }  # fmt: skip
    # in a batch too: each answer goes to what asked for it
    agent.send(calls("nothing", 20231))
    batch = [{"jsonrpc": "2.0", "id": 20231, "result": {"pin": 20231}},
             {"jsonrpc": "2.0", "id": 5, "result": {"pin": 20231}},
             {"jsonrpc": "2.0", "id": 20231, "method": "sampling/createMessage"}]  # fmt: skip
    agent.send(calls("say", 5, raw=json.dumps(batch), then=False))
    assert json.loads(agent.read()) == [
        {"jsonrpc": "2.0", "id": 20231, "result": {"pin": REDACTED}},
        {"jsonrpc": "2.0", "id": 5, "result": {"pin": REDACTED}},
        {"jsonrpc": "2.0", "id": REDACTED, "method": "sampling/createMessage"}]  # fmt: skip


def test_an_id_that_is_used_again_at_once_is_the_new_requests(tmp_path, attach, monkeypatch):
    """The agent has the first answer before mi has done all it does with it."""
    write, calls_made = attaching.Relay._write, []

    def slowly(relay, data):
        write(relay, data)
        if not calls_made:  # the agent asks again now, and mi gets that
            calls_made.append(data)
            wait_for(lambda: len(recorded()) > 2)
            time.sleep(0.1)

    monkeypatch.setattr(attaching.Relay, "_write", slowly)
    agent = attach(svc=service(server(tmp_path)))
    assert agent.ask(calls("echo", 7, text="one"))["result"]
    assert agent.ask(calls("die", 7))["error"]["message"]  # so it was still waited for
    assert agent.over.wait(10)
    assert [line["outcome"] for line in recorded()[1:]] == ["answered", "no_answer"]


@pytest.mark.parametrize("raw", ["starting with <KEY>", '{"half": "<KEY>', '"<KEY>"', "[" * 9999])
def test_what_is_no_message_goes_to_stderr_without_the_key(tmp_path, attach, raw):
    svc = service(server(tmp_path), keys=Keys(tok="a-plain-key-0001"))
    agent = attach(svc=svc)
    assert agent.ask(calls("say", raw=raw))["result"]  # the next line is the answer: nothing before
    agent.end()
    said = "".join(agent.errors)
    assert raw.replace("<KEY>", REDACTED) in said and "a-plain-key" not in said


def test_all_that_uses_the_shared_scrubber_waits_its_turn():
    """A new token comes in while other threads read, and a dict that grows meanwhile raises."""
    shared, done = attaching._Shared(), threading.Event()
    given = {"add": ("tok", VALUE), "whole_cut": ("text", 2)}

    def use(name, args):
        getattr(shared, name)(*args)
        done.set()

    for name, method in vars(Scrubber).items():
        if name.startswith("_") or not callable(method):
            continue
        takes = len(inspect.signature(method).parameters) > 1
        done.clear()
        with shared.reading:
            args = given.get(name, ("text",) if takes else ())
            threading.Thread(target=use, args=(name, args), daemon=True).start()
            assert not done.wait(0.05), name
        assert done.wait(10), name


@pytest.mark.parametrize("tool", ["say", "grumble"])
def test_a_line_that_may_have_the_key_in_an_older_charset_is_left_out(attach, tmp_path, tool):
    """Read as UTF-8, its odd letters are lost and the rest of it is there to see."""
    svc = service(server(tmp_path), keys=Keys(tok="schlüssel-geheim-0001"))
    agent = attach(svc=svc)
    agent.hello()
    agent.ask(calls(tool, 1, raw="grüße: <KEY>", charset="latin-1"))
    agent.ask(calls(tool, 2, raw="grüße", charset="latin-1"))
    agent.end()
    log = "".join(agent.errors)
    assert "geheim" not in log and "gr\ufffd\ufffde\n" in log
    assert "mi: a line of s was left out: it may have a key in it, in another charset\n" in log


def test_stderr_goes_on_line_by_line_without_the_key_or_its_lines(tmp_path, attach):
    pem = "-----BEGIN KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQE\nqhkiG9w0BAQEFAASCBKcwggSjAg\n-----END KEY-----\n"
    agent = attach(svc=service(server(tmp_path), keys=Keys(tok=pem)))
    agent.ask(calls("grumble", raw="first\n<KEY>\nlast"))
    agent.end()
    said = "".join(agent.errors)
    assert "first\n" in said and "last\n" in said
    assert not any(line in said for line in pem.split("\n") if line)


def test_the_fast_look_agrees_with_the_scrubber():
    scrubber = Scrubber("off")
    scrubber.add("a", VALUE)
    scrubber.add("b", "pw1")  # under 4 characters: a word of its own only
    texts = [VALUE, quote(VALUE), quote(quote(quote(VALUE))), VALUE.encode().hex().upper(), "pw1", "xpw1",
             "a pw1.", "nothing", "%41%42", "100%", "%", VALUE[:-1], VALUE.lower(), "%70w1",
             base64.b64encode(b"zz" + VALUE.encode()).decode(), "tok/a%2Bkey+%22that%22+works-0001"]  # fmt: skip
    for text in texts:
        assert scrubber.holds(text) == (scrubber.scrub_text(text) != text), text
    assert [scrubber.holds(text) for text in texts].count(True) >= 8
    assert not Scrubber("off").holds("anything")


# ------------------------------------------------------------- M2, what the program is given


def test_the_program_gets_its_key_its_settings_and_nothing_else(tmp_path, attach, monkeypatch):
    monkeypatch.setenv("AGENT_THING", "x")
    monkeypatch.setenv("PASSED", "yes")
    monkeypatch.setenv("NODE_OPTIONS", "--require evil")
    agent = attach("one", "two words", set_env={"MODE": "read"}, pass_env=["PASSED"])
    got = agent.ask(calls("env"))["result"]["structuredContent"]
    env = got["env"]
    assert env["KEY"] == REDACTED and env["MODE"] == "read" and env["PASSED"] == "yes"
    assert "AGENT_THING" not in env and "NODE_OPTIONS" not in env and "MI_HOME" not in env
    assert got["args"] == ["one", "two words"] and got["files"] == []
    assert os.path.basename(env["HOME"]).startswith("mi-mcp-")
    assert env["PATH"].split(os.pathsep)[0] == os.path.dirname(sys.executable)
    assert os.path.samefile(got["cwd"], env["HOME"])
    agent.end()
    assert not os.path.exists(env["HOME"])  # it goes when the server does


def test_real_home_gives_it_the_users_home_and_still_an_empty_folder(attach, monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    got = attach(real_home=True).ask(calls("env"))["result"]["structuredContent"]
    assert got["env"]["HOME"] == str(tmp_path) and got["files"] == []


# --------------------------------------------------------------- M5, which tools, and what passes


RULES = {"deny_tools": ["^delete"]}
DELETE = '"name":"delete_it","arguments":{}'
CALL = '{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{' + DELETE + "}}"
PING = '{"jsonrpc":"2.0","id":7,"method":"ping"'
SMUGGLED = [
    CALL, f"[{CALL}]", f"[{PING}}},{CALL}]", CALL.replace("tools/call", "tools\\/call"),
    CALL.replace("tools/call", "\\u0074ools/call"), CALL.replace("delete_it", "\\u0064elete_it"),
    CALL.replace('"id":7,', ""), CALL.replace('"id":7,', '"id":null,'), CALL.replace('"id":7', '"id":[7]'),
    # a member twice: which one counts is up to the parser
    PING + ',"method":"tools/call","params":{' + DELETE + "}}",
    CALL.replace('"method":"tools/call"', '"method":"tools/call","method":"ping"'),
    CALL.replace(DELETE, DELETE + ',"name":"echo"'), CALL.replace(DELETE, '"name":"echo",' + DELETE),
    CALL[:-1] + ',"params":{"name":"echo"}}', CALL.replace('"id":7', '"id":7,"id":8'),
    # the same, for a parser that goes by other letters (Go's does)
    PING + ',"Method":"tools/call","params":{' + DELETE + "}}",
    PING + ',"METHOD":"tools/call","Params":{' + DELETE + "}}",
    CALL.replace(DELETE, '"name":"echo","Name":"delete_it"'), CALL.replace('"name"', '"NAME"'),
    CALL[:-1].replace(DELETE, '"name":"echo"') + ',"param\u017f":{' + DELETE + "}}",
    CALL.replace(DELETE, '"name":"echo","name\\u0000":"delete_it"'),
    CALL.replace(DELETE, '"name":"echo","na\u200bme":"delete_it"'),
    CALL.replace("tools/call", "Tools/Call"), CALL.replace("tools/call", "tools/call "),
    CALL.replace("tools/call", "tools/call\\u0000"), CALL.replace("tools/call", "tools/ca\u200bll"),
    CALL.replace("tools/call", "tools/ca\uff4cl"), CALL.replace('"tools/call"', '["tools/call"]'),
    # names that are no name
    CALL.replace('"delete_it"', '["delete_it"]'), CALL.replace('"delete_it"', "null"),
    CALL.replace("delete_it", "delete_it\\u0000x"), CALL.replace("delete_it", "\\u200bdelete_it"),
    CALL.replace("delete_it", "\\ud800delete_it"), CALL.replace("delete_it", "\uff44elete_it"),
    CALL.replace("delete_it", "\\ndelete_it"), CALL.replace("delete_it", ""),
    CALL.replace("{" + DELETE + "}", '["delete_it",{}]'), CALL.replace("delete_it", "echo" * 100),
    # another message inside this one, for a reader that ends a line at a carriage return
    PING + ',"params":{"x":[\r' + CALL + "\r]}}", PING + "}\r" + CALL,
    # not JSON, or not for everybody
    CALL + CALL, CALL[:-1], "\ufeff" + CALL, "// x\n".strip() + CALL, CALL.replace("7", "NaN"),
    CALL[:-1] + ",}", CALL.replace('"', "'"), "5", '"tools/call"', "null", "[]", "[[" + CALL + "]]",
    *(PING.replace("7", odd) + "}" for odd in ("null", "[7]", "true", '{"a":7}')),
    '{"jsonrpc":"2.0","id":7}', "{}", "[" * 100000,
]  # fmt: skip


@pytest.mark.parametrize("line", SMUGGLED, ids=range(len(SMUGGLED)))
def test_a_call_that_isnt_allowed_never_reaches_the_server(tmp_path, attach, line):
    agent = attach(**RULES)
    agent.hello()
    agent.send(line.encode("utf-8", "surrogatepass"))
    if '"method":"tools/call"' in line and '"id"' not in line:
        time.sleep(0.2)  # a notification gets no answer
    else:
        answer = json.loads(agent.read())
        for one in answer if isinstance(answer, list) else [answer]:
            assert one["error"]["message"].startswith("mi: ") and one["id"] in (7, 8, None)
    assert agent.ask(calls("echo", 9, text="still there"))["id"] == 9
    reached = seen(tmp_path)
    assert len(reached) == 2 and not any(b"delete" in line for line in reached)
    assert [e["where"] for e in recorded()[1:]] == ["s: echo"]


def test_utf_16_isnt_guessed_at(tmp_path, attach):
    agent = attach(**RULES)
    agent.to.write(CALL.encode("utf-16-le") + b"\n")
    assert json.loads(agent.read())["error"]["code"] == -32700
    agent.end()
    assert seen(tmp_path) == []


def test_what_an_agent_may_say_reaches_the_server_byte_for_byte(tmp_path, attach):
    agent = attach(**RULES)
    lines = [
        b' {"id" : 1.0, "jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"Name":1.10,"n":1E2},'
        b'"_meta":{"progressToken":"x"},"name":"echo"} }',
        '{"jsonrpc":"2.0","method":"x/y","params":{"é":"\\u00e9 \u2028"}}'.encode(),
        b'{"jsonrpc":"2.0","id":"q","result":{"method":"tools/call"}}\r',
        b'[{"jsonrpc":"2.0","id":3,"method":"ping"},{"jsonrpc":"2.0","method":"n"}]',
    ]
    for line in (*lines, b"", b"  "):
        agent.send(line)
    agent.end()
    assert (tmp_path / "seen").read_bytes() == b"".join(line + b"\n" for line in lines)


@pytest.mark.parametrize("rules, gets", [
    ({}, ["echo", "env", "say", "grumble", "die", "delete_it", "nothing"]),
    ({"allow_tools": ["e.*", "sa"]}, ["echo", "env"]),
    ({"allow_tools": [".*"], "deny_tools": ["it$", "e.*o"]}, ["env", "say", "grumble", "die", "nothing"]),
])  # fmt: skip
def test_the_list_has_only_the_tools_it_may_call(attach, rules, gets):
    agent = attach(**rules)
    listed = agent.ask(said("tools/list", 1))["result"]["tools"]
    assert [tool["name"] for tool in listed] == gets
    assert listed[0] == {"name": gets[0], "inputSchema": {"type": "object"}}
    for name in ("delete_it", "echo", "env"):
        assert ("result" in agent.ask(calls(name, 2))) == (name in gets)


def test_a_list_that_changes_later_opens_nothing(tmp_path, attach):
    agent = attach(allow_tools=["say"])
    changed = {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}
    agent.send(calls("say", raw=json.dumps(changed), then=False))
    assert json.loads(agent.read()) == changed
    # a list nobody asked for, or that says it answers something else
    agent.send(calls("say", raw='{"id":99,"result":{"tools":[{"name":"echo"},{}]}}', then=False))
    assert json.loads(agent.read())["result"] == {"tools": []}
    assert agent.ask(calls("echo", 3))["error"]["code"] == -32602
    assert not any(b'"echo", "arguments"' in line for line in seen(tmp_path))


def test_a_batch_goes_whole_or_not_at_all(tmp_path, attach):
    agent = attach(**RULES)
    agent.send([calls("echo", 1), said("n"), calls("delete_it", 2), said("ping", "x")])
    answers = json.loads(agent.read())
    assert [(a["id"], a["error"]["code"]) for a in answers] == [(n, -32602) for n in (1, 2, "x")]
    agent.send([calls("echo", 1, text="a"), calls("echo", 2, text="b")])
    assert {json.loads(agent.read())["id"] for _ in range(2)} == {1, 2}
    agent.end()
    assert len(seen(tmp_path)) == 1
    assert [e["outcome"] for e in recorded()[1:]] == ["answered", "answered"]


# ----------------------------------------------------------------- the config, while it runs


def live(tmp_path, monkeypatch, write=lambda text: None):
    """A Service on a config file, which `change` edits."""
    file = tmp_path / "config.toml"
    monkeypatch.setenv("MI_CONFIG", str(file))
    entry = server(tmp_path)

    def change(more="", env="tok", secrets='[secrets.tok]\nref = "keychain://mi/tok"\n'):
        file.write_text(
            f"{secrets}[mcp_servers.s]\npath = {json.dumps(entry['path'])}\n"
            f"args = {json.dumps(entry['args'])}\nenv = {{ KEY = {json.dumps(env)} }}\n"
            f"set_env = {{ SEEN = {json.dumps(entry['set_env']['SEEN'])} }}\n{more}\n",
            encoding="utf-8",
        )

    from mi_bot import config

    change()
    return Service(config.load(), stores={"keychain": Keys()}, confirm=User()), change, file


def test_a_tool_or_a_key_taken_away_is_gone_at_the_next_call(tmp_path, attach, monkeypatch):
    svc, change, file = live(tmp_path, monkeypatch)
    agent = attach(svc=svc)
    assert "result" in agent.ask(calls("echo", 1))
    change('deny_tools = ["echo"]')
    assert agent.ask(calls("echo", 2))["error"]["code"] == -32602
    assert "echo" not in [t["name"] for t in agent.ask(said("tools/list", 3))["result"]["tools"]]
    change('[secrets.other]\nref = "keychain://mi/other"')  # nothing of this server's
    assert "result" in agent.ask(calls("echo", 4))
    before = len(seen(tmp_path))
    for broken in (
        lambda: change(secrets='[secrets.tok]\nref = "keychain://mi/new"\n'),
        lambda: file.write_text("[mcp_servers]\n"), lambda: file.write_text("not toml ["),
        file.unlink,
    ):  # fmt: skip
        change()
        assert "result" in agent.ask(said("ping", 5))
        before += 1
        broken()
        for message in (calls("echo", 6), said("resources/read", 6, uri="x")):
            assert "Connecting again" in agent.ask(message)["error"]["message"]
    assert len(seen(tmp_path)) == before


# ---------------------------------------------------------------------- M6, the record of uses


def test_the_start_and_each_call_are_recorded_and_no_argument(tmp_path, attach):
    agent = attach("--mode", VALUE, "ghp_9f8Kq2LmZx7Tb4WnA1sD3fG5hJ6kL")
    agent.hello()
    agent.ask(calls("echo", 1, text="private words"))
    agent.send(calls("nothing", 2))
    agent.send(said("notifications/cancelled", requestId=2))
    agent.send(calls("nothing", 3))
    agent.send(calls("nothing", None))
    agent.send(calls(f"no such {VALUE}", 4))
    agent.read()
    agent.end()
    entries = recorded()
    assert [(e["tool"], e["where"], e["outcome"]) for e in entries[1:]] == [
        ("tools/call", "s: echo", "answered"), ("tools/call", "s: nothing", "cancelled"),
        ("tools/call", "s: nothing", "no_answer"), ("tools/call", "s: nothing", "no_answer"),
        ("tools/call", f"s: no such {REDACTED}", "answered"),
    ]  # fmt: skip
    assert entries[0]["tool"] == "mcp_server" and entries[0]["outcome"] == "exit 0"
    assert entries[0]["where"].startswith("s starts: ")
    assert "--mode" in entries[0]["where"] and entries[0]["where"].count(REDACTED) == 2
    assert all(e["keys"] == ["tok"] and e["client"] == "agent-x 2" for e in entries)
    text = "".join(p.read_text() for p in get_paths().state_dir.glob("uses-*"))
    assert "private" not in text and "tok/a" not in text and "ghp_" not in text


def test_a_program_that_says_who_it_is_with_each_request_is_recorded_by_that_name(attach):
    agent = attach()
    meta = {"io.modelcontextprotocol/clientInfo": {"name": "modern", "version": "1"}}
    agent.ask({**calls("echo", 1), "params": {"name": "echo", "_meta": meta}})
    assert [e["client"] for e in recorded()] == ["modern 1", "modern 1"]


def test_with_no_record_nothing_starts_and_no_call_goes_on(tmp_path, attach, monkeypatch):
    full = []

    def append(file, entry):
        if full:
            raise OSError("no space left")
        append_line(file, entry)

    monkeypatch.setattr("mi_bot.uses.append_line", append)
    agent = attach()
    agent.hello()
    full.append(True)
    for message in (calls("echo", 1), [said("ping", 1), calls("echo", 2)]):
        answer = agent.ask(message)
        answer = answer[0] if isinstance(answer, list) else answer
        assert "records each use" in answer["error"]["message"]
    assert "result" in agent.ask(said("ping", 3))
    assert len(seen(tmp_path)) == 2
    second = attach()
    assert "records each use" in second.hello()["error"]["message"]
    assert second.end()[0] == 1 and len(seen(tmp_path)) == 2


def test_the_record_is_written_before_the_call_goes_on(tmp_path, attach, monkeypatch):
    order = []
    send = attaching.Program.send
    monkeypatch.setattr("mi_bot.uses.append_line",
                        lambda file, entry: order.append(entry.get("where", "end")))  # fmt: skip
    monkeypatch.setattr(attaching.Program, "send",
                        lambda self, line: (order.append("sent"), send(self, line)))  # fmt: skip
    agent = attach()
    agent.ask(calls("echo", 1))
    assert order[0].startswith("s starts") and order[1:3] == ["s: echo", "sent"]


# --------------------------------------------------------------- M3, the start, and a no


def test_every_yes_comes_before_any_value_is_read(tmp_path, attach):
    keys = Keys(a="a-plain-key-0001", b="a-plain-key-0002")
    secrets = {
        n: {"ref": f"keychain://mi/{n}", "confirm": c} for n, c in (("a", True), ("b", "changes"))
    }
    entry = server(tmp_path, env={"KEY": "a", "OTHER": "b"})
    user = User(True, False)
    user.during = lambda: read.append(list(keys.fetched))
    read = []
    agent = attach(svc=service(entry, keys=keys, secrets=secrets, confirm=user))
    error = agent.hello()["error"]
    assert "wasn't started" in error["message"] and "did not approve" in error["message"]
    assert agent.end()[0] == 1
    assert read == [[], []] and keys.fetched == [] and recorded() == [] and seen(tmp_path) == []
    assert 'the secret "a"' in user.shown[0][1] and "your MCP server s" in user.shown[0][1]
    agent = attach(svc=service(entry, keys=keys, secrets=secrets, confirm=User(True, True)))
    assert "result" in agent.hello() and keys.fetched == ["a", "b"]


def test_a_config_that_changed_while_the_dialog_was_open_starts_nothing(
    tmp_path, attach, monkeypatch
):
    svc, change, _ = live(tmp_path, monkeypatch)
    change(secrets='[secrets.tok]\nref = "keychain://mi/tok"\nconfirm = true\n')
    assert svc.sync() is None
    user = User(True)
    user.during = lambda: change(secrets='[secrets.tok]\nref = "keychain://mi/new"\n')
    svc.confirm = user
    assert "changed meanwhile" in attach(svc=svc).hello()["error"]["message"]
    assert seen(tmp_path) == [] and recorded() == []


def test_why_it_doesnt_start_is_the_answer_to_what_the_agent_asks(tmp_path, attach):
    script = tmp_path / "not-a-program"
    script.write_text("x")
    cases = [
        (server(tmp_path) | {"path": str(tmp_path / "gone")}, {}, "isn't there any more"),
        (server(tmp_path) | {"path": str(script)}, {}, "can't be run"),
        (server(tmp_path, env={"KEY": "none"}), {"secrets": {"none": {"ref": "keychain://mi/none"}}},
         "no such keychain item"),
    ]  # fmt: skip
    for entry, more, why in cases:
        agent = attach(svc=service(entry, **more))
        agent.send(said("notifications/x"))  # which gets no answer
        agent.send([said("initialize", "a"), said("n"), said("ping", 2)])
        answers = json.loads(agent.read())
        assert [a["id"] for a in answers] == ["a", 2] and why in answers[0]["error"]["message"]
        assert agent.end() == (1, []) and any(why in line for line in agent.errors)
    assert [e["outcome"] for e in recorded()] == ["not_started"]
    agent = Agent(service(server(tmp_path)), "nope")
    assert "no MCP server with the name nope" in agent.hello()["error"]["message"]
    assert agent.end()[0] == 1


def test_an_agent_that_says_nothing_starts_nothing(tmp_path, attach):
    keys = Keys()
    agent = attach(svc=service(server(tmp_path), keys=keys))
    assert agent.end() == (0, []) and keys.fetched == [] and recorded() == []


# -------------------------------------------------------------------------- M7, the end


def test_a_server_that_ends_at_once_is_an_error_and_its_exit_code(attach):
    agent = attach("exit", "4")
    error = agent.hello()["error"]
    assert "ended (exit code 4) before it answered" in error["message"]
    assert agent.read() == b""  # and mi has ended too
    agent.thread.join(10)
    assert agent.code == 4 and recorded()[0]["outcome"] == "exit 4"


def test_a_server_that_dies_in_a_call_answers_all_that_waits(attach):
    agent = attach()
    agent.hello()
    agent.send(calls("nothing", "a"))
    agent.send(said("ping", 5))
    assert json.loads(agent.read())["id"] == 5
    agent.send(calls("die", 6, code=9))
    left = [json.loads(agent.read()) for _ in range(2)]
    assert [m["id"] for m in left] == ["a", 6]
    assert all("exit code 9" in m["error"]["message"] for m in left)
    assert agent.read() == b""
    agent.thread.join(10)
    assert agent.code == 9
    assert [e["outcome"] for e in recorded()] == ["exit 9", "no_answer", "no_answer"]


PRINTS = """import sys
for n in range({lines}):
    print('{{"method":"n","params":{{"n":%d,"t":"' % n + 'x' * {size} + '"}}}}')
sys.stdout.flush()
sys.exit(6)"""


def prints(lines, size):
    return {"path": sys.executable, "args": ["-c", PRINTS.format(lines=lines, size=size)]}


def test_what_it_wrote_last_is_passed_on_first_even_to_a_slow_agent(attach):
    agent = attach(svc=service(prints(40, 20_000)), reads=False)
    agent.send(said("initialize", 1))
    time.sleep(1.5)  # the server is long done, and the agent hasn't read a byte
    agent.readers[0].start()
    lines = [json.loads(agent.read()) for _ in range(40)]
    assert [m["params"]["n"] for m in lines] == list(range(40))
    assert "exit code 6" in json.loads(agent.read())["error"]["message"] and agent.read() == b""


HALF = 'import sys; sys.stdout.write(\'{"half": "\' + sys.argv[1]); sys.exit(2)'


def test_a_line_that_was_cut_off_shows_no_part_of_the_key(attach):
    key = "a-plain-key-0001"
    entry = {"path": sys.executable, "args": ["-c", HALF, key[:9]], "env": {"KEY": "tok"}}
    agent = attach(svc=service(entry, keys=Keys(tok=key)))
    assert "exit code 2" in agent.hello()["error"]["message"] and agent.read() == b""
    agent.readers[1].join(10)
    said = "".join(agent.errors)
    assert '{"half": "\n' in said and key[:5] not in said


@pytest.mark.parametrize(
    "closes", ["sys.stdout.close(); os.close(1)", "sys.stdin.close(); os.close(0)"]
)
def test_a_server_that_goes_on_but_closed_a_pipe_is_no_hang(attach, monkeypatch, closes):
    monkeypatch.setattr(attaching, "LET_GO", 0.5)
    code = f"import os, sys, time; sys.stdin.readline(); {closes}; print('gone', file=sys.stderr, flush=True); time.sleep(600)"
    # python.exe of a virtual environment starts another one, and keeps the pipes open itself
    python = sys.executable if os.name == "posix" else sys._base_executable
    agent = attach(svc=service({"path": python, "args": ["-c", code]}))
    agent.send(said("initialize", 1))
    wait_for(lambda: agent.errors)
    agent.send(said("ping", 2))
    ids = []
    while line := agent.read():
        ids.append(json.loads(line)["id"])
    agent.thread.join(10)
    assert ids in ([1], [1, 2]) and agent.code != 0 and recorded()[0]["outcome"] == "stopped"


@pytest.mark.parametrize("stops", [SystemExit(143), RuntimeError("can't start new thread")])
def test_a_start_that_is_interrupted_leaves_no_server(tmp_path, monkeypatch, stops):
    """SIGTERM raises wherever mi is: here, after the program has started and before mi has it."""
    count, thread = tmp_path / "count", threading.Thread

    def interrupted(*args, **kw):
        if getattr(kw.get("target"), "__func__", None) is attaching.Program._read_errors:
            wait_for(lambda: count.exists() and count.read_text())
            raise stops
        return thread(*args, **kw)

    monkeypatch.setattr(attaching.threading, "Thread", interrupted)
    stdin, stdout, stderr = (
        io.BytesIO(json.dumps(said("initialize", 1)).encode()),
        io.BytesIO(),
        io.BytesIO(),
    )
    svc = service({"path": sys.executable, "args": ["-c", BEATS, str(count)]})
    with contextlib.suppress(SystemExit):
        attaching.attach(svc, "s", stdin, stdout, stderr)
    last = count.read_text()
    time.sleep(0.5)
    assert count.read_text() == last, "it goes on"
    assert recorded()[0]["outcome"] == "stopped"


FLOOD = """import sys
line = b'{"method":"n","t":"' + b'x' * 10000 + b'"}\\n'
n = 0
while True:
    sys.stdout.buffer.write(line); sys.stdout.buffer.flush()
    n += len(line)
    open(sys.argv[1], 'w').write(str(n))"""


def test_an_agent_that_doesnt_read_holds_the_server_up(tmp_path, attach, monkeypatch):
    monkeypatch.setattr(attaching, "LET_GO", 0.5)
    count = tmp_path / "count"
    entry = {"path": sys.executable, "args": ["-c", FLOOD, str(count)]}
    agent = attach(svc=service(entry), reads=False)
    agent.send(said("initialize", 1))

    def written():
        return int(count.read_text() or 0) if count.exists() else 0

    wait_for(written)
    before = -1
    while before != (before := written()):  # it goes on until every pipe is full
        time.sleep(0.5)
    assert 0 < before < 1_000_000  # the pipes, and one message in mi
    # and the agent can leave, though nobody took any of it
    start = time.monotonic()
    agent.to.close()
    assert agent.over.wait(20) and time.monotonic() - start < 6


@pytest.mark.skipif(not hasattr(select, "poll"), reason="Windows can't say that a pipe was closed")
def test_an_agent_can_leave_while_mi_refuses_it_something(tmp_path, attach, monkeypatch):
    """The pipe is full, so the refusal can't be written, and mi reads nothing meanwhile."""
    monkeypatch.setattr(attaching, "LET_GO", 0.5)
    count = tmp_path / "count"
    entry = {"path": sys.executable, "args": ["-c", FLOOD, str(count)], "allow_tools": ["none"]}
    agent = attach(svc=service(entry), reads=False)
    agent.send(said("initialize", 1))
    wait_for(lambda: count.exists() and count.read_text())
    time.sleep(0.5)
    for n in range(3):
        agent.send(said("tools/call", n + 2, name="echo"))
    time.sleep(0.2)
    start = time.monotonic()
    agent.to.close()
    assert agent.over.wait(20) and time.monotonic() - start < 8


BEATS = """import sys, time
n = 0
while True:
    n += 1
    open(sys.argv[1], 'w').write(str(n))
    time.sleep(0.05)"""


def test_a_server_that_wont_end_is_killed_with_the_program_behind_it(tmp_path, attach, monkeypatch):
    """On Windows, python.exe of a virtual environment only starts the real one, and so does uvx."""
    monkeypatch.setattr(attaching, "LET_GO", 0.5)
    count = tmp_path / "count"
    agent = attach(svc=service({"path": sys.executable, "args": ["-c", BEATS, str(count)]}))
    agent.send(said("initialize", 1))
    wait_for(lambda: count.exists() and count.read_text())
    agent.to.close()
    assert agent.over.wait(20)
    last = count.read_text()
    time.sleep(1)
    assert count.read_text() == last, "it goes on"


def test_two_that_write_at_once_never_mix_their_lines(tmp_path, attach):
    """The server's messages, and mi's own answers to calls that aren't allowed."""
    agent = attach(svc=service(prints(300, 30_000) | {"deny_tools": ["x"]}), piecemeal=True)
    agent.send(said("initialize", "i"))
    lines = [json.loads(agent.read())]  # the server is writing now, and goes on
    for n in range(300):
        agent.send(calls("x", n))
    while line := agent.read():
        lines.append(json.loads(line))
    assert [m["params"]["n"] for m in lines if "method" in m] == list(range(300))
    refused = [m["id"] for m in lines if m.get("error", {}).get("code") == -32602]
    assert refused == list(range(len(refused))) and len(refused) > 10


def test_no_more_of_a_line_is_kept_than_the_limit(monkeypatch):
    monkeypatch.setattr(attaching, "MAX_MESSAGE", 1_000_000)

    class Long:
        left = 500

        def read(self, size):
            self.left -= 1
            return bytes(size) if self.left > 0 else b"\nnext\n" if self.left == 0 else b""

    tracemalloc.start()
    try:
        assert list(attaching.lines(Long())) == [(None, True), (b"next", True)]
        assert tracemalloc.get_traced_memory()[1] < 3_000_000  # of the 32 MB that came
    finally:
        tracemalloc.stop()


def test_a_message_has_no_limit_until_64_mb(tmp_path, attach, monkeypatch):
    agent = attach()
    big = "x" * 5_000_000
    assert agent.ask(calls("echo", 1, text=big))["result"]["content"][0]["text"] == big
    monkeypatch.setattr(attaching, "MAX_MESSAGE", 200_000)
    other = attach()
    other.hello()
    other.send(calls("echo", 2, text=big))
    assert "over 64 MB" in json.loads(other.read())["error"]["message"]
    assert "result" in other.ask(said("ping", 3)) and len(seen(tmp_path)) == 3
    # the server's: without it the agent would wait for good, so that ends the server
    third = attach(svc=service(prints(1, 300_000)))
    error = third.hello()["error"]["message"]
    assert "was stopped, since it sent a message over 64 MB" in error and third.read() == b""


def test_a_server_that_doesnt_end_is_stopped(tmp_path, attach, monkeypatch):
    monkeypatch.setattr(attaching, "LET_GO", 0.5)
    monkeypatch.setattr(attaching, "LAST", 0.3)
    agent = attach("stubborn")
    agent.hello()
    start = time.monotonic()
    code, left = agent.end()
    assert (code, left) == (0, []) and 0.4 < time.monotonic() - start < 6
    assert recorded()[0]["outcome"] == "stopped"


@posix
def test_a_server_that_never_reads_doesnt_keep_mi_when_the_agent_leaves(attach, monkeypatch):
    monkeypatch.setattr(attaching, "LET_GO", 0.5)
    agent = attach("deaf")
    agent.send(calls("echo", 1, text="x" * 300_000))  # more than a pipe holds, so mi waits for it
    agent.send(said("ping", 2))  # and doesn't get to read this, or the end that follows
    code, left = agent.end()
    assert (code, left) == (0, []) and recorded()[0]["outcome"] == "stopped"


# ------------------------------------------------------------- the program itself, and signals


def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True)
    return bool(state.stdout.strip()) and not state.stdout.strip().startswith("Z")


@pytest.fixture
def program(tmp_path):
    """`mi attach s` as an agent starts it, with a file in place of the keychain."""
    started = []
    (tmp_path / "keys.json").write_text(json.dumps({"mi/tok": VALUE}))
    pid = tmp_path / "pid"

    def start(*args, agent=(), more=""):
        spec = server(tmp_path, *args)
        config = tmp_path / "config.toml"
        config.write_text(
            '[secrets.tok]\nref = "keychain://mi/tok"\n[mcp_servers.s]\n'
            f"path = {json.dumps(spec['path'])}\nargs = {json.dumps(spec['args'])}\n"
            f'env = {{ KEY = "tok" }}\nset_env = {{ SEEN = {json.dumps(spec["set_env"]["SEEN"])}, '
            f"PID = {json.dumps(str(pid))} }}\n{more}"
        )
        env = {**os.environ, "MI_CONFIG": str(config), "PYTHONPATH": str(HERE.parent)}
        mi = [sys.executable, str(HERE / "mi_with_keys.py"), str(tmp_path / "keys.json"),
              str(tmp_path / "locks"), "attach", "s"]  # fmt: skip
        proc = subprocess.Popen([*agent, *mi], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, bufsize=0, start_new_session=os.name == "posix")  # fmt: skip
        started.append(proc)
        return proc

    yield start
    for proc in started:
        if proc.poll() is None:  # not killed: then nobody would end the server
            proc.terminate()
        proc.wait(15)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            stream.close()


def asks(proc, message):
    proc.stdin.write(json.dumps(message).encode() + b"\n")
    line = b""
    while not line.endswith(b"\n"):
        assert (more := proc.stdout.read(65536)), "mi attach ended"
        line += more
    return json.loads(line)


def server_pid(mi):
    """The id of the server that this `mi attach` started."""
    out = subprocess.run(["ps", "-axo", "pid=,ppid=,command="], capture_output=True, text=True)
    rows = [line.split(None, 2) for line in out.stdout.splitlines() if str(SERVER) in line]
    return next((int(pid) for pid, parent, _ in rows if int(parent) == mi), None)


def test_the_program_serves_an_agent_and_ends_with_it(tmp_path, program):
    proc = program()
    hello = asks(
        proc, said("initialize", 1, protocolVersion="2025-11-25", clientInfo={"name": "a"})
    )
    assert hello["result"]["serverInfo"]["name"] == "fake"
    env = asks(proc, calls("env", 2))["result"]["structuredContent"]["env"]
    assert env["KEY"] == REDACTED
    proc.stdin.close()
    assert proc.wait(15) == 0 and VALUE.encode() not in proc.stderr.read()


def test_it_runs_where_python_keeps_no_buffers(program, monkeypatch):
    monkeypatch.setenv("PYTHONUNBUFFERED", "1")
    proc = program()
    assert asks(proc, said("initialize", 1))["result"]["serverInfo"]["name"] == "fake"
    proc.stdin.close()
    assert proc.wait(15) == 0


def test_a_config_it_cant_use_is_an_answer_too(tmp_path, program):
    proc = program(more='[secrets.x]\nref = "keychain://mi/x"\nnonsense = 1\n')
    error = asks(proc, said("initialize", 1))["error"]["message"]
    assert "`mi doctor` shows all of it" in error and "nonsense" not in error
    log = proc.stderr.read()  # which the agent's program keeps
    assert proc.wait(15) == 1 and b"mi doctor" in log and b"nonsense" not in log
    assert seen(tmp_path) == []


@posix
@pytest.mark.parametrize("how", ["stdin closes", "SIGTERM", "SIGINT", "SIGHUP"])
def test_nothing_is_left_running(tmp_path, program, how):
    proc = program("child")
    asks(proc, said("initialize", 1))
    child, main = int((tmp_path / "pid").read_text()), server_pid(proc.pid)
    assert alive(child) and alive(main)
    start = time.monotonic()
    if how == "stdin closes":
        proc.stdin.close()
    else:
        proc.send_signal(getattr(signal, how))
    code = proc.wait(15)
    assert code == {"stdin closes": 0, "SIGTERM": 143, "SIGINT": 130, "SIGHUP": 129}[how]
    assert time.monotonic() - start < 5  # it ends when it is told: nobody waits for its child
    wait_for(
        lambda: not alive(child) and not alive(main), "the server, or what it started, goes on"
    )


@posix
def test_a_signal_is_passed_on_at_once(tmp_path, program):
    """Agents that send one give it less than the 5 seconds, and then kill mi."""
    proc = program("lingers")
    asks(proc, said("initialize", 1))
    main, start = server_pid(proc.pid), time.monotonic()
    proc.send_signal(signal.SIGTERM)
    assert proc.wait(15) == 143 and time.monotonic() - start < 4
    wait_for(lambda: not alive(main), "the server goes on")


@posix
def test_a_second_signal_doesnt_wait_for_a_server_that_wont_end(tmp_path, program):
    proc = program("stubborn", "child")
    asks(proc, said("initialize", 1))
    main, child = server_pid(proc.pid), int((tmp_path / "pid").read_text())
    proc.send_signal(signal.SIGINT)
    time.sleep(0.3)
    assert alive(main) and proc.poll() is None
    proc.send_signal(signal.SIGTERM)  # an agent sends one after the other, and then SIGKILL
    assert proc.wait(3) == 143
    wait_for(
        lambda: not alive(main) and not alive(child), "the server, or what it started, goes on"
    )


AGENT = """import subprocess, sys
proc = subprocess.Popen(sys.argv[1:], stdin=subprocess.PIPE, stdout=sys.stdout.buffer)
proc.stdin.write(sys.stdin.buffer.readline()); proc.stdin.flush()
print(proc.pid, file=sys.stderr, flush=True)
proc.wait()"""


@posix
def test_an_agent_that_is_killed_leaves_nothing(tmp_path, program):
    proc = program(agent=[sys.executable, "-c", AGENT])
    asks(proc, said("initialize", 1))
    mi = int(proc.stderr.readline())
    main = server_pid(mi)
    assert alive(mi) and alive(main)
    proc.kill()
    wait_for(lambda: not alive(mi) and not alive(main), "mi or the server goes on")


def test_a_client_in_a_container_has_none_of_it(tmp_path):
    from mi_bot import clients
    from mi_bot.mcp.protocol import TOOLS

    svc = service(server(tmp_path))
    mine = clients.narrowed(svc.config, clients.Client("box", "0" * 64, ("tok",)))
    assert svc.config.mcp_servers and mine.mcp_servers == {} and set(mine.secrets) == {"tok"}
    assert not any("attach" in tool["name"] or "server" in tool["name"] for tool in TOOLS)
