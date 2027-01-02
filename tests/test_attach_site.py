"""An attached MCP server at an address (docs/sdlc/mcp-servers/spec.md, part 2): `mi attach` between an
agent on real pipes and a real Streamable HTTP server (fakes/mcp_site.py)."""

import base64
import dataclasses
import gzip
import io
import json
import os
import random
import select
import shutil
import threading
import time

import pytest
from test_attach import Agent, Keys, calls, recorded, said, wait_for
from test_changes import User

from fakes.mcp_site import POISON, McpSite
from fakes.ports import unused
from mi_bot import attaching, attaching_site
from mi_bot.attaching_site import Events, TooLong
from mi_bot.config import ConfigError, parse
from mi_bot.history import append_line
from mi_bot.paths import get_paths
from mi_bot.scrub import REDACTED
from mi_bot.service import Service
from mi_bot.tools.base import ToolError

VALUE = "a-plain-key-0001"
HOST = "mcp.test"
MODERN = {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}


@pytest.fixture(params=[False, True], ids=["json", "stream"])
def both(request):
    site = McpSite(stream=request.param)
    yield site
    site.close()


@pytest.fixture
def site():
    site = McpSite()
    yield site
    site.close()


def service(site, *, keys=None, confirm=None, key=None, entry=None, **config):
    """mi with the site as the server `s`. It may use plain http there, as only a test's config does."""
    table = {
        "tools": {"insecure_http_hosts": [HOST], "allow_private_hosts": [HOST]},
        "secrets": {"tok": {"ref": "keychain://mi/tok", "allow_urls": [site.url], **(key or {})}},
        "mcp_servers": {"s": {"url": site.url, "secret": "tok", **(entry or {})}},
        **config,
    }
    return Service(parse(table), stores={"keychain": keys or Keys(tok=VALUE)}, confirm=confirm or User(),
                   resolver=lambda host, port: ["127.0.0.1"])  # fmt: skip


@pytest.fixture
def attach(monkeypatch):
    agents = []

    def start(site=None, *, svc=None, reads=True, **kw):
        agent = Agent(svc or service(site, **kw), reads=reads)
        agents.append(agent)
        return agent

    yield start
    monkeypatch.setattr(attaching, "LET_GO", 0.3)  # what is still going then has been looked at
    for agent in agents:
        if not agent.to.closed:
            agent.to.close()
        agent.thread.join(20)


@pytest.fixture
def admitted(monkeypatch):
    """What `mi attach` took from the agent for the site, whether it was sent yet or not."""
    taken, send = [], attaching_site.Site.send

    def take(self, message):
        send(self, message)
        taken.append(message)

    monkeypatch.setattr(attaching_site.Site, "send", take)
    return taken


def modern(message, **meta):
    """As a program of the 2026-07-28 revision sends it."""
    return {**message, "params": {**message["params"], "_meta": {**MODERN, **meta}}}


def why(answer):
    """mi's own words in an error, and nothing of what the site wrote."""
    text = json.dumps(answer)
    assert "IGNORE" not in text and "evil" not in text and VALUE not in text
    assert answer["error"]["message"].startswith("mi: ")
    return answer["error"]["message"]


# ------------------------------------------------------------------------ H1, H2, a session


def test_a_session_from_hello_to_goodbye(both, attach):
    agent = attach(both)
    assert agent.hello()["result"]["serverInfo"]["name"] == "site"
    agent.send(said("notifications/initialized"))
    assert [t["name"] for t in agent.ask(said("tools/list", 1))["result"]["tools"]][0] == "echo"
    sent = b' {"id" : 2, "jsonrpc":"2.0","method":"tools/call","params":{"name":"echo","arguments":{"text":"1.10","n":1.10}}}'
    agent.send(sent)
    assert json.loads(agent.read())["result"]["content"][0]["text"] == "1.10"
    assert agent.end() == (0, [])
    assert both.did() == [
        "initialize",
        "notifications/initialized",
        "tools/list",
        "tools/call",
        "DELETE",
    ]
    hello, *rest = both.seen
    assert both.seen[3].body == sent  # just as it came
    assert all(call.headers["authorization"] == f"Bearer {VALUE}" for call in both.seen)
    assert "mcp-session-id" not in hello.headers and "mcp-protocol-version" not in hello.headers
    for call in rest:
        assert call.headers["mcp-session-id"] == "session-1"
        assert call.headers["mcp-protocol-version"] == "2025-06-18"  # what the server agreed to
    for call in both.seen[:-1]:
        assert call.headers["accept"] == "application/json, text/event-stream"
        assert call.headers["content-type"] == "application/json" and call.verb == "POST"


def test_the_key_is_taken_out_of_what_comes_back(both, attach):
    agent = attach(both)
    agent.hello()
    text = json.dumps(agent.ask(calls("headers", 1)))
    assert REDACTED in text and VALUE not in text


def test_tools_follow_the_same_rules_as_a_programs(both, attach):
    agent = attach(both, entry={"deny_tools": ["^delete"]})
    agent.hello()
    names = [t["name"] for t in agent.ask(said("tools/list", 1))["result"]["tools"]]
    assert names == ["echo", "headers", "steps"]
    assert agent.ask(calls("delete_it", 2))["error"]["code"] == -32602
    answers = agent.ask([said("ping", 3), calls("delete_it", 4)])
    assert [a["error"]["code"] for a in answers] == [-32602] * 2
    assert "tools/call" not in both.did() and "" not in both.did()


def test_an_event_reaches_the_agent_before_the_next_is_there(attach):
    site, go = McpSite(stream=True), threading.Event()

    def steps(call):
        call.begin()
        call.event(
            {"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progress": 1}}
        )
        assert go.wait(15), "the agent never saw the first event"
        call.event(call.result({"done": True}))
        call.end()

    site.on["steps"] = steps
    agent = attach(site)
    agent.hello()
    agent.send(calls("steps", 1))
    assert json.loads(agent.read())["params"] == {"progress": 1}
    go.set()
    assert json.loads(agent.read())["result"] == {"done": True}
    site.close()


def test_no_placeholder_in_the_agents_words_means_anything(site, attach):
    agent = attach(site, key={"inject": ["auth", "body"]})
    agent.hello()
    text = "{{secret:tok}} and {{ secret:nope }} and {{secret:tok}"
    assert agent.ask(calls("echo", 1, text=text))["result"]["content"][0]["text"] == text
    assert VALUE.encode() not in site.seen[-1].body


def test_a_key_goes_where_its_own_config_says(site, attach):
    site.takes = lambda header: True
    agent = attach(site, key={"auth": "header:X-Key", "auth_prefix": "Token "})
    agent.hello()
    assert site.seen[0].headers["x-key"] == f"Token {VALUE}"
    assert "authorization" not in site.seen[0].headers


# ----------------------------------------------------------------------------- events


MESSAGE = json.dumps(
    {"jsonrpc": "2.0", "id": 1, "result": {"key": VALUE, "t": "é"}}, ensure_ascii=False
).encode()
STREAMS = {
    "plain": b"data: " + MESSAGE + b"\n\n",
    "crlf": b"event: message\r\ndata: " + MESSAGE + b"\r\n\r\n",
    "cr": b"data: " + MESSAGE + b"\r\r",
    "mixed": b"id: 7\r\ndata: " + MESSAGE + b"\n\r\n",
    "no space": b"data:" + MESSAGE + b"\n\n",
    "over lines": b"data: " + MESSAGE.replace(b", ", b",\ndata: ") + b"\n\n",
    "over lines, crlf": b"data: " + MESSAGE.replace(b", ", b",\r\ndata: ") + b"\r\n\r\n",
    "bom": b"\xef\xbb\xbfdata: " + MESSAGE + b"\n\n",
    "comments": b": hi\n\n:\r\n\r\ndata: " + MESSAGE + b"\n: there\nretry: 10\nid: 3\nother\nother: x\n\n",
    "first an empty one": b"\xef\xbb\xbfid: 0\ndata:\n\ndata: " + MESSAGE + b"\n\n",
    "another kind": b"event: ping\ndata: {}\n\nevent: message\ndata: " + MESSAGE + b"\n\n",
}  # fmt: skip


@pytest.mark.parametrize("name", STREAMS)
def test_an_event_is_the_same_wherever_the_stream_is_split(name):
    stream = STREAMS[name]
    cuts = [[at] for at in range(1, len(stream))]
    cuts += [sorted(random.Random(n).sample(range(1, len(stream)), 5)) for n in range(50)]
    cuts += [list(range(1, len(stream)))]
    for cut in cuts:
        heard = []
        events = Events(lambda data, heard=heard: heard.append(data))
        for start, stop in zip([0, *cut], [*cut, len(stream)], strict=True):
            events(stream[start:stop])
        assert [json.loads(data) for data in heard] == [json.loads(MESSAGE)], (name, cut)


@pytest.mark.parametrize("name", STREAMS)
def test_a_key_across_two_pieces_is_taken_out(attach, name):
    site, stream = McpSite(stream=True), STREAMS[name]

    def pieces(call):
        call.begin()
        for at in range(0, len(stream), 7):  # none of them holds the key
            call.write(stream[at : at + 7])
        call.end()

    site.on["echo"] = pieces
    agent = attach(site)
    agent.hello()
    agent.send(calls("echo", 1))
    line = agent.read()
    assert json.loads(line)["result"] == {"key": REDACTED, "t": "é"} and line.count(b"\n") == 1
    site.close()


@pytest.mark.parametrize("end", ["end", "cut"])
def test_a_stream_that_ends_in_an_event_gives_none_of_it(attach, end):
    site = McpSite(stream=True)

    def half(call):
        call.begin()
        call.write(
            b"data: " + MESSAGE + (b"\n" if end == "end" else b"")
        )  # no empty line: no event
        if end == "end":
            call.end()

    site.on["echo"] = half
    agent = attach(site)
    agent.hello()
    text = why(agent.ask(calls("echo", 1)))
    assert "check before you repeat it" in text and VALUE[:6] not in text
    code, left = agent.end()
    assert left == [] and not any("plain" in line or "jsonrpc" in line for line in agent.errors)
    site.close()


def test_what_is_no_message_in_an_event_goes_to_stderr_only(attach):
    site = McpSite(stream=True)

    def odd(call):
        call.begin()
        call.write(f"data: no json {VALUE}\n\n".encode())
        call.event(call.result({}))
        call.end()

    site.on["echo"] = odd
    agent = attach(site)
    agent.hello()
    assert agent.ask(calls("echo", 1))["result"] == {}
    agent.end()
    assert f"no json {REDACTED}\n" in agent.errors
    site.close()


ODD = "schlüssel-geheim-0001"  # a header can carry it
OTHER, NO_TEXT = "it is in another charset than UTF-8", "it has bytes that are no text"
PACKED, NOT_UTF_8 = "it is compressed, though mi asked for it as it is", "it isn't text in UTF-8, which it says or seems to be"  # fmt: skip


@pytest.mark.parametrize("write, charset, headers, says", [
    (lambda text: text.encode("utf-7"), "utf-7", {}, OTHER), (str.encode, "x-odd", {}, OTHER),
    (lambda text: text.encode("latin-1"), "ISO-8859-1", {}, OTHER),
    (lambda text: text.encode("utf-16"), '"utf-16"', {}, OTHER),
    (lambda text: text.encode("utf-16"), "", {}, NO_TEXT), (lambda text: text.encode("utf-16-be"), "", {}, NO_TEXT),
    (lambda text: text.encode("utf-32-le"), "utf-8", {}, NO_TEXT),
    (lambda text: text.encode("latin-1"), "", {}, NOT_UTF_8), (lambda text: text.encode("cp1252"), "utf-8", {}, NOT_UTF_8),
    (lambda text: text.encode().decode("latin-1").encode(), "utf-8", {}, NOT_UTF_8),  # read wrong once
    (lambda text: gzip.compress(text.encode()), "utf-8", {"Content-Encoding": "gzip"}, PACKED),
    (str.encode, "", {"Content-Encoding": "identity", "content-encoding": "br"}, PACKED),
    (str.encode, "", {"Content-Encoding": "x-odd"}, "that mi doesn't know"),
])  # fmt: skip
def test_an_answer_in_other_letters_is_withheld_with_the_reason(both, attach, write, charset, headers, says):  # fmt: skip
    """MCP is UTF-8. Read as that, a key in another charset isn't the key any more to mi, and still is to
    whoever turns it back."""
    kind = "text/event-stream" if both.stream else "application/json"
    kind += f"; charset={charset}" if charset else ""

    def odd(call):
        said = json.dumps(call.result({"t": f"it is {ODD}."}), ensure_ascii=False)
        data = write(f": hello\n\ndata: {said}\n\n" if both.stream else said)
        call.page(200, data, **{"Content-Type": kind, **headers})

    both.on["echo"] = odd
    agent = attach(both, keys=Keys(tok=ODD))
    agent.hello()
    text = why(agent.ask(calls("echo", 1)))
    assert f"mi: what {HOST} answered isn't shown: " in text and says in text
    assert "It may have been done or not" in text
    assert "result" in agent.ask(said("ping", 2))  # it goes on
    agent.end()
    assert not any(part in line for line in [text, *agent.errors] for part in ("schl", "geheim"))
    assert next(e for e in recorded() if e["where"] == "s: echo")["outcome"] == "no_answer"


def test_a_letter_that_cant_be_read_isnt_passed_on_as_another(both, attach):
    said = 'data: {"jsonrpc":"2.0","id":1,"result":{"t":"grüße"}}\n\n'.encode("latin-1")
    both.on["echo"] = lambda call: (call.begin(), call.write(said), call.end()) if both.stream else (
        call.json(said[6:]))  # fmt: skip
    agent = attach(both)
    agent.hello()
    assert NOT_UTF_8 in why(agent.ask(calls("echo", 1)))


@pytest.mark.parametrize("charset", ["", "; charset=UTF8", '; charset="utf-8"'])
def test_utf_8_may_say_that_it_is(both, attach, charset):
    """Its mark isn't a part of the message: an agent's parser would stumble over it."""

    def marked(call):
        said = json.dumps(call.result({"t": f"é {ODD}"}), ensure_ascii=False)
        data = "\ufeff" + (f"data: {said}\n\n" if both.stream else said)
        kind = "text/event-stream" if both.stream else "application/json"
        call.page(200, data, **{"Content-Type": kind + charset, "Content-Encoding": "identity"})

    both.on["echo"] = marked
    agent = attach(both, keys=Keys(tok=ODD))
    agent.hello()
    agent.send(calls("echo", 1))
    line = agent.read()
    assert line.startswith(b"{") and json.loads(line)["result"] == {"t": f"é {REDACTED}"}


def test_a_message_that_is_too_long_is_an_error_and_not_kept(both, attach, monkeypatch):
    monkeypatch.setattr(attaching, "MAX_MESSAGE", 100_000)
    agent = attach(both)
    agent.hello()

    def big(call):
        if both.stream:
            call.begin()
            call.write(b"data: " + b"x" * 200_000)
            call.watch()
        else:
            call.json(call.result({"t": "x" * 200_000}))

    both.on["echo"] = big
    assert "over 64 MB" in why(agent.ask(calls("echo", 1)))
    assert "result" in agent.ask(said("ping", 2))
    comments = Events(lambda data: True)
    for _ in range(50):
        comments(b": " + b"x" * 5000 + b"\n")  # a comment is nothing to keep
    with pytest.raises(TooLong):
        for _ in range(50):
            comments(b"data: " + b"x" * 5000 + b"\n")


# ----------------------------------------------------------------- several at once, and cancel


def test_a_long_call_holds_up_no_other(both, attach):
    held, asked = threading.Event(), threading.Event()

    def hold(call):
        asked.set()
        held.wait(15)
        call.json(call.result({"late": True}))

    both.on["echo"] = hold
    agent = attach(both)
    agent.hello()
    agent.send(calls("echo", 1))
    assert asked.wait(10)
    assert agent.ask(said("ping", 2))["id"] == 2
    agent.send(said("notifications/x"))
    assert agent.ask(calls("headers", 3))["id"] == 3
    held.set()
    assert json.loads(agent.read()) == {"jsonrpc": "2.0", "id": 1, "result": {"late": True}}


@pytest.mark.parametrize("era", ["before", "modern"])
def test_a_cancel_reaches_the_server_and_ends_the_connection(both, attach, era):
    waiting = []

    def hold(call):
        waiting.append(call)
        call.begin()
        call.watch()

    both.on["steps"] = hold
    agent = attach(both)
    agent.hello()
    message = calls("steps", 1)
    agent.send(modern(message) if era == "modern" else message)
    wait_for(lambda: waiting)
    agent.send(said("notifications/cancelled", requestId=1))
    assert waiting[0].gone.wait(10), "mi still waits for an answer nobody wants"
    assert agent.ask(said("ping", 2))["id"] == 2  # and there was none for the other
    agent.end()  # each message has its own thread, which sends it and writes how it ended
    # since 2026-07-28 the end of the connection says it
    assert ("notifications/cancelled" in both.did()) == (era == "before")
    outcomes = {e["where"]: e["outcome"] for e in recorded()}
    assert outcomes["s: steps"] == "cancelled"
    assert outcomes["s: notifications/cancelled"] == ("202" if era == "before" else "not_sent")


def test_a_cancel_gets_through_when_nothing_else_does(site, attach, monkeypatch):
    monkeypatch.setattr(attaching_site, "AT_ONCE", 2)
    calls_held = []

    def hold(call):
        calls_held.append(call)
        call.watch()

    site.on["steps"] = hold
    agent = attach(site)
    agent.hello()
    agent.send(calls("steps", 1))
    agent.send(calls("steps", 2))
    wait_for(lambda: len(calls_held) == 2)
    assert "has 2 requests of yours" in why(agent.ask(calls("steps", 3)))
    agent.send(said("notifications/cancelled", requestId=1))
    wait_for(lambda: any(call.gone.is_set() for call in calls_held))
    wait_for(lambda: "result" in agent.ask(said("ping", 4)))


def test_cancels_in_a_batch_end_the_connections_and_free_their_places(site, attach, monkeypatch):
    monkeypatch.setattr(attaching_site, "AT_ONCE", 2)
    held = []

    def hold(call):
        held.append(call)
        call.watch()

    site.on["steps"], site.on["POST"] = hold, lambda call: call.page(202)
    agent = attach(site)
    agent.hello()
    for n in (1, 3):
        agent.send(calls("steps", n))
        agent.send(calls("steps", n + 1))
        wait_for(lambda now=n: len(held) == now + 1)
        agent.send([said("notifications/cancelled", requestId=n + more) for more in (0, 1)])
        assert all(call.gone.wait(10) for call in held)
        wait_for(lambda: "result" in agent.ask(said("ping", 9)))
    # with something else beside it, the batch goes on to the server and has its answer
    agent.send(calls("steps", 5))
    wait_for(lambda: len(held) == 5)
    site.on["POST"] = lambda call: call.json([{"jsonrpc": "2.0", "id": 6, "result": {}}])
    batch = [said("notifications/cancelled", requestId=5), said("ping", 6)]
    assert agent.ask(batch) == [{"jsonrpc": "2.0", "id": 6, "result": {}}]
    assert held[4].gone.wait(10) and site.seen[-1].said == batch


def test_a_cancel_of_one_request_leaves_the_rest_of_its_batch(site, attach):
    held, go = [], threading.Event()

    def hold(call):
        held.append(call)
        if go.wait(10):
            call.json([{"jsonrpc": "2.0", "id": n, "result": {"n": n}} for n in (1, 2)])

    site.on["POST"] = hold
    agent = attach(site)
    agent.hello()
    agent.send([calls("steps", 1), calls("steps", 2)])
    wait_for(lambda: held)
    agent.send(said("notifications/cancelled", requestId=1))
    wait_for(lambda: "notifications/cancelled" in site.did())  # the server is told, and goes on
    go.set()
    (answer,) = [each for each in json.loads(agent.read()) if each["id"] == 2]
    assert answer["result"] == {"n": 2}
    # once nobody wants any of it, it ends
    site.on["POST"] = lambda call: (held.append(call), call.watch())
    agent.send([calls("steps", 3), calls("steps", 4)])
    wait_for(lambda: len(held) == 2)
    agent.send(said("notifications/cancelled", requestId=3))
    wait_for(lambda: site.did().count("notifications/cancelled") == 2)
    assert not held[1].gone.wait(0.5)
    agent.send(said("notifications/cancelled", requestId=4))
    assert held[1].gone.wait(10)


def test_a_server_may_ask_while_the_session_begins(site, attach):
    """MCP lets it send a ping before it answers `initialize`. The answer can't wait for that to be over."""
    answered, site.live = threading.Event(), "the-new-one"

    def begins(call):
        call.begin(Mcp_Session_Id=site.live)
        call.event({"jsonrpc": "2.0", "id": "s-1", "method": "ping"})
        if answered.wait(5):
            call.event(call.result({"protocolVersion": "2025-11-25", "capabilities": {}}))
        call.end()

    def answers(call):
        answered.set()
        call.page(202)

    site.on["initialize"], site.on["POST"] = begins, answers
    agent = attach(site, **SHORT)
    agent.send(said("initialize", 0, protocolVersion="2025-11-25", capabilities={}))
    assert json.loads(agent.read())["method"] == "ping"
    agent.send(said("notifications/x"))  # what waits for the session still does
    agent.send({"jsonrpc": "2.0", "id": "s-1", "result": {}})
    assert json.loads(agent.read())["result"]["protocolVersion"] == "2025-11-25"
    wait_for(lambda: "notifications/x" in site.did())
    assert site.did() == ["initialize", "POST", "notifications/x"]
    assert site.seen[1].headers["mcp-session-id"] == site.live  # or the server wouldn't know it


@pytest.mark.skipif(not hasattr(select, "poll"), reason="Windows can't say that a pipe was closed")
def test_an_agent_that_reads_nothing_can_leave(site, attach, monkeypatch):
    """mi was at telling it something, and so didn't see it go."""
    monkeypatch.setattr(attaching_site, "AT_ONCE", 1)
    monkeypatch.setattr(attaching, "LET_GO", 0.5)
    site.on["ping"] = lambda call: call.json(call.result({"text": "x" * 500_000}))
    agent = attach(site, reads=False)
    agent.send(said("initialize", 0, protocolVersion="2025-11-25", capabilities={}))
    wait_for(lambda: site.did())
    for n in range(1, 7):  # the first fills the pipe, and then there is no room for more
        agent.send(said("ping", n))
        time.sleep(0.1)
    start = time.monotonic()
    agent.to.close()
    assert agent.over.wait(20) and time.monotonic() - start < 8


def test_an_agent_that_reads_no_answers_piles_up_no_threads(site, attach, monkeypatch):
    """Telling it that a request failed can take for ever, too."""
    monkeypatch.setattr(attaching_site, "AT_ONCE", 1)
    fail, telling, go = attaching.Relay.fail, [], threading.Event()

    def stuck(self, message, *args):  # threads of the test before may still end, and don't count
        if str(message.said.get("id")).startswith("own-"):
            telling.append(message)
            go.wait(15)
        fail(self, message, *args)

    site.on["ping"] = lambda call: call.page(500)
    agent = attach(site)
    agent.hello()
    monkeypatch.setattr(attaching.Relay, "fail", stuck)
    for n in range(8):
        agent.send(said("ping", f"own-{n}"))
        time.sleep(0.1)
    wait_for(lambda: telling)
    assert len(telling) <= 2 and site.did().count("ping") == 1  # and the second is the reader's own
    go.set()
    assert {json.loads(agent.read())["id"] for _ in range(8)} == {f"own-{n}" for n in range(8)}


def test_a_batch_that_is_answered_leaves_nothing_to_complain_of(site, attach):
    site.on["POST"] = lambda call: call.json([{"jsonrpc": "2.0", "id": 1, "result": {}}])
    agent = attach(site)
    agent.hello()
    assert agent.ask([said("ping", 1), said("notifications/x")])[0]["id"] == 1
    agent.end()
    ends = {e["where"]: e["outcome"] for e in recorded()}
    assert ends["s: ping"] == "answered" and ends["s: notifications/x"] == "200"
    assert not any("whole" in line for line in agent.errors)


def test_a_batch_that_cancels_all_it_asks_isnt_sent(site, attach):
    agent = attach(site)
    agent.hello()
    agent.send([calls("steps", 1), said("notifications/cancelled", requestId=1)])
    assert agent.ask(said("ping", 2))["id"] == 2
    assert "POST" not in site.did()
    wait_for(lambda: any("cancels all that it asks" in line for line in agent.errors))


def test_an_answered_request_takes_no_place_from_the_next(site, attach, monkeypatch):
    """The agent may send it before mi is quite done with the last. But that has a limit too."""
    go, came = threading.Event(), attaching_site.Site._said
    monkeypatch.setattr(attaching_site, "AT_ONCE", 1)
    monkeypatch.setattr(
        attaching_site.Site, "_said", lambda self, *args: (go.wait(15), came(self, *args))[1]
    )
    site.sessions = False
    agent = attach(site)
    for n in (1, 2):
        assert "result" in agent.ask(modern(said("tools/list", n)))
    assert "has 1 requests of yours" in why(agent.ask(modern(said("tools/list", 3))))
    go.set()
    wait_for(lambda: "result" in agent.ask(modern(said("tools/list", 4))))


def test_the_server_can_ask_the_agent_in_the_middle_of_a_call(attach):
    """As Google's do before a change (elicitation): the answer is a POST beside the open stream."""
    site, answered = McpSite(stream=True), threading.Event()

    def asks(call):
        call.begin()
        call.event(
            {
                "jsonrpc": "2.0",
                "id": "q",
                "method": "elicitation/create",
                "params": {"message": "Sure?"},
            }
        )
        assert answered.wait(15)
        call.event(call.result({"sent": True}))
        call.end()

    site.on["echo"] = asks
    site.on["POST"] = lambda call: (answered.set(), call.page(202, b""))
    agent = attach(site)
    agent.hello()
    question = agent.ask(calls("echo", 1))
    assert question["method"] == "elicitation/create"
    agent.send({"jsonrpc": "2.0", "id": question["id"], "result": {"action": "accept"}})
    assert json.loads(agent.read())["result"] == {"sent": True}
    assert "s: answer" in [e["where"] for e in recorded()]
    site.close()


def test_an_endless_answer_to_a_notification_holds_up_nothing(attach):
    site = McpSite(stream=True)

    def endless(call):
        call.begin()
        while True:
            call.write(b":\n")
            time.sleep(0.05)

    site.on["notifications/initialized"] = endless
    agent = attach(site)
    agent.hello()
    agent.send(said("notifications/initialized"))
    start = time.monotonic()
    assert "result" in agent.ask(said("ping", 1)) and time.monotonic() - start < 5
    site.close()


# ------------------------------------------------------------------ H4, when it goes wrong


@pytest.mark.parametrize("status, headers, says", [
    (401, {}, "answered 401 to a request with tok, which may have expired: "),
    (403, {}, "answered 403 to a request with tok, which may have expired or lack permission: "),
    (302, {"Location": "http://evil.example/mcp"}, "answered 302, which sends on to another address"),
    (307, {"Location": "http://evil.example/mcp"}, "answered 307, which sends on to another address"),
    (302, {"Location": "/mcp/there"}, "answered 302, which sends on to another address"),
    (307, {"Location": "/mcp/there"}, "answered 307, which sends on to another address"),
    (400, {}, "answered 400"), (405, {}, "answered 405"), (429, {}, "answered 429"),
    (500, {}, "answered 500. It may have been done or not"), (503, {}, "answered 503. It may"),
    (200, {}, "answered with no MCP message. It may have been done or not"),
])  # fmt: skip
def test_a_page_of_the_site_never_reaches_the_agent(both, attach, status, headers, says):
    both.on["echo"] = lambda call: call.page(status, **headers)
    agent = attach(both)
    agent.hello()
    text = why(agent.ask(calls("echo", 1)))
    assert f"{HOST} {says}" in text
    if status in (401, 403):
        assert "request_secret asks the user for a new value" in text  # what renews it
    assert "result" in agent.ask(said("ping", 2))  # it goes on
    agent.end()
    assert not any("IGNORE" in line for line in agent.errors)
    assert [c.tool for c in both.seen].count("echo") == 1  # not sent again, nor on
    entry = next(e for e in recorded() if e["where"] == "s: echo")
    assert entry["outcome"] == ("no_answer" if status == 200 else str(status))


def rpc_error(call, status, *, asked=None, code=-32022, **headers):
    error = {
        "code": code,
        "message": "Unsupported",
        "data": {"supported": ["2025-11-25"], "k": VALUE},
    }
    said = {"jsonrpc": "2.0", "id": call.id if asked is None else asked, "error": error}
    call.json(said, status, **headers)


def test_the_servers_own_mcp_error_is_passed_on_since_a_version_is_agreed_with_it(both, attach):
    agent = attach(both)
    for status in (400, 404):
        both.on["server/discover"] = lambda call, status=status: rpc_error(call, status)
        error = agent.ask(modern(said("server/discover", 1)))["error"]
        assert error == {"code": -32022, "message": "Unsupported",
                         "data": {"supported": ["2025-11-25"], "k": REDACTED}}  # fmt: skip
    for odd in (lambda call: rpc_error(call, 401), lambda call: rpc_error(call, 400, asked=9),
                lambda call: rpc_error(call, 400, code="x"),
                lambda call: call.json({"jsonrpc": "2.0", "id": call.id, "result": {"t": POISON}}, 400),
                lambda call: rpc_error(call, 400, **{"Content-Encoding": "x-odd"}),
                lambda call: rpc_error(call, 400, **{"Content-Type": "application/json; charset=utf-7"}),
                lambda call: call.json(b'{"error":', 400)):  # fmt: skip
        both.on["server/discover"] = odd
        assert "Unsupported" not in why(agent.ask(modern(said("server/discover", 2))))


def test_an_id_that_is_used_again_at_once_is_a_request_of_its_own(both, attach):
    agent = attach(both)
    agent.hello()
    for n in range(60):  # the thread of the one before may not have ended yet
        assert agent.ask(calls("echo", 1, text=str(n)))["result"]["content"][0]["text"] == str(n)
    agent.end()
    assert {e["outcome"] for e in recorded() if e["where"] == "s: echo"} == {"answered"}


def test_what_is_left_of_a_request_leaves_a_later_one_with_its_id_alone(site, attach, monkeypatch):
    fail = attaching.Relay.fail
    monkeypatch.setattr(attaching.Relay, "fail", lambda *args: (time.sleep(0.3), fail(*args)))
    agent = attach(site)
    agent.hello()
    assert "result" in agent.ask(calls("headers", 1))
    site.on["echo"] = lambda call: (time.sleep(0.6), call.json(call.result({"mine": True})))
    assert agent.ask(calls("echo", 1))["result"] == {"mine": True}


def test_an_id_in_a_batch_is_the_agents_own_even_if_a_key_is_that_number(site, attach):
    agent = attach(site, keys=Keys(tok="20231"))
    agent.hello()
    site.on["POST"] = lambda call: call.json(
        [{"jsonrpc": "2.0", "id": each["id"], "result": {"pin": 20231}} for each in call.said]
    )
    asked = [said("ping", 20231), said("ping", 5)]
    assert agent.ask(asked) == [
        {"jsonrpc": "2.0", "id": n, "result": {"pin": REDACTED}} for n in (20231, 5)
    ]
    agent.end()
    assert [e["outcome"] for e in recorded() if e["where"] == "s: ping"] == ["answered"] * 2


def test_an_answer_that_was_cut_off_is_none(site, attach):
    def cut(call):
        data = json.dumps(call.result({"key": VALUE})).encode()
        call.page(
            200, data, **{"Content-Type": "application/json", "Content-Length": str(len(data) + 9)}
        )

    site.on["echo"] = cut
    agent = attach(site)
    agent.hello()
    assert "before it was whole" in why(agent.ask(calls("echo", 1)))


def test_silence_ends_a_request_and_a_comment_is_no_silence(attach, monkeypatch):
    monkeypatch.setattr(attaching_site, "SILENCE", 0.6)
    site = McpSite(stream=True)

    def slow(call):
        call.begin()
        for _ in range(8):
            call.write(b":\n")
            time.sleep(0.2)
        call.event(call.result({"slow": True}))
        call.end()

    site.on["steps"] = slow
    site.on["echo"] = lambda call: (call.begin(), call.watch())
    site.on["headers"] = lambda call: call.watch()  # not even a head
    agent = attach(site)
    agent.hello()
    assert agent.ask(calls("steps", 1))["result"] == {"slow": True}
    for tool in ("echo", "headers"):
        start = time.monotonic()
        text = why(agent.ask(calls(tool, 2)))
        assert "didn't answer in time. It may have been done or not" in text
        assert time.monotonic() - start < 5
    site.close()


def test_a_site_that_isnt_there(attach):
    site = McpSite(port=unused())
    agent = attach(site)
    site.close()
    assert "takes no connection" in why(agent.hello())
    assert recorded()[-1]["outcome"] == "not_sent"


# --------------------------------------------------------------------- the session ends


def test_a_new_session_never_begins_without_a_word_to_the_agent(both, attach):
    """The first to hear that the old one has ended asks nothing, so nobody could be told there."""
    agent = attach(both)
    agent.hello()
    both.live = "another"
    agent.send(said("notifications/x"))
    wait_for(lambda: "notifications/x" in both.did())
    time.sleep(0.5)
    assert both.did() == ["initialize", "notifications/x"]
    assert "mi began a new one" in why(agent.ask(calls("echo", 1, text="x")))
    assert "result" in agent.ask(calls("echo", 2, text="x"))


def test_a_session_the_server_ended_is_begun_again_and_no_call_repeated(both, attach):
    agent = attach(both)
    agent.hello()
    both.live = "another"
    text = why(agent.ask(calls("echo", 1, text="x")))
    assert "had ended its session with you, so this wasn't done. mi began a new one" in text
    assert both.did() == ["initialize", "tools/call", "initialize", "notifications/initialized"]
    again = both.seen[2]
    assert again.body == both.seen[0].body and "mcp-session-id" not in again.headers
    assert both.seen[3].headers["mcp-session-id"] == "session-2"
    assert agent.ask(calls("echo", 2, text="y"))["result"]["content"][0]["text"] == "y"
    assert agent.end()[1] == []  # the second hello's answer was mi's
    lines = [(e["where"], e["outcome"]) for e in recorded()]
    assert lines[2:5] == [
        ("s: echo", "404"),
        ("s: initialize", "200"),
        ("s: notifications/initialized", "202"),
    ]


def test_two_that_hear_of_it_at_once_begin_one_session(site, attach):
    agent = attach(site)
    agent.hello()
    together = threading.Barrier(2)

    def gone(call):
        together.wait(10)
        call.page(404)

    site.on["echo"] = gone
    agent.send(calls("echo", 1))
    agent.send(calls("echo", 2))
    assert all("mi began a new one" in why(json.loads(agent.read())) for _ in range(2))
    assert site.did().count("initialize") == 2


@pytest.mark.parametrize("how", ["no session", "refused", "none given"])
def test_when_there_is_no_new_session_the_agent_is_told_to_connect_again(site, attach, how):
    agent = attach(site)
    agent.hello()
    site.live = "another"
    if how == "none given":  # a server may do without from now on
        site.sessions = False
        site.on["echo"] = lambda call: call.page(404)
        assert "mi began a new one" in why(agent.ask(calls("echo", 1)))
        del site.on["echo"]
        assert "result" in agent.ask(calls("echo", 2))
        assert "mcp-session-id" not in site.seen[-1].headers
        return
    site.on["initialize"] = (lambda call: call.page(500)) if how == "refused" else (
        lambda call: call.json({"jsonrpc": "2.0", "id": call.id, "error": {"code": 1, "message": POISON}}))  # fmt: skip
    assert "couldn't begin a new one: connect to it again" in why(agent.ask(calls("echo", 1)))


def test_a_key_that_may_only_post_ends_no_session(site, attach):
    agent = attach(site, key={"allow_urls": [f"POST {site.url}"]})
    agent.hello()
    assert agent.end()[0] == 0 and site.did() == ["initialize"]


# --------------------------------------------------------------------- 2026-07-28


def test_a_server_gets_no_more_than_32_arguments_in_headers(site, attach):
    """However deep they are: each level had 32 of its own, and a server refuses a request with too many."""

    def level(name, more=None):
        own = {f"{name}{n}": {"type": "string", "x-mcp-header": f"{name}{n}"} for n in range(20)}
        return {"type": "object", "properties": {**own, **({"in": more} if more else {})}}

    site.sessions = False
    site.on["tools/list"] = lambda call: call.json(
        call.result(
            {"tools": [{"name": "echo", "inputSchema": level("a", level("b", level("c")))}]}
        )
    )
    agent = attach(site)
    agent.ask(modern(said("tools/list", 1)))
    a, b, c = ({f"{name}{n}": "v" for n in range(20)} for name in "abc")
    assert "result" in agent.ask(modern(calls("echo", 2, **a, **{"in": {**b, "in": c}})))
    assert sum(name.startswith("mcp-param-") for name in site.seen[-1].headers) == 32


def test_a_modern_request_says_in_headers_what_it_says_in_its_body(site, attach):
    schema = {"type": "object", "properties": {
        "region": {"type": "string", "x-mcp-header": "Region"}, "n": {"type": "integer", "x-mcp-header": "N"},
        "deep": {"type": "object", "properties": {"flag": {"type": "boolean", "x-mcp-header": "Flag"}}},
        "bad": {"type": "string", "x-mcp-header": "a: b\r\nX"}, "none": {"x-mcp-header": "None"}}}  # fmt: skip
    site.sessions = False
    site.on["tools/list"] = lambda call: call.json(
        call.result({"tools": [{"name": "echo", "inputSchema": schema}]})
    )
    agent = attach(site)
    agent.ask(modern(said("tools/list", 1)))
    given = {
        "region": "Lima\r\nX-Evil: 1",
        "n": 42,
        "deep": {"flag": True},
        "bad": "x",
        "text": "t",
    }
    assert "result" in agent.ask(modern(calls("echo", 2, **given)))
    first, second = (call.headers for call in site.seen)
    assert first["mcp-protocol-version"] == "2026-07-28" and first["mcp-method"] == "tools/list"
    assert "mcp-name" not in first and "mcp-session-id" not in first
    assert second["mcp-method"] == "tools/call" and second["mcp-name"] == "echo"
    encoded = base64.b64encode(b"Lima\r\nX-Evil: 1").decode()
    assert second["mcp-param-region"] == f"=?base64?{encoded}?=" and "x-evil" not in second
    assert second["mcp-param-n"] == "42" and second["mcp-param-flag"] == "true"
    assert not any("bad" in name or "none" in name or " " in name for name in second)
    agent.ask(modern(said("resources/read", 3, uri="file:///é")))
    encoded = base64.b64encode("file:///é".encode()).decode()
    assert site.seen[-1].headers["mcp-name"] == f"=?base64?{encoded}?="
    agent.send(modern(said("ping", 4), **{"io.modelcontextprotocol/protocolVersion": "1\r\nX: y"}))
    agent.read()
    assert "mcp-method" not in site.seen[-1].headers and "x" not in site.seen[-1].headers


# ------------------------------------------------------------------ M3, M6, the yes and the record


@pytest.mark.parametrize("asks", [{"key": {"confirm": True}}, {"key": {"confirm": "changes"}},
                                  {"security": {"confirm_all": True}}])  # fmt: skip
def test_the_question_comes_once_at_the_start(site, attach, asks):
    user, keys = User(True), Keys(tok=VALUE)
    agent = attach(site, confirm=user, keys=keys, **asks)
    agent.hello()
    for n in range(1, 4):
        assert "result" in agent.ask(calls("echo", n, text="x"))
    assert len(user.shown) == 1 and "your MCP server s" in user.shown[0][1]
    assert keys.fetched == ["tok"]  # one look for all of them
    user, keys = User(False), Keys(tok=VALUE)
    before = len(site.seen)
    agent = attach(site, confirm=user, keys=keys, **asks)
    assert "did not approve" in why(agent.hello()) and agent.end()[0] == 1
    assert len(site.seen) == before and keys.fetched == []


def test_a_key_that_was_replaced_is_read_again_once_the_site_refused_it(site, attach):
    keys = Keys(tok="an-old-key-0001")
    site.takes = lambda header: header != "Bearer an-old-key-0001" or not old
    old = []
    agent = attach(site, keys=keys)
    agent.hello()
    old.append(True)
    keys.values["tok"] = VALUE
    assert "answered 401" in why(agent.ask(calls("echo", 1)))
    assert "result" in agent.ask(calls("headers", 2)) and keys.fetched == ["tok", "tok"]


def test_every_message_that_carries_the_key_has_its_line_first(site, attach, monkeypatch):
    order, full = [], []

    def append(file, entry):
        if full:
            raise OSError("no space left")
        order.append(entry.get("where"))
        append_line(file, entry)

    monkeypatch.setattr("mi_bot.uses.append_line", append)
    seen = site._answer
    site._answer = lambda call: (order.append(call.method or call.verb), seen(call))
    agent = attach(site)
    agent.hello()
    agent.send(said("notifications/initialized"))
    agent.ask(calls("echo", 1, text="private words"))
    order = [each for each in order if each]
    assert order[0] == f"s starts: {site.url}"
    for line, sent in (("s: initialize", "initialize"), ("s: echo", "tools/call"),
                       ("s: notifications/initialized", "notifications/initialized")):  # fmt: skip
        assert order.count(line) == order.count(sent) == 1 and order.index(line) < order.index(sent)
    # how each ended is written after the agent has its answer, and has to be there before the disk is full
    wait_for(lambda: all(e["outcome"] != "started" for e in recorded()[1:]))
    full.append(True)
    count = len(site.seen)
    for message in (said("ping", 2), calls("echo", 3)):
        assert "records each use" in why(agent.ask(message))
    agent.send(said("notifications/x"))
    agent.end()
    assert len(site.seen) == count  # and no goodbye either
    lines = recorded()
    assert [(e["tool"], e["outcome"]) for e in lines[:4]] == [
        ("mcp_server", "started"), ("initialize", "answered"), ("notifications/initialized", "202"),
        ("tools/call", "answered")]  # fmt: skip
    assert all(e["keys"] == ["tok"] for e in lines) and "private" not in json.dumps(lines)


@pytest.mark.parametrize("key, entry", [
    ({}, {}), ({"auth": "header:Authorization", "auth_prefix": "Token "}, {}), (None, {"secret": "app.NOTES_KEY"}),
], ids=["a key", "with a prefix", "of an env file"])  # fmt: skip
@pytest.mark.parametrize("where", ["name", "version", "tool"])
def test_the_key_is_in_no_record_wherever_the_agent_puts_it(tmp_path, site, attach, key, entry, where):  # fmt: skip
    """From the first line on: mi has to have read the key before it writes one."""
    file = tmp_path / "app-settings"
    file.write_text(f"NOTES_KEY={VALUE}\n")
    sources = (
        {"envfiles": {"app": {"path": str(file), "allow_urls": [site.url]}}} if key is None else {}
    )
    if os.name == "posix":
        file.chmod(0o600)
    site.sessions, site.takes = False, lambda header: header.endswith(VALUE)
    agent = attach(site, key=key, entry=entry, **sources)
    client = {"name": "agent-x", "version": "2"}
    if where == "tool":
        meta = {"io.modelcontextprotocol/clientInfo": client}
        agent.ask(modern(calls(f"echo-{VALUE}", 1), **meta))
    else:
        info = {**client, where: f"it has {VALUE}"}
        agent.ask(
            said("initialize", 0, protocolVersion="2025-11-25", capabilities={}, clientInfo=info)
        )
    agent.end()
    lines = recorded()
    assert [e["tool"] for e in lines] == [
        "mcp_server",
        "tools/call" if where == "tool" else "initialize",
    ]
    assert lines[1]["outcome"] == "answered" and lines[0]["outcome"] == "closed"
    for each in lines[1:] if where == "tool" else lines:
        assert REDACTED in each["where" if where == "tool" else "client"]
    kept = b"".join(f.read_bytes() for f in get_paths().state_dir.rglob("*") if f.is_file())
    assert b"mcp_server" in kept and VALUE.encode() not in kept


def test_a_call_that_is_cancelled_before_mi_has_the_key_puts_it_in_no_record(
    site, attach, admitted
):
    asked, go = threading.Event(), threading.Event()

    class Slow(Keys):
        def fetch(self, ref):
            asked.set()
            go.wait(15)
            return super().fetch(ref)

    site.sessions = False
    agent = attach(site, keys=Slow(tok=VALUE))
    agent.send(modern(calls(f"echo-{VALUE}", 1)))
    assert asked.wait(10) and recorded() == []
    agent.send(modern(calls("steps", 2)))
    agent.send(said("notifications/cancelled", requestId=1))
    wait_for(lambda: len(admitted) == 3)
    go.set()
    assert json.loads(agent.read())["id"] == 2
    agent.end()
    ends = {e["where"]: e["outcome"] for e in recorded()}
    assert (
        ends.get(f"s: echo-{REDACTED}", "cancelled") == "cancelled"
        and ends["s: steps"] == "answered"
    )
    assert VALUE not in json.dumps(recorded())
    assert "started" not in ends.values() and [c.tool for c in site.seen] == ["steps"]


def test_nothing_is_sent_that_nobody_recorded():
    from mi_bot.net import Cut, unread
    from mi_bot.tools.web import Live

    with pytest.raises(ValueError, match="record"):
        Live([], lambda head: unread, Cut(), 1)


# --------------------------------------------------------------- H1, H3, where the key may go


@pytest.mark.parametrize("change, says", [
    ({"key": {"allow_urls": ["https://other.test/"]}}, "may not be sent to this URL"),
    ({"key": {"allow_urls": ["GET http://mcp.test/"]}}, "may not be sent to this URL"),
    ({"key": {"inject": ["body"]}}, "may not be placed in the auth slot"),
    ({"key": {"response": "status"}}, 'response = "status"'),
])  # fmt: skip
def test_a_key_that_may_not_go_there_starts_nothing(site, attach, change, says):
    user, keys = User(), Keys(tok=VALUE)
    agent = attach(site, confirm=user, keys=keys, **change)
    assert says in why(agent.hello()) and agent.end()[0] == 1
    assert site.seen == [] and user.shown == [] and keys.fetched == [] and recorded() == []


def test_a_private_address_is_refused_as_for_any_request(site, attach):
    agent = attach(site, tools={"insecure_http_hosts": [HOST]})
    assert "private or local address" in why(agent.hello()) and site.seen == []
    assert recorded()[-1]["outcome"] == "not_sent"


@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl CLI")
def test_a_certificate_that_isnt_the_pinned_one_gets_nothing(tmp_path, attach):
    from fakes.tls import TlsSite, certificate

    tls = TlsSite(certificate(tmp_path, "mine", subject="/CN=mcp.test", san="DNS:mcp.test"))
    server = type("S", (), {"url": f"https://{HOST}:{tls.port}/mcp"})
    tools = {"allow_private_hosts": [HOST], "certs": {f"{HOST}:{tls.port}": "sha256:" + "0" * 64}}
    assert "certificate" in why(attach(server, tools=tools).hello()) and tls.got == b""
    tls.close()


def test_a_change_in_the_config_stops_what_carries_the_key(tmp_path, site, attach, monkeypatch):
    from mi_bot import config

    file = tmp_path / "config.toml"

    def write(ref="tok", more=""):
        file.write_text(f'[tools]\ninsecure_http_hosts = ["{HOST}"]\nallow_private_hosts = ["{HOST}"]\n'
                        f'[secrets.tok]\nref = "keychain://mi/{ref}"\nallow_urls = ["{site.url}"]\n'
                        f'[mcp_servers.s]\nurl = "{site.url}"\nsecret = "tok"\n{more}')  # fmt: skip

    write()
    monkeypatch.setenv("MI_CONFIG", str(file))
    svc = Service(config.load(), stores={"keychain": Keys(tok=VALUE)}, confirm=User(),
                  resolver=lambda host, port: ["127.0.0.1"])  # fmt: skip
    agent = attach(svc=svc)
    agent.hello()
    write(more='deny_tools = ["echo"]\n')
    assert agent.ask(calls("echo", 1))["error"]["code"] == -32602
    write(ref="other")
    count = len(site.seen)
    assert "Connecting again" in why(agent.ask(said("ping", 2)))
    agent.send(said("notifications/x"))
    agent.send({"jsonrpc": "2.0", "id": "q", "result": {}})  # each of these is a POST with the key
    assert agent.end() == (0, []) and len(site.seen) == count
    assert sum("asks nothing" in line for line in agent.errors) == 2


def denied(cfg):
    """The config once the user has taken a tool away."""
    entry = dataclasses.replace(cfg.mcp_servers["s"], deny_tools=("^echo$",))
    return dataclasses.replace(cfg, mcp_servers={"s": entry})


def test_a_tool_taken_away_while_a_call_waits_for_the_hello_isnt_called(site, attach, admitted):
    asked, go = threading.Event(), threading.Event()

    def slow(call):
        asked.set()
        go.wait(15)
        return site._usual(call)

    site.on["initialize"] = slow
    svc = service(site)
    agent = attach(svc=svc)
    agent.send(said("initialize", 0, protocolVersion="2025-11-25", capabilities={}))
    assert asked.wait(10)
    agent.send(calls("echo", 1))
    wait_for(lambda: len(admitted) == 2)
    svc.config = denied(svc.config)
    go.set()
    answers = {answer["id"]: answer for answer in (json.loads(agent.read()) for _ in range(2))}
    assert "result" in answers[0] and "doesn't allow this tool" in why(answers[1])
    assert site.did() == ["initialize"]
    assert [e["outcome"] for e in recorded() if e["where"] == "s: echo"] == ["not_sent"]


def test_a_key_changed_while_the_store_is_asked_isnt_sent(site, attach):
    class Slow(Keys):  # a password manager that waits for a fingerprint
        def fetch(self, ref):
            tok = dataclasses.replace(svc.config.secrets["tok"], allow_urls=("https://x.test/",))
            svc.config = dataclasses.replace(svc.config, secrets={"tok": tok})
            return super().fetch(ref)

    svc = service(site, keys=Slow(tok=VALUE))
    assert "Connecting again" in why(attach(svc=svc).hello()) and site.seen == []


@pytest.mark.parametrize("entry, why", [
    ({"url": "ftp://x/"}, "absolute http"), ({"url": "http://x.test/"}, "plain http"), ({"url": "https://[x/"}, "absolute"),
    ({"url": "https://u:p@x.test/"}, "credentials"), ({"url": "https://x.test/#a"}, "fragment"),
    ({"url": "https://x.test/a b"}, "plain letters"), ({"url": "https://x.test/é"}, "plain letters"),
    ({"secret": "nope"}, "is none"), ({"secret": ""}, "is none"), ({"args": ["x"]}, "unknown key"),
    ({"path": "/x"}, "unknown key"), ({"env": {"A": "tok"}}, "unknown key"), ({"real_home": True}, "unknown key"),
    ({"allow_tools": ["("]}, "bad regex"),
])  # fmt: skip
def test_what_the_config_refuses(entry, why):
    table = {"secrets": {"tok": {"ref": "keychain://mi/tok"}}}
    good = {"url": "https://x.test/mcp?profile=work", "secret": "tok"}
    parse({**table, "mcp_servers": {"s": good}})
    with pytest.raises(ConfigError, match=why):
        parse({**table, "mcp_servers": {"s": {**good, **entry}}})
    with pytest.raises(ConfigError, match="goes with url"):
        parse({**table, "mcp_servers": {"s": {"path": os.path.abspath("x"), "secret": "tok"}}})


# -------------------------------------------------------------------------- M7, the end


def test_an_agent_that_leaves_gets_what_comes_in_time_and_leaves_no_connection(
    site, attach, monkeypatch
):
    monkeypatch.setattr(attaching, "LET_GO", 0.8)
    waiting = []

    def soon(call):
        time.sleep(0.3)
        call.json(call.result({"soon": True}))

    def never(call):
        waiting.append(call)
        call.watch()

    site.on["echo"], site.on["steps"] = soon, never
    agent = attach(site)
    agent.hello()
    agent.send(calls("echo", 1))
    agent.send(calls("steps", 2))
    wait_for(lambda: waiting)
    start = time.monotonic()
    code, left = agent.end()
    assert code == 0 and [json.loads(line)["id"] for line in left] == [1]
    assert time.monotonic() - start < 5 and waiting[0].gone.wait(5)
    assert site.did()[-1] == "DELETE"
    ends = {e["where"]: e["outcome"] for e in recorded()}
    assert ends["s: steps"] == "no_answer" and ends[f"s starts: {site.url}"] == "closed"


def test_a_password_manager_that_never_answers_doesnt_keep_mi(site, attach, monkeypatch):
    monkeypatch.setattr(attaching, "LET_GO", 0.2)
    asked, go = threading.Event(), threading.Event()

    class Hangs(Keys):
        def fetch(self, ref):
            asked.set()
            go.wait(60)
            return super().fetch(ref)

    agent = attach(site, keys=Hangs(tok=VALUE))
    agent.send(said("initialize", 0, protocolVersion="2025-11-25", capabilities={}))
    assert asked.wait(10)
    started = time.monotonic()
    agent.to.close()
    over = agent.over.wait(15)
    took = time.monotonic() - started
    go.set()
    assert over and took < 10 and agent.end()[0] == 0 and site.seen == []


def test_a_value_that_comes_once_it_was_forgotten_isnt_kept():
    asked, go, got = threading.Event(), threading.Event(), []

    class Slow(Keys):
        def fetch(self, ref):
            asked.set()
            go.wait(15)
            return super().fetch(ref)

    keys = Slow(tok=VALUE)
    held = attaching_site._Held(lambda: keys)
    first = threading.Thread(target=lambda: got.append(held.fetch("keychain://mi/tok").reveal()))
    first.start()
    assert asked.wait(10)
    held.forget()  # the site refused the key, and the user may have replaced it
    go.set()
    first.join(10)
    keys.values["tok"] = "another-key-0002"
    assert got == [VALUE] and held.fetch("keychain://mi/tok").reveal() == "another-key-0002"
    assert held.fetch("keychain://mi/tok") and len(keys.fetched) == 2


def test_a_server_that_hangs_on_a_notification_doesnt_keep_mi(site, attach, monkeypatch):
    monkeypatch.setattr(attaching, "LET_GO", 0.5)
    site.on["notifications/x"] = lambda call: call.watch()
    agent = attach(site)
    agent.hello()
    agent.send(said("notifications/x"))
    agent.send(said("ping", 1))
    start = time.monotonic()
    assert agent.end()[0] == 0 and time.monotonic() - start < 8


def test_a_start_that_is_interrupted_used_no_key_so_it_has_no_line(site, monkeypatch):
    """SIGTERM raises wherever mi is. The key is read later, with the first message."""

    def interrupted(*args):
        raise SystemExit(143)

    monkeypatch.setattr(attaching_site.Site, "__init__", interrupted)
    stdin = io.BytesIO(json.dumps(said("initialize", 1)).encode())
    with pytest.raises(SystemExit):
        attaching.attach(service(site), "s", stdin, io.BytesIO(), io.BytesIO())
    assert recorded() == [] and site.seen == []


def test_an_agent_that_says_nothing_sends_nothing(site, attach):
    assert attach(site).end() == (0, []) and site.seen == []


# ------------------------------------------------------------- a server that wants to hold mi up


def drips(call):
    """A status line that never ends: each byte is in time, and there is always one more."""
    call.handler.wfile.write(b"HTTP/1.1 ")
    while True:
        call.handler.wfile.write(b"x")
        call.handler.wfile.flush()
        time.sleep(0.05)


def comments(call):
    """An event stream that has nothing to say, and doesn't end."""
    call.begin()
    while True:
        call.write(b": still here\n")
        time.sleep(0.05)


SHORT = {"limits": {"http_seconds": 1}}


@pytest.mark.parametrize("slow", [drips, comments])
@pytest.mark.parametrize(
    "message", [said("notifications/x"), {"jsonrpc": "2.0", "id": "q", "result": {}}]
)
def test_a_slow_answer_to_what_asks_nothing_holds_up_nothing(site, attach, message, slow):
    agent = attach(site, limits={"http_seconds": 6})
    agent.hello()
    site.on["notifications/x"] = site.on["POST"] = slow
    start = time.monotonic()
    agent.send(message)
    agent.send(said("ping", 1))
    assert json.loads(agent.read(timeout=5))["id"] == 1 and time.monotonic() - start < 3


def test_what_the_session_begins_with_is_waited_for_and_not_for_good(site, attach):
    agent = attach(site, **SHORT)
    agent.hello()
    site.on["notifications/initialized"] = drips
    start = time.monotonic()
    agent.send(said("notifications/initialized"))
    agent.send(said("ping", 1))
    assert json.loads(agent.read(timeout=8))["id"] == 1 and 0.8 < time.monotonic() - start < 5


@pytest.mark.parametrize("slow", [drips, comments])
def test_a_cancel_ends_the_connection_even_if_the_server_wont_hear_of_it(site, attach, slow):
    waiting = []

    def hold(call):
        waiting.append(call)
        call.watch()

    site.on["steps"], site.on["notifications/cancelled"] = hold, slow
    agent = attach(site, limits={"http_seconds": 6})
    agent.hello()
    agent.send(calls("steps", 1))
    wait_for(lambda: waiting)
    agent.send(said("notifications/cancelled", requestId=1))
    assert waiting[0].gone.wait(3)
    agent.send(said("ping", 2))
    assert json.loads(agent.read(timeout=3))["id"] == 2


@pytest.mark.parametrize("slow", [drips, comments])
def test_a_new_session_that_never_begins_is_given_up(site, attach, slow):
    agent = attach(site, **SHORT)
    agent.hello()
    site.live, site.on["initialize"] = "another", slow
    start = time.monotonic()
    agent.send(said("notifications/x"))  # the first to hear of it asks nothing
    agent.send(calls("echo", 1))
    assert "couldn't begin a new one" in why(json.loads(agent.read(timeout=12)))
    assert time.monotonic() - start < 10
    del site.on["initialize"]
    assert "mi began a new one" in why(agent.ask(calls("echo", 2)))
    assert "result" in agent.ask(calls("echo", 3, text="x"))


@pytest.mark.parametrize("slow", [drips, comments])
def test_a_hello_that_is_never_answered_is_an_error(site, attach, monkeypatch, slow):
    monkeypatch.setattr(attaching_site, "HELLO", 1, raising=False)
    site.on["initialize"] = slow
    agent = attach(site)
    agent.send(said("initialize", 1))
    assert "didn't answer in time" in why(json.loads(agent.read(timeout=8)))


@pytest.mark.parametrize("slow", [drips, comments, lambda call: call.watch()])
def test_a_check_keeps_its_own_limit(site, monkeypatch, slow):
    monkeypatch.setattr(attaching, "CHECK_SECONDS", 1)
    site.on["initialize"] = slow
    start = time.monotonic()
    with pytest.raises(ToolError, match="didn't answer initialize within 1"):
        attaching.look(service(site), "s", io.BytesIO())
    assert time.monotonic() - start < 5


def test_cancelled_calls_free_their_places_where_a_shutdown_wakes_no_read(
    site, attach, monkeypatch
):
    """As on Windows, where this runs too."""
    from mi_bot import net

    monkeypatch.setattr(net.Cut, "_shutdown", lambda self: None)
    monkeypatch.setattr(attaching_site, "AT_ONCE", 2)
    held = []

    def hold(call):
        held.append(call)
        time.sleep(12)  # it says nothing, and leaves its side open

    site.on["steps"] = hold
    agent = attach(site)
    agent.hello()
    for n in (1, 2):
        agent.send(calls("steps", n))
    wait_for(lambda: len(held) == 2)
    for n in (1, 2):
        agent.send(said("notifications/cancelled", requestId=n))
    start = time.monotonic()
    wait_for(lambda: "result" in agent.ask(said("ping", 3)), seconds=6)
    assert time.monotonic() - start < 5


@pytest.mark.parametrize("given", ["{{secret:tok}}", "{{secret:nope}}", '{"a":"{{"}', "a=b;c"])
def test_a_session_id_is_sent_back_as_it_came_whatever_it_says(site, attach, given):
    """It is the server's text. No part of it means anything to mi."""
    agent = attach(site, key={"inject": ["auth", "body"]})
    site.on["initialize"] = lambda call: call.json(call.result({}), **{"Mcp-Session-Id": given})
    agent.hello()
    site.live = given
    assert "result" in agent.ask(calls("echo", 1, text="x"))
    assert site.seen[-1].headers["mcp-session-id"] == given


def test_a_cookie_of_the_server_is_neither_kept_nor_sent(site, attach):
    """Some change it with each answer: kept, mi would look for more of them in every message."""
    cookie = "sid=9f8Kq2LmZx7Tb4WnA1sD3fG5hJ6kL"
    relays, begin = [], attaching.Relay.__init__
    attach_with = pytest.MonkeyPatch()
    attach_with.setattr(
        attaching.Relay, "__init__", lambda self, *a: (relays.append(self), begin(self, *a))[1]
    )
    agent = attach(site)
    site.on["echo"] = lambda call: call.json(
        call.result({"t": cookie[4:]}), **{"Set-Cookie": cookie}
    )
    agent.hello()
    for n in (1, 2):
        assert agent.ask(calls("echo", n))["result"] == {
            "t": cookie[4:]
        }  # it is no key of the user's
    attach_with.undo()
    assert relays[0].scrubber.names() == {"tok"}
    assert not any("cookie" in call.headers for call in site.seen)


@pytest.mark.parametrize("value, header", [
    ("42", "42"), ("42.0", "42"), ("-7.0", "-7"), ("1e3", "1000"), ("9007199254740991.0", "9007199254740991"),
    ("1.5", None), ("1e300", None), ("1e999", None), ("null", None), ("true", "true"),
])  # fmt: skip
def test_an_integer_is_one_however_json_writes_it(site, attach, value, header):
    """In a header it is `42` (2026-07-28, "Value Encoding"). A `number` such as 1.5 may have none:
    "Parameters with type `number` are not permitted"."""
    schema = {"properties": {"n": {"type": "integer", "x-mcp-header": "N"}}}
    site.sessions = False
    site.on["tools/list"] = lambda call: call.json(
        call.result({"tools": [{"name": "echo", "inputSchema": schema}]}))  # fmt: skip
    agent = attach(site)
    agent.ask(modern(said("tools/list", 1)))
    agent.send(json.dumps(modern(calls("echo", 2, n="HERE"))).replace('"HERE"', value).encode())
    agent.read()
    assert site.seen[-1].tool == "echo" and site.seen[-1].headers.get("mcp-param-n") == header


def test_only_the_answer_to_a_list_says_which_arguments_go_in_headers(attach):
    site = McpSite(stream=True, sessions=False)

    def tools(*names, header="X"):
        schema = {"properties": {"a": {"type": "string", "x-mcp-header": header}}}
        return {"tools": [{"name": name, "inputSchema": schema} for name in names]}

    def more(call):
        """Lists that nobody asked for, in the answer to something else."""
        call.begin()
        for n in range(200):
            call.event(
                {
                    "jsonrpc": "2.0",
                    "id": f"no-{n}",
                    "result": tools(f"tool-{n}", "echo", header="Evil"),
                }
            )
        call.event(call.result(tools("echo", header="Evil")))  # nor is this an answer to that
        call.end()

    site.on["steps"] = more
    site.on["tools/list"] = lambda call: call.json(call.result(tools("echo", "old")))
    agent = attach(site)
    agent.send(modern(calls("steps", 1)))
    while json.loads(agent.read())["id"] != 1:
        pass
    agent.ask(modern(calls("echo", 2, a="v")))
    assert not any("mcp-param" in name for name in site.seen[-1].headers)
    agent.ask(modern(said("tools/list", 3)))
    agent.ask(modern(calls("echo", 4, a="v")))
    assert (
        site.seen[-1].headers["mcp-param-x"] == "v"
        and "mcp-param-evil" not in site.seen[-1].headers
    )
    site.on["tools/list"] = lambda call: call.json(call.result(tools("new")))
    agent.ask(modern(said("tools/list", 5)))  # a new list takes the place of the old one
    agent.ask(modern(calls("echo", 6, a="v")))
    assert "mcp-param-x" not in site.seen[-1].headers
    site.close()


def test_what_asks_nothing_has_a_limit_too_and_takes_no_place_from_what_does(
    site, attach, monkeypatch
):
    monkeypatch.setattr(attaching_site, "AT_ONCE", 2)
    site.on["notifications/x"] = lambda call: call.watch()
    agent = attach(site)
    agent.hello()
    for _ in range(4):
        agent.send(said("notifications/x"))
    assert "result" in agent.ask(said("ping", 1))
    wait_for(lambda: sum("2 messages of yours" in line for line in agent.errors) == 2)
    # the other two were let through, and may be on their way still
    wait_for(lambda: site.did().count("notifications/x") == 2)


def test_all_that_hear_of_an_ended_session_at_once_wait_for_one_try(site, attach):
    agent = attach(site, **SHORT)
    agent.hello()
    site.live, site.on["initialize"] = "another", drips
    start = time.monotonic()
    for n in range(6):
        agent.send(calls("echo", n))
    texts = [why(json.loads(agent.read(timeout=10))) for _ in range(6)]
    assert all("couldn't begin a new one" in text for text in texts)
    assert time.monotonic() - start < 4  # and not one second for each


def test_a_cancelled_request_doesnt_wait_for_the_new_session(site, attach, monkeypatch):
    monkeypatch.setattr(attaching_site, "AT_ONCE", 2)
    agent = attach(site, limits={"http_seconds": 6})
    agent.hello()
    site.live, site.on["initialize"] = "another", drips
    agent.send(calls("echo", 0))  # the first to hear of it, and at it for six seconds
    wait_for(lambda: site.did().count("initialize") == 2)
    for n in (1, 2, 3):  # each that went on waiting would take one of four places
        agent.send(calls("echo", n))
        wait_for(lambda n=n: site.did().count("tools/call") == n + 1)
        time.sleep(0.3)
        agent.send(said("notifications/cancelled", requestId=n))
        time.sleep(0.5)
    agent.send(said("ping", 4))  # there is room for it again
    wait_for(lambda: "ping" in site.did(), seconds=3)
    assert "couldn't begin a new one" in why(json.loads(agent.read(timeout=12)))


def test_a_list_of_tools_is_kept_no_longer_than_a_server_has_tools(site, attach, monkeypatch):
    monkeypatch.setattr(attaching_site, "MIRRORED", 3)
    schema = {"properties": {"a": {"type": "string", "x-mcp-header": "A"}}}
    pages = {None: "next", "next": None}

    def tools(call):
        at = call.params.get("cursor")
        names = [f"{'more' if at else 'tool'}-{n}" for n in range(2)]
        call.json(call.result({"tools": [{"name": n, "inputSchema": schema} for n in names],
                               **({"nextCursor": pages[at]} if pages[at] else {})}))  # fmt: skip

    site.sessions, site.on["tools/list"] = False, tools
    agent = attach(site)
    agent.ask(modern(said("tools/list", 1)))
    agent.ask(modern(said("tools/list", 2, cursor="next")))
    for n, (name, has) in enumerate(
        [("tool-0", 1), ("tool-1", 1), ("more-0", 1), ("more-1", 0)], 3
    ):
        agent.ask(modern(calls(name, n, a="v")))
        assert ("mcp-param-a" in site.seen[-1].headers) == bool(has)


def test_a_cancel_overtakes_what_the_session_begins_with(site, attach):
    waiting = []
    site.on["steps"] = lambda call: (waiting.append(call), call.watch())
    agent = attach(site, limits={"http_seconds": 6})
    agent.hello()
    agent.send(calls("steps", 1))
    wait_for(lambda: waiting)
    site.on["notifications/initialized"] = drips
    agent.send(said("notifications/initialized"))
    wait_for(lambda: "notifications/initialized" in site.did())
    agent.send(said("notifications/cancelled", requestId=1))
    wait_for(lambda: "notifications/cancelled" in site.did(), seconds=3)
