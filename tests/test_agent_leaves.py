"""The agent goes away while mi does something for it: its question goes too, and no yes counts any more."""

import http.client
import io
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time

import pytest
from test_attach import VALUE as ATTACHED
from test_attach import Agent, recorded, said, seen, server
from test_attach import service as attaching_service
from test_call_api import call, key

from fakes.screen import alive, ends
from fakes.site import Site, service
from mi_bot import confirm, net
from mi_bot.mcp import stdio
from mi_bot.mcp.http import make_server
from mi_bot.mcp.protocol import Dispatcher, Session
from mi_bot.paths import get_paths

posix = pytest.mark.skipif(
    os.name != "posix", reason="a stand-in for the dialog's program, as a script"
)
TOKEN = "t0ken-" + "x" * 30


@pytest.fixture
def web():
    site = Site()
    yield site
    site.close()


def asked(method, url, number=1):
    arguments = {"method": method, "url": url, "secret": "tok"}
    return {"jsonrpc": "2.0", "id": number, "method": "tools/call",
            "params": {"name": "call_api", "arguments": arguments}}  # fmt: skip


class Pipe:
    """An agent of `mi mcp`, and mi in a thread."""

    def __init__(self, svc):
        reads, writes = os.pipe()
        self.to, self.out = os.fdopen(writes, "wb", buffering=0), io.BytesIO()
        self.thread = threading.Thread(
            target=stdio.serve, args=(svc, os.fdopen(reads, "rb"), self.out), daemon=True
        )
        self.thread.start()

    def send(self, message):
        self.to.write(json.dumps(message).encode() + b"\n")

    def leave(self):
        """How long mi went on."""
        began = time.monotonic()
        self.to.close()
        self.thread.join(30)
        assert not self.thread.is_alive()
        return time.monotonic() - began

    def heard(self):
        return [
            json.loads(line)["result"]["structuredContent"]
            for line in self.out.getvalue().splitlines()
        ]


@posix
def test_an_open_question_goes_when_the_agent_closes_mis_input(web, screen, monkeypatch):
    monkeypatch.setattr(stdio, "LET_GO", 60)  # at once, and not with what needs no question
    svc = service(tok=key(web, confirm="changes"), confirm=confirm.os_confirm)
    agent = Pipe(svc)
    agent.send(asked("POST", f"{web.base}/deploy"))
    pid, _ = screen.wait(1)
    agent.leave()
    assert not alive(pid) and web.seen == [] and recorded() == []
    assert agent.heard()[0]["status"] != "ok"


def test_a_yes_that_comes_all_the_same_sends_nothing(web, monkeypatch):
    opened, left = threading.Event(), threading.Event()

    def person(*question):
        opened.set()
        assert left.wait(20)
        return True

    monkeypatch.setattr(stdio, "LET_GO", 60)
    agent = Pipe(service(tok=key(web, confirm="changes"), confirm=person))
    agent.send(asked("POST", f"{web.base}/deploy"))
    assert opened.wait(20)
    threading.Timer(0.5, left.set).start()
    agent.leave()
    assert web.seen == [] and agent.heard()[0]["data"]["error"] == "cancelled"
    assert "nothing was sent" in agent.heard()[0]["summary"]


def test_what_needs_no_question_still_has_a_moment(web):
    """Who pipes its requests in closes mi's input right behind them, and then reads the answers."""
    web.pages["/me"] = lambda _: time.sleep(0.5) or (200, {}, {"ok": 1})
    agent = Pipe(service(tok=key(web)))
    agent.send(asked("GET", f"{web.base}/me"))
    agent.leave()
    assert agent.heard()[0]["status"] == "ok"


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_a_site_that_never_ends_its_answer_doesnt_keep_mi(web, monkeypatch, method):
    """It went on for three minutes."""
    there, over = threading.Event(), threading.Event()
    web.pages["/slow"] = lambda _: (there.set(), over.wait(40), (200, {}, {}))[2]
    monkeypatch.setattr(stdio, "LET_GO", 0.3)
    agent = Pipe(service(tok=key(web, f"{method} {{}}/")))
    agent.send(asked(method, f"{web.base}/slow"))
    assert there.wait(20)
    try:
        assert agent.leave() < 10
    finally:
        over.set()
    (answer,), (use,) = agent.heard(), recorded()
    assert use["outcome"] == "no_answer" and "nothing was sent" not in answer["summary"]
    assert answer["data"]["error"] == ("cancelled" if method == "GET" else "outcome_unknown")


def test_two_calls_with_one_id_end_both(web, monkeypatch):
    """An agent may write the same id twice, and the later one had the place of the first."""
    over, arrived = threading.Event(), threading.Semaphore(0)
    web.pages["/slow"] = lambda _: (arrived.release(), over.wait(40), (200, {}, {}))[2]
    monkeypatch.setattr(stdio, "LET_GO", 0.3)
    agent = Pipe(service(tok=key(web)))
    for _ in range(2):
        agent.send(asked("GET", f"{web.base}/slow", 1))
    assert arrived.acquire(timeout=20) and arrived.acquire(timeout=20)
    try:
        assert agent.leave() < 10
    finally:
        over.set()
    assert [answer["data"]["error"] for answer in agent.heard()] == ["cancelled"] * 2


def test_a_check_of_a_key_ends_as_well(web, monkeypatch):
    there, over = threading.Event(), threading.Event()
    web.pages["/me"] = lambda _: (there.set(), over.wait(40), (200, {}, {}))[2]
    monkeypatch.setattr(stdio, "LET_GO", 0.3)
    agent = Pipe(service(tok=key(web)))
    agent.send({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "check_secret", "arguments": {"name": "tok", "url": f"{web.base}/me"}}})  # fmt: skip
    assert there.wait(20)
    try:
        assert agent.leave() < 10
    finally:
        over.set()
    assert agent.heard()[0]["data"] == {"error": "cancelled"}


def test_a_call_that_begins_as_the_agent_goes_is_over_too(web):
    session = Session()
    session.cancel_all()
    result = call(service(tok=key(web)), url=f"{web.base}/x", session=session)
    assert result["data"]["error"] == "cancelled" and web.seen == []


@posix
def test_a_question_for_a_key_goes_too_but_not_with_a_cancel(screen, tmp_path, monkeypatch):
    """An agent that gives up after a minute mustn't take it from a user who is typing."""
    from mi_bot import config, keyring
    from mi_bot.service import Service

    monkeypatch.setattr(keyring, "lock_dir", lambda: tmp_path / "locks")
    agent = Pipe(Service(config.load()))
    agent.send({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "request_secret",
                "arguments": {"name": "k", "reason": "x", "urls": ["https://a.example/"], "keep": "session"}}})  # fmt: skip
    pid, _ = screen.wait(1)
    agent.send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}})
    time.sleep(0.6)
    assert alive(pid)
    agent.leave()
    assert not alive(pid) and agent.heard()[0]["data"]["error"] == "cancelled"


def test_a_value_typed_for_an_agent_that_left_is_written_nowhere(tmp_path, monkeypatch):
    """An env file's tools have no cancel, so the question itself has to say that nobody waits."""
    from mi_bot import config
    from mi_bot.service import Service

    opened, left = threading.Event(), threading.Event()

    def person(*question):
        opened.set()
        assert left.wait(20)
        return "a-value-of-mine"

    monkeypatch.setattr(confirm, "os_envfile_prompt", person)
    agent = Pipe(Service(config.load()))
    file = tmp_path / ".env"
    agent.send({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "envfile_set", "arguments": {"file": str(file), "key": "TOKEN"}}})  # fmt: skip
    assert opened.wait(20)
    threading.Timer(0.5, left.set).start()
    agent.leave()
    assert not file.exists() and agent.heard()[0]["data"]["error"] == "cancelled"


@posix
def test_a_dialog_that_is_just_opening_goes_as_well(screen, monkeypatch):
    """mi is told to end between the start of the program and its place among the open ones."""
    gone, started, real, got = threading.Event(), threading.Event(), subprocess.Popen, []

    def slow(*args, **kw):
        proc = real(*args, **kw)
        started.set()
        time.sleep(0.5)
        return proc

    monkeypatch.setattr(confirm.subprocess, "Popen", slow)
    monkeypatch.setattr(confirm, "LOOK", 30)  # so nothing but `close_all` ends it in time

    def ask():
        confirm.gone.set(gone)
        got.append(confirm.os_confirm("k", "call_api", "x"))

    asking = threading.Thread(target=ask)
    asking.start()
    assert started.wait(20)
    gone.set()
    confirm.close_all()
    asking.join(10)
    assert not asking.is_alive() and got != [True] and screen.on_it() == []


@posix
@pytest.mark.parametrize("surface", ["mcp", "serve"])
def test_a_question_goes_when_mi_is_told_to_end(web, screen, tmp_path, surface):
    config = get_paths().config_file
    config.parent.mkdir(parents=True)
    config.write_text(
        '[stores.command.fake]\nargv = ["/bin/echo", "made-up-{path}"]\n[secrets.tok]\nref = "fake://0123456789"\n'
        'allow_urls = ["https://127.0.0.1:9/"]\nconfirm = true\n'
        '[tools]\nallow_private_hosts = ["127.0.0.1"]\n'
    )
    args = [sys.executable, "-m", "mi_bot", surface]
    if surface == "serve":
        from fakes import ports

        port = ports.unused()
        args += ["--port", str(port)]
    mi = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)  # fmt: skip
    ask = asked("GET", "https://127.0.0.1:9/")
    try:
        if surface == "mcp":
            mi.stdin.write(json.dumps(ask).encode() + b"\n")
            mi.stdin.flush()
        else:
            assert b"serving" in mi.stderr.readline()
            token = get_paths().token_file.read_text().strip()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
            conn.request("POST", "/mcp", json.dumps(ask), {"Authorization": f"Bearer {token}"})
        pid, _ = screen.wait(1)
        mi.send_signal(signal.SIGTERM)
        mi.wait(20)
        assert ends(pid, 2)
    finally:
        mi.terminate()
        mi.communicate(timeout=20)


# ------------------------------------------------------------------------------ mi serve


@pytest.fixture
def serve():
    servers = []

    def start(svc):
        srv = make_server(svc, TOKEN, 0)
        threading.Thread(target=srv.serve_forever, args=(0.01,), daemon=True).start()
        servers.append(srv)
        return srv

    yield start
    for srv in servers:
        srv.shutdown()
        srv.server_close()


def posted(srv, path, body):
    conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=20)
    conn.request("POST", path, json.dumps(body), {"Authorization": f"Bearer {TOKEN}"})
    return conn


@posix
@pytest.mark.parametrize("more", [b"", b"x"], ids=["", "behind a byte that nobody asked for"])
def test_a_question_goes_when_the_client_hangs_up(web, screen, serve, more):
    svc = service(tok=key(web, confirm="changes"), confirm=confirm.os_confirm)
    conn = posted(serve(svc), "/mcp", asked("POST", f"{web.base}/deploy"))
    pid, _ = screen.wait(1)
    time.sleep(0.6)
    assert alive(pid)  # it still waits
    conn.sock.sendall(more)
    conn.close()
    assert ends(pid)
    assert svc.dialog_lock.acquire(timeout=20) and web.seen == []


@pytest.mark.parametrize("path", ["/mcp", "/v1/tasks"])
def test_no_yes_counts_once_the_client_hung_up(web, serve, path):
    from fakes.model import act

    opened, left, over = threading.Event(), threading.Event(), threading.Event()

    def person(*question):
        opened.set()
        assert left.wait(20)
        return True

    steps = [act("http_request", args={"method": "POST", "url": f"{web.base}/x", "auth": "tok"})]
    svc = service(
        steps if path == "/v1/tasks" else (), tok=key(web, confirm="changes"), confirm=person
    )
    body = {"task": "post it"} if path == "/v1/tasks" else asked("POST", f"{web.base}/x")
    wipe = svc._log_call if path == "/mcp" else svc.runner.run
    name = "_log_call" if path == "/mcp" else "run"
    setattr(svc if path == "/mcp" else svc.runner, name, lambda *a: (wipe(*a), over.set())[0])
    conn = posted(serve(svc), path, body)
    assert opened.wait(20)
    conn.close()
    time.sleep(0.1)
    left.set()
    assert over.wait(20) and web.seen == []


def test_what_was_sent_goes_on_when_the_client_hangs_up(web, serve):
    """So the record says how it went. MCP says a connection that ends is no cancel."""
    there, over = threading.Event(), threading.Event()
    web.pages["/x"] = lambda _: (there.set(), over.wait(20), (201, {}, {}))[2]
    conn = posted(serve(service(tok=key(web, "POST {}/"))), "/mcp", asked("POST", f"{web.base}/x"))
    assert there.wait(20)
    conn.close()
    time.sleep(0.5)
    over.set()
    until = time.monotonic() + 20
    while recorded()[0]["outcome"] == "started":
        assert time.monotonic() < until
        time.sleep(0.02)
    assert recorded()[0]["outcome"] == "201"


def test_a_second_request_on_the_connection_is_no_hanging_up(web, serve):
    answers = []

    def person(*question):
        time.sleep(0.5)
        answers.append(confirm.gone.get().is_set())
        return True

    srv = serve(service(tok=key(web, confirm="changes"), confirm=person))
    for _ in range(2):
        conn = posted(srv, "/mcp", asked("POST", f"{web.base}/x"))
        conn.sock.sendall(b"POST")
        assert conn.getresponse().status == 200
        conn.close()
    assert answers == [False, False] and len(web.seen) == 2


# ----------------------------------------------------------------------------- mi attach


ATTACHED_TO = {"tok": {"ref": "keychain://mi/tok", "confirm": True}}


@posix
def test_the_question_before_a_server_starts_goes_when_the_agent_leaves(tmp_path, screen):
    svc = attaching_service(server(tmp_path), confirm=confirm.os_confirm, secrets=ATTACHED_TO)
    agent = Agent(svc)
    agent.send(said("initialize", 0))
    pid, _ = screen.wait(1)
    agent.end()
    assert not alive(pid) and seen(tmp_path) == [] and recorded() == []


def test_a_server_isnt_started_by_a_yes_for_an_agent_that_left(tmp_path):
    opened, left = threading.Event(), threading.Event()

    def person(*question):
        opened.set()
        assert left.wait(20)
        return True

    agent = Agent(attaching_service(server(tmp_path), confirm=person, secrets=ATTACHED_TO))
    agent.send(said("initialize", 0))
    assert opened.wait(20)
    threading.Timer(0.3, left.set).start()
    agent.end()
    assert seen(tmp_path) == [] and recorded() == [] and ATTACHED not in "".join(agent.errors)


# ------------------------------------------------------------------------- a cancel, too


def test_a_cancel_while_mi_connects_sends_nothing_and_says_so(web, monkeypatch):
    """Whether what it asks for is still open is looked at in the same moment (`mi lock`)."""
    session, real = Session(), net._connected

    def connected(*args):
        sock = real(*args)
        session.cancels[1].set()
        return sock

    monkeypatch.setattr(net, "_connected", connected)
    result = call(service(tok=key(web, "POST {}/")), "POST", f"{web.base}/x", session=session)
    assert result["data"]["error"] == "cancelled" and "nothing was sent" in result["summary"]
    assert web.seen == [] and recorded()[0]["outcome"] == "not_sent"


@pytest.mark.parametrize("phase", ["before the answer", "in the middle of it"])
def test_a_cancel_ends_a_request_that_is_under_way(phase):
    site, results, session = socket.create_server(("127.0.0.1", 0)), [], Session()
    url = f"http://api.mock.test:{site.getsockname()[1]}/"
    svc = service(tok={"allow_urls": [f"POST {url}"]})
    thread = threading.Thread(
        target=lambda: results.append(call(svc, "POST", url, session=session, req_id=7))
    )
    thread.start()
    with site, site.accept()[0] as conn:
        assert conn.recv(65536)
        if phase == "in the middle of it":
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 900\r\n\r\na")
            time.sleep(0.5)
        began = time.monotonic()
        Dispatcher(svc).handle(
            {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 7}},
            session,
        )
        thread.join(20)
        assert not thread.is_alive() and time.monotonic() - began < 10
    (result,) = results
    assert "cancelled" in result["summary"] and "nothing was sent" not in result["summary"]
    assert result["data"]["error"] == (
        "outcome_unknown" if phase == "before the answer" else "cancelled"
    )


def test_mi_is_closed_when_it_is_told_to_end_while_it_waits(web, monkeypatch):
    """Or its model would stay in memory. Many agents close mi's input and then send a signal."""

    def told(_):
        raise SystemExit(143)

    svc, closed = service(tok=key(web)), []
    monkeypatch.setattr(svc, "close", lambda: closed.append(True))
    monkeypatch.setattr(Session, "cancel_all", told)
    with pytest.raises(SystemExit):
        stdio.serve(svc, io.BytesIO(b""), io.BytesIO())
    assert closed


def test_a_yes_to_a_task_that_was_given_up_writes_no_file(tmp_path):
    """Its env-file operation has no look of its own at the cancel."""
    from fakes.model import ScriptedRuntime, act
    from mi_bot.config import parse
    from mi_bot.service import Service

    opened, left = threading.Event(), threading.Event()

    def person(*question):
        opened.set()
        assert left.wait(20)
        return "a-value-of-mine"

    file = tmp_path / ".env"
    step = act("envfile", args={"op": "set", "from": str(file), "key": "TOKEN"})
    svc = Service(parse({}), runtime=ScriptedRuntime([step, act("finish", summary="done")]), stores={},
                  prompt_value=person)  # fmt: skip
    svc.runner_kw["prompt_value"] = svc._one_at_a_time(person)
    agent = Pipe(svc)
    agent.send({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "run_task", "arguments": {"task": f"set TOKEN in {file}", "context": {"file": str(file), "key": "TOKEN"}}}})  # fmt: skip
    assert opened.wait(20)
    threading.Timer(0.5, left.set).start()
    agent.leave()
    assert not file.exists() and agent.heard()[0]["status"] != "ok"
