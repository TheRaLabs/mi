"""Every way to use a key asks whether it is locked, first and last (docs/sdlc/timed-access/spec.md, the table). One check taken out
of the code has to fail a test here. The rule itself is in test_locked.py."""

import io
import json
import os
import shutil
import threading
import time

import pytest
import test_call_command as commands
import test_mail as mailbox
import test_query_db as database
import test_with as script
from test_attach import Agent, Keys, calls, seen, wait_for
from test_attach import server as program
from test_attach import service as with_server
from test_attach_site import service as with_site
from test_attach_site import site  # noqa: F401 - a fixture
from test_call_api import call, key, recorded, web  # noqa: F401 - web is a fixture
from test_changes import User
from test_clients import add, no_credential_manager, serve  # noqa: F401 - fixtures
from test_clients import write as on_disk
from test_exchange import Curious, api, auth, cert, mi  # noqa: F401 - fixtures
from test_exchange import ask as ask_with_a_token
from test_locked import HOUR, TOK, allow, state

from fakes.imap import FakeImap
from fakes.model import act, http
from fakes.postgres import FakePostgres
from fakes.site import VALUE, Site, service
from fakes.tls import certificate
from mi_bot import attaching, cli, clients, config, envfiles, login, mail, net
from mi_bot.config import parse
from mi_bot.locking import Locked, Locks, Thing
from mi_bot.mcp.protocol import Dispatcher, Session
from mi_bot.scrub import Scrubber
from mi_bot.secrets.broker import SecretBroker
from mi_bot.service import Service
from mi_bot.tools.base import ToolError
from mi_bot.uses import Uses

APP = Thing("envfiles", "app")
posix = pytest.mark.skipif(os.name != "posix", reason="process groups")
openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl CLI")


def shut(*_):
    """What `mi lock NAME` does."""
    Locks(state(), None).close([TOK, APP, Thing("databases", "app"), Thing("mail", "work")])


def everything(*_):
    """And `mi lock --all`."""
    Locks(state(), None).lock_everything()


def is_locked(result):
    assert (result["status"], result["data"]["error"]) == ("needs_user", "locked"), result
    return True


def once_connected(monkeypatch, do, kind=net._PinnedHTTP):
    """`do` runs when the server is there, and before it has a byte of the request."""
    real = kind.connect

    def connect(self):
        real(self)
        do()

    monkeypatch.setattr(kind, "connect", connect)


def tool(svc, name, /, **args):
    reply = Dispatcher(svc).handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}}, Session())  # fmt: skip
    return reply["result"]["structuredContent"]


# ----------------------------------------------------------------------------- a request


def test_a_yes_that_comes_after_the_lock_sends_nothing(web):  # noqa: F811
    user = User()
    user.during = shut
    svc = service(tok=key(web, locked=True, confirm="changes"), confirm=user)
    allow(TOK)
    assert is_locked(call(svc, "POST", f"{web.base}/x", json={}))
    assert len(user.shown) == 1 and web.seen == [] and recorded() == []


@pytest.mark.parametrize("lock", [shut, everything])
def test_a_request_isnt_sent_if_it_was_locked_while_mi_connected(web, monkeypatch, lock):  # noqa: F811
    svc = service(tok=key(web, locked=True, confirm=False))
    allow(TOK)
    once_connected(monkeypatch, lock)
    assert is_locked(call(svc, "POST", f"{web.base}/x", json={}))  # and not outcome_unknown
    assert web.seen == [] and [e["outcome"] for e in recorded()] == ["not_sent"]


def test_a_redirect_isnt_followed_once_it_is_locked(web):  # noqa: F811
    web.pages["/x"] = (307, {"Location": "/y"}, {})
    svc = service(tok=key(web, locked=True))
    allow(TOK)
    web.before = shut
    result = call(svc, url=f"{web.base}/x")
    assert is_locked(result) and web.did() == ["GET /x"] and "307" in result["summary"]
    assert "nothing was" not in result["summary"]  # since something was


def test_in_a_task_the_next_request_isnt_sent_with_the_key_or_without(web):  # noqa: F811
    """What the key brought back can carry its power, as for a limit."""
    steps = [http("GET", f"{web.base}/me", auth="tok"), http("GET", f"{web.base}/n/1")]
    svc = service(steps, tok=key(web, "{}/me", locked=True))
    allow(TOK)
    web.before = shut
    result = svc.run_task({"task": f"look at {web.base}/n", "secrets": ["tok"]})
    assert is_locked(result) and web.did() == ["GET /me"]


def test_a_task_with_no_key_ends_too_when_everything_is_locked(web):  # noqa: F811
    svc = service([http("GET", f"{web.base}/a"), http("GET", f"{web.base}/b")])
    web.before = everything
    assert is_locked(svc.run_task({"task": f"look at {web.base}"})) and web.did() == ["GET /a"]


@pytest.mark.parametrize("how", ["named", "everything", "found by the model"])
def test_no_model_is_started_for_what_is_locked(web, how):  # noqa: F811
    svc = service([http("GET", f"{web.base}/me", auth="tok")], tok=key(web, locked=how != "everything"))  # fmt: skip
    if how == "everything":
        everything()
    task = {"task": f"look at {web.base}", **({"secrets": ["tok"]} if how == "named" else {})}
    assert is_locked(svc.run_task(task)) and web.seen == []
    assert svc._runtime.running is (how == "found by the model")


def test_check_secret_asks_no_site(web):  # noqa: F811
    svc = service(tok=key(web, locked=True))
    assert is_locked(tool(svc, "check_secret", name="tok", url=f"{web.base}/me")) and web.seen == []
    allow(TOK)
    assert tool(svc, "check_secret", name="tok", url=f"{web.base}/me")["status"] == "ok"


def test_the_record_itself_takes_nothing_that_is_locked():
    """So a new way to use a key that forgets to ask is stopped where it writes its line."""
    cfg = parse({"secrets": {"tok": {"ref": "keychain://mi/tok", "locked": True}}})
    uses = Uses(state(), "agent", config=cfg)
    for kw in ({"keys": ["tok"]}, {"keys": [], "in_play": ["tok"]}):
        with pytest.raises(Locked):
            uses.start("a_new_tool", scrubber=Scrubber(), **kw)
    everything()
    with pytest.raises(Locked):
        Uses(state(), "agent").start("a_new_tool", [], Scrubber())
    assert recorded() == []


def test_request_secret_opens_no_dialog_while_everything_is_locked():
    svc = service(tok={})
    svc.prompt_secret = lambda *a: pytest.fail("a dialog opened")
    everything()
    assert is_locked(tool(svc, "request_secret", name="new", reason="x", urls=["https://x.example/"]))  # fmt: skip


# ------------------------------------------------------------------- a token, and a plugin


@openssl
def test_no_token_is_asked_for_with_a_locked_key(mi, auth, api):  # noqa: F811
    svc = mi(locked=True)
    assert is_locked(ask_with_a_token(svc, url=f"{api.base}/x"))
    assert auth.seen == [] and svc.store.fetched == []


@openssl
def test_nor_once_mi_has_connected_to_ask(mi, auth, api, monkeypatch):  # noqa: F811
    svc = mi(locked=True)
    allow(TOK)
    once_connected(monkeypatch, shut, net._PinnedHTTPS)
    assert is_locked(ask_with_a_token(svc, url=f"{api.base}/x")) and auth.seen == api.seen == []
    assert [(e["tool"], e["outcome"]) for e in recorded()] == [("exchange", "not_sent")]


@openssl
def test_a_token_that_mi_has_isnt_sent_either(mi, auth, api):  # noqa: F811
    svc = mi(locked=True)
    allow(TOK)
    assert ask_with_a_token(svc, url=f"{api.base}/x")["status"] == "ok"
    shut()
    assert is_locked(ask_with_a_token(svc, url=f"{api.base}/x"))
    assert len(auth.seen) == len(api.seen) == 1


@openssl
def test_a_plugin_gets_no_locked_key(mi, auth):  # noqa: F811
    svc = mi([act("plugin", args={})], locked=True, runner={"tools": {"plugin": Curious()}})
    Curious.got = None
    assert is_locked(svc.run_task({"task": "look"}))
    assert Curious.got is None and svc.store.fetched == [] and auth.seen == []


def test_a_plugin_gets_no_locked_env_file_and_it_isnt_read(tmp_path, monkeypatch):
    cfg = parse({"envfiles": {"app": {"path": str(tmp_path / ".env"), "locked": True}}})
    monkeypatch.setattr(envfiles, "read_env_file", lambda path: pytest.fail("it was read"))
    record = Uses(state(), "agent", config=cfg)
    broker = SecretBroker(cfg, {}, set(), Scrubber(), None, None, "t", record=record, entries={"app"})  # fmt: skip
    with pytest.raises(Locked):
        broker.env_file("app", "a_plugin", "x")


def test_the_local_model_cant_read_one():
    svc = service([act("read_secret", args={"name": "tok"})], tok={"model_visible": True, "locked": True})  # fmt: skip
    assert is_locked(svc.run_task({"task": "read tok"}))
    assert VALUE not in svc._runtime.prompts_text()


def test_nobody_signs_in_with_a_browser_for_one():
    how = {"type": "refresh_token", "token_url": "https://x.example/t", "auth_url": "https://x.example/a", "client_id": "me"}  # fmt: skip
    cfg = parse({"secrets": {"tok": {"ref": "keychain://mi/tok", "locked": True, "exchange": how}}})
    with pytest.raises(Locked, match="tok is locked: `.* allow tok` opens it"):
        login._ready(Service(cfg, caller="person"), cfg.secrets["tok"], new=False, replace=False)


# ----------------------------------------------------------------------------- a program


def ran(tmp_path):
    return tmp_path / "ran"


def way(tmp_path, how):
    """A command that gets the key in this way, and what the config has beside it."""
    code = commands.leaves(ran(tmp_path))
    if how == "itself":
        return commands.command(code, env={}, locked=True, allow_args=["a"]), {}
    if how == "env file":
        (tmp_path / ".env").write_text("API=an-env-files-own-key-1\n")
        spec = commands.command(code, env={}, env_file={"file": "app", "via": "env"})
        return spec, {"envfiles": {"app": {"path": str(tmp_path / ".env"), "locked": True}}}
    given = {"env": {"env": {"KEY": "tok"}}, "stdin": {"env": {}, "stdin": "tok"}}[how]
    return commands.command(code, **given), {"secrets": {"tok": {"ref": "keychain://mi/tok", "locked": True}}}  # fmt: skip


@pytest.mark.parametrize("how", ["itself", "env", "stdin", "env file"])
def test_a_command_isnt_run_and_nobody_is_asked(tmp_path, how):
    user = User()
    spec, more = way(tmp_path, how)
    svc = commands.service({**spec, "confirm": True}, confirm=user, **more)
    assert is_locked(commands.call(svc)) and user.shown == [] and not ran(tmp_path).exists()
    allow(TOK, APP, Thing("commands", "c"))
    assert commands.call(svc)["status"] == "ok" and ran(tmp_path).exists()


@pytest.mark.parametrize("how", ["itself", "env"])
def test_a_task_doesnt_run_it_either_if_it_was_locked_while_the_user_was_asked(tmp_path, how):
    user = User()
    user.during = lambda: Locks(state(), None).close([TOK, Thing("commands", "c")])
    spec, more = way(tmp_path, how)
    steps = [act("run_command", args={"command": "c", "args": ["a"]})]
    svc = commands.service({**spec, "confirm": True}, confirm=user, steps=steps, **more)
    allow(TOK, Thing("commands", "c"))
    assert is_locked(svc.run_task({"task": "run c"}))
    assert len(user.shown) == 1 and not ran(tmp_path).exists()


def test_a_command_is_looked_at_right_before_it_starts(tmp_path, monkeypatch):
    """Counting a key's use and writing it down can wait for another mi."""
    spec, more = way(tmp_path, "itself")
    steps = [act("run_command", args={"command": "c", "args": ["a"]})]
    svc = commands.service(spec, steps=steps, **more)
    allow(Thing("commands", "c"))
    monkeypatch.setattr(
        svc.uses.caps, "take", lambda wanted: Locks(state(), None).close([Thing("commands", "c")])
    )
    assert is_locked(svc.run_task({"task": "run c"})) and not ran(tmp_path).exists()


def test_a_command_that_waited_for_its_place_is_looked_at_again(tmp_path, monkeypatch):
    spec, more = way(tmp_path, "itself")
    svc, started = commands.service(spec, **more), threading.Event()
    allow(Thing("commands", "c"))
    real = svc.in_flight

    def waits():
        started.set()
        Locks(state(), None).close([Thing("commands", "c")])
        return real()

    monkeypatch.setattr(svc, "in_flight", waits)
    assert is_locked(commands.call(svc, "a")) and started.is_set() and not ran(tmp_path).exists()


# ----------------------------------------------------------------- a database and a mailbox


@pytest.fixture
def postgres():
    made = FakePostgres()
    yield made
    made.close()


def test_a_query_isnt_asked_about_nor_sent(postgres):
    user = User()
    svc = database.service(postgres, locked=True, confirm=user)
    svc.config.databases["app"].__dict__["confirm"] = True
    assert is_locked(database.ask(svc))
    assert user.shown == [] and svc.stores["keychain"].fetched == 0 and postgres.startups == []


def test_a_query_isnt_sent_if_it_was_locked_while_mi_signed_in(postgres):
    def sign_in(client):
        postgres._scram(client)
        shut()

    postgres.sign_in = sign_in
    svc = database.service(postgres, locked=True)
    allow(Thing("databases", "app"))
    assert is_locked(database.ask(svc))
    postgres.wait()
    assert len(postgres.startups) == 1 and postgres.reads == []


def test_nor_is_the_server_told_who_wants_in_once_mi_has_connected(postgres, monkeypatch):
    real = database.postgres.Way.open

    def opens(self, until):
        sock = real(self, until)
        shut()
        return sock

    monkeypatch.setattr(database.postgres.Way, "open", opens)
    svc = database.service(postgres, locked=True)
    allow(Thing("databases", "app"))
    assert is_locked(database.ask(svc)) and postgres.startups == []


@pytest.fixture
def imap(tmp_path_factory):
    file = certificate(tmp_path_factory.mktemp("imap"), "imap", subject=f"/CN={mailbox.HOST}", san=f"DNS:{mailbox.HOST}")  # fmt: skip
    made = FakeImap(file)
    made.cert = file
    yield made
    made.close()


DRAFT = {"to": ["bob@example.test"], "subject": "x", "text": "x"}


@openssl
@pytest.mark.parametrize("which", [{"locked": True}, {"secret": {"locked": True}}])
@pytest.mark.parametrize("tool, args", [("read_mail", {}), ("draft_mail", DRAFT)])
def test_a_mailbox_isnt_asked_about_nor_opened(imap, which, tool, args):
    user = User()
    svc = mailbox.service(imap, drafts="Drafts", confirm=user, **which)
    svc.config.mail["work"].__dict__["confirm"] = True
    assert is_locked(mailbox.call(svc, tool, **args))
    assert user.shown == [] and svc.stores["keychain"].fetched == 0 and imap.commands == []
    allow(Thing("mail", "work"), Thing("secrets", "app_password"))
    assert mailbox.call(svc)["status"] == "ok" and len(user.shown) == 1


@openssl
def test_no_mail_is_read_if_it_was_locked_while_mi_signed_in(imap):
    imap.add(mailbox.letter())
    imap.on["LOGIN"] = lambda *a: shut() or True
    svc = mailbox.service(imap, locked=True)
    allow(Thing("mail", "work"))
    assert is_locked(mailbox.call(svc))
    imap.wait()
    assert not [name for name in imap.names() if name in ("EXAMINE", "UID SEARCH", "UID FETCH")]


@openssl
def test_no_password_is_sent_if_it_was_locked_while_mi_connected(imap, monkeypatch):
    real = mailbox.mailing._connect

    def connects(*args):
        conn = real(*args)
        shut()
        return conn

    monkeypatch.setattr(mailbox.mailing, "_connect", connects)
    svc = mailbox.service(imap, locked=True)
    allow(Thing("mail", "work"))
    assert is_locked(mailbox.call(svc)) and "LOGIN" not in imap.names()


@pytest.fixture
def tokens():
    made = Site()
    yield made
    made.close()


@openssl
@pytest.mark.parametrize("when", ["mi has connected to ask for a token", "the token is on its way"])
def test_no_token_is_asked_for_nor_sent_for_a_mailbox_that_is_locked(imap, tokens, monkeypatch, tmp_path, when):  # fmt: skip
    """The mailbox alone is locked, and not its sign-in. The server has just refused the token that mi had."""
    imap.capabilities, imap.tokens = (
        b"IMAP4rev1 AUTH=XOAUTH2 LOGINDISABLED SASL-IR",
        {"ya29.made-up-token-one"},
    )
    svc = mailbox.signed_in(
        imap, tokens, monkeypatch, tmp_path, ["ya29.made-up-token-one", "ya29.made-up-token-two"]
    )
    svc.config.mail["work"].__dict__["locked"] = True
    allow(Thing("mail", "work"))
    assert mailbox.call(svc)["status"] == "ok"
    imap.tokens, before = {"ya29.made-up-token-two"}, imap.names().count("AUTHENTICATE")
    if when == "the token is on its way":
        tokens.before = shut
    else:
        once_connected(monkeypatch, shut)
    assert is_locked(mailbox.call(svc))
    assert len(tokens.seen) == (2 if when == "the token is on its way" else 1)
    assert imap.names().count("AUTHENTICATE") == before + 1  # with the old one


@openssl
def test_no_draft_is_left_if_it_was_locked_while_the_server_got_ready(imap, monkeypatch):
    real = mail.Connection.append

    def append(self, *args):
        shut()
        return real(self, *args)

    monkeypatch.setattr(mail.Connection, "append", append)
    svc = mailbox.service(imap, drafts="Drafts", locked=True)
    allow(Thing("mail", "work"))
    assert is_locked(mailbox.call(svc, "draft_mail", **DRAFT))  # and not outcome_unknown
    assert imap.appended == []


# ------------------------------------------------------------------------------ mi with


def test_a_script_isnt_started_with_a_locked_key(lend):  # noqa: F811
    user = User()
    with pytest.raises(Locked, match="k is locked"):
        lend(locked=True, confirm=True, user=user)
    assert user.shown == []


def test_a_running_script_gets_no_further_until_it_is_open_again(lend):  # noqa: F811
    k = Thing("secrets", "k")
    allow(k)
    lent = lend(locked=True)
    assert script.ask(lent)[0] == 200
    Locks(state(), None).close([k])
    answer = script.ask(lent)
    assert answer[0] == 403 and script.error(answer) == "locked" and len(lent.site.got) == 1
    allow(k)
    assert script.ask(lent)[0] == 200
    everything()
    assert script.error(script.ask(lent)) == "locked" and len(lent.site.got) == 2


@pytest.fixture(name="lend")
def _lend():
    """test_with.py's, on its own site: this file's `site` is an MCP server."""
    here, going = script.Site(), []

    def start(user=None, **own):
        own = {"ref": "keychain://mi/k", "scripts": True, "allow_urls": [f"GET {here.base}/"], **own}  # fmt: skip
        raw = {"tools": {"insecure_http_hosts": ["127.0.0.1"], "allow_private_hosts": ["127.0.0.1"]}, "secrets": {"k": own}}  # fmt: skip
        svc = Service(parse(raw), stores={"keychain": Keys(k=script.KEY)}, confirm=user or User())
        going.append(script.StandIn(svc, ["k"]))
        going[-1].site = here
        going[-1].approve("python x.py")
        return going[-1]

    yield start
    for each in going:
        each.close()
    here.server.shutdown()
    here.server.server_close()


# ---------------------------------------------------------------------------- mi attach

S = Thing("mcp_servers", "s")


@pytest.fixture
def attach():
    agents = []

    def start(svc, reads=True):
        agents.append(Agent(svc, reads=reads))
        return agents[-1]

    yield start
    for agent in agents:
        if not agent.to.closed:
            agent.to.close()
        agent.thread.join(20)


def locked_server(tmp_path, *args, **kw):
    return with_server(program(tmp_path, *args, locked=True, **kw.pop("entry", {})), **kw)


def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def test_a_locked_server_isnt_started_and_nobody_is_asked(tmp_path, attach):
    user = User()
    secrets = {"tok": {"ref": "keychain://mi/tok", "confirm": True}}
    agent = attach(locked_server(tmp_path, confirm=user, secrets=secrets))
    said = agent.hello()["error"]["message"]
    assert "s is locked" in said and "allow s` in a terminal" in said
    assert agent.end()[0] == 1 and seen(tmp_path) == [] and user.shown == []


def test_nor_if_it_was_locked_while_the_user_was_asked(tmp_path, attach):
    user = User()
    user.during = lambda: Locks(state(), None).close([S])
    allow(S)
    secrets = {"tok": {"ref": "keychain://mi/tok", "confirm": True}}
    agent = attach(locked_server(tmp_path, confirm=user, secrets=secrets))
    assert "s is locked" in agent.hello()["error"]["message"]
    assert len(user.shown) == 1 and agent.end()[0] == 1 and seen(tmp_path) == []
    assert [(e["tool"], e["outcome"]) for e in recorded()] == [("mcp_server", "not_started")]


def test_a_message_isnt_passed_on_from_the_moment_it_is_locked(tmp_path):
    """Before the look once a second."""
    svc = locked_server(tmp_path)
    relay = attaching.Relay(svc, "s", io.BytesIO(), io.BytesIO())
    allow(S)
    assert relay.problem(calls("echo")) is None
    Locks(state(), None).close([S])
    assert "s is locked" in relay.problem(calls("echo"))[1]


@posix
@pytest.mark.parametrize("lock", ["named", "everything", "its time"])
def test_a_server_that_runs_is_stopped_and_what_was_asked_is_answered(tmp_path, attach, lock):
    allow(S, seconds=6 if lock == "its time" else HOUR)
    agent = attach(locked_server(tmp_path, "child", entry={"set_env": {"PID": str(tmp_path / "pid")}}))  # fmt: skip
    assert "result" in agent.hello()
    agent.send(calls("nothing", 7))
    wait_for(lambda: len(seen(tmp_path)) == 2)
    {"named": lambda: Locks(state(), None).close([S]), "everything": everything}.get(lock, lambda: None)()  # fmt: skip
    answer = json.loads(agent.read(30))
    assert answer["id"] == 7 and "was stopped (" in answer["error"]["message"]
    assert " locked" in answer["error"]["message"] and "done part of" in answer["error"]["message"]
    assert "nothing was" not in answer["error"]["message"]
    agent.thread.join(20)
    assert not agent.thread.is_alive() and not alive(int((tmp_path / "pid").read_text()))
    assert recorded()[0]["outcome"] == "stopped" and agent.code == 1


@posix
def test_it_is_stopped_even_if_it_wont_end_and_the_agent_reads_nothing(tmp_path, attach):
    """The agent's pipe is full, so mi waits in the middle of a line. That must not keep the key with the server."""
    allow(S)
    agent = attach(locked_server(tmp_path, "child", "stubborn", entry={"set_env": {"PID": str(tmp_path / "pid")}}), reads=False)  # fmt: skip
    agent.send({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
    agent.send(calls("say", 1, raw=json.dumps({"method": "n", "params": {"t": "x" * 1_000_000}})))
    wait_for(lambda: len(seen(tmp_path)) == 2)
    time.sleep(0.5)
    pid = int((tmp_path / "pid").read_text())
    assert alive(pid)
    Locks(state(), None).close([S])
    wait_for(lambda: not alive(pid), "it still has the key", seconds=12)
    threading.Thread(target=agent.out.read, daemon=True).start()


@posix
@pytest.mark.parametrize("new", ["locked", "no server"])
def test_it_is_stopped_if_the_config_changed_and_the_agent_says_nothing(tmp_path, attach, new):
    """`mi lock` has said that it is locked, by the config as it is now. And without the server in that, the key it has is
    still one that was open for a while."""
    spec = program(tmp_path, "child", set_env={"PID": str(tmp_path / "pid")})
    table = {"secrets": {"tok": {"ref": "keychain://mi/tok"}}, "mcp_servers": {"s": spec}}
    if new == "no server":
        table["secrets"]["tok"]["locked"] = True
        allow(TOK)
    file = tmp_path / "config.toml"

    def toml(value):
        if isinstance(value, dict):
            return "{ " + ", ".join(f"{k} = {toml(v)}" for k, v in value.items()) + " }"
        return json.dumps(value)

    def write():
        file.write_text("\n".join(f"{name} = {toml(each)}" for name, each in table.items()))

    write()
    agent = attach(Service(config.load(file), stores={"keychain": Keys()}))
    assert "result" in agent.hello()
    pid = int((tmp_path / "pid").read_text())
    if new == "locked":
        spec["locked"] = True
    else:
        del table["mcp_servers"]
    write()
    if new == "no server":
        time.sleep(2.5)
        assert alive(pid)  # the key is open yet
        shut()
    wait_for(lambda: not alive(pid), "it still has the key")


@posix
def test_a_server_that_is_being_closed_is_stopped_too(tmp_path):
    """It read no more, so mi closes it. It won't end, and the agent reads nothing, for which mi would wait."""
    relay = attaching.Relay(locked_server(tmp_path, "stubborn"), "s", io.BytesIO(), io.BytesIO())
    allow(S)
    server, _ = attaching._start(relay, str(tmp_path))
    wait_for(lambda: seen(tmp_path) is not None and (tmp_path / "seen").exists())
    relay.writing = True
    closing = threading.Thread(target=server.close, daemon=True)
    closing.start()
    time.sleep(1)
    assert server.proc.poll() is None
    Locks(state(), None).close([S])
    closing.join(8)
    assert server.proc.poll() is not None and "s is locked" in server.locked


@posix
def test_taking_the_key_away_ends_with_the_server_gone(tmp_path):
    """Whatever comes after it: a word to an agent that doesn't read can take for ever."""
    allow(S)
    relay = attaching.Relay(locked_server(tmp_path, "stubborn"), "s", io.BytesIO(), io.BytesIO())
    server, _ = attaching._start(relay, str(tmp_path))
    wait_for(lambda: (tmp_path / "seen").exists())
    server.lock("s is locked")
    assert server.proc.poll() is not None


def test_a_server_at_an_address_gets_nothing_until_it_is_open_again(site, attach):  # noqa: F811
    svc = with_site(site, entry={"locked": True})
    allow(S)
    agent = attach(svc)
    agent.hello()
    assert "result" in agent.ask(calls("echo", 1, text="a"))
    Locks(state(), None).close([S])
    assert "s is locked" in agent.ask(calls("echo", 2, text="b"))["error"]["message"]
    allow(S)
    assert "result" in agent.ask(calls("echo", 3, text="c"))
    everything()
    assert "everything in mi is locked" in agent.ask(calls("echo", 4))["error"]["message"]
    assert agent.end()[0] == 0
    assert site.did().count("tools/call") == 2 and "DELETE" not in site.did()


def test_nor_if_the_server_alone_was_locked_while_mi_connected(site, attach, monkeypatch):  # noqa: F811
    svc = with_site(site, entry={"locked": True})
    allow(S)
    agent = attach(svc)
    agent.hello()
    once_connected(monkeypatch, lambda: Locks(state(), None).close([S]))
    assert "s is locked" in agent.ask(calls("echo", 1, text="a"))["error"]["message"]
    assert "tools/call" not in site.did()


@posix
def test_a_server_that_mi_only_looks_at_is_stopped_too(tmp_path):
    """`mi servers check`, of one that doesn't answer."""
    svc = locked_server(tmp_path, "child", "deaf", entry={"set_env": {"PID": str(tmp_path / "pid")}})  # fmt: skip
    allow(S)
    ends = threading.Timer(1.5, lambda: Locks(state(), None).close([S]))
    ends.start()
    with pytest.raises(ToolError, match="s is locked"):
        attaching.look(svc, "s", io.BytesIO())
    assert not alive(int((tmp_path / "pid").read_text()))


# --------------------------------------------------------------------------- an env file

OPS = {"keys": {"file": "{}"}, "compare": {"a": "{}", "b": "{}x.env"}, "compare the other": {"a": "{}x.env", "b": "{}"},
       "copy": {"from": "{}", "to": "{}new.env", "key": "API"}, "copy into it": {"from": "{}x.env", "to": "{}", "key": "OTHER"},
       "move": {"from": "{}", "to": "{}new.env", "key": "API"}, "set": {"file": "{}", "key": "NEW"},
       "fill": {"file": "{}", "example": "{}x.env"}}  # fmt: skip


def files(tmp_path):
    (tmp_path / ".env").write_text("API=the-first-made-up-value\n")
    (tmp_path / ".envx.env").write_text("OTHER=another-made-up-value\n")
    return tmp_path / ".env"


def with_file(path, kind, **kw):
    entry = {"envfiles": {"app": {"path": str(path), "locked": True}}} if kind == "entry" else {
        {"secret": "secrets", "database": "databases"}[kind]: {"api": {"ref": f"dotenv://{path}#API", "locked": True}}} if kind != "everything" else {}  # fmt: skip
    return Service(parse({"security": {"agent_envfile_ops": ["keys", "set", "compare", "copy", "move"]}, **entry}), **kw)  # fmt: skip


@pytest.mark.parametrize("kind", ["entry", "secret", "database", "everything"])
@pytest.mark.parametrize("op", OPS)
def test_no_env_file_operation_reads_or_writes_a_locked_file(tmp_path, monkeypatch, kind, op):
    path = files(tmp_path)
    svc = with_file(path, kind, confirm=lambda *a: pytest.fail("a question"))
    monkeypatch.setattr(svc, "_ask_value", lambda *a: pytest.fail("a dialog"))
    if kind == "everything":
        everything()
    before = {p.name: p.read_text() for p in tmp_path.glob(".env*")}
    args = {name: text.format(path) for name, text in OPS[op].items()}
    assert is_locked(tool(svc, f"envfile_{op.split()[0]}", **args))
    assert {p.name: p.read_text() for p in tmp_path.glob(".env*")} == before


@pytest.mark.parametrize("op", ["copy", "set"])
def test_nothing_is_written_if_it_was_locked_while_the_user_was_asked(tmp_path, monkeypatch, op):
    path, asked = files(tmp_path), []

    def asks(*args):
        asked.append(args)
        Locks(state(), None).close([APP])
        return True if op == "copy" else "a-new-made-up-value"

    svc = with_file(path, "entry", confirm=asks)
    monkeypatch.setattr(svc, "_ask_value", asks)
    svc.config.security.__dict__["confirm_all"] = op == "copy"
    allow(APP)
    args = {name: text.format(path) for name, text in OPS[op].items()}
    assert is_locked(tool(svc, f"envfile_{op}", **args)) and len(asked) == 1
    assert not (tmp_path / ".envnew.env").exists() and "NEW" not in path.read_text()


@pytest.mark.parametrize("op", ["keys", "compare"])
def test_nothing_is_read_if_it_was_locked_while_the_user_was_asked(tmp_path, op):
    path, asked = files(tmp_path), []

    def asks(*args):
        asked.append(args)
        Locks(state(), None).close([APP])
        return True

    svc = with_file(path, "entry", confirm=asks)
    svc.config.envfiles["app"].__dict__["confirm"] = True
    allow(APP)
    args = {name: text.format(path) for name, text in OPS[op].items()}
    assert is_locked(tool(svc, f"envfile_{op}", **args)) and len(asked) == 1


def test_the_local_models_tool_is_the_same(tmp_path):
    path = files(tmp_path)
    steps = [act("envfile", args={"op": "copy", "from": ".env", "to": "new.env", "key": "API"})]
    from fakes.model import ScriptedRuntime

    svc = with_file(path, "secret", runtime=ScriptedRuntime(steps), confirm=lambda *a: True)
    task = {"task": "copy API from .env to new.env", "context": {"cwd": str(tmp_path)}}
    assert is_locked(svc.run_task(task)) and not (tmp_path / "new.env").exists()


def test_the_user_can_still_change_a_file_while_everything_is_locked(tmp_path, capsys):
    """Whoever locks everything because a key got out has to be able to replace it."""
    path = files(tmp_path)
    everything()
    assert cli.main(["envfile", "cp", f"{path}#API", str(tmp_path / "new.env")]) == 0
    assert "the-first-made-up-value" in (tmp_path / "new.env").read_text()


# ------------------------------------------------------------------------- mi serve's clients


def test_a_client_hears_it_of_its_own_key_and_of_everything(web, serve, add):  # noqa: F811
    on_disk(web, {"mine": {"locked": True}, "hers": {"locked": True}})
    box, mi = add("box", "mine"), serve()  # noqa: F811
    assert is_locked(mi.get(f"{web.base}/x", token=box)) and web.seen == []
    allow(Thing("secrets", "mine"))
    assert mi.get(f"{web.base}/x", token=box)["status"] == "ok"
    assert mi.tool("health", token=box)["status"] == "ok"
    everything()
    assert is_locked(mi.get(f"{web.base}/x", token=box)) and len(web.seen) == 1
    assert is_locked(mi.tool("health", token=box)) and is_locked(mi.tool("health"))
    (listed,) = mi.tool("list_secrets", token=box)["data"]["secrets"]
    assert listed["name"] == "mine" and listed["locked"] is True
    assert json.loads(mi.raw("GET", "/v1/health")[1])["data"]["error"] == "locked"


def test_a_client_that_guesses_at_a_name_learns_nothing(web, serve, add):  # noqa: F811
    on_disk(web, {"mine": {}, "hers": {"locked": True}})
    box, mi = add("box", "mine"), serve()  # noqa: F811

    def said(name):
        ask = {"method": "GET", "url": f"{web.base}/x", "secret": name}
        given = (("run_task", {"task": "look", "secrets": [name]}), ("call_api", ask), ("check_secret", {"name": name}))  # fmt: skip
        answers = [mi.tool(tool, args, token=box) for tool, args in given]
        for each in answers:
            each["data"].pop("mi", None)
        return json.dumps(answers).replace(name, "NAME")

    assert said("hers") == said("nobody") and "locked" not in said("hers")


def test_a_client_isnt_told_of_a_key_it_may_not_use():
    how = {"type": "refresh_token", "token_url": "https://x.example/t", "client_id": "me", "client_secret": "hidden_one"}  # fmt: skip
    whole = parse({"secrets": {
        "mine": {"ref": "keychain://mi/mine", "exchange": how}, "hidden_one": {"ref": "keychain://mi/h", "locked": True}}})  # fmt: skip
    box = clients.narrowed(whole, clients.Client("box", "0" * 64, ("mine",)))
    with pytest.raises(Locked) as caught:
        Uses(state(), "box", config=box).may(["mine"])
    assert "hidden" not in str(caught.value) and "only the user can open it" in str(caught.value).lower()  # fmt: skip
