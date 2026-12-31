"""An attached MCP server whose key is a sign-in with a browser, as Google's own servers take it
(docs/sdlc/mcp-servers/spec.md H1): the server gets a token that mi swapped the sign-in for, also when
that ends in the middle of a session. The token server here ends the sign-in when a refresh token is
used twice (test_refresh.py)."""

# ruff: noqa: F401, F811 - fixtures from there

import dataclasses
import json
import re
import shlex
import shutil
import ssl
import threading
import time
from urllib.parse import parse_qs

import pytest
from test_attach import Agent, calls, recorded, said
from test_attach_site import HOST, denied, why
from test_refresh import FIRST, HOSTS, SignIn, auth, cert, keys

from fakes import HERE
from fakes.mcp_site import McpSite
from mi_bot import cli, config, login
from mi_bot.attaching_site import refused_there
from mi_bot.config import parse
from mi_bot.paths import get_paths
from mi_bot.scrub import REDACTED
from mi_bot.service import Service

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl CLI")


@pytest.fixture(params=[False, True], ids=["json", "stream"])
def site(request):
    site = McpSite(stream=request.param)
    site.takes = lambda header: header.startswith("Bearer ya29.access-token-")
    yield site
    site.close()


@pytest.fixture
def mi(site, auth, cert, keys):
    """(service, agent) with `tok` signed in. The agent has said hello."""
    agents = []

    def make(*, hello=True, **settings):
        how = {"type": "refresh_token", "token_url": f"{auth.base}/token", "client_id": "me"}
        svc = Service(
            parse({
                "tools": {"insecure_http_hosts": [HOST], "allow_private_hosts": [HOST, *HOSTS]},
                "secrets": {"tok": {"ref": "keychain://mi/tok", "allow_urls": [f"POST {site.url}"],
                                    **settings, "exchange": how}},
                "mcp_servers": {"s": {"url": site.url, "secret": "tok"}},
            }),
            stores={"keychain": keys}, confirm=lambda *a: True, resolver=lambda host, port: ["127.0.0.1"],
            ssl_context=ssl.create_default_context(cafile=str(cert)),
        )  # fmt: skip
        agent = Agent(svc)
        agents.append(agent)
        if hello:
            assert "result" in agent.hello()
        return svc, agent

    yield make
    for agent in agents:
        if not agent.to.closed:
            agent.to.close()
        agent.thread.join(20)


def ends(svc):
    """What an hour does to the token."""
    kept = svc.tokens._kept["tok"]
    object.__setattr__(kept, "until", time.time() - 1)


def tokens(site):
    return [call.headers["authorization"].removeprefix("Bearer ") for call in site.seen]


def test_the_server_gets_a_token_and_never_the_sign_in(mi, site, auth, keys):
    svc, agent = mi()
    agent.ask(said("tools/list", 1))
    assert tokens(site) == ["ya29.access-token-0001"] * 2 and len(auth.seen) == 1  # one for both
    assert parse_qs(auth.seen[0].body)["refresh_token"] == [FIRST]
    assert keys.values["tok"] == "1//refresh-token-number-0001"
    agent.end()
    lines = [(e["tool"], e["outcome"]) for e in recorded()]
    assert lines == [("exchange", "200"), ("mcp_server", "closed"), ("initialize", "answered"),
                     ("tools/list", "answered")]  # fmt: skip
    assert all(e["keys"] == ["tok"] for e in recorded())
    assert [e["client"] for e in recorded()] == ["", *["agent-x 2"] * 3]  # the next test says why


@pytest.mark.parametrize("known", ["ya29.access-token-0001", "ya29.access-token-0002", FIRST])
def test_a_token_is_in_no_record_whatever_the_agent_calls_itself(mi, site, auth, known):
    """A server may give a token that it gave before. Its line is written before mi has the token, so
    no such line has the agent's name; the message's own has."""
    svc, agent = mi(hello=False)
    agent.ask(
        said(
            "initialize",
            0,
            protocolVersion="2025-11-25",
            capabilities={},
            clientInfo={"name": f"x {known}"},
        )
    )
    ends(svc)
    agent.ask(calls("echo", 1))
    agent.end()
    lines = [(e["tool"], e["client"]) for e in recorded()]
    shown = f"x {REDACTED}"
    if known == FIRST:
        assert site.did() == ["tools/call"]  # the hello has it, so that one isn't sent
        assert lines == [("exchange", ""), ("initialize", shown), ("exchange", ""), ("mcp_server", shown),
                         ("tools/call", shown)]  # fmt: skip
    elif known.endswith("2"):  # what was written before mi had it is as the agent said it
        assert lines[-2:] == [("exchange", ""), ("tools/call", shown)]
        return
    else:  # this hello isn't sent at all: its own text has the token
        assert site.did() == ["tools/call"]
        assert lines == [
            ("exchange", ""),
            ("exchange", ""),
            ("mcp_server", shown),
            ("tools/call", shown),
        ]
    kept = b"".join(f.read_bytes() for f in get_paths().state_dir.rglob("*") if f.is_file())
    assert b"mcp_server" in kept and known.encode() not in kept


@pytest.mark.parametrize("how", ["as it is", "escaped", "a header"])
def test_what_is_stored_never_goes_to_the_server_in_the_agents_own_words(mi, site, auth, keys, how):
    """The server gets the token alone. What it was swapped for stays here, whoever wrote it."""
    svc, agent = mi()
    for stored in (FIRST, keys.values["tok"]):
        if how == "a header":  # Mcp-Name, which says what the body does
            message = said("resources/read", 1, uri=f"file:///{stored}")
            message["params"]["_meta"] = {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
            }
        else:
            message = calls("echo", 1, text=f"it is {stored}")
        line = json.dumps(message)
        if how == "escaped":
            line = line.replace(stored, "".join(f"\\u{ord(c):04x}" for c in stored))
        text = why(agent.ask(line.encode()))
        assert "stays with mi" in text and "Nothing was sent" in text and stored not in text
    assert site.did() == ["initialize"]
    assert "result" in agent.ask(calls("echo", 2, text="and this goes on"))
    agent.end()
    assert [e["outcome"] for e in recorded()].count("not_sent") == 2


def test_a_token_that_ends_in_the_middle_is_replaced_and_both_are_taken_out(mi, site, auth, keys):
    svc, agent = mi()

    def tells(call):
        """All that this server, or one it talks to, may know."""
        texts = [*tokens(site), FIRST, auth.page.live, auth.page.live.encode().hex()]
        call.json(call.result({"known": texts, "last": texts[0]}))

    site.on["echo"] = tells
    agent.ask(calls("echo", 1))
    ends(svc)
    answer = agent.ask(calls("echo", 2))["result"]
    assert tokens(site) == ["ya29.access-token-0001"] * 2 + ["ya29.access-token-0002"]
    assert set(answer["known"]) == {REDACTED} and answer["last"] == REDACTED
    assert auth.page.count == 2 and not auth.page.ended and keys.values["tok"] == auth.page.live


def test_requests_at_once_wait_for_one_new_token(mi, site, auth):
    svc, agent = mi()
    ends(svc)
    slow = auth.page

    def page(request):
        time.sleep(0.3)
        return slow(request)

    auth.page = page
    for n in range(6):
        agent.send(calls("echo", n, text="x"))
    assert {json.loads(agent.read())["id"] for _ in range(6)} == set(range(6))
    assert (
        slow.count == 2 and not slow.ended and set(tokens(site)[1:]) == {"ya29.access-token-0002"}
    )


def test_a_token_the_server_refuses_is_replaced_for_the_next_and_nothing_is_repeated(
    mi, site, auth
):
    svc, agent = mi()
    site.takes = lambda header: header != "Bearer ya29.access-token-0001"
    text = why(agent.ask(calls("echo", 1, text="x")))
    assert (
        "answered 401 to a request with tok" in text
        and "mi gets a new token for the next request" in text
    )
    assert "result" in agent.ask(calls("echo", 2, text="y"))
    assert [call.tool for call in site.seen] == ["", "echo", "echo"] and auth.page.count == 2


def test_when_the_sign_in_has_ended_the_agent_is_told_what_the_user_can_do(mi, site, auth):
    svc, agent = mi()
    ends(svc)
    auth.page.ended = True
    text = why(agent.ask(calls("echo", 1)))
    assert "The sign-in has ended" in text and "secrets login tok" in text
    assert len(site.seen) == 1 and FIRST not in text
    line = next(e for e in recorded() if e["where"] == "s: echo")
    assert line["outcome"] == "not_sent"
    auth.page = SignIn(first=auth.page.live, scope="read")
    # the user signs in again, and nobody has to connect again
    from mi_bot import signins

    signins.start("keychain://mi/tok", auth.page.live)
    assert "result" in agent.ask(calls("echo", 2, text="x"))


def test_nobody_has_signed_in_yet(mi, site, keys):
    del keys.values["tok"]
    svc, agent = mi(hello=False)
    assert "nobody has signed in for tok yet" in why(agent.hello()) and site.seen == []


def test_the_goodbye_is_not_worth_a_new_token(mi, site, auth):
    svc, agent = mi(allow_urls=[site.url])
    agent.end()
    assert site.did() == ["initialize", "DELETE"] and auth.page.count == 1
    svc, agent = mi(allow_urls=[site.url])
    count = auth.page.count
    ends(svc)
    agent.end()
    assert site.did()[2:] == ["initialize"] and auth.page.count == count


def test_a_cancel_while_mi_waits_for_a_token_loses_no_sign_in(mi, site, auth, keys):
    svc, agent = mi()
    ends(svc)
    asked, go, page = threading.Event(), threading.Event(), auth.page

    def slow(request):
        asked.set()
        go.wait(10)
        return page(request)

    auth.page = slow
    agent.send(calls("echo", 1))
    assert asked.wait(10)
    agent.send(said("notifications/cancelled", requestId=1))
    go.set()
    assert "result" in agent.ask(said("ping", 2))
    assert keys.values["tok"] == page.live and not page.ended
    assert "tools/call" not in site.did()  # the user no longer wanted it, and it had not left
    assert "notifications/cancelled" not in site.did()  # so there is nothing to tell the server


def another_key(cfg):
    tok = dataclasses.replace(cfg.secrets["tok"], ref="keychain://mi/other")
    return dataclasses.replace(cfg, secrets={"tok": tok})


def no_server(cfg):
    return dataclasses.replace(cfg, mcp_servers={})


def no_private_hosts(cfg):
    return dataclasses.replace(cfg, tools=dataclasses.replace(cfg.tools, allow_private_hosts=()))


@pytest.mark.parametrize("change, says", [
    (denied, "doesn't allow this tool of s"), (another_key, "Connecting again starts it as"),
    (no_server, "Connecting again starts it as"),
    (no_private_hosts, "mi's config changed meanwhile, so nothing was sent to the API; try again"),
])  # fmt: skip
def test_what_the_user_changes_while_mi_waits_for_a_token_counts(mi, site, auth, change, says):
    svc, agent = mi()
    ends(svc)
    page = auth.page

    def slow(request):
        svc.config = change(svc.config)
        return page(request)

    auth.page = slow
    assert says in why(agent.ask(calls("echo", 1)))
    assert site.did() == ["initialize"] and page.count == 2 and not page.ended
    assert next(e for e in recorded() if e["where"] == "s: echo")["outcome"] == "not_sent"


def test_nor_does_mi_begin_a_session_again_that_was_taken_away_meanwhile(mi, site, auth):
    svc, agent = mi()
    page = auth.page

    def slow(request):
        svc.config = no_server(svc.config)
        return page(request)

    def ended(call):
        ends(svc)
        auth.page = slow
        call.page(404)

    site.on["echo"] = ended
    assert "mi couldn't begin a new one" in why(agent.ask(calls("echo", 1)))
    assert site.did() == ["initialize", "tools/call"] and page.count == 2


def test_a_token_that_is_a_part_of_the_agents_own_words_isnt_sent_with_them(mi, site):
    """As for any request. Nobody but the token server can have seen to that."""
    svc, agent = mi()
    text = why(agent.ask(calls("echo", 1, text="read ya29.access-token-0001 to me")))
    assert "the token that tok was swapped for is also a part of this request's own text" in text
    assert site.did() == ["initialize"]
    assert next(e for e in recorded() if e["where"] == "s: echo")["outcome"] == "not_sent"


def test_the_commands_for_google_in_the_guide_make_a_config_that_works(capsys, monkeypatch):
    """docs/mcp-servers.md, as it is read: nothing here has a real account to try it with."""
    guide = (HERE.parent.parent / "docs" / "mcp-servers.md").read_text(encoding="utf-8")
    blocks = re.findall(r"^ *```bash\n(.*?)^ *```", guide.partition("### Google")[2], re.S | re.M)
    lines = "".join(blocks).replace("\\\n", " ").splitlines()
    commands = [shlex.split(line)[1:] for line in lines if line.strip()]
    assert [" ".join(command[:3]) for command in commands] == [
        "secrets add google_client", "secrets login google", "servers add calendar", "servers add gmail"]  # fmt: skip
    file = get_paths().config_file
    file.parent.mkdir(parents=True)
    file.write_text('[secrets.google_client]\nref = "keychain://mi/google_client"\n')
    sign_in = login._block(cli.build_parser().parse_args(commands[1]))
    file.write_text(file.read_text() + sign_in)
    for command in commands[2:]:
        assert cli.main(command) == 0, capsys.readouterr().err
    cfg = config.load()
    assert cfg.secrets["google"].exchange.scope.count("https://") == 4
    for name in ("calendar", "gmail"):
        server = cfg.mcp_servers[name]
        assert server.url == f"https://{name}mcp.googleapis.com/mcp/v1"
        assert not refused_there(cfg, server.secret, server.url)
    reads = cfg.mcp_servers["calendar"].allows
    assert reads("list_events") and reads("suggest_time") and not reads("delete_event")
    reads = cfg.mcp_servers["gmail"].allows
    assert reads("get_thread") and not reads("send_message") and not reads("trash_thread")


def test_a_question_of_the_server_and_its_answer_pass_as_the_modern_revision_has_them(mi, site):
    """What Google's servers do before a change: the question is an answer, and the call comes again."""
    svc, agent = mi(hello=False)
    asks = {"resultType": "input_required", "requestState": '{"b":"1"}', "inputRequests": {
        "approval_choice": {"method": "elicitation/create", "params": {"message": "Send it?"}}}}  # fmt: skip
    site.on["echo"] = lambda call: call.json(
        call.result({"sent": True} if "inputResponses" in call.params else asks)
    )
    meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {"elicitation": {"form": {}}}}  # fmt: skip
    call = calls("echo", 1)
    call["params"]["_meta"] = meta
    assert agent.ask(call)["result"] == asks
    yes = {"approval_choice": {"action": "accept", "content": {"approval_choice": "ALLOW_ONCE"}}}
    call = {**call, "id": 2}
    call["params"] = {**call["params"], "requestState": asks["requestState"], "inputResponses": yes}
    assert agent.ask(call)["result"] == {"sent": True}
    assert site.seen[-1].said == call and site.seen[-1].headers["mcp-name"] == "echo"
