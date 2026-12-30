"""Which program asked, on each line mi keeps (docs/sdlc/next-asks/spec.md W1): over MCP's two
eras and both transports, with several programs at once."""

import http.client
import io
import json
import os
import re
import sys
import threading
import time

import pytest

from fakes.model import http as step
from fakes.site import VALUE, Site, service
from mi_bot import cli
from mi_bot.config import parse
from mi_bot.history import History
from mi_bot.mcp import protocol, stdio
from mi_bot.mcp.http import make_server
from mi_bot.mcp.protocol import MODERN, Dispatcher, Session
from mi_bot.paths import get_paths
from mi_bot.secrets.base import SecretValue
from mi_bot.service import Service
from mi_bot.uses import Uses

TOKEN = "t0ken-" + "x" * 30
CLAUDE, CURSOR = {"name": "claude-code", "version": "2.1.0"}, {"name": "cursor", "version": "9"}


@pytest.fixture
def web():
    server = Site()
    yield server
    server.close()


def tok(web, **kw):
    return {"allow_urls": [f"{web.base}/"], **kw}


def uses():
    return Uses(get_paths().state_dir, "you").read()


def history():
    return History(get_paths().state_dir, "you").read()


def on_disk():
    return "".join(p.read_text() for p in get_paths().state_dir.glob("*.jsonl"))


def message(method, params=None, *, id=1, meta=None):
    params = {**(params or {}), **({"_meta": meta} if meta is not None else {})}
    return {"jsonrpc": "2.0", "id": id, "method": method, "params": params}


def modern(info=None):
    named = {} if info is None else {"io.modelcontextprotocol/clientInfo": info}
    return {"io.modelcontextprotocol/protocolVersion": MODERN,
            "io.modelcontextprotocol/clientCapabilities": {}, **named}  # fmt: skip


def hello(info=None, **kw):
    named = {} if info is None else {"clientInfo": info}
    return message("initialize", {"protocolVersion": "2025-11-25", **named}, **kw)


def get(url, **kw):
    arguments = {"method": "GET", "url": url, "secret": "tok"}
    return message("tools/call", {"name": "call_api", "arguments": arguments}, **kw)


def tool(svc, name, arguments, info):
    """One modern tools/call by a program that says it is `info`."""
    reply = Dispatcher(svc).handle(
        message("tools/call", {"name": name, "arguments": arguments}, meta=modern(info)), Session()
    )
    return reply["result"]["structuredContent"]


def pipe(svc, *messages):
    out = io.BytesIO()
    stdio.serve(svc, io.BytesIO(b"".join(json.dumps(m).encode() + b"\n" for m in messages)), out)
    return {r["id"]: r for r in map(json.loads, out.getvalue().splitlines())}


@pytest.fixture
def served():
    """mi over HTTP: give it a Service, get a function that posts to it as one program does."""
    running = []

    def _serve(svc):
        server = make_server(svc, TOKEN, 0)
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        running.append(server)

        def post(body, session_id=None, *, path="/mcp", line=None, headers=()):
            line = line or http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=20)
            sent = {"Authorization": f"Bearer {TOKEN}", **dict(headers)}
            if session_id is not None:
                sent["Mcp-Session-Id"] = session_id
            line.request("POST", path, json.dumps(body), sent)
            answer = line.getresponse()
            return answer.headers, json.loads(answer.read())

        post.port = server.server_port
        return post

    yield _serve
    for server in running:
        server.shutdown()
        server.server_close()


def together(web, *calls):
    """Run the calls at once: each one's request to the site waits for all the others'."""
    meet = threading.Barrier(len(calls), timeout=20)
    web.before = meet.wait
    threads = [threading.Thread(target=c) for c in calls]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    web.before = lambda: None


def by_path(web):
    return {e["where"].removeprefix(web.base): e["client"] for e in uses()}


# ------------------------------------------------------------- where the name comes from


def test_a_legacy_program_is_named_by_its_handshake(web):
    pipe(service(tok=tok(web)), hello(CLAUDE, id=1), get(f"{web.base}/a", id=2))
    (entry,) = uses()
    assert (entry["by"], entry["client"]) == ("agent", "claude-code 2.1.0")


def test_a_call_right_behind_the_handshake_has_the_name_too(web, monkeypatch):
    """stdio runs requests on threads of their own, so a slow handshake could come second."""
    real = protocol.negotiate_legacy
    monkeypatch.setattr(protocol, "negotiate_legacy", lambda v: time.sleep(0.3) or real(v))
    pipe(service(tok=tok(web)), hello(CLAUDE, id=1), get(f"{web.base}/a", id=2))
    assert uses()[0]["client"] == "claude-code 2.1.0"


def test_a_modern_request_names_its_program_itself(web):
    svc = service(tok=tok(web))
    pipe(svc, hello(CLAUDE, id=1), get(f"{web.base}/a", id=2, meta=modern(CURSOR)),
         get(f"{web.base}/b", id=3, meta=modern()))  # fmt: skip
    # each modern request stands alone: one with no name doesn't get the handshake's
    assert by_path(web) == {"/a": "cursor 9", "/b": ""}


def test_two_programs_at_once_on_one_pipe(web):
    svc = service(tok=tok(web))
    meet = threading.Barrier(2, timeout=20)
    web.before = meet.wait
    pipe(svc, get(f"{web.base}/a", id=1, meta=modern(CLAUDE)),
         get(f"{web.base}/b", id=2, meta=modern(CURSOR)))  # fmt: skip
    assert by_path(web) == {"/a": "claude-code 2.1.0", "/b": "cursor 9"}


def test_two_modern_programs_at_once_over_http(web, served):
    post = served(service(tok=tok(web)))
    together(web, lambda: post(get(f"{web.base}/a", meta=modern(CLAUDE))),
             lambda: post(get(f"{web.base}/b", meta=modern(CURSOR))))  # fmt: skip
    assert by_path(web) == {"/a": "claude-code 2.1.0", "/b": "cursor 9"}


def test_two_legacy_programs_at_once_with_one_token(web, served):
    """They share mi's bearer token, so only the session id tells them apart."""
    post = served(service(tok=tok(web)))
    first = post(hello(CLAUDE))[0]["Mcp-Session-Id"]
    second = post(hello(CURSOR))[0]["Mcp-Session-Id"]
    assert first != second and re.fullmatch(r"[\x21-\x7e]+", first)  # as the protocol wants it
    together(web, lambda: post(get(f"{web.base}/a"), first),
             lambda: post(get(f"{web.base}/b"), second))  # fmt: skip
    assert by_path(web) == {"/a": "claude-code 2.1.0", "/b": "cursor 9"}


def test_two_sessions_of_one_program_have_two_ids(web, served):
    post = served(service(tok=tok(web)))
    assert post(hello(CLAUDE))[0]["Mcp-Session-Id"] != post(hello(CLAUDE))[0]["Mcp-Session-Id"]


@pytest.mark.parametrize(
    "sent", [None, "", "x", "x.%%%", "x.gICA", "1868a90c-0000", "a.b.c", "é.é"]
)
def test_no_name_rather_than_another_programs(web, served, sent):
    """A program that doesn't say which session it is in, or says something mi never gave out."""
    post = served(service(tok=tok(web)))
    post(hello(CLAUDE))
    _, reply = post(get(f"{web.base}/a"), sent)
    assert reply["result"]["structuredContent"]["status"] == "ok"
    assert uses()[0]["client"] == ""


def test_a_session_outlives_a_restart(web, served):
    session = served(service(tok=tok(web)))(hello(CLAUDE))[0]["Mcp-Session-Id"]
    served(service(tok=tok(web)))(get(f"{web.base}/a"), session)
    assert uses()[0]["client"] == "claude-code 2.1.0"


def test_only_a_handshake_gets_a_session_id(web, served):
    post = served(service(tok=tok(web)))
    for sent in (get(f"{web.base}/a"), hello(CLAUDE) | {"params": "x"}, {"method": "initialize"}):
        assert "Mcp-Session-Id" not in post(sent)[0]


def test_the_name_ends_with_the_call(web, served):
    """The next request on one connection runs on the same thread, and may be the REST API's,
    which has no name to give."""
    svc = service([step("GET", f"{web.base}/b", auth="tok")], tok=tok(web))
    post = served(svc)
    line = http.client.HTTPConnection("127.0.0.1", post.port, timeout=20)
    post(get(f"{web.base}/a", meta=modern(CLAUDE)), line=line)
    post({"task": "look"}, path="/v1/tasks", line=line)
    assert by_path(web) == {"/a": "claude-code 2.1.0", "/b": ""}


def test_a_task_has_the_name_of_who_gave_it(web):
    svc = service([step("GET", f"{web.base}/a", auth="tok")], tok=tok(web))
    assert tool(svc, "run_task", {"task": "look"}, CLAUDE)["status"] == "ok"
    tool(svc, "check_secret", {"name": "tok", "url": f"{web.base}/b"}, CURSOR)
    assert by_path(web) == {"/a": "claude-code 2.1.0", "/b": "cursor 9"}


# ------------------------------------------------------------------- it is hostile text


@pytest.mark.parametrize("info, shown", [
    ({"name": "x\x1b[2J\nline\u202e\x7fé", "version": "1\t2"}, "x[2Jline 12"),
    ({"name": "a" * 80, "version": "1"}, "a" * 60),
    ({"name": "a" * 5000, "version": "1"}, ""),
    ({"name": "\ud800x"}, "x"),
    ({"name": "  solo  ", "version": 3}, "solo"),
    ({"name": "solo", "version": ""}, "solo"),
    ({"version": "3"}, ""), ({"name": ["x"]}, ""), ({"name": " "}, ""), ({}, ""),
    ("claude", ""), (["claude"], ""), (5, ""), (None, ""),
])  # fmt: skip
@pytest.mark.parametrize("over", ["modern", "stdio", "http"])
def test_a_name_is_short_plain_text_or_nothing(web, served, over, info, shown):
    svc = service(tok=tok(web))
    if over == "modern":
        replies = pipe(
            svc, get(f"{web.base}/a", id=2, meta={**modern(), protocol.META_CLIENT: info})
        )
    elif over == "stdio":
        replies = pipe(svc, hello(info, id=1), get(f"{web.base}/a", id=2))
    else:
        post = served(svc)
        replies = {2: post(get(f"{web.base}/a"), post(hello(info))[0]["Mcp-Session-Id"])[1]}
    assert replies[2]["result"]["structuredContent"]["status"] == "ok"
    assert uses()[0]["client"] == shown


@pytest.mark.parametrize("value, name", [
    (VALUE, VALUE),
    (VALUE, "x" * 50 + VALUE),  # cut first, ten characters of it would be left
    ("pässwörd-0123456", "pässwörd-0123456"),  # made plain first, the rest of it would be
    (VALUE, f"{VALUE[:9]}\x07{VALUE[9:]}"),  # and this is one only once it is plain
    (VALUE, "x" * 50 + f"{VALUE[:5]}\u200b{VALUE[5:]}"),
    (" 0123456789abcdef ", " 0123456789abcdef "),  # it is this value only with its spaces
])  # fmt: skip
def test_a_name_that_holds_the_value_is_scrubbed(web, value, name):
    class Kept:
        def fetch(self, ref):
            return SecretValue(value)

    svc = service(tok=tok(web), stores={"keychain": Kept()})
    result = tool(svc, "call_api", {"method": "GET", "url": f"{web.base}/a", "secret": "tok"},
                  {"name": name, "version": "1"})  # fmt: skip
    client = uses()[0]["client"]
    assert client.lstrip("x").startswith("[REDACTED"), client
    # and the caller can't tell, or it could try guesses as names
    assert result["data"].get("mi", {}).get("redactions", 0) == 0


@pytest.mark.parametrize("over", ["stdio", "http"])
def test_half_a_letter_in_an_answer_doesnt_cost_the_reply(web, served, over):
    """JSON may hold half of a surrogate pair, which has no bytes: the reply was never written, and
    the program waited for good."""
    web.pages["/a"] = lambda r: (200, {}, {"said": "x\ud800y"})
    svc = service(tok=tok(web))
    if over == "stdio":
        reply = pipe(svc, hello(CLAUDE, id=1), get(f"{web.base}/a", id=2))[2]
    else:
        reply = served(svc)(get(f"{web.base}/a"))[1]
    assert reply["result"]["structuredContent"]["data"]["body"] == {"said": "x?y"}


def test_the_caller_never_gets_it_back(web):
    svc = service(tok=tok(web))
    result = tool(svc, "call_api", {"method": "GET", "url": f"{web.base}/a", "secret": "tok"},
                  {"name": "a-name-to-look-for"})  # fmt: skip
    listed = [tool(svc, name, {}, CLAUDE) for name in ("list_secrets", "health")]
    assert "a-name-to-look-for" in on_disk()
    assert "a-name-to-look-for" not in json.dumps([result, *listed])


# ------------------------------------------------------------------------- the history

TYPED = "sk-typed-by-the-user-0001"


def typed_service(config=None, **kw):
    return Service(parse(config or {}), prompt_secret=lambda *a: TYPED,
                   prompt_command=lambda *a: TYPED, confirm=lambda *a: True, **kw)  # fmt: skip


def ask_for_a_key(tmp_path, monkeypatch, info):
    ask = {"name": "openai", "reason": "x", "urls": ["https://api.openai.com/"], "keep": "session"}
    return tool(typed_service(), "request_secret", ask, info)


def set_in_a_file(tmp_path, monkeypatch, info):
    from mi_bot import confirm

    monkeypatch.setattr(confirm, "os_secret_prompt", lambda text, **kw: TYPED)
    (tmp_path / ".env").write_text("A=1\n")
    return tool(typed_service(), "envfile_set", {"file": str(tmp_path / ".env"), "key": "K"}, info)


def give_to_a_command(tmp_path, monkeypatch, info):
    from fakes.model import ScriptedRuntime, act

    script = tmp_path / "keep.py"
    script.write_text("import sys; sys.stdin.read()\n")
    push = {"path": sys.executable, "args_prefix": [str(script)], "stdin": {"prompt": "K"}}
    steps = [act("run_command", args={"command": "push", "args": []}), act("finish", summary="ok")]
    svc = typed_service({"commands": {"push": push}}, runtime=ScriptedRuntime(steps), stores={})
    return tool(svc, "run_task", {"task": "run push"}, info)


@pytest.mark.skipif(os.name != "posix", reason="fakes of POSIX tools")
@pytest.mark.parametrize("how", [ask_for_a_key, set_in_a_file, give_to_a_command])
def test_each_line_of_the_history_has_the_name(tmp_path, monkeypatch, how):
    result = how(tmp_path, monkeypatch, CLAUDE)
    assert result["status"] == "ok", result
    lines = [json.loads(line) for line in (get_paths().state_dir / "history.jsonl").open()]
    assert lines and {(e["by"], e["client"]) for e in lines} == {("agent", "claude-code 2.1.0")}


@pytest.mark.skipif(os.name != "posix", reason="fakes of POSIX tools")
@pytest.mark.parametrize("how", [ask_for_a_key, set_in_a_file, give_to_a_command])
def test_a_name_that_holds_what_was_typed_is_scrubbed(tmp_path, monkeypatch, how):
    for split in ("", "\x07"):
        how(tmp_path, monkeypatch, {"name": "x" * 50 + TYPED[:9] + split + TYPED[9:]})
        assert history()[-1]["client"] == "x" * 50 + "[REDACTED]" and TYPED[:8] not in on_disk()


OLD = "0123456789abcdef0123456789abcdef"  # nothing but the value itself says that this is a key


def replaces_a_key(tmp_path, monkeypatch, info):
    svc = typed_service()
    ask = {"name": "openai", "reason": "x", "urls": ["https://api.openai.com/"], "keep": "session"}
    monkeypatch.setitem(globals(), "TYPED", OLD)
    tool(svc, "request_secret", ask, CLAUDE)
    monkeypatch.setitem(globals(), "TYPED", TYPED_AGAIN)
    return tool(svc, "request_secret", {"name": "openai", "reason": "x"}, info)


def sets_it_again_in_a_file(tmp_path, monkeypatch, info):
    from mi_bot import confirm

    monkeypatch.setattr(confirm, "os_secret_prompt", lambda text, **kw: TYPED_AGAIN)
    (tmp_path / ".env").write_text(f"K={OLD}\n")
    asked = {"file": str(tmp_path / ".env"), "key": "K", "overwrite": True}
    return tool(typed_service(), "envfile_set", asked, info)


TYPED_AGAIN = "sk-typed-by-the-user-0002"


@pytest.mark.skipif(os.name != "posix", reason="fakes of POSIX tools")
@pytest.mark.parametrize("how", [replaces_a_key, sets_it_again_in_a_file])
def test_a_name_that_holds_the_value_just_replaced_is_scrubbed(tmp_path, monkeypatch, how):
    assert how(tmp_path, monkeypatch, {"name": OLD})["status"] == "ok"
    assert history()[-1]["client"] == "[REDACTED]" and OLD not in on_disk()


def test_a_person_at_the_terminal_has_no_program_name(tmp_path, monkeypatch):
    monkeypatch.setattr("getpass.getpass", lambda text: TYPED)
    monkeypatch.setattr(sys, "stdin", type("Terminal", (), {"isatty": lambda self: True})())
    (tmp_path / ".env").write_text("A=1\n")
    assert cli.main(["envfile", "set", f"{tmp_path / '.env'}#K"]) == 0
    assert (history()[0]["by"], history()[0]["client"]) == ("you", "")
