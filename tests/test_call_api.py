"""One request with a key and no model (docs/sdlc/direct-calls/spec.md C), over MCP."""

import dataclasses
import json
import os
import subprocess
import sys
import threading
import time

import pytest
from test_changes import User

from fakes.site import VALUE, Site, Store, service
from mi_bot import config
from mi_bot.mcp.protocol import Dispatcher, Session
from mi_bot.paths import get_paths
from mi_bot.secrets.base import SecretValue
from mi_bot.service import Service
from mi_bot.uses import Uses


@pytest.fixture
def web():
    server = Site()
    yield server
    server.close()


def key(web, *entries, **kw):
    return {"allow_urls": [e.format(web.base) for e in entries or ("{}/",)], **kw}


def call(svc, method="GET", url="", *, session=None, req_id=1, **args):
    """As an agent does: tools/call, through the dispatcher."""
    arguments = {"method": method, "url": url, "secret": "tok", **args}
    reply = Dispatcher(svc).handle({"jsonrpc": "2.0", "id": req_id, "method": "tools/call",
        "params": {"name": "call_api", "arguments": arguments}}, session or Session())  # fmt: skip
    assert VALUE not in json.dumps(reply)
    return reply["result"]["structuredContent"]


def recorded():
    return Uses(get_paths().state_dir, "you").read()


# --------------------------------------------------------------------- C1 to C3, a call


def test_a_call_needs_no_model_and_shows_no_key(web):
    web.pages["/me"] = (200, {}, {"login": "ann", "you_sent": f"Bearer {VALUE}"})
    svc = service(tok=key(web))
    result = call(svc, url=f"{web.base}/me?q=1", headers={"X-Page": "2"})
    assert result["status"] == "ok" and result["data"]["status"] == 200
    assert result["data"]["body"]["login"] == "ann"
    assert "[REDACTED]" in result["data"]["body"]["you_sent"]
    (seen,) = web.seen
    assert seen.headers["authorization"] == f"Bearer {VALUE}" and seen.headers["x-page"] == "2"
    assert seen.path == "/me?q=1"
    assert svc._runner is None  # nothing that would start a model was even made
    (entry,) = recorded()
    assert (entry["tool"], entry["keys"], entry["where"]) == ("call_api", ["tok"], f"{web.base}/me")


@pytest.mark.parametrize("args, body, kind", [
    ({"json": {"a": [1, "é"]}}, '{"a": [1, "\\u00e9"]}', "application/json"),
    ({"json": [1, 2]}, "[1, 2]", "application/json"),
    ({"body": "a=1", "headers": {"Content-Type": "application/x-www-form-urlencoded"}}, "a=1",
     "application/x-www-form-urlencoded"),
])  # fmt: skip
def test_a_body_goes_as_written(web, args, body, kind):
    call(service(tok=key(web), confirm=User()), "POST", f"{web.base}/x", **args)
    assert web.seen[0].body == body and web.seen[0].headers["content-type"] == kind


def test_a_key_that_a_site_writes_in_capitals_is_not_shown(web):
    capitals = VALUE.upper()
    web.pages["/me"] = (200, {}, {"id": capitals, capitals: 1, "text": f"<{capitals}>"})
    result = call(service(tok=key(web)), url=f"{web.base}/me")
    assert result["data"]["status"] == 200 and capitals not in json.dumps(result)


@pytest.mark.parametrize("args, code", [
    ({"method": "get"}, "bad_args"), ({"method": "TRACE"}, "bad_args"), ({"url": ""}, "bad_args"),
    ({"url": 5}, "bad_args"), ({"secret": ""}, "bad_args"), ({"secret": None}, "bad_args"),
    ({"secret": "nope"}, "unknown_secret"), ({"extra": 1}, "bad_args"),
    ({"json": {}, "body": ""}, "bad_args"), ({"json": "text"}, "bad_args"), ({"body": {}}, "bad_args"),
    ({"headers": {"A": 1}}, "bad_args"), ({"headers": {"Authorization": "x"}}, "bad_header"),
    ({"url": "https://evil.example/"}, "url_not_allowed"),
    ({"method": "POST", "json": {"k": "{{secret:tok}}"}}, "secret_in_body"),
    ({"method": "POST", "body": "{{ secret:tok }}"}, "secret_in_body"),
    ({"url": "{}/?k={{secret:tok}}"}, "secret_in_url"),
    ({"url": "{}/?k=" + VALUE}, None), ({"method": "POST", "body": "x" * 200_001}, "body_too_long"),
])  # fmt: skip
def test_what_it_refuses_sends_nothing(web, args, code):
    args = {"url": f"{web.base}/x", **args}
    if isinstance(args["url"], str):
        args["url"] = args["url"].replace("{}", web.base)
    user = User()
    svc = service(tok=key(web, inject=["auth", "body"]), confirm=user)
    if code is None:  # the agent can't know the value: once mi has read it, typing it is caught
        assert call(svc, **args)["data"].get("status") == 200
        return
    result = call(svc, **args)
    assert result["data"]["error"] == code and web.seen == [] and user.shown == []


def test_an_error_keeps_the_sites_words(web):
    web.pages["/x"] = (422, {}, {"message": "title is needed"})
    result = call(service(tok=key(web)), url=f"{web.base}/x")
    assert result["status"] == "error" and result["data"]["error"] == "http_status"
    assert (
        result["data"]["body"] == {"message": "title is needed"} and result["data"]["status"] == 422
    )


def test_a_refused_key_says_what_renews_it(web):
    web.pages["/x"] = (401, {}, {})
    result = call(service(tok=key(web)), url=f"{web.base}/x")
    assert "request_secret asks the user for a new value" in result["summary"]
    assert result["data"]["mi"]["rejected"][0]["secret"] == "tok"


def test_a_credential_in_the_answer_has_no_handle(web):
    web.pages["/t"] = (200, {}, {"access_token": "aB3xK9mQ2pL7wR5tY8nZ"})
    result = call(service(tok=key(web)), url=f"{web.base}/t")
    assert result["data"]["body"] == {"access_token": "[REDACTED]"}
    assert result["data"]["mi"]["redactions"] >= 1


def test_response_status_still_withholds_the_body(web):
    web.pages["/me"] = (200, {}, {"card": "4242", "name": "ann"})
    result = call(service(tok=key(web, response="status")), url=f"{web.base}/me")
    assert "body" not in result["data"] and result["data"]["keys"] == ["card", "name"]


def test_a_name_that_is_the_value_is_not_repeated(web):
    class Same(Store):
        def fetch(self, ref):
            return SecretValue("hunter2pass")

    svc = service(hunter2pass=key(web), stores={"keychain": Same()})
    web.pages["/x"] = (401, {}, {})
    assert "hunter2pass" not in json.dumps(call(svc, url=f"{web.base}/x", secret="hunter2pass"))


def test_a_key_of_an_env_file(web, tmp_path):
    file = tmp_path / ".env"
    file.write_text("API=an-env-files-own-key-1\n")
    svc = service(tok=key(web))
    entry = config.parse(
        {"envfiles": {"app": {"path": str(file), "allow_urls": ["https://x.example/"]}}}
    )
    entry = dataclasses.replace(entry.envfiles["app"], allow_urls=(f"{web.base}/",))
    svc.config = dataclasses.replace(svc.config, envfiles={"app": entry})
    assert call(svc, url=f"{web.base}/x", secret="app.API")["status"] == "ok"
    assert web.seen[0].headers["authorization"] == "Bearer an-env-files-own-key-1"
    assert call(svc, url=f"{web.base}/x", secret="app")["data"]["error"] == "unknown_secret"


# --------------------------------------------------------------- C4, when nobody answers


@pytest.mark.parametrize("method, code", [("GET", "network"), ("POST", "outcome_unknown")])
def test_a_change_with_no_answer_may_have_arrived(web, monkeypatch, method, code):
    from mi_bot import net

    monkeypatch.setattr(
        net, "exchange", lambda *a, **k: (_ for _ in ()).throw(ConnectionResetError(VALUE))
    )
    result = call(service(tok=key(web), confirm=User()), method, f"{web.base}/x")
    assert result["data"]["error"] == code
    assert ("check before you repeat it" in result["summary"]) is (method == "POST")


def test_a_change_that_never_left_didnt_happen(web):
    base = web.base
    web.close()
    result = call(service(tok={"allow_urls": [f"{base}/"]}, confirm=User()), "POST", f"{base}/x")
    assert result["data"]["error"] == "network"


@pytest.mark.parametrize("code, error", [(303, "network"), (307, "outcome_unknown")])
def test_what_a_redirect_that_fails_leaves_known(web, code, error):
    """After a 303 the change is done and a page is missing. A 307 sent the change again."""
    web.pages["/x"] = (code, {"Location": "/gone"}, {})
    svc = service(tok=key(web, confirm=False))
    from mi_bot import net

    real = net.exchange

    def once(method, url, *a, **k):
        if url.endswith("/gone"):
            raise ConnectionResetError
        return real(method, url, *a, **k)

    net.exchange, result = once, None
    try:
        result = call(svc, "POST", f"{web.base}/x")
    finally:
        net.exchange = real
    assert result["data"]["error"] == error and result["data"].get("redirected_with") == code


# --------------------------------------------------------------------- C5, who decides


@pytest.mark.parametrize("entry, confirm, method, asked", [
    ("{}/", None, "GET", None), ("{}/", None, "POST", "change"), ("GET {}/", None, "GET", None),
    ("POST {}/", None, "POST", None), ("{}/", False, "POST", None), ("{}/", True, "GET", "call"),
    ("{}/", True, "POST", "change"), ("{}/", "changes", "GET", None), ("{}/", "changes", "POST", "change"),
    ("POST {}/", "changes", "POST", "change"),
])  # fmt: skip
def test_a_change_asks_unless_the_config_decided(web, entry, confirm, method, asked):
    user = User()
    kw = {} if confirm is None else {"confirm": confirm}
    result = call(service(tok=key(web, entry, **kw), confirm=user), method, f"{web.base}/x")
    assert result["status"] == "ok" and len(web.seen) == 1
    kinds = {"change": ["change"], "call": ["call_api"], None: []}
    assert [t for t, _, _ in user.shown] == kinds[asked]


def test_run_task_asks_as_it_did(web):
    """F2 is for call_api: a config that says nothing means in run_task what it always has."""
    from fakes.model import http

    user = User()
    svc = service([http("POST", f"{web.base}/x", auth="tok")], tok=key(web), confirm=user)
    assert svc.run_task({"task": "look"})["status"] == "ok" and user.shown == []


@pytest.mark.parametrize("answer", [False, None])
def test_no_yes_nothing_sent(web, answer):
    result = call(service(tok=key(web), confirm=User(answer)), "DELETE", f"{web.base}/x")
    assert result["status"] == "needs_user" and web.seen == []


def test_a_read_in_disguise_is_refused_where_the_config_is_silent(web):
    svc = service(tok=key(web), confirm=User())
    result = call(svc, url=f"{web.base}/x", headers={"X-HTTP-Method-Override": "DELETE"})
    assert result["data"]["error"] == "method_override" and web.seen == []


def test_a_key_taken_away_during_the_dialog_isnt_used(web, tmp_path):
    path = get_paths().config_file
    path.parent.mkdir(parents=True, exist_ok=True)
    text = '[secrets.tok]\nref = "keychain://mi/tok"\nallow_urls = ["https://a.example/"]\n'
    path.write_text(text)
    user = User()
    user.during = lambda: path.write_text(text.replace("a.example", "b.example"))
    svc = Service(config.load(), stores={"keychain": Store()}, confirm=user,
                  resolver=lambda h, p: pytest.fail("got as far as looking the site up"))  # fmt: skip
    result = call(svc, "POST", "https://a.example/x")
    assert result["data"]["error"] == "changed_meanwhile"


# ------------------------------------------------------------- C6, C7, C8 and cancelling


def test_a_call_cancelled_during_its_dialog_sends_nothing(web):
    session, user = Session(), User()
    svc = service(tok=key(web), confirm=user)
    user.during = lambda: Dispatcher(svc).handle(
        {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 7}}, session)  # fmt: skip
    result = call(svc, "POST", f"{web.base}/x", session=session, req_id=7)
    assert result["data"]["error"] == "cancelled" and web.seen == [] and session.cancels == {}


def test_it_doesnt_wait_for_a_task_and_an_open_question_holds_up_no_read(web):
    """A task has the lock, and more changes than there are places wait for the user."""
    answer = threading.Event()
    svc = service(tok=key(web), confirm=lambda *a: answer.wait(10))
    svc._task_lock.acquire()
    waiting = [threading.Thread(target=call, args=(svc, "POST", f"{web.base}/w")) for _ in range(6)]
    [t.start() for t in waiting]
    assert call(svc, url=f"{web.base}/r")["status"] == "ok" and web.did() == ["GET /r"]
    answer.set()
    [t.join() for t in waiting]
    assert web.did().count("POST /w") == 6


def test_only_four_requests_are_on_their_way_at_once(web):
    now, most, lock = [0], [0], threading.Lock()

    def arrive():
        with lock:
            now[0] += 1
            most[0] = max(most[0], now[0])
        time.sleep(0.05)
        with lock:
            now[0] -= 1

    web.before = arrive
    svc = service(tok=key(web))
    calls = [threading.Thread(target=call, args=(svc, "GET", f"{web.base}/r")) for _ in range(12)]
    [t.start() for t in calls]
    [t.join() for t in calls]
    assert len(web.seen) == 12 and most[0] <= 4
    svc.config = dataclasses.replace(
        svc.config, limits=dataclasses.replace(svc.config.limits, queue_seconds=0)
    )
    for _ in range(4):
        svc._calls.acquire()
    assert call(svc, url=f"{web.base}/r")["data"]["error"] == "busy" and len(web.seen) == 12


def tools(svc):
    reply = Dispatcher(svc).handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, Session())
    return [t["name"] for t in reply["result"]["tools"]]


def test_it_can_be_turned_off(web):
    svc = service(tok=key(web), security={"agent_call_api": False})
    assert "call_api" not in tools(svc) and "call_api" in tools(service(tok=key(web)))
    result = call(svc, url=f"{web.base}/x")
    assert result["data"]["error"] == "call_api_off" and web.seen == []


def test_health_without_a_model(web):
    on = service(tok=key(web))
    on._runtime = None
    result = on.health()
    assert result["status"] == "ok" and "mi init" in result["data"]["run_task"]
    off = service(tok=key(web), security={"agent_call_api": False})
    off._runtime = None
    assert off.health()["status"] == "needs_user"


@pytest.mark.skipif(os.name != "posix", reason="a shell script stands in for `pass`")
def test_over_real_stdio_where_mi_init_never_ran(tmp_path, isolated_home):
    """The server an agent starts, with nothing patched: the site is one it may not reach, so
    the refusal has to come from the policy, and the record and the log must not have the key."""
    (tmp_path / "bin").mkdir()
    fake = tmp_path / "bin" / "pass"
    fake.write_text(f"#!/bin/sh\necho {VALUE}\n")
    fake.chmod(0o755)
    path = get_paths().config_file
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        '[secrets.tok]\nref = "pass://tok"\nallow_urls = ["GET https://127.0.0.1:9/"]\n'
    )
    env = {**os.environ, "PATH": f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}"}
    ask = [{"method": m, "url": u, "secret": "tok"} for m, u in
           (("GET", "https://127.0.0.1:9/x"), ("POST", "https://127.0.0.1:9/x"), ("GET", "https://b.example/"))]  # fmt: skip
    lines = [json.dumps({"jsonrpc": "2.0", "id": n, "method": "tools/call",
                         "params": {"name": "call_api", "arguments": a}}) for n, a in enumerate(ask)]  # fmt: skip
    run = subprocess.run([sys.executable, "-m", "mi_bot", "mcp"], input="\n".join(lines) + "\n",
                         capture_output=True, text=True, timeout=60, env=env)  # fmt: skip
    got = {
        r["id"]: r["result"]["structuredContent"] for r in map(json.loads, run.stdout.splitlines())
    }
    codes = [got[n]["data"]["error"] for n in range(3)]
    assert codes == ["private_address", "method_not_allowed", "url_not_allowed"], run.stderr
    kept = "".join(p.read_text() for p in isolated_home.rglob("*") if p.is_file())
    assert VALUE not in run.stdout + run.stderr + kept


@pytest.mark.parametrize("url, sent", [("/x", 1), ("/gone", 0)])
def test_the_key_is_wiped_however_the_call_ends(web, monkeypatch, url, sent):
    given = []

    class Keeps(Store):
        def fetch(self, ref):
            given.append(super().fetch(ref))
            return given[-1]

    if not sent:
        from mi_bot import net

        monkeypatch.setattr(net, "exchange", lambda *a, **k: 1 / 0)
    result = call(service(tok=key(web), stores={"keychain": Keeps()}), url=f"{web.base}{url}")
    assert result["status"] == ("ok" if sent else "error")
    assert len(given) == 1 and len(given[0]) == 0


@pytest.mark.parametrize("ask", ["call_api", "run_task"])
def test_no_part_of_a_visible_secret_is_left_where_an_answer_is_cut(web, ask, monkeypatch):
    """Cut first and scrubbed after, the head of a value at the cut would no longer match. At the real length a few
    times, and at a shorter one for every single place."""
    from fakes.model import act, http
    from mi_bot import agent

    value = "orange marmalade sandwich"

    class Visible(Store):
        def fetch(self, ref):
            return SecretValue(value)

    real = agent.RESULT_CHARS
    for most, pad in [(real, real - back) for back in (35, 30, 25, 20, 15)] + [
        (3000, 3000 - back) for back in range(6, 106)
    ]:
        monkeypatch.setattr(agent, "RESULT_CHARS", most)
        web.pages["/x"] = (200, {}, {"message": "x" * pad + value + " trailing text"})
        steps = [
            http("GET", f"{web.base}/x", auth="tok"),
            act("finish", summary="done", return_last_result=True),
        ]
        svc = service(steps, tok=key(web, model_visible=True), stores={"keychain": Visible()})
        result = (
            call(svc, url=f"{web.base}/x") if ask == "call_api" else svc.run_task({"task": "look"})
        )
        text = json.dumps(result["data"])
        assert "x" * 1000 in text and "xora" not in text, pad


# ------------------------------------------------------------- a header that names another path


@pytest.mark.parametrize("header", [
    "X-Original-URL", "x-rewrite-url", "X-Forwarded-Path", "X-Forwarded-Uri", "X-Forwarded-Prefix",
    "X_Original_URL", "X-Original-URI", "X-Forwarded-URL", "X-Override-URL", "X-Envoy-Original-Path",
    "Script-Name", "PATH_INFO",
])  # fmt: skip
def test_no_header_can_name_another_path_beside_a_key(web, header):
    from fakes.model import http

    page, admin = f"{web.base}/v1/me", {header: "/v1/admin"}
    result = call(service(tok=key(web, "GET {}/v1/me")), url=page, headers=admin)
    assert result["data"] == {"error": "bad_header"} and "another" in result["summary"]
    assert web.seen == [] and recorded() == []
    # nor without one: what a key brought back, a session cookie, goes along by itself
    steps = [http("GET", page, auth="tok"), http("GET", page, headers=admin)]
    service(steps, tok=key(web, "GET {}/v1/me")).run_task({"task": "look"})
    assert web.did() == ["GET /v1/me"]


def test_other_forwarding_headers_are_the_agents_business(web):
    call(service(tok=key(web)), url=f"{web.base}/x", headers={"X-Forwarded-For": "1.2.3.4"})
    assert web.seen[0].headers["x-forwarded-for"] == "1.2.3.4"
