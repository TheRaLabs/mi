"""Faults that reviews of the direct-calls diff found, each through the entry point it was
found by (docs/sdlc/direct-calls/plan.md has the list)."""

import json
import os
import subprocess
import sys
import threading

import pytest
from test_call_api import call
from test_changes import User, do, key

from fakes.model import act
from fakes.model import http as step
from fakes.site import VALUE, Site, service
from mi_bot import confirm
from mi_bot.config import parse
from mi_bot.paths import get_paths
from mi_bot.service import Service
from mi_bot.uses import Uses


@pytest.fixture
def web():
    server = Site()
    yield server
    server.close()


@pytest.mark.parametrize("space", ["\n", "\t", "\u00a0", " \r\n", "\u2003"])
@pytest.mark.parametrize("where", ["value", "name", "list"])
@pytest.mark.parametrize("ask", ["run_task", "call_api"])
def test_a_placeholder_with_a_hidden_space_never_puts_the_key_in_a_body(web, ask, where, space):
    """The checks read the JSON as text, where the newline is a backslash and an n, and the key
    was put in the parsed data, where it is a space the placeholder allowed."""
    text = "{{" + space + "secret:tok}}"
    data = {"title": text} if where == "value" else {text: "x"} if where == "name" else [[text]]
    svc = service([step("POST", f"{web.base}/issues", auth="tok", json=data)],
                  tok=key(web, inject=["auth"], confirm=False))  # fmt: skip
    if ask == "run_task":
        do(svc)
    else:
        call(svc, "POST", f"{web.base}/issues", json=data)
    assert all(VALUE not in r.body for r in web.seen)


@pytest.mark.skipif(os.name != "posix", reason="a shell command")
@pytest.mark.parametrize("next_use", ["command", "env file"])
def test_a_yes_to_one_change_isnt_a_yes_to_what_comes_next(web, tmp_path, next_use):
    from fakes.model import ScriptedRuntime
    from fakes.site import HOSTS, Store

    file = tmp_path / ".env"
    file.write_text(f"API={VALUE}\nOTHER=another-value-2\n")
    name = "tok" if next_use == "command" else "app.API"
    command = (
        {"env": {"T": "tok"}}
        if next_use == "command"
        else {"env_file": {"file": "app", "via": "env"}}
    )
    cfg = parse({"tools": {"insecure_http_hosts": HOSTS, "allow_private_hosts": HOSTS},
                 "secrets": {"tok": {"ref": "keychain://mi/tok", "allow_urls": [f"{web.base}/"], "confirm": "changes"}},
                 "envfiles": {"app": {"path": str(file), "allow_urls": [f"{web.base}/"], "confirm": "changes"}},
                 "commands": {"c": {"path": "/bin/echo", "confirm": False, **command}}})  # fmt: skip
    steps = [step("POST", f"{web.base}/x", auth=name), act("run_command", args={"command": "c", "args": []}),
             act("finish", summary="done")]  # fmt: skip
    user = User(True, False)
    svc = Service(cfg, runtime=ScriptedRuntime(steps), stores={"keychain": Store()}, confirm=user,
                  resolver=lambda h, p: ["127.0.0.1"])  # fmt: skip
    result = do(svc)
    assert web.did() == ["POST /x"] and [t for t, _, _ in user.shown] == ["change", "run_command"]
    assert result["data"]["error"] == "confirmation_denied"


def test_a_typed_value_cant_look_like_another_field(web):
    page = '<form action="/pay" method="POST"><input name="note"><input name="amount" value="5000"></form>'
    web.pages["/page"] = (200, {}, page)
    user = User(False)
    fill = {
        "action": "fill_form",
        "args": {"url": f"{web.base}/page", "fields": {"note": "hi\namount = 10"}},
    }
    do(service([step("GET", f"{web.base}/a", auth="tok"), fill], confirm=user, tok=key(web)))
    lines = user.shown[0][1].split("\n")
    assert "    note = hi\\namount = 10" in lines and not any(
        x.strip() == "amount = 10" for x in lines
    )


@pytest.mark.parametrize("extra", [
    {"path": "/x?_method=DELETE"}, {"headers": {"X-HTTP-Method-Override": "DELETE"}},
])  # fmt: skip
@pytest.mark.parametrize("body", ["multipart", "gzip", "broken"])
def test_a_body_mi_cant_check_doesnt_hide_an_override_beside_it(web, extra, body):
    headers = {"multipart": {"Content-Type": "multipart/form-data; boundary=b"},
               "gzip": {"Content-Encoding": "gzip"}, "broken": {"Content-Type": "application/json"}}[body]  # fmt: skip
    user = User()
    result = call(service(tok=key(web, confirm="changes"), confirm=user), "POST",
                  web.base + extra.get("path", "/x"), body="{--b", headers={**headers, **extra.get("headers", {})})  # fmt: skip
    assert result["data"]["error"] == "method_override" and web.seen == [] and user.shown == []


def test_a_lookalike_host_is_shown_as_it_is_looked_up(web):
    user = User(False)
    steps = [
        step("GET", f"{web.base}/a", auth="tok"),
        step("POST", "https://api.gith\u03c5b.com:8443/x?q=\u03c5"),
    ]
    do(service(steps, confirm=user, tok=key(web)))
    text = user.shown[0][1]
    looked_up = "gith\u03c5b.com".encode("idna").decode()
    assert f"https://api.{looked_up}:8443/x" in text and "gith\u03c5b" not in text


def after_a_redirect(web, happens):
    web.pages["/x"] = (303, {"Location": "/made"}, {})
    cancel, svc = threading.Event(), service(tok=key(web, confirm=False))
    if happens == "cancelled":
        web.before = cancel.set
    if happens == "not_recorded":

        def fill_the_disk():
            (file,) = get_paths().state_dir.glob("uses-*.jsonl")
            file.unlink()
            file.mkdir()

        web.before = fill_the_disk  # fmt: skip
    if happens == "too_many_redirects":
        web.pages["/made"] = (303, {"Location": "/made"}, {})
    if happens == "private_address":
        hosts = iter([["127.0.0.1"], ["10.0.0.1"]])
        svc.runner_kw["resolver"] = lambda h, p: next(hosts)
        import dataclasses

        tools = dataclasses.replace(svc.config.tools, allow_private_hosts=("127.0.0.1",))
        svc.config = dataclasses.replace(svc.config, tools=tools)
    return svc.call_api({"method": "POST", "url": f"{web.base}/x", "secret": "tok"}, cancel)


@pytest.mark.skipif(os.name != "posix", reason="a folder in a file's place")
@pytest.mark.parametrize(
    "happens", ["cancelled", "not_recorded", "too_many_redirects", "private_address"]
)
def test_what_fails_after_a_change_was_answered_says_that_it_was(web, happens):
    result = after_a_redirect(web, happens)
    assert web.did()[0] == "POST /x"
    assert result["data"]["error"] == happens and result["data"]["redirected_with"] == 303
    assert "nothing was sent" not in result["summary"] and "303" in result["summary"]


def test_time_running_out_after_an_answer_isnt_an_unknown_outcome(web, monkeypatch):
    from mi_bot.tools.base import ToolContext

    web.pages["/x"] = (303, {"Location": "/made"}, {})
    real = ToolContext.require_time

    def late(self):
        if self.answers:
            raise TimeoutError
        real(self)

    monkeypatch.setattr(ToolContext, "require_time", late)
    result = call(service(tok=key(web, confirm=False)), "POST", f"{web.base}/x")
    assert result["data"]["error"] == "timeout" and result["data"]["redirected_with"] == 303


@pytest.mark.skipif(os.name != "posix", reason="a folder in a file's place")
def test_doctor_looks_at_the_file_that_will_be_written():
    kept = Uses(get_paths().state_dir, "agent")
    assert kept.problem() == ""
    kept.file().mkdir(parents=True)
    assert kept.problem() == "IsADirectoryError"


def test_an_old_file_that_cant_be_deleted_doesnt_stop_a_request(monkeypatch):
    from mi_bot.scrub import Scrubber

    kept = Uses(get_paths().state_dir, "agent")
    monkeypatch.setattr(Uses, "_prune", lambda self: (_ for _ in ()).throw(PermissionError()))
    kept.start("t", ["k"], Scrubber(), url="https://a.example/").end("200")
    assert kept.read()[0]["outcome"] == "200"


@pytest.mark.parametrize("stderr, answer", [("User canceled. (-128)", False),
                                            ("No user interaction allowed. (-1713)", None)])  # fmt: skip
def test_a_mac_with_no_screen_has_no_dialog_rather_than_a_no(monkeypatch, stderr, answer):
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(
        confirm, "_run", lambda *a, **k: subprocess.CompletedProcess(a, 1, "", stderr)
    )
    assert confirm.os_confirm("k", "change", "text") is answer
    assert confirm.os_confirm("k", "change", "text", "short") is answer


def test_what_is_taken_out_before_the_cut_is_counted(web):
    web.pages["/x"] = (200, {}, {"said": f"{VALUE} and {VALUE}"})
    result = call(service(tok=key(web, model_visible=True)), url=f"{web.base}/x")
    assert result["data"]["mi"]["redactions"] == 2
    assert json.dumps(result).count("[REDACTED]") == 2
