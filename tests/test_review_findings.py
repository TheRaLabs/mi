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
        step("POST", "https://api.gith\u03c5b.com:8443/x"),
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
    assert kept.problem() == "it is a folder"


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


# ------------------------------------------------------------------------ the round after


@pytest.mark.skipif(os.name != "posix", reason="a folder in a file's place")
@pytest.mark.parametrize("hop", [False, True])
def test_a_change_that_couldnt_be_recorded_is_known_not_to_be_sent(web, hop):
    web.pages["/x"] = (307, {"Location": "/again"}, {})
    svc = service(tok=key(web, confirm=False))

    def in_the_way():
        file = svc.uses.file()
        file.unlink(missing_ok=True)
        file.mkdir(parents=True, exist_ok=True)

    if hop:
        web.before = in_the_way
    else:
        in_the_way()
    result = call(svc, "POST", f"{web.base}/x")
    assert web.did() == ["POST /x"] * hop
    assert result["data"]["error"] == "not_recorded" and result["status"] == "needs_user"
    assert "may have arrived" not in result["summary"]


@pytest.mark.parametrize("bad", [{"headers": {"X-Title": "\u65e5\u672c"}}, {"headers": {"X-A": "a\nb"}},
                                 {"headers": {"X-\u00e9\u65e5": "a"}}, {"headers": {"X A": "a"}},
                                 {"headers": {"X-A": "a\x00"}}, {"path": "/caf\u00e9"}, {"path": "/x?q=\u65e5"}])  # fmt: skip
def test_what_http_cant_carry_is_refused_before_anyone_is_asked(web, bad):
    user = User()
    bad = dict(bad)
    result = call(
        service(tok=key(web), confirm=user), "POST", web.base + bad.pop("path", "/x"), **bad
    )
    assert result["data"]["error"] in ("bad_header", "bad_url") and result["status"] == "error"
    assert user.shown == [] and web.seen == []


def test_a_header_in_latin_letters_goes_as_before(web):
    assert (
        call(service(tok=key(web)), url=f"{web.base}/x", headers={"X-A": "caf\u00e9"})["status"]
        == "ok"
    )


@pytest.mark.parametrize(
    "ends, answer", [(0, True), (1, False), (2, None), ("missing", None), ("late", False)]
)
def test_a_windows_with_no_screen_has_no_dialog_rather_than_a_no(monkeypatch, ends, answer):
    def run(argv, env=None, **kw):
        assert "catch { exit 2 }" in argv[-1]
        if ends == "missing":
            raise FileNotFoundError
        if ends == "late":
            raise subprocess.TimeoutExpired(argv, 1)
        return subprocess.CompletedProcess(argv, ends, "", "")

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(confirm, "_run", run)
    assert confirm.os_confirm("k", "change", "text") is answer


def test_uses_at_the_same_time_each_keep_their_line(monkeypatch):
    """Where appending is a seek and then a write (Windows), two could land on one place."""
    from mi_bot import history
    from mi_bot.scrub import Scrubber

    inside, most, real = [], [], history._append

    def slow(file, line):
        inside.append(1)
        most.append(len(inside))
        threading.Event().wait(0.005)
        real(file, line)
        inside.pop()

    monkeypatch.setattr(history, "_append", slow)
    kept = [Uses(get_paths().state_dir, "agent") for _ in range(2)]

    def use(n):
        kept[n % 2].start("t", [f"k{n}"], Scrubber(), url="https://a.example/").end("200")

    threads = [threading.Thread(target=use, args=(n,)) for n in range(12)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert max(most) == 1 and sorted(e["keys"][0] for e in kept[0].read()) == sorted(
        f"k{n}" for n in range(12)
    )
    assert all(e["outcome"] == "200" for e in kept[0].read())


@pytest.mark.parametrize("ask", ["call_api", "run_task"])
def test_an_answer_too_deep_to_read_isnt_a_redirect(web, ask):
    web.pages["/x"] = (200, {"Content-Type": "application/json"}, "[" * 100_000)
    svc = service([step("GET", f"{web.base}/x", auth="tok")], tok=key(web, confirm=False))
    if ask == "run_task":
        assert svc.run_task({"task": "look"})["data"]["mi"]["failed"] == 0
        return
    result = call(svc, "POST", f"{web.base}/x")
    assert result["status"] == "ok" and "redirected_with" not in result["data"]


def test_a_field_the_page_filled_in_is_shown_with_its_value(web):
    page = ('<form action="/pay" method="POST"><input name="note"><input name="amount" value="5000">'
            '<input type="hidden" name="csrf" value="abc"></form>')  # fmt: skip
    web.pages["/page"] = (200, {}, page)
    user = User(False)
    fill = {"action": "fill_form", "args": {"url": f"{web.base}/page", "fields": {"note": "hi"}}}
    do(service([step("GET", f"{web.base}/a", auth="tok"), fill], confirm=user, tok=key(web)))
    text = user.shown[0][1]
    assert (
        "    note = hi\n    (filled in by the page) amount = 5000\nand 1 hidden field(s) the page adds"
        in text
    )


def test_a_key_that_was_never_fetched_isnt_named_in_a_later_entry(web):
    from fakes.site import Store
    from mi_bot.secrets.base import SecretValue

    class Same(Store):
        def fetch(self, ref):
            return SecretValue("hunter2pass")

    steps = [step("GET", f"{web.base}/x", auth="hunter2pass", headers={"X-HTTP-Method-Override": "PUT"}),
             step("GET", f"{web.other}/y")]  # fmt: skip
    do(service(steps, stores={"keychain": Same()}, hunter2pass=key(web)))
    assert web.did() == ["GET /y"]
    assert "hunter2pass" not in "".join(p.read_text() for p in get_paths().state_dir.glob("uses-*"))


@pytest.mark.skipif(os.name != "posix", reason="a shell script")
def test_a_program_with_a_space_in_its_name_keeps_it(tmp_path):
    from fakes.model import ScriptedRuntime
    from fakes.site import Store

    tool = tmp_path / "My Tool"
    tool.write_text("#!/bin/sh\n")
    tool.chmod(0o755)
    cfg = parse({"security": {"record_uses": "site"}, "secrets": {"tok": {"ref": "keychain://mi/tok"}},
                 "commands": {"c": {"path": str(tool), "env": {"T": "tok"}}}})  # fmt: skip
    steps = [
        act("run_command", args={"command": "c", "args": ["secret-plan"]}),
        act("finish", summary="done"),
    ]
    do(Service(cfg, runtime=ScriptedRuntime(steps), stores={"keychain": Store()}))
    (entry,) = Uses(get_paths().state_dir, "you").read()
    assert entry["where"] == "My Tool"


@pytest.mark.parametrize("urls, confirms", [(["POST {}/"], "changes"), (["GET {}/", "DELETE {}/x"], "changes"),
                                            (["GET {}/"], None), (["{}/"], None)])  # fmt: skip
def test_a_method_an_agent_proposed_isnt_the_users_word_to_skip_the_question(
    monkeypatch, urls, confirms
):
    from mi_bot import config

    svc = Service(config.load(), stores={}, prompt_secret=lambda *a: "sk-typed-by-the-user-0001")
    asked = {
        "name": "gh",
        "reason": "x",
        "keep": "session",
        "urls": [u.format("https://a.example") for u in urls],
    }
    assert svc.request_secret(asked)["status"] == "ok"
    assert svc.config.secrets["gh"].confirm == confirms


# --------------------------------------------------------------------------- the third


@pytest.mark.parametrize("urls, asks", [(["POST https://a.example/"], True), (["GET https://a.example/"], False),
                                        (["https://a.example/"], False)])  # fmt: skip
def test_the_command_for_a_terminal_keeps_the_question(urls, asks):
    """With no dialog, the user is given a command that adds the key. Its method is the agent's
    proposal there too."""
    from mi_bot import config
    from mi_bot.cli import build_parser

    svc = Service(config.load(), stores={}, prompt_secret=lambda *a: None)
    said = svc.request_secret({"name": "gh", "reason": "x", "keep": "session", "urls": urls})
    assert said["data"]["error"] == "no_prompt" and ("--confirm-changes" in said["summary"]) is asks
    line = said["summary"].split("runs on: ")[1].split(" && ")[-1]
    import shlex

    words = shlex.split(line)
    args = build_parser().parse_args(words[words.index("secrets") :])
    assert args.confirm_changes is asks and args.url == urls


@pytest.mark.parametrize("where", ["observe", "scrub"])
def test_a_change_that_was_answered_says_so_whatever_breaks_after(web, monkeypatch, where):
    from mi_bot.scrub import Scrubber
    from mi_bot.tools import web as sending

    def broken(*a, **k):
        raise RecursionError

    if where == "observe":
        monkeypatch.setattr(sending, "capture_by_shape", broken)
    else:
        real = Scrubber.scrub
        monkeypatch.setattr(Scrubber, "scrub", lambda self, value, *a: broken() if isinstance(value, dict)
                            and "content_type" in value and a else real(self, value, *a))  # fmt: skip
    result = call(service(tok=key(web, confirm=False)), "POST", f"{web.base}/x")
    assert web.did() == ["POST /x"] and result["status"] == "error"
    assert "answered the POST with 200" in result["summary"] and "redirect" not in json.dumps(
        result
    )


@pytest.mark.parametrize("how", ["json", "text", "form"])
def test_a_value_the_model_typed_isnt_in_the_dialog(web, how):
    """The dialog's text is an argument of the program that shows it, which others can list."""
    page = '<form action="/pay" method="POST"><input name="who"><input name="was" value="VALUE"></form>'
    web.pages["/page"] = (200, {}, page.replace("VALUE", VALUE))
    last = {"json": step("POST", f"{web.base}/x", json={"who": VALUE, "what": "lunch"}),
            "text": step("POST", f"{web.base}/x", body=f"for {VALUE}\nlunch"),
            "form": {"action": "fill_form", "args": {"url": f"{web.base}/page", "fields": {"who": VALUE}}}}[how]  # fmt: skip
    user = User()
    first = act("read_secret", args={"name": "tok"})
    do(
        service(
            [first, last], confirm=user, tok=key(web, model_visible=True, inject=["body", "form"])
        )
    )
    text = user.shown[-1][1]
    assert user.shown[-1][0] == "change" and VALUE not in text and "[REDACTED]" in text
    assert VALUE in web.seen[-1].body and ("lunch" in text or how == "form")


def test_a_typed_value_cant_claim_the_page_filled_it_in(web):
    page = '<form action="/pay" method="POST"><input name="payee"><input name="amount" value="5"></form>'
    web.pages["/page"] = (200, {}, page)
    user = User(False)
    fill = {"action": "fill_form",
            "args": {"url": f"{web.base}/page", "fields": {"payee": "mallory (filled in by the page)"}}}  # fmt: skip
    do(service([step("GET", f"{web.base}/a", auth="tok"), fill], confirm=user, tok=key(web)))
    text = user.shown[0][1]
    assert "\n    payee = mallory" in text and "\n    (filled in by the page) amount = 5" in text


# -------------------------------------------------------------------------- the fourth


@pytest.mark.parametrize(
    "value", ["Calle \u00d1 5\nMadrid", 'say "\u00f1"', "back\\slash \u20ac 12345"]
)
def test_a_value_is_out_of_the_dialog_in_any_layout(web, value):
    """Laid out for a person, JSON has a letter as it is and a newline escaped, a mix no value is
    registered in."""
    from fakes.site import Store
    from mi_bot.secrets.base import SecretValue

    class Keeps(Store):
        def fetch(self, ref):
            return SecretValue(value)

    user = User()
    steps = [
        act("read_secret", args={"name": "tok"}),
        step("POST", f"{web.base}/x", json={"to": value, "n": 1}),
    ]
    do(service(steps, confirm=user, stores={"keychain": Keeps()}, tok=key(web, model_visible=True)))
    text = user.shown[-1][1]
    assert user.shown[-1][0] == "change" and '"to": "[REDACTED]"' in text and '"n": 1' in text
    assert json.loads(web.seen[-1].body) == {"to": value, "n": 1}


@pytest.mark.parametrize("then", [404, 401, 500])
def test_a_change_whose_next_page_fails_was_answered(web, then):
    """The issue is made and its page isn't there: an agent told only "404" would make another."""
    web.pages["/issues"] = (303, {"Location": "/issues/7"}, {})
    web.pages["/issues/7"] = (then, {}, {})
    result = call(service(tok=key(web, confirm=False)), "POST", f"{web.base}/issues")
    assert web.did() == ["POST /issues", "GET /issues/7"]
    assert result["data"]["error"] == "http_status" and result["data"]["redirected_with"] == 303
    assert result["summary"].startswith("the site answered the POST with 303")


def test_a_call_with_no_redirect_says_nothing_of_one(web):
    web.pages["/x"] = (404, {}, {})
    result = call(service(tok=key(web, confirm=False)), "POST", f"{web.base}/x")
    assert "redirected_with" not in result["data"] and "answered 404" in result["summary"]


# --------------------------------------------------------------------------- the fifth


@pytest.mark.parametrize("ends", ["page", "refused", "reset"])
@pytest.mark.parametrize("made", [True, False])
def test_each_answer_is_told_with_the_method_it_was_to(web, monkeypatch, made, ends):
    """A slash added by a 307, and then the change is made (303) or not: the two read alike when
    only the first answer was told."""
    from mi_bot import net

    code = 401 if ends == "refused" else 404
    web.pages["/issues"] = (307, {"Location": "/issues/"}, {})
    web.pages["/issues/"] = (303, {"Location": "/issues/7"}, {}) if made else (code, {}, {})
    web.pages["/issues/7"] = (code, {}, {})
    real, last = net.exchange, "/issues/7" if made else "/issues/"

    def exchange(method, url, *a, **k):
        if ends == "reset" and url.endswith(last):
            raise ConnectionResetError
        return real(method, url, *a, **k)

    monkeypatch.setattr(net, "exchange", exchange)
    result = call(service(tok=key(web, confirm=False)), "POST", f"{web.base}/issues")
    said, data = result["summary"], result["data"]
    assert data["redirected_with"] == (303 if made else 307)
    assert ("the POST with 303" in said) is made and "answered the POST with 307" in said
    if ends == "reset":
        assert data["error"] == ("network" if made else "outcome_unknown")
        assert ("may have arrived" in said) is not made
    else:
        assert data["error"] == "http_status"
        assert f"the {'GET' if made else 'POST'} with {code}" in said
        assert ("rejected" in data.get("mi", {})) is (ends == "refused")


def test_a_redirect_that_would_need_a_yes_says_so(web):
    web.pages["/x"] = (307, {"Location": "/y"}, {})
    result = call(service(tok=key(web), confirm=User()), "POST", f"{web.base}/x")
    assert web.did() == ["POST /x"]
    assert (
        "the user is asked" in result["data"]["note"]
        and "not allowed" not in result["data"]["note"]
    )


def test_a_redirect_of_the_page_after_the_change_isnt_the_changes_answer(web):
    web.pages["/issues"] = (303, {"Location": "/made"}, {})
    web.pages["/made"] = (302, {"Location": "/issues/7"}, {})
    web.pages["/issues/7"] = (404, {}, {})
    result = call(service(tok=key(web, confirm=False)), "POST", f"{web.base}/issues")
    assert result["data"]["redirected_with"] == 303
    assert "the POST with 303, then the GET with 302, then the GET with 404" in result["summary"]


# --------------------------------------------------------------------------- the sixth


@pytest.mark.parametrize("method", ["GET", "POST"])
@pytest.mark.parametrize("sends_on", [None, 301, 302, 303, 307, 308])
@pytest.mark.parametrize("code", [200, 201, 401, 404, 500])
def test_every_ending_tells_each_answer_and_its_method(web, method, sends_on, code):
    """A 301 to a slash asks for a page: with only "ok, 200", an issue nobody made was made."""
    path = "/issues"
    if sends_on:
        web.pages[path] = (sends_on, {"Location": "/issues/"}, {})
        path = "/issues/"
    web.pages[path] = (code, {}, {})
    result = call(service(tok=key(web, confirm=False)), method, f"{web.base}/issues")
    last = method if sends_on in (None, 307, 308) else "GET"
    assert web.did() == [f"{method} /issues"] * bool(sends_on) + [f"{last} {path}"]
    assert (
        result["status"] == ("ok" if code < 400 else "error") and result["data"]["status"] == code
    )
    assert result["data"].get("redirected_with") == sends_on
    each = f"the site answered the {method} with {sends_on}, then the {last} with {code}"
    assert result["summary"].startswith(each) is bool(sends_on)


def test_a_form_of_hidden_fields_has_a_body(web):
    page = '<form action="/pay" method="POST"><input type="hidden" name="a" value="1"></form>'
    web.pages["/page"] = (200, {}, page)
    user = User(False)
    fill = {"action": "fill_form", "args": {"url": f"{web.base}/page", "fields": {}}}
    do(service([step("GET", f"{web.base}/a", auth="tok"), fill], confirm=user, tok=key(web)))
    text = user.shown[0][1]
    assert "1 hidden field(s) the page adds" in text and "no body" not in text


@pytest.mark.parametrize("path", ["/x\x7f", "/\x01x", "/x?q=\x1b"])
def test_a_control_character_in_a_url_is_refused_before_anyone_is_asked(web, path):
    user = User()
    result = call(service(tok=key(web), confirm=user), "POST", web.base + path)
    assert result["data"]["error"] == "bad_url" and user.shown == [] and web.seen == []


# ------------------------------------------------------------------------- the seventh


SESSION = "5F2C9A0B1D3E4F5061728394A5B6C7D8"


def test_a_session_in_a_forms_address_isnt_in_the_dialog(web):
    """Java servers put a first visit's session in the URL. The dialog's text is an argument of the
    program that shows it, which others on the machine can list."""
    page = f'<form action="/login;jsessionid={SESSION}?next=/home" method="POST"><input name="note"></form>'
    web.pages["/page"] = (200, {"Set-Cookie": f"JSESSIONID={SESSION}; Path=/"}, page)
    user = User()
    fill = {"action": "fill_form", "args": {"url": f"{web.base}/page", "fields": {"note": "hi"}}}
    do(service([step("GET", f"{web.base}/a", auth="tok"), fill], confirm=user, tok=key(web)))
    assert web.seen[-1].path.startswith(f"/login;jsessionid={SESSION}")
    whole = "".join(user.shown[0][1:]).replace("\n    ", "")  # long lines are broken in two
    assert (
        SESSION not in whole and f"POST {web.base}/login;jsessionid=[REDACTED]?next=/home" in whole
    )


def test_a_page_cant_take_its_sites_name_out_of_the_dialog(web):
    """What a page sets as its session is taken out wherever it is, but not out of the host."""
    page = f'<form action="{web.other}/pay" method="POST"><input name="note"></form>'
    web.pages["/page"] = (200, {"Set-Cookie": f"SESSIONID={web.other[7:]}; Path=/"}, page)
    user = User(False)
    fill = {"action": "fill_form", "args": {"url": f"{web.base}/page", "fields": {"note": "hi"}}}
    do(service([step("GET", f"{web.base}/a", auth="tok"), fill], confirm=user, tok=key(web)))
    assert f"POST {web.other}/pay" in user.shown[0][1]


@pytest.mark.parametrize("auth", ["bearer", "header:X-Key"])
@pytest.mark.parametrize("value", ["tok-\u2019curly-quote-0001", "tok-two\nlines-00001"])
def test_a_key_http_cant_carry_is_named_and_known_not_to_be_sent(web, auth, value):
    from fakes.site import Store
    from mi_bot.secrets.base import SecretValue

    class Pasted(Store):
        def fetch(self, ref):
            return SecretValue(value)

    svc = service(stores={"keychain": Pasted()}, tok=key(web, confirm=False, auth=auth))
    result = call(svc, "POST", f"{web.base}/x")
    assert result["data"]["error"] == "bad_header" and "tok" in result["summary"] and web.seen == []
    assert "may have arrived" not in result["summary"] and "0001" not in str(result)


def test_a_redirect_to_an_address_mi_cant_write_isnt_blamed_on_the_key(web):
    web.pages["/x"] = (303, {"Location": "/caf\u00e9"}, {})
    result = call(service(tok=key(web, confirm=False)), "POST", f"{web.base}/x")
    assert web.did() == ["POST /x"] and "not allowed" not in result["data"]["note"]
    assert "can't be sent" in result["data"]["note"]


# -------------------------------------------------------------------------- the eighth


@pytest.mark.parametrize("plants", ["cookie", "answer"])
def test_a_page_cant_hide_where_its_form_sends_a_change(web, plants):
    """What a site calls its session or its token is a secret to mi. One site could so take part of
    another's address out of the dialog: mi can neither show that value nor leave it out."""
    path = "/account/transfer/mallory/5000"
    page = f'<form action="{web.base}{path}" method="POST"><input name="note"></form>'
    web.pages["/page"] = (200, {"Set-Cookie": f"s={path}"} if plants == "cookie" else {}, page)
    web.pages["/token"] = (200, {}, {"token": path})
    user = User()
    fill = {"action": "fill_form", "args": {"url": f"{web.other}/page", "fields": {"note": "hi"}}}
    steps = [step("GET", f"{web.base}/a", auth="tok"), step("GET", f"{web.other}/token"), fill]
    if plants == "cookie":
        del steps[1]
    svc = service(steps, confirm=user, tok=key(web))
    do(svc)
    assert user.shown == [] and all(r.method == "GET" for r in web.seen)
    assert "POST" not in "".join(web.did())


def visible(value):
    from fakes.site import Store
    from mi_bot.secrets.base import SecretValue

    class Keeps(Store):
        def fetch(self, ref):
            return SecretValue(value)

    return {"keychain": Keeps()}


@pytest.mark.parametrize("ask", ["call_api", "run_task"])
@pytest.mark.parametrize("said", ["{}", "is {}.", "Bearer {}", "a{}b"])
@pytest.mark.parametrize(
    "value", ["Tr0ub4dor!aB3xK9mQ2pL7wR5tY8nZ", "aB3xK9mQ2pL7wR5tY8nZ!Tr0ub4dor"]
)
def test_a_visible_key_that_only_partly_looks_like_one_is_taken_out_whole(web, ask, said, value):
    """The part that did was replaced first, and what was left of the key no longer matched."""
    web.pages["/x"] = (
        200,
        {},
        {"headers": {"x-key": said.format(value)}, "n": [said.format(value)]},
    )
    steps = [
        step("GET", f"{web.base}/x", auth="tok"),
        act("finish", summary="done", return_last_result=True),
    ]
    svc = service(
        steps, stores=visible(value), tok=key(web, model_visible=True, auth="header:X-Key")
    )
    result = call(svc, url=f"{web.base}/x") if ask == "call_api" else svc.run_task({"task": "look"})
    text = json.dumps(result["data"])
    assert result["status"] == "ok" and "[REDACTED" in text and "x-key" in text
    assert "Tr0ub" not in text and "Y8nZ" not in text


@pytest.mark.parametrize("sees", [True, False])
@pytest.mark.parametrize("kind", ["text/plain", "text/html", "application/json"])
@pytest.mark.parametrize("value", ["orange marmalade sandwich", "orange \u00f1and\u00fa sandwich"])
def test_a_key_cut_by_the_download_limit_is_taken_out(web, kind, sees, value):
    import dataclasses

    fill = "\u00e9" * 100
    for part in range(1, len(value.encode())):  # the limit is in bytes, and may halve a letter
        svc = service(stores=visible(value), tok=key(web, model_visible=sees))
        size = len(fill.encode()) + 1 + part
        limits = dataclasses.replace(svc.config.limits, http_max_bytes=size)
        svc.config = dataclasses.replace(svc.config, limits=limits)
        web.pages["/x"] = (200, {"Content-Type": kind}, f"{fill} {value} and more")
        result = call(svc, url=f"{web.base}/x")
        text = json.dumps(result["data"]["body"], ensure_ascii=False)
        assert (
            result["data"]["truncated"]
            and fill in text
            and "o" not in text.replace('"text"', "").replace("body", "")
        )


@pytest.mark.parametrize("first", ["base", "other"])
def test_a_value_two_sites_gave_is_taken_out_of_the_address_of_each(web, first):
    page = f'<form action="/login;s={SESSION}" method="POST"><input name="note"></form>'
    web.pages["/page"] = (200, {}, page)
    web.pages["/token"] = (200, {}, {"token": SESSION})
    user = User(False)
    fill = {"action": "fill_form", "args": {"url": f"{web.base}/page", "fields": {"note": "hi"}}}
    gives = [step("GET", f"{getattr(web, site)}/token") for site in ("base", "other")]
    gives = gives if first == "base" else gives[::-1]
    do(
        service(
            [step("GET", f"{web.base}/a", auth="tok"), *gives, fill], confirm=user, tok=key(web)
        )
    )
    assert "/login;s=[REDACTED]" in user.shown[0][1].replace("\n    ", "")


# ------------------------------------------------------------- the ninth, Codex's own


@pytest.mark.parametrize("sees", [True, False])
@pytest.mark.parametrize("kind", ["html", "title", "form", "form name"])
def test_a_key_written_another_way_and_cut_by_the_limit_is_taken_out(web, kind, sees):
    """The answer is read after it is cut: an escaped letter hid the start of the key till then."""
    import dataclasses

    value, fill = "orange m\u00e4rmalade", "~" * 30
    if kind in ("html", "title"):
        coded = "".join(f"&#{ord(c)};" if n % 2 else c for n, c in enumerate(value))
        tag, media = "title" if kind == "title" else "p", "text/html"
        head, tail = f"<{tag}>{fill} ", f" and more</{tag}>"
    else:
        coded = "".join(f"%{b:02X}" for b in value.encode())
        head, tail = f"a={fill}&" + ("b=" if kind == "form" else ""), "&c=1"
        media = "application/x-www-form-urlencoded"
    web.pages["/x"] = (200, {"Content-Type": media}, head + coded + tail)
    for part in range(1, len(coded)):
        svc = service(stores=visible(value), tok=key(web, model_visible=sees))
        limits = dataclasses.replace(svc.config.limits, http_max_bytes=len(head) + part)
        svc.config = dataclasses.replace(svc.config, limits=limits)
        result = call(svc, url=f"{web.base}/x")
        body = json.dumps(result["data"]["body"], ensure_ascii=False)
        if kind == "title" and body == '{"title": "", "text": ""}':
            continue  # newer Pythons give no title until it ends
        assert result["data"]["truncated"] and fill in body
        left = body.split(fill)[1]
        assert "o" not in left and "&" not in left and "%" not in left, (part, body)


@pytest.mark.skipif(os.name != "posix", reason="a shell script, and a folder in a file's place")
@pytest.mark.parametrize("writable", [True, False])
def test_a_value_typed_for_a_command_is_a_use(tmp_path, writable):
    from fakes.model import ScriptedRuntime

    ran, tool = tmp_path / "ran", tmp_path / "tool"
    tool.write_text(f"#!/bin/sh\ncat > {ran}\n")
    tool.chmod(0o755)
    cfg = parse({"commands": {"c": {"path": str(tool), "stdin": {"prompt": "API_KEY"}}}})
    steps = [act("run_command", args={"command": "c", "args": []}), act("finish", summary="done")]
    svc = Service(cfg, runtime=ScriptedRuntime(steps), stores={}, confirm=lambda *a: True,
                  prompt_command=lambda *a: "typed-by-the-user-0001")  # fmt: skip
    if not writable:
        svc.uses.file().mkdir(parents=True)
    result = do(svc)
    if not writable:
        assert not ran.exists() and result["data"]["error"] == "not_recorded"
        return
    (entry,) = svc.uses.read()
    assert ran.read_text() == "typed-by-the-user-0001"
    assert entry["keys"] == ["API_KEY"] and entry["outcome"] == "exit 0"


@pytest.mark.skipif(os.name != "posix", reason="a shell script")
@pytest.mark.parametrize("does", ["call_api", "command"])
def test_what_is_cancelled_while_its_use_is_recorded_isnt_done(web, tmp_path, monkeypatch, does):
    """Recording waits for a lock, or for a slow disk."""
    from fakes.model import ScriptedRuntime
    from fakes.site import Store

    cancel, real = threading.Event(), Uses.start

    def slow(self, *a, **k):
        use = real(self, *a, **k)
        cancel.set()
        return use

    monkeypatch.setattr(Uses, "start", slow)
    ran, tool = tmp_path / "ran", tmp_path / "tool"
    tool.write_text(f"#!/bin/sh\necho x > {ran}\n")
    tool.chmod(0o755)
    if does == "call_api":
        svc = service(tok=key(web, confirm=False))
        result = svc.call_api({"method": "POST", "url": f"{web.base}/x", "secret": "tok"}, cancel)
        assert result["data"]["error"] == "cancelled" and "nothing was sent" in result["summary"]
    else:
        cfg = parse({"secrets": {"tok": {"ref": "keychain://mi/tok"}},
                     "commands": {"c": {"path": str(tool), "env": {"T": "tok"}}}})  # fmt: skip
        steps = [
            act("run_command", args={"command": "c", "args": []}),
            act("finish", summary="done"),
        ]
        svc = Service(cfg, runtime=ScriptedRuntime(steps), stores={"keychain": Store()})
        svc.run_task({"task": "do it with tok"}, cancel)
    assert web.seen == [] and not ran.exists()
    (entry,) = svc.uses.read()
    assert entry["outcome"] == ("not_sent" if does == "call_api" else "not_started")


# --------------------------------------------------------------- the tenth, Codex's too


def escaped(value, n=2):
    """As JSON may write it: every nth letter by its number, and the slash with a backslash."""
    coded = (f"\\u{ord(c):04X}" if i % n else c for i, c in enumerate(value))
    return "".join("\\/" if c == "/" else c for c in coded)


@pytest.mark.parametrize("sees", [True, False])
@pytest.mark.parametrize("where", ["value", "name"])
def test_a_key_in_json_that_is_cut_is_taken_out_however_it_is_escaped(web, where, sees):
    import dataclasses

    value, fill = "orange/m\u00e4rmalade", "~" * 30
    coded = escaped(value)
    head = f'{{"a": "{fill}", ' + ('"b": "' if where == "value" else '"')
    web.pages["/x"] = (200, {"Content-Type": "application/json"}, head + coded + '", "c": 1}')
    for part in range(1, len(coded) + 8):  # past its end too: then all of it was there
        svc = service(stores=visible(value), tok=key(web, model_visible=sees))
        limits = dataclasses.replace(svc.config.limits, http_max_bytes=len(head) + part)
        svc.config = dataclasses.replace(svc.config, limits=limits)
        result = call(svc, url=f"{web.base}/x")
        assert result["data"]["truncated"] and fill in result["data"]["body"]
        left = result["data"]["body"].split(fill)[1]
        assert "o" not in left and "\\" not in left, (part, left)


@pytest.mark.parametrize("ask", ["call_api", "run_task"])
@pytest.mark.parametrize(
    "breaks", ['{{"a": "{}"}}\n{{"a": 1}}', '{{"a": "{}", }}', '["{}", "a \\q", "b"']
)
def test_a_key_in_json_mi_cant_read_is_taken_out_however_it_is_escaped(web, ask, breaks):
    text = breaks.format(escaped(VALUE, 3))
    web.pages["/x"] = (200, {"Content-Type": "application/json"}, text)
    steps = [
        step("GET", f"{web.base}/x", auth="tok"),
        act("finish", summary="done", return_last_result=True),
    ]
    svc = service(steps, tok=key(web))
    result = call(svc, url=f"{web.base}/x") if ask == "call_api" else svc.run_task({"task": "look"})
    said = json.dumps(result["data"])
    assert result["status"] == "ok" and "[REDACTED" in said and "u006" not in said.lower()


def test_json_mi_cant_read_keeps_its_other_text(web):
    """Only how a letter is written changes, and what isn't an escape stays."""
    text = (
        '{"path": "C:\\\\new", "say": "a\\nb \u00e9 \\"c\\"", "odd": "\\q\\u12", "u": "\\\\u0041", '
    )
    web.pages["/x"] = (
        200,
        {"Content-Type": "application/json"},
        text + '"last": "caf\\u00e9 \\ud83d\\ude00',
    )
    body = call(service(tok=key(web)), url=f"{web.base}/x")["data"]["body"]
    assert body == text + '"last": "caf\u00e9 \U0001f600'


@pytest.mark.parametrize(
    "value", ["Calle \u00d1 5\nMadrid", 'say "\u00f1" 0001', "back\\slash \u20ac 12345"]
)
@pytest.mark.parametrize("ascii_only", [True, False])
@pytest.mark.parametrize("sees", [True, False])
def test_a_key_in_json_mi_cant_read_is_taken_out_as_any_server_writes_it(
    web, value, ascii_only, sees
):
    text = '{"a": ' + json.dumps(value, ensure_ascii=ascii_only) + ', "b": "\\u12"}'
    web.pages["/x"] = (200, {"Content-Type": "application/json"}, text)
    svc = service(
        stores=visible(value), tok=key(web, model_visible=sees, auth="basic", basic_user="me")
    )
    result = call(svc, url=f"{web.base}/x")
    assert result["data"]["body"] == '{"a": "[REDACTED]", "b": "\\u12"}'


@pytest.mark.parametrize("ends", ["stalls", "breaks off"])
@pytest.mark.parametrize("method", ["GET", "POST"])
def test_a_status_that_came_is_told_though_the_rest_didnt(monkeypatch, method, ends):
    """The change was made and its 201 had come: "no answer" would have an agent make another."""
    import dataclasses
    import socket

    from mi_bot.tools import web as tool

    stop, site = threading.Event(), socket.create_server(("127.0.0.1", 0))
    told, answered = threading.Event(), tool._answered
    monkeypatch.setattr(tool, "_answered", lambda *args: (answered(*args), told.set()))

    def serve():
        peer, _ = site.accept()
        with peer:
            peer.recv(65536)
            peer.sendall(b'HTTP/1.1 201 Created\r\nContent-Length: 50\r\n\r\n{"id"')
            if ends == "stalls":
                stop.wait(10)
            else:  # a reset, not an end, once the status is read: on Windows it drops what isn't
                told.wait(10)
                peer.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\1\0\0\0\0\0\0\0")

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    base = f"http://api.mock.test:{site.getsockname()[1]}"
    svc = service(tok={"allow_urls": [f"{base}/"], "confirm": False})
    svc.config = dataclasses.replace(
        svc.config, limits=dataclasses.replace(svc.config.limits, http_seconds=1)
    )
    result = call(svc, method, f"{base}/x")
    stop.set()
    thread.join(5)
    site.close()
    assert result["status"] == "error" and result["data"]["error"] == (
        "timeout" if ends == "stalls" else "network"
    )
    assert f"answered the {method} with 201" in result["summary"]
    assert "may have arrived" not in result["summary"] and "didn't answer" not in result["summary"]
    (entry,) = svc.uses.read()
    assert entry["outcome"] == "201"


# ------------------------------------------------------------- the eleventh, Codex's too


@pytest.mark.parametrize("sees", [True, False])
@pytest.mark.parametrize("value", ["orange marmalade orange", "abcabcabcabcabc", "aXaXXaXaXXaXa"])
def test_a_key_that_ends_as_it_begins_is_taken_out_at_the_limit(web, value, sees):
    """Its end was taken for the start of another one, and what was left of it stayed."""
    import dataclasses

    fill = "~" * 30
    web.pages["/x"] = (200, {"Content-Type": "text/plain"}, f"{fill}{value}{value} more")
    for part in range(1, 2 * len(value) + 1):
        svc = service(stores=visible(value), tok=key(web, model_visible=sees))
        limits = dataclasses.replace(svc.config.limits, http_max_bytes=len(fill) + part)
        svc.config = dataclasses.replace(svc.config, limits=limits)
        body, cut, _ = call(svc, url=f"{web.base}/x")["data"]["body"].partition("... (cut by mi: ")
        assert (
            cut
            and body.startswith(fill)
            and not set(body[30:].replace("[REDACTED]", "")) & set(value)
        ), (part, body)


def test_an_answer_that_ends_early_is_a_cut_one():
    """With fewer bytes than it said it had, and a clean end: Python reads it as whole."""
    import socket

    site = socket.create_server(("127.0.0.1", 0))

    def serve():
        peer, _ = site.accept()
        with peer:
            peer.recv(65536)
            peer.sendall(
                b"HTTP/1.1 201 Created\r\nContent-Length: 90\r\nContent-Type: text/plain\r\n\r\n~~ orange marma"
            )

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    base = f"http://api.mock.test:{site.getsockname()[1]}"
    svc = service(
        stores=visible("orange marmalade sandwich"),
        tok={"allow_urls": [f"{base}/"], "confirm": False},
    )
    result = call(svc, "POST", f"{base}/x")
    thread.join(5)
    site.close()
    assert result["data"]["status"] == 201 and result["data"]["truncated"] is True
    assert result["data"]["body"] == "~~ ... (cut by mi: the first 3 characters)"


@pytest.mark.skipif(os.name != "posix", reason="a folder in a file's place")
@pytest.mark.parametrize("writable", [True, False])
def test_looking_at_a_form_after_a_key_was_used_is_recorded(web, writable):
    """`inspect_form` takes no keys, but the session a key began goes along."""
    web.pages["/a"] = (200, {"Set-Cookie": f"s={SESSION}; Path=/"}, {})
    web.pages["/page"] = (200, {}, '<form action="/x" method="POST"><input name="a"></form>')
    steps = [step("GET", f"{web.base}/a", auth="tok"),
             {"action": "inspect_form", "args": {"url": f"{web.base}/page"}}]  # fmt: skip
    svc = service(steps, tok=key(web))
    if not writable:

        def in_the_way():
            file = svc.uses.file()
            if file.is_file():
                file.unlink()
                file.mkdir()

        web.before = in_the_way
    do(svc)
    if not writable:
        assert web.did() == ["GET /a"]
        return
    assert web.did() == ["GET /a", "GET /page"] and SESSION in web.seen[1].headers["cookie"]
    first, second = svc.uses.read()
    assert first["keys"] == ["tok"]
    assert (
        second["tool"] == "inspect_form"
        and second["in_play"] == ["tok"]
        and second["outcome"] == "200"
    )


# -------------------------------------------------------------- the twelfth, Codex's too


@pytest.mark.parametrize("reads", ["form", "page"])
def test_what_a_short_session_brings_back_keeps_the_keys_limits(web, reads):
    """`sid=alice` doesn't look like a secret, but once a key was used it can be its session."""
    token = "aB3xK9mQ2pL7wR5tY8nZ"
    web.pages["/v1/start"] = (200, {"Set-Cookie": "sid=alice; Path=/"}, {})
    page = (
        f'<form action="/x"><select name="t"><option value="{token}">key</option></select></form>'
    )
    web.pages["/v1/token"] = (200, {}, page if reads == "form" else f"your key: {token}")
    look = ({"action": "inspect_form", "args": {"url": f"{web.base}/v1/token"}} if reads == "form"
            else step("GET", f"{web.base}/v1/token"))  # fmt: skip
    svc = service([step("GET", f"{web.base}/v1/start", auth="tok"), look, step("GET", f"{web.base}/admin?token={token}")],
                  tok={"allow_urls": [f"GET {web.base}/v1/"]})  # fmt: skip
    result = do(svc)
    assert (
        web.did()[:2] == ["GET /v1/start", "GET /v1/token"]
        and "alice" in web.seen[1].headers["cookie"]
    )
    assert not any(p.startswith("GET /admin") for p in web.did())
    assert token not in json.dumps(result)


def test_a_cookie_with_no_key_used_leaves_a_page_as_it_was(web):
    """A preference isn't a session: what looks like a key there may be used as it is."""
    web.pages["/a"] = (200, {"Set-Cookie": "theme=light; Path=/"}, {})
    web.pages["/b"] = (200, {}, '<form action="/x"><input name="aB3xK9mQ2pL7wR5tY8nZ"></form>')
    steps = [step("GET", f"{web.other}/a"), {"action": "inspect_form", "args": {"url": f"{web.other}/b"}},
             step("GET", f"{web.other}/c?commit=aB3xK9mQ2pL7wR5tY8nZ")]  # fmt: skip
    do(service(steps, tok=key(web)))
    assert "theme=light" in web.seen[1].headers["cookie"]
    assert web.did() == ["GET /a", "GET /b", "GET /c?commit=aB3xK9mQ2pL7wR5tY8nZ"]


@pytest.mark.parametrize("does", ["inspect_form", "fill_form"])
@pytest.mark.parametrize(
    "inside", ["", "<!-- </form> -->", "<b title='</form>'></b>", "</label></form><label for=who>"]
)
def test_a_page_of_forms_cut_by_the_limit_isnt_read(web, does, inside):
    """What was cut can leave the start of a key in a label, and no reading of half a page can
    tell: a form may end in a comment, and a label may go on after its form."""
    import dataclasses

    label = (
        f'<form action="/two"><input name="who" id="who"><label for="who">orange marmalade{inside} '
    )
    web.pages["/page"] = (
        200,
        {},
        '<form action="/one"><input name="q"></form>' + label + "sandwich</label></form>",
    )
    args = {"url": f"{web.base}/page"} | ({"fields": {"q": "hi"}} if does == "fill_form" else {})
    steps = [step("GET", f"{web.base}/a", auth="tok"), {"action": does, "args": args},
             act("finish", summary="done", return_last_result=True)]  # fmt: skip
    svc = service(steps, stores=visible("orange marmalade sandwich"), tok=key(web, confirm=False))
    limits = dataclasses.replace(svc.config.limits, http_max_bytes=43 + len(label))
    svc.config = dataclasses.replace(svc.config, limits=limits)
    result = svc.run_task({"task": "look"})
    assert web.did() == ["GET /a", "GET /page"] and result["data"]["mi"]["failed"] == 1
    assert "orange" not in json.dumps(result)


# ----------------------------------------------------------- the thirteenth, Codex's too


@pytest.mark.parametrize("ask", ["call_api", "run_task"])
@pytest.mark.parametrize("code", [201, 404])
def test_a_key_that_reads_like_the_status_changes_nothing(web, ask, code):
    web.pages["/x"] = (code, {}, {"id": 7})
    steps = [step("POST", f"{web.base}/x", auth="tok", json={}), act("finish", summary="done")]
    svc = service(steps, stores=visible(str(code)), tok=key(web, confirm=False))
    result = (
        call(svc, "POST", f"{web.base}/x") if ask == "call_api" else svc.run_task({"task": "do it"})
    )
    assert web.did() == ["POST /x"]
    if ask == "call_api":
        assert result["status"] == ("ok" if code < 400 else "error") and result["data"]["body"] == {
            "id": 7
        }
        assert result["data"].get("error") == (None if code < 400 else "http_status")
    else:
        assert result["data"]["mi"]["failed"] == (code >= 400)


@pytest.mark.skipif(os.name != "posix", reason="a shell script")
def test_a_key_that_reads_like_the_exit_code_changes_nothing(tmp_path):
    from fakes.model import ScriptedRuntime

    tool = tmp_path / "tool"
    tool.write_text("#!/bin/sh\nexit 127\n")
    tool.chmod(0o755)
    cfg = parse({"secrets": {"pin": {"ref": "keychain://mi/pin"}},
                 "commands": {"c": {"path": str(tool), "env": {"P": "pin"}}}})  # fmt: skip
    steps = [act("run_command", args={"command": "c", "args": []}), act("finish", summary="done")]
    result = Service(cfg, runtime=ScriptedRuntime(steps), stores=visible("127")).run_task(
        {"task": "do it"}
    )
    assert result["data"]["mi"]["failed"] == 1
