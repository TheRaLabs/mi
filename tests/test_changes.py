"""Ask only before a change (docs/sdlc/direct-calls/spec.md A), through run_task."""

import json
import os
import sys
import threading

import pytest

from fakes.model import act
from fakes.model import http as call
from fakes.site import VALUE, Site, service
from mi_bot import cli, confirm
from mi_bot.config import ConfigError, load, parse
from mi_bot.paths import get_paths
from mi_bot.service import Service


@pytest.fixture
def web():
    server = Site()
    yield server
    server.close()


class User:
    """Who answers the dialogs, and what they were shown."""

    def __init__(self, *answers):
        self.answers, self.shown, self.during = list(answers), [], lambda: None

    def __call__(self, secret, tool, destination, brief=""):
        self.shown.append((tool, confirm.message(secret, tool, destination), brief))
        self.during()
        return self.answers.pop(0) if self.answers else True


def key(web, **kw):
    return {
        "allow_urls": [f"{web.base}/"],
        "inject": ["auth", "body", "form"],
        "confirm": "changes",
        **kw,
    }


def do(service, cancel=None):
    return service.run_task({"task": "look"}, cancel)


def post(web, path="/issues", **kw):
    return call("POST", f"{web.base}{path}", **kw)


# ------------------------------------------------------------------------ A1, the setting


@pytest.mark.parametrize("value", ['"writes"', '""', "1"])
def test_confirm_takes_true_false_or_changes(value):
    for table in ('[secrets.k]\nref = "keychain://mi/k"', '[envfiles.k]\npath = "/x/.env"'):
        path = get_paths().config_file
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"{table}\nconfirm = {value}\n")
        with pytest.raises(ConfigError, match='true, false or "changes"'):
            load(path)


def test_a_commands_confirm_is_still_yes_or_no():
    with pytest.raises(ConfigError, match="true or false"):
        parse({"commands": {"c": {"path": "/bin/cat", "confirm": "changes"}}})


def test_reads_go_unasked_and_each_change_asks(web):
    user = User()
    steps = [call("GET", f"{web.base}/a", auth="tok"), call("HEAD", f"{web.base}/a", auth="tok"),
             post(web, auth="tok"), call("DELETE", f"{web.base}/b", auth="tok")]  # fmt: skip
    assert do(service(steps, confirm=user, tok=key(web)))["status"] == "ok"
    assert web.did() == ["GET /a", "HEAD /a", "POST /issues", "DELETE /b"]
    assert [t for t, _, _ in user.shown] == ["change", "change"]  # one each, never remembered


@pytest.mark.parametrize("answer", [False, None])
def test_no_yes_no_change(web, answer):
    result = do(service([post(web, auth="tok")], confirm=User(answer), tok=key(web)))
    assert result["status"] == "needs_user" and web.seen == []
    assert result["data"]["error"] == "confirmation_denied"
    assert ("confirm = false" in result["summary"]) is (answer is None)  # A6: which setting


def test_a_key_is_not_fetched_before_the_yes(web):
    fetched = []

    class Store:
        def fetch(self, ref):
            fetched.append(ref)
            raise AssertionError("fetched before the user said yes")

    svc = service(
        [post(web, auth="tok")], confirm=User(False), stores={"keychain": Store()}, tok=key(web)
    )
    result = do(svc)  # a task turns what a store raises into an error, so look at both
    assert fetched == [] and result["data"]["error"] == "confirmation_denied"


@pytest.mark.parametrize("cookie", [{}, {"Set-Cookie": "sid=alice"}])
def test_a_change_asks_while_the_key_is_in_play_though_it_carries_none(web, cookie):
    web.pages["/a"] = (200, cookie, {})
    user = User(False)
    do(service([call("GET", f"{web.base}/a", auth="tok"), post(web)], confirm=user, tok=key(web)))
    assert web.did() == ["GET /a"]
    assert "in a task that has used tok:" in user.shown[0][1]


def test_a_task_that_never_used_the_key_isnt_asked(web):
    user = User()
    do(service([post(web)], confirm=user, tok=key(web)))
    assert user.shown == [] and web.did() == ["POST /issues"]


def test_a_yes_is_for_the_address_it_showed(web):
    web.pages["/issues"] = (307, {"Location": "/admin"}, {})
    do(service([post(web, auth="tok")], confirm=User(), tok=key(web)))
    assert web.did() == ["POST /issues"]


def test_a_redirect_that_only_reads_is_followed(web):
    web.pages["/issues"] = (303, {"Location": "/made"}, {})
    do(service([post(web, auth="tok")], confirm=User(), tok=key(web)))
    assert web.did() == ["POST /issues", "GET /made"]


def test_a_read_cant_pass_as_one_and_change_something(web):
    user = User()
    do(service([call("GET", f"{web.base}/a", auth="tok", headers={"X-HTTP-Method-Override": "DELETE"})],
               confirm=user, tok=key(web)))  # fmt: skip
    assert web.seen == [] and user.shown == []


def test_confirm_all_and_a_change_are_one_question(web):
    user = User()
    do(service([post(web, auth="tok")], confirm=user, security={"confirm_all": True}, tok=key(web)))
    assert [t for t, _, _ in user.shown] == ["change"] and web.did() == ["POST /issues"]


def test_confirm_true_asks_once_a_task_as_before(web):
    user = User()
    do(service([post(web, auth="tok"), post(web, "/b", auth="tok")], confirm=user,
               tok=key(web, confirm=True)))  # fmt: skip
    assert [t for t, _, _ in user.shown] == ["http_request"] and len(web.seen) == 2


def test_mi_fills_in_such_a_key_for_a_read_only(web):
    """A7, though the task names the write's URL, which is what a fill of a write needs."""
    steps = [call("GET", f"{web.base}/a"), post(web)]
    cfg = service(steps, confirm=User(True), tok=key(web))
    cfg.run_task({"task": f"post to {web.base}/issues"})
    assert ["authorization" in r.headers for r in web.seen] == [True, False]


@pytest.mark.skipif(os.name != "posix", reason="a shell command")
def test_everything_else_asks_as_with_true(web):
    from fakes.model import ScriptedRuntime

    cfg = parse({"secrets": {"tok": {"ref": "keychain://mi/tok", "confirm": "changes"}},
                 "commands": {"c": {"path": "/bin/echo", "env": {"T": "tok"}, "confirm": False}}})  # fmt: skip
    user = User(False)
    step = act("run_command", args={"command": "c", "args": []})
    result = Service(cfg, runtime=ScriptedRuntime([step]), stores={}, confirm=user).run_task(
        {"task": "x"}
    )
    assert result["data"]["error"] == "confirmation_denied" and user.shown[0][0] == "run_command"


# ----------------------------------------------------------------- A5, one at a time, cancel


@pytest.mark.parametrize("step", ["change", "use"])
def test_a_task_cancelled_during_the_dialog_sends_nothing(web, step):
    cancel, user = threading.Event(), User(True)
    user.during = cancel.set
    asks = "changes" if step == "change" else True
    result = do(service([post(web, auth="tok")], confirm=user, tok=key(web, confirm=asks)), cancel)
    assert result["data"]["error"] == "cancelled" and web.seen == [] and len(user.shown) == 1


@pytest.mark.skipif(os.name != "posix", reason="a shell command")
def test_a_command_cancelled_during_its_dialog_doesnt_run(tmp_path):
    from fakes.model import ScriptedRuntime

    cancel, user, made = threading.Event(), User(True), tmp_path / "made"
    user.during = cancel.set
    cfg = parse(
        {"commands": {"c": {"path": "/usr/bin/touch", "args_prefix": [str(made)], "confirm": True}}}
    )
    step = act("run_command", args={"command": "c", "args": []})
    result = do(Service(cfg, runtime=ScriptedRuntime([step]), stores={}, confirm=user), cancel)
    assert result["data"]["error"] == "cancelled" and not made.exists()


def test_a_second_dialog_waits_for_the_first():
    showing, most, go = [], [], threading.Event()

    def slow(*args):
        showing.append(1)
        most.append(len(showing))
        go.wait(5)
        showing.pop()
        return True

    asked = Service(parse({}), stores={}, confirm=slow)
    threads = [threading.Thread(target=asked.confirm, args=("k", "t", "d")) for _ in range(3)]
    [t.start() for t in threads]
    go.set()
    [t.join() for t in threads]
    assert most == [1, 1, 1]


def test_a_dialog_that_waits_too_long_is_busy(web):
    cfg = service([call("GET", f"{web.base}/a", auth="tok")], tok=key(web, confirm=True))
    from dataclasses import replace

    cfg.config = replace(cfg.config, limits=replace(cfg.config.limits, queue_seconds=0))
    with cfg.dialog_lock:
        do(cfg)
    assert web.seen == []


# --------------------------------------------------------------------- A4, what it shows


def test_the_dialog_shows_the_request_and_names_the_key(web):
    user = User(False)
    do(service([post(web, "/issues?x=1", auth="tok", json={"title": "Hi", "k": "{{secret:tok}}"},
                     headers={"X-Mode": "force"})], confirm=user, tok=key(web)))  # fmt: skip
    text = user.shown[0][1]
    assert text.startswith("mi wants to make a change with tok:\n\nPOST ")
    assert f"POST {web.base}/issues?x=1\nheader X-Mode: force\nbody, " in text
    assert '    {\n      "title": "Hi",\n      "k": "{{secret:tok}}"\n    }' in text
    assert text.endswith("\n\nAllow this request?") and VALUE not in text


def test_a_form_shows_what_was_typed_and_counts_what_wasnt(web):
    page = ('<form action="/order" method="POST"><input name="who"><input name="size">'
            '<input type="hidden" name="h" value="secret plan"></form>')  # fmt: skip
    web.pages["/page"] = (200, {}, page)
    user = User(False)
    step = {"action": "fill_form", "args": {"url": f"{web.base}/page",
                                            "fields": {"who": "{{secret:tok}}", "size": "small"}}}  # fmt: skip
    do(service([step], confirm=user, tok=key(web)))
    text = user.shown[0][1]
    assert "    who = {{secret:tok}}\n    size = small\nand 1 hidden field(s) the page adds" in text


def shown(monkeypatch, platform, body="", url="https://a.example/x", headers=None):
    monkeypatch.setattr(sys, "platform", platform)
    title = confirm.change_title(["k"], [])
    text = confirm.change_text(title, "POST", url, headers or {}, body.split("\n") if body else [])
    if text is None:
        return None
    full, short = text
    for part in {short or full}:
        assert confirm.fits(confirm.message(title, "change", part))
    return full, short


@pytest.mark.parametrize("platform", ["darwin", "linux", "win32"])
def test_a_short_body_is_whole_everywhere(monkeypatch, platform):
    full, short = shown(monkeypatch, platform, "a line\nanother")
    assert full.endswith("body, 14 characters:\n    a line\n    another") and short == ""


@pytest.mark.parametrize(
    "body", ["x" * 5000, "\n".join(f"line {n}" for n in range(300)), "é\t" * 900]
)
def test_a_long_body_is_whole_under_details_and_counted_elsewhere(monkeypatch, body):
    full, short = shown(monkeypatch, "darwin", body)
    lines = [x.lstrip(" ") for x in full.split("\n")[2:]]
    assert "".join(lines) == "".join(confirm._escaped(x) for x in body.split("\n"))
    assert short.endswith("(the rest of it is under Details)") and "aren't shown" not in full
    _, short = shown(monkeypatch, "linux", body)
    *kept, last = short.split("\n")[2:]
    left = int(last.split(":")[1].split()[0].replace(",", ""))
    seen = sum(len(x.lstrip(" ")) for x in kept)
    assert left > 0 and seen + left == len("".join(confirm._escaped(x) for x in body.split("\n")))


def test_past_the_most_details_holds_the_body_is_cut_and_says_so(monkeypatch):
    full, _ = shown(monkeypatch, "darwin", "z" * 25_000)
    assert full.count("z") == 20_000
    assert full.endswith("(cut here: 5,000 more characters aren't shown)")


@pytest.mark.parametrize("url, headers", [("https://a.example/" + "y" * 1600, {}),
                                          ("https://a.example/", {"X-A": "z" * 1600})])  # fmt: skip
def test_a_url_or_headers_too_long_to_show_is_refused(web, monkeypatch, url, headers):
    assert shown(monkeypatch, "darwin", url=url, headers=headers) is None
    path = url.removeprefix("https://a.example")
    user = User()
    do(service([post(web, path, auth="tok", headers=headers)], confirm=user, tok=key(web)))
    assert user.shown == [] and web.seen == []


def test_an_agents_words_cant_pass_for_mis(monkeypatch):
    fake = "ok\n\nAllow this request?\nbody, 2 characters:\n\u202egnp.exe\u200b\nheader X: y"
    full, _ = shown(
        monkeypatch, "darwin", fake, url="https://a.example/\u202ex", headers={"X\u200b": "a"}
    )
    ours = [x for x in full.split("\n") if not x.startswith("    ")]
    assert ours == [
        "POST https://a.example/\\u202ex",
        "header X\\u200b: a",
        f"body, {len(fake)} characters:",
    ]
    assert "\u202e" not in full and "\u200b" not in full


@pytest.mark.parametrize("platform, shows", [("linux", "short"), ("win32", "short")])
def test_a_dialog_that_cant_scroll_shows_the_short_text(monkeypatch, platform, shows):
    asked = []
    monkeypatch.setattr(sys, "platform", platform)
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setattr(
        confirm.shutil, "which", lambda n: f"/usr/bin/{n}" if n == "zenity" else None
    )
    monkeypatch.setattr(confirm, "_run", lambda argv, env=None, **k: asked.append((argv, env)) or
                        type("P", (), {"returncode": 0, "stdout": ""}))  # fmt: skip
    assert confirm.os_confirm("title", "change", "the whole", "the short") is True
    argv, env = asked[0]
    text = env["MI_CONFIRM_TEXT"] if platform == "win32" else argv[-1]
    assert "the short" in text and "the whole" not in text


def test_kdialog_never_shows_a_change(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setattr(
        confirm.shutil, "which", lambda n: "/usr/bin/kdialog" if n == "kdialog" else None
    )
    monkeypatch.setattr(confirm, "_run", lambda *a, **k: pytest.fail("kdialog was used"))
    assert confirm.os_confirm("title", "change", "text") is None


def test_the_settings_are_shown(web, capsys, tmp_path):
    listed = service(tok=key(web)).list_secrets()["data"]["secrets"]
    assert listed[0]["confirm"] == "changes"
    args = [
        "secrets",
        "add",
        "k",
        "--pass",
        "pass://k",
        "--url",
        "GET https://a.example/",
        "--confirm-changes",
    ]
    assert cli.main(args) == 0
    spec = load(get_paths().config_file).secrets["k"]
    assert spec.confirm == "changes" and spec.allow_urls == ("GET https://a.example/",)
    assert json.dumps(listed)


# ------------------------------------------------- a limited key's token (spec M2, for #67)


@pytest.mark.parametrize("page", ["json", "form"])
def test_a_token_that_came_by_cookie_alone_has_the_keys_limits(web, page):
    """A request with only a cookie carries no key, so what it brought back used to be good for
    the whole site, outside the entries of the limited key the cookie came from."""
    token = "aB3xK9mQ2pL7wR5tY8nZ"
    web.pages["/v1/start"] = (200, {"Set-Cookie": "session=Zx8Kq2Lm9Rt4Yw7Bn3Vc"}, {})
    web.pages["/v1/token"] = (200, {}, {"access_token": token} if page == "json" else
                              f'<form><select name="k"><option value="{token}">{token}</select></form>')  # fmt: skip
    get = (call("GET", f"{web.base}/v1/token") if page == "json"
           else {"action": "inspect_form", "args": {"url": f"{web.base}/v1/token"}})  # fmt: skip
    steps = [call("GET", f"{web.base}/v1/start", auth="tok"), get]
    steps += [call("GET", f"{web.base}{p}", auth="issued_1") for p in ("/admin", "/v1/me")]
    result = do(service(steps, tok={"allow_urls": [f"GET {web.base}/v1/"]}))
    assert web.did() == ["GET /v1/start", "GET /v1/token", "GET /v1/me"], result


@pytest.mark.parametrize("how, sent", [
    ({"headers": {"X-HTTP-Method-Override": "DELETE"}}, False), ({"json": {"_method": "DELETE"}}, False),
    ({"json": {"title": "x"}}, True),
    ({"body": "--b\r\n\r\nx\r\n--b--", "headers": {"Content-Type": "multipart/form-data; boundary=b"}}, True),
])  # fmt: skip
def test_the_change_asked_about_is_the_one_that_happens(web, how, sent):
    """A POST that is really a DELETE isn't offered as a POST. A body mi can't check is shown
    as it is, for the user to judge: only a key limited by method refuses that."""
    user = User()
    do(service([post(web, auth="tok", **how)], confirm=user, tok=key(web)))
    assert len(web.seen) == len(user.shown) == sent


def test_a_read_with_a_body_mi_cant_check_is_refused(web):
    how = {
        "body": "--b\r\n\r\nx\r\n--b--",
        "headers": {"Content-Type": "multipart/form-data; boundary=b"},
    }
    do(service([call("GET", f"{web.base}/a", auth="tok", **how)], confirm=User(), tok=key(web)))
    assert web.seen == []


def test_a_token_from_a_site_the_limited_key_never_reaches_is_free_there(web):
    """Its cookies and tokens stay on its own site, so nothing of its power is in this one."""
    web.pages["/token"] = (200, {}, {"access_token": "aB3xK9mQ2pL7wR5tY8nZ"})
    steps = [call("GET", f"{web.base}/start", auth="tok"), call("GET", f"{web.other}/token"),
             call("GET", f"{web.other}/me", auth="issued_1")]  # fmt: skip
    do(service(steps, tok={"allow_urls": [f"GET {web.base}/"]}))
    assert web.did() == ["GET /start", "GET /token", "GET /me"]


# ------------------------------------------------------- found by Codex's review of the diff


@pytest.mark.parametrize(
    "body", ['{"action": "DELETE ALL", "action": "preview"}', '{"n": 1.0e2, "m": 100.00}']
)
def test_the_dialog_shows_the_body_that_is_sent(web, body):
    """Read as JSON and written again, the first of two equal names is gone from the dialog, and
    not from the request."""
    user = User(False)
    do(service([post(web, auth="tok", body=body, headers={"Content-Type": "application/json"})],
               confirm=user, tok=key(web)))  # fmt: skip
    assert body in user.shown[0][1]


def test_a_request_with_no_body_says_so_and_no_more(web):
    user = User(False)
    do(service([call("DELETE", f"{web.base}/x", auth="tok")], confirm=user, tok=key(web)))
    assert user.shown[0][1].endswith("/x\nno body\n\nAllow this request?")


def test_another_key_doesnt_lift_a_limited_keys_limit_on_a_token(web):
    """The session is the limited key's, and an unlimited key goes along when the token is
    fetched: the token may hold the session's power."""
    web.pages["/v1/start"] = (200, {"Set-Cookie": "session=Zx8Kq2Lm9Rt4Yw7Bn3Vc"}, {})
    web.pages["/v1/token"] = (200, {}, {"access_token": "aB3xK9mQ2pL7wR5tY8nZ"})
    steps = [
        call("GET", f"{web.base}/v1/start", auth="tok"),
        call("GET", f"{web.base}/v1/token", auth="wide"),
    ]
    steps += [call("GET", f"{web.base}{p}", auth="issued_1") for p in ("/admin", "/v1/me")]
    do(
        service(
            steps,
            tok={"allow_urls": [f"GET {web.base}/v1/"]},
            wide={"allow_urls": [f"{web.base}/"]},
        )
    )
    assert web.did() == ["GET /v1/start", "GET /v1/token", "GET /v1/me"]


def test_a_task_cancelled_while_the_site_is_looked_up_sends_nothing(web):
    cancel = threading.Event()
    svc = service([post(web, auth="tok")], tok=key(web, confirm=False))
    svc.runner_kw["resolver"] = lambda host, port: cancel.set() or ["127.0.0.1"]
    result = do(svc, cancel)
    assert result["data"]["error"] == "cancelled" and web.seen == []


@pytest.mark.skipif(os.name != "posix", reason="a shell command")
@pytest.mark.parametrize("ask", ["command", "env file"])
def test_a_value_dialog_and_a_question_dont_show_at_once(tmp_path, monkeypatch, ask):
    from fakes.model import ScriptedRuntime

    showing, most = [], []

    def dialog(*args):
        showing.append(1)
        most.append(len(showing))
        threading.Event().wait(0.1)
        showing.pop()
        return "a-typed-value-1" if args[0] in ("VALUE", "KEY") else True

    monkeypatch.setattr(confirm, "os_envfile_prompt", dialog)
    cfg = parse({"commands": {"c": {"path": "/bin/cat", "stdin": {"prompt": "VALUE"}}}})
    step = act("run_command", args={"command": "c", "args": []})
    svc = Service(
        cfg, runtime=ScriptedRuntime([step]), stores={}, confirm=dialog, prompt_command=dialog
    )
    typed = {"command": lambda: do(svc), "env file": lambda: svc.envfile(
        "set", {"file": str(tmp_path / ".env"), "key": "KEY"})}[ask]  # fmt: skip
    threads = [
        threading.Thread(target=typed),
        threading.Thread(target=svc.confirm, args=("k", "t", "d")),
    ]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert most == [1, 1]


def test_a_value_dialog_that_waits_too_long_is_busy(tmp_path, monkeypatch):
    from dataclasses import replace

    monkeypatch.setattr(confirm, "os_envfile_prompt", lambda *a: pytest.fail("shown over another"))
    svc = Service(parse({}), stores={})
    svc.config = replace(svc.config, limits=replace(svc.config.limits, queue_seconds=0))
    with svc.dialog_lock:
        result = svc.envfile("set", {"file": str(tmp_path / ".env"), "key": "KEY"})
    assert result["data"]["error"] == "busy" and result["status"] == "error"


def test_the_macos_dialog_opens_short_and_breaks_lines_between_words(monkeypatch):
    body = "a word and another " * 60
    full, short = shown(monkeypatch, "darwin", body)
    assert (
        short.count("\n") == 2 + confirm.SHORT_BODY
    )  # the URL, the size, ten lines, where the rest is
    ends = [x for x in full.split("\n")[2:-1]]
    assert all(x.endswith(" ") for x in ends) and len(ends) > 20
    assert "".join(x.lstrip(" ") for x in full.split("\n")[2:]).split() == body.split()


def test_a_body_that_fits_is_still_short_first_on_macos(monkeypatch):
    lines = "\n".join(f"line {n}" for n in range(20))
    full, short = shown(monkeypatch, "darwin", lines)
    assert "line 19" in full and "line 9" in short and "line 10" not in short
    full, short = shown(monkeypatch, "linux", lines)
    assert "line 19" in full and short == ""


@pytest.mark.parametrize(
    "headers",
    [
        {"Content-Encoding": "deflate"},
        {"content-encoding": "gzip"},
        {"Content-Type": "text/plain; charset=utf-7"},
    ],
)
def test_a_body_in_another_writing_isnt_asked_about(web, headers):
    """The server would read something else than the dialog shows."""
    user = User()
    svc = service(
        [call("POST", f"{web.base}/x", auth="tok", body="D0Up0IZUnnnnnnn", headers=headers)],
        confirm=user,
        tok=key(web),
    )
    do(svc)
    assert (
        svc._runner.last_trace.tool_errors == ["confirm_unclear"]
        and user.shown == []
        and web.seen == []
    )


def test_a_form_in_text_is_asked_about_only_if_it_reads_as_it_is_shown(web):
    head = '--b\r\nContent-Disposition: form-data; name="a"\r\n'
    for more, asked in (
        ("", 1),
        ("Content-Transfer-Encoding: base64\r\n", 0),
        ("Content-Type: text/plain; charset=utf-7\r\n", 0),
        ("Content-Type: text/plain;\r\n charset=utf-7\r\n", 0),  # one header on two lines
        ("Content-Type: text/plain;\n\tcharset=utf-7\r\n", 0),
        ("X-A: 1\rContent-Type: text/plain; charset=utf-7\r\n", 0),  # some end a line there too
        ("X-A: 1\rContent-Transfer-Encoding: base64\r\n", 0),
        ("Content-Type: text/plain;\r\n charset=utf-8\r\n", 1),
        ("Content-Transfer-Encoding:\r\n 8bit\r\n", 1),
    ):
        user = User()
        do(service([call("POST", f"{web.base}/x", auth="tok", body=f"{head}{more}\r\n1\r\n--b--\r\n",
                         headers={"Content-Type": "multipart/form-data; boundary=b"})], confirm=user, tok=key(web)))  # fmt: skip
        assert len(user.shown) == asked
