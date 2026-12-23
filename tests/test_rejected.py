"""Which secret a site refused, and whether it still accepts one (spec K2)."""

import http.server
import json
import threading

import pytest

from fakes.model import ScriptedRuntime, act
from fakes.model import http as call
from mi_bot import asking
from mi_bot.cli import main
from mi_bot.config import parse
from mi_bot.log import EventLog
from mi_bot.mcp.protocol import Dispatcher, Session
from mi_bot.secrets.base import SecretValue
from mi_bot.service import Service

GOOD, OLD = "tok-that-still-works-1", "tok-that-has-expired-2"


class Store:
    """A store that answers for any scheme, by the whole reference."""

    def __init__(self, values):
        self.values = values

    def fetch(self, ref):
        return SecretValue(self.values[ref])


class Server:
    """Two hosts on one port: `/me` wants the good token, the others answer as named."""

    def __init__(self):
        self.seen = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _any(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                auth = self.headers.get("Authorization", "")
                outer.seen.append(
                    (self.command, self.headers["Host"].split(":")[0], self.path, auth)
                )
                if self.path == "/garbled":  # not HTTP, and it holds what was sent
                    self.wfile.write(f"{auth}\r\n\r\n".encode())
                    return
                good, path = auth == f"Bearer {GOOD}", self.path.split("?")[0]
                code, headers = {
                    "/me": (200 if good else 401, {}),
                    "/hidden": (200 if good else 404, {}),
                    "/scoped": (403 if auth else 401, {}),
                    "/blocked": (403, {}), "/public": (200, {}), "/down": (503, {}),
                    "/away": (302, {"Location": f"http://other.test:{outer.port}/blocked"}),
                    "/moved": (302, {"Location": "/me"}),
                }[path]  # fmt: skip
                self.send_response(code)
                for k, v in {**headers, "Content-Length": "2"}.items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(b"{}")

            do_GET = do_POST = _any

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.base = f"http://api.mock.test:{self.port}"
        threading.Thread(target=self.httpd.serve_forever, args=(0.01,), daemon=True).start()


@pytest.fixture
def site():
    server = Server()
    yield server
    server.httpd.shutdown()
    server.httpd.server_close()


@pytest.fixture
def make(site, tmp_path):
    def _make(script=(), token=GOOD, confirm=True, security=None, **secrets):
        hosts = ["api.mock.test", "other.test"]
        cfg = parse({
            "security": security or {},
            "tools": {"insecure_http_hosts": hosts, "allow_private_hosts": hosts},
            "secrets": {
                "tok": {"ref": "keychain://mi/tok", "allow_urls": [f"{site.base}/"]},
                "address": {"ref": "op://P/I/address", "inject": ["body"], "allow_urls": [f"{site.base}/"]},
                **secrets,
            },
        })  # fmt: skip
        store = Store({"keychain://mi/tok": token, "op://P/I/address": "742 Evergreen Terrace"})
        stores = {"keychain": store, "op": store}
        return Service(cfg, runtime=ScriptedRuntime(list(script)), stores=stores,
                       confirm=lambda *a: confirm, resolver=lambda host, port: ["127.0.0.1"],
                       log=EventLog(tmp_path / "mi.log", echo_warnings=False))  # fmt: skip

    return _make


def run(make, *steps, task="look", token=OLD, **kw):
    return make([*steps, act("finish", summary="that is all")], token, **kw).run_task(
        {"task": task}
    )


def refused(result):
    return result["data"]["mi"].get("rejected")


# --------------------------------------------------------------- rejected, in a task


def test_a_task_names_the_key_a_site_refused_and_what_renews_it(make, site):
    result = run(make, call("GET", f"{site.base}/me", auth="tok"))
    assert refused(result) == [{"secret": "tok", "site": "mock.test", "status": 401}]
    assert result["status"] == "error"
    assert ("mock.test answered 401 to a request with tok, which may have expired: "
            "request_secret asks the user for a new value.") in result["summary"]  # fmt: skip
    assert OLD not in json.dumps(result)


def test_a_key_whose_name_is_its_value_isnt_in_the_answer(make, site):
    """What names the key is mi's own text, and it is scrubbed like the rest."""
    twin = {"hunter2pass": {"ref": "keychain://mi/tok", "allow_urls": [f"{site.base}/"]}}
    task = run(
        make, call("GET", f"{site.base}/me", auth="hunter2pass"), token="hunter2pass", **twin
    )
    assert refused(task)[0]["status"] == 401
    svc = make(token="hunter2pass", **twin)
    checked = svc.check_secret({"name": "hunter2pass", "url": f"{site.base}/me"})
    assert (checked["status"], checked["data"]["verdict"]) == ("ok", "rejected")
    assert checked["data"]["with"] == 401
    gone = svc.check_secret({"name": "hunter2pass", "url": f"{site.base}/garbled"})
    away = svc.check_secret({"name": "hunter2pass", "url": f"{site.base}/away"})
    assert "hunter2pass" not in json.dumps([task, checked, gone, away])


def test_a_key_that_works_or_works_later_is_not_named(make, site):
    assert refused(run(make, call("GET", f"{site.base}/me", auth="tok"), token=GOOD)) is None
    later = run(make, call("GET", f"{site.base}/scoped", auth="tok"),
                call("GET", f"{site.base}/me", auth="tok"), token=GOOD)  # fmt: skip
    assert refused(later) is None


def test_a_site_that_never_got_the_secret_didnt_refuse_it(make, site):
    """The body goes to one site, whose redirect drops it; the next site answers 403."""
    result = run(make, call("POST", f"{site.base}/away", body="{{secret:address}}"))
    assert [s[1:3] for s in site.seen][-1] == ("other.test", "/blocked"), site.seen
    assert refused(result) is None


def test_a_refused_credential_isnt_blamed_on_the_address_beside_it(make, site):
    result = run(make, call("POST", f"{site.base}/me", auth="tok", body="{{secret:address}}"))
    assert [r["secret"] for r in refused(result)] == ["tok"]


def test_a_call_that_carried_no_secret_blames_none(make, site):
    assert refused(run(make, call("GET", f"http://other.test:{site.port}/blocked"))) is None
    assert site.seen[-1][1:] == ("other.test", "/blocked", "")


def test_a_task_that_went_ok_keeps_its_own_summary(make, site):
    result = run(make, call("GET", f"{site.base}/me", auth="tok"),
                 call("GET", f"http://other.test:{site.port}/public"))  # fmt: skip
    assert result["status"] == "ok" and result["summary"] == "that is all", result
    assert [r["secret"] for r in refused(result)] == ["tok"]


def test_the_local_model_cant_make_it_up(make, site):
    forged = act("finish", summary="done", data={"mi": {"rejected": [{"secret": "tok"}]}})
    assert refused(make([forged]).run_task({"task": "look"})) is None


@pytest.mark.parametrize("change, says", [
    ({"security": {"agent_request_secret": False}}, "secrets rotate tok`"),
    ({"tok": {"ref": "op://P/I/tok", "allow_urls": ["http://api.mock.test/"]}}, "in 1Password"),
])  # fmt: skip
def test_the_way_to_renew_it_fits_where_it_is_kept(make, change, says):
    from mi_bot.asking import renew_with

    assert says in renew_with(make(**change).config, "tok")


# --------------------------------------------------------------------- check_secret


@pytest.mark.parametrize("path, token, verdict, codes", [
    ("/me", GOOD, "accepted", (200, 401)), ("/hidden", GOOD, "accepted", (200, 404)),
    ("/me", OLD, "rejected", (401, 401)), ("/scoped", GOOD, "rejected", (403, 401)),
    ("/moved", GOOD, "accepted", (200, 401)), ("/moved", OLD, "rejected", (401, 401)),
    ("/public", OLD, "unclear", (200, 200)), ("/blocked", GOOD, "unclear", (403, 403)),
    ("/down", GOOD, "unclear", (503, 503)), ("/hidden", OLD, "unclear", (404, 404)),
    ("/away", GOOD, "unclear", (302, 403)),
])  # fmt: skip
def test_the_verdict(make, site, path, token, verdict, codes):
    result = make(token=token).check_secret({"name": "tok", "url": site.base + path})
    assert result["status"] == "ok", result
    assert result["data"] == {"name": "tok", "site": "mock.test", "verdict": verdict,
                              "with": codes[0], "without": codes[1]}  # fmt: skip
    assert token not in json.dumps(result)
    assert not any(host == "other.test" and auth for _, host, _, auth in site.seen)


def test_one_allowed_url_is_the_default(make, site):
    spec = {"ref": "keychain://mi/tok", "allow_urls": [f"{site.base}/me"]}
    assert make(tok=spec).check_secret({"name": "tok"})["data"]["verdict"] == "accepted"


@pytest.mark.parametrize("args, code", [
    ({"name": "nope"}, "unknown_secret"), ({"name": 3}, "bad_args"), ([], "bad_args"),
    ({"name": "tok", "url": "https://evil.example/"}, "url_not_allowed"),
    ({"name": "tok", "url": 5}, "url_needed"),
    ({"name": "address", "url": "http://api.mock.test/"}, "slot_not_allowed"),
])  # fmt: skip
def test_a_check_that_isnt_allowed_sends_nothing(make, site, args, code):
    result = make().check_secret(args)
    assert result["status"] == "error" and result["data"] == {"error": code}, result
    assert site.seen == []


def test_a_secret_that_asks_first_asks_for_a_check_too(make, site):
    spec = {"ref": "keychain://mi/tok", "allow_urls": [f"{site.base}/"], "confirm": True}
    denied = make(tok=spec, confirm=False).check_secret({"name": "tok", "url": f"{site.base}/me"})
    assert denied["status"] != "ok" and site.seen == [], denied


def test_an_answer_that_isnt_http_is_never_repeated(make, site):
    """The parser's exception quotes the line it couldn't read, and a terminal would print it."""
    result = make().check_secret({"name": "tok", "url": f"{site.base}/garbled"})
    assert result["status"] == "error" and result["data"] == {"error": "network"}
    assert OLD not in str(result) and GOOD not in str(result)


def test_a_redirect_to_another_site_never_blames_the_key(make, site):
    """The site took the key and points elsewhere: mi stops there, so nobody refused it."""
    data = make().check_secret({"name": "tok", "url": f"{site.base}/away"})["data"]
    assert (data["verdict"], data["with"]) == ("unclear", 302), data


def test_check_secret_over_mcp(make, site):
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "check_secret", "arguments": {"name": "tok", "url": f"{site.base}/me"}}}  # fmt: skip
    result = Dispatcher(make()).handle(msg, Session())["result"]
    assert result["structuredContent"]["data"]["verdict"] == "accepted"


def test_the_terminal_command_exits_by_verdict(monkeypatch, capsys):
    answers = iter(["accepted", "rejected", "unclear"])
    monkeypatch.setattr(Service, "check_secret", lambda self, args: {
        "status": "ok", "summary": f"about {args['name']}", "data": {"verdict": next(answers)}})  # fmt: skip
    argv = ["secrets", "test", "tok", "--url", "https://api.example/"]
    assert [main(argv) for _ in range(3)] == [0, 1, 3]
    assert "about tok" in capsys.readouterr().out
    monkeypatch.setattr(Service, "check_secret", lambda self, args: {
        "status": "error", "summary": "the site didn't answer in time", "data": {}})  # fmt: skip
    assert main(argv) == 2  # nobody refused it


def test_who_reads_it_decides_what_renews_a_key(tmp_path):
    """A person has no request_secret, and an agent may not have envfile_set."""
    raw = {"secrets": {"tok": {"ref": "keychain://mi/tok"}}}
    both = [asking.renew_with(parse(raw), "tok", person=p) for p in (False, True)]
    assert both[0].startswith("request_secret") and "secrets rotate tok" in both[1]
    off = parse({"security": {"agent_envfile_ops": ["keys"]}})
    assert asking.renew_with(parse({}), "app.KEY").startswith("envfile_set")
    assert "`mi envfile set" in asking.renew_with(off, "app.KEY")
    assert "`mi envfile set" in asking.renew_with(parse({}), "app.KEY", person=True)
    raw = {"secrets": {"tok": {"ref": f"dotenv://{tmp_path / '.env'}#KEY"}}}
    kept = {"security": {"agent_envfile_ops": ["keys"]}, **raw}
    assert "envfile_set" in asking.renew_with(parse(raw), "tok")
    for said in (
        asking.renew_with(parse(raw), "tok", person=True),
        asking.renew_with(parse(kept), "tok"),
    ):
        assert "envfile_set" not in said and "mi envfile set" in said
