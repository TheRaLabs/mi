"""Part 2: [envfiles] entries, whose every key is a secret named NAME.KEY.

End to end through TaskRunner.run with the scripted model and a small local API. Each test
owns a fresh canary as a key's value and checks it never reaches a result, a prompt or the
log. Spec: docs/sdlc/env-file-commands/part2-spec.md (Q1-Q20).
"""

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from fakes import HERE
from fakes.model import ScriptedRuntime, act, http
from mi_bot import envfiles
from mi_bot.agent import TaskRequest, TaskRunner
from mi_bot.config import parse
from mi_bot.log import EventLog
from mi_bot.scrub import Scrubber
from mi_bot.secrets.broker import SecretBroker
from mi_bot.secrets.stores import MemoryStore

HOST = "api.local.test"
OTHER = "api.othersite.test"  # another site, on the same local server


API_TOKEN = "tok_" + "q8Z" * 9  # the configured secret api_token's value


EVERY_OP = ["keys", "compare", "copy", "move", "set"]


class Api:
    """GET /api/user wants `Bearer <token>`; POST /api/echo echoes its body; /api/reply
    and /bunny/reply answer with whatever the test put in `reply`."""

    def __init__(self):
        self.token = ""
        self.reply: object = {}
        self.received: list[dict] = []
        api = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def send(self, code, body):
                data = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def handle_any(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n).decode() if n else ""
                auth = self.headers.get("Authorization", "")
                api.received.append({"path": self.path, "auth": auth, "body": body})
                path = self.path.split("?")[0]  # routes ignore the query string
                if path == "/api/user":
                    if auth != f"Bearer {api.token}":
                        return self.send(401, {"error": "bad token"})
                    return self.send(200, {"login": "alice"})
                if path == "/api/echo":
                    return self.send(200, {"echo": body})
                if path in ("/api/reply", "/bunny/reply"):
                    return self.send(200, api.reply)
                if path in ("/api/hop", "/api/away"):
                    here = f"http://{self.headers['Host']}"
                    there = here.replace(HOST, OTHER) if path == "/api/away" else here
                    self.send_response(302)
                    self.send_header("Location", f"{there}/api/user")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return None
                return self.send(404, {"error": "not found"})

            do_GET = do_POST = handle_any

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.server.server_address[1]
        threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        ).start()

    @property
    def base(self) -> str:
        return f"http://{HOST}:{self.port}"

    def saw(self, value: str) -> bool:
        return any(value in json.dumps(r) for r in self.received)

    def stop(self):
        self.server.shutdown()


class Box:
    """A project folder with an .env file, an [envfiles.app] entry for it, and a runner."""

    def __init__(self, tmp_path, canary, entry=None, mode="reference", top=None):
        self.canary = canary
        self.api = Api()
        self.api.token = canary
        self.dir = tmp_path / "app"
        self.dir.mkdir()
        self.file = self.dir / ".env"
        self.file.write_text(f"TOKEN={canary}\nOTHER=other-value-2\n")
        base = self.api.base
        if callable(entry):  # settings that need the API's URL
            entry = entry(base)
        top = dict(top or {})
        # the user turned every env-file operation on for agents (release-blockers B1); a
        # test's own [security] keys still apply on top
        security = {"exposure_mode": mode, "agent_envfile_ops": EVERY_OP,
                    **top.pop("security", {})}  # fmt: skip
        self.config = parse(
            {
                "security": security,
                "limits": {"task_seconds": 20, "http_seconds": 5},
                "tools": {"insecure_http_hosts": [HOST], "allow_private_hosts": [HOST]},
                "secrets": {
                    "api_token": {
                        "ref": "memory://api_token",
                        "description": "API token",
                        "allow_urls": [f"{base}/api/"],
                    }
                },
                "envfiles": {
                    "app": {
                        "path": str(self.file),
                        "description": "the app's keys",
                        "allow_urls": [f"{base}/api/"],
                        **(entry or {}),
                    }
                },
                **(top or {}),
            }
        )
        self.log_path = tmp_path / "state" / "mi.log"
        self.log = EventLog(self.log_path, echo_warnings=False)
        self.confirms: list[tuple] = []
        self.confirm_answer = True
        self.runtime: ScriptedRuntime | None = None

    def confirm(self, *args):
        self.confirms.append(args)
        return self.confirm_answer

    def run(self, script, task="do it", **kw):
        self.runtime = ScriptedRuntime(script)
        runner = TaskRunner(
            self.config, self.runtime, {"memory": MemoryStore({"api_token": API_TOKEN})},
            log=self.log, confirm=self.confirm, resolver=lambda host, port: ["127.0.0.1"],
        )  # fmt: skip
        self.result = runner.run(TaskRequest(task, **kw))
        self.trace = runner.last_trace
        return self.result

    def prompt(self, call=0) -> str:
        return "\n".join(m["content"] for m in self.runtime.client.calls[call])

    def enum(self, tool, field, call=0) -> list[str]:
        schema = self.runtime.client.schemas[call]
        for branch in schema["anyOf"]:
            if branch["properties"]["action"].get("const") == tool:
                return branch["properties"]["args"]["properties"].get(field, {}).get("enum", [])
        return []

    def shown(self, value: str) -> bool:
        """Whether `value`, in any encoding the scrubber knows, is in the result or in any
        message the model saw. Each text is searched as it was: a JSON dump of the trace
        escapes a value's backslashes twice, and a leak would never match."""
        s = Scrubber(high_entropy="off")
        s.add("x", value)
        texts = [json.dumps(self.result)]
        texts += [m["content"] for call in self.trace.messages for m in call]
        return any(s.find(text) for text in texts)

    def assert_no_leak(self, value=None):
        value = value or self.canary
        assert not self.shown(value), "a value in the result or in what the model saw"
        s = Scrubber(high_entropy="off")
        s.add("x", value)
        if self.log_path.exists():
            assert not s.find(self.log_path.read_text()), "a value in the log"

    def close(self):
        self.api.stop()


@pytest.fixture
def box(tmp_path, canary):
    b = Box(tmp_path, canary)
    yield b
    b.close()


def make_box(tmp_path, canary, **kw):
    return Box(tmp_path, canary, **kw)


# ------------------------------------------------------------------ Q4, Q7: names and values


def test_a_key_is_sent_as_auth_by_its_dotted_name(box):
    result = box.run(
        [http("GET", f"{box.api.base}/api/user", auth="app.TOKEN"), act("finish", summary="ok")]
    )
    assert result["status"] == "ok", result
    assert box.api.received[-1]["auth"] == f"Bearer {box.canary}"
    assert "app.TOKEN" in box.enum("http_request", "auth")
    box.assert_no_leak()


def test_a_key_appended_between_tasks_is_usable_in_the_next(box):
    box.run([act("finish", summary="ok")])
    assert "app.LATER" not in box.enum("http_request", "auth")
    with box.file.open("a") as fh:
        fh.write(f"LATER={box.canary}\n")
    result = box.run(
        [http("GET", f"{box.api.base}/api/user", auth="app.LATER"), act("finish", summary="ok")]
    )
    assert result["status"] == "ok", result
    assert "app.LATER" in box.enum("http_request", "auth")
    box.file.write_text("LATER=x-gone-later\n")  # TOKEN removed from the file
    box.run([act("finish", summary="ok")])
    assert "app.TOKEN" not in box.enum("http_request", "auth")


def test_the_file_is_read_twice_per_task_at_most_and_names_ask_nothing(
    tmp_path, canary, monkeypatch
):
    b = make_box(tmp_path, canary, entry={"confirm": True})
    events: list[str] = []
    real = envfiles.read_env_file

    def counting(path):
        events.append("read")
        return real(path)

    monkeypatch.setattr(envfiles, "read_env_file", counting)
    b.confirm = lambda *a: events.append("confirm") or True
    try:
        result = b.run(
            [
                http("GET", f"{b.api.base}/api/user", auth="app.TOKEN"),
                http("GET", f"{b.api.base}/api/reply", auth="app.OTHER"),
                http("GET", f"{b.api.base}/api/user", auth="app.TOKEN", headers={"X-n": "2"}),
                act("finish", summary="ok"),
            ]
        )
    finally:
        b.close()
    assert result["status"] == "ok", result
    # names at task start (no dialog), then one dialog for the entry, then values once
    assert events == ["read", "confirm", "read"]


def test_a_key_the_file_lost_mid_task_is_not_found(box):
    def drop(_messages):
        box.file.write_text("OTHER=other-value-2\n")
        return http("GET", f"{box.api.base}/api/user", auth="app.TOKEN")

    box.run([drop, act("finish", summary="tried")])
    assert box.trace.tool_errors[:1] == ["not_found"]
    assert not box.api.saw(box.canary)


def test_a_key_breaking_a_value_rule_is_refused_with_its_line(box):
    box.file.write_text(f"TOKEN={box.canary}\nBAD=$HOME/x\n")
    box.run([http("GET", f"{box.api.base}/api/user", auth="app.BAD"), act("finish", summary="x")])
    assert box.trace.tool_errors[:1] == ["value_unreadable"]
    assert "line 2" in json.dumps(box.trace.messages)
    assert "$HOME" not in json.dumps(box.result) + json.dumps(box.trace.messages)


# ------------------------------------------------------------------------ Q5: authorization


def test_secrets_may_name_the_entry_or_one_key(box):
    box.run([act("finish", summary="ok")], secrets=["app"])
    assert box.enum("http_request", "auth") == ["app.OTHER", "app.TOKEN"]
    box.run([act("finish", summary="ok")], secrets=["app.TOKEN"])
    assert box.enum("http_request", "auth") == ["app.TOKEN"]
    box.run([act("finish", summary="ok")])
    assert box.enum("http_request", "auth") == ["api_token", "app.OTHER", "app.TOKEN"]


def test_a_key_the_file_lacks_is_an_unknown_secret(box):
    result = box.run([act("finish", summary="ok")], secrets=["app.NOPE"])
    assert result["status"] == "needs_user"
    assert result["data"]["error"] == "unknown_secret"


def test_a_key_outside_the_list_is_refused_in_a_placeholder(tmp_path, canary):
    b = make_box(tmp_path, canary, entry={"inject": ["auth", "body"]})
    try:
        body = {"t": "{{secret:app.OTHER}}"}
        result = b.run(
            [http("POST", f"{b.api.base}/api/echo", json=body)] * 3, secrets=["app.TOKEN"]
        )
    finally:
        b.close()
    assert result["data"]["error"] == "invalid_output"  # every retry named an unknown secret
    assert not b.api.saw("other-value-2")


# --------------------------------------------------------------------- Q6: unreadable files


def test_an_unreadable_file_offers_no_keys_and_other_secrets_still_work(box):
    box.file.write_text(f"TOKEN={box.canary}\nthis line is garbage\n")
    box.api.token = API_TOKEN  # the configured secret's value this time
    result = box.run(
        [
            http("GET", f"{box.api.base}/api/user", auth="api_token"),
            act("finish", summary="tried"),
        ]
    )
    assert box.enum("http_request", "auth") == ["api_token"]
    assert result["status"] == "ok", result
    assert box.api.received[-1]["auth"] == f"Bearer {API_TOKEN}"


@pytest.mark.parametrize("named", ["app", "app.TOKEN"])
def test_a_named_unreadable_file_needs_the_user_with_rule_and_line(box, named):
    box.file.write_text(f"TOKEN={box.canary}\nthis line is garbage\n")
    result = box.run([act("finish", summary="ok")], secrets=[named])
    assert result["status"] == "needs_user", result
    assert result["data"]["error"] in ("env_file_refused", "env_file_unreadable")
    assert "app" in result["summary"] and "line 2" in result["summary"]
    assert "garbage" not in json.dumps(result)
    box.assert_no_leak()


def test_a_named_missing_file_needs_the_user(box):
    box.file.unlink()
    result = box.run([act("finish", summary="ok")], secrets=["app"])
    assert result["status"] == "needs_user"
    assert result["data"]["error"] == "env_file_unreadable"


# ------------------------------------------------------------------------ Q8: never visible


def test_a_key_is_hidden_from_the_model_in_direct_mode(tmp_path, canary):
    b = make_box(tmp_path, canary, mode="direct")
    b.api.reply = {"note": f"your key is {canary}"}
    try:
        result = b.run(
            [
                http("GET", f"{b.api.base}/api/reply", auth="app.TOKEN"),
                act("finish", summary="ok", return_last_result=True),
            ]
        )
    finally:
        b.close()
    assert result["status"] == "ok", result
    assert b.api.received[-1]["auth"] == f"Bearer {canary}"
    assert b.enum("read_secret", "name") == ["api_token"]  # the configured one only
    b.assert_no_leak()


# -------------------------------------------------------------------------- Q9: confirmation


def test_two_keys_of_a_confirmed_entry_ask_once_naming_the_entry(tmp_path, canary):
    b = make_box(tmp_path, canary, entry={"confirm": True})
    try:
        result = b.run(
            [
                http("GET", f"{b.api.base}/api/user", auth="app.TOKEN"),
                http("GET", f"{b.api.base}/api/reply", auth="app.OTHER"),
                act("finish", summary="ok"),
            ]
        )
    finally:
        b.close()
    assert result["status"] == "ok", result
    assert [c[0] for c in b.confirms] == ["app"]


def test_a_denied_entry_sends_nothing(tmp_path, canary):
    b = make_box(tmp_path, canary, entry={"confirm": True})
    b.confirm_answer = False
    try:
        result = b.run([http("GET", f"{b.api.base}/api/user", auth="app.TOKEN")])
    finally:
        b.close()
    assert result["status"] == "needs_user"
    assert result["data"]["error"] == "confirmation_denied"
    assert not b.api.saw(canary)


def test_confirm_all_asks_once_per_entry(tmp_path, canary):
    b = make_box(tmp_path, canary, top={"security": {"confirm_all": True}})
    try:
        b.run(
            [
                http("GET", f"{b.api.base}/api/user", auth="app.TOKEN"),
                http("GET", f"{b.api.base}/api/reply", auth="app.OTHER"),
                act("finish", summary="ok"),
            ]
        )
    finally:
        b.close()
    assert [c[0] for c in b.confirms] == ["app"]


# ------------------------------------------------------------------------------- Q10: use


def test_a_key_goes_in_a_body_placeholder(tmp_path, canary):
    b = make_box(tmp_path, canary, entry={"inject": ["auth", "body"]})
    try:
        result = b.run(
            [
                http("POST", f"{b.api.base}/api/echo", json={"t": "{{secret:app.TOKEN}}"}),
                act("finish", summary="ok", return_last_result=True),
            ]
        )
    finally:
        b.close()
    assert result["status"] == "ok", result
    assert b.api.saw(canary)  # it reached the API, and the echo came back redacted
    b.assert_no_leak()


def test_a_key_without_its_own_list_cannot_go_to_another_keys_url(tmp_path, canary):
    b = make_box(tmp_path, canary, entry=lambda base: {"keys": {"OTHER": [f"{base}/bunny/"]}})
    bunny = f"{b.api.base}/bunny/"
    try:
        b.run([http("GET", f"{bunny}reply", auth="app.TOKEN"), act("finish", summary="x")])
        assert b.trace.tool_errors[:1] == ["url_not_allowed"]
        b.run(
            [http("GET", f"{b.api.base}/api/reply", auth="app.OTHER"), act("finish", summary="x")]
        )
        assert b.trace.tool_errors[:1] == ["url_not_allowed"]  # replaced, not widened
        result = b.run(
            [http("GET", f"{bunny}reply", auth="app.OTHER"), act("finish", summary="ok")]
        )
        assert result["status"] == "ok", result
    finally:
        b.close()
    assert not b.api.saw(canary)


def test_a_command_env_gets_one_key(tmp_path, canary):
    cmd = {"path": sys.executable, "args_prefix": [str(HERE / "fake_cmd.py")]}
    b = make_box(
        tmp_path, canary, top={"commands": {"show": {**cmd, "env": {"TOKEN": "app.TOKEN"}}}}
    )
    try:
        result = b.run(
            [
                {"action": "run_command", "args": {"command": "show", "args": ["leak"]}},
                act("finish", summary="ok", return_last_result=True),
            ]
        )
    finally:
        b.close()
    assert result["status"] == "ok", result
    assert "token_set: True" in json.dumps(result)
    b.assert_no_leak()


def test_a_command_whose_key_is_gone_is_not_offered(tmp_path, canary):
    cmd = {"path": sys.executable, "args_prefix": [str(HERE / "fake_cmd.py")]}
    b = make_box(
        tmp_path, canary, top={"commands": {"show": {**cmd, "env": {"TOKEN": "app.MISSING"}}}}
    )
    try:
        b.run([act("finish", summary="ok")])
    finally:
        b.close()
    assert b.enum("run_command", "command") == []


# ------------------------------------------------------------- Q11: a key counts for its entry


def test_a_task_given_the_entry_that_used_a_key_is_ok(box):
    result = box.run(
        [http("GET", f"{box.api.base}/api/user", auth="app.TOKEN"), act("finish", summary="ok")],
        secrets=["app"],
    )
    assert result["status"] == "ok", result


def test_a_task_given_the_entry_that_used_nothing_is_not_done(box):
    result = box.run([act("finish", summary="ok")], secrets=["app"])
    assert result["data"]["error"] == "secrets_unused"


# --------------------------------------------------------------------- Q12, Q13: registration


def test_every_form_of_a_used_value_is_redacted(tmp_path, canary):
    pem_body = "MIIBVgIBADANBgkqhkiG9w0BAQEFAASCAUAwggE8AgEAAkEAq7BFUpkGp3"
    b = make_box(tmp_path, canary, entry={"inject": ["auth", "body"]})
    b.file.write_text(
        f"TOKEN={canary}\n"
        "PEM=old-pem-value-1\n"
        f'PEM="-----BEGIN TEST KEY-----\\n{pem_body}\\nsecond plain line here\\n'
        '-----END TEST KEY-----"\n'
    )
    raw = f"-----BEGIN TEST KEY-----\\n{pem_body}\\nsecond plain line here\\n-----END TEST KEY-----"
    b.api.reply = {
        "raw": raw,  # the text between the quotes, \n undecoded
        "line": f"one line: {pem_body}",
        # plain words: nothing but its registration as a line can withhold it (a token-shaped
        # line would be caught by the issued-handle pass anyway)
        "words": "second plain line here",
        "old": "old-pem-value-1",
        "armor": "-----BEGIN TEST KEY-----",
    }
    try:
        result = b.run(
            [
                http("POST", f"{b.api.base}/api/reply", json={"k": "{{secret:app.PEM}}"}),
                act("finish", summary="ok", return_last_result=True),
            ]
        )
    finally:
        b.close()
    assert result["status"] == "ok", result
    for value in (raw, pem_body, "second plain line here", "old-pem-value-1"):
        assert not b.shown(value), value
    assert b.shown("-----BEGIN TEST KEY-----")  # armor lines aren't registered


def test_public_and_short_values_are_not_registered(tmp_path, canary):
    b = make_box(tmp_path, canary, entry={"inject": ["auth", "body"], "public_keys": ["SITE"]})
    b.file.write_text("SITE=https://app.example.com/\nN=abc\n")
    b.api.reply = {"site": "https://app.example.com/", "n": "abc"}
    try:
        result = b.run(
            [
                http(
                    "POST",
                    f"{b.api.base}/api/reply",
                    json={"a": "{{secret:app.SITE}}", "b": "{{secret:app.N}}"},
                ),  # fmt: skip
                act("finish", summary="ok", return_last_result=True),
            ]
        )
    finally:
        b.close()
    assert result["status"] == "ok", result
    assert json.loads(b.api.received[-1]["body"]) == {"a": "https://app.example.com/", "b": "abc"}
    text = json.dumps(result)
    assert "https://app.example.com/" in text and '"abc"' in text


def test_a_numeric_value_echoed_as_a_json_number_is_redacted(tmp_path, canary):
    b = make_box(tmp_path, canary)
    b.file.write_text(f"TOKEN={canary}\nCHAT_ID=-1001234567890\n")
    b.api.reply = {"id": -1001234567890}
    try:
        b.run(
            [
                http("GET", f"{b.api.base}/api/reply", auth="app.CHAT_ID"),
                act("finish", summary="ok", return_last_result=True),
            ]
        )
    finally:
        b.close()
    assert b.api.received[-1]["auth"] == "Bearer -1001234567890"
    assert "1001234567890" not in json.dumps(b.trace.messages) + json.dumps(b.result)


def test_an_echo_under_a_credential_key_is_withheld_not_made_a_handle(box):
    box.api.reply = {"access_token": box.canary}
    box.run(
        [
            http("GET", f"{box.api.base}/api/reply", auth="app.TOKEN"),
            act("finish", summary="ok", return_last_result=True),
        ]
    )
    assert box.api.received[-1]["auth"] == f"Bearer {box.canary}"
    seen = json.dumps(box.trace.messages)
    assert "issued_" not in seen  # a handle would put the value back in the literal check
    box.assert_no_leak()


def test_a_credential_holding_a_file_word_is_still_a_handle(box):
    # only a whole file value is withheld outright; a token that merely contains one
    # ("access-production-...") is still issued as a handle the model can use
    box.file.write_text(f"TOKEN={box.canary}\nMODE=production\n")
    box.api.reply = {"access_token": "access-production-" + "Zq81x" * 5}
    box.run(
        [
            http("GET", f"{box.api.base}/api/reply", auth="app.MODE"),
            http("GET", f"{box.api.base}/api/reply", auth="app.TOKEN"),
            act("finish", summary="ok"),
        ]
    )
    observed = box.trace.messages[-1][-1]["content"]
    assert "[REDACTED:issued_1]" in observed, observed


def test_a_multi_line_key_as_auth_fails_without_showing_it(tmp_path, canary):
    b = make_box(tmp_path, canary)
    b.file.write_text(f'TOKEN="{canary}\\nsecond-line-{canary[::-1]}"\n')
    try:
        b.run([http("GET", f"{b.api.base}/api/user", auth="app.TOKEN"), act("finish", summary="x")])
    finally:
        b.close()
    assert b.trace.tool_errors[:1] == ["bad_header"]  # named, before http.client refuses it
    b.assert_no_leak()
    b.assert_no_leak(canary[::-1])


def test_a_file_word_in_a_later_url_is_not_refused(box):
    box.file.write_text(f"TOKEN={box.canary}\nMODE=production\n")
    result = box.run(
        [
            http("GET", f"{box.api.base}/api/reply", auth="app.MODE"),
            http("GET", f"{box.api.base}/api/user?env=production", auth="app.TOKEN"),
            act("finish", summary="ok"),
        ]
    )
    assert not [e for e in box.trace.tool_errors if e.startswith("literal_")]
    assert [r["path"] for r in box.api.received] == ["/api/reply", "/api/user?env=production"]
    assert result["status"] == "ok", result


# --------------------------------------------------------------- Q17, Q18: catalog and budget


def test_the_catalog_lists_an_entry_on_one_line(tmp_path, canary):
    b = make_box(tmp_path, canary, entry={"keys": {"BUNNY": [f"http://{HOST}:1/bunny/"]}})
    b.file.write_text("A_KEY=aaaa-1\nB_KEY=bbbb-2\nBUNNY=cccc-3\n")
    try:
        b.run([act("finish", summary="ok")])
    finally:
        b.close()
    prompt = b.prompt()
    entry_lines = [line for line in prompt.splitlines() if line.startswith("- app")]
    assert len(entry_lines) == 2, entry_lines
    assert "keys: A_KEY, B_KEY" in entry_lines[0] and "app.KEY" in entry_lines[0]
    assert entry_lines[1].startswith("- app.BUNNY (")
    assert f"http://{HOST}:1/bunny/" in entry_lines[1]


def test_an_entry_counts_once_against_the_catalog_limit(tmp_path, canary):
    secrets = {f"s{i:02d}": {"ref": f"memory://s{i}", "allow_urls": ["https://a.example/"]}
               for i in range(11)}  # fmt: skip
    b = make_box(tmp_path, canary, top={"secrets": secrets})
    b.file.write_text("".join(f"KEY_{i:02d}=value-{i:04d}\n" for i in range(40)))
    try:
        result = b.run([act("finish", summary="ok")])
    finally:
        b.close()
    assert result["status"] == "ok", result  # 11 secrets + 1 entry of 40 keys = 12
    assert len(b.enum("http_request", "auth")) == 40 + 11


def test_a_key_with_its_own_line_counts_against_the_catalog_limit(tmp_path, canary):
    secrets = {f"s{i:02d}": {"ref": f"memory://s{i}", "allow_urls": ["https://a.example/"]}
               for i in range(11)}  # fmt: skip
    b = make_box(tmp_path, canary, top={"secrets": secrets},
                 entry={"keys": {"OTHER": ["https://b.example/"]}})  # fmt: skip
    try:
        result = b.run([act("finish", summary="ok")])
    finally:
        b.close()
    # 11 secrets, the entry's line and OTHER's own line: 13 lines in the prompt
    assert result["status"] == "error" and "more than 12" in result["summary"], result


def test_an_issued_credential_joins_the_entry_keys(box):
    # the first message is built once; the rebuilt catalog only feeds the step schema
    box.api.reply = {"access_token": "iss_" + "Q7x" * 10, "expires_in": 3600}
    result = box.run(
        [
            http("GET", f"{box.api.base}/api/reply", auth="app.TOKEN"),
            act("finish", summary="ok"),
        ]
    )
    assert result["status"] == "ok", result
    assert "issued_1" in box.enum("http_request", "auth", call=1)
    second = [line for line in box.prompt(call=1).splitlines() if line.startswith("- app")]
    assert len(second) == 1 and "keys: OTHER, TOKEN" in second[0]


def test_a_key_that_missed_the_site_the_task_named_is_not_done(tmp_path, canary):
    b = make_box(
        tmp_path, canary,
        entry=lambda base: {"allow_urls": [f"{base}/api/", base.replace(HOST, OTHER) + "/api/"]},
        top={"tools": {"insecure_http_hosts": [HOST, OTHER], "allow_private_hosts": [HOST, OTHER]}},
    )  # fmt: skip
    asked = f"{b.api.base}/api/user"
    try:
        result = b.run(
            [
                http("GET", asked, auth="app.OTHER"),  # the wrong key: 401
                http("GET", f"http://{OTHER}:{b.api.port}/api/reply", auth="app.OTHER"),
                act("finish", summary="sent"),
            ],
            task=f"Use the app key at {asked}",
            secrets=["app"],
        )
    finally:
        b.close()
    assert result["data"]["error"] == "not_sent_where_asked", result


# ------------------------------------------------- Q13, Q15: the model's envfile tool on entries


def envfile(**args) -> dict:
    return {"action": "envfile", "args": args}


def test_http_use_and_an_operation_on_one_entry_ask_once(tmp_path, canary):
    b = make_box(tmp_path, canary, entry={"confirm": True})
    url = f"{b.api.base}/api/user"
    try:
        result = b.run(
            [
                http("GET", url, auth="app.TOKEN"),
                envfile(op="keys", **{"from": ".env"}),
                act("finish", summary="ok"),
            ],
            task=f"Get my user from {url} and list the keys in .env",
            context={"cwd": str(b.dir)},
        )
    finally:
        b.close()
    assert result["status"] == "ok", result
    assert [c[0] for c in b.confirms] == ["app"]


def test_an_operation_first_then_http_use_ask_once_and_log_cleanly(tmp_path, canary):
    b = make_box(tmp_path, canary, entry={"confirm": True})
    url = f"{b.api.base}/api/user"
    try:
        result = b.run(
            [
                envfile(op="keys", **{"from": ".env"}),  # the entry's dialog, logged first
                http("GET", url, auth="app.TOKEN"),
                act("finish", summary="ok"),
            ],
            task=f"list the keys in .env, then get my user from {url}",
            context={"cwd": str(b.dir)},
        )
    finally:
        b.close()
    assert result["status"] == "ok", result
    assert result["data"]["mi"]["envfile_ops"][0]["outcome"] == "ok"
    assert [c[0] for c in b.confirms] == ["app"]


def test_a_write_counts_as_using_the_key_it_wrote(box):
    (box.dir.parent / "api").mkdir()
    result = box.run(
        [
            envfile(op="copy", key="OTHER", **{"from": ".env", "to": "../api"}),
            act("finish", summary="copied"),
        ],
        task="copy OTHER from .env to ../api",
        context={"cwd": str(box.dir)},
        secrets=["app.OTHER"],
    )
    assert result["status"] == "ok", result


def test_an_unreadable_file_by_permission_offers_nothing(box):
    import os

    if os.name != "posix":
        pytest.skip("POSIX file modes")
    if os.geteuid() == 0:
        pytest.skip("root reads a mode-000 file")
    box.file.chmod(0)
    box.api.token = API_TOKEN
    try:
        result = box.run(
            [http("GET", f"{box.api.base}/api/user", auth="api_token"), act("finish", summary="ok")]
        )
    finally:
        box.file.chmod(0o600)
    assert result["status"] == "ok", result
    assert box.enum("http_request", "auth") == ["api_token"]


def test_an_operation_on_an_entry_counts_as_using_it(box):
    result = box.run(
        [envfile(op="keys", **{"from": ".env"}), act("finish", summary="listed")],
        task="list the keys in .env",
        context={"cwd": str(box.dir)},
        secrets=["app"],
    )
    assert result["status"] == "ok", result


def test_a_moved_file_word_is_not_refused_in_a_later_url(box):
    (box.dir.parent / "api").mkdir()
    box.file.write_text(f"TOKEN={box.canary}\nMODE=production-mode\n")
    url = f"{box.api.base}/api/reply?m=production-mode"
    result = box.run(
        [
            envfile(op="move", key="MODE", **{"from": ".env", "to": "../api"}),
            http("GET", url),
            act("finish", summary="ok"),
        ],
        task=f"move MODE in .env to ../api, then get {url}",
        context={"cwd": str(box.dir)},
    )
    assert not [e for e in box.trace.tool_errors if e.startswith("literal_")], box.trace.tool_errors
    assert box.api.received and box.api.received[-1]["path"].endswith("production-mode")
    assert result["status"] == "ok", result


def test_confirm_all_asks_before_every_write_even_after_a_yes_for_the_entry(tmp_path, canary):
    b = make_box(tmp_path, canary, top={"security": {"confirm_all": True}})
    (b.dir.parent / "api").mkdir()
    url = f"{b.api.base}/api/user"
    try:
        result = b.run(
            [
                http("GET", url, auth="app.TOKEN"),  # asks for the entry once
                envfile(op="copy", key="OTHER", **{"from": ".env", "to": "../api"}),
                act("finish", summary="ok"),
            ],
            task=f"get {url}, then copy OTHER from .env to ../api",
            context={"cwd": str(b.dir)},
        )
    finally:
        b.close()
    assert result["status"] == "ok", result
    assert result["data"]["mi"]["envfile_ops"][0]["outcome"] == "ok"
    assert [c[0] for c in b.confirms] == ["app", "app"]  # the write asks again


def test_a_key_named_like_the_entry_does_not_borrow_its_yes(tmp_path, canary):
    b = make_box(tmp_path, canary, top={"security": {"confirm_all": True}})
    (b.dir / ".env.a").write_text("app=some-value-1\n")
    url = f"{b.api.base}/api/user"
    try:
        result = b.run(
            [
                envfile(op="copy", key="app", **{"from": ".env.a", "to": ".env.b"}),
                http("GET", url, auth="app.TOKEN"),
                act("finish", summary="ok"),
            ],
            task=f"copy app from .env.a to .env.b, then get {url}",
            context={"cwd": str(b.dir)},
        )
    finally:
        b.close()
    assert result["status"] == "ok", result
    assert result["data"]["mi"]["envfile_ops"][0]["outcome"] == "ok"
    assert len(b.confirms) == 2  # the write's yes for key "app" isn't the entry's


def test_a_huge_entry_fails_closed_before_the_model_runs(box):
    box.file.write_text("".join(f"KEY_{i:04d}=value-{i:04d}\n" for i in range(2000)))
    result = box.run([act("finish", summary="ok")])
    assert result["status"] == "error" and "does not fit" in result["summary"], result
    assert box.runtime.client.calls == []
    assert "value-0001" not in json.dumps(result)


def test_a_key_follows_a_same_origin_redirect_but_never_another(tmp_path, canary):
    # OTHER is reachable and one of the key's own URLs, so only the rule that a request
    # carrying a secret never follows a redirect to another origin can stop it
    box = make_box(
        tmp_path, canary,
        entry=lambda base: {"allow_urls": [f"{base}/api/", base.replace(HOST, OTHER) + "/api/"]},
        top={"tools": {"insecure_http_hosts": [HOST, OTHER], "allow_private_hosts": [HOST, OTHER]}},
    )  # fmt: skip
    try:
        result = box.run(
            [http("GET", f"{box.api.base}/api/hop", auth="app.TOKEN"), act("finish", summary="ok")]
        )
        assert result["status"] == "ok", result
        assert [r["path"] for r in box.api.received] == ["/api/hop", "/api/user"]
        assert box.api.received[-1]["auth"] == f"Bearer {canary}"
        box.api.received.clear()
        box.run(
            [http("GET", f"{box.api.base}/api/away", auth="app.TOKEN"), act("finish", summary="x")]
        )
    finally:
        box.close()
    assert [r["path"] for r in box.api.received] == ["/api/away"]  # not followed to OTHER


def test_every_parsers_reading_is_redacted(tmp_path, canary):
    b = make_box(tmp_path, canary, entry={"inject": ["auth", "body"]})
    # \r and \a in double quotes, and no newline, so no line is registered on its own:
    # mi decodes both, Node only \r, godotenv \r and then drops the backslash. Four values,
    # and \a isn't a JSON escape, so the raw text isn't mi's reading JSON-escaped either.
    b.file.write_text('TAB="abcdefgh\\rijklmnop\\aqrs"\n')
    mi = "abcdefgh\rijklmnop\aqrs"
    raw = "abcdefgh\\rijklmnop\\aqrs"
    node = "abcdefgh\rijklmnop\\aqrs"
    go = "abcdefgh\rijklmnopaqrs"
    assert len({mi, raw, node, go, json.dumps(mi)[1:-1]}) == 5
    b.api.reply = {"raw": raw, "node": node, "go": go}
    try:
        result = b.run(
            [
                http("POST", f"{b.api.base}/api/reply", json={"k": "{{secret:app.TAB}}"}),
                act("finish", summary="ok", return_last_result=True),
            ]
        )
    finally:
        b.close()
    assert result["status"] == "ok", result
    assert json.loads(b.api.received[-1]["body"]) == {"k": mi}  # the API got mi's reading
    for value in (raw, node, go):
        assert not b.shown(value), value


def test_an_entry_that_became_another_secrets_file_offers_nothing(tmp_path, canary):
    # a link made after the config loaded (a monorepo's packages/api/.env -> ../../.env)
    # must not let the entry offer a dotenv:// secret's key under the entry's URLs
    mono = tmp_path / "mono"
    (mono / "packages" / "api").mkdir(parents=True)
    (mono / ".env").write_text(f"STRIPE_KEY={canary}\n")
    b = make_box(
        tmp_path, canary,
        entry={"path": str(mono / "packages" / "api" / ".env")},
        top={"secrets": {"stripe": {"ref": f"dotenv://{mono}/.env#STRIPE_KEY",
                                    "allow_urls": ["https://api.stripe.com/"]}}},
    )  # fmt: skip
    (mono / "packages" / "api" / ".env").symlink_to("../../.env")
    try:
        b.run([act("finish", summary="ok")])
        assert not [n for n in b.enum("http_request", "auth") if n.startswith("app.")]
        result = b.run([act("finish", summary="ok")], secrets=["app"])
    finally:
        b.close()
    assert result["status"] == "needs_user" and result["data"]["error"] == "env_file_overlap"
    assert "stripe" in result["summary"]


def test_an_entry_linked_to_a_secrets_file_mid_task_sends_nothing(tmp_path, canary):
    # the link appears between task start (names) and first use (values)
    mono = tmp_path / "mono"
    (mono / "packages" / "api").mkdir(parents=True)
    (mono / ".env").write_text(f"STRIPE_KEY={canary}\n")
    entry_file = mono / "packages" / "api" / ".env"
    entry_file.write_text("STRIPE_KEY=placeholder-1\n")
    b = make_box(
        tmp_path, canary,
        entry={"path": str(entry_file)},
        top={"secrets": {"stripe": {"ref": f"dotenv://{mono}/.env#STRIPE_KEY",
                                    "allow_urls": ["https://api.stripe.com/"]}}},
    )  # fmt: skip

    def link_then_use(_messages):
        entry_file.unlink()
        entry_file.symlink_to("../../.env")
        return http("GET", f"{b.api.base}/api/user", auth="app.STRIPE_KEY")

    try:
        b.run([link_then_use, act("finish", summary="x")])
    finally:
        b.close()
    assert b.trace.tool_errors[:1] == ["env_file_overlap"]
    assert not b.api.saw(canary)


def test_two_entries_made_one_file_by_a_link_offer_nothing(tmp_path, canary):
    mono = tmp_path / "mono"
    (mono / "packages" / "api").mkdir(parents=True)
    (mono / ".env").write_text(f"ROOT_KEY={canary}\n")
    api_file = mono / "packages" / "api" / ".env"
    b = make_box(tmp_path, canary, top={"envfiles": {
        "app": {"path": str(api_file), "allow_urls": ["https://api.supabase.com/"]},
        "root": {"path": str(mono / ".env"), "confirm": True},
    }})  # fmt: skip
    api_file.symlink_to("../../.env")  # after the config loaded
    try:
        b.run([act("finish", summary="ok")])
        assert not [n for n in b.enum("http_request", "auth") if "." in n]
        result = b.run([act("finish", summary="ok")], secrets=["app"])
        # an operation on root's file: app matches it first and has no confirm, so without
        # the overlap check root's dialog would be skipped; it is refused instead
        listed = b.run(
            [envfile(op="keys", **{"from": ".env"}), act("finish", summary="x")],
            task="list the keys in .env", context={"cwd": str(mono)},
        )  # fmt: skip
    finally:
        b.close()
    assert result["data"]["error"] == "env_file_overlap" and "root" in result["summary"]
    assert listed["data"]["mi"]["envfile_ops"][0]["outcome"] == "env_file_overlap"
    assert b.confirms == []


def test_a_public_key_copied_by_the_model_stays_readable(tmp_path, canary):
    b = make_box(tmp_path, canary, entry={"public_keys": ["SITE"]})
    b.file.write_text(f"TOKEN={canary}\nSITE=https://app.example.com/\n")
    (b.dir.parent / "api").mkdir()
    b.api.reply = {"site": "https://app.example.com/"}
    url = f"{b.api.base}/api/reply"
    try:
        result = b.run(
            [
                envfile(op="copy", key="SITE", **{"from": ".env", "to": "../api"}),
                http("GET", url),
                act("finish", summary="ok", return_last_result=True),
            ],
            task=f"copy SITE from .env to ../api, then get {url}",
            context={"cwd": str(b.dir)},
        )
    finally:
        b.close()
    assert result["status"] == "ok", result
    assert "https://app.example.com/" in json.dumps(result)


def test_a_denied_operation_ends_the_task_without_asking_again(tmp_path, canary):
    b = make_box(tmp_path, canary, entry={"confirm": True})
    b.confirm_answer = False
    try:
        result = b.run(
            [envfile(op="keys", **{"from": ".env"})] * 2 + [act("finish", summary="x")],
            task="list the keys in .env",
            context={"cwd": str(b.dir)},
        )
    finally:
        b.close()
    assert result["status"] == "needs_user" and result["data"]["error"] == "confirmation_denied"
    assert len(b.confirms) == 1


# ------------------------------------------------------------------------------- Q20: wipe


def test_the_broker_wipes_values_and_file_reads(box, monkeypatch):
    brokers: list[SecretBroker] = []
    real_wipe = SecretBroker.wipe

    def keep(self):
        cached = list(self._cache.values())
        real_wipe(self)
        brokers.append((self, cached))

    monkeypatch.setattr(SecretBroker, "wipe", keep)
    box.run(
        [http("GET", f"{box.api.base}/api/user", auth="app.TOKEN"), act("finish", summary="ok")]
    )
    (broker, cached), *_ = brokers
    assert cached and all(len(v) == 0 for v in cached)
    assert broker._files == {}


def test_grounding_a_copy_from_a_confirmed_entry_asks_once_through_the_task(
    tmp_path, canary, monkeypatch
):
    # grounding needs key names only; a keys operation there opened the real OS dialog,
    # outside the task's callback and its once-per-entry memo
    from mi_bot import confirm

    def real_dialog(*a):
        raise AssertionError("the real OS dialog was opened")

    monkeypatch.setattr(confirm, "os_confirm", real_dialog)
    b = make_box(tmp_path, canary, entry={"confirm": True})
    (b.dir.parent / "api").mkdir()
    try:
        result = b.run(
            [
                envfile(op="copy", key="other", **{"from": ".env", "to": "../api"}),
                act("finish", summary="ok"),
            ],
            task="copy other from .env to ../api",  # another case: grounding lists the keys
            context={"cwd": str(b.dir)},
        )
    finally:
        b.close()
    assert result["status"] == "ok", result
    assert result["data"]["mi"]["envfile_ops"][0] == {
        "op": "copy", "key": "OTHER", "from": str(b.file.resolve()), "from_entry": "app",
        "to": str((b.dir.parent / "api" / ".env").resolve()), "outcome": "ok",
    }  # fmt: skip
    assert [c[0] for c in b.confirms] == ["app"]


# ------------------------------------------- an entry's name in a request (spec.md E2, E3)


def test_copy_a_key_from_an_entry_named_in_the_request(box):
    (box.dir.parent / "api").mkdir()
    result = box.run(
        [
            envfile(op="copy", key="OTHER", **{"from": "app", "to": "../api"}),
            act("finish", summary="copied"),
        ],
        task="copy OTHER from app to ../api",
        context={"cwd": str(box.dir)},
    )
    assert result["status"] == "ok", result
    # the folder takes the entry file's own name, and the record holds resolved paths
    assert result["data"]["mi"]["envfile_ops"][0]["to"] == str(
        (box.dir.parent / "api" / ".env").resolve()
    )
    assert "OTHER=other-value-2" in (box.dir.parent / "api" / ".env").read_text()
    # a request about the entry alone is offered the envfile tool, and only it
    offered = [b["properties"]["action"]["const"] for b in box.runtime.client.schemas[0]["anyOf"]]
    assert offered == ["envfile", "finish", "refuse", "ask_user"]
    assert result["data"]["mi"]["envfile_ops"][0]["from_entry"] == "app"


def test_an_entry_name_that_is_also_a_folder_writes_nothing(box):
    (box.dir.parent / "api").mkdir()
    (box.dir / "app").mkdir()  # a folder named like the entry, where the request runs
    result = box.run(
        [
            envfile(op="copy", key="OTHER", **{"from": "app", "to": "../api"}),
            act("finish", summary="x"),
        ],
        task="copy OTHER from app to ../api",
        context={"cwd": str(box.dir)},
    )
    assert result["data"]["mi"]["envfile_ops"][0]["outcome"] == "ambiguous_file"
    assert not (box.dir.parent / "api" / ".env").exists()


def offered(box) -> list[str]:
    return [b["properties"]["action"]["const"] for b in box.runtime.client.schemas[0]["anyOf"]]


def test_an_entry_named_with_a_secret_is_not_an_exclusive_offer(box):
    box.run([act("finish", summary="ok")], task="list the keys in app", secrets=["app"])
    assert "envfile" in offered(box) and "http_request" in offered(box)


def test_the_entry_files_name_grounds_a_destination_folder(box):
    (box.dir.parent / "api").mkdir()
    task = "copy OTHER from app to ../api"
    ctx = {"cwd": str(box.dir)}
    result = box.run(
        [envfile(op="copy", key="OTHER", **{"from": "app", "to": "../api/.env"}),
         act("finish", summary="ok")], task=task, context=ctx,
    )  # fmt: skip
    assert result["status"] == "ok", result  # <folder>/<the entry file's own name>
    (box.dir.parent / "api" / ".env").unlink()
    box.run(
        [envfile(op="copy", key="OTHER", **{"from": "app", "to": "../api/app"}),
         act("finish", summary="x")], task=task, context=ctx,
    )  # fmt: skip
    assert box.trace.tool_errors[:1] == ["ungrounded_path"]
    assert sorted(p.name for p in (box.dir.parent / "api").iterdir()) == []


def test_the_entrys_own_path_grounds_when_the_request_names_the_entry(box):
    (box.dir.parent / "api").mkdir()
    result = box.run(
        [envfile(op="copy", key="OTHER", **{"from": str(box.file), "to": "../api"}),
         act("finish", summary="ok")],
        task="copy OTHER from app to ../api", context={"cwd": str(box.dir)},
    )  # fmt: skip
    assert result["status"] == "ok", result


def test_an_ambiguous_name_is_settled_only_by_the_user(tmp_path, canary):
    # entry "api" elsewhere, and a folder "api" where the request runs: "to api" is either
    elsewhere = tmp_path / "elsewhere" / ".env"
    elsewhere.parent.mkdir()
    elsewhere.write_text("X=1\n")
    b = make_box(tmp_path, canary, top={"envfiles": {
        "app": {"path": str(tmp_path / "app" / ".env")},
        "api": {"path": str(elsewhere)},
    }})  # fmt: skip
    (b.dir / "api").mkdir()
    task, ctx = "copy OTHER from .env to api", {"cwd": str(b.dir)}
    try:
        first = b.run([envfile(op="copy", key="OTHER", **{"from": ".env", "to": "api"})] * 2,
                      task=task, context=ctx)  # fmt: skip
        assert first["status"] == "needs_user"
        assert first["data"]["mi"]["envfile_ops"][0]["outcome"] == "ambiguous_file"
        # neither reading can be written instead: the request never wrote one
        for guess in ("./api", "./api/.env", str(elsewhere)):
            b.run([envfile(op="copy", key="OTHER", **{"from": ".env", "to": guess}),
                   act("finish", summary="x")], task=task, context=ctx)  # fmt: skip
            assert b.trace.tool_errors[:1] == ["ungrounded_path"], guess
    finally:
        b.close()
    assert elsewhere.read_text() == "X=1\n" and list((b.dir / "api").iterdir()) == []


def test_an_entry_name_inside_a_path_is_not_the_entry(tmp_path, canary):
    elsewhere = tmp_path / "elsewhere" / ".env"
    elsewhere.parent.mkdir()
    elsewhere.write_text("X=1\n")
    b = make_box(tmp_path, canary, top={"envfiles": {
        "app": {"path": str(tmp_path / "app" / ".env")},
        "api": {"path": str(elsewhere)},
    }})  # fmt: skip
    (b.dir.parent / "api").mkdir()
    try:
        b.run([envfile(op="copy", key="OTHER", **{"from": ".env", "to": "api"}),
               act("finish", summary="x")],
              task="copy OTHER from .env to ../api", context={"cwd": str(b.dir)})  # fmt: skip
    finally:
        b.close()
    assert b.trace.tool_errors[:1] == ["ungrounded_path"]
    assert elsewhere.read_text() == "X=1\n"


def test_a_bare_entry_name_does_not_ground_on_a_local_path_the_request_wrote(tmp_path, canary):
    # "to ./api" names a local path; the model's bare "api" would be [envfiles.api]'s file
    elsewhere = tmp_path / "elsewhere" / ".env"
    elsewhere.parent.mkdir()
    elsewhere.write_text("X=1\n")
    b = make_box(tmp_path, canary, top={"envfiles": {
        "app": {"path": str(tmp_path / "app" / ".env")},
        "api": {"path": str(elsewhere)},
    }})  # fmt: skip
    try:
        b.run([envfile(op="copy", key="OTHER", **{"from": ".env", "to": "api"}),
               act("finish", summary="x")],
              task="copy OTHER from .env to ./api", context={"cwd": str(b.dir)})  # fmt: skip
    finally:
        b.close()
    assert b.trace.tool_errors[:1] == ["ungrounded_path"]
    assert elsewhere.read_text() == "X=1\n"


def test_an_entry_name_ending_a_sentence_is_offered_the_tool(box):
    box.run(
        [act("finish", summary="ok")], task="List the keys in app.", context={"cwd": str(box.dir)}
    )
    assert offered(box)[0] == "envfile"
