"""A command's arguments as one line (docs/sdlc/ssh/spec.md S3, S11): `allow_lines`, `deny_lines` and
`ask_other`, for a program here and for one on a server, and the quoting that both share."""

import json
import os
import shutil
import subprocess
import sys

import pytest
from test_changes import User

from fakes.model import act
from fakes.servers import SSH, Keys, call, listed, recorded, service, table
from mi_bot.config import ConfigError, parse
from mi_bot.tools import run_command, ssh
from mi_bot.tools.lines import line_of, quoted

SAY = "import json, sys; print(json.dumps(sys.argv[1:]))"
WORDS = [
    "a b", "it's", "a\\b", "\\", "\\\\", "end\\", "\\'", "'", "''", "'\\''", "end\\'", '"', '\\"',
    "$HOME", "$(id)", "`id`", "${x}", "$'x'", "*", "?", "[a-z]*", "~", "~root", "{a,b}", "(a)",
    "a;b", "a&b", "a|b", ">x", "<x", "#c", "!foo", "!!", "a!b", "'!", "=ls", "%self", "%1", "^a^b", "a=b",
    "--x=y", "-n", "", " ", "@", "+x", ",", ":", "\\n", "%d", "é à 日本 שלום \u202e", "🙂", "x" * 500,
    # what gets past shlex.quote where the shell is fish: a quote that a backslash keeps open
    "\\'", ";echo HACKED;", "\\'", "'; echo HACKED; '", "\\'\"; echo HACKED; \"",
]  # fmt: skip


def here(**rules):
    """A command on this machine, with the same name as the server's."""
    spec = {"path": sys.executable, "args_prefix": ["-c", SAY], "env": {"KEY": "nas_key"}}
    return {
        "secrets": {"nas_key": {"ref": "keychain://mi/nas_key"}}, "commands": {"nas": {**spec, **rules}},
    }  # fmt: skip


def there(**rules):
    return table(**rules)


both = pytest.mark.parametrize("kind", [here, there])


@pytest.fixture
def ran(monkeypatch):
    """The lines that got as far as being run, for a command of either kind."""
    lines = []

    def runs(self, argv, env, cwd, ctx, timeout, stdin=None, login=None):
        ctx.ran_command = True
        lines.append(argv[-1] if login else line_of(argv[3:]))
        return {"exit_code": 0, "stdout": "", "stderr": ""}

    monkeypatch.setattr(run_command.RunCommand, "_exec", runs)
    monkeypatch.setattr(ssh, "supported", lambda: "")
    monkeypatch.setattr(ssh, "program", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(ssh.Login, "take", lambda self, value: [])
    return lines


# --------------------------------------------------------------------------------- quoting


@pytest.mark.parametrize(
    "shell", ["sh", "bash", "dash", "zsh", "ksh", "mksh", "yash", "fish", "tcsh", "csh"]
)
def test_every_word_stays_one_word_in_the_shells_a_server_may_have(shell):
    """In those that this machine has. tests/test_ssh_docker.py has them all."""
    path = shutil.which(shell)
    if path is None or os.name != "posix":
        pytest.skip(f"no {shell} here")
    line = line_of([sys.executable, "-c", SAY, *WORDS])
    out = subprocess.run([path, "-c", line], capture_output=True, text=True)
    assert json.loads(out.stdout) == WORDS, out.stderr


@pytest.mark.parametrize("word, line", [
    ("nginx.service", "nginx.service"), ("--since=today", "--since=today"), ("a b", "'a b'"),
    ("", "''"), ("it's", r"'it'\''s'"), ("a\\b", r"'a'\\'b'"), ("=ls", "'=ls'"), ("%1", "'%1'"),
    ("{a}", "'{a}'"), ("é", "'é'"), ("wow!", r"'wow'\!"),
])  # fmt: skip
def test_what_a_pattern_has_to_match(word, line):
    assert quoted(word) == line


# ---------------------------------------------------------------- what may run, S3 and S11


@both
@pytest.mark.parametrize("words, runs", [
    (["get", "pods"], True), (["get", "nodes", "-n", "web-1"], True), (["get", "secrets"], False),
    (["get", "pods", "-n", "web", "-o", "yaml"], False), (["pods", "get"], False),
    (["get", "pods -n web"], False),  # one word is not three
    (["get pods"], False), (["get", "pods\n"], False), (["get"], False),
])  # fmt: skip
def test_one_of_allow_lines_must_match_the_whole_line(kind, ran, words, runs):
    user, keys = User(), Keys(nas_key="made-up-0001")
    svc = service(kind(allow_lines=["get (pods|nodes)( -n [a-z0-9-]+)?"]), keys, confirm=user)
    result = call(svc, *words)
    assert user.shown == [], "listed or refused, never asked"
    if runs:
        assert result["status"] == "ok" and ran == [" ".join(words)] and len(recorded()) == 1
    else:
        assert result["status"] == "error"
        assert result["data"]["error"] in ("line_not_allowed", "arg_not_allowed")
        assert ran == [] and keys.fetched == [] and recorded() == []


@both
def test_a_refusal_shows_the_line_as_it_was_judged_and_what_would_match(kind, ran):
    svc = service(kind(allow_lines=["df -h", "uptime"]), confirm=User())
    said = call(svc, "df", "-h /")["summary"]
    assert "df '-h /'" in said and "df -h  or  uptime" in said


@both
def test_deny_lines_is_a_search_and_wins(kind, ran):
    user = User()
    rules = {"allow_lines": ["log .*"], "deny_lines": ["--host", "secret"], "ask_other": True}
    svc = service(kind(**rules), Keys(nas_key="made-up-0001"), confirm=user)
    assert call(svc, "log", "a")["status"] == "ok"
    for words in (["log", "--host", "x"], ["other", "--hostname"], ["log", "my secret"]):
        assert call(svc, *words)["data"]["error"] == "line_not_allowed"
    assert ran == ["log a"] and user.shown == []


@both
@pytest.mark.parametrize("answer", [True, False, None])
def test_ask_other_asks_about_what_no_line_lists(kind, ran, answer):
    user = User(answer)
    svc = service(
        kind(allow_lines=["uptime"], ask_other=True), Keys(nas_key="made-up-0001"), confirm=user
    )
    assert call(svc, "uptime")["status"] == "ok" and user.shown == []
    result = call(svc, "reboot", "now")
    assert len(user.shown) == 1 and "reboot" in user.shown[0][1]
    assert result["status"] == ("ok" if answer else "needs_user")
    assert ran == ["uptime", "reboot now"][: 2 if answer else 1]


@both
@pytest.mark.parametrize("rules, asks", [
    ({}, True), ({"confirm": False}, False), ({"confirm": True}, True), ({"deny_lines": ["x"]}, True),
    ({"allow_lines": [".*"]}, False), ({"allow_lines": [".*"], "confirm": True}, True),
    ({"allow_lines": [".*"], "ask_other": True}, False),
])  # fmt: skip
def test_when_a_listed_run_asks_and_that_list_secrets_says_so(kind, ran, rules, asks):
    user = User()
    svc = service(kind(**rules), Keys(nas_key="made-up-0001"), confirm=user)
    assert listed(svc)["call_command_asks"] is asks
    assert call(svc, "ls")["status"] == "ok" and bool(user.shown) is asks and ran == ["ls"]


def test_a_person_is_asked_about_an_unlisted_line_on_a_server_too(ran):
    """Whoever wrote it: over SSH it can be anything. For a program here `confirm` alone decides."""
    for kind, asks in ((there, True), (here, False)):
        user = User()
        svc = service(kind(), Keys(nas_key="made-up-0001"), confirm=user, person=True)
        assert svc.call_command({"command": "nas", "args": ["ls"]})["status"] == "ok"
        assert bool(user.shown) is asks


def test_lines_stand_beside_deny_args(ran):
    svc = service(here(allow_lines=["get .*"], deny_args=["^-o"]), Keys(nas_key="made-up-0001"), confirm=User())  # fmt: skip
    assert call(svc, "get", "pods")["status"] == "ok"
    assert call(svc, "get", "-oyaml")["data"]["error"] == "arg_not_allowed"


def test_a_line_with_no_arguments_has_to_be_listed_too(ran):
    svc = service(here(allow_lines=["get pods"]), Keys(nas_key="made-up-0001"), confirm=User())
    assert (
        call(svc)["data"]["error"] == "line_not_allowed" and "no arguments" in call(svc)["summary"]
    )
    assert call(service(here(allow_lines=[""]), Keys(nas_key="made-up-0001"), confirm=User()))["status"] == "ok"  # fmt: skip


@both
@pytest.mark.parametrize("rules, why", [
    ({"allow_lines": ["a"], "allow_args": ["a"]}, "allow_args"),
    ({"allow_lines": ["a"], "arg_count": 1}, "arg_count"),
    ({"deny_lines": ["a"], "arg_count": 1}, "arg_count"),
    ({"ask_other": True}, "there is none"), ({"ask_other": True, "deny_lines": ["a"]}, "there is none"),
    ({"allow_lines": ["a"], "ask_other": True, "confirm": False}, "can't be false"),
    ({"allow_lines": ["("]}, "bad regex"), ({"deny_lines": ["("]}, "bad regex"),
    ({"allow_lines": "a"}, "list of strings"), ({"ask_other": 1}, "true or false"),
])  # fmt: skip
def test_rules_that_say_two_things_or_nothing_are_config_errors(kind, rules, why):
    with pytest.raises(ConfigError, match=why):
        parse(kind(**rules))


def test_a_task_is_held_to_the_lines_of_a_program_here(ran):
    """The local model runs one of these too, and never one on a server."""
    act_ = act("run_command", args={"command": "nas", "args": ["get", "secrets"]})
    svc = service(here(allow_lines=["get pods"]), Keys(nas_key="made-up-0001"), confirm=User(), steps=[act_])  # fmt: skip
    svc.run_task({"task": "run nas"})
    assert ran == [] and "must match one of these" in json.dumps(svc.runtime.client.calls)


def test_the_local_model_is_not_offered_a_server(ran):
    act_ = act("run_command", args={"command": "nas", "args": ["ls"]})
    svc = service(there(allow_lines=[".*"]), Keys(nas_key="made-up-0001"), confirm=User(), steps=[act_] * 3)  # fmt: skip
    svc.run_task({"task": "run nas"})
    prompts = json.dumps(svc.runtime.client.calls)
    assert ran == [] and "run_command" not in prompts.split('"role": "assistant"')[0]
    with pytest.raises(
        run_command.ToolError, match="no such command"
    ):  # nor is it run if asked for
        ctx = type("Ctx", (), {"config": svc.config})
        run_command.RunCommand().run({"command": "nas", "args": ["ls"]}, ctx)


def test_list_secrets_shows_the_lines_and_where_it_runs():
    svc = service(there(allow_lines=["df -h"], deny_lines=["x"], description="the NAS"))
    assert listed(svc) == {
        "name": "nas", "description": "the NAS", "runs_on": "nas.lan", "secrets": ["nas_key"],
        "allow_lines": ["df -h"], "deny_lines": ["x"], "other_lines": "refused", "call_command_asks": False,
    }  # fmt: skip
    asks = listed(service(there(allow_lines=["df -h"], ask_other=True)))
    assert asks["other_lines"] == "ask" and "agent" not in json.dumps(asks)
    program = listed(service(here(allow_lines=["get pods"])))
    assert program["allow_lines"] == ["get pods"] and program["other_lines"] == "refused"
    assert program["allow_args"] == [] and "runs_on" not in program
    assert SSH["host_key"] not in json.dumps([asks, program])
