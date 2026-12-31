"""A command takes one secret's bare value on stdin, and asks before each run.

End to end through TaskRunner.run with the scripted model. The command is the spec's
Railway example pointed at tests/fakes/fake_railway.py, which records its argv and the
SHA-256 of its stdin in a file, so the value never has to pass through its output to be
checked. Spec: docs/sdlc/push-one-secret/spec.md (P1-P16).
"""

import hashlib
import json
import os
import secrets as pysecrets
import sys

import pytest

from fakes import HERE
from fakes.model import ScriptedRuntime, act
from mi_bot.agent import TaskRequest, TaskRunner
from mi_bot.config import parse
from mi_bot.log import EventLog
from mi_bot.scrub import Scrubber
from mi_bot.secrets.stores import MemoryStore

FAKE = str(HERE / "fake_railway.py")
TASK = (
    "set ANTHROPIC_API_KEY on Railway service logos-worker, production, from the "
    "logos_server env file"
)
# for a command whose value is a [secrets] one: naming the env file would narrow the task
# to the envfile tool, since no command then takes a key of it (part3-spec.md S12)
STORED_TASK = "set ANTHROPIC_API_KEY on Railway service logos-worker, production"
NAME = "railway_anthropic_key"
PREFIX = ["variable", "set", "ANTHROPIC_API_KEY", "--stdin", "--skip-deploys",
          "--environment", "production", "--service"]  # fmt: skip


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def call(*args, command=NAME) -> dict:
    return {"action": "run_command", "args": {"command": command, "args": list(args)}}


class Rig:
    """The operator's few lines of config: the server's env file as [envfiles.logos_server],
    a Railway project token as a [secrets] secret, and the command, on the fake."""

    def __init__(
        self,
        tmp_path,
        canary,
        mode="record",
        command=None,
        token=None,
        text=None,
        entry=None,
        limits=None,
    ):
        self.canary = canary
        self.token = token or "rwtok_" + pysecrets.token_urlsafe(24)
        self.out = tmp_path / "railway.json"
        self.file = tmp_path / "logos" / "apps" / "server" / ".env.local"
        self.file.parent.mkdir(parents=True)
        self.file.write_text(text or f"DATABASE_URL=postgres://x\nANTHROPIC_API_KEY={canary}\n")
        self.config = parse(
            {
                "limits": {"task_seconds": 20, **(limits or {})},
                "secrets": {
                    "railway_token": {
                        "ref": "memory://railway_token",
                        "description": "Railway project token (production)",
                    }
                },
                "envfiles": {"logos_server": {"path": str(self.file), **(entry or {})}},
                "commands": {
                    NAME: {
                        "path": sys.executable,
                        "args_prefix": [FAKE, "--out", str(self.out), "--mode", mode, *PREFIX],
                        "description": f"sets ANTHROPIC_API_KEY in production: {NAME} SERVICE",
                        "allow_args": ["^logos-(server|worker)$"],
                        "env": {"RAILWAY_TOKEN": "railway_token"},
                        "stdin": "logos_server.ANTHROPIC_API_KEY",
                        **(command or {}),
                    }
                },
            }
        )
        self.log_path = tmp_path / "state" / "mi.log"
        self.log = EventLog(self.log_path, echo_warnings=False)
        self.confirms: list[tuple] = []
        self.answer: bool | None = True
        self.prompts: list[tuple] = []  # (label, text) of each value dialog
        self.briefs: list[str] = []  # the short view of each dialog, run or value
        self.typed: str | Exception | None = None  # what the operator types, or what happens

    def confirm(self, who: str, tool: str, details: str, brief: str = ""):
        self.confirms.append((who, tool, details))
        self.briefs.append(brief)
        return self.answer

    def prompt(self, label: str, text: str, brief: str = "") -> str | None:
        self.prompts.append((label, text))
        self.briefs.append(brief)
        if isinstance(self.typed, Exception):
            raise self.typed
        return self.typed

    def run(self, script, task=TASK, prompt=True, **kw) -> dict:
        self.runtime = ScriptedRuntime(script)
        self.store = MemoryStore({"railway_token": self.token})
        runner = TaskRunner(
            self.config, self.runtime, {"memory": self.store}, log=self.log, confirm=self.confirm,
            prompt_command=self.prompt if prompt else None,
        )  # fmt: skip
        self.result = runner.run(TaskRequest(task, **kw))
        self.trace = runner.last_trace
        return self.result

    def ran(self, *args, **kw) -> dict:
        """One call, then finish with its result: the observation, as the result carries it."""
        self.run([call(*args), act("finish", summary="done", return_last_result=True)], **kw)
        return self.result["data"].get("result", {})

    def received(self) -> dict | None:
        return json.loads(self.out.read_text()) if self.out.exists() else None

    def enum(self, tool, field, call=0) -> list[str]:
        for branch in self.runtime.client.schemas[call]["anyOf"]:
            if branch["properties"]["action"].get("const") == tool:
                return branch["properties"]["args"]["properties"].get(field, {}).get("enum", [])
        return []

    def shown(self, value: str) -> bool:
        """Whether `value`, in any encoding the scrubber knows, is in the result or in any
        message the model saw."""
        s = Scrubber(high_entropy="off")
        s.add("x", value)
        texts = [json.dumps(self.result)]
        texts += [m["content"] for call in self.trace.messages for m in call]
        return any(s.find(text) for text in texts)

    def assert_no_leak(self, value: str) -> None:
        assert not self.shown(value), "a value in the result or in what the model saw"
        assert value not in self.log_path.read_text(), "a value in the log"


@pytest.fixture
def rig(tmp_path, canary):
    def make(**kw):
        return Rig(tmp_path, canary, **kw)

    return make


# ------------------------------------------------------------------ the "Done when" task


def test_the_value_reaches_railway_bare_and_nowhere_else(rig, canary):
    r = rig()
    res = r.ran("logos-worker")
    assert r.result["status"] == "ok", r.result
    got = r.received()
    assert got["argv"] == [*PREFIX, "logos-worker"]
    assert got["stdin_sha256"] == sha(canary)  # P7: no KEY=, no newline
    assert got["token_set"] and got["home_is_temp"]
    assert res["exit_code"] == 0 and res["stdout"] == "Set ANTHROPIC_API_KEY on logos-worker\n"
    assert res["stdin"] == "logos_server.ANTHROPIC_API_KEY"  # P8: a name only
    r.assert_no_leak(canary)
    r.assert_no_leak(r.token)


def test_a_secret_from_a_store_goes_on_stdin_too(rig):
    r = rig(command={"stdin": "railway_token", "env": {}})
    r.ran("logos-server", task=STORED_TASK)
    assert r.result["status"] == "ok", r.result
    assert r.received()["stdin_sha256"] == sha(r.token)


def test_stdin_survives_an_env_file_handed_over_as_variables(rig, canary):
    # P1 allows stdin beside env_file with via = "env": the file's keys go in the
    # environment, and stdin still holds the one value
    r = rig(command={"env_file": {"file": "logos_server", "via": "env", "keys": ["DATABASE_URL"]}})
    r.ran("logos-worker")
    assert r.result["status"] == "ok", r.result
    got = r.received()
    assert got["stdin_sha256"] == sha(canary) and "DATABASE_URL" in got["env_names"]


@pytest.mark.parametrize(
    ("line", "value"),
    [
        ('ANTHROPIC_API_KEY="  sk-ant with spaces  "', "  sk-ant with spaces  "),
        ("ANTHROPIC_API_KEY='sk-ant#not-a-comment'", "sk-ant#not-a-comment"),
        ("export ANTHROPIC_API_KEY=sk-ant-plain # a comment", "sk-ant-plain"),
    ],
)
def test_stdin_holds_mis_reading_of_the_value_exactly(rig, line, value):
    r = rig(text=f"{line}\n")
    r.ran("logos-worker")
    assert r.received()["stdin_sha256"] == sha(value)


# ------------------------------------------------------------------ P7: what gets redacted


def test_a_value_echoed_back_is_redacted_with_the_token(rig, canary):
    r = rig(mode="echo")
    res = r.ran("logos-worker")
    assert res["stdout"].startswith("value: [REDACTED]\ntoken: [REDACTED]\n"), res
    r.assert_no_leak(canary)
    r.assert_no_leak(r.token)


def test_an_env_file_value_echoed_back_trimmed_is_redacted(rig, canary):
    r = rig(mode="echo-trimmed", text=f'ANTHROPIC_API_KEY="  {canary}\t"\n')
    res = r.ran("logos-worker")
    assert r.received()["stdin_sha256"] == sha(f"  {canary}\t")
    assert res["stdout"].startswith("value: [REDACTED]\n"), res
    r.assert_no_leak(canary)


@pytest.mark.parametrize("value", [" {long} ", "\n{long}", " q7z "])
def test_a_stored_value_echoed_back_trimmed_is_redacted(rig, value):
    long = "rwtok_" + pysecrets.token_urlsafe(24)
    token = value.format(long=long)
    r = rig(mode="echo-trimmed", token=token, command={"stdin": "railway_token", "env": {}})
    res = r.ran("logos-worker", task=STORED_TASK)
    assert res["stdout"].startswith("value: [REDACTED]\n"), res
    r.assert_no_leak(token.strip())  # a short one too: a [secrets] value of any length


def test_a_public_keys_value_is_not_redacted_in_any_form(rig):
    # public_keys are values that aren't secret: neither the value nor its trimmed form
    r = rig(mode="echo-trimmed", text='ANTHROPIC_API_KEY="  not-secret-value  "\n',
            entry={"public_keys": ["ANTHROPIC_API_KEY"]})  # fmt: skip
    res = r.ran("logos-worker")
    assert res["stdout"].startswith("value: not-secret-value\n"), res


# ------------------------------------------------------------------ P4: the order


@pytest.mark.parametrize(
    "args", [["logos-staging"], ["logos-worker", "--environment"], ["staging"]]
)
def test_a_disallowed_argument_starts_nothing_and_asks_nothing(rig, args):
    r = rig()
    r.run([call(*args), act("finish", summary="x")])
    assert r.trace.tool_errors == ["arg_not_allowed"]
    assert r.received() is None and r.confirms == []  # never started, never asked


def test_a_refused_argument_is_named_with_what_is_allowed(rig):
    # a small model told only "an argument is not allowed" kept the key in every retry and
    # never tried the service alone (eval command-stdin-value, 2026-12-20, 0 of 3)
    r = rig()
    r.run([call("logos-worker", "production", "ANTHROPIC_API_KEY", "staging"),
           act("finish", summary="x")])  # fmt: skip
    seen = r.trace.messages[1][-1]["content"]  # the observation, as the model got it
    assert (  # every refused argument at once, each with why
        "not allowed: argument 2 'production': railway_anthropic_key already passes it, so "
        "leave it out; argument 3 'ANTHROPIC_API_KEY': railway_anthropic_key already passes "
        "it, so leave it out; argument 4 'staging': each argument must match one of these in "
        "full: ^logos-(server|worker)$"
    ) in seen


# ------------------------------------------------- how the patterns match (allow-args-fullmatch)


def test_an_argument_with_a_trailing_newline_is_refused(rig):
    # F6 (push-one-secret/spec.md): `$` also matches before a final newline, so searching
    # for ^logos-(server|worker)$ let "logos-worker\n" through to the program
    r = rig()
    r.run([call("logos-worker\n"), act("finish", summary="x")])
    assert r.trace.tool_errors == ["arg_not_allowed"]
    assert r.received() is None and r.confirms == []  # never started, never asked


@pytest.mark.parametrize(
    "arg, allowed",
    [
        ("list", True),
        ("get", True),
        ("list --all", False),  # ^list matched its start under a search
        ("forget", False),  # get$ matched its end
        ("get\n", False),
        ("--dry-run", True),  # a pattern needs no anchors to mean the whole argument
        ("--dry-run=no", False),
        ("x --dry-run", False),
    ],
)
def test_allow_args_patterns_match_whole_arguments(rig, arg, allowed):
    r = rig(command={"allow_args": ["^list|get$", "--dry-run"]})
    r.run([call(arg), act("finish", summary="x")])
    assert r.trace.tool_errors == ([] if allowed else ["arg_not_allowed"])
    assert (r.received() or {}).get("argv", [])[-1:] == ([arg] if allowed else [])


@pytest.mark.parametrize("arg", ["--hostname", "--hostname=evil.example", "-H\n"])
def test_deny_args_patterns_still_match_anywhere(rig, arg):
    # a deny list stays a search: matching whole arguments would narrow it, and the
    # template's ^--hostname would stop refusing --hostname=evil.example
    r = rig(command={"allow_args": [], "deny_args": ["^--hostname", "^-H$"]})
    r.run([call(arg), act("finish", summary="x")])
    assert r.trace.tool_errors == ["arg_not_allowed"]
    assert r.received() is None


def test_a_key_the_file_lacks_offers_no_command(rig):
    r = rig(text="DATABASE_URL=postgres://x\n")
    r.run([act("finish", summary="x")])
    assert r.enum("run_command", "command") == []  # not a secret the task may use


def test_a_key_with_no_value_starts_nothing(rig):
    r = rig(text="ANTHROPIC_API_KEY=\n")
    r.run([call("logos-worker"), act("finish", summary="x")])
    assert r.trace.tool_errors == ["not_found"]
    assert r.received() is None


# ------------------------------------------------------------------ P9: offering it


def test_the_command_is_offered_only_with_its_stdin_secret(rig):
    r = rig()
    for secrets, offered in (
        (None, [NAME]),
        (["logos_server", "railway_token"], [NAME]),
        (["logos_server.ANTHROPIC_API_KEY", "railway_token"], [NAME]),
        (["railway_token"], []),  # the value isn't the task's
        (["logos_server"], []),  # nor is the token
    ):
        r.run([act("finish", summary="x")], secrets=secrets)
        assert r.enum("run_command", "command") == offered, secrets


def test_a_task_naming_the_entry_is_offered_the_command_taking_its_key(rig):
    # the task names an env file and no command; without P9 it saw the envfile tool alone
    r = rig()
    r.run([act("finish", summary="x")])
    tools = {x["properties"]["action"]["const"] for x in r.runtime.client.schemas[0]["anyOf"]}
    assert {"envfile", "run_command"} <= tools
    assert r.enum("run_command", "command") == [NAME]


# ------------------------------------------------------------------ P10: use


# the command's only secret is its stdin one, so its use alone can satisfy the task
ONLY_STDIN = {"env": {}}


def test_a_run_that_exits_0_uses_its_stdin_secret(rig):
    r = rig(command=ONLY_STDIN)
    r.run([call("logos-worker"), act("finish", summary="ok")], secrets=["logos_server"])
    assert r.result["status"] == "ok", r.result


def test_a_failed_run_does_not_use_its_stdin_secret(rig):
    r = rig(mode="fail", command=ONLY_STDIN)
    r.run([call("logos-worker"), act("finish", summary="ok")], secrets=["logos_server"])
    assert r.result["status"] == "error"
    assert r.result["data"]["error"] == "no_step_succeeded", r.result


# ------------------------------------------------------------------ P11: the fresh HOME


def test_xdg_and_gh_config_dir_never_reach_the_program(rig, monkeypatch, tmp_path):
    # a CLI finds its login through these; mi passes only what pass_env names
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "real-config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "real-data"))
    monkeypatch.setenv("GH_CONFIG_DIR", str(tmp_path / "gh"))
    r = rig()
    r.ran("logos-worker")
    got = r.received()
    assert got["xdg"] == {} and got["gh_config_dir"] is None and got["home_is_temp"]


# real_home: the CLI's own login instead of a token (spec, "Changed after approval")
REAL_HOME = {"env": {}, "real_home": True}


@pytest.fixture
def operator_home(monkeypatch, tmp_path):
    """The operator's home, as mi's own environment gives it (USERPROFILE on Windows)."""
    home = tmp_path / "operator-home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    return str(home)


def test_real_home_runs_the_program_with_the_operators_own_home(rig, canary, operator_home):
    r = rig(command=REAL_HOME)
    r.ran("logos-worker")
    assert r.result["status"] == "ok", r.result
    got = r.received()
    assert got["home"] == operator_home and not got["token_set"]  # its login, no token
    assert got["cwd_is_temp"] and got["tmpdir_is_temp"]  # only HOME is the operator's
    assert got["stdin_sha256"] == sha(canary)
    r.assert_no_leak(canary)


def test_real_home_passes_no_xdg_or_gh_config_dir_either(rig, monkeypatch, operator_home):
    monkeypatch.setenv("XDG_CONFIG_HOME", operator_home + "/elsewhere")
    monkeypatch.setenv("GH_CONFIG_DIR", operator_home + "/gh")
    r = rig(command=REAL_HOME)
    r.ran("logos-worker")
    got = r.received()
    assert got["home"] == operator_home
    assert got["xdg"] == {} and got["gh_config_dir"] is None


def test_the_dialog_says_the_program_gets_the_operators_home(rig, operator_home):
    r = rig(command=REAL_HOME)
    r.ran("logos-worker")
    ((_, _, details),) = r.confirms
    assert details.split("\n")[-2:] == [
        "stdin: the value of logos_server.ANTHROPIC_API_KEY",
        "HOME: yours, so the program has your logins",
    ]


# ------------------------------------------------------------------ P5: the run dialog

# What the dialog says for the "Done when" run, written out by hand, not by the code under
# test: every argument numbered on its own line, then what mi hands the program
DIALOG = (
    "{python}\n"
    " 1  '{fake}'\n"
    " 2  '--out'\n"
    " 3  '{out}'\n"
    " 4  '--mode'\n"
    " 5  'record'\n"
    " 6  'variable'\n"
    " 7  'set'\n"
    " 8  'ANTHROPIC_API_KEY'\n"
    " 9  '--stdin'\n"
    "10  '--skip-deploys'\n"
    "11  '--environment'\n"
    "12  'production'\n"
    "13  '--service'\n"
    "14  'logos-worker'\n"
    "stdin: the value of logos_server.ANTHROPIC_API_KEY\n"
    "env: RAILWAY_TOKEN from railway_token"
)


def unwrap(text: str) -> str:
    """The dialog's text with each continuation (4 spaces, no number) joined to its line."""
    out: list[str] = []
    for line in text.split("\n"):
        if line.startswith("    "):
            out[-1] += line[4:]
        else:
            out.append(line)
    return "\n".join(out)


def test_each_run_asks_first_naming_the_program_its_arguments_and_its_input(rig):
    r = rig()
    r.ran("logos-worker")
    assert r.result["status"] == "ok", r.result
    ((who, tool, details),) = r.confirms
    assert (who, tool) == (NAME, "run_command")
    assert all(len(line) <= 60 for line in details.split("\n"))  # tmp paths are long
    # the dialog doubles a backslash (P5), so a Windows path shows as C:\\Users\\...
    paths = {k: str(v).replace("\\", "\\\\") for k, v in
             {"python": sys.executable, "fake": FAKE, "out": r.out}.items()}  # fmt: skip
    assert unwrap(details) == DIALOG.format(**paths)
    assert '"confirm"' in r.log_path.read_text()


def test_the_dialog_text_is_the_whole_invocation_in_lines_of_60(rig):
    from mi_bot import confirm

    long = "x" * 130
    text = confirm.command_text("/usr/bin/prog", ["a", long, "b"], None, {})
    lines = text.split("\n")
    assert all(len(line) <= 60 for line in lines)
    assert lines[0] == "/usr/bin/prog" and lines[1] == " 1  'a'"
    # the long argument: numbered once, continued on lines with no number
    assert lines[2].startswith(" 2  'x") and lines[3].startswith("    x")
    assert lines[-1] == " 3  'b'"
    assert "".join(line[4:] for line in lines[2:-1]) == f"'{long}'"  # nothing cut


@pytest.mark.parametrize(
    ("arg", "shown"),
    [
        ("logos-worker\n4  'fake'", "'logos-worker\\n4  \\'fake\\''"),  # no line faked
        ("a\\nb", "'a\\\\nb'"),  # a literal backslash-n stays two characters
        ("tab\there\r", "'tab\\there\\r'"),
        ("nbsp\u00a0zw\u200bbidi\u202e", "'nbsp\\xa0zw\\u200bbidi\\u202e'"),
        ("caf\u00e9", "'caf\u00e9'"),  # printable: as it is
    ],
)
def test_the_dialog_escapes_what_could_fake_or_hide_a_line(arg, shown):
    from mi_bot import confirm

    text = confirm.command_text("/p", [arg], None, {})
    assert text.split("\n") == ["/p", f" 1  {shown}"]


def test_the_dialog_names_an_env_file_the_program_is_handed():
    from mi_bot import confirm
    from mi_bot.config import EnvFileUse

    stdin_file = confirm.command_text("/p", [], None, {}, EnvFileUse("app", "stdin"))
    assert stdin_file.split("\n")[1:] == ["stdin: the env file app"]
    some = confirm.command_text("/p", [], "x.K", {}, EnvFileUse("app", "env", ("A", "B")))
    assert some.split("\n")[1:] == ["stdin: the value of x.K", "env: A, B from the env file app"]
    every = confirm.command_text("/p", [], None, {}, EnvFileUse("app", "env"))
    assert every.split("\n")[1:] == ["env: every key of the env file app"]


def test_a_denied_run_fetches_nothing_and_starts_nothing(rig):
    r = rig()
    r.answer = False
    r.run([call("logos-worker"), act("finish", summary="x")])
    assert r.result["status"] == "needs_user", r.result
    assert r.result["data"]["error"] == "confirmation_denied"
    assert r.received() is None and r.store.fetches == []  # the token was never fetched
    assert len(r.confirms) == 1


def test_no_dialog_means_needs_user_and_nothing_runs(rig):
    r = rig()
    r.answer = None
    r.run([call("logos-worker"), act("finish", summary="x")])
    assert r.result["status"] == "needs_user", r.result
    assert "zenity" in r.result["summary"] and "confirm = false" in r.result["summary"]
    assert r.received() is None


def test_each_run_asks_again(rig):
    r = rig()
    r.run([call("logos-worker"), call("logos-server"), act("finish", summary="ok")])
    assert r.result["status"] == "ok", r.result
    shown = [unwrap(d).split("\n")[14] for _, _, d in r.confirms]
    assert shown == ["14  'logos-worker'", "14  'logos-server'"]


def test_confirm_false_asks_nothing(rig):
    r = rig(command={"confirm": False})
    r.ran("logos-worker")
    assert r.result["status"] == "ok" and r.confirms == []


@pytest.mark.parametrize(
    "args",
    # long arguments (the schema allows 500 characters each); many short ones
    [["y" * 500] * 3, [f"a{n:02}" for n in range(30)]],
)
def test_a_dialog_too_long_to_show_whole_is_refused_before_asking(rig, args):
    r = rig(command={"allow_args": []})
    r.run([call(*args), act("finish", summary="x")])
    assert r.trace.tool_errors == ["confirm_too_long"]
    assert r.confirms == [] and r.received() is None


# ------------------------------------------------------------------ P2, P6: a typed value

TYPED = {"stdin": {"prompt": "ANTHROPIC_API_KEY"}}


def test_a_typed_value_reaches_the_program_exactly_as_typed(rig, canary):
    r = rig(command=TYPED)
    r.typed = canary + " "  # F5: a pasted trailing space stays
    res = r.ran("logos-worker", task=STORED_TASK)
    assert r.result["status"] == "ok", r.result
    got = r.received()
    assert got["stdin_sha256"] == sha(canary + " ") and got["token_set"]
    assert res["stdin"] == "typed"  # P8: never the value
    assert r.confirms == []  # the value dialog is the confirmation (P3): no second dialog
    r.assert_no_leak(canary)


def test_the_value_dialog_says_what_the_value_is_for_and_the_whole_command(rig):
    r = rig(command=TYPED)
    r.typed = "typed-value-1234"
    r.ran("logos-worker", task=STORED_TASK)
    ((label, text),) = r.prompts
    assert label == "ANTHROPIC_API_KEY"
    lines = text.split("\n")
    assert lines[:2] == ["Type the value for ANTHROPIC_API_KEY", ""]
    assert lines[-2:] == ["", "(hidden as you type)"]
    assert all(len(line) <= 60 for line in lines)
    # the program and its arguments as the run dialog shows them (P5), then what mi hands it
    body = unwrap("\n".join(lines[2:-2])).split("\n")
    assert body[-3:] == [
        "14  'logos-worker'",
        "stdin: the value you type here",
        "env: RAILWAY_TOKEN from railway_token",
    ]


@pytest.mark.parametrize("command", [None, TYPED])
def test_both_dialogs_open_with_the_argument_the_model_chose(rig, command):
    r = rig(command=command)
    r.typed = "typed-value-1234"
    r.ran("logos-worker", task=STORED_TASK if command else TASK)
    (brief,) = r.briefs
    assert "sets ANTHROPIC_API_KEY in production\n" in brief
    assert brief.endswith("\nChosen for this run:\n    --service 'logos-worker'")
    assert "railway_token" in brief and "--skip-deploys" not in brief  # config's own: Details


@pytest.mark.parametrize("value", ["  {c} ", "{c}\t", "\n{c}"])
def test_a_typed_value_echoed_back_trimmed_is_redacted(rig, canary, value):
    typed = value.format(c=canary)
    r = rig(mode="echo-trimmed", command=TYPED)
    r.typed = typed
    res = r.ran("logos-worker", task=STORED_TASK)
    assert r.received()["stdin_sha256"] == sha(typed)
    assert res["stdout"].startswith("value: [REDACTED]\n"), res
    r.assert_no_leak(canary)


def test_a_typed_value_echoed_back_whole_is_redacted(rig, canary):
    r = rig(mode="echo", command=TYPED)
    r.typed = canary
    res = r.ran("logos-worker", task=STORED_TASK)
    assert res["stdout"].startswith("value: [REDACTED]\ntoken: [REDACTED]\n"), res
    r.assert_no_leak(canary)


def _typed_run(r):
    r.run([call("logos-worker"), act("finish", summary="x")], task=STORED_TASK)


def test_a_cancelled_value_dialog_fetches_nothing_and_starts_nothing(rig):
    from mi_bot.confirm import PromptCancelled

    r = rig(command=TYPED)
    r.typed = PromptCancelled()
    _typed_run(r)
    assert r.result["status"] == "needs_user", r.result
    assert r.result["data"]["error"] == "cancelled"
    assert r.received() is None and r.store.fetches == []  # the token was never fetched
    assert '"confirm"' in r.log_path.read_text()  # logged as a run dialog is


def test_two_values_that_differ_start_nothing(rig):
    from mi_bot.confirm import PromptsDiffer

    r = rig(command=TYPED)
    r.typed = PromptsDiffer()
    _typed_run(r)
    assert r.result["status"] == "needs_user", r.result
    assert r.result["data"]["error"] == "prompts_differ"
    assert r.received() is None and r.store.fetches == []


@pytest.mark.parametrize("prompt", [True, False])
def test_no_value_dialog_means_needs_user_and_nothing_runs(rig, prompt):
    r = rig(command=TYPED)
    r.typed = None  # no dialog here; or a runner given no prompt at all
    r.run([call("logos-worker"), act("finish", summary="x")], task=STORED_TASK, prompt=prompt)
    assert r.result["status"] == "needs_user", r.result
    assert r.result["data"]["error"] == "no_prompt"
    assert r.received() is None and r.store.fetches == []


@pytest.mark.parametrize("typed", ["", "abc", "  ab  ", "\tabc\n", " " * 8])
def test_a_typed_value_too_short_to_redact_starts_nothing(rig, typed):
    # under 4 characters, whole or trimmed: the scrubber can't redact it (F2), so the
    # program could print it back
    r = rig(command=TYPED)
    r.typed = typed
    _typed_run(r)
    assert r.result["status"] == "needs_user", r.result
    assert r.result["data"]["error"] == "value_too_short"
    assert r.received() is None and r.store.fetches == []


def test_four_characters_is_long_enough(rig):
    r = rig(command=TYPED)
    r.typed = " q7z9 "
    r.ran("logos-worker", task=STORED_TASK)
    assert r.result["status"] == "ok", r.result
    assert r.received()["stdin_sha256"] == sha(" q7z9 ")


def test_a_disallowed_argument_asks_for_no_value(rig):
    r = rig(command=TYPED)
    r.typed = "typed-value-1234"
    r.run([call("logos-staging"), act("finish", summary="x")], task=STORED_TASK)
    assert r.trace.tool_errors == ["arg_not_allowed"]
    assert r.prompts == [] and r.received() is None


def test_a_value_dialog_too_long_to_show_whole_is_refused_before_asking(rig):
    r = rig(command={**TYPED, "allow_args": []})
    r.typed = "typed-value-1234"
    r.run([call(*["y" * 500] * 3), act("finish", summary="x")], task=STORED_TASK)
    assert r.trace.tool_errors == ["confirm_too_long"]
    assert r.prompts == [] and r.received() is None


def test_each_run_asks_for_the_value_again(rig):
    r = rig(command=TYPED)
    r.typed = "typed-value-1234"
    r.run([call("logos-worker"), call("logos-server"), act("finish", summary="ok")],
          task=STORED_TASK)  # fmt: skip
    assert r.result["status"] == "ok", r.result
    assert len(r.prompts) == 2


def test_a_typed_value_is_no_use_of_a_secret(rig):
    # P10: not a configured secret, so a task given one the run didn't use isn't done
    r = rig(command={**TYPED, "env": {}})
    r.typed = "typed-value-1234"
    r.run([call("logos-worker"), act("finish", summary="ok")], task=STORED_TASK,
          secrets=["railway_token"])  # fmt: skip
    assert r.received() is not None
    assert r.result["data"]["error"] == "secrets_unused", r.result


def test_a_typed_value_never_feeds_the_literal_check(rig, canary):
    # registered with literal=False, as envfile set's value is (D1): it is redacted where
    # it comes back, but an argument holding it is not refused as a configured secret
    # typed by the model. High entropy, or the literal check would skip it anyway
    r = rig(command={**TYPED, "allow_args": []})
    r.typed = canary
    r.run([call("logos-worker"), call(canary), act("finish", summary="ok")], task=STORED_TASK)
    assert "literal_secret" not in r.trace.tool_errors
    assert r.result["status"] == "ok", r.result
    assert len(r.prompts) == 2  # the second run asked again, and ran


def test_a_typed_value_straddling_the_output_cap_leaves_no_part_of_it(rig):
    # the cut moves back to the start of a value that straddles the cap (C8), which needs
    # the value registered with scrub_all: scrub_hidden alone would redact a whole value
    # in the observation, but not the head of one cut in two
    typed = "Q7" + pysecrets.token_hex(12)
    cap = len("value: ") + 6  # the cap falls 6 characters into the echoed value
    r = rig(mode="echo", command=TYPED, limits={"command_output_bytes": cap})
    r.typed = typed
    res = r.ran("logos-worker", task=STORED_TASK)
    assert res["truncated"] is True and res["stdout"] == "value: ", res
    assert not r.shown(typed) and typed[:6] not in json.dumps(r.result)


@pytest.mark.skipif(os.name != "posix", reason="/dev/stdin")
@pytest.mark.parametrize("prefix, kept", [
    (["secrets", "versions", "add", "db", "--data-file", "/dev/stdin"], True), (["/dev/stdin"], True), (["--from-file=/dev/stdin"], True),
    (["--kubeconfig-of", "/dev/stdin"], True), (["--kubeconfig", "/dev/stdin", "get", "pods"], False), (["--kubeconfig=/dev/stdin", "version"], False),
])  # fmt: skip
def test_where_a_value_was_put_is_kept_unless_it_is_the_programs_own_sign_in(
    tmp_path, prefix, kept
):
    """Many programs take a value to store through /dev/stdin, so that alone says nothing."""
    from fakes.servers import Keys, call, recorded, service
    from mi_bot.history import History
    from mi_bot.paths import get_paths

    program = tmp_path / "program"
    program.write_text("#!/bin/sh\ncat > /dev/null\n")
    program.chmod(0o755)
    data = {"secrets": {"key": {"ref": "keychain://mi/key"}},
            "commands": {"c": {"path": str(program), "args_prefix": prefix, "arg_count": 0, "stdin": "key", "confirm": False}}}  # fmt: skip
    assert call(service(data, Keys(key="made-up-value-1")), command="c")["status"] == "ok"
    lines = History(get_paths().state_dir, "you").read()
    assert [(line["key"], line["outcome"]) for line in lines] == (
        [("key", "exit 0")] if kept else []
    )
    assert recorded()[0]["keys"] == ["key"]  # each use is in the other record either way
