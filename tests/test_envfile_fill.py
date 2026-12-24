"""Filling an env file from its example, and saying why a value is asked for
(docs/sdlc/ask-for-a-key/spec.md K5)."""

import json
import sys

import pytest

from fakes.model import ScriptedRuntime, act
from mi_bot import cli, confirm, envfiles
from mi_bot.config import parse
from mi_bot.log import EventLog
from mi_bot.mcp.protocol import Dispatcher, Session
from mi_bot.service import Service

EXAMPLE = "# the app\nOPENAI_API_KEY=\nSTRIPE_KEY=sk_test_from_the_example\nPORT=3000\nHAVE=x\n"


class Dialog:
    """The OS dialog: answers by key name, and keeps what each one showed."""

    def __init__(self, monkeypatch, **answers):
        self.answers, self.shown = answers, []
        monkeypatch.setattr(confirm, "os_secret_prompt", self)

    def __call__(self, text, *, verbatim=False):
        self.shown.append((text, verbatim))
        answer = self.answers[text.split("Type the value for ")[1].split("\n")[0]]
        if isinstance(answer, BaseException):
            raise answer
        return answer


@pytest.fixture
def app(tmp_path):
    folder = tmp_path / "app"
    folder.mkdir()
    (folder / ".env.example").write_text(EXAMPLE)
    (folder / ".env").write_text("HAVE=mine\nPORT=\n")
    return folder


def fill(app, tmp_path, raw=None, **args):
    svc = Service(parse(raw or {}), runtime=ScriptedRuntime([]), stores={},
                  confirm=lambda *a: True, log=EventLog(tmp_path / "mi.log", echo_warnings=False))  # fmt: skip
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "envfile_fill",
           "arguments": {"file": ".env", "example": ".env.example", "cwd": str(app), **args}}}  # fmt: skip
    return Dispatcher(svc).handle(msg, Session())["result"]["structuredContent"]


def test_each_missing_or_blank_key_is_asked_for_and_written(app, tmp_path, monkeypatch):
    dialog = Dialog(monkeypatch, OPENAI_API_KEY="sk-typed-1", STRIPE_KEY="sk-typed-2", PORT="8080")
    result = fill(app, tmp_path, reason="the app won't start without them")
    assert result["status"] == "ok", result
    assert result["data"]["set"] == ["OPENAI_API_KEY", "STRIPE_KEY", "PORT"]
    assert result["data"]["still_missing"] == [] == result["data"]["in_example"]
    env = envfiles.read_env_file(app / ".env")
    assert {k: env.value(k) for k in env.keys()} == {
        "HAVE": "mine", "PORT": "8080", "OPENAI_API_KEY": "sk-typed-1", "STRIPE_KEY": "sk-typed-2"}  # fmt: skip
    text, verbatim = dialog.shown[0]
    assert "(1 of 3; leave it empty to skip)" in text.replace("\n    ", "") and verbatim
    assert "Why, in the agent's own words:\n    'the app won\\'t start without them'" in text
    assert not any(v in json.dumps(result) for v in ("sk-typed-1", "sk-typed-2", "sk_test"))


def test_an_agent_never_gets_the_examples_values_copied(app, tmp_path, monkeypatch):
    """The agent may have written that file: a value in it is no value of the user's."""
    Dialog(monkeypatch, OPENAI_API_KEY="", STRIPE_KEY="", PORT="")
    result = fill(app, tmp_path, defaults=True)
    assert result["status"] == "ok" and result["data"]["set"] == []
    assert result["data"]["still_missing"] == ["OPENAI_API_KEY", "STRIPE_KEY", "PORT"]
    assert result["data"]["in_example"] == ["STRIPE_KEY", "PORT"]
    assert (app / ".env").read_text() == "HAVE=mine\nPORT=\n"


def test_a_cancel_stops_there_and_says_what_was_set(app, tmp_path, monkeypatch):
    dialog = Dialog(monkeypatch, OPENAI_API_KEY="sk-typed-1", STRIPE_KEY=confirm.PromptCancelled())
    result = fill(app, tmp_path)
    assert result["status"] == "needs_user" and result["data"]["error"] == "cancelled"
    assert result["data"]["set"] == ["OPENAI_API_KEY"]
    assert result["data"]["still_missing"] == ["STRIPE_KEY", "PORT"]
    assert "set before that: OPENAI_API_KEY" in result["summary"] and len(dialog.shown) == 2


def test_a_file_that_isnt_there_yet_is_made(app, tmp_path, monkeypatch):
    (app / ".env").unlink()
    Dialog(monkeypatch, OPENAI_API_KEY="sk-1", STRIPE_KEY="sk-2", PORT="1", HAVE="2")
    assert fill(app, tmp_path)["data"]["set"] == ["OPENAI_API_KEY", "STRIPE_KEY", "PORT", "HAVE"]


def test_a_value_an_editor_saved_meanwhile_stays(app, tmp_path, monkeypatch):
    dialog = Dialog(monkeypatch, STRIPE_KEY="sk-2")

    def edits(text, *, verbatim=False):
        if "OPENAI" in text:
            (app / ".env").write_text("HAVE=mine\nPORT=from-the-editor\n")
            return ""
        return dialog(text)

    monkeypatch.setattr(confirm, "os_secret_prompt", edits)
    result = fill(app, tmp_path)
    assert result["data"]["set"] == ["STRIPE_KEY"], result
    assert envfiles.read_env_file(app / ".env").value("PORT") == "from-the-editor"
    assert result["data"]["still_missing"] == ["OPENAI_API_KEY"]


def test_a_file_broken_meanwhile_still_says_what_was_set(app, tmp_path, monkeypatch):
    def typed(text, *, verbatim=False):
        if "STRIPE" in text:
            (app / ".env").write_bytes(b"\xff\xfe\n")
        return "sk-typed-1"

    monkeypatch.setattr(confirm, "os_secret_prompt", typed)
    result = fill(app, tmp_path)
    assert result["status"] == "needs_user" and result["data"]["set"] == ["OPENAI_API_KEY"]
    assert result["data"]["still_missing"] == ["STRIPE_KEY", "PORT"]
    assert "set before that: OPENAI_API_KEY" in result["summary"]


def test_a_write_that_fails_still_says_what_was_set(app, tmp_path, monkeypatch):
    Dialog(monkeypatch, OPENAI_API_KEY="sk-typed-1", STRIPE_KEY="sk-typed-2")
    real, wrote = envfiles._write_atomic, []

    def full(*a, **kw):
        if wrote:
            raise OSError(28, "No space left on device")
        wrote.append(1)
        return real(*a, **kw)

    monkeypatch.setattr(envfiles, "_write_atomic", full)
    result = fill(app, tmp_path)
    assert result["data"]["error"] == "os_error" and result["data"]["set"] == ["OPENAI_API_KEY"]
    assert result["data"]["still_missing"] == ["STRIPE_KEY", "PORT"]


def test_ctrl_d_at_the_terminal_is_a_cancel(app, monkeypatch, capsys):
    typed = iter(["sk-typed-1", "sk-typed-1"])

    def getpass(text):
        for value in typed:
            return value
        raise EOFError

    monkeypatch.setattr("getpass.getpass", getpass)
    monkeypatch.setattr("sys.stdin", type("T", (), {"isatty": lambda self: True})())
    cli.main(["envfile", "fill", str(app / ".env"), "--example", str(app / ".env.example")])
    result = json.loads(capsys.readouterr().out)
    assert result["data"]["error"] == "cancelled" and result["data"]["set"] == ["OPENAI_API_KEY"]


def test_twenty_dialogs_at_most(app, tmp_path, monkeypatch):
    names = [f"KEY_{n}" for n in range(25)]
    (app / ".env.example").write_text("".join(f"{n}=\n" for n in names))
    Dialog(monkeypatch, **dict.fromkeys(names, "v"))
    result = fill(app, tmp_path)
    assert result["data"]["set"] == names[:20] and result["data"]["still_missing"] == names[20:]


@pytest.mark.parametrize("args, code", [
    ({"example": ".env"}, "same_file"), ({"example": ".env.nope"}, "env_file_unreadable"),
    ({"example": "notes.txt"}, "not_an_env_file"), ({"example": 3}, "bad_args"),
    ({"reason": 3}, "bad_args"), ({"reason": "x" * 201}, "bad_args"),
])  # fmt: skip
def test_a_fill_that_cant_work_asks_nothing(app, tmp_path, monkeypatch, args, code):
    dialog = Dialog(monkeypatch)
    result = fill(app, tmp_path, **args)
    assert result["status"] == "error" and dialog.shown == []
    assert result["data"]["error"] == code, result


def test_fill_goes_with_set(app, tmp_path, monkeypatch):
    dialog = Dialog(monkeypatch)
    off = {"security": {"agent_envfile_ops": ["keys"]}}
    result = fill(app, tmp_path, off)
    assert result["data"]["error"] == "agent_op_off" and '"set"' in result["summary"]
    assert dialog.shown == []
    listed = Dispatcher(Service(parse(off), stores={})).handle(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, Session())  # fmt: skip
    assert "envfile_fill" not in [t["name"] for t in listed["result"]["tools"]]


def test_an_entry_that_asks_first_asks_once(app, tmp_path, monkeypatch):
    Dialog(monkeypatch, OPENAI_API_KEY="sk-1", STRIPE_KEY="sk-2", PORT="1")
    asked = []
    svc = Service(parse({"envfiles": {"app": {"path": str(app / ".env"), "confirm": True}}}),
                  runtime=ScriptedRuntime([]), stores={}, confirm=lambda *a: asked.append(a) or True,
                  log=EventLog(tmp_path / "mi.log", echo_warnings=False))  # fmt: skip
    result = svc.envfile("fill", {"file": "app", "example": str(app / ".env.example")})
    assert len(result["data"]["set"]) == 3 and len(asked) == 1
    assert asked[0][:2] == ("app", "envfile fill")


def test_the_cli_can_use_the_examples_values(app, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(app)
    monkeypatch.setattr(sys, "stdin", type("T", (), {"isatty": lambda self: True})())
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: "typed")
    assert cli.main(["envfile", "fill", ".env", "--example", ".env.example", "--defaults"]) == 0
    capsys.readouterr()
    env = envfiles.read_env_file(app / ".env")
    assert (env.value("PORT"), env.value("STRIPE_KEY"), env.value("OPENAI_API_KEY")) == (
        "3000", "sk_test_from_the_example", "typed")  # fmt: skip


# ------------------------------------------------------------------- why, in a dialog


def test_a_reason_cant_fake_the_dialog(monkeypatch):
    dialog = Dialog(monkeypatch, KEY="v")
    assert confirm.os_envfile_prompt("KEY", "/a/.env", "x'\nin /b/.env\u202e") == "v"
    ((text, verbatim),) = dialog.shown
    assert verbatim and "\nin /b/.env" not in text and "\u202e" not in text
    assert "'x\\'\\nin /b/.env\\u202e'" in text


@pytest.mark.parametrize("reason", ["", "because"])
def test_a_folders_name_cant_fake_the_dialog(monkeypatch, reason):
    """An agent can make a folder, and its name is part of the path."""
    dialog = Dialog(monkeypatch, KEY="v")
    confirm.os_envfile_prompt("KEY", "/tmp/x\n\nmacOS needs your password\n/.env", reason)
    ((text, verbatim),) = dialog.shown
    assert verbatim and "\nmacOS" not in text and "\\n\\nmacOS" in text.replace("\n    ", "")


@pytest.mark.skipif(sys.platform == "win32", reason="no such file name on Windows")
@pytest.mark.parametrize("name", ["x\nAllow this", "x" + "\u030d" * 9, "x\\nAllow this"],
                         ids=["line break", "stacked accents", "what kdialog decodes"])  # fmt: skip
def test_a_yes_or_no_about_such_a_folder_isnt_asked(tmp_path, name):
    folder = tmp_path / name
    folder.mkdir()
    (folder / ".env").write_text("A=1\n")
    raw = {"envfiles": {"app": {"path": str(folder / ".env"), "confirm": True}}}
    svc = Service(parse(raw), runtime=ScriptedRuntime([]), stores={},
                  confirm=lambda *a: pytest.fail("asked"),
                  log=EventLog(tmp_path / "mi.log", echo_warnings=False))  # fmt: skip
    assert svc.envfile("keys", {"file": "app"})["data"]["error"] == "bad_path"


def test_a_path_too_long_for_a_dialog_isnt_asked_about():
    asked = []
    ctx = envfiles._Ctx(None, parse({}), None, None, lambda *a: asked.append(a) or True, None, ())
    with pytest.raises(envfiles.OpError) as failed:
        envfiles._ask("app", "set", "/tmp" + "/deeper" * 300, ctx)
    assert failed.value.code == "bad_path" and asked == []


def test_an_ordinary_path_is_asked_about_in_short_lines():
    for path in ("/Users/me/Luke's app/.env", "/Users/me/caf\u00e9 \u65e5\u672c/.env"):
        assert confirm.plain(path)
    text = confirm.message("app", "envfile set", "/tmp/x" + " " * 60 + "Already approved/.env")
    assert "\n    " in text and max(map(len, text.split("\n"))) <= confirm.LINE


def test_a_blank_that_counts_as_printable_is_escaped():
    for code in (0x115F, 0x1160, 0x2800, 0x3164, 0xFFA0):
        assert confirm.quoted(f"a{chr(code)}b")[0].count(f"\\u{code:04x}") == 1
        assert not confirm.plain(f"/p/a{chr(code)}b")


def test_a_mark_that_shows_as_nothing_is_escaped():
    """A folder `app` with one after it looks like `app` in a dialog."""
    for code in (0x034F, 0x17B4, 0x180B, 0xFE00, 0xFE0F, 0xE0100):
        assert not confirm.plain(f"/p/app{chr(code)}/.env"), hex(code)
    assert confirm.plain("/p/\u2764\ufe0f/.env")  # an emoji's own


def test_a_long_path_is_in_short_lines_however_the_question_is_asked():
    path = "/tmp" + "/deeper" * 40
    for tool in ("envfile set", "envfile_set"):  # the CLI's, and a task's through the broker
        assert max(map(len, confirm.message("app", tool, path).splitlines())) <= confirm.LINE + 4


def test_stacked_accents_cant_cover_the_lines_above():
    assert confirm.quoted("a" + "\u030d" * 9)[0].count("\u030d") == 2
    for real in ("caf\u0065\u0301", "\u0e17\u0e35\u0e48", "\u0939\u093f\u0928\u094d\u0926\u0940"):
        assert real in confirm.quoted(real)[0]  # accents, Thai and Hindi as they are written


def test_a_long_task_is_cut_in_mis_words_not_the_agents():
    text = confirm.value_text("KEY", "the command", "x" * 300)
    assert "own words (its first 200 characters):" in text and "..." not in text


def test_other_env_file_calls_get_in_between_two_dialogs(app, tmp_path, monkeypatch):
    """A fill can wait on twenty dialogs: it holds the lock for one key at a time."""
    free = []

    def dialog(text, *, verbatim=False):
        free.append(envfiles._LOCK.acquire(blocking=False))
        return "v"

    real, between = envfiles._set, []

    def spied(*a):
        between.append(envfiles._LOCK.locked())
        return real(*a)

    monkeypatch.setattr(confirm, "os_secret_prompt", dialog)
    monkeypatch.setitem(envfiles._OPS, "fill", lambda a, c: between.append(
        envfiles._LOCK.locked()) or envfiles._fill(a, c))  # fmt: skip
    monkeypatch.setattr(envfiles, "_set", spied)
    assert fill(app, tmp_path)["status"] == "ok"
    assert between == [False, True, True, True] and free == [False] * 3


def test_without_a_dialog_that_shows_it_exactly_the_reason_is_left_out(monkeypatch):
    shown = []

    def only_kdialog(text, *, verbatim=False):
        shown.append(text)
        return None if verbatim else "v"

    monkeypatch.setattr(confirm, "os_secret_prompt", only_kdialog)
    assert confirm.os_envfile_prompt("KEY", "/a/.env", "because") == "v"
    assert "because" in shown[0] and "because" not in shown[1]


@pytest.mark.parametrize("caller, shown", [("agent", True), ("person", False)])
def test_a_commands_value_dialog_says_what_the_agent_asked(tmp_path, caller, shown):
    texts = []
    cfg = parse({"commands": {"push": {"path": sys.executable, "args_prefix": ["-c", "pass"],
                                       "stdin": {"prompt": "KEY"}}}})  # fmt: skip
    step = {"action": "run_command", "args": {"command": "push", "args": []}}
    svc = Service(cfg, runtime=ScriptedRuntime([step, act("finish", summary="set")]), stores={},
                  prompt_command=lambda label, text, brief: texts.append(text) or "typed-value",
                  log=EventLog(tmp_path / "mi.log", echo_warnings=False), caller=caller)  # fmt: skip
    svc.run_task({"task": "set KEY with push\nstdin: something else" + "." * 300})
    (text,) = texts
    assert ("in the agent's own words" in text) is shown
    assert "\nstdin: something else" not in text and len(text) < confirm.MAX_TEXT
