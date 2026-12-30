"""Where values went (docs/sdlc/ask-for-a-key/spec.md K3): the history, and removing a secret."""

import json
import os
import re
import stat
import subprocess
import sys

import pytest

from fakes.keychain import TOOLS, Keychain
from fakes.model import ScriptedRuntime, act
from mi_bot import cli, config, envfiles, keyring
from mi_bot.history import History
from mi_bot.log import EventLog
from mi_bot.paths import get_paths
from mi_bot.secrets.base import StoreLocked
from mi_bot.secrets.stores import KeychainStore
from mi_bot.service import Service

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX fake keychain tools")

VALUE = "sk-typed-by-the-user-0001"
KEPT = '[secrets.openai]\nref = "keychain://mi/openai"\nallow_urls = ["https://api.openai.com/"]\n'


class Terminal:
    def __init__(self, line=""):
        self.line = line

    def isatty(self):
        return True

    def readline(self):
        return self.line


@pytest.fixture(params=sorted(TOOLS))
def keychain(request, tmp_path, monkeypatch):
    monkeypatch.setenv("FAKE_KEYCHAIN_STDIN", "1")
    monkeypatch.setattr(keyring, "lock_dir", lambda: tmp_path / "locks")
    return Keychain(tmp_path, monkeypatch, request.param)


@pytest.fixture
def history():
    return History(get_paths().state_dir, "agent")


def write(text: str) -> None:
    path = get_paths().config_file
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def service(tmp_path, script=(), typed=VALUE, **kw):
    return Service(config.load(), runtime=ScriptedRuntime(list(script)),
                   prompt_secret=lambda *a: typed, prompt_command=lambda *a: typed,
                   confirm=lambda *a: True,
                   log=EventLog(tmp_path / "mi.log", echo_warnings=False), **kw)  # fmt: skip


def on_disk() -> str:
    folder = get_paths().state_dir
    return "".join(p.read_text() for p in folder.iterdir()) if folder.exists() else ""


# --------------------------------------------------------------------- the file itself


def test_a_line_holds_names_and_a_fingerprint_never_the_value(history):
    mark = history.fingerprint(VALUE)
    history.add("saved", "openai", "keychain://mi/openai", fingerprint=mark)
    (entry,) = history.read()
    assert re.fullmatch(r"[0-9a-f]{8}", mark) and entry["fingerprint"] == mark
    assert (entry["by"], entry["what"], entry["key"], entry["where"], entry["outcome"]) == (
        "agent", "saved", "openai", "keychain://mi/openai", "ok")  # fmt: skip
    assert VALUE not in on_disk()
    for file in (history.file, history.key_file):
        assert stat.S_IMODE(file.stat().st_mode) == 0o600


def test_a_fingerprint_follows_the_value_and_this_machine(history, tmp_path):
    again = History(get_paths().state_dir, "you")
    assert history.fingerprint(VALUE) == again.fingerprint(f" {VALUE}\n")
    assert history.fingerprint(VALUE) != history.fingerprint(VALUE + "x")
    assert History(tmp_path / "other", "you").fingerprint(VALUE) != history.fingerprint(VALUE)
    assert history.fingerprint("short") is None


def test_a_history_that_cant_be_written_warns_and_goes_on(tmp_path, capsys):
    blocked = tmp_path / "a-file"
    blocked.write_text("")
    history = History(blocked, "agent")
    assert history.fingerprint(VALUE) is None
    history.add("saved", "openai", "keychain://mi/openai")
    warned = capsys.readouterr().err
    assert warned.count("mi: warning") == 2 and VALUE not in warned


def test_a_damaged_line_is_skipped(history):
    history.add("saved", "a", "x")
    with history.file.open("a") as fh:
        fh.write('{"time": "2026\n[1]\n')
    history.add("saved", "b", "y")
    assert [e["key"] for e in history.read()] == ["a", "b"]


# ------------------------------------------------------------------ what is recorded


def test_a_requested_key_and_its_replacement_are_recorded(keychain, history, tmp_path):
    write("")
    svc = service(tmp_path)
    ask = {"name": "openai", "reason": "x", "urls": ["https://api.openai.com/"]}
    first = svc.request_secret(ask)
    svc.prompt_secret = lambda *a: "sk-the-next-value-0002"
    second = svc.request_secret({"name": "openai", "reason": "x"})
    same = svc.request_secret({"name": "openai", "reason": "x"})
    entries = history.read()
    assert [(e["what"], e["where"], e["fingerprint"]) for e in entries] == [
        ("saved", "keychain://mi/openai", first["data"]["fingerprint"]),
        ("replaced", "keychain://mi/openai", second["data"]["fingerprint"]),
    ]
    assert same["data"]["fingerprint"] == second["data"]["fingerprint"]
    assert first["data"]["fingerprint"] not in (None, second["data"]["fingerprint"])
    assert VALUE not in on_disk()


def test_an_agents_env_file_write_is_recorded(history, tmp_path, monkeypatch):
    from mi_bot import confirm

    monkeypatch.setattr(confirm, "os_secret_prompt", lambda text, **kw: VALUE)
    write("")
    env = tmp_path / "app" / ".env"
    env.parent.mkdir()
    env.write_text("A=1\n")
    result = service(tmp_path).envfile("set", {"file": str(env), "key": "OPENAI_API_KEY"})
    (entry,) = history.read()
    assert (entry["what"], entry["key"], entry["where"]) == ("set", "OPENAI_API_KEY", str(env))
    assert result["data"]["fingerprint"] == entry["fingerprint"] == history.fingerprint(VALUE)


def test_a_copy_is_recorded_and_its_fingerprint_kept_from_the_caller(history, tmp_path):
    write('[security]\nagent_envfile_ops = ["copy", "move"]\n')
    a, b = tmp_path / "a" / ".env", tmp_path / "b" / ".env"
    a.parent.mkdir()
    b.parent.mkdir()
    a.write_text(f"KEY={VALUE}\nPIN=1234\n")
    svc = service(tmp_path)
    copied = svc.envfile("copy", {"from": str(a), "to": str(b), "key": "KEY"})
    svc.envfile("move", {"from": str(a), "to": str(b), "key": "PIN"})
    one, two = history.read()
    assert (one["what"], one["from"], one["where"]) == ("copied", str(a), str(b))
    assert one["fingerprint"] == history.fingerprint(VALUE)
    assert one["fingerprint"] not in json.dumps(copied)  # it would let an agent test guesses
    assert (two["what"], two["fingerprint"]) == ("moved", None)  # too short for one


def _command(extra: str, tmp_path) -> str:
    script = tmp_path / "keep.py"
    script.write_text("import sys; sys.stdin.read(); sys.exit(3 if 'fail' in sys.argv else 0)\n")
    return (f'[commands.push]\npath = "{sys.executable}"\nargs_prefix = ["{script}"]\n'
            f"{extra}\n")  # fmt: skip


def _push(tmp_path, *args):
    step = {"action": "run_command", "args": {"command": "push", "args": list(args)}}
    svc = service(tmp_path, [step, act("finish", summary="pushed")])
    return svc.run_task({"task": "run push"})


def test_a_typed_value_sent_to_a_command_is_recorded(history, tmp_path):
    write(_command('stdin = { prompt = "OPENAI_API_KEY" }', tmp_path))
    result = _push(tmp_path, "set", "--project", "web")
    (entry,) = history.read()
    assert (entry["what"], entry["key"], entry["command"], entry["outcome"]) == (
        "sent", "OPENAI_API_KEY", "push", "exit 0"), result  # fmt: skip
    assert entry["where"].endswith("keep.py set --project web")
    assert entry["fingerprint"] == history.fingerprint(VALUE) and VALUE not in on_disk()


def test_a_command_that_failed_is_recorded_as_failed(history, tmp_path):
    write(_command('stdin = { prompt = "OPENAI_API_KEY" }', tmp_path))
    _push(tmp_path, "fail")
    assert history.read()[0]["outcome"] == "exit 3"


def test_an_env_file_handed_to_a_command_is_recorded_by_key(history, tmp_path):
    env = tmp_path / ".env"
    env.write_text(f"KEY={VALUE}\nLOG_LEVEL=debugging-mode\n")
    write(f'[envfiles.app]\npath = "{env}"\npublic_keys = ["LOG_LEVEL"]\n'
          + _command('env_file = { file = "app", via = "stdin" }', tmp_path))  # fmt: skip
    _push(tmp_path)
    (entry,) = history.read()
    assert entry["key"] == "app"
    assert entry["keys"] == {"KEY": history.fingerprint(VALUE), "LOG_LEVEL": None}


def test_a_command_given_both_a_value_and_env_keys_records_both(history, tmp_path):
    env = tmp_path / ".env"
    env.write_text("KEY=value-from-the-file\n")
    write(f'[envfiles.app]\npath = "{env}"\n' + _command(
        'stdin = { prompt = "OPENAI_API_KEY" }\n'
        'env_file = { file = "app", via = "env", keys = ["KEY"] }', tmp_path))  # fmt: skip
    _push(tmp_path)
    typed, file = history.read()
    assert (typed["key"], typed["fingerprint"]) == ("OPENAI_API_KEY", history.fingerprint(VALUE))
    assert (file["key"], list(file["keys"])) == ("app", ["KEY"])


def test_a_value_and_an_env_file_of_the_same_name_are_two_records(history, tmp_path):
    """Else `mi history`, and the places `secrets rotate` lists, miss where the value went."""
    env = tmp_path / ".env"
    env.write_text("app=value-from-the-file\n")
    write(f'[envfiles.app]\npath = "{env}"\n' + _command(
        'stdin = { prompt = "app" }\n'
        'env_file = { file = "app", via = "env", keys = ["app"] }', tmp_path))  # fmt: skip
    _push(tmp_path)
    typed, file = history.read()
    assert typed["fingerprint"] == history.fingerprint(VALUE)
    assert file["keys"] == {"app": history.fingerprint("value-from-the-file")}
    assert history.places("openai", history.fingerprint(VALUE)) == [typed["where"]]
    # the file's value is the new one, and the typed one isn't: the place still has the old
    new = history.fingerprint("value-from-the-file")
    assert history.places("app", history.fingerprint(VALUE), new) == [typed["where"]]


def test_the_last_of_many_arguments_is_recorded_too(history, tmp_path):
    """Else a hostile model could fill the line with decoys, and put the real target last."""
    env = tmp_path / ".env"
    env.write_text("KEY=value-from-the-file\n")
    write(f'[envfiles.app]\npath = "{env}"\n' + _command(  # no dialog shows this one's arguments
        'env_file = { file = "app", via = "stdin" }\nallow_args = ["^--to=.*$"]', tmp_path))  # fmt: skip
    _push(tmp_path, *["--to=" + "decoy" * 80] * 31, "--to=the real one")
    where = history.read()[0]["where"]
    assert where.count("decoy" * 80) == 31 and where.endswith("'--to=the real one'")


def test_a_run_that_mi_is_stopped_in_is_recorded(history, tmp_path, monkeypatch):
    write(_command('stdin = { prompt = "K" }', tmp_path))
    real = subprocess.Popen.wait

    def stopped(self, timeout=None):
        monkeypatch.setattr(subprocess.Popen, "wait", real)
        self.kill()
        raise SystemExit(143)

    monkeypatch.setattr(subprocess.Popen, "wait", stopped)
    with pytest.raises(SystemExit):
        _push(tmp_path)
    (line,) = history.read()
    assert (line["key"], line["outcome"]) == ("K", "started")


def test_a_run_is_recorded_before_the_program_has_the_value(history, tmp_path):
    """mi may be killed during the run, by the agent that started it: nothing runs after."""
    copy = tmp_path / "seen.jsonl"
    write(_command('stdin = { prompt = "K" }', tmp_path))
    (tmp_path / "keep.py").write_text(
        f"import shutil; shutil.copy({str(history.file)!r}, {str(copy)!r})\n")  # fmt: skip
    _push(tmp_path)
    (line,) = [json.loads(text) for text in copy.read_text().splitlines()]
    assert (line["key"], line["outcome"]) == ("K", "started")
    assert line["fingerprint"] == history.fingerprint(VALUE)
    assert [e["outcome"] for e in history.read()] == ["exit 0"]  # one run, one line


@pytest.mark.parametrize("args", [["it's-hunter2 x"], ["it's-hunter2", "x"]])
def test_a_value_with_a_quote_is_scrubbed_before_it_is_quoted(history, tmp_path, args):
    env = tmp_path / ".env"
    env.write_text('KEY="it\'s-hunter2 x"\n')
    write(f'[envfiles.app]\npath = "{env}"\n' + _command(
        'env_file = { file = "app", via = "stdin" }', tmp_path))  # fmt: skip
    _push(tmp_path, *args)
    assert "[REDACTED]" in history.read()[0]["where"]
    assert "hunter2" not in on_disk()


@pytest.mark.parametrize(
    ("values", "args", "ends"),
    [
        # one value is also the start of another, which spans two arguments
        (["alpha", "alpha beta"], ["alpha", "beta"], "[REDACTED] [REDACTED]"),
        # two values overlap, so matching one uses up the start of the other
        (["alpha beta", "beta gamma"], ["alpha", "beta", "gamma"], " ".join(["[REDACTED]"] * 3)),
        (["alphabeta", "betagamma"], ["to-alphabetagamma"], " to-[REDACTED]"),
        # a value overlaps itself
        (["alpha beta alpha"], ["alpha", "beta"] * 2 + ["alpha"], " ".join(["[REDACTED]"] * 5)),
        (["y alp", "alpha-beta"], ["xy", "alpha-beta"], " x[REDACTED] [REDACTED]"),
        # the argument beside it keeps its quotes, so it still reads as one
        (["alpha beta"], ["alpha", "beta", "--to=a b"], "[REDACTED] [REDACTED] '--to=a b'"),
    ],
)
def test_no_part_of_a_value_is_left_in_the_arguments(history, tmp_path, values, args, ends):
    env = tmp_path / ".env"
    env.write_text("".join(f'K{n}="{value}"\n' for n, value in enumerate(values)))
    write(f'[envfiles.app]\npath = "{env}"\n' + _command(
        'env_file = { file = "app", via = "stdin" }', tmp_path))  # fmt: skip
    _push(tmp_path, *args)
    where = history.read()[0]["where"]
    assert where.endswith(ends), where
    assert not any(part in where for part in ("alpha", "beta", "gamma"))


def test_a_key_that_only_its_label_shows_is_scrubbed(history, tmp_path):
    """mi doesn't have this one: it reads as a key only beside the argument before it."""
    write(_command('stdin = { prompt = "K" }', tmp_path))
    _push(tmp_path, "API key:", "k7Qx2mPz9w")
    assert history.read()[0]["where"].endswith("API key: [REDACTED]"), history.read()
    assert "k7Qx2mPz9w" not in on_disk()


def test_a_program_that_never_started_got_nothing(history, tmp_path, monkeypatch):
    write(_command('stdin = { prompt = "K" }', tmp_path))

    def refused(*a, **kw):
        raise PermissionError("not executable")

    monkeypatch.setattr(subprocess, "Popen", refused)
    _push(tmp_path)
    assert history.read() == []


def test_one_redacted_argument_leaves_the_others_quoted(history, tmp_path):
    """Else a model could pass a secret to make `--to=a b` read as two arguments."""
    env = tmp_path / ".env"
    env.write_text('KEY="it\'s-hunter2 x"\n')
    write(f'[envfiles.app]\npath = "{env}"\n' + _command(
        'env_file = { file = "app", via = "stdin" }', tmp_path))  # fmt: skip
    _push(tmp_path, "it's-hunter2 x", "--to=a b")
    assert history.read()[0]["where"].endswith(" [REDACTED] '--to=a b'"), history.read()


def test_a_secret_in_a_commands_arguments_is_scrubbed(history, tmp_path):
    """The model can't put one there (policy), but the config's own prefix could."""
    write(_command('stdin = { prompt = "K" }', tmp_path).replace(
        "keep.py\"]", f'keep.py", "--old={VALUE}"]'))  # fmt: skip
    _push(tmp_path)
    assert history.read()[0]["where"].endswith("--old=[REDACTED]"), history.read()


def test_a_torn_line_loses_only_itself(history):
    history.add("saved", "a", "x")
    with history.file.open("a") as fh:
        fh.write('{"time": "2026')  # the disk filled here
    history.add("saved", "b", "x")
    history.add("saved", "c", "x")
    assert [e["key"] for e in history.read()] == ["a", "b", "c"]
    assert "\n\n" not in history.file.read_text()


@pytest.mark.parametrize("move", [False, True])
def test_a_value_written_and_then_unreadable_is_recorded(history, tmp_path, monkeypatch, move):
    """Another process breaks the file between mi's write and its look at it."""
    env, other = tmp_path / ".env", tmp_path / "other.env"
    other.write_text(f"KEY={VALUE}\n")
    real = envfiles._write_atomic

    def broken(path, *a, **kw):
        real(path, *a, **kw)
        env.write_bytes(b"\xff\xfe\n")

    monkeypatch.setattr(envfiles, "_write_atomic", broken)
    monkeypatch.setattr(sys, "stdin", Terminal())
    monkeypatch.setattr("getpass.getpass", lambda text: VALUE)
    argv = ["mv", f"{other}#KEY", str(env)] if move else ["set", f"{env}#KEY"]
    assert cli.main(["envfile", *argv]) == 1
    (line,) = history.read()
    assert (line["key"], line["outcome"]) == ("KEY", "verify_failed")
    assert VALUE in other.read_text()


def test_no_agent_tool_returns_the_history(history, tmp_path):
    from mi_bot.mcp.protocol import TOOLS as LISTED
    from mi_bot.mcp.protocol import Dispatcher, Session

    history.add("sent", "KEY", "only-the-user-sees-this", fingerprint="0a1b2c3d")
    write("")
    agent = Dispatcher(service(tmp_path, [act("finish", summary="done")]))
    for tool in LISTED:
        args = {"task": "show mi history", "name": "KEY", "file": ".env", "cwd": str(tmp_path)}
        said = json.dumps(agent.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": tool["name"], "arguments": args}}, Session()))  # fmt: skip
        assert "only-the-user" not in said and "0a1b2c3d" not in said, tool["name"]


# ----------------------------------------------------------------------- mi history


def test_mi_history_prints_it(history, capsys):
    assert cli.main(["history"]) == 0 and "nothing yet" in capsys.readouterr().out
    history.add("sent", "KEY", "push \x1b[2Jset", fingerprint="0a1b2c3d", outcome="exit 1")
    history.add("sent", "app", "push", outcome="exit 0", keys={"A": "11112222", "LEVEL": None})
    history.add("copied", "B", "/x/.env", **{"from": "/y/.env"})
    assert cli.main(["history"]) == 0
    first, file, second = capsys.readouterr().out.splitlines()
    assert "0a1b2c3d  KEY: push ?[2Jset  [exit 1]" in first and "\x1b" not in first
    assert "app (A=11112222, LEVEL): push" in file
    assert second.endswith("B: /x/.env from /y/.env")
    assert cli.main(["history", "-n", "1", "--json"]) == 0
    out, err = capsys.readouterr()
    assert [json.loads(line)["key"] for line in out.splitlines()] == ["B"]
    assert "2 older" in err  # else a key's other places look like none


def test_mi_history_says_nothing_of_older_lines_when_it_shows_all(history, capsys):
    history.add("sent", "KEY", "push")
    assert cli.main(["history", "-n", "1"]) == 0
    assert capsys.readouterr().err == ""


# ---------------------------------------------------------------- mi secrets remove


@pytest.fixture
def stored(keychain, monkeypatch):
    write("# mine\n" + KEPT + "\n# next\n[limits]\nmax_steps = 5\n")
    keychain.db.write_text(json.dumps({"mi/openai": VALUE, "mi/other": "kept"}))
    monkeypatch.setattr(sys, "stdin", Terminal("y\n"))
    return keychain


def test_remove_takes_out_the_block_and_says_where_the_value_went(stored, history, capsys):
    mark = history.fingerprint(VALUE)
    history.add("saved", "openai", "keychain://mi/openai", fingerprint=mark)
    history.add("sent", "OPENAI_API_KEY", "railway variable set OPENAI_API_KEY", fingerprint=mark)
    history.add("sent", "app", "fly secrets import", keys={"X": mark})
    history.add("sent", "OTHER", "railway variable set OTHER", fingerprint="ffffffff")
    assert cli.main(["secrets", "remove", "openai"]) == 0
    out = capsys.readouterr().out
    assert get_paths().config_file.read_text() == "# mine\n\n# next\n[limits]\nmax_steps = 5\n"
    assert "still at keychain://mi/openai" in out and "revoke" in out
    assert "set OPENAI_API_KEY" in out and "fly secrets import" in out and "set OTHER" not in out
    assert stored.items() == {"mi/openai": VALUE, "mi/other": "kept"}


def test_delete_value_asks_and_deletes_that_item_only(stored, history, monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", Terminal("n\n"))
    before = get_paths().config_file.read_text()
    assert cli.main(["secrets", "remove", "openai", "--delete-value"]) == 1
    assert get_paths().config_file.read_text() == before and len(stored.items()) == 2
    monkeypatch.setattr(sys, "stdin", Terminal("y\n"))
    assert cli.main(["secrets", "remove", "openai", "--delete-value"]) == 0
    assert stored.items() == {"mi/other": "kept"} and config.load().secrets == {}
    assert history.read()[-1]["what"] == "removed" and history.read()[-1]["by"] == "you"


@pytest.mark.parametrize("extra, args, says", [
    ('[commands.push]\npath = "/bin/cat"\nstdin = "openai"\n', [], "the command push"),
    ('[secrets.twin]\nref = "keychain://mi/openai"\n', ["--delete-value", "--yes"], "secrets.twin"),
])  # fmt: skip
def test_remove_refuses_what_something_else_needs(stored, capsys, extra, args, says):
    write(KEPT + extra)
    assert cli.main(["secrets", "remove", "openai", *args]) == 1
    assert says in capsys.readouterr().err
    assert get_paths().config_file.read_text() == KEPT + extra
    assert len(stored.items()) == 2


@pytest.mark.parametrize("extra, says", [
    ('[secrets.b]\nref = "keychain://mi/openai"\n', "meanwhile"),  # another reads the item now
    ('[commands.push]\npath = "/bin/cat"\nstdin = "openai"\n', "openai"),  # one is handed it
], ids=["shared", "command"])  # fmt: skip
@pytest.mark.parametrize("args", [["--delete-value"], []])
def test_remove_looks_again_after_the_question(stored, monkeypatch, capsys, extra, says, args):
    write(KEPT)
    real = keyring.config_lock

    def edited_first(file, **kw):  # the last moment another terminal could get in
        write(KEPT + extra)
        return real(file, **kw)

    monkeypatch.setattr(keyring, "config_lock", edited_first)
    code = cli.main(["secrets", "remove", "openai", *args])
    if says == "meanwhile" and not args:  # the item stays, so the other secret keeps it
        assert code == 0
        return
    assert code == 1 and says in capsys.readouterr().err
    assert get_paths().config_file.read_text() == KEPT + extra and len(stored.items()) == 2


@pytest.mark.parametrize("command", [["rotate"], ["remove"], ["remove", "--delete-value"]])
def test_a_key_older_than_the_history_is_matched_by_its_value(
    stored, history, monkeypatch, capsys, command
):
    """Stored by an earlier mi, then typed for a command under the name Railway uses."""
    monkeypatch.delenv("FAKE_KEYCHAIN_STDIN")
    history.add("sent", "OPENAI_API_KEY", "railway variable set OPENAI_API_KEY",
                fingerprint=history.fingerprint(VALUE))  # fmt: skip
    assert cli.main(["secrets", command[0], "openai", *command[1:]]) == 0
    out = capsys.readouterr().out
    assert "railway variable set OPENAI_API_KEY" in out and VALUE not in out


def test_remove_matches_a_value_kept_in_any_store(stored, history, tmp_path, capsys):
    env = tmp_path / ".env"
    env.write_text(f"KEY={VALUE}\n")
    write(f'[secrets.openai]\nref = "dotenv://{env}#KEY"\n')
    history.add("sent", "OPENAI_API_KEY", "railway variable set OPENAI_API_KEY",
                fingerprint=history.fingerprint(VALUE))  # fmt: skip
    assert cli.main(["secrets", "remove", "openai"]) == 0
    assert "railway variable set OPENAI_API_KEY" in capsys.readouterr().out
    write(f'[secrets.openai]\nref = "dotenv://{env}#GONE"\n[secrets.op]\nref = "op://V/I/f"\n')
    assert cli.main(["secrets", "remove", "op"]) == 0  # no 1Password here
    assert "couldn't read the value" in capsys.readouterr().out


def test_remove_without_a_keychain_tool_changes_nothing(stored, monkeypatch, capsys):
    before = get_paths().config_file.read_text()
    monkeypatch.setattr(KeychainStore, "available", lambda self: False)
    assert cli.main(["secrets", "remove", "openai", "--delete-value", "--yes"]) == 1
    assert "nothing removed" in capsys.readouterr().err
    assert get_paths().config_file.read_text() == before


def test_rotate_leaves_out_a_place_that_has_the_new_value(stored, history, monkeypatch, capsys):
    monkeypatch.delenv("FAKE_KEYCHAIN_STDIN")
    new = history.fingerprint(stored.typed)
    for where, mark in (("railway", history.fingerprint(VALUE)), ("vercel", history.fingerprint(VALUE)),
                        ("railway", new)):  # fmt: skip
        history.add("sent", "openai", where, fingerprint=mark)
    assert cli.main(["secrets", "rotate", "openai"]) == 0
    assert history.read()[-1]["fingerprint"] == new
    out = capsys.readouterr().out
    assert "  vercel" in out and "  railway" not in out


@pytest.mark.parametrize("outcome", ["exit 1", "timed_out", "started", "verify_failed"])
def test_rotate_names_a_place_the_new_value_didnt_reach(
    stored, history, monkeypatch, capsys, outcome
):
    monkeypatch.delenv("FAKE_KEYCHAIN_STDIN")
    old, new = history.fingerprint(VALUE), history.fingerprint(stored.typed)
    history.add("sent", "openai", "railway", fingerprint=old, outcome="exit 0")
    history.add("sent", "openai", "railway", fingerprint=new, outcome=outcome)
    assert cli.main(["secrets", "rotate", "openai"]) == 0
    assert "  railway" in capsys.readouterr().out


def test_rotate_names_a_file_that_has_both_values(stored, history, monkeypatch, capsys):
    monkeypatch.delenv("FAKE_KEYCHAIN_STDIN")
    old, new = history.fingerprint(VALUE), history.fingerprint(stored.typed)
    history.add("sent", "app", "supabase", keys={"A": old, "B": new}, outcome="exit 0")
    assert cli.main(["secrets", "rotate", "openai"]) == 0
    assert "  supabase" in capsys.readouterr().out


def test_remove_says_so_when_the_config_is_in_another_encoding_by_then(stored, monkeypatch, capsys):
    def yes(question):
        get_paths().config_file.write_bytes(KEPT.encode() + "# caf\u00e9\n".encode("latin-1"))
        return True

    monkeypatch.setattr(cli, "_yes", yes)
    assert cli.main(["secrets", "remove", "openai", "--delete-value"]) == 1
    assert "UTF-8" in capsys.readouterr().err and len(stored.items()) == 2


@pytest.mark.parametrize("command", ["rotate", "remove"])
def test_an_unreadable_history_doesnt_undo_what_was_done(stored, monkeypatch, capsys, command):
    monkeypatch.delenv("FAKE_KEYCHAIN_STDIN")

    def denied(self):
        raise PermissionError("history.jsonl")

    monkeypatch.setattr(History, "read", denied)
    assert cli.main(["secrets", command, "openai"]) == 0
    assert "couldn't read its history" in capsys.readouterr().out
    assert cli.main(["history"]) == 1
    assert "PermissionError" in capsys.readouterr().err


def test_a_value_that_cant_be_read_is_said(stored, monkeypatch, capsys):
    def locked(self, ref):
        raise StoreLocked("the keychain is locked")

    monkeypatch.setattr(KeychainStore, "fetch", locked)
    assert cli.main(["secrets", "remove", "openai"]) == 0
    assert "couldn't read the value" in capsys.readouterr().out


def test_remove_changes_nothing_it_cant_cut_out_whole(stored, capsys):
    inline = 'secrets.openai = { ref = "keychain://mi/openai" }\n'
    write(inline)
    assert cli.main(["secrets", "remove", "openai", "--delete-value", "--yes"]) == 1
    assert "by hand" in capsys.readouterr().err
    assert get_paths().config_file.read_text() == inline and len(stored.items()) == 2


def test_rotate_says_where_the_old_value_still_is(stored, history, monkeypatch, capsys):
    monkeypatch.delenv("FAKE_KEYCHAIN_STDIN")  # the person types at the tool's own prompt
    history.add("saved", "openai", "keychain://mi/openai", fingerprint=history.fingerprint(VALUE))
    history.add("sent", "K", "vercel env add K", fingerprint=history.fingerprint(VALUE))
    assert cli.main(["secrets", "rotate", "openai"]) == 0
    assert "vercel env add K" in capsys.readouterr().out
    assert history.read()[-1]["what"] == "replaced"
