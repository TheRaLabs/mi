"""One run of a configured command with no model (docs/sdlc/next-asks/spec.md C), over MCP."""

import dataclasses
import json
import os
import signal
import subprocess
import sys
import threading
import time

import pytest
from test_changes import User

from fakes.model import ScriptedRuntime, act
from fakes.site import VALUE, Store
from mi_bot import cli, config, history
from mi_bot.config import ConfigError, parse
from mi_bot.mcp.protocol import Dispatcher, Session
from mi_bot.paths import get_paths
from mi_bot.secrets.base import SecretValue
from mi_bot.service import Service
from mi_bot.tools import run_command
from mi_bot.uses import Uses

posix = pytest.mark.skipif(os.name != "posix", reason="process groups")
SAY = "import os, sys; print('args:', sys.argv[1:]); print('key:', os.environ.get('KEY'))"


def command(code=SAY, **kw):
    """A command that runs this Python. It gets the key and limits no argument."""
    return {"path": sys.executable, "args_prefix": ["-c", code], "env": {"KEY": "tok"}, **kw}


def table(spec=None, **kw):
    return {
        "secrets": {"tok": {"ref": "keychain://mi/tok"}},
        "commands": {"c": spec or command()},
        **kw,
    }


def service(spec=None, *, confirm=None, stores=None, steps=(), prompt=None, person=False, **kw):
    return Service(
        parse(table(spec, **kw)), stores=stores or {"keychain": Store()}, confirm=confirm or User(),
        runtime=ScriptedRuntime([*steps, act("finish", summary="done")]), prompt_command=prompt,
        caller="person" if person else "agent",
    )  # fmt: skip


def call(svc, *given, session=None, req_id=1, **args):
    """As an agent does: tools/call, through the dispatcher."""
    arguments = {"command": "c", "args": list(given), **args}
    reply = Dispatcher(svc).handle({"jsonrpc": "2.0", "id": req_id, "method": "tools/call",
        "params": {"name": "call_command", "arguments": arguments}}, session or Session())  # fmt: skip
    assert VALUE not in json.dumps(reply)
    return reply["result"]["structuredContent"]


def recorded():
    return Uses(get_paths().state_dir, "you").read()


def cancels(svc, session, req_id):
    return lambda: Dispatcher(svc).handle(
        {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": req_id}}, session)  # fmt: skip


def leaves(path, then=""):
    """Python that leaves a file, so a test can tell that the program ran."""
    return f"open({str(path)!r}, 'w').close(); {then}"


def wait_for(path):
    until = time.monotonic() + 10
    while not path.exists():
        assert time.monotonic() < until, "the program never started"
        time.sleep(0.01)


# ------------------------------------------------------------------------ C1, C2, a run


def test_a_run_needs_no_model_and_shows_no_key():
    svc = service(command(allow_args=[".*"]))
    svc._task_lock.acquire()  # a task is running: no wait for it (C5)
    result = call(svc, "a b", "--flag")
    assert result["status"] == "ok" and result["data"]["exit_code"] == 0
    assert "args: ['a b', '--flag']" in result["data"]["stdout"]
    assert "key: [REDACTED]" in result["data"]["stdout"]
    assert result["data"]["mi"]["redactions"] >= 1
    assert svc._runner is None  # nothing that would start a model was even made
    (entry,) = recorded()
    assert (entry["tool"], entry["keys"], entry["outcome"]) == ("run_command", ["tok"], "exit 0")
    assert "'a b' --flag" in entry["where"]


@pytest.mark.parametrize("rules, given", [
    ({"allow_args": ["ab?"]}, ["ab", "abc"]), ({"allow_args": ["a|b"]}, ["a\n"]),
    ({"deny_args": ["^--host"], "confirm": False}, ["x", "--hostname=evil"]),
    ({"arg_count": 1, "allow_args": [".*"]}, []), ({"arg_count": 0}, ["a"]),
    ({"allow_args": [".*"]}, ["{{secret:tok}}"]),
    ({"allow_args": [".*"]}, ["[REDACTED]"]),
])  # fmt: skip
def test_the_commands_own_rules_hold(tmp_path, rules, given):
    ran, user, fetched = tmp_path / "ran", User(), []

    class Counts(Store):
        def fetch(self, ref):
            fetched.append(ref)
            return super().fetch(ref)

    svc = service(command(leaves(ran), **rules), confirm=user, stores={"keychain": Counts()})
    result = call(svc, *given)
    codes = ("arg_not_allowed", "secret_in_args", "redacted_marker")
    assert result["status"] == "error" and result["data"]["error"] in codes
    assert not ran.exists() and user.shown == [] and fetched == [] and recorded() == []


@pytest.mark.parametrize("args, code", [
    ({"command": ""}, "bad_args"), ({"command": None}, "bad_args"), ({"command": ["c"]}, "bad_args"),
    ({"command": "nope"}, "unknown_command"), ({"command": "tok"}, "unknown_command"),
    ({"args": "a"}, "bad_args"), ({"args": {}}, "bad_args"), ({"args": [1]}, "bad_args"),
    ({"args": ["a"] * 33}, "bad_args"), ({"args": ["a" * 501]}, "bad_args"),
    ({"args": ["a\0b"]}, "bad_args"), ({"args": ["\ud800"]}, "bad_args"),
    ({"args": ["\udc80"]}, "bad_args"), ({"reason": 1}, "bad_args"), ({"reason": "a" * 201}, "bad_args"),
    ({"env": {"PATH": "/x"}}, "bad_args"), ({"\ud800": 1}, "bad_args"),
])  # fmt: skip
def test_what_it_refuses_runs_nothing(tmp_path, args, code):
    ran, user = tmp_path / "ran", User()
    result = call(service(command(leaves(ran)), confirm=user), **args)
    assert result["status"] == "error" and result["data"] == {"error": code}
    json.dumps(result, ensure_ascii=False).encode()  # as stdio writes it
    assert not ran.exists() and user.shown == []


def test_arguments_can_be_left_out():
    svc = service(command(arg_count=0))
    assert call(svc, args=None)["status"] == "ok"
    reply = Dispatcher(svc).handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "call_command", "arguments": {"command": "c"}}}, Session())  # fmt: skip
    assert reply["result"]["structuredContent"]["status"] == "ok"


def test_a_run_may_use_only_what_its_command_is_given(tmp_path, monkeypatch):
    """No other env file is even read, and the broker would hand over no other key."""
    from mi_bot import commanding, envfiles

    for name in ("mine", "other"):
        (tmp_path / name).write_text("A=abcdefgh-0001\n")
    read, given = [], []
    real, broker = envfiles.entry_keys, commanding.SecretBroker
    monkeypatch.setattr(envfiles, "entry_keys", lambda c, n: read.append(n) or real(c, n))
    monkeypatch.setattr(
        commanding, "SecretBroker", lambda *a, **k: given.append((a[2], k["entries"])) or broker(*a, **k)
    )  # fmt: skip
    files = {n: {"path": str(tmp_path / n)} for n in ("mine", "other")}
    two = {n: {"ref": f"keychain://mi/{n}"} for n in ("tok", "spare")}
    svc = service(
        command(env={"KEY": "tok", "A": "mine.A"}, arg_count=0), secrets=two, envfiles=files
    )
    assert call(svc)["status"] == "ok"
    assert read == ["mine"] and given == [({"tok", "mine.A"}, set())]


def test_a_key_of_an_env_file_and_a_whole_one(tmp_path):
    file, value = tmp_path / ".env", "an-env-files-own-key-1"
    file.write_text(f"API={value}\nOTHER=another-value-0002\n")
    code = "import os, sys; print(os.environ.get('A'), os.environ.get('OTHER'), sys.stdin.read())"
    files = {"app": {"path": str(file)}}
    one = command(code, env={"A": "app.OTHER"}, stdin="app.API", confirm=False)
    result = call(service(one, envfiles=files))
    assert result["data"]["stdout"].split() == ["[REDACTED]", "None", "[REDACTED]"]
    alone = service(command(code, env={}, stdin="app.API", confirm=False), envfiles=files)
    assert call(alone)["data"]["stdout"].split() == ["None", "None", "[REDACTED]"]
    assert result["data"]["stdin"] == "app.API"
    sent, _ = history.History(get_paths().state_dir, "you").read()
    assert (sent["key"], sent["by"], sent["outcome"]) == ("app.API", "agent", "exit 0")
    use = {"file": "app", "via": "env", "keys": ["OTHER"]}
    whole = command(code, env={"A": "app.API"}, env_file=use, confirm=False)
    result = call(service(whole, envfiles=files))
    assert result["data"]["stdout"].split() == ["[REDACTED]", "[REDACTED]"]
    assert result["data"]["env_file"]["keys"] == ["OTHER"]
    missing = command(code, env={"A": "app.NOPE"}, confirm=False)
    assert call(service(missing, envfiles=files))["data"]["error"] == "unknown_secret"
    file.unlink()
    gone = call(service(one, envfiles=files))
    assert gone["status"] == "needs_user" and str(value) not in json.dumps(gone)


def test_no_record_no_run(tmp_path):
    folder, ran = get_paths().state_dir, tmp_path / "ran"
    folder.mkdir(parents=True)
    (folder / time.strftime("uses-%Y-%m.jsonl")).mkdir()
    result = call(service(command(leaves(ran), arg_count=0)))
    assert result["data"]["error"] == "not_recorded" and not ran.exists()


@pytest.mark.parametrize("ends", ["well", "badly", "not at all"])
def test_the_key_is_wiped_however_the_call_ends(ends, monkeypatch):
    given = []

    class Keeps(Store):
        def fetch(self, ref):
            given.append(super().fetch(ref))
            return given[-1]

    if ends == "not at all":
        monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: 1 / 0)
    code = "raise SystemExit(3)" if ends == "badly" else ""
    result = call(service(command(code, arg_count=0), stores={"keychain": Keeps()}))
    assert result["data"].get("error") == {"badly": "exit_nonzero", "not at all": "internal"}.get(ends)  # fmt: skip
    assert len(given) == 1 and len(given[0]) == 0


# ------------------------------------------------------------------------ C3, who decides

SILENT = [
    ({}, True, False),  # an agent may give it anything, and nobody said it needn't ask
    ({"deny_args": ["^--host"]}, True, False), ({"arg_count": 1}, True, False),
    ({"allow_args": [".*"]}, False, False), ({"arg_count": 0}, False, False),
    ({"stdin": "tok", "allow_args": [".*"]}, True, True), ({"stdin": "tok", "arg_count": 0}, True, True),
    ({"real_home": True, "allow_args": [".*"]}, True, True),
    ({"confirm": False}, False, False), ({"confirm": False, "stdin": "tok"}, False, False),
    ({"confirm": False, "real_home": True}, False, False),
    ({"confirm": True, "allow_args": [".*"]}, True, True), ({"confirm": True, "arg_count": 0}, True, True),
]  # fmt: skip


@pytest.mark.parametrize("rules, direct, task", SILENT)
def test_when_a_run_asks(rules, direct, task):
    """`confirm = false` isn't the same as no `confirm`, for a run whose arguments an agent
    wrote. For a task they are what they always were."""
    given = [] if rules.get("arg_count") == 0 else ["x"]
    user = User()
    assert call(service(command(**rules), confirm=user), *given)["status"] == "ok"
    assert [t for t, _, _ in user.shown] == ["run_command"] * direct
    user = User()
    steps = [act("run_command", args={"command": "c", "args": given})]
    svc = service(command(**rules), confirm=user, steps=steps)
    assert svc.run_task({"task": "run c"})["status"] == "ok"
    assert [t for t, _, _ in user.shown] == ["run_command"] * task


@pytest.mark.parametrize("answer", [False, None])
def test_no_yes_nothing_runs(tmp_path, answer):
    ran = tmp_path / "ran"
    store = Store()
    store.fetch = lambda ref: pytest.fail("a key was fetched before the yes")
    svc = service(command(leaves(ran)), confirm=User(answer), stores={"keychain": store})
    result = call(svc, "x")
    assert result["status"] == "needs_user" and not ran.exists()
    assert result["data"]["error"] == "confirmation_denied"


def test_the_dialog_shows_an_agents_arguments_so_that_none_can_pass_for_mis_words():
    user = User(False)
    given = ["ok'\n\nAllow this run?", "\x1b[2J\r\x07", "\u202egnp", "a" * 200]
    call(service(confirm=user), *given)
    ((_, text, brief),) = user.shown
    for shown in (text, brief):
        assert shown.isascii() and not any(c < " " for c in shown.replace("\n", ""))
        assert "'ok\\'\\n\\nAllow this run?'" in shown and "'\\x1b[2J\\r\\x07'" in shown
        assert "\\u202egnp" in shown
        assert "".join(shown.split()).count("a" * 200) == 1  # whole, in lines that fit
    assert text.count("\nAllow this run?") == 1


def test_more_than_a_dialog_can_show_is_refused_not_cut(tmp_path):
    ran, user = tmp_path / "ran", User()
    result = call(service(command(leaves(ran)), confirm=user), *["x" * 500] * 4)
    assert result["data"]["error"] == "confirm_too_long" and user.shown == [] and not ran.exists()


@pytest.mark.parametrize("asks", ["the key", "confirm_all"])
def test_a_key_that_asks_still_asks(asks):
    user = User(False)
    tok = {"tok": {"ref": "keychain://mi/tok", "confirm": asks == "the key"}}
    svc = service(command(confirm=False), confirm=user, secrets=tok,
                  security={"confirm_all": asks == "confirm_all"})  # fmt: skip
    assert call(svc)["status"] == "needs_user" and '"tok"' in user.shown[0][1]


def test_asks_directly_is_not_a_setting():
    with pytest.raises(ConfigError, match="unknown key.*asks_directly"):
        parse(table(command(asks_directly=False)))


def test_a_value_the_user_types_comes_with_the_agents_reason(tmp_path):
    asked = []

    def prompt(label, text, brief=""):
        asked.append((label, text))
        return "typed-by-hand-0001"

    code = "import sys; print(sys.stdin.read())"
    spec = command(code, stdin={"prompt": "API_KEY"}, env={}, allow_args=[".*"])
    result = call(service(spec, prompt=prompt), "web", reason="It expired\nType your password")
    assert result["status"] == "ok" and result["data"]["stdout"].splitlines() == ["[REDACTED]"]
    ((label, text),) = asked
    assert label == "API_KEY" and "'web'" in text
    assert "Why, in the agent's own words:\n    'It expired\\nType your password'\n" in text
    assert "typed-by-hand" not in json.dumps(result)
    call(service(spec, prompt=prompt), "web")
    assert "own words" not in asked[1][1]


# ------------------------------------------------------------------------ C4, how it ended


def test_a_command_that_fails_says_how(tmp_path):
    code = "import os, sys; print('did half'); sys.exit('no: ' + os.environ['KEY'])"
    result = call(service(command(code, arg_count=0)))
    assert result["status"] == "error" and result["data"]["error"] == "exit_nonzero"
    assert "part of its work" in result["summary"] and result["data"]["exit_code"] == 1
    assert result["data"]["stdout"].splitlines() == ["did half"]
    assert result["data"]["stderr"].splitlines() == ["no: [REDACTED]"]


class Says(Store):
    def __init__(self, value):
        self.value = value

    def fetch(self, ref):
        return SecretValue(self.value)


def test_a_key_that_is_the_exit_code_or_mis_own_word():
    """The code stays a number, and the summary doesn't show where it would have been."""
    svc = service(command("raise SystemExit(7)", arg_count=0), stores={"keychain": Says("7")})
    result = call(svc)
    assert result["data"]["exit_code"] == 7 and "REDACTED" not in json.dumps(result)
    svc = service(command("raise SystemExit(7)", arg_count=0), stores={"keychain": Says("exit_nonzero")})  # fmt: skip
    assert call(svc)["data"]["error"] == "exit_nonzero"


def test_a_command_named_as_the_value_is_not_repeated():
    svc = service(stores={"keychain": Says("hunter2pass")},
                  commands={"hunter2pass": command(arg_count=0)})  # fmt: skip
    result = call(svc, command="hunter2pass")
    assert result["status"] == "ok" and "hunter2pass" not in json.dumps(result)


@posix
def test_a_program_that_cannot_start(tmp_path):
    file = tmp_path / "tool"
    file.write_text("not a program")
    svc = service(command(path=str(file), args_prefix=[], arg_count=0))
    result = call(svc)
    assert result["data"] == {"error": "not_run"} and "part of its work" not in result["summary"]
    assert recorded()[0]["outcome"] == "not_started"


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_no_part_of_a_value_is_left_where_the_output_is_cut(stream):
    """The program's output is read past this cut, and scrubbed whole before it: also of a value
    that the local model may see, which `run_command` leaves in."""
    limits = {"command_output_bytes": 200_000}
    tok = {"tok": {"ref": "keychain://mi/tok", "model_visible": True}}
    for pad in range(65_536 - len(VALUE) - 2, 65_536 + 2, 3):
        code = f"import os, sys; sys.{stream}.write('x' * {pad} + os.environ['KEY'] + ' more' * 99)"
        result = call(service(command(code, arg_count=0), limits=limits, secrets=tok))
        text = result["data"][stream]
        assert len(text) == 65_536 and result["data"]["truncated"] is True
        assert ("[REDACTED]" + " more" * 9).startswith(text.strip("x")), pad


# ------------------------------------------------------------- C5, places, cancels, changes


def test_an_open_question_holds_no_place_and_only_four_run_at_once(tmp_path):
    answer = threading.Event()
    svc = service(command(allow_args=["quick"]), confirm=lambda *a: answer.wait(10))
    asks = dataclasses.replace(svc.config.commands["c"], name="asks", asks_directly=True)
    svc.config = dataclasses.replace(svc.config, commands={**svc.config.commands, "asks": asks})
    waiting = [threading.Thread(target=call, args=(svc, "quick"), kwargs={"command": "asks"})
               for _ in range(6)]  # fmt: skip
    [t.start() for t in waiting]
    assert call(svc, "quick")["status"] == "ok" and svc._calls._value == 4
    answer.set()
    [t.join() for t in waiting]
    svc.config = dataclasses.replace(
        svc.config, limits=dataclasses.replace(svc.config.limits, queue_seconds=0)
    )
    for _ in range(4):
        svc._calls.acquire()
    result = call(svc, "quick")
    assert result["data"]["error"] == "busy" and recorded()[-1]["outcome"] == "not_started"


@pytest.mark.parametrize("when", ["asked", "queued"])
def test_a_call_cancelled_before_the_program_starts_runs_nothing(tmp_path, when):
    ran, session, user = tmp_path / "ran", Session(), User()
    svc = service(command(leaves(ran), confirm=when == "asked"), confirm=user)
    cancel = cancels(svc, session, 7)
    if when == "asked":
        user.during = cancel
    else:
        [svc._calls.acquire() for _ in range(4)]

        def free():
            while not recorded():  # it has its key by now, and waits for a place
                time.sleep(0.01)
            cancel()
            svc._calls.release()

        threading.Thread(target=free).start()
    result = call(svc, session=session, req_id=7)
    assert result["data"] == {"error": "cancelled"} and "nothing ran" in result["summary"]
    assert not ran.exists() and session.cancels == {}
    assert recorded()[0]["outcome"] == "not_started"


# It starts a child that holds its output open, and says who both are
PARENT = """
import os, subprocess, sys, time
child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])
with open({path!r} + '.new', 'w') as f:
    f.write(f'{{os.getpid()}} {{child.pid}}')
os.rename({path!r} + '.new', {path!r})
sys.stdout.write('so far')
sys.stdout.flush()
time.sleep(60)
"""


def gone(path):
    """Whether the program and its child have both ended."""
    until = time.monotonic() + 5
    for pid in map(int, path.read_text().split()):
        while True:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                break
            if time.monotonic() > until:
                os.kill(pid, signal.SIGKILL)
                return False
            time.sleep(0.01)
    return True


@posix
@pytest.mark.parametrize("ask", ["call_command", "run_task"])
def test_a_call_cancelled_while_the_program_runs_kills_it_and_its_children(tmp_path, ask):
    path = tmp_path / "pids"
    steps = [act("run_command", args={"command": "c", "args": []})]
    svc = service(command(PARENT.format(path=str(path)), arg_count=0), steps=steps)
    session, before = Session(), time.monotonic()
    threading.Thread(target=lambda: (wait_for(path), cancels(svc, session, 7)())).start()
    if ask == "call_command":
        result = call(svc, session=session, req_id=7)
        assert "part of its work" in result["summary"]
        assert "nothing ran" not in result["summary"]
    else:
        reply = Dispatcher(svc).handle({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": {"name": "run_task", "arguments": {"task": "run c"}}}, session)  # fmt: skip
        result = reply["result"]["structuredContent"]
    assert result["status"] == "error" and result["data"]["error"] == "cancelled"
    assert gone(path) and time.monotonic() - before < 10
    assert recorded()[0]["outcome"] == "cancelled" and svc._calls._value == 4


@posix
@pytest.mark.parametrize("how", ["cancelled", "mi is told to stop"])
def test_a_child_left_by_a_program_that_ended_is_killed_too(tmp_path, how):
    """It holds the output open, and has the key."""
    path = tmp_path / "pids"

    def ended():
        try:
            return path.exists() and bool(os.kill(int(path.read_text().split()[0]), 0))
        except ProcessLookupError:
            return True

    class Told(threading.Event):
        def is_set(self):
            if ended() and how != "cancelled":
                raise SystemExit(143)  # as cli.main makes of a SIGTERM
            return ended()

    code = PARENT.format(path=str(path)).removesuffix("time.sleep(60)\n")
    svc, before = service(command(code, arg_count=0)), time.monotonic()
    if how == "cancelled":
        result = svc.call_command({"command": "c", "args": []}, Told())
        assert result["data"]["error"] == "cancelled" and "part of its work" in result["summary"]
        assert recorded()[0]["outcome"] == "cancelled"
    else:
        with pytest.raises(SystemExit):
            svc.call_command({"command": "c", "args": []}, Told())
    assert gone(path) and time.monotonic() - before < 10


@posix
def test_a_program_past_its_time_is_killed_with_its_children(tmp_path):
    path = tmp_path / "pids"
    svc = service(command(PARENT.format(path=str(path)), arg_count=0, timeout_seconds=2))
    result = call(svc)
    assert result["status"] == "error" and result["data"]["error"] == "timed_out"
    assert "part of its work" in result["summary"] and result["data"]["stdout"] == "so far"
    assert gone(path) and recorded()[0]["outcome"] == "timed_out"


@posix
def test_a_program_that_ends_just_as_its_time_is_up(tmp_path, monkeypatch):
    """There is nothing left to kill, and macOS says that it may not kill that."""
    done = tmp_path / "done"

    def too_late(*a):
        wait_for(done)
        time.sleep(0.3)

    monkeypatch.setattr(run_command, "_ended", too_late)
    code = f"import os; print('done', flush=True); {leaves(done)} os._exit(0)"
    result = call(service(command(code, arg_count=0)))
    assert result["data"]["error"] == "timed_out" and result["data"]["stdout"] == "done\n"


# It writes a value whole, and then so that one 8192-byte read holds only the start of it
PART = """
import os, sys, time
key = os.environ['KEY']
sys.stdout.write((key + ' ').ljust(8192 - 9, '-') + (key[:9] if {stopped} else key + '-' * 99))
sys.stdout.flush()
open({path!r}, 'w').close()
time.sleep(5)
"""


@posix
@pytest.mark.parametrize("ends", ["stopped", "leaves a child"])
def test_output_that_ends_in_part_of_a_value(tmp_path, monkeypatch, ends):
    """A program stopped halfway through a value, or one whose child still writes."""
    path = tmp_path / "written"
    code = PART.format(path=str(path), stopped=ends == "stopped")
    if ends == "stopped":
        monkeypatch.setattr(run_command, "_ended", lambda *a: wait_for(path))
    else:
        monkeypatch.setattr(run_command, "LET_GO", 0.3)
        code = (f"import os, subprocess, sys; subprocess.Popen([sys.executable, '-c', {code!r}])\n"
                f"while not os.path.exists({str(path)!r}): pass")  # fmt: skip
    result = call(service(command(code, arg_count=0)))
    assert result["data"].get("error") == ("timed_out" if ends == "stopped" else None)
    assert result["data"]["stdout"].strip("-") == "[REDACTED] "
    assert result["data"]["truncated"] is True


@posix
def test_a_task_loses_it_too(tmp_path, monkeypatch):
    path = tmp_path / "written"
    code = f"""import os, time; print('so far', os.environ['KEY'][:9], end='', flush=True)
{leaves(path)} time.sleep(30)"""
    monkeypatch.setattr(run_command, "_ended", lambda *a: wait_for(path))
    svc = service(command(code), steps=[act("run_command", args={"command": "c", "args": []})])
    said = json.dumps([svc.run_task({"task": "run c"}), svc.runtime.client.calls])
    assert "so far" in said and VALUE[:9] not in said


def test_output_that_is_whole_keeps_its_end():
    """Only where it was cut off: a last letter that a value starts with is a letter."""
    result = call(service(command("import sys; sys.stdout.write('kit')", arg_count=0)))
    assert VALUE.startswith("t") and result["data"]["stdout"] == "kit"


CONFIG = """
[secrets.tok]
ref = "keychain://mi/tok"
{more}
[commands.c]
path = {path}
args_prefix = ["-c", {code}]
env = {{ KEY = "tok" }}
{rules}
"""


@pytest.mark.parametrize("change, runs", [
    ({"rules": "arg_count = 0"}, False), ({"rules": "", "command": "d"}, False),
    ({"more": 'allow_urls = ["https://a.example/"]'}, False),
    ({"security": "agent_call_command = false"}, False), ({"broken": "["}, False),
    ({"extra": '[secrets.new]\nref = "keychain://mi/new"'}, True),
])  # fmt: skip
@pytest.mark.parametrize("when", ["asked", "typed", "queued"])
def test_a_config_changed_before_the_program_starts(tmp_path, change, runs, when):
    ran, path, user = tmp_path / "ran", get_paths().config_file, User()
    path.parent.mkdir(parents=True, exist_ok=True)
    own = {"asked": "", "typed": 'stdin = { prompt = "K" }', "queued": 'allow_args = [".*"]'}[when]

    def text(rules="", more="", command="c", security="", broken="", extra=""):
        rules = f"{own}\n{rules}"
        body = CONFIG.format(path=json.dumps(sys.executable), code=json.dumps(leaves(ran)),
                             rules=rules, more=more)  # fmt: skip
        body = body.replace("[commands.c]", f"[commands.{command}]")
        return f"[security]\n{security}\n{body}\n{extra}\n{broken}"

    path.write_text(text())
    user.during = lambda: path.write_text(text(**change))

    def types(*a):
        user.during()
        return "typed-by-hand-0001"

    svc = Service(config.load(), stores={"keychain": Store()}, confirm=user, prompt_command=types)
    if when == "queued":
        [svc._calls.acquire() for _ in range(4)]

        def free():
            while not recorded():
                time.sleep(0.01)
            user.during()
            svc._calls.release()

        threading.Thread(target=free).start()
    result = call(svc)
    assert ran.exists() is runs
    assert result["data"].get("error") == (None if runs else "changed_meanwhile")


# ------------------------------------------------------------------- C6, C7, C8, surfaces


def tools(svc):
    reply = Dispatcher(svc).handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, Session())
    return [t["name"] for t in reply["result"]["tools"]]


def test_it_can_be_turned_off_for_agents(tmp_path):
    ran = tmp_path / "ran"
    off = {"agent_call_command": False}
    svc = service(command(leaves(ran), arg_count=0), security=off)
    assert "call_command" not in tools(svc) and "call_command" in tools(service())
    result = call(svc)
    assert result["status"] == "needs_user" and result["data"]["error"] == "call_command_off"
    assert not ran.exists()
    person = service(command(leaves(ran), arg_count=0), security=off, person=True)
    assert person.call_command({"command": "c"})["status"] == "ok" and ran.exists()


def test_list_secrets_says_what_an_agent_needs_to_write_the_arguments():
    key = "ghp_" + "aB3dE6gH9jK2mN5pQ8rS1tU4vW7xY0zA1bC2"
    rules = {"allow_args": ["^a$"], "deny_args": ["b"], "arg_count": 2}
    svc = service(command(args_prefix=["-c", "pass", key], **rules),
                  commands={"c": command(args_prefix=["-c", "pass", key], **rules), "d": command()})  # fmt: skip
    reply = Dispatcher(svc).handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "list_secrets", "arguments": {}}}, Session())  # fmt: skip
    c, d = reply["result"]["structuredContent"]["data"]["commands"]
    assert {k: c[k] for k in rules} == rules
    assert c["args_prefix"] == ["-c", "pass", "[REDACTED]"] and key not in json.dumps(reply)
    assert c["call_command_asks"] is False
    assert d["arg_count"] is None and d["allow_args"] == [] and d["call_command_asks"] is True
    assert d["confirm"] is False  # what it means for run_task


@pytest.mark.parametrize("more, asks", [
    ({}, False), ({"security": {"confirm_all": True}}, True),
    ({"secrets": {"tok": {"ref": "keychain://mi/tok", "confirm": True}}}, True),
    ({"secrets": {"tok": {"ref": "keychain://mi/tok", "confirm": "changes"}}}, True),
])  # fmt: skip
def test_it_says_whether_a_call_will_ask_and_that_is_true(more, asks):
    user = User()
    svc = service(command(arg_count=0), confirm=user, **more)
    assert svc.list_secrets()["data"]["commands"][0]["call_command_asks"] is asks
    assert call(svc)["status"] == "ok" and bool(user.shown) is asks


def test_health_without_a_model():
    def health(**kw):
        svc = service(**kw)
        svc._runtime = None
        return svc.health()

    assert "call_api and call_command work" in health()["summary"]
    assert "call_command" not in health(commands={})["summary"]
    only = health(security={"agent_call_api": False})
    assert only["status"] == "ok" and "call_command works" in only["summary"]
    none = health(security={"agent_call_api": False, "agent_call_command": False})
    assert none["status"] == "needs_user"


def test_over_http():
    import http.client

    from mi_bot.mcp.http import make_server

    server = make_server(service(command(arg_count=0)), "t" * 30, 0)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    try:
        for body, status in (
            ({"command": "c"}, "ok"),
            (None, "error"),
            ({"command": "x"}, "error"),
        ):
            conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=20)
            conn.request("POST", "/v1/command", json.dumps(body), {"Authorization": "Bearer " + "t" * 30})  # fmt: skip
            answer = conn.getresponse()
            text = answer.read().decode()
            assert answer.status == 200 and json.loads(text)["status"] == status
            assert VALUE not in text
    finally:
        server.shutdown()
        server.server_close()


# ------------------------------------------------------------------------ mi commands run


def configured(tmp_path, code=SAY, rules=""):
    """A real config, with a key in a .env file."""
    (tmp_path / "keys.env").write_text(f"TOK={VALUE}\n")
    path = get_paths().config_file
    path.parent.mkdir(parents=True, exist_ok=True)
    text = CONFIG.format(
        path=json.dumps(sys.executable), code=json.dumps(code), rules=rules, more=""
    )
    path.write_text(text.replace("keychain://mi/tok", f"dotenv://{(tmp_path / 'keys.env').as_posix()}#TOK"))  # fmt: skip


@pytest.mark.parametrize("given, got", [
    (["a", "--b"], ["a", "--b"]), (["--", "--config", "x"], ["--config", "x"]),
    (["--version", "-h"], ["--version", "-h"]), (["--", "--", "a"], ["--", "a"]), ([], []),
])  # fmt: skip
def test_a_person_runs_one(tmp_path, capsys, given, got):
    """With no question where `confirm` says none: a person wrote the arguments."""
    configured(tmp_path, "import sys; print(sys.argv[1:])")
    assert cli.main(["commands", "run", "c", *given]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["data"]["stdout"].splitlines() == [str(got)] and recorded()[0]["by"] == "you"


@pytest.mark.parametrize("rules, answer, code", [
    ("confirm = true", False, 3), ("confirm = true", True, 0), ("", False, 0),
])  # fmt: skip
def test_a_person_is_asked_where_confirm_says_so(tmp_path, capsys, monkeypatch, rules, answer, code):  # fmt: skip
    configured(tmp_path, rules=rules)
    user, init = User(answer), Service.__init__
    monkeypatch.setattr(Service, "__init__", lambda self, *a, **k: init(self, *a, **{**k, "confirm": user}))  # fmt: skip
    assert cli.main(["commands", "run", "c", "x"]) == code
    assert len(user.shown) == bool(rules) and VALUE not in capsys.readouterr().out


def test_what_a_person_runs_that_fails(tmp_path, capsys):
    configured(tmp_path, "raise SystemExit(4)")
    assert cli.main(["commands", "run", "c"]) == 1
    assert json.loads(capsys.readouterr().out)["data"]["exit_code"] == 4
    assert cli.main(["commands", "run", "nope"]) == 1


@posix
@pytest.mark.parametrize("when", ["it has just started", "it runs"])
@pytest.mark.parametrize("how", [signal.SIGINT, signal.SIGTERM])
def test_ctrl_c_stops_the_program_too(tmp_path, monkeypatch, how, when):
    """It leads a session of its own, so the terminal's Ctrl-C doesn't reach it."""
    path = tmp_path / "pids"
    configured(tmp_path, PARENT.format(path=str(path)))

    def interrupted(*a, **k):
        wait_for(path)
        signal.raise_signal(how)

    at = (run_command, "_ended") if when == "it runs" else (threading.Thread, "start")
    monkeypatch.setattr(*at, interrupted)
    if how == signal.SIGINT:
        assert cli.main(["commands", "run", "c"]) == 130
    else:
        with pytest.raises(SystemExit, match="143"):
            cli.main(["commands", "run", "c"])
    assert gone(path)


def test_over_real_stdio_where_mi_init_never_ran(tmp_path, isolated_home):
    """The server an agent starts, with nothing patched."""
    configured(tmp_path, rules='allow_args = ["^[a-z]+$"]')
    ask = [{"command": "c", "args": ["ok"]}, {"command": "c", "args": ["--no"]}]
    lines = [json.dumps({"jsonrpc": "2.0", "id": n, "method": "tools/call",
                         "params": {"name": "call_command", "arguments": a}}) for n, a in enumerate(ask)]  # fmt: skip
    run = subprocess.run([sys.executable, "-m", "mi_bot", "mcp"], input="\n".join(lines) + "\n",
                         capture_output=True, text=True, timeout=60)  # fmt: skip
    got = {
        r["id"]: r["result"]["structuredContent"] for r in map(json.loads, run.stdout.splitlines())
    }
    assert "key: [REDACTED]" in got[0]["data"]["stdout"], run.stderr
    assert got[1]["data"]["error"] == "arg_not_allowed"
    kept = "".join(p.read_text() for p in isolated_home.rglob("*") if p.is_file())
    assert VALUE not in run.stdout + run.stderr + kept
