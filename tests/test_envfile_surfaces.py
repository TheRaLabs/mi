"""The env-file operations on every surface: MCP tools, `mi envfile`, `mi ask`, and the
local model's `envfile` tool with its grounding (docs/sdlc/env-file-commands/part1-spec.md).

The main use case is `mi ask "move secret named KEY in .env to another folder"`.
"""

import io
import json
import sys

import pytest

from fakes.model import ScriptedRuntime, act
from mi_bot import cli, confirm, envfiles, service
from mi_bot.agent import TaskRequest, TaskRunner
from mi_bot.config import parse
from mi_bot.envfiles import read_env_file
from mi_bot.log import EventLog
from mi_bot.mcp.protocol import Dispatcher, Session
from mi_bot.paths import get_paths
from mi_bot.secrets.stores import MemoryStore
from mi_bot.service import Service

MAIN = "move secret named STRIPE_KEY in .env to ../api"


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


@pytest.fixture
def project(tmp_path, canary):
    """tmp/app/.env holding STRIPE_KEY and OTHER_KEY, and an empty tmp/api."""
    app = tmp_path / "app"
    write(app / ".env", f"OTHER_KEY=other-{canary}\nSTRIPE_KEY=sk_test_{canary}\n")
    (tmp_path / "api").mkdir()
    return app


def moved(project, canary):
    dst = project.parent / "api" / ".env"
    return (
        dst.exists()
        and read_env_file(dst).value("STRIPE_KEY") == f"sk_test_{canary}"
        and "STRIPE_KEY" not in read_env_file(project / ".env").keys()
    )


def unchanged(project, canary):
    return (project / ".env").read_text() == (
        f"OTHER_KEY=other-{canary}\nSTRIPE_KEY=sk_test_{canary}\n"
    ) and not (project.parent / "api" / ".env").exists()


def envfile(op, **args):
    return {"action": "envfile", "args": {"op": op, **args}}


def rpc(name, arguments):
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": name, "arguments": arguments}}  # fmt: skip
    return msg


class Tty(io.StringIO):
    """A terminal on stdin, answering `answer` to every question."""

    def isatty(self):
        return True


class NoTty(io.StringIO):
    def isatty(self):
        return False


# ----------------------------------------------------------------------------- MCP tools (P6)


# The user turned every operation on for agents (release-blockers spec B1): the tests that
# drive copy, move or compare as an agent run with this; the default is tested below.
EVERY_OP = {"security": {"agent_envfile_ops": ["keys", "compare", "copy", "move", "set"]}}


@pytest.fixture
def svc(tmp_path):
    return Service(parse(EVERY_OP), runtime=ScriptedRuntime([]), stores={},
                   confirm=lambda *a: True,
                   log=EventLog(tmp_path / "mi.log", echo_warnings=False))  # fmt: skip


def test_mcp_lists_the_envfile_tools(svc):
    tools = Dispatcher(svc).handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, Session())
    names = [t["name"] for t in tools["result"]["tools"]]
    assert names[:6] == [  # with no command in the config there is no call_command
        "call_api",
        "run_task",
        "list_secrets",
        "request_secret",
        "check_secret",
        "health",
    ]
    assert set(names[6:]) == {"envfile_keys", "envfile_compare", "envfile_copy", "envfile_move",
                              "envfile_set", "envfile_fill"}  # fmt: skip


def test_envfile_move_over_mcp(svc, project, canary):
    r = Dispatcher(svc).handle(
        rpc("envfile_move", {"from": ".env", "key": "STRIPE_KEY", "to": "../api",
                             "cwd": str(project)}), Session())  # fmt: skip
    payload = r["result"]["structuredContent"]
    assert payload["status"] == "ok" and r["result"]["isError"] is False
    assert moved(project, canary)
    assert canary not in json.dumps(r)


def test_envfile_keys_and_compare_over_mcp(svc, project, canary):
    d = Dispatcher(svc)
    keys = d.handle(rpc("envfile_keys", {"file": str(project / ".env")}), Session())
    assert keys["result"]["structuredContent"]["data"]["keys"] == ["OTHER_KEY", "STRIPE_KEY"]
    write(project / ".env.example", "OTHER_KEY=x\n")
    cmp = d.handle(rpc("envfile_compare", {"a": ".env", "b": ".env.example", "cwd": str(project)}),
                   Session())  # fmt: skip
    assert cmp["result"]["structuredContent"]["data"]["keys"] == {
        "OTHER_KEY": "differs", "STRIPE_KEY": "only_in_a"}  # fmt: skip
    assert canary not in json.dumps(keys) + json.dumps(cmp)


def test_a_relative_path_over_mcp_needs_cwd(svc, project):
    r = Dispatcher(svc).handle(rpc("envfile_keys", {"file": ".env"}), Session())
    assert r["result"]["structuredContent"]["data"]["error"] == "relative_path_needs_cwd"


def test_envfile_set_over_mcp_asks_in_a_hidden_dialog(svc, project, canary, monkeypatch):
    asked = []

    def dialog(text):
        asked.append(text)
        return f"new-{canary}"

    monkeypatch.setattr(confirm, "os_secret_prompt", dialog)
    r = Dispatcher(svc).handle(
        rpc("envfile_set", {"file": ".env", "key": "NEW_KEY", "cwd": str(project)}), Session()
    )
    assert r["result"]["structuredContent"]["status"] == "ok"
    assert read_env_file(project / ".env").value("NEW_KEY") == f"new-{canary}"
    assert "NEW_KEY" in asked[0] and canary not in json.dumps(r)


def test_envfile_set_over_mcp_without_a_dialog_needs_the_user(svc, project, monkeypatch):
    monkeypatch.setattr(confirm, "os_secret_prompt", lambda text: None)
    r = Dispatcher(svc).handle(
        rpc("envfile_set", {"file": ".env", "key": "NEW_KEY", "cwd": str(project)}), Session()
    )
    assert r["result"]["structuredContent"]["status"] == "needs_user"
    assert "NEW_KEY" not in read_env_file(project / ".env").keys()


# --------------------------------------------- agents get keys and set by default (B1, R6-R11)


def no_file_access(monkeypatch):
    """Make any env-file read or write fail the test: an operation that is off touches nothing."""

    def boom(*a, **kw):
        raise AssertionError("an operation that is off reached the env files")

    for name in ("run_op", "key_names_at", "read_env_file"):
        monkeypatch.setattr(envfiles, name, boom)


def is_off(payload, op):
    assert payload["status"] == "needs_user" and payload["data"]["error"] == "agent_op_off", payload
    assert f'"{op}"' in payload["summary"] and "agent_envfile_ops" in payload["summary"]
    assert "[security]" in payload["summary"]


@pytest.mark.parametrize("modern", [False, True])
def test_by_default_mcp_lists_only_keys_and_set(tmp_path, modern):
    svc = Service(parse({}), runtime=ScriptedRuntime([]), stores={})
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    if modern:
        msg["params"]["_meta"] = {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}
    tools = Dispatcher(svc).handle(msg, Session())["result"]["tools"]
    assert [t["name"] for t in tools] == [
        "call_api", "run_task", "list_secrets", "request_secret", "check_secret", "health", "envfile_keys", "envfile_set",
        "envfile_fill",
    ]  # fmt: skip


@pytest.mark.parametrize("name, args", [
    ("envfile_copy", {"from": ".env", "key": "STRIPE_KEY", "to": "../api"}),
    ("envfile_move", {"from": ".env", "key": "STRIPE_KEY", "to": "../api"}),
    ("envfile_compare", {"a": ".env", "b": "../api/.env"}),
])  # fmt: skip
def test_by_default_an_agent_calling_copy_move_or_compare_needs_the_user(
    tmp_path, project, canary, monkeypatch, name, args
):
    log = tmp_path / "mi.log"
    svc = Service(parse({}), runtime=ScriptedRuntime([]), stores={},
                  log=EventLog(log, echo_warnings=False))  # fmt: skip
    no_file_access(monkeypatch)
    r = Dispatcher(svc).handle(rpc(name, {**args, "cwd": str(project)}), Session())
    is_off(r["result"]["structuredContent"], name.removeprefix("envfile_"))
    assert unchanged(project, canary)
    assert "agent_op_off" in log.read_text() and str(project) not in log.read_text()


def test_by_default_run_task_over_mcp_cannot_move_a_key(tmp_path, project, canary, monkeypatch):
    runtime = ScriptedRuntime([
        envfile("move", key="STRIPE_KEY", **{"from": ".env", "to": "../api"}),
        act("finish", summary="moved"),
    ])  # fmt: skip
    svc = Service(parse({}), runtime=runtime, stores={}, confirm=lambda *a: True)
    no_file_access(monkeypatch)
    r = Dispatcher(svc).handle(
        rpc("run_task", {"task": MAIN, "context": {"cwd": str(project)}}), Session()
    )
    payload = r["result"]["structuredContent"]
    is_off(payload, "move")
    assert payload["data"]["mi"]["envfile_ops"] == [{"op": "move", "outcome": "agent_op_off"}]
    assert unchanged(project, canary)


def test_by_default_a_task_over_http_cannot_copy_a_key(tmp_path, project, canary):
    import http.client
    import threading

    from mi_bot.mcp.http import make_server

    runtime = ScriptedRuntime([
        envfile("copy", key="STRIPE_KEY", **{"from": ".env", "to": "../api"}),
        act("finish", summary="copied"),
    ])  # fmt: skip
    svc = Service(parse({}), runtime=runtime, stores={}, confirm=lambda *a: True)
    token = "t0ken-" + "x" * 30
    srv = make_server(svc, token, 0)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()

    def post(path, body):
        conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=10)
        conn.request("POST", path, json.dumps(body), {"Authorization": f"Bearer {token}",
                                                      "Content-Type": "application/json"})  # fmt: skip
        return json.loads(conn.getresponse().read())

    try:
        task = {"task": "copy STRIPE_KEY from .env to ../api", "context": {"cwd": str(project)}}
        is_off(post("/v1/tasks", task), "copy")
        listed = post("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        names = {t["name"] for t in listed["result"]["tools"]}
        assert "envfile_copy" not in names and "envfile_keys" in names
    finally:
        srv.shutdown()
        srv.server_close()
    assert unchanged(project, canary)


def test_a_task_runner_not_told_otherwise_takes_the_configs_list(tmp_path, project, canary):
    move = envfile("move", key="STRIPE_KEY", **{"from": ".env", "to": "../api"})
    r = TaskRunner(parse({}), ScriptedRuntime([move]), {}).run(
        TaskRequest(MAIN, {"cwd": str(project)}))  # fmt: skip
    is_off(r, "move")
    r = TaskRunner(parse({}), ScriptedRuntime([move, act("finish", summary="moved")]), {},
                   envfile_ops=["move"]).run(TaskRequest(MAIN, {"cwd": str(project)}))  # fmt: skip
    assert r["status"] == "ok" and moved(project, canary)


def test_a_service_serves_an_agent_or_a_person():
    assert Service(parse({}), stores={}).envfile_ops == {"keys", "set"}
    assert Service(parse({}), stores={}, caller="person").envfile_ops == {
        "keys", "compare", "copy", "move", "set"}  # fmt: skip
    with pytest.raises(ValueError):
        Service(parse({}), stores={}, caller="robot")


# ----------------------------------------------------------------------------- mi envfile (P6)


def run_cli(capsys, *argv):
    code = cli.main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def test_cli_lists_keys_and_moves_a_key(capsys, project, canary, monkeypatch):
    monkeypatch.chdir(project)
    code, out, err = run_cli(capsys, "envfile", "keys", ".env")
    assert code == 0 and json.loads(out)["data"]["keys"] == ["OTHER_KEY", "STRIPE_KEY"]
    code, out, err = run_cli(capsys, "envfile", "mv", ".env#STRIPE_KEY", "../api")
    assert code == 0 and json.loads(out)["status"] == "ok"
    assert moved(project, canary)
    assert canary not in out + err


def test_cli_compare_and_copy(capsys, project, canary, monkeypatch):
    monkeypatch.chdir(project)
    code, out, _ = run_cli(capsys, "envfile", "cp", ".env#OTHER_KEY", "../api")
    assert code == 0
    code, out, _ = run_cli(capsys, "envfile", "compare", ".env", "../api/.env")
    assert json.loads(out)["data"]["keys"] == {"OTHER_KEY": "same", "STRIPE_KEY": "only_in_a"}
    code, out, _ = run_cli(capsys, "envfile", "cp", ".env#OTHER_KEY", "../api")
    assert code == 1 and json.loads(out)["data"]["error"] == "key_exists"
    code, out, _ = run_cli(capsys, "envfile", "cp", ".env#OTHER_KEY", "../api", "--overwrite")
    assert code == 0
    assert canary not in out


def test_cli_set_reads_a_hidden_prompt_twice(capsys, project, canary, monkeypatch):
    monkeypatch.chdir(project)
    monkeypatch.setattr(sys, "stdin", Tty())
    answers = iter([f"v-{canary}", f"v-{canary}"])
    monkeypatch.setattr("getpass.getpass", lambda prompt="": next(answers))
    code, out, err = run_cli(capsys, "envfile", "set", ".env#NEW_KEY")
    assert code == 0 and read_env_file(project / ".env").value("NEW_KEY") == f"v-{canary}"
    answers = iter(["one", "two"])
    code, out, err = run_cli(capsys, "envfile", "set", ".env#OTHER", "--overwrite")
    assert code == 1 and "OTHER" not in read_env_file(project / ".env").keys()
    assert canary not in out + err


def test_cli_needs_file_and_key(capsys, project, monkeypatch):
    monkeypatch.chdir(project)
    code, _, err = run_cli(capsys, "envfile", "mv", ".env", "../api")
    assert code == 2 and "FILE#KEY" in err


# ----------------------------------------------------------------------------- mi ask (P17, P20, P23)


@pytest.fixture
def scripted(monkeypatch):
    """Make the CLI's Service run a scripted model instead of llama.cpp."""
    holder = {}

    def runtime(script):
        holder["runtime"] = ScriptedRuntime(script)
        monkeypatch.setattr(service, "build_runtime", lambda *a: holder["runtime"])
        return holder["runtime"]

    return runtime


def test_the_main_use_case_through_the_real_entry_point(capsys, project, canary, scripted,
                                                        monkeypatch):  # fmt: skip
    monkeypatch.chdir(project)
    runtime = scripted([
        envfile("move", key="STRIPE_KEY", **{"from": ".env", "to": "../api"}),
        act("finish", summary="Moved STRIPE_KEY to ../api/.env"),
    ])  # fmt: skip
    code, out, err = run_cli(capsys, "ask", MAIN, "--yes")
    result = json.loads(out)
    assert code == 0 and result["status"] == "ok", result
    assert moved(project, canary)
    api = str((project.parent / "api" / ".env").resolve())
    assert result["data"]["mi"]["envfile_ops"] == [{
        "op": "move", "key": "STRIPE_KEY", "from": str((project / ".env").resolve()),
        "to": api, "outcome": "ok"}]  # fmt: skip
    assert canary not in out + err
    assert canary not in runtime.prompts_text()  # the model never saw the value


def test_ask_on_a_terminal_asks_and_a_no_writes_nothing(capsys, project, canary, scripted,
                                                        monkeypatch):  # fmt: skip
    monkeypatch.chdir(project)
    monkeypatch.setattr(sys, "stdin", Tty("n\n"))
    scripted([envfile("move", key="STRIPE_KEY", **{"from": ".env", "to": "../api"}),
              act("finish", summary="tried")])  # fmt: skip
    code, out, err = run_cli(capsys, "ask", MAIN)
    assert unchanged(project, canary)
    assert "move STRIPE_KEY" in err and "[y/N]" in err  # the question is on stderr
    assert json.loads(out)["status"] == "error"


def test_ask_on_a_terminal_says_yes(capsys, project, canary, scripted, monkeypatch):
    monkeypatch.chdir(project)
    monkeypatch.setattr(sys, "stdin", Tty("y\n"))
    scripted([envfile("move", key="STRIPE_KEY", **{"from": ".env", "to": "../api"}),
              act("finish", summary="moved")])  # fmt: skip
    code, out, err = run_cli(capsys, "ask", MAIN)
    assert code == 0 and moved(project, canary)


def test_ask_without_a_terminal_or_yes_needs_the_user(capsys, project, canary, scripted,
                                                      monkeypatch):  # fmt: skip
    monkeypatch.chdir(project)
    monkeypatch.setattr(sys, "stdin", NoTty())
    scripted([envfile("move", key="STRIPE_KEY", **{"from": ".env", "to": "../api"}),
              act("finish", summary="moved")])  # fmt: skip
    code, out, _ = run_cli(capsys, "ask", MAIN)
    result = json.loads(out)
    assert result["status"] == "needs_user" and "--yes" in result["summary"]
    assert unchanged(project, canary)


def test_the_main_use_case_through_mcp_run_task(tmp_path, project, canary):
    runtime = ScriptedRuntime([
        envfile("move", key="STRIPE_KEY", **{"from": ".env", "to": "../api"}),
        act("finish", summary="moved"),
    ])  # fmt: skip
    svc = Service(parse(EVERY_OP), runtime=runtime, stores={}, confirm=lambda *a: True,
                  log=EventLog(tmp_path / "mi.log", echo_warnings=False))  # fmt: skip
    r = Dispatcher(svc).handle(
        rpc("run_task", {"task": MAIN, "context": {"cwd": str(project)}}), Session()
    )
    payload = r["result"]["structuredContent"]
    assert payload["status"] == "ok" and moved(project, canary)
    assert payload["data"]["mi"]["envfile_ops"][0]["outcome"] == "ok"
    assert canary not in json.dumps(r) + runtime.prompts_text()


# ----------------------------------------------------------------------------- the model's tool (P18-P22)


class Runner:
    def __init__(self, tmp_path):
        self.log = EventLog(tmp_path / "state" / "mi.log", echo_warnings=False)

    def run(self, script, task, cwd, **kw):
        self.runtime = ScriptedRuntime(script)
        runner = TaskRunner(parse(EVERY_OP), self.runtime, {}, log=self.log, confirm=lambda *a: True,
                            **kw)  # fmt: skip
        self.result = runner.run(TaskRequest(task, {"cwd": str(cwd)}))
        self.trace = runner.last_trace
        return self.result


@pytest.fixture
def runner(tmp_path):
    return Runner(tmp_path)


def errors(r):
    return r.trace.tool_errors


def test_a_key_not_in_the_request_writes_nothing(runner, project, canary):
    # OTHER_KEY exists in the source, so only grounding can refuse it
    runner.run([envfile("move", key="OTHER_KEY", **{"from": ".env", "to": "../api"}),
                act("finish", summary="x")], MAIN, project)  # fmt: skip
    assert "ungrounded_key" in errors(runner) and unchanged(project, canary)
    assert runner.result["data"]["mi"]["envfile_ops"] == [
        {"op": "move", "outcome": "ungrounded_key"}
    ]


def test_a_path_one_level_off_writes_nothing(runner, project, canary):
    (project.parent.parent / "api").mkdir(exist_ok=True)  # both ../api and ../../api exist
    runner.run([envfile("move", key="STRIPE_KEY", **{"from": ".env", "to": "../../api"}),
                act("finish", summary="x")], MAIN, project)  # fmt: skip
    assert "ungrounded_path" in errors(runner) and unchanged(project, canary)
    assert not (project.parent.parent / "api" / ".env").exists()


def test_cwd_alone_does_not_ground_a_destination(runner, tmp_path, canary):
    old, new = tmp_path / "old", tmp_path / "new"
    write(old / ".env", f"KEY=k-{canary}\n")
    new.mkdir()
    here = tmp_path / "here"
    here.mkdir()
    runner.run([envfile("move", key="KEY", **{"from": "../old/.env", "to": "."}),
                act("finish", summary="x")], "move KEY from ../old/.env to ../new", here)  # fmt: skip
    assert "ungrounded_path" in errors(runner)
    assert not (here / ".env").exists() and "KEY" in read_env_file(old / ".env").keys()


def test_a_swapped_copy_with_overwrite_writes_nothing(runner, tmp_path, canary):
    prod = write(tmp_path / ".env.production", f"KEY=prod-{canary}\n")
    staging = write(tmp_path / ".env.staging", "KEY=staging\n")
    runner.run([envfile("copy", key="KEY", overwrite=True,
                        **{"from": ".env.staging", "to": ".env.production"}),
                act("finish", summary="x")],
               "copy KEY from .env.production to .env.staging, overwrite it", tmp_path)  # fmt: skip
    assert "ungrounded_direction" in errors(runner)
    assert prod.read_text() == f"KEY=prod-{canary}\n" and staging.read_text() == "KEY=staging\n"


def test_overwrite_the_request_did_not_ask_for_writes_nothing(runner, project, canary):
    dst = write(project.parent / "api" / ".env", "STRIPE_KEY=old\n")
    runner.run([envfile("copy", key="STRIPE_KEY", overwrite=True, **{"from": ".env", "to": "../api"}),
                act("finish", summary="x")], "copy STRIPE_KEY in .env to ../api", project)  # fmt: skip
    # the schema offers no `overwrite` for a task that doesn't ask: the call is invalid
    assert runner.trace.retries >= 1 and dst.read_text() == "STRIPE_KEY=old\n"


def test_the_tool_itself_refuses_an_overwrite_the_request_did_not_ask_for(project):
    """Behind the schema: a runtime that doesn't enforce it still can't overwrite unasked."""
    from types import SimpleNamespace

    from mi_bot.tools import ToolError
    from mi_bot.tools.envfile import _ground

    state = {"task": "copy STRIPE_KEY in .env to ../api", "context": {}, "cwd": str(project)}
    args = {"op": "copy", "key": "STRIPE_KEY", "from": ".env", "to": "../api", "overwrite": True}
    with pytest.raises(ToolError) as e:
        _ground(args, state, SimpleNamespace(config=parse({})))
    assert e.value.code == "ungrounded_overwrite"


def test_a_write_the_request_did_not_ask_for_writes_and_asks_nothing(runner, project, canary):
    # eval: asked to move a key the file lacks, the 4B model chose `set`, and a dialog opened
    asked = []
    runner.run([envfile("set", key="MISSING_KEY", **{"from": ".env"}),
                envfile("copy", key="STRIPE_KEY", **{"from": ".env", "to": "../api"}),
                act("finish", summary="x", done=False)],
               "move secret named MISSING_KEY in .env to ../api", project,
               prompt_value=lambda key, file: asked.append(key))  # fmt: skip
    assert errors(runner).count("ungrounded_op") == 2
    assert not asked and unchanged(project, canary)


def test_reads_are_recorded_too(runner, project):
    runner.run([envfile("keys", **{"from": ".env"}), act("finish", summary="two keys")],
               "List the keys in .env", project)  # fmt: skip
    assert runner.result["data"]["mi"]["envfile_ops"] == [
        {"op": "keys", "from": str((project / ".env").resolve()), "outcome": "ok"}]  # fmt: skip


def test_a_bare_folder_and_a_lowercase_key_are_grounded(runner, tmp_path, canary):
    write(tmp_path / ".env", f"STRIPE_KEY=sk-{canary}\n")
    (tmp_path / "backend").mkdir()
    runner.run([envfile("move", key="stripe_key", **{"from": ".env", "to": "backend"}),
                act("finish", summary="moved")], "move stripe_key in .env to backend", tmp_path)  # fmt: skip
    assert runner.result["status"] == "ok", runner.result
    assert read_env_file(tmp_path / "backend" / ".env").value("STRIPE_KEY") == f"sk-{canary}"
    assert runner.result["data"]["mi"]["envfile_ops"][0]["key"] == "STRIPE_KEY"


def test_the_tool_is_offered_only_when_the_task_names_an_env_file(runner, project):
    runner.run([act("finish", summary="hi")], "say hello", project)
    actions = {
        b["properties"]["action"]["const"] for b in runner.runtime.client.schemas[0]["anyOf"]
    }
    assert "envfile" not in actions
    runner.run([act("finish", summary="hi")], "list the keys in .env", project)
    actions = {
        b["properties"]["action"]["const"] for b in runner.runtime.client.schemas[0]["anyOf"]
    }
    assert "envfile" in actions


def actions_offered(runner):
    return {b["properties"]["action"]["const"] for b in runner.runtime.client.schemas[0]["anyOf"]}


# B2 (docs/sdlc/release-blockers/spec.md R13, R14): tier 1 repeats a write that succeeded


def test_a_write_repeated_after_it_succeeded_finishes_the_task(runner, project, canary):
    move = envfile("move", key="STRIPE_KEY", **{"from": ".env", "to": "../api"})
    runner.run([move, move, move, act("finish", summary="never reached")], MAIN, project)
    r = runner.result
    assert r["status"] == "ok", r
    assert r["summary"].startswith("moved STRIPE_KEY from ") and moved(project, canary)
    assert r["data"]["mi"]["finished_by"] == "repeat" and r["data"]["mi"]["steps"] == 3
    assert r["data"]["result"]["op"] == "move" and r["data"]["result"]["key"] == "STRIPE_KEY"
    assert [o["outcome"] for o in r["data"]["mi"]["envfile_ops"]] == ["ok"]  # it ran once
    assert len(runner.runtime.client.script) == 1  # the model's finish was never asked for
    assert canary not in json.dumps(r)


def test_a_repeat_finishes_with_the_repeated_calls_own_result(runner, project, canary):
    task = "copy STRIPE_KEY and OTHER_KEY from .env to ../api"
    a = envfile("copy", key="STRIPE_KEY", **{"from": ".env", "to": "../api"})
    b = envfile("copy", key="OTHER_KEY", **{"from": ".env", "to": "../api"})
    runner.run([a, b, a, a], task, project)
    r = runner.result
    assert r["status"] == "ok" and r["data"]["mi"]["finished_by"] == "repeat", r
    assert r["data"]["result"]["key"] == "STRIPE_KEY"  # not OTHER_KEY, the last result
    assert r["summary"].startswith("copied STRIPE_KEY from ")
    assert read_env_file(project.parent / "api" / ".env").keys() == ["STRIPE_KEY", "OTHER_KEY"]


def test_a_finish_on_a_repeat_is_checked_like_the_models(tmp_path, project, canary):
    # the task was given a secret it never used: "Not done", as a model's finish would be
    cfg = parse({**EVERY_OP, "secrets": {"github": {"ref": "memory://github",
                                        "allow_urls": ["https://api.github.com/"]}}})  # fmt: skip
    move = envfile("move", key="STRIPE_KEY", **{"from": ".env", "to": "../api"})
    runtime = ScriptedRuntime([move, move, move])
    r = TaskRunner(cfg, runtime, {"memory": MemoryStore({"github": "g" * 20})},
                   confirm=lambda *a: True).run(
        TaskRequest(MAIN, {"cwd": str(project)}, ["github"]))  # fmt: skip
    assert r["status"] == "error" and r["data"]["error"] == "secrets_unused", r
    assert r["summary"].startswith("Not done: it never used the secret(s) it was given")
    assert "The repeated call reported: moved STRIPE_KEY" in r["summary"]
    assert r["data"]["mi"]["finished_by"] == "repeat" and moved(project, canary)


@pytest.mark.parametrize("task, op, args, summary", [
    ("List the keys in .env", "keys", {"from": ".env"}, "2 key(s) in "),
    ("Which keys differ between .env and .env.example?", "compare",
     {"from": ".env", "to": ".env.example"}, "1 differs, 1 only in a"),
    ("List the keys in the .env in ../api", "keys", {"from": "../api/.env"}, "1 key(s) in "),
])  # fmt: skip
def test_a_read_the_request_asks_for_finishes_on_a_repeat(runner, project, task, op, args,
                                                          summary):  # fmt: skip
    write(project / ".env.example", "OTHER_KEY=x\n")
    write(project.parent / "api" / ".env", "API_ONLY=z\n")
    call = envfile(op, **args)
    runner.run([call, call, call], task, project)
    r = runner.result
    assert r["status"] == "ok" and r["data"]["mi"]["finished_by"] == "repeat", r
    assert r["summary"].startswith(summary) and r["data"]["result"]["op"] == op


@pytest.mark.parametrize("task, op, args", [
    # a keys the model chose for a move it couldn't make
    (MAIN, "keys", {"from": ".env"}),
    # "which keys" lists, but this request asks for a comparison (Codex review)
    ("Which keys differ between .env and .env.example?", "keys", {"from": ".env"}),
    # the read the request asks for, on a file it doesn't name (Codex review)
    ("List the keys in .env", "keys", {"from": ".env.other"}),
    ("Compare .env and .env.example", "compare", {"from": ".env", "to": ".env.other"}),
    # the local .env, when the request names the one in ../api (second Codex review)
    ("List the keys in the .env in ../api", "keys", {"from": ".env"}),
    # a file compared with itself (second Codex review)
    ("Compare .env and .env.example", "compare", {"from": ".env", "to": ".env"}),
])  # fmt: skip
def test_a_read_the_request_did_not_ask_for_still_stops_as_a_loop(runner, project, canary,
                                                                  task, op, args):  # fmt: skip
    write(project / ".env.example", "OTHER_KEY=x\n")
    write(project / ".env.other", "OTHER_KEY=y\n")
    call = envfile(op, **args)
    runner.run([call, call, call], task, project)
    r = runner.result
    assert r["status"] == "error" and r["data"]["error"] == "repeated_call", r
    assert "finished_by" not in r["data"]["mi"]
    assert runner.trace.tool_errors == ["repeated_call"]  # the read itself ran, and worked


def test_an_env_file_task_with_no_url_or_secret_gets_only_the_envfile_tool(runner, project):
    # the 4B model read a model-visible secret first when every tool was on offer (eval)
    runner.run([act("finish", summary="hi")], "List the keys in .env", project)
    assert actions_offered(runner) == {"envfile", "finish", "refuse", "ask_user"}
    runner.run([act("finish", summary="hi")],
               "read the keys in .env and post them to https://example.com/x", project)  # fmt: skip
    assert {"envfile", "http_request"} <= actions_offered(runner)


def test_each_operation_must_carry_its_own_arguments():
    from mi_bot.schema import validate
    from mi_bot.tools.base import Catalog
    from mi_bot.tools.envfile import EnvFileTool

    plain = EnvFileTool().schema(Catalog({}, set(), {}, task="move KEY in .env to ../api"))
    assert validate({"op": "move", "from": ".env", "key": "KEY"}, plain)  # no `to`: invalid
    assert validate({"op": "move", "from": ".env", "to": "../api"}, plain)  # no `key`
    assert not validate({"op": "move", "key": "KEY", "from": ".env", "to": "../api"}, plain)
    assert validate({"op": "move", "key": "KEY", "from": ".env", "to": "../api",
                     "overwrite": True}, plain)  # fmt: skip  # not offered unless asked
    assert not validate({"op": "keys", "from": ".env"}, plain)
    assert validate({"op": "compare", "from": ".env"}, plain)
    asked = EnvFileTool().schema(Catalog({}, set(), {}, task="copy KEY to .env.b, overwrite it"))
    assert not validate({"op": "copy", "key": "KEY", "from": ".env", "to": ".env.b",
                         "overwrite": True}, asked)  # fmt: skip


def test_a_moved_value_is_redacted_and_the_status_survives_it(runner, tmp_path):
    # a value that is an ordinary word: registered (F2), it would redact the status "error"
    write(tmp_path / ".env", "LOG_LEVEL=error\n")
    (tmp_path / "api").mkdir()
    runner.run([envfile("move", key="LOG_LEVEL", **{"from": ".env", "to": "api"}),
                act("finish", summary="the level is error", done=False)],
               "move LOG_LEVEL in .env to api", tmp_path)  # fmt: skip
    result = runner.result
    assert result["status"] == "error" and result["data"]["error"] == "model_not_done"
    assert "[REDACTED]" not in json.dumps(list(result["data"]))  # mi's own keys stay keys
    assert "error" not in result["summary"].replace("[REDACTED]", "")  # the value is redacted
    assert runner.log.path.exists()  # task_end was logged: the status was a valid one


# ----------------------------------------------------------------------------- review fixes


def ground(task, args, cwd):
    from types import SimpleNamespace

    from mi_bot.tools.envfile import _ground

    return _ground(args, {"task": task, "context": {}, "cwd": str(cwd)},
                   SimpleNamespace(config=parse({})))  # fmt: skip


def ground_error(task, args, cwd):
    from mi_bot.tools import ToolError

    with pytest.raises(ToolError) as e:
        ground(task, args, cwd)
    return e.value.code


def test_to_x_from_y_is_read_by_its_words_not_its_order(tmp_path):
    write(tmp_path / ".env.local", "API_KEY=a\n")
    write(tmp_path / ".env.test", "API_KEY=b\n")
    task = "copy API_KEY to .env.test from .env.local, overwrite it"
    right = {
        "op": "copy",
        "key": "API_KEY",
        "from": ".env.local",
        "to": ".env.test",
        "overwrite": True,
    }
    ground(task, dict(right), tmp_path)
    swapped = {**right, "from": ".env.test", "to": ".env.local"}
    assert ground_error(task, swapped, tmp_path) == "ungrounded_direction"


def test_a_negated_word_grounds_nothing(tmp_path):
    write(tmp_path / ".env.local", "API_KEY=a\n")
    write(tmp_path / ".env.test", "API_KEY=b\n")
    args = {
        "op": "copy",
        "key": "API_KEY",
        "from": ".env.local",
        "to": ".env.test",
        "overwrite": True,
    }
    task = "copy API_KEY from .env.local to .env.test, don't overwrite it"
    assert ground_error(task, args, tmp_path) == "ungrounded_overwrite"
    from mi_bot.schema import validate
    from mi_bot.tools.base import Catalog
    from mi_bot.tools.envfile import EnvFileTool

    assert validate(args, EnvFileTool().schema(Catalog({}, set(), {}, task=task)))  # not offered
    move = {"op": "move", "key": "API_KEY", "from": ".env.local", "to": ".env.test"}
    task = "copy API_KEY from .env.local to .env.test, do not move it"
    assert ground_error(task, move, tmp_path) == "ungrounded_op"


def test_a_task_naming_a_command_keeps_run_command(tmp_path, project):
    runtime = ScriptedRuntime([act("finish", summary="x")])
    cfg = parse({"commands": {"deployctl": {"path": sys.executable}}})
    TaskRunner(cfg, runtime, {}, confirm=lambda *a: True).run(
        TaskRequest("Run deployctl status with the settings in .env", {"cwd": str(project)})
    )
    offered = {b["properties"]["action"]["const"] for b in runtime.client.schemas[0]["anyOf"]}
    assert {"envfile", "run_command"} <= offered


def test_mi_codes_survive_a_registered_value_inside_them(runner, tmp_path):
    write(tmp_path / ".env", "STATE=done\n")  # "done" sits inside "model_not_done"
    (tmp_path / "api").mkdir()
    runner.run([envfile("move", key="STATE", **{"from": ".env", "to": "api"}),
                act("finish", summary="x", done=False)], "move STATE in .env to api", tmp_path)  # fmt: skip
    assert runner.result["data"]["error"] == "model_not_done"


def test_the_task_end_is_logged_with_its_real_status(runner, tmp_path):
    write(tmp_path / ".env", "LOG_LEVEL=error\n")
    (tmp_path / "api").mkdir()
    runner.run([envfile("move", key="LOG_LEVEL", **{"from": ".env", "to": "api"}),
                act("finish", summary="x", done=False)], "move LOG_LEVEL in .env to api", tmp_path)  # fmt: skip
    ends = [json.loads(line) for line in runner.log.path.read_text().splitlines()
            if '"task_end"' in line]  # fmt: skip
    assert ends and ends[-1]["status"] == "error"


def test_a_name_like_prod_env_is_an_env_file(runner, tmp_path):
    runner.run([act("finish", summary="x")], "copy KEY from prod.env to staging.env", tmp_path)
    offered = {
        b["properties"]["action"]["const"] for b in runner.runtime.client.schemas[0]["anyOf"]
    }
    assert "envfile" in offered


def test_dot_env_does_not_ground_a_key_named_env(tmp_path):
    write(tmp_path / ".env", "ENV=prod\n")
    (tmp_path / "api").mkdir()
    args = {"op": "move", "key": "ENV", "from": ".env", "to": "api"}
    assert ground_error("move the key in .env to api", args, tmp_path) == "ungrounded_key"


# ----------------------------------------------------------------------------- re-review fixes


@pytest.mark.parametrize(
    ("task", "src", "dst"),
    [
        ("copy API_KEY to `.env.test` from `.env.local`, overwrite it", ".env.local", ".env.test"),
        ('copy API_KEY from ".env.local" to ".env.test", overwrite it', ".env.local", ".env.test"),
        ("copy API_KEY from .env.local to .env, overwrite it", ".env.local", ".env"),
    ],
)
def test_direction_reads_quoted_prefixed_and_in_phrased_paths(tmp_path, task, src, dst):
    write(tmp_path / ".env.local", "API_KEY=a\n")
    write(tmp_path / ".env.test", "API_KEY=b\n")
    write(tmp_path / ".env", "API_KEY=c\n")
    write(tmp_path / "sub" / ".env", "API_KEY=d\n")
    right = {"op": "copy", "key": "API_KEY", "from": src, "to": dst, "overwrite": True}
    ground(task, dict(right), tmp_path)  # the right call passes
    swapped = {**right, "from": dst, "to": src}
    assert ground_error(task, swapped, tmp_path) == "ungrounded_direction"


@pytest.mark.parametrize(
    "task",
    [
        "copy API_KEY from .env.local to .env.test and make sure it doesn't overwrite the old one",
        "copy API_KEY from .env.local to .env.test; I don't want to overwrite it",
        "copy API_KEY from .env.local to .env.test, it shouldn't replace anything",
        "copy API_KEY from .env.local to .env.test, don\u2019t overwrite",
        "copy API_KEY from .env.local to .env.test without overwriting",
        "copy API_KEY from .env.local to .env.test; I really do not want mi to overwrite it",
    ],
)
def test_a_negated_overwrite_in_the_same_clause_grounds_nothing(tmp_path, task):
    from mi_bot.schema import validate
    from mi_bot.tools.base import Catalog
    from mi_bot.tools.envfile import EnvFileTool

    write(tmp_path / ".env.local", "API_KEY=a\n")
    write(tmp_path / ".env.test", "API_KEY=b\n")
    args = {
        "op": "copy",
        "key": "API_KEY",
        "from": ".env.local",
        "to": ".env.test",
        "overwrite": True,
    }
    assert ground_error(task, args, tmp_path) == "ungrounded_overwrite"
    assert validate(args, EnvFileTool().schema(Catalog({}, set(), {}, task=task)))


def test_a_negated_verb_in_its_clause_grounds_nothing(tmp_path):
    write(tmp_path / ".env.local", "API_KEY=a\n")
    move = {"op": "move", "key": "API_KEY", "from": ".env.local", "to": ".env.test"}
    task = "copy API_KEY from .env.local to .env.test, I don't want to move it"
    assert ground_error(task, move, tmp_path) == "ungrounded_op"
    task = "copy API_KEY from .env.local to .env.test; I really do not want mi to move it"
    assert ground_error(task, move, tmp_path) == "ungrounded_op"


# ----------------------------------------------------------------------------- third review


def test_weak_words_on_both_sides_leave_the_order_to_decide(tmp_path):
    write(tmp_path / ".env.local", "API_KEY=a\n")
    write(tmp_path / ".env.test", "API_KEY=b\n")
    task = "copy the API_KEY in .env.local to the one in .env.test, overwrite it"
    right = {
        "op": "copy",
        "key": "API_KEY",
        "from": ".env.local",
        "to": ".env.test",
        "overwrite": True,
    }
    ground(task, dict(right), tmp_path)
    swapped = {**right, "from": ".env.test", "to": ".env.local"}
    assert ground_error(task, swapped, tmp_path) == "ungrounded_direction"


def test_the_env_in_a_folder_means_that_folders_file(tmp_path):
    write(tmp_path / "app" / ".env.local", "DATABASE_URL=a\n")
    write(tmp_path / "app" / ".env", "DATABASE_URL=c\n")
    write(tmp_path / "api" / ".env", "DATABASE_URL=d\n")
    app = tmp_path / "app"
    task = "copy DATABASE_URL from .env.local to the .env in ../api, overwrite it"
    base = {"op": "copy", "key": "DATABASE_URL", "from": ".env.local", "overwrite": True}
    ground(task, {**base, "to": "../api/.env"}, app)  # the file the user means
    assert ground_error(task, {**base, "to": ".env"}, app) == "ungrounded_path"  # ./.env
    assert ground_error(task, {**base, "to": "../api"}, app) == "ungrounded_path"  # api/.env.local
    # a source written on its own as well as in the phrase is still the source
    task = "copy DATABASE_URL from .env to the .env in ../api, overwrite it"
    ground(task, {**base, "from": ".env", "to": "../api/.env"}, app)


@pytest.mark.parametrize(
    "task",
    [
        "copy API_KEY from .env.local to .env.test. Do not, under any circumstances, overwrite one",
        "copy API_KEY from .env.local to .env.test unless that would overwrite one",
        "copy API_KEY from .env.local to .env.test, skip it if it would overwrite anything",
        "copy API_KEY from .env.local to .env.test; overwriting it is not OK",
        "copy API_KEY from .env.local to .env.test (overwrite: no)",
    ],
)
def test_any_negation_in_the_task_keeps_overwrite_ungrounded(tmp_path, task):
    from mi_bot.schema import validate
    from mi_bot.tools.base import Catalog
    from mi_bot.tools.envfile import EnvFileTool

    write(tmp_path / ".env.local", "API_KEY=a\n")
    write(tmp_path / ".env.test", "API_KEY=b\n")
    args = {
        "op": "copy",
        "key": "API_KEY",
        "from": ".env.local",
        "to": ".env.test",
        "overwrite": True,
    }
    assert ground_error(task, args, tmp_path) == "ungrounded_overwrite"
    assert validate(args, EnvFileTool().schema(Catalog({}, set(), {}, task=task)))


@pytest.mark.parametrize(
    ("task", "args"),
    [
        ("API_KEY isn't in .env.test so copy it from .env.local",
         {"op": "copy", "key": "API_KEY", "from": ".env.local", "to": ".env.test"}),
        ("STRIPE_KEY is not in .env yet and I want to set it in .env",
         {"op": "set", "key": "STRIPE_KEY", "from": ".env"}),
    ],
)  # fmt: skip
def test_a_negation_in_an_earlier_clause_leaves_the_verb_asked(tmp_path, task, args):
    write(tmp_path / ".env.local", "API_KEY=a\n")
    write(tmp_path / ".env", "X=1\n")
    ground(task, dict(args), tmp_path)


# ------------------------------------------- an entry's name on the direct surfaces (D2)


def test_an_entry_name_names_its_file_over_the_cli_and_mcp(capsys, tmp_path, canary, monkeypatch):
    real = write(tmp_path / "app" / ".env.production", f"STRIPE_KEY={canary}\n")
    (tmp_path / "api").mkdir()
    cfg = get_paths().config_file
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(f"[envfiles.myapp]\npath = '{real}'\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    code, out, _ = run_cli(capsys, "envfile", "keys", "myapp")
    data = json.loads(out)["data"]
    assert code == 0 and data["keys"] == ["STRIPE_KEY"] and data["file_entry"] == "myapp"
    code, out, _ = run_cli(capsys, "envfile", "cp", "myapp#STRIPE_KEY", "api")
    assert code == 0 and (tmp_path / "api" / ".env.production").exists()
    assert canary not in out
    svc = Service(parse({"envfiles": {"myapp": {"path": str(real)}}}),
                  runtime=ScriptedRuntime([]), stores={}, confirm=lambda *a: True,
                  log=EventLog(tmp_path / "mi.log", echo_warnings=False))  # fmt: skip
    r = Dispatcher(svc).handle(rpc("envfile_keys", {"file": "myapp"}), Session())  # no cwd
    assert r["result"]["structuredContent"]["data"]["keys"] == ["STRIPE_KEY"]
