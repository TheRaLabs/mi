"""A running mi takes up a changed config file (docs/sdlc/ask-for-a-key/spec.md K0)."""

import os
import threading

import pytest

from fakes.model import ScriptedRuntime, act
from mi_bot import config
from mi_bot.log import EventLog
from mi_bot.paths import get_paths
from mi_bot.secrets.stores import MemoryStore
from mi_bot.service import Service

TOK = '[secrets.{}]\nref = "memory://tok"\nallow_urls = ["https://api.example/"]\n'


def write(text: str):
    path = get_paths().config_file
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


# what a task given the secret `one` answers: it got it (the script never uses it), or not
GRANTED, UNKNOWN = "secrets_unused", "unknown_secret"


def run(svc) -> str:
    return svc.run_task({"task": "x", "secrets": ["one"]})["data"]["error"]


def names(svc) -> list[str]:
    return [s["name"] for s in svc.list_secrets()["data"]["secrets"]]


@pytest.fixture
def make(tmp_path):
    def _make(text: str, script=(), **kw):
        write(text)
        return Service(
            config.load(), runtime=ScriptedRuntime(list(script)),
            stores={"memory": MemoryStore({"tok": "a-secret-value"})},
            confirm=lambda *a: True, log=EventLog(tmp_path / "mi.log", echo_warnings=False), **kw,
        )  # fmt: skip

    return _make


def test_a_secret_added_or_removed_shows_at_the_next_call(make):
    svc = make(TOK.format("one"))
    assert names(svc) == ["one"]
    write(TOK.format("one") + TOK.format("two"))
    assert names(svc) == ["one", "two"]
    write(TOK.format("two"))
    assert names(svc) == ["two"]


def test_an_env_file_operation_can_be_turned_on_without_a_restart(make, tmp_path):
    """And the refusal that says how to doesn't ask for one."""
    for name in ("a", "b"):
        (tmp_path / name).write_text("KEY=the-same-value\n")
    asked = {"a_file": str(tmp_path / "a"), "a_key": "KEY", "b_file": str(tmp_path / "b")}
    svc = make(TOK.format("one"))
    refused = svc.envfile("compare", asked)
    assert refused["data"]["error"] == "agent_op_off"
    assert "restart" not in refused["summary"] and "reconnects" in refused["summary"]
    write('[security]\nagent_envfile_ops = ["compare"]\n' + TOK.format("one"))
    assert svc.envfile("compare", asked)["data"].get("error") != "agent_op_off"


def test_a_task_uses_the_config_as_it_is_now(make):
    svc = make(TOK.format("one"), [act("finish", summary="ok")] * 2)
    assert run(svc) == GRANTED
    write(TOK.format("two"))
    assert run(svc) == UNKNOWN


def test_a_config_that_no_longer_parses_stops_everything_and_says_nothing_of_it(make):
    svc = make(TOK.format("one"), [act("finish", summary="ok")])
    write('[secrets.one]\nref = "memory://tok"\nwrong-key-hunter2 = 1\n')
    for result in (svc.run_task({"task": "x"}), svc.list_secrets(), svc.health(),
                   svc.envfile("keys", {"file": ".env"}),
                   svc.check_secret({"name": "one"}),
                   svc.request_secret({"name": "a", "reason": "b"})):  # fmt: skip
        assert result["status"] == "needs_user" and result["data"] == {"error": "config_error"}
        assert "mi doctor" in result["summary"] and "hunter2" not in str(result)
    write(TOK.format("one"))  # fixed: it works again
    assert names(svc) == ["one"]


@pytest.mark.parametrize("half", ["[secrets.one]\n", "secrets = []\n", "[commands.c]\n",
                                  "commands = 1\n", "[secrets]\none = 'x'\n"])  # fmt: skip
def test_a_config_saved_halfway_through_an_edit_is_said_to_be_wrong(make, half):
    svc = make(TOK.format("one"))
    write(half)
    assert svc.list_secrets()["data"] == {"error": "config_error"}


def test_a_deleted_config_file_leaves_no_secrets(make):
    svc = make(TOK.format("one"))
    get_paths().config_file.unlink()
    assert names(svc) == []


def test_an_unchanged_config_is_not_read_again(make, monkeypatch):
    svc = make(TOK.format("one"))
    monkeypatch.setattr(config, "load", lambda *a: pytest.fail("read again"))
    assert names(svc) == ["one"]


def test_an_edit_the_clock_doesnt_show_is_taken_up(make):
    """Windows' file times move in steps: a save of the same length can leave them as they
    were, and it may be the one that takes a secret away."""
    svc = make(TOK.format("one"))
    path = get_paths().config_file
    before = path.stat()
    write(TOK.format("two"))
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    assert path.stat().st_size == before.st_size and names(svc) == ["two"]


def test_a_config_that_cant_be_read_any_more_stops_calls(make, monkeypatch):
    svc = make(TOK.format("one"))

    def denied(self):
        raise PermissionError("config.toml")

    monkeypatch.setattr("pathlib.Path.read_bytes", denied)
    assert svc.list_secrets()["data"] == {"error": "config_error"}


def test_a_task_that_waited_reads_the_config_when_its_turn_comes(make):
    """K0.3: the user removes a secret while a task using it is in the queue."""
    svc = make(TOK.format("one"), [act("finish", summary="ok")])
    results = []
    svc._task_lock.acquire()  # another task is running
    waiting = threading.Thread(target=lambda: results.append(run(svc)))
    waiting.start()
    waiting.join(0.2)
    assert waiting.is_alive()
    write(TOK.format("two"))
    svc._task_lock.release()
    waiting.join(10)
    assert results == [UNKNOWN]


def test_two_tasks_never_run_at_once_across_a_reload(make):
    svc = make(TOK.format("one"), [act("finish", summary="ok")] * 2)
    before = svc.runner
    write("[limits]\nqueue_seconds = 1\n" + TOK.format("two"))
    assert names(svc) == ["two"] and svc.runner is not before
    with svc._task_lock:
        busy = svc.run_task({"task": "x"})
    assert busy["status"] == "error" and busy["data"] == {"error": "busy"}


def test_the_runtime_section_waits_for_a_restart_and_the_rest_does_not(make):
    svc = make("[runtime]\nctx = 4096\n" + TOK.format("one"))
    write("[runtime]\nctx = 8192\n[security]\nagent_envfile_ops = []\n" + TOK.format("two"))
    assert names(svc) == ["two"]
    assert svc.config.runtime.ctx == 4096 and svc.envfile_ops == frozenset()


def test_secrets_kept_in_memory_outlive_a_reload_unless_the_config_takes_the_name(make):
    svc = make(TOK.format("one"))
    spec = config.parse({"secrets": {"mine": {"ref": "memory://mine", "allow_urls": [
        "https://api.example/"]}}}).secrets["mine"]  # fmt: skip
    svc.keep_in_memory(spec, "typed-by-the-user")
    write(TOK.format("two"))
    assert names(svc) == ["mine", "two"] and svc.in_memory("mine")
    write(TOK.format("mine"))
    assert names(svc) == ["mine"] and not svc.in_memory("mine")
    # nothing else would ever wipe it
    assert "typed-by-the-user" not in svc.stores["memory"].values.values()
    assert svc.config.secrets["mine"].ref == "memory://tok"


def test_a_running_task_keeps_the_session_key_the_config_took_the_name_of(make):
    """K0.3: another call reloads the config; the task still has the key it was given."""
    svc = make(TOK.format("one"), [act("finish", summary="ok")])
    spec = config.parse({"secrets": {"mine": {"ref": "memory://mine"}}}).secrets["mine"]
    svc.keep_in_memory(spec, "typed-by-the-user")
    ref, memory = svc.config.secrets["mine"].ref, svc.stores["memory"]
    with svc._task_lock:  # as run_task holds it
        write(TOK.format("mine"))
        assert names(svc) == ["mine"] and not svc.in_memory("mine")
        assert memory.fetch(ref).reveal() == "typed-by-the-user"
    run(svc)
    assert list(memory.values) == ["tok"]
