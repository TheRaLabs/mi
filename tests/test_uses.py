"""What each key was used for (docs/sdlc/direct-calls/spec.md U), through the real entry points."""

import json
import os
import stat

import pytest
from test_rejected import GOOD, make, site  # noqa: F401 - a server that wants a key, and mi on it

from fakes.model import act
from fakes.model import http as call
from mi_bot import cli, uses
from mi_bot.config import ConfigError, parse
from mi_bot.mcp.protocol import Dispatcher, Session
from mi_bot.paths import get_paths
from mi_bot.scrub import Scrubber
from mi_bot.secrets.base import SecretValue
from mi_bot.service import Service
from mi_bot.tools import Tool
from mi_bot.uses import NotRecorded, Uses


def finish():
    return act("finish", summary="done")


def recorded(key=""):
    return Uses(get_paths().state_dir, "you").read(key)


def files():
    folder = get_paths().state_dir
    return sorted(p for p in folder.glob("uses-*.jsonl")) if folder.exists() else []


def task(service, *names, text="look"):
    return service.run_task({"task": text, **({"secrets": list(names)} if names else {})})


def test_a_request_with_a_key_is_recorded_without_its_query_or_the_key(make, site):  # noqa: F811
    service = make([call("GET", f"{site.base}/me?customer=ann", auth="tok"), finish()])
    assert task(service)["status"] == "ok"
    (entry,) = recorded()
    assert entry["keys"] == ["tok"] and entry["method"] == "GET" and entry["by"] == "agent"
    assert entry["where"] == f"{site.base}/me" and entry["outcome"] == "200"
    assert entry["tool"] == "http_request"
    text = "".join(p.read_text() for p in files())
    assert GOOD not in text and "customer" not in text and "ann" not in text


def test_each_redirect_hop_is_its_own_entry(make, site):  # noqa: F811
    task(make([call("GET", f"{site.base}/moved", auth="tok"), finish()]))
    assert [(e["where"], e["outcome"]) for e in recorded()] == [
        (f"{site.base}/moved", "302"), (f"{site.base}/me", "200"),
    ]  # fmt: skip


def test_what_follows_a_key_in_the_same_task_is_recorded_too(make, site):  # noqa: F811
    steps = [call("GET", f"{site.base}/public"), call("GET", f"{site.base}/me", auth="tok"),
             call("POST", f"{site.base}/public"), finish()]  # fmt: skip
    task(make(steps, address={"ref": "op://P/I/address", "inject": ["body"], "allow_urls": []},
              tok={"ref": "keychain://mi/tok", "allow_urls": [f"{site.base}/me"]}))  # fmt: skip
    first, after = recorded()  # the first request came before any key: nothing to say of it
    assert first["keys"] == ["tok"] and "in_play" not in first
    assert after["keys"] == [] and after["in_play"] == ["tok"] and after["method"] == "POST"
    assert len(recorded("tok")) == 2 and recorded("other") == []


def test_check_secret_records_the_request_that_had_the_key(make, site):  # noqa: F811
    make().check_secret({"name": "tok", "url": f"{site.base}/me"})
    (entry,) = recorded()
    assert entry["tool"] == "check_secret" and entry["keys"] == ["tok"]
    assert len(site.seen) == 2  # the one without the key is a task of its own


def test_an_answer_that_never_came_is_recorded(make, site):  # noqa: F811
    task(make([call("GET", f"{site.base}/garbled", auth="tok"), finish()]))
    assert recorded()[0]["outcome"] == "no_answer"


def test_the_entry_is_there_before_the_request_leaves(make, site, monkeypatch):  # noqa: F811
    from mi_bot import net

    seen = []
    real = net.exchange
    monkeypatch.setattr(
        net, "exchange", lambda *a, **k: seen.append(recorded()[0]["outcome"]) or real(*a, **k)
    )
    task(make([call("GET", f"{site.base}/me", auth="tok"), finish()]))
    assert seen == ["started"]


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="needs a folder it can't write")
@pytest.mark.parametrize("ask", ["run_task", "check_secret"])
def test_no_record_no_request(make, site, ask):  # noqa: F811
    folder = get_paths().state_dir
    folder.mkdir(parents=True)
    service = make([call("GET", f"{site.base}/me", auth="tok"), finish()])
    file = folder / uses.time.strftime("uses-%Y-%m.jsonl")
    file.mkdir()  # in the way: opening it fails, whatever the folder's mode is
    if ask == "run_task":
        result = task(service)
    else:
        result = service.check_secret({"name": "tok", "url": f"{site.base}/me"})
    assert result["status"] == "needs_user" and result["data"]["error"] == "not_recorded"
    assert site.seen == []


@pytest.mark.parametrize("detail, where", [("site", ""), ("off", None)])
def test_record_uses_says_what_is_kept(make, site, detail, where):  # noqa: F811
    service = make([call("GET", f"{site.base}/me", auth="tok"), finish()],
                   security={"record_uses": detail})  # fmt: skip
    assert task(service)["status"] == "ok"
    if where is None:
        assert files() == [] and len(site.seen) == 1
    else:
        assert recorded()[0]["where"] == site.base


def test_a_name_that_is_the_value_is_scrubbed():
    scrubber = Scrubber()
    scrubber.add("hunter2pass", "hunter2pass")
    kept = Uses(None, "agent")
    kept.start("t", ["hunter2pass"], scrubber, method="GET", url="https://a.example/x/hunter2pass",
               in_play=["hunter2pass", "b"])  # fmt: skip
    assert "hunter2pass" not in json.dumps(kept.entries) and "[REDACTED]" in kept.entries[0]["keys"]


def command(tmp_path, detail="path", script="exit 3"):
    tool = tmp_path / "tool.sh"
    tool.write_text(f"#!/bin/sh\n{script}\n")
    tool.chmod(0o755)

    class Store:
        def fetch(self, ref):
            return SecretValue("ghp_value_for_the_env_1")

    cfg = parse({"security": {"record_uses": detail},
                 "secrets": {"gh": {"ref": "keychain://mi/gh"}},
                 "commands": {"gh": {"path": str(tool), "env": {"GH_TOKEN": "gh"}}}})  # fmt: skip
    from fakes.model import ScriptedRuntime

    steps = [act("run_command", args={"command": "gh", "args": ["issue", "close", "5"]}), finish()]
    return Service(cfg, runtime=ScriptedRuntime(steps), stores={"keychain": Store()})


@pytest.mark.skipif(os.name != "posix", reason="a shell script")
@pytest.mark.parametrize("detail, where", [("path", "tool.sh issue close 5"), ("site", "tool.sh")])
def test_a_command_given_a_key_only_by_env_is_recorded(tmp_path, detail, where):
    task(command(tmp_path, detail))
    (entry,) = recorded()
    assert (entry["keys"], entry["where"], entry["outcome"]) == (["gh"], where, "exit 3")


@pytest.mark.skipif(os.name != "posix", reason="a shell script")
def test_no_record_no_run(tmp_path):
    folder = get_paths().state_dir
    folder.mkdir(parents=True)
    (folder / uses.time.strftime("uses-%Y-%m.jsonl")).mkdir()
    ran = tmp_path / "ran"
    assert task(command(tmp_path, script=f"touch {ran}"))["data"]["error"] == "not_recorded"
    assert not ran.exists()


class Plugin(Tool):
    """A tool mi knows nothing of, which takes a key and an env file from the broker."""

    name = "plugin"
    accepts_secrets = True

    def schema(self, catalog):
        return {"type": "object", "properties": {}, "required": [], "additionalProperties": False}

    def run(self, args, ctx):
        ctx.broker.get("tok", self.name, "somewhere")
        ctx.broker.env_file("app", self.name, "elsewhere")
        return {"ok": True}


def test_a_key_handed_to_a_tool_mi_does_not_know_is_recorded(make, tmp_path):  # noqa: F811
    from fakes.model import ScriptedRuntime
    from mi_bot.agent import TaskRequest, TaskRunner

    file = tmp_path / ".env"
    file.write_text("A=abcdefgh1\n")
    store = make().stores["keychain"]
    kept = Uses(None, "agent")
    cfg = parse({"secrets": {"tok": {"ref": "keychain://mi/tok"}},
                 "envfiles": {"app": {"path": str(file)}}})  # fmt: skip
    runner = TaskRunner(cfg, ScriptedRuntime([act("plugin", args={}), finish()]), {"keychain": store},
                        tools={"plugin": Plugin()}, uses=kept)  # fmt: skip
    runner.run(TaskRequest("use the plugin"))
    assert [(e["tool"], e["keys"], e["where"]) for e in kept.entries] == [
        ("plugin", ["tok"], "somewhere"), ("plugin", ["app"], "elsewhere"),
    ]  # fmt: skip


def test_a_month_has_a_file_and_the_last_twelve_are_kept(monkeypatch):
    folder = get_paths().state_dir
    kept, now = Uses(folder, "agent"), {"month": ""}
    real = uses.time.strftime
    monkeypatch.setattr(
        uses.time, "strftime", lambda f, *a: f.replace("%Y-%m", now["month"]) if "uses-" in f else real(f, *a)
    )  # fmt: skip
    months = [f"2026-{m:02}" for m in range(1, 13)] + ["2027-01", "2027-02"]
    for now["month"] in months:
        kept.start("t", ["k"], Scrubber(), url="https://a.example/").end("200")
    assert [p.name for p in files()] == [f"uses-{m}.jsonl" for m in months[2:]]
    assert len(recorded()) == 12


@pytest.mark.skipif(os.name != "posix", reason="file modes")
def test_the_file_is_private():
    Uses(get_paths().state_dir, "agent").start("t", ["k"], Scrubber(), url="https://a.example/")
    assert stat.S_IMODE(files()[0].stat().st_mode) == 0o600


def test_a_damaged_line_loses_only_itself():
    kept = Uses(get_paths().state_dir, "agent")
    kept.start("t", ["a"], Scrubber(), url="https://a.example/").end("200")
    with files()[0].open("a") as fh:
        fh.write('{"id": "cut sho')
    kept.start("t", ["b"], Scrubber(), url="https://b.example/")
    assert [(e["keys"], e["outcome"]) for e in recorded()] == [(["a"], "200"), (["b"], "started")]


def test_no_agent_tool_returns_it(make, site):  # noqa: F811
    service = make([call("GET", f"{site.base}/me", auth="tok"), finish()])
    task(service)
    dispatcher, session = Dispatcher(service), Session()
    for tool in ("list_secrets", "health"):
        reply = dispatcher.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                   "params": {"name": tool, "arguments": {}}}, session)  # fmt: skip
        assert recorded()[0]["id"] not in json.dumps(reply)


def test_mi_history_uses_prints_it(make, site, capsys):  # noqa: F811
    task(make([call("GET", f"{site.base}/me", auth="tok"), finish()]))
    assert cli.main(["history", "--uses"]) == 0
    line = capsys.readouterr().out
    assert f"tok: GET {site.base}/me  [200]" in line
    assert cli.main(["history", "--uses", "nope"]) == 0
    assert "no use of nope" in capsys.readouterr().out
    assert cli.main(["history", "--uses", "tok", "--json"]) == 0
    (line,) = capsys.readouterr().out.splitlines()
    assert json.loads(line)["keys"] == ["tok"]


def test_doctor_says_when_no_key_can_be_used(capsys):
    folder = get_paths().state_dir
    folder.parent.mkdir(parents=True, exist_ok=True)
    folder.write_text("a file where the folder should be")
    cli.main(["doctor"])
    assert "so no key can be used" in capsys.readouterr().out


def test_a_use_that_cant_be_written_is_refused_by_name():
    folder = get_paths().state_dir
    folder.parent.mkdir(parents=True, exist_ok=True)
    folder.write_text("")
    with pytest.raises(NotRecorded):
        Uses(folder, "agent").start("t", ["k"], Scrubber(), url="https://a.example/")


def test_a_detail_mi_does_not_know_is_refused():
    with pytest.raises(ConfigError, match="record_uses"):
        parse({"security": {"record_uses": "everything"}})
