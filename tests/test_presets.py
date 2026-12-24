"""`mi commands add` (docs/sdlc/ask-for-a-key/spec.md K4): the block it writes, run through
the real command tool against a stand-in CLI that records what it was given."""

import json
import os
import stat
import sys
from types import SimpleNamespace

import pytest

from fakes.model import ScriptedRuntime, act
from mi_bot import cli, config, keyring, presets
from mi_bot.log import EventLog
from mi_bot.paths import get_paths
from mi_bot.service import Service
from mi_bot.tools.base import ToolError
from mi_bot.tools.run_command import RunCommand

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX stand-in CLIs")

VALUE = "sk-typed-by-the-user-0001"


@pytest.fixture
def clis(tmp_path, monkeypatch):
    """The four CLIs alone on PATH. Each records its arguments and stdin, and answers the
    two questions mi asks one: which project, which repository."""
    bin_dir = tmp_path / "clis"
    bin_dir.mkdir()
    script = tmp_path / "cli.py"
    script.write_text(f"""import json, sys
name, args = sys.argv[1], sys.argv[2:]
if args == ["status", "--json"]:
    print(json.dumps({{"id": "proj-from-status", "name": "web"}}))
elif args[:2] == ["repo", "view"]:
    print(json.dumps({{"nameWithOwner": "acme/web", "url": "https://ghe.acme.example/acme/web"}}))
else:
    open({str(tmp_path / "ran.json")!r}, "w").write(json.dumps([name, args, sys.stdin.read()]))
""")
    for name in ("railway", "gh", "vercel", "wrangler"):
        exe = bin_dir / name
        exe.write_text(f'#!/bin/sh\nexec "{sys.executable}" -I -S "{script}" {name} "$@"\n')
        exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", str(bin_dir))
    monkeypatch.setattr(keyring, "lock_dir", lambda: tmp_path / "locks")
    return bin_dir


def add(capsys, *argv, code=0):
    assert cli.main(["commands", "add", *argv]) == code
    out = capsys.readouterr()
    return out.err if code else out.out


def only():
    (spec,) = config.load().commands.values()
    return spec


def run(tmp_path, *args, task="set it"):
    """What the CLI got when the local model calls the one command with `args`."""
    ran = tmp_path / "ran.json"
    ran.unlink(missing_ok=True)
    name = only().name
    step = {"action": "run_command", "args": {"command": name, "args": list(args)}}
    svc = Service(config.load(), runtime=ScriptedRuntime([step, act("finish", summary="set")]),
                  prompt_command=lambda label, text, brief: VALUE, confirm=lambda *a: True,
                  log=EventLog(tmp_path / "mi.log", echo_warnings=False))  # fmt: skip
    result = svc.run_task({"task": task})
    assert VALUE not in json.dumps(result)
    return json.loads(ran.read_text()) if ran.exists() else None


@pytest.mark.parametrize("argv, program, args", [
    (["railway", "KEY", "--service", "api"], "railway",
     ["variable", "set", "KEY", "--stdin", "--skip-deploys", "--project", "proj-from-status",
      "--environment", "production", "--service", "api"]),
    (["railway", "KEY", "--service", "api", "--project", "P", "--environment", "staging", "--deploy"],
     "railway", ["variable", "set", "KEY", "--stdin", "--project", "P", "--environment", "staging",
                 "--service", "api"]),
    (["github", "KEY"], "gh", ["secret", "set", "KEY", "--repo", "ghe.acme.example/acme/web"]),
    (["github", "KEY", "--repo", "a/b", "--environment", "prod"], "gh",
     ["secret", "set", "KEY", "--env", "prod", "--repo", "github.com/a/b"]),
    (["github", "KEY", "--repo", "ghe.example/a/b"], "gh",
     ["secret", "set", "KEY", "--repo", "ghe.example/a/b"]),
    (["github", "KEY", "--repo", "a/b", "--environment", "prod \U0001f680"], "gh",
     ["secret", "set", "KEY", "--env", "prod \U0001f680", "--repo", "github.com/a/b"]),
    (["vercel", "KEY", "--project", "web", "--scope", "team"], "vercel",
     ["env", "add", "KEY", "--force", "--yes", "--project", "web", "--scope", "team", "production"]),
    (["cloudflare", "KEY", "--worker", "edge"], "wrangler", ["secret", "put", "KEY", "--name", "edge"]),
])  # fmt: skip
def test_one_target_leaves_nothing_to_the_model(clis, capsys, tmp_path, argv, program, args):
    shown = add(capsys, *argv)
    assert "[commands." in shown and "a dialog asks you" in shown
    spec = only()
    assert spec.real_home and spec.confirm and spec.stdin_prompt == "KEY"
    assert spec.path == str(clis / program)
    # a dialog's short view shows the description, so it says which environment
    where = {"--environment", "--env"} & set(args)
    assert all(args[args.index(o) + 1] in spec.description for o in where)
    assert run(tmp_path) == [program, args, VALUE]
    assert run(tmp_path, "--verbose") is None and run(tmp_path, argv[-1]) is None


def test_with_several_targets_the_model_picks_one_of_them(clis, capsys, tmp_path):
    add(capsys, "github", "KEY", "--repo", "a/web.app", "--repo", "a/api")
    assert run(tmp_path, "github.com/a/api")[1][-2:] == ["--repo", "github.com/a/api"]
    both = ("github.com/a/api", "github.com/a/web.app")
    assert run(tmp_path, *both) is None  # one, not both
    assert run(tmp_path) is None  # ...and not none
    for other in (
        "a/api",
        *(f"github.com/{r}" for r in ("a/other", "a/webxapp", "xa/api", "a/api\n")),
    ):
        assert run(tmp_path, other) is None, other
    assert "github.com/a/web.app or github.com/a/api" in only().description


def test_the_value_can_come_from_a_secret_or_an_env_file(clis, capsys, tmp_path):
    env = tmp_path / ".env"
    env.write_text("KEY=value-from-the-file\n")
    get_paths().config_file.parent.mkdir(parents=True, exist_ok=True)
    get_paths().config_file.write_text(f'[envfiles.app]\npath = "{env}"\n')
    add(capsys, "cloudflare", "KEY", "--worker", "edge", "--from", "app.KEY")
    assert only().stdin == "app.KEY" and only().confirm
    assert run(tmp_path)[2] == "value-from-the-file"


def test_a_model_told_no_arguments_is_told_so_plainly():
    spec = config.CommandSpec("push", "/bin/x", arg_count=0)
    ctx = SimpleNamespace(config=SimpleNamespace(commands={"push": spec}))
    with pytest.raises(ToolError, match="push takes no arguments; leave args empty"):
        RunCommand().run({"command": "push", "args": ["web"]}, ctx)


@pytest.mark.parametrize("argv, says", [
    (["railway", "KEY"], "--service"), (["vercel", "KEY"], "--project"),
    (["cloudflare", "KEY"], "--worker"), (["github", "BAD-NAME"], "variable name"),
    (["github", "KEY", "--repo", "--body=x"], None),
    (["github", "KEY", "--repo=--body=x"], "isn't a name"),
    (["railway", "KEY", "--service", "a\nb"], "isn't a name"),
    (["github", "KEY", "--from", "nope"], "nope"),
])  # fmt: skip
def test_a_block_that_cant_work_is_not_written(clis, capsys, argv, says):
    if says is None:  # argparse itself refuses an option where a value goes
        with pytest.raises(SystemExit):
            cli.main(["commands", "add", *argv])
    else:
        assert says in add(capsys, *argv, code=2)
    assert not get_paths().config_file.exists()


def test_a_cli_that_isnt_there_is_said(clis, capsys, monkeypatch):
    monkeypatch.setenv("PATH", "/nonexistent")
    assert "isn't installed" in add(capsys, "vercel", "KEY", "--project", "web", code=2)


def test_a_login_kept_elsewhere_is_passed_on(clis, capsys, monkeypatch):
    for name in presets.LOGIN_DIRS:
        monkeypatch.delenv(name, raising=False)
    add(capsys, "github", "KEY")
    monkeypatch.setenv("GH_CONFIG_DIR", "/somewhere/gh")
    add(capsys, "github", "KEY", "--name", "other")
    commands = config.load().commands
    assert commands["github_key"].pass_env == ()
    assert commands["other"].pass_env == ("GH_CONFIG_DIR",)


def test_a_script_whose_node_wont_be_found_is_refused_now(clis, capsys):
    """mi's PATH for a command is the program's own folder and the system's."""
    (clis / "vercel").write_text("#!/usr/bin/env node\n")
    if os.path.exists("/usr/bin/node") or os.path.exists("/bin/node"):
        pytest.skip("this system has its own node")
    assert "needs node" in add(capsys, "vercel", "KEY", "--project", "web", code=2)
    (clis / "node").write_text("#!/bin/sh\n")
    (clis / "node").chmod(0o755)
    add(capsys, "vercel", "KEY", "--project", "web")


def test_an_unlinked_folder_asks_for_the_project(clis, capsys):
    (clis / "railway").write_text("#!/bin/sh\nexit 1\n")
    assert "--project ID" in add(capsys, "railway", "KEY", "--service", "api", code=2)


def test_dry_run_prints_the_block_and_changes_nothing(clis, capsys):
    import tomllib

    shown = add(capsys, "github", "KEY", "--dry-run")
    assert tomllib.loads(shown)["commands"]["github_key"]["stdin"] == {"prompt": "KEY"}
    assert not get_paths().config_file.exists()


def test_a_second_one_needs_a_name_and_remove_takes_one_out(clis, capsys):
    add(capsys, "github", "KEY")
    assert "mi commands remove github_key" in add(capsys, "github", "KEY", code=2)
    add(capsys, "github", "KEY", "--repo", "a/b", "--name", "other")
    assert cli.main(["commands", "list"]) == 0
    listed = capsys.readouterr().out
    assert "github_key" in listed and "KEY, typed each run" in listed
    assert cli.main(["commands", "remove", "github_key"]) == 0
    assert list(config.load().commands) == ["other"]
    assert cli.main(["commands", "remove", "github_key"]) == 2


def test_a_task_that_names_a_service_is_told_how_to_add_it(clis, tmp_path):
    get_paths().config_file.parent.mkdir(parents=True, exist_ok=True)
    get_paths().config_file.write_text('[secrets.x]\nref = "op://P/I/f"\n')
    svc = Service(config.load(), runtime=ScriptedRuntime([act("finish", summary="no", done=False)]),
                  log=EventLog(tmp_path / "mi.log", echo_warnings=False))  # fmt: skip
    said = svc.run_task({"task": "set KEY on Railway"})["summary"]
    assert said.endswith(
        "No command or secret reaches Railway: `mi commands add railway KEY` adds one."
    )


def test_a_bare_repository_is_on_the_host_gh_would_use_here(clis, monkeypatch, capsys):
    """mi runs gh with none of the shell's variables, where it would pick another host."""
    monkeypatch.setenv("GH_HOST", "ghe.acme.example")
    add(capsys, "github", "KEY", "--repo", "a/b")
    assert only().args_prefix[-1] == "ghe.acme.example/a/b"
    assert "ghe.acme.example/a/b" in only().description
