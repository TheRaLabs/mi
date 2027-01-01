"""`mi hook` (docs/sdlc/leaks/spec.md, part 2): the hook as Claude Code runs it, in a process of its
own, and `on`, `off` and `status` in a made-up home. What Claude Code does with the answer was tried
by hand with 2.1.355: see "As built" there."""

import json
import os
import random
import shutil
import stat
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from fakes import keys
from mi_bot import cli, hookcli, scrub, start
from mi_bot.paths import get_paths

ROOT = Path(__file__).resolve().parent.parent
POSIX = pytest.mark.skipif(os.name != "posix", reason="needs POSIX links and permissions")


@pytest.fixture
def rng():
    return random.Random(43)


def hook(event, *argv) -> tuple[dict | None, subprocess.CompletedProcess]:
    data = event if isinstance(event, bytes) else json.dumps(event).encode()
    argv = argv or (sys.executable, "-m", "mi_bot", *hookcli.RUNS)
    done = subprocess.run(argv, input=data, capture_output=True, timeout=60, check=False)
    return json.loads(done.stdout) if done.stdout else None, done


def after(tool: str, answer) -> dict:
    return {"session_id": "s", "hook_event_name": "PostToolUse", "tool_name": tool,
            "tool_input": {"command": "x"}, "tool_response": answer}  # fmt: skip


def shell(text: str, **more) -> dict:
    return {"stdout": text, "stderr": "", "interrupted": False, "isImage": False, **more}


# ------------------------------------------------------------------------------- the hook, H2


def test_a_printed_key_is_hidden_and_the_rest_stays(rng):
    token, pem, url = keys.github(rng), keys.pem(rng, "RSA"), "é ✓ \x1b[1mbold\x1b[0m \ud83d"
    answers = {
        "Bash": (shell(f"{url}\ntoken: {token}\n{pem}end", n=1.5, x=None),
                 shell(f"{url}\ntoken: [REDACTED]\n[REDACTED]\nend", n=1.5, x=None)),
        "Read": ({"type": "text", "file": {"filePath": "/a/b", "content": f"A={token}", "numLines": 1}},
                 {"type": "text", "file": {"filePath": "/a/b", "content": "A=[REDACTED]", "numLines": 1}}),
        "Grep": ({"mode": "content", "filenames": ["a"], "content": f"a:1:{token}", "numLines": 1},
                 {"mode": "content", "filenames": ["a"], "content": "a:1:[REDACTED]", "numLines": 1}),
        "mcp__x__y": ([{"type": "text", "text": f"\u001b[32m{token}\u001b[0m"}],
                      [{"type": "text", "text": "\u001b[32m[REDACTED]\u001b[0m"}]),
    }  # fmt: skip
    for tool, (answer, want) in answers.items():
        said, done = hook(after(tool, answer))
        assert done.returncode == 0 and not done.stderr
        assert said["hookSpecificOutput"]["hookEventName"] == "PostToolUse"
        assert said["hookSpecificOutput"]["updatedToolOutput"] == want
        assert token.encode() not in done.stdout and b"mi hid" in done.stdout


def test_every_format_is_hidden(rng):
    made = [(kind, key) for kind, some in keys.one_of_each(rng).items() for key in some]
    said, _ = hook(after("Bash", shell("\n\n".join(f"<{key}>" for _, key in made))))
    left = said["hookSpecificOutput"]["updatedToolOutput"]["stdout"]
    # a webhook's address stays up to its host, and a private key's last line has no letter of it
    assert left.count("[REDACTED]") == len(made)
    assert not [kind for kind, key in made if key[-20:-1] in left and kind != "private key"]
    assert f"mi hid {len(made)} keys in" in said["systemMessage"]


def test_a_labelled_value_is_hidden_and_what_only_looks_random_is_not(rng):
    value, commit = "jorxm3o46smmoturyvv3", keys.some(rng, 40, keys.HEX)
    ident = keys.some(rng, 30)
    text = f"API key: {value}.\ncommit {commit}\nrequest {ident}\nthe token is valid\ntoken = tokens[0]\n"
    said, _ = hook(after("Bash", shell(text)))
    assert said["hookSpecificOutput"]["updatedToolOutput"]["stdout"] == text.replace(
        value, "[REDACTED]"
    )
    assert ident in scrub.REDACTED + text and scrub.credential_spans(ident)  # the scrubber would


def test_claude_is_told_that_the_word_isnt_in_the_file(rng):
    said, _ = hook(after("Read", {"type": "text", "file": {"content": keys.github(rng)}}))
    assert "don't write [REDACTED] back" in said["hookSpecificOutput"]["additionalContext"]


def test_a_key_that_is_a_name_in_the_answer_is_hidden(rng):
    one, two = keys.github(rng), keys.github(rng)
    answer = {"structuredContent": {one: {"uses": 3}, two: [1], "token: " + "k3j9x0abq7ze": None}}
    out, done = hook(after("mcp__vault__list", answer))
    assert out["hookSpecificOutput"]["updatedToolOutput"] == {
        "structuredContent": {
            "[REDACTED]": {"uses": 3},
            "[REDACTED]#2": [1],
            "token: [REDACTED]": None,
        }
    }
    assert "hid 3 keys" in out["systemMessage"]
    assert one.encode() not in done.stdout and two.encode() not in done.stdout


def test_an_answer_with_no_key_goes_on_untouched(rng):
    said, done = hook(after("Bash", shell(f"all good {keys.some(rng, 40, keys.HEX)}")))
    assert (said, done.returncode, done.stderr) == (None, 0, b"")
    assert not get_paths().state_dir.exists()


def test_only_a_count_is_kept(rng):
    token = keys.github(rng)
    hook(after("Bash", shell(f"{token} {token}\nPassword: k3j9x0abq7ze")))
    lines = get_paths().log_file.read_text().splitlines()
    assert [set(json.loads(line)) for line in lines] == [{"ts", "event", "count", "kinds"}]
    assert json.loads(lines[0])["count"] == 3 and json.loads(lines[0])["kinds"] == [
        "label",
        "prefix",
    ]


@pytest.mark.parametrize("data", [b"not json s3cr3t-7f3a", b"", b"[]", b'{"tool_name": "Bash"}'])
def test_if_it_fails_the_answer_goes_on_and_the_user_is_told(data):
    said, done = hook(data)
    assert said is None and done.returncode == 1  # 2 would tell Claude, and not the user
    assert b"mi could not look for keys" in done.stderr and b"s3cr3t" not in done.stderr


def test_a_log_that_cant_be_written_shows_no_key(rng, isolated_home):
    isolated_home.write_text("a file where the folder should be")
    said, done = hook(after("Bash", shell(keys.github(rng))))
    assert done.returncode == 0 and "[REDACTED]" in json.dumps(said)


def test_it_reads_no_config_and_loads_little_of_mi(rng, isolated_home):
    """It has to start fast (H2), and it has no business with a secret."""
    config = get_paths().config_file
    config.parent.mkdir(parents=True)
    config.write_text("this = is not [ a config")
    script = ("import sys; sys.argv = ['mi', 'hook', 'claude-code']; from mi_bot import start; start.main(); "
              "print(sorted(m for m in sys.modules if m.startswith('mi_bot.')), file=sys.stderr)")  # fmt: skip
    said, done = hook(after("Bash", shell(keys.github(rng))), sys.executable, "-c", script)
    assert said and eval(done.stderr) == [  # noqa: S307 - a list this test printed
        f"mi_bot.{name}" for name in ("escapes", "hooking", "ids", "keyshapes", "log", "matching", "paths", "scrub", "start")]  # fmt: skip


def test_every_way_to_start_mi_goes_through_start(monkeypatch):
    scripts = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["scripts"]
    assert set(scripts.values()) == {"mi_bot.start:main"}
    monkeypatch.setattr(sys, "argv", ["mi", "hook", "status"])
    monkeypatch.setattr(cli, "main", lambda: 7)
    assert start.main() == 7


# --------------------------------------------------------------------------- on, off, status, H1


@pytest.fixture
def settings(tmp_path, monkeypatch):
    """Claude Code's settings in a made-up home, a person at a terminal who says yes, and an
    installed `mi`."""
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    exe = tmp_path / "bin" / ("mi.exe" if os.name == "nt" else "mi")
    exe.parent.mkdir()
    exe.write_text("")
    exe.chmod(0o755)
    monkeypatch.setenv("PATH", str(exe.parent))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(hookcli, "_yes", lambda question: True)
    return home / ".claude" / "settings.json"


def run(capsys, *argv) -> tuple[int, str]:
    code = cli.main(["hook", *argv])
    out = capsys.readouterr()
    return code, out.out + out.err


MINE = {
    "model": "opus", "env": {"A": "é", "N": 1}, "permissions": {"deny": ["Read(**/.env)"]},
    "hooks": {
        "PostToolUse": [{"matcher": "Edit", "hooks": [{"type": "command", "command": "fmt"}]}],
        "Stop": [{"hooks": [{"type": "command", "command": "say done"}]}],
    },
    "z": [],
}  # fmt: skip


@pytest.mark.parametrize("before", [
    json.dumps(MINE, indent=2, ensure_ascii=False) + "\n", json.dumps(MINE, indent=4), json.dumps(MINE, indent="\t") + "\n",
    json.dumps(MINE, separators=(",", ":"), ensure_ascii=False), "{}\n", '{"hooks": {}, "a": 1}',
])  # fmt: skip
def test_on_adds_only_the_hook_and_off_takes_out_only_that(capsys, settings, before):
    settings.write_text(before, encoding="utf-8")
    old = json.loads(before)
    code, out = run(capsys, "on")
    assert code == 0 and str(settings) in out and hookcli.LIMITS in out
    new = json.loads(settings.read_text(encoding="utf-8"))
    groups = [new["hooks"]["PostToolUse"].pop(-2), new["hooks"]["PostToolUse"].pop()]
    handler = {
        "type": "command",
        "command": shutil.which("mi"),
        "args": ["hook", "claude-code"],
        "timeout": 10,
    }
    assert groups == [{"matcher": tools, "hooks": [handler]} for tools in hookcli.TOOLS]
    assert all(json.dumps(tools) in out for tools in hookcli.TOOLS)
    assert shutil.which("mi") in out.replace("\\\\", "\\")
    new["hooks"] = {event: groups for event, groups in new["hooks"].items() if groups}
    assert {k: v for k, v in new.items() if v != {}} == {k: v for k, v in old.items() if v != {}}
    (copy,) = settings.parent.glob("settings.json.before-mi-*")
    assert copy.read_text(encoding="utf-8") == before
    assert run(capsys, "status")[0] == 0
    assert run(capsys, "off")[0] == 0
    after = settings.read_text(encoding="utf-8")
    assert after == before if old.get("hooks", True) else json.loads(after) == {"a": 1}
    assert run(capsys, "status")[0] == 1
    assert run(capsys, "off")[0] == 0  # off already


def test_with_no_settings_yet(capsys, settings):
    assert run(capsys, "status")[0] == 1
    assert run(capsys, "on")[0] == 0
    assert list(json.loads(settings.read_text())) == ["hooks"]
    assert [path.name for path in settings.parent.iterdir()] == ["settings.json"]  # nothing to keep
    settings.unlink()
    settings.parent.rmdir()
    code, out = run(capsys, "on")
    assert code == 2 and "Claude Code hasn't run here" in out and not settings.parent.exists()


def test_nothing_changes_without_a_yes_at_a_terminal(capsys, settings, monkeypatch):
    settings.write_text(json.dumps(MINE))
    monkeypatch.setattr(hookcli, "_yes", lambda question: False)
    assert run(capsys, "on")[0] == 1
    monkeypatch.setattr(hookcli, "_yes", lambda question: True)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    code, out = run(capsys, "on")
    assert code == 2 and '"PostToolUse"' in out and "at a terminal" in out
    assert [p.name for p in settings.parent.iterdir()] == ["settings.json"]
    assert json.loads(settings.read_text()) == MINE
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    run(capsys, "on")
    on = settings.read_text()
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    assert (
        run(capsys, "off")[0] == 2 and settings.read_text() == on
    )  # an agent can't turn it off so


def test_on_twice_and_after_mi_moved(capsys, settings, tmp_path, monkeypatch):
    run(capsys, "on")
    once = settings.read_text()
    assert "already" in run(capsys, "on")[1] and settings.read_text() == once
    moved = tmp_path / "elsewhere"
    Path(shutil.which("mi")).parent.rename(moved)
    code, out = run(capsys, "status")
    assert code == 1 and "isn't there any more" in out
    monkeypatch.setenv("PATH", str(moved))
    assert run(capsys, "on")[0] == 0
    groups = json.loads(settings.read_text())["hooks"]["PostToolUse"]
    assert len(groups) == 2 and all(len(group["hooks"]) == 1 for group in groups)
    assert all(group["hooks"][0]["command"].startswith(str(moved)) for group in groups)


def test_with_no_mi_installed_it_goes_through_uvx(capsys, settings, monkeypatch):
    mi = Path(shutil.which("mi"))
    mi.rename(mi.with_name(mi.name.replace("mi", "uvx")))
    assert "uv tool install mi-subagent" in run(capsys, "on")[1]
    group = json.loads(settings.read_text())["hooks"]["PostToolUse"][1]
    assert group["hooks"][0]["command"] == shutil.which("uvx")
    assert group["hooks"][0]["args"] == ["mi-subagent", "hook", "claude-code"]
    run(capsys, "off")
    assert json.loads(settings.read_text()) == {}


def test_a_hook_the_user_put_beside_it_stays(capsys, settings):
    run(capsys, "on")
    changed = json.loads(settings.read_text())
    theirs = {"type": "command", "command": "mi", "args": ["hook", "claude-code", "--mine"]}
    changed["hooks"]["PostToolUse"][0]["hooks"].append(theirs)
    settings.write_text(json.dumps(changed))
    run(capsys, "off")
    assert json.loads(settings.read_text())["hooks"]["PostToolUse"][0]["hooks"] == [theirs]


@pytest.mark.parametrize("text", ['{"a": "s3cr3t", }', '{"a": 1, "a": "s3cr3t"}', "[]", '{"hooks": []}',
                                  '{"hooks": {"PostToolUse": {}}}', '{"hooks": {"PostToolUse": ["x"]}}'])  # fmt: skip
def test_settings_it_cant_read_are_left_as_they_are(capsys, settings, text):
    settings.write_text(text)
    for action in ("on", "off", "status"):
        code, out = run(capsys, action)
        assert code == 2 and "was left as it is" in out and "s3cr3t" not in out
    assert settings.read_text() == text and len(list(settings.parent.iterdir())) == 1


def test_an_older_way_to_add_it_is_brought_up_to_date(capsys, settings):
    run(capsys, "on")
    old = json.loads(settings.read_text())
    old["hooks"]["PostToolUse"] = [old["hooks"]["PostToolUse"][0] | {"matcher": "Bash"}]
    settings.write_text(json.dumps(old))
    assert run(capsys, "on")[0] == 0
    groups = json.loads(settings.read_text())["hooks"]["PostToolUse"]
    assert [group["matcher"] for group in groups] == list(hookcli.TOOLS)


@pytest.mark.parametrize(
    "data", ['{"a": "s3cr3t"}'.encode("utf-16"), b'{"a": "\xff s3cr3t"}', b"[" * 100_000]
)
def test_settings_in_another_encoding_stop_nothing(capsys, settings, data):
    settings.write_bytes(data)
    for action in ("on", "off", "status"):
        code, out = run(capsys, action)
        assert code == 2 and "was left as it is" in out and "s3cr3t" not in out
    get_paths().state_dir.mkdir(parents=True)
    assert cli.main(["uninstall"]) == 0 and not get_paths().state_dir.exists()
    assert settings.read_bytes() == data


def test_settings_that_change_while_it_asks_are_left_as_they_are(capsys, settings, monkeypatch):
    settings.write_text("{}")
    monkeypatch.setattr(hookcli, "_yes", lambda question: settings.write_text('{"new": 1}') or True)
    code, out = run(capsys, "on")
    assert code == 2 and "changed meanwhile" in out and settings.read_text() == '{"new": 1}'


@POSIX
def test_a_linked_settings_file_stays_one_and_keeps_its_mode(capsys, settings, tmp_path):
    real = tmp_path / "dotfiles.json"
    real.write_text("{}")
    real.chmod(0o640)
    settings.symlink_to(real)
    run(capsys, "on")
    assert settings.is_symlink() and "hooks" in real.read_text()
    assert stat.S_IMODE(real.stat().st_mode) == 0o640


def test_on_and_status_say_when_claude_code_runs_no_hooks(capsys, settings):
    settings.write_text('{"disableAllHooks": true}')
    for action in ("on", "on", "status"):  # added, there already, asked
        code, out = run(capsys, action)
        assert code == 1 and "runs no hook at all" in out and "It is on" not in out


def test_on_says_when_nothing_would_run(capsys, settings, monkeypatch):
    Path(shutil.which("mi")).unlink()  # and no uvx on this PATH either
    code, out = run(capsys, "on")
    assert code == 2 and "nothing changed" in out and not settings.exists()


def test_uninstall_says_that_the_hook_is_still_there(capsys, settings):
    cli.main(["uninstall"])
    assert "hook off" not in capsys.readouterr().out
    run(capsys, "on")
    cli.main(["uninstall"])
    assert "hook off" in capsys.readouterr().out
    settings.write_text("not json")
    assert cli.main(["uninstall"]) == 0


def test_it_follows_a_moved_config_folder(capsys, settings, tmp_path, monkeypatch):
    (tmp_path / "moved").mkdir()
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "moved"))
    run(capsys, "on")
    assert (tmp_path / "moved" / "settings.json").exists() and not settings.exists()


def test_the_command_it_writes_is_the_hook(rng, monkeypatch):
    """The one that Claude Code will run, run."""
    monkeypatch.setenv("PATH", str(Path(sys.executable).parent), prepend=os.pathsep)
    handler = hookcli._handler()
    if handler["command"] == "uvx" or "uvx" in Path(handler["command"]).name:
        pytest.skip("no `mi` command is installed beside this Python")
    said, _ = hook(after("Bash", shell(keys.github(rng))), handler["command"], *handler["args"])
    assert said["hookSpecificOutput"]["updatedToolOutput"] == shell("[REDACTED]")


def test_the_guide_says_what_it_doesnt_hide():
    guide = (ROOT / "docs" / "keep-agents-out-of-env.md").read_text(encoding="utf-8")
    section = guide.split("## Hide a key that a command prints")[1]
    tools = [*hookcli.TOOLS[0].split("|"), "MCP servers"]
    for said in ("fails", "tool-results", "accidents", "off until", *tools):
        assert said in section
    threats = (ROOT / "THREAT_MODEL.md").read_text(encoding="utf-8")
    threats = threats.split("`mi hook on` is for accidents")[1].split("\n- **")[0]
    for tool in tools:  # each text names the tools, and none claims every tool (H3)
        assert tool in hookcli.LIMITS and tool in threats
    assert hookcli.GUIDE.endswith("#hide-a-key-that-a-command-prints")
