"""`mi hook on|off|status`: the hook that hides printed keys from Claude Code, in the user's own
settings of it (docs/sdlc/leaks/spec.md H1). hooking.py is the hook. Off until someone turns it on."""

from __future__ import annotations

import copy
import json
import re
import shutil
import sys
import time
from pathlib import Path
from typing import Any

from mi_bot import agentfiles, faults, keyring
from mi_bot.cli import _yes, err, mi_command, mi_shell

EVENT = "PostToolUse"
# The tools that bring in text from outside, all by name but for those of MCP servers. In two groups,
# as Claude Code's documentation writes each of them: the first was tried, the second is by the book
TOOLS = ("Bash|PowerShell|Read|Grep|WebFetch|WebSearch|ReadMcpResourceTool", "mcp__.*")
RUNS = ["hook", "claude-code"]
SECONDS = 10  # for one answer. Claude Code goes on without it after that
GUIDE = "https://github.com/TheRaLabs/mi/blob/main/docs/keep-agents-out-of-env.md#hide-a-key-that-a-command-prints"
LIMITS = """\
It looks at what Bash, PowerShell, Read, Grep, WebFetch, WebSearch, ReadMcpResourceTool and the tools
of MCP servers return, and at no other tool.
It catches accidents, and it is no guard. It doesn't hide:
  - what a command that fails printed: Claude Code passes that on as it is
  - the copy of a very long output that Claude Code keeps beside its transcript
  - a key in no format mi knows, with no label such as "API key:" before it
  - what you paste into the chat, and anything in another agent"""


class CantChange(Exception):
    """The settings file can't be changed safely; the message says why. Nothing was written."""


def add_parser(sub) -> None:
    s = sub.add_parser("hook", help="hide keys that a command prints from Claude Code (off until "
                       "you turn it on)")  # fmt: skip
    hs = s.add_subparsers(dest="action", required=True)
    hs.add_parser(
        "on", help="show what goes into Claude Code's settings, and add it once you say yes"
    )
    hs.add_parser("off", help="take it out again")
    hs.add_parser("status", help="whether it is on (exit code 0) or off (1)")
    hs.add_parser("claude-code", help="the hook itself, which Claude Code runs")
    s.set_defaults(func=cmd_hook)


def cmd_hook(args) -> int:
    if args.action == "claude-code":
        from mi_bot import hooking

        return hooking.run()
    file = agentfiles.claude_folder() / "settings.json"
    try:
        if args.action == "status":
            return _status(file)
        return _on(file) if args.action == "on" else _off(file)
    except (CantChange, keyring.Busy, OSError) as exc:
        why = exc if isinstance(exc, CantChange) else faults.why(exc)
        why = "another mi is changing it now" if isinstance(exc, keyring.Busy) else why
        why = "another mi is changing it now" if isinstance(exc, keyring.Busy) else why
        err(f"mi: {file} was left as it is: {why}")
        return 2


# ------------------------------------------------------------------------------- the settings


def _once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len(dict(pairs)) != len(pairs):
        raise ValueError("a name is there twice")
    return dict(pairs)


def _read(file: Path) -> tuple[str, dict[str, Any]]:
    try:
        text = file.read_text(encoding="utf-8")
        settings = json.loads(text, object_pairs_hook=_once) if text.strip() else {}
    except FileNotFoundError:
        return "", {}
    except (ValueError, RecursionError):  # not UTF-8 is one too. Its message may quote the file
        raise CantChange("it isn't JSON in UTF-8, or has a name twice") from None
    if not isinstance(settings, dict) or not isinstance(settings.get("hooks", {}), dict):
        raise CantChange("its `hooks` aren't written as Claude Code documents them")
    groups = settings.get("hooks", {}).get(EVENT, [])
    if not isinstance(groups, list) or not all(
        isinstance(group, dict) and isinstance(group.get("hooks", []), list) for group in groups
    ):
        raise CantChange(f"its `hooks.{EVENT}` isn't written as Claude Code documents it")
    return text, settings


def _handler() -> dict[str, Any]:
    command, args = mi_command()
    return {
        "type": "command",
        "command": shutil.which(command) or command,  # an app may start it with another PATH
        "args": [*args[:-1], *RUNS],  # mi_command's own last one is `mcp`
        "timeout": SECONDS,
    }


def _is_mine(handler: Any) -> bool:
    if not isinstance(handler, dict) or handler.get("args") not in (RUNS, ["mi-subagent", *RUNS]):
        return False
    return re.split(r"[\\/]", str(handler.get("command")))[-1].lower().removesuffix(".exe") in (
        "mi", "mi-subagent", "uvx")  # fmt: skip


def _mine(settings: dict[str, Any]) -> list[dict[str, Any]]:
    """The groups that have mi's hook."""
    groups = settings.get("hooks", {}).get(EVENT, [])
    return [group for group in groups if any(map(_is_mine, group.get("hooks", [])))]


def is_on() -> bool:
    try:
        return bool(_mine(_read(agentfiles.claude_folder() / "settings.json")[1]))
    except (CantChange, OSError):
        return False


def without(settings: dict[str, Any]) -> dict[str, Any]:
    """The settings without mi's hook, and without what only held it."""
    if not _mine(settings):
        return settings
    left = copy.deepcopy(settings)
    groups = []
    for group in left["hooks"][EVENT]:
        others = [handler for handler in group.get("hooks", []) if not _is_mine(handler)]
        if others or not group.get("hooks"):
            groups.append({**group, "hooks": others} if group.get("hooks") else group)
    left["hooks"][EVENT] = groups
    if not groups:
        del left["hooks"][EVENT]
    if not left["hooks"]:
        del left["hooks"]
    return left


def with_hook(settings: dict[str, Any], handler: dict[str, Any]) -> dict[str, Any]:
    new = copy.deepcopy(without(settings))
    new.setdefault("hooks", {}).setdefault(EVENT, []).extend(_groups(handler))
    return new


def _groups(handler: dict[str, Any]) -> list[dict[str, Any]]:
    return [{"matcher": tools, "hooks": [handler]} for tools in TOOLS]


def _written(settings: dict[str, Any], like: str) -> str:
    """The settings as JSON, laid out as `like` is where that is one of the usual ways."""
    end = "\n" if like.endswith("\n") or not like else ""
    ways: list[dict[str, Any]] = [
        {"indent": indent, "ensure_ascii": ascii_only}
        for ascii_only in (False, True)
        for indent in (2, 4, "\t", None)
    ]
    ways.append({"separators": (",", ":"), "ensure_ascii": False})
    way = ways[0]
    if like.strip():
        now = json.loads(like)
        way = next((way for way in ways if json.dumps(now, **way) == like.strip()), way)
    return json.dumps(settings, **way) + end


def _change(file: Path, before: str, new: dict[str, Any]) -> Path | None:
    """Write the settings whole, with a copy of the old ones beside them: the copy's path."""
    with keyring.config_lock(file):
        # the question may have been open for a while, and Claude Code writes this file too
        if _read(file)[0] != before:
            raise CantChange("it changed meanwhile. Run this again")
        kept = None
        if before:
            kept = file.with_name(f"{file.name}.before-mi-{time.strftime('%Y%m%d-%H%M%S')}")
            shutil.copy2(file, kept)
        keyring.replace_text(file, _written(new, before))
    return kept


# ------------------------------------------------------------------------------- the commands


def _on(file: Path) -> int:
    if not file.parent.is_dir():
        err(f"mi: there is no {file.parent}, so Claude Code hasn't run here. Nothing changed")
        return 2
    before, settings = _read(file)
    handler = _handler()
    if not shutil.which(handler["command"]):
        err("mi: nothing changed: there is no `mi` that Claude Code could run, and no `uvx` either. Install "
            "one first, such as with `uv tool install mi-subagent`")  # fmt: skip
        return 2
    if _mine(settings) == _groups(handler):
        return _said(settings, f"It is on already, in {file}")
    print(f"This goes into Claude Code's settings, {file}:\n")
    print(json.dumps({"hooks": {EVENT: _groups(handler)}}, indent=2))
    print("\nAfter each command, file or page that Claude Code reads, it runs mi, which puts [REDACTED] in\n"
          f"place of a key before Claude sees it.\n\n{LIMITS}\n")  # fmt: skip
    if "mi-subagent" in handler["args"]:
        print("It runs mi through uvx, which takes about a quarter of a second each time. An installed mi takes\n"
              "a third of that: `uv tool install mi-subagent`, then this command again.\n")  # fmt: skip
    if not sys.stdin.isatty():
        err("mi: nothing changed: run this at a terminal, where you can say yes")
        return 2
    sys.stdout.flush()  # what the question is about, before the question
    if not _yes("mi: add it?"):
        err("mi: nothing changed")
        return 1
    kept = _change(file, before, new := with_hook(settings, handler))
    if kept:
        print(f"Your settings as they were: {kept}")
    return _said(new, f"It is on, in running sessions too. `{mi_shell()} hook off` takes it out again.\n"
                 f"More: {GUIDE}")  # fmt: skip


def _said(settings: dict[str, Any], on: str) -> int:
    """That it is on, unless these settings keep it from running."""
    if settings.get("disableAllHooks") is True:
        print("mi's hook is in the settings, but they have \"disableAllHooks\": true, so Claude Code runs no hook at "
              "all and nothing is hidden. Take that line out")  # fmt: skip
        return 1
    commands = {
        hook["command"] for group in _mine(settings) for hook in group["hooks"] if _is_mine(hook)
    }
    if gone := [command for command in sorted(commands) if not shutil.which(command)]:
        print(f"mi's hook is in the settings, but {gone[0]} isn't there any more, so nothing is hidden: "
              f"`{mi_shell()} hook on` puts in the one there is")  # fmt: skip
        return 1
    print(on)
    return 0


def _off(file: Path) -> int:
    before, settings = _read(file)
    if not _mine(settings):
        print(f"It is off: {file} has no hook of mi's")
        return 0
    if not sys.stdin.isatty():  # or an agent could do it by itself, to see a key
        err("mi: nothing changed: run this at a terminal")
        return 2
    kept = _change(file, before, without(settings))
    print(f"It is off. Your settings as they were: {kept}")
    return 0


def _status(file: Path) -> int:
    settings = _read(file)[1]
    if not _mine(settings):
        print(f"off: {file} has no hook of mi's. `{mi_shell()} hook on` adds it")
        return 1
    return _said(settings, f"on, in {file}\n{LIMITS}")
