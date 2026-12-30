"""Where coding agents keep what was said, and their settings: what `mi scan` reads when it is given
no path (docs/sdlc/leaks/spec.md L2).

Each place says how it is known (`source`), checked on 2026-12-30:
  docs  the program's own documentation names it
  code  the program's own source code does
  seen  it was there on a Mac that has the program, and no page we found names it
A place that is none of these isn't here. docs/find-leaked-keys.md lists the same ones, and what
was left out.

An agent's own sign-in (Codex's auth.json, Claude's .credentials.json) isn't here either: that file
is where the program wants its key.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from fnmatch import fnmatch
from functools import partial
from pathlib import Path


@dataclass(frozen=True)
class Place:
    program: str
    what: str
    path: Path
    source: str
    config: bool = False  # a settings file: a value counts there by its name too
    names: str = ""  # below `path`, as a glob: "profiles/*/mcp.json"

    def __str__(self) -> str:
        return os.path.join(self.path, *self.names.split("/")) if self.names else str(self.path)

    def roots(self) -> list[Path]:
        """What is there of it now, and what may be: a folder that nobody may look into is given as
        it is, for the scan to say that it couldn't be read. Only what is surely not there is left
        out, which pathlib and os.path don't tell from the rest."""
        found, shut = [self.path], []
        for name in self.names.split("/") if self.names else ():
            folders, found = found, []
            for folder in folders:
                if "*" not in name:
                    found.append(folder / name)
                    continue
                try:
                    found += [folder / one for one in os.listdir(folder) if fnmatch(one, name)]
                except (FileNotFoundError, NotADirectoryError):
                    pass
                except OSError:
                    shut.append(folder)
        return sorted(shut + [path for path in found if _maybe_there(path)])

    def there(self) -> bool | None:
        """For `--list`. None: there may be something, and it can't be read."""
        roots = self.roots()
        return bool(roots) and (all(os.access(path, os.R_OK) for path in roots) or None)


def _maybe_there(path: Path) -> bool:
    try:
        os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:  # no permission to look, for one
        pass
    return True


def _folder(env: Mapping[str, str], variable: str, *default: str) -> Path:
    """Where a program's variable puts its files, or where they are without it."""
    said = env.get(variable)
    return Path(said) if said and os.path.isabs(said) else Path.home().joinpath(*default)


def claude_folder(env: Mapping[str, str] | None = None) -> Path:
    return _folder(os.environ if env is None else env, "CLAUDE_CONFIG_DIR", ".claude")


def places(env: Mapping[str, str] | None = None, here: Path | None = None) -> list[Place]:
    env = os.environ if env is None else env
    home, here = Path.home(), Path.cwd() if here is None else here

    folder = partial(_folder, env)
    claude, codex = claude_folder(env), folder("CODEX_HOME", ".codex")
    copilot = folder("COPILOT_HOME", ".copilot")
    config, data = folder("XDG_CONFIG_HOME", ".config"), folder("XDG_DATA_HOME", ".local", "share")
    if sys.platform == "win32":
        roaming = folder("APPDATA", "AppData", "Roaming")
        desktop, code = roaming / "Claude", roaming / "Code" / "User"
        logs = folder("LOCALAPPDATA", "AppData", "Local") / "Claude" / "logs"
    elif sys.platform == "darwin":
        support = home / "Library" / "Application Support"
        desktop, code = support / "Claude", support / "Code" / "User"
        logs = home / "Library" / "Logs" / "Claude"
    else:
        desktop, code, logs = config / "Claude", config / "Code" / "User", None
    # Claude Code keeps this one inside its folder once that is moved
    claude_json = claude if env.get("CLAUDE_CONFIG_DIR") else home

    # a `*` at the end takes in the copies that programs and people keep beside a file
    listed = [
        Place("Claude Code", "transcripts", claude / "projects", "docs"),
        Place("Claude Code", "prompt history", claude / "history.jsonl", "docs"),
        Place("Claude Code", "pasted text", claude / "paste-cache", "docs"),
        Place("Claude Code", "files sent to a session", claude / "uploads", "docs"),
        Place("Claude Code", "copies of edited files", claude / "file-history", "docs"),
        Place("Claude Code", "plans", claude / "plans", "docs"),
        Place("Claude Code", "debug logs", claude / "debug", "docs"),
        Place("Claude Code", "shell snapshots", claude / "shell-snapshots", "docs"),
        Place("Claude Code", "settings", claude, "docs", True, "settings*.json*"),
        Place("Claude Code", "MCP config", claude_json / ".claude.json", "docs", True),
        Place("Claude Code", "copies of the MCP config", claude / "backups", "docs", True),
        Place("Claude Desktop", "MCP config", desktop / "claude_desktop_config.json", "docs", True),
        *([Place("Claude Desktop", "logs of MCP servers", logs, "docs")] if logs else []),
        Place("Claude Desktop", "Cowork sessions", desktop / "local-agent-mode-sessions", "seen"),
        Place("Codex", "transcripts", codex / "sessions", "code"),
        Place("Codex", "archived transcripts", codex / "archived_sessions", "code"),
        Place("Codex", "prompt history", codex / "history.jsonl", "docs"),
        Place("Codex", "logs", codex / "log", "docs"),
        Place("Codex", "databases", codex, "seen", False, "*.sqlite*"),
        Place("Codex", "attachments", codex / "attachments", "seen"),
        Place("Codex", "MCP config", codex, "docs", True, "*config.toml*"),
        Place("Cursor", "MCP config", home / ".cursor" / "mcp.json", "docs", True),
        Place("VS Code", "MCP config", code / "mcp.json", "code", True),
        Place("VS Code", "MCP config of a profile", code, "code", True, "profiles/*/mcp.json"),
        Place("VS Code", "settings", code / "settings.json", "docs", True),
        Place("VS Code", "chats", code, "code", False, "workspaceStorage/*/chatSessions"),
        Place("VS Code", "chats with no folder", code, "code", False,
              "globalStorage/*[cC]hatSessions"),
        Place("VS Code", "Copilot's MCP config", copilot / "mcp-config.json", "docs", True),
        Place("Gemini CLI", "chats and shell history", home / ".gemini" / "tmp", "docs"),
        Place("Gemini CLI", "MCP config", home / ".gemini" / "settings.json", "docs", True),
        Place("opencode", "sessions", data / "opencode", "docs", False, "opencode.db*"),
        Place("opencode", "logs", data / "opencode" / "log", "docs"),
        Place("opencode", "MCP config", config / "opencode", "docs", True, "opencode.json*"),
        Place("Windsurf", "MCP config", home / ".codeium" / "windsurf" / "mcp_config.json", "docs",
              True),
        Place("Windsurf", "MCP config, as Devin Desktop", config / "devin" / "mcp_config.json",
              "docs", True),
    ]  # fmt: skip
    in_here = {
        "Claude Code": (".mcp.json", ".claude/settings.json", ".claude/settings.local.json"),
        "Codex": (".codex/config.toml",),
        "Cursor": (".cursor/mcp.json",),
        "VS Code": (".vscode/mcp.json", ".vscode/settings.json"),
        "Gemini CLI": (".gemini/settings.json",),
        "opencode": ("opencode.json", "opencode.jsonc", ".opencode/opencode.json",
                     ".opencode/opencode.jsonc"),
        "Windsurf": (".devin/mcp_config.json", ".devin/mcp_config.local.json"),
    }  # fmt: skip
    listed += [
        Place(program, "this folder", here.joinpath(*name.split("/")), "docs", True)
        for program, names in in_here.items()
        for name in names
    ]
    return listed
