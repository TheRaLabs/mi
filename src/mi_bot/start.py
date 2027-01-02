"""Where the `mi` command begins. All of it is in cli.py, but for two commands that must start fast, and
importing cli.py takes longer than all else that they do. Claude Code waits for `mi hook claude-code` after
every tool, and an agent for `mi mcp` in each new session."""

from __future__ import annotations

import sys


def main() -> int:
    if sys.argv[1:] == ["hook", "claude-code"]:
        from mi_bot import hooking

        return hooking.run()
    if sys.argv[1:] == ["mcp"]:
        from mi_bot import launch

        return launch.run(launch.serve_stdio)
    from mi_bot import cli

    return cli.main()
