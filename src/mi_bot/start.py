"""Where the `mi` command begins. All of it is in cli.py, but for one command that must start fast:
Claude Code waits for `mi hook claude-code` after every tool, and importing
cli.py alone takes twice as long as that command does in all."""

from __future__ import annotations

import sys


def main() -> int:
    if sys.argv[1:] == ["hook", "claude-code"]:
        from mi_bot import hooking

        return hooking.run()
    from mi_bot import cli

    return cli.main()
