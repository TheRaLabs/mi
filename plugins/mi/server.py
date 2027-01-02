"""Starts mi's MCP server for Claude Code, at the version that uv.lock names."""

import os
import sys

from mi_bot.cli import main

# uv installs mi in a folder that is gone when this ends, and puts it first on PATH. mi tells people which
# command to run, and would name the one in there. Without it mi says `uvx mi-subagent`, which they do have.
here = os.path.dirname(sys.executable)
os.environ["PATH"] = os.pathsep.join(
    folder for folder in os.environ.get("PATH", "").split(os.pathsep) if folder != here
)
sys.exit(main(["mcp"]))
