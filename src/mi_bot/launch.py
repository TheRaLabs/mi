"""What `mi mcp` needs to start, and how a shell starts mi: for start.py, and for the rest of mi, which says
in its messages what to run. cli.py has these too, but to import that, with every command it has, took a third
of the time that an agent waits for its tools."""

from __future__ import annotations

import errno
import shutil
import signal
import sys
from collections.abc import Callable

from mi_bot import config, faults
from mi_bot.paths import get_paths


def err(msg: str) -> None:
    print(msg, file=sys.stderr)


def mi_command() -> tuple[str, list[str]]:
    exe = shutil.which("mi")
    if exe and "/uv/archive" not in exe and "\\uv\\cache" not in exe:
        return exe, ["mcp"]
    return "uvx", ["mi-subagent", "mcp"]


def mi_shell() -> str:
    """How to run mi in a shell here: `mi`, or `uvx mi-subagent`, which installs no `mi`."""
    command, args = mi_command()
    return "mi" if command != "uvx" else f"uvx {args[0]}"


def config_problem(exc: config.ConfigError) -> str:
    """What is wrong with the config, for a mi that an agent's program started: that keeps what mi
    writes to stderr, and the text may quote the file, with a key in the wrong place."""
    return str(exc) if sys.stderr.isatty() else f"{exc.said}. `{mi_shell()} doctor` shows all of it"


def config_for_a_server() -> config.Config:
    """For `mi mcp` and `mi serve`. An agent that starts mi doesn't see why it ended, only that it
    has no tools. So a config that can't be used doesn't end it: mi has nothing of the file's
    then, and each call says what is wrong until the file is right (Service.sync)."""
    try:
        return config.load()
    except config.ConfigError as exc:
        err(f"mi: config error: {config_problem(exc)}")
        err("mi: started all the same. Every call answers config_error until the file is right, and "
            "then mi works, with no restart")  # fmt: skip
        return config.unusable(get_paths().config_file)


def _exit_on_signal(signum, frame):
    raise SystemExit(128 + signum)  # runs `finally` blocks, so the model runtime is stopped


def run(do: Callable[[], int]) -> int:
    """`do`, a whole command, with what every one of them has: a signal ends it in order, and a full disk or a
    folder that is somebody else's is said in words."""
    for name in ("SIGTERM", "SIGHUP"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), _exit_on_signal)
    try:
        return do()
    except OSError as exc:
        file = f"{exc.filename}: " if isinstance(exc.filename, str) else ""
        shut = exc.errno in (errno.EACCES, errno.EPERM, errno.EROFS)
        where = f". mi keeps its files in {get_paths().state_dir.parent}, or where MI_HOME says"
        err(f"mi: {file}{faults.why(exc)}{where if shut else ''}")
        return 1
    except KeyboardInterrupt:
        return 130


def load_all() -> None:
    """Import now what a call would import later. A session stays open for days, and mi may be upgraded
    meanwhile: one that then imported a module would run with parts of two versions. It is as much again as
    what came before, so an agent has its list of tools first."""
    from mi_bot import (  # noqa: F401
        calling,
        cli,  # mailing.py takes mi_shell from it, for one message
        clients,
        commanding,
        dbroles,
        kube,
        login,
        mail,
        mailcodes,
        mailing,
        mailtext,
        picking,
        postgres,
        querying,
        signins,
    )  # fmt: skip
    from mi_bot.runtime import ollama  # noqa: F401
    from mi_bot.secrets import wincred  # noqa: F401


def serve_stdio() -> int:
    """`mi mcp`: the MCP server over stdio."""
    from mi_bot.mcp import stdio
    from mi_bot.service import Service

    service = Service(config_for_a_server())
    stdio.serve(service, sys.stdin.buffer, sys.stdout.buffer, listed=load_all)
    return 0
