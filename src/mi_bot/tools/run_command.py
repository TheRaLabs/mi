"""run_command: run a configured program, with secrets passed only as environment variables.

Allowing a command delegates its secrets to that program: whatever it does with them is
outside mi's egress policy. So the command's config, not the model, decides everything
that matters: the absolute path, which env var gets which secret, and which arguments
are allowed. The model chooses only the arguments, and they are checked against
`allow_args`/`deny_args` and scanned for literal secret values.
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import tempfile
import threading
from typing import Any

from mi_bot.tools import web
from mi_bot.tools.base import Catalog, Tool, ToolContext, ToolError

BASE_ENV_KEYS = ("LANG", "LC_ALL", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT")


def _reader(stream, cap: int, out: list[bytes], flags: dict) -> None:
    size = 0
    for chunk in iter(lambda: stream.read(8192), b""):
        if size < cap:
            out.append(chunk[: cap - size])
        size += len(chunk)
        if size > cap:
            flags["truncated"] = True


class RunCommand(Tool):
    name = "run_command"
    description = (
        "Run one of the configured commands with arguments. Secrets are provided to it "
        "automatically; never put secrets in args."
    )
    accepts_secrets = True

    def available(self, catalog: Catalog) -> bool:
        return bool(catalog.commands)

    def schema(self, catalog: Catalog) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "command": {"enum": sorted(catalog.commands)},
                "args": {
                    "type": "array",
                    "items": {"type": "string", "maxLength": 500},
                    "maxItems": 32,
                },
            },
            "required": ["command", "args"],
            "additionalProperties": False,
        }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        spec = ctx.config.commands.get(args["command"])
        if spec is None:
            raise ToolError("unknown_command", "no such command is configured")
        argv = list(args.get("args") or [])
        for arg in argv:
            if web.placeholders(arg):
                raise ToolError(
                    "secret_in_args", "secrets cannot go in arguments (other users can see argv)"
                )
            if spec.allow_args and not any(re.search(p, arg) for p in spec.allow_args):
                raise ToolError("arg_not_allowed", "an argument is not allowed for this command")
            if any(re.search(p, arg) for p in spec.deny_args):
                raise ToolError("arg_not_allowed", "an argument is not allowed for this command")
        ctx.policy.check_literals([(arg, "args") for arg in argv], None)
        from mi_bot.config import is_batch_file

        if is_batch_file(spec.path):
            raise ToolError(
                "command_refused", "batch files are not run (cmd.exe re-parses arguments)"
            )
        if not os.path.isfile(spec.path):
            raise ToolError("command_missing", f"{spec.path} does not exist")
        workdir = tempfile.mkdtemp(prefix="mi-cmd-")
        try:
            env = {k: os.environ[k] for k in (*BASE_ENV_KEYS, *spec.pass_env) if k in os.environ}
            env.update(PATH=os.pathsep.join([os.path.dirname(spec.path), os.defpath]), HOME=workdir,
                       TMPDIR=workdir, TEMP=workdir, TMP=workdir)  # fmt: skip
            for var, secret in spec.env.items():
                ctx.policy.spec(secret)  # must be authorized for this task
                if ctx.broker is None:
                    raise ToolError("no_secrets", "this tool cannot receive secrets")
                env[var] = ctx.broker.get(secret, self.name, spec.name)
            return self._exec(
                [spec.path, *spec.args_prefix, *argv], env, workdir, ctx, spec.timeout_seconds
            )
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

    def _exec(self, argv, env, cwd, ctx: ToolContext, timeout: int) -> dict[str, Any]:
        cap = ctx.config.limits.command_output_bytes
        posix = os.name == "posix"
        proc = subprocess.Popen(
            argv, env=env, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, start_new_session=posix,
            creationflags=0 if posix else subprocess.CREATE_NEW_PROCESS_GROUP,
        )  # fmt: skip
        ctx.ran_command = True
        out: list[bytes] = []
        err: list[bytes] = []
        flags: dict[str, bool] = {}
        threads = [
            threading.Thread(target=_reader, args=(proc.stdout, cap, out, flags), daemon=True),
            threading.Thread(target=_reader, args=(proc.stderr, cap, err, flags), daemon=True),
        ]
        for t in threads:
            t.start()
        timed_out = False
        try:
            proc.wait(timeout=max(0.1, min(timeout, ctx.remaining())))
        except subprocess.TimeoutExpired:
            timed_out = True
            if posix:
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
            proc.wait(timeout=5)
        for t in threads:
            t.join(timeout=5)
        obs = {
            "exit_code": proc.returncode,
            "stdout": b"".join(out).decode("utf-8", "replace"),
            "stderr": b"".join(err).decode("utf-8", "replace"),
        }
        if timed_out:
            obs["timed_out"] = True
        if flags.get("truncated"):
            obs["truncated"] = True
        return ctx.scrub_hidden.scrub(obs)
