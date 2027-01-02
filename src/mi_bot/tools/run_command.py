"""run_command: run a configured program, with secrets passed only as environment variables.

Allowing a command delegates its secrets to that program: whatever it does with them is
outside mi's egress policy. So the command's config, not the model, decides everything
that matters: the absolute path, which env var gets which secret, and which arguments
are allowed. The model chooses only the arguments, and they are checked against
`allow_args` (each must match one in full) and `deny_args` (none may match anywhere), and
scanned for literal secret values.

A command may also be handed an [envfiles] entry (`env_file`, part3-spec.md): its text on
stdin, comments blanked, or its keys as variables. Every value in the file is registered
before the program starts, and the output cap is cut so no part of a value survives it.

Or one secret's bare value on stdin (`stdin`, docs/sdlc/push-one-secret/spec.md): a
[secrets] value or one key of an [envfiles] entry, as `railway variable set KEY --stdin`
reads it. Its trimmed form is registered too, since such programs trim what they read.
Or a value the operator types into a hidden dialog each run (`stdin = { prompt }`, P6),
which is passed exactly as typed and registered, with its trimmed form, for redaction.

A command can also run on another machine (`ssh`, docs/sdlc/ssh/spec.md). The program is then OpenSSH's
`ssh`, and ssh.py says how it is started. The rest, from the rules to the scrubber, is what is here.
"""

from __future__ import annotations

import codecs
import contextlib
import os
import re
import secrets as pysecrets
import shlex
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from typing import Any

from mi_bot import decoding
from mi_bot.config import (
    BASE_ENV_KEYS,
    ENV_FILE_MARK,
    CommandSpec,
    McpServerSpec,
    sets_variable,
    split_key,
)
from mi_bot.locking import Thing
from mi_bot.paths import new_runtime_dir
from mi_bot.scrub import REDACTED
from mi_bot.secrets.base import ConfirmationDenied
from mi_bot.tools import lines, ssh, web
from mi_bot.tools.base import Cancelled, Catalog, Tool, ToolContext, ToolError
from mi_bot.tools.envfile import NeedsUser

LET_GO = 5  # seconds a program that has ended has to close its output
MIN_TYPED = 4  # a typed value shorter than this can't be redacted (F2 of the env-file work)

# What cancels each run going now. A call's thread ends with mi and cleans up nothing, so what it had
# started would go on: a program with a key, or an ssh-agent (`stop_all`)
_GOING: set[threading.Event] = set()


def stop_all(seconds: float = 8) -> None:
    """mi is told to stop: cancel every run, and wait until each has cleaned up after itself."""
    until = time.monotonic() + seconds
    for cancel in list(_GOING):
        cancel.set()
    while _GOING and time.monotonic() < until:
        time.sleep(0.02)


def environment(spec: CommandSpec | McpServerSpec, workdir: str) -> dict[str, str]:
    """What a program that is given keys has beside them: nothing else of mi's own environment."""
    env = {k: os.environ[k] for k in (*BASE_ENV_KEYS, *spec.pass_env) if k in os.environ}
    # real_home: the operator's, for the CLI's own login; the cwd and temp dirs stay fresh either way
    home = os.path.expanduser("~") if spec.real_home else workdir
    env.update(PATH=os.pathsep.join([os.path.dirname(spec.path), os.defpath]), HOME=home,
               TMPDIR=workdir, TEMP=workdir, TMP=workdir)  # fmt: skip
    return env


def _reader(stream, keep: int, out: list[bytes], sizes: list[int]) -> None:
    """Read the stream to its end, keeping the first `keep` bytes and counting all of them."""
    size = 0
    for chunk in iter(lambda: stream.read(8192), b""):
        if size < keep:
            out.append(chunk[: keep - size])
        size += len(chunk)
    sizes.append(size)


def _writer(pipe, data: bytes) -> None:
    """Fill the program's stdin, then close it: end-of-file. A program that exits without
    reading all of it breaks the pipe, which is not an error (S6), and nothing is printed."""
    try:
        pipe.write(data)
    except (OSError, ValueError):
        pass
    finally:
        try:
            pipe.close()
        except (OSError, ValueError):
            pass


def _ended(proc: subprocess.Popen, seconds: float, cancel: threading.Event) -> bool:
    """Wait for the program: whether it ended in time. Raises Cancelled when the caller cancels."""
    until = time.monotonic() + seconds
    while True:
        left = until - time.monotonic()
        try:
            proc.wait(timeout=max(0, min(left, 0.1)))
            return True
        except subprocess.TimeoutExpired:
            if left <= 0:
                return False
        if cancel.is_set():
            raise Cancelled()


def _read_out(threads: list[threading.Thread], cancel: threading.Event) -> None:
    """Wait for the end of the program's output. A child it left can hold that open."""
    until = time.monotonic() + LET_GO
    for thread in threads:
        while thread.is_alive() and (left := until - time.monotonic()) > 0:
            thread.join(min(left, 0.1))
            if thread.is_alive() and cancel.is_set():
                raise Cancelled()


def _stop(proc: subprocess.Popen) -> bool:
    """Kill the program with what it started: on POSIX all that is still in its process group, on
    Windows its children, if it still runs itself. Whether all of it is gone: mi may not stop what
    runs as another user, as what sudo started does."""
    if os.name == "posix":
        with contextlib.suppress(ProcessLookupError, PermissionError):  # it ended just now
            os.killpg(proc.pid, signal.SIGKILL)
    elif proc.poll() is None:
        # python.exe of a virtual environment, or uvx.exe, only starts the real program and waits
        windows = os.environ.get("SYSTEMROOT", r"C:\Windows")
        kill = [
            os.path.join(windows, "System32", "taskkill.exe"),
            "/T",
            "/F",
            "/PID",
            str(proc.pid),
        ]
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            subprocess.run(kill, capture_output=True, timeout=5)
        proc.kill()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        return False
    until = time.monotonic() + LET_GO  # what was killed may take a moment to go
    while os.name == "posix":
        try:
            os.killpg(proc.pid, 0)
        except ProcessLookupError:
            break
        except PermissionError:  # another user's, or on macOS one that is just ending
            pass
        if time.monotonic() > until:
            return False
        time.sleep(0.005)
    return True


def _kept(data: bytes, size: int, cap: int, scrubber) -> tuple[str, bool]:
    """The output kept under the cap, decoded, and whether any was dropped.

    The cut is decided in raw coordinates, before scrubbing (C8): at the cap, moved back to
    the start of any registered value that straddles it. `data` holds the first cap + L
    bytes, L being the longest registered form, so a value starting before the cap is whole
    in it and seen. Cutting blind and scrubbing after would leave the head of a straddling
    value; scrubbing first and cutting the shrunken text would keep one read only in part;
    moving the cut forward would show text past the cap, where two overlapping values can
    defeat the scrubber's leftmost match."""
    charset = decoding.of_output(data, lambda text: len(scrubber.spans(text)))
    if size <= cap:
        return data.decode(charset, "replace"), False
    decoder = codecs.getincrementaldecoder(charset)("replace")
    head = decoder.decode(data[:cap])  # whole characters before the cap; a split one waits
    text = head + decoder.decode(data[cap:], final=True)
    cut = scrubber.whole_cut(text, len(head))
    return text[:cut], cut < len(text) or size > len(data)


def _refused(spec: CommandSpec, n: int, arg: str) -> str:
    """Why the command's rules refuse argument `n`, or "". Each refused argument is named,
    so a model can drop the ones that are wrong: told only "an argument is not allowed", a
    4B model kept the same one in every retry (eval command-stdin-value, 2026-12-20). The
    text is the model's own; the observation is scrubbed like any other.

    An allow pattern must match the whole argument: under a search, `$` also matches before
    a final newline and `^a|b$` matches any argument starting with a. A deny pattern stays a
    search, since matching anywhere is what keeps a deny list broad
    (docs/sdlc/allow-args-fullmatch/spec.md)."""
    shown = f"argument {n} {arg[:60] + ('...' if len(arg) > 60 else '')!r}"  # no JSON escapes
    if spec.allow_args and not any(re.fullmatch(p, arg) for p in spec.allow_args):
        if arg in spec.args_prefix:  # a small model repeats what the command already passes
            return f"{shown}: {spec.name} already passes it, so leave it out"
        allowed = ", ".join(spec.allow_args)
        return f"{shown}: each argument must match one of these in full: {allowed}"
    if any(re.search(p, arg) for p in spec.deny_args):
        return f"{shown}: refused for {spec.name}"
    return ""


def _recorder(spec: CommandSpec, argv: list[str], sent: dict, keys: dict, ctx):
    """What writes a line of the user's history for a run handed a value to keep (ask-for-a-key
    K3), given how it ended: which program, with which arguments, since they say where the
    value was put. `sent` is the value on stdin, by name; `keys` an env file's, which get one
    line together. Every line of a run has its id, and the last one counts."""
    history = ctx.state.get("history")
    # kubectl reads its own sign-in there, and keeps nothing. Other programs take a value to store that way
    if " --kubeconfig /dev/stdin " in f" {' '.join(spec.args_prefix).replace('=', ' ')} ":
        sent = {}
    if history is None or not (sent or keys):
        return lambda outcome: None
    where = _where([os.path.basename(spec.path), *argv], ctx.scrub_all)
    lines = []
    for key, value in sent.items():
        entry = split_key(key)
        public = entry is not None and entry[1] in ctx.config.envfiles[entry[0]].public_keys
        lines.append((key, {"fingerprint": None if public else history.fingerprint(value)}))
    if keys:
        public = ctx.config.envfiles[spec.env_file.file].public_keys
        marks = {k: None if k in public else history.fingerprint(v) for k, v in keys.items()}
        lines.append((spec.env_file.file, {"keys": marks}))
    run = pysecrets.token_hex(4)

    def record(outcome: str) -> None:
        for key, more in lines:
            history.add("sent", key, where, outcome=outcome, known=ctx.scrub_all,
                        command=spec.name, run=run, **more)  # fmt: skip

    return record


def _used(spec: CommandSpec, argv: list[str], ctx):
    """The run's entry in the record of uses, when it is handed a key (direct-calls U3): by
    `env` too, which the history has no line for, since nothing is kept there. One the user
    types each run is a key as well, by the name its dialog asked for."""
    keys = {*spec.takes, *filter(None, [spec.stdin_prompt])}
    if not keys:
        return _Unused()
    if spec.ssh:  # the line as the shell there gets it
        program = f"ssh {spec.ssh.server}"
        line = f"{program} {_where(argv, ctx.scrub_all, lines.quoted)}"
    else:
        program = os.path.basename(spec.path)
        line = _where([program, *argv], ctx.scrub_all)
    return ctx.uses.start("run_command", keys, ctx.scrub_all, command=line, program=program)


def _counted(spec: CommandSpec, ctx: ToolContext) -> list:
    """A run counts as a change of each key it gets: mi can't see what the program does (key-caps C7)."""
    given = [ctx.policy.specs[name] for name in sorted(spec.takes) if name in ctx.policy.specs]
    return [(key, kind) for key in given for kind in ("uses", "changes")]


class _Unused:
    def end(self, outcome: str) -> None:
        """A command that was handed no key has no entry."""


def _where(argv: list[str], scrubber, quote=shlex.quote) -> str:
    """The command line for the history, whole: cut short, a hostile model could hide the real
    target behind decoys. Scrubbed before it is quoted, since quoting can change a value.

    Values are looked for in the line as it was given, before any is taken out: one may span
    arguments, and taking out another first would leave the rest of it. Each argument loses
    its own part, so the others keep their quotes."""
    line = " ".join(argv)
    hidden, clean, at = scrubber.spans(line), [], 0
    for arg in argv:
        end, text = at + len(arg), ""
        for start, stop in hidden:
            if start < end and stop > at:
                text += line[at : max(at, start)] + REDACTED
                at = min(stop, end)
        clean.append(scrubber.scrub(text + line[at:end]))  # and what only looks like a key
        at = end + 1
    plain = " ".join(clean)
    whole = scrubber.scrub(plain)  # and what does so only beside its label
    if whole != plain:
        return whole
    # the mark for a scrubbed value needs no quotes of its own
    bare = [arg.replace(REDACTED, "_") for arg in clean]
    return " ".join(a if quote(b) == b else quote(a) for a, b in zip(clean, bare, strict=True))


class RunCommand(Tool):
    name = "run_command"
    description = (
        "Run one of the configured commands with arguments. Secrets are provided to it "
        "automatically; never put secrets in args."
    )
    accepts_secrets = True
    # The local model isn't offered a command on another machine: nobody has measured what a small one
    # writes for a shell. call_command, whose caller wrote the line itself, turns it on
    over_ssh = False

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
        if spec is None or (spec.ssh and not self.over_ssh):
            raise ToolError("unknown_command", "no such command is configured")
        if spec.ssh and (problem := ssh.supported()):
            raise ToolError("not_supported", problem)
        argv = list(args.get("args") or [])
        if any(web.placeholders(arg) for arg in argv):
            raise ToolError(
                "secret_in_args", "secrets cannot go in arguments (other users can see argv)"
            )
        if spec.arg_count not in (-1, len(argv)):
            takes = (f"exactly {spec.arg_count} argument(s), and got {len(argv)}" if spec.arg_count
                     else "no arguments; leave args empty")  # fmt: skip
            raise ToolError("arg_not_allowed", f"not allowed: {spec.name} takes {takes}")
        refused = [why for n, arg in enumerate(argv, 1) if (why := _refused(spec, n, arg))]
        if refused:
            raise ToolError("arg_not_allowed", "not allowed: " + "; ".join(refused))
        if spec.ssh:
            ssh.check_words(argv)
        line = lines.line_of(argv)
        other = lines.must_ask(spec, line)
        ctx.policy.check_literals([(arg, "args") for arg in argv], "", None)
        from mi_bot.config import is_batch_file

        if spec.ssh:
            [ssh.program(name) for name in ssh.needs(spec.ssh)]
        elif is_batch_file(spec.path):
            raise ToolError(
                "command_refused", "batch files are not run (cmd.exe re-parses arguments)"
            )
        elif not os.path.isfile(spec.path):
            raise ToolError("command_missing", f"{spec.path} does not exist")
        if spec.env_file is not None:
            prefix = tuple(arg.replace(ENV_FILE_MARK, "/dev/stdin") for arg in spec.args_prefix)
        else:
            prefix = spec.args_prefix
        ctx.uses.may(of=Thing("commands", spec.name))  # nobody is asked about what is locked
        ctx.uses.caps.check(_counted(spec, ctx))  # nor about what a limit refuses
        typed = None
        if spec.stdin_prompt is not None:  # the value dialog is the run's confirmation (P6)
            typed = self._typed(spec, prefix, argv, ctx)
        elif spec.confirm or other:  # before any secret is fetched (P4 step 3)
            self._ask(spec, prefix, argv, ctx)
        _GOING.add(ctx.cancel)
        # a socket's path has to be short, so ssh gets a folder where a runtime's is
        workdir = str(new_runtime_dir()) if spec.ssh else tempfile.mkdtemp(prefix="mi-cmd-")
        try:
            if spec.ssh:
                return self._over_ssh(spec, argv, line, workdir, ctx)
            env = environment(spec, workdir)
            for var, secret in spec.env.items():
                ctx.policy.spec(secret)  # must be authorized for this task
                if ctx.broker is None:
                    raise ToolError("no_secrets", "this tool cannot receive secrets")
                env[var] = ctx.broker.get(secret, self.name, spec.name)
            stdin, handed, sent, keys = None, None, {}, {}
            if typed is not None:
                stdin, sent = typed.encode("utf-8"), {spec.stdin_prompt: typed}
            if spec.stdin is not None:  # one secret's bare value, after the env secrets (P4)
                value = self._stdin_value(spec, ctx)
                stdin, sent = value.encode("utf-8"), {spec.stdin: value}
            if spec.env_file is not None:  # after the env secrets (C3)
                text, handed, keys = self._env_file(spec, env, ctx)
                stdin = stdin if text is None else text  # one or the other: config sees to it
            record = _recorder(spec, [*prefix, *argv], sent, keys, ctx)
            obs = self._recorded(spec, [*prefix, *argv], record, ctx, lambda: self._exec(
                [spec.path, *prefix, *argv], env, workdir, ctx, spec.timeout_seconds, stdin
            ))  # fmt: skip
            if handed is not None:
                obs["env_file"] = handed  # names only
            if spec.stdin is not None or typed is not None:
                obs["stdin"] = spec.stdin or "typed"  # the name only (P8)
            # the exit code stays a number, also when a key is that number: it says if it failed
            return ctx.scrub_hidden.scrub(obs) | {"exit_code": obs["exit_code"]}
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
            _GOING.discard(ctx.cancel)

    def _over_ssh(
        self, spec: CommandSpec, argv: list[str], line: str, folder: str, ctx: ToolContext
    ) -> dict[str, Any]:
        """The run on another machine: how mi signs in there is ssh.py's, and the rest is as it is
        for any program."""
        login = ssh.Login(spec, folder, min(spec.timeout_seconds, ctx.remaining()))
        secret = spec.ssh.secret
        ctx.policy.spec(secret)  # must be authorized for this task
        for text in login.take(ctx.broker.get(secret, self.name, spec.name)):
            for scrubber in (ctx.scrub_all, ctx.scrub_hidden):
                scrubber.add(secret, text, literal=False)

        def run() -> dict[str, Any]:
            obs = self._exec(login.argv(line), ssh.environment(folder), folder, ctx,
                             spec.timeout_seconds, login=login)  # fmt: skip
            if not obs.get("timed_out") and (failed := login.failed(obs)):
                code, why, needs_user = failed
                if code != "ssh_failed" or needs_user:  # it never got as far as the program
                    ctx.ran_command, ctx.state["ended"] = False, code
                    raise (NeedsUser if needs_user else ToolError)(code, why)
                obs |= {"failed": code, "why": why}
            return obs

        obs = self._recorded(spec, argv, lambda ended: None, ctx, run)
        return ctx.scrub_hidden.scrub(obs) | {"exit_code": obs["exit_code"]}

    def _recorded(self, spec: CommandSpec, argv: list[str], record, ctx: ToolContext, run):
        """`run`, between its start and its end in the user's records."""
        ctx.uses.caps.take(_counted(spec, ctx))
        use = _used(spec, argv, ctx)
        record("started")  # before the program has the value: mi may be killed meanwhile
        ran, ctx.ran_command = ctx.ran_command, False
        try:
            # a dialog was open, perhaps, or recording had to wait: cancelled meanwhile, or locked?
            ctx.require_time()
            ctx.uses.may(of=Thing("commands", spec.name))
            obs = run()
        except BaseException as exc:
            ended = "cancelled" if isinstance(exc, Cancelled) else "no_answer"
            if not ctx.ran_command:
                ended = ctx.state.pop("ended", "not_started")
            if ended != "no_answer":  # the history's "started" says that already
                record(ended)
            use.end(ended)
            raise
        finally:
            ctx.ran_command = ctx.ran_command or ran
        ended = (
            "timed_out" if obs.get("timed_out") else obs.get("failed", f"exit {obs['exit_code']}")
        )
        record(ended)
        use.end(ended)
        return obs

    def _ask(
        self, spec: CommandSpec, prefix: tuple[str, ...], argv: list[str], ctx: ToolContext
    ) -> None:
        """The run dialog (P5): the whole invocation, asked each run, never remembered."""
        from mi_bot import confirm

        if spec.ssh:
            details, brief = confirm.remote_text(spec, lines.line_of(argv))
        else:
            details = confirm.command_text(spec.path, [*prefix, *argv], spec.stdin, spec.env,
                                           spec.env_file, real_home=spec.real_home)  # fmt: skip
            brief = confirm.command_brief(spec, prefix, argv)
        if not confirm.fits(confirm.message(spec.name, self.name, details)):
            raise ToolError(
                "confirm_too_long",
                f"the run dialog shows the whole command or nothing, and this one would be over "
                f"{confirm.MAX_TEXT} characters or {confirm.MAX_LINES} lines; {spec.name}'s "
                f"{'allow_lines' if spec.ssh or spec.allow_lines else 'allow_args'} can keep its "
                "arguments shorter",
            )
        ask = ctx.state.get("os_confirm")
        answer = ask(spec.name, self.name, details, brief) if ask else None
        if ctx.log:
            status = {True: "ok", None: "needs_user"}.get(answer, "denied")
            ctx.log.event("confirm", task_id=ctx.task_id, tool=self.name, status=status)
        if answer is True:
            return
        raise ConfirmationDenied(
            "the user did not approve this run of " + spec.name
            if answer is False
            else f"{spec.name} asks before each run (confirm), and no dialog here can show "
            "the whole command: on Linux install zenity, or set confirm = false for it"
        )

    def _typed(
        self, spec: CommandSpec, prefix: tuple[str, ...], argv: list[str], ctx: ToolContext
    ) -> str:
        """The value dialog (P6): the whole invocation, as the run dialog shows it, and a
        hidden field. The value is passed as typed (F5) and registered for redaction with
        its trimmed form, never for the literal check, as `envfile set`'s value is."""
        from mi_bot import confirm

        label = spec.stdin_prompt
        details = confirm.command_text(spec.path, [*prefix, *argv], None, spec.env, spec.env_file,
                                       real_home=spec.real_home, typed=True)  # fmt: skip
        # why it is asked for: the task's words, when an agent wrote them
        by_agent = getattr(ctx.state.get("history"), "by", "") == "agent"
        text = confirm.value_text(label, details, ctx.state.get("task") if by_agent else "",
                                  ctx.state.get("task_heading", "The task"))  # fmt: skip
        if not confirm.fits(text):  # the command matters more than the task
            text = confirm.value_text(label, details)
        if not confirm.fits(text):
            raise ToolError(
                "confirm_too_long",
                f"the value dialog shows the whole command or nothing, and this one would be "
                f"over {confirm.MAX_TEXT} characters or {confirm.MAX_LINES} lines; "
                f"{spec.name}'s allow_args can keep its arguments shorter",
            )
        ask = ctx.state.get("prompt_command")
        brief = confirm.command_brief(spec, prefix, argv, typed=True)
        value, code, status = None, "no_prompt", "needs_user"
        try:
            value = ask(label, text, brief) if ask else None
            if value is not None:
                code, status = "", "ok"
        except confirm.PromptCancelled:
            code, status = "cancelled", "denied"
        except confirm.PromptsDiffer:
            code, status = "prompts_differ", "denied"
        except confirm.PromptCut:
            code, status = "more_than_one_line", "denied"
        if ctx.log:
            ctx.log.event("confirm", task_id=ctx.task_id, tool=self.name, status=status)
        if code == "cancelled":
            raise NeedsUser(code, f"the value dialog for {spec.name} was cancelled or timed "
                            "out; nothing ran")  # fmt: skip
        if code == "prompts_differ":
            raise NeedsUser(code, "the two values typed differ; nothing ran")
        if code == "more_than_one_line":
            raise NeedsUser(code, f"{confirm.PromptCut()}. Nothing ran")
        if not isinstance(value, str):
            raise NeedsUser(
                "no_prompt",
                f"{spec.name} takes a value typed each run, and no dialog here can ask for it: "
                "on Linux install zenity, or give the task with `mi run` in a terminal",
            )
        trimmed = value.strip()
        if len(trimmed) < MIN_TYPED:  # whole or trimmed: under 4, it can't be redacted (F2)
            raise NeedsUser(
                "value_too_short",
                f"a value typed for {spec.name} must be {MIN_TYPED} characters or more, "
                "trimmed of spaces, or it could come back unredacted; nothing ran",
            )
        ctx.scrub_all.add("typed_value", value, literal=False)  # its trimmed form too (P7)
        ctx.scrub_hidden.add("typed_value", value, literal=False)
        return value

    def _stdin_value(self, spec: CommandSpec, ctx: ToolContext) -> str:
        """The value the command reads on stdin (P7): fetched as an `env` secret is, through
        the broker, which checks it is the task's, asks its confirm and registers it, with the
        form a program that trims what it reads may print back."""
        ctx.policy.spec(spec.stdin)  # must be authorized for this task
        if ctx.broker is None:
            raise ToolError("no_secrets", "this tool cannot receive secrets")
        return ctx.broker.get(spec.stdin, self.name, spec.name)

    def _env_file(
        self, spec: CommandSpec, env: dict[str, str], ctx: ToolContext
    ) -> tuple[bytes | None, dict[str, Any], dict[str, str]]:
        """Hand the command its [envfiles] entry (part3-spec.md S5-S7): the text for its
        stdin, or its keys as variables in `env`. The broker registers every value of the
        file first. Returns the stdin text (None with via = "env"), the observation's env_file
        block, which holds names only, and each value handed over, for the history."""
        from mi_bot import envfiles

        use = spec.env_file
        if ctx.broker is None:
            raise ToolError("no_secrets", "this tool cannot receive secrets")
        file = ctx.broker.env_file(use.file, self.name, spec.name)
        stdin = None
        if use.via == "stdin":
            keys = file.keys()
            for key in keys:
                file.check(key)  # value_unreadable: the program reads every value
            stdin = envfiles.blanked(file).encode("utf-8")
        else:
            keys = list(use.keys or file.keys())
            for key in keys:
                if file.final(key) is None:
                    raise ToolError("env_file_key_missing", f"{use.file}'s env file has no {key}")
                if sets_variable(spec, key):  # a listed key was refused at load already
                    raise ToolError(
                        "env_file_key_refused",
                        f"{key} in {use.file}'s env file would replace a variable mi sets for "
                        f"{spec.name}; list the keys it needs in its env_file keys",
                    )
            env.update({key: file.value(key) for key in keys})  # value_unreadable
        # each key handed over is a use, as NAME.KEY too: a task that names one is satisfied
        # by a run that exits 0 (C10)
        for key in keys:
            ctx.broker.note_use(f"{use.file}.{key}")
        public = ctx.config.envfiles[use.file].public_keys
        return stdin, {
            "file": use.file, "keys": keys, "public_keys": [k for k in keys if k in public],
        }, {key: file.value(key) for key in keys}  # fmt: skip

    def _exec(
        self, argv, env, cwd, ctx: ToolContext, timeout: int, stdin: bytes | None = None, login=None
    ) -> dict[str, Any]:
        """`login`: what has to be there while the program runs (ssh.Login)."""
        if login is None:
            return self._ran(argv, env, cwd, ctx, timeout, stdin)
        with login.open(ctx) as more:
            return self._ran(argv, env | more, cwd, ctx, timeout, stdin)

    def _ran(
        self, argv, env, cwd, ctx: ToolContext, timeout: int, stdin: bytes | None
    ) -> dict[str, Any]:
        ctx.require_time()  # what was there to do first took a while: cancelled meanwhile?
        cap = ctx.config.limits.command_output_bytes
        keep = cap + ctx.scrub_all.max_bytes()  # every value starting before the cap, whole
        posix = os.name == "posix"
        proc = subprocess.Popen(
            argv, env=env, cwd=cwd, stdout=subprocess.PIPE,
            stdin=subprocess.DEVNULL if stdin is None else subprocess.PIPE,
            stderr=subprocess.PIPE, start_new_session=posix,
            creationflags=0 if posix else subprocess.CREATE_NEW_PROCESS_GROUP,
        )  # fmt: skip
        try:
            ctx.ran_command = True
            out: list[bytes] = []
            err: list[bytes] = []
            sizes: tuple[list[int], list[int]] = ([], [])
            reads = ((proc.stdout, keep, out, sizes[0]), (proc.stderr, keep, err, sizes[1]))
            threads = [threading.Thread(target=_reader, args=a, daemon=True) for a in reads]
            if stdin is not None:  # a pipe, filled by a thread: the program reads as it goes (C4)
                fill = threading.Thread(target=_writer, args=(proc.stdin, stdin), daemon=True)
                threads.append(fill)
            for t in threads:
                t.start()
            timed_out = not _ended(proc, max(0.1, min(timeout, ctx.remaining())), ctx.cancel)
            gone = _stop(proc) if timed_out else True
            _read_out(threads, ctx.cancel)
        except BaseException:  # cancelled, or mi itself is told to stop, from its first moment on
            ctx.state["still_running"] = not _stop(proc)
            raise
        # its output may end anywhere, in the first part of a value too: mi stopped it, or what it
        # left running still writes
        cut_off = timed_out or not all(sizes)
        obs: dict[str, Any] = {"exit_code": proc.returncode}
        truncated = False
        for name, chunks, size in (("stdout", out, sizes[0]), ("stderr", err, sizes[1])):
            data = b"".join(chunks)
            # a reader still blocked (a grandchild holding the pipe) never counted: judge by
            # what it kept
            text, dropped = _kept(data, size[0] if size else len(data), cap, ctx.scrub_all)
            obs[name] = ctx.scrub_all.whole_tail(text) if cut_off or dropped else text
            truncated = truncated or dropped or obs[name] != text
        if timed_out:
            obs["timed_out"] = True
        if not gone:
            obs["still_running"] = True
        if truncated:
            obs["truncated"] = True
        return obs
