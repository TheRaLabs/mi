"""`call_command`: one run of a configured command, for an agent that knows the arguments it
wants (docs/sdlc/next-asks/spec.md C). No model runs. `call_api`'s sibling (calling.py).

The run goes through `run_command`'s own code, so every check is the one a task has: the rules
for the arguments, the dialog, the record of uses, the history and the scrubber. What is new is
who writes the arguments. An agent may be prompt-injected and here it controls them exactly, so a
command that doesn't limit them asks the user first, where the config doesn't say otherwise.
"""

from __future__ import annotations

import dataclasses
import math
import secrets as pysecrets
import threading
from typing import Any

from mi_bot import confirm, faults
from mi_bot.calling import check_unchanged
from mi_bot.config import CommandSpec, Config
from mi_bot.policy import EgressPolicy, PolicyError
from mi_bot.scrub import Scrubber, ScrubResult
from mi_bot.secrets.base import GivenUp, SecretError
from mi_bot.secrets.broker import SecretBroker
from mi_bot.tools.base import Cancelled, ToolContext, ToolError
from mi_bot.tools.run_command import RunCommand

ARGS = {"command", "args", "reason"}
MAX_ARGS, MAX_ARG = 32, 500  # as many, and as long, as a task's model may write


class CallCommand(RunCommand):
    """`run_command`, by its own name: its dialogs and the record go by that."""

    over_ssh = True

    def __init__(self, service, config: Config):
        self.service, self.config = service, config

    def _exec(
        self, argv, env, cwd, ctx: ToolContext, timeout, stdin=None, login=None
    ) -> dict[str, Any]:
        """Every question is answered and every value read, and the program starts next: it takes
        its place, and only now, so a dialog holds none (C5)."""
        spec = ctx.config.commands[ctx.state["command"]]
        with self.service.in_flight():
            ctx.require_time()  # it may have waited for the place, and been cancelled meanwhile
            check_unchanged(self.service, self.config, spec.takes, "run", spec.name)
            return super()._exec(argv, env, cwd, ctx, timeout, stdin, login)


def call(service, args: Any, cancel: threading.Event | None = None) -> dict[str, Any]:
    from mi_bot.service import contract

    config, scrub = service.config, Scrubber(service.config.security.scrub_high_entropy)
    hidden, result = Scrubber("off"), ScrubResult()  # `result` counts what is taken out
    status, summary, data = _call(service, config, scrub, hidden, result, args,
                                  cancel or threading.Event())  # fmt: skip
    clean = scrub.scrub({"summary": summary, "data": data}, result)
    # mi's own word and the program's number, whatever a value happens to be
    clean["data"] |= {k: data[k] for k in ("error", "exit_code") if k in data}
    if "exit_code" in data:
        clean["data"]["mi"] = {"redactions": result.count + hidden.tally.count}
    return contract(status, clean["summary"], clean["data"])


def _call(
    service,
    config: Config,
    scrub: Scrubber,
    hidden: Scrubber,
    result: ScrubResult,
    args: Any,
    cancel: threading.Event,
) -> tuple[str, str, dict[str, Any]]:
    from mi_bot.agent import RESULT_CHARS, authorize

    broker = ctx = None
    try:
        person = service.caller == "person"
        spec, given, reason = _checked(config, args, person)
        name = spec.name
        if not person:
            spec = dataclasses.replace(spec, confirm=spec.asks_directly)
        # this command alone, and only what it is handed
        only = dataclasses.replace(config, commands={name: spec})
        names, specs, entries = authorize(config, spec.takes, person)
        task_id, kw = pysecrets.token_hex(8), service.runner_kw
        broker = SecretBroker(config, service.stores, names, scrub, service.confirm, service.log,
                              task_id, hidden=hidden, specs=specs, entries=entries,
                              record=service.uses)  # fmt: skip
        policy = EgressPolicy(config, scrub, names, kw.get("resolver"), specs)
        # no deadline: each wait in it ends by itself (a dialog, a store, the queue, the program)
        ctx = ToolContext(only, policy, broker, scrub, hidden, math.inf, task_id, service.uses,
                          cancel, service.log)  # fmt: skip
        ctx.state.update(command=name, os_confirm=service.confirm, history=service.history,
                         prompt_command=kw["prompt_command"], task=reason,
                         task_heading="Why")  # fmt: skip
        data = CallCommand(service, config).run({"command": name, "args": given}, ctx)
        code = data["exit_code"]
        data = scrub.scrub(data, result) | {"exit_code": code}
        for stream in ("stdout", "stderr"):  # after the scrub: cut first, half a value is no match
            if len(data[stream]) > RESULT_CHARS:
                data |= {stream: data[stream][:RESULT_CHARS], "truncated": True}
        if data.get("timed_out"):
            said = (
                f"{name} ran past its timeout_seconds. {_stopped(spec, data.get('still_running'))}"
            )
            return "error", f"{said}, so check before you repeat it", {**data, "error": "timed_out"}
        if "failed" in data:
            return "error", data.pop("why"), {**data, "error": data.pop("failed")}
        partly = "It may have done part of its work, so check before you repeat it"
        if code != 0:
            said = f"{name} failed: exit_code, stdout and stderr say how. {partly}"
            return "error", said, {**data, "error": "exit_nonzero"}
        return "ok", f"{name} ran without an error", data
    except (PolicyError, ToolError) as exc:
        status, why, code = "error", str(exc), exc.code
    except (Cancelled, GivenUp):
        status, why, code = "error", "the call was cancelled", "cancelled"
    except SecretError as exc:
        status, why, code = "needs_user" if exc.needs_user else "error", str(exc), exc.code
    except OSError as exc:  # not runnable, say; its text may quote an argument
        status, why, code = "error", f"the program failed to run ({faults.why(exc)})", "not_run"
    except Exception as exc:  # noqa: BLE001 - a bug must not leak a message or kill the server
        status, why, code = "error", f"internal error ({type(exc).__name__})", "internal"
    finally:
        if broker is not None:
            broker.wipe()
    if ctx is not None and ctx.ran_command:
        why += f". The program had started. {_stopped(spec, ctx.state.get('still_running'))}"
    elif code == "cancelled" and status == "error":
        why += ", and nothing ran"
    return status, why, {"error": code}


def _stopped(spec: CommandSpec, still_running: bool | None) -> str:
    """What became of a program that mi didn't wait for. Ending `ssh` ends nothing on the server."""
    if spec.ssh:
        return f"mi closed the connection, but it may still be running on {spec.ssh.host}"
    if still_running:
        return "mi couldn't stop it, since it runs as another user, so it may still be running"
    return "It was stopped, and may have done part of its work"


def _checked(config: Config, args: Any, person: bool) -> tuple[CommandSpec, list[str], str]:
    """The command, its arguments and the reason, or why not. What the command itself allows is
    `run_command`'s to say."""

    def bad(why: str) -> ToolError:
        return ToolError("bad_args", why)

    if not isinstance(args, dict):
        raise bad("arguments must be an object")
    if unknown := set(args) - ARGS:
        raise bad(f"unknown argument(s): {', '.join(sorted(map(repr, unknown)))}")
    name, given, reason = args.get("command"), args.get("args"), args.get("reason")
    if not isinstance(name, str) or not name:
        raise bad("`command` is the name of a configured command, as list_secrets shows it")
    given = [] if given is None else given
    if not isinstance(given, list) or not all(isinstance(arg, str) for arg in given):
        raise bad("`args` is a list of texts, one for each argument")
    if len(given) > MAX_ARGS or any(len(arg) > MAX_ARG for arg in given):
        raise bad(f"`args` has at most {MAX_ARGS} arguments of {MAX_ARG} characters")
    if odd := [n for n, arg in enumerate(given, 1) if not _givable(arg)]:
        raise bad(f"argument {odd[0]} holds a character no program can be given")
    if reason is not None and (not isinstance(reason, str) or len(reason) > confirm.MAX_WORDS):
        raise bad(f"`reason` is text of at most {confirm.MAX_WORDS} characters")
    if name not in config.commands:
        from mi_bot.launch import mi_shell

        where = f": `{mi_shell()} commands list`" if person else "; list_secrets"
        raise ToolError(
            "unknown_command", f"no command named {name[:60]!r} is configured{where} shows them"
        )
    return config.commands[name], given, (reason or "").strip()


def _givable(arg: str) -> bool:
    try:
        arg.encode()  # half of a surrogate pair, which JSON can hold
    except UnicodeEncodeError:
        return False
    return "\0" not in arg


def listed(config: Config, spec: CommandSpec) -> dict[str, Any]:
    """What an agent needs to write the arguments itself (C7), for list_secrets."""
    sources = {**config.secrets, **config.envfiles}
    asks = [config.security.confirm_all or sources[n.partition(".")[0]].confirm for n in spec.takes]
    lines = {
        "allow_lines": list(spec.allow_lines), "deny_lines": list(spec.deny_lines),
        "other_lines": "ask" if spec.ask_other else "refused" if spec.allow_lines else "",
    }  # fmt: skip
    said = {
        **{k: v for k, v in lines.items() if v},
        "call_command_asks": spec.asks_directly or any(asks),
    }
    if spec.ssh:  # the rest is about a program here
        return {"runs_on": spec.ssh.host, "secrets": sorted(spec.values)} | said
    # a fixed argument that looks like a key is one the user put there in place of `env`
    fixed = Scrubber("redact").scrub(list(spec.args_prefix))
    return {
        "secrets": sorted(spec.values), "env": dict(spec.env),
        "stdin": {"prompt": spec.stdin_prompt} if spec.stdin_prompt else spec.stdin,
        "real_home": spec.real_home, "confirm": bool(spec.confirm),
        "args_prefix": fixed, "allow_args": list(spec.allow_args),
        "deny_args": list(spec.deny_args),
        "arg_count": None if spec.arg_count == -1 else spec.arg_count,
    } | said  # fmt: skip
