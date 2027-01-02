"""The TaskRunner: one task, one fresh context, a bounded loop of schema-constrained steps.

    caller ─▶ run(TaskRequest) ─▶ [lock] ─▶ runtime.session() ─▶ step loop ─▶ contract
                                                      │
                     each step: prompt ─▶ model (json_schema) ─▶ validate ─▶ retry ≤ 2
                                ─▶ tool (policy, broker, scrubber) ─▶ observation

Everything returned goes through the task's scrubber first, and the broker is wiped in a
`finally`, whatever happened. Safety never depends on what the model chooses.
"""

from __future__ import annotations

import json
import re
import secrets as pysecrets
import threading
import time
from dataclasses import dataclass, field, replace
from typing import Any
from urllib.parse import urlsplit

from mi_bot import budget, envfiles, prompts
from mi_bot.certs import CertError
from mi_bot.checking import rejected, rejected_sentence
from mi_bot.config import NAME_RE, Config, SecretSpec, entry_urls, split_key
from mi_bot.exchange import Tokens
from mi_bot.log import EventLog, error_code
from mi_bot.policy import EgressPolicy, PolicyError, Resolver, norm_host
from mi_bot.presets import PRESETS
from mi_bot.runtime.client import ModelError
from mi_bot.runtime.llamacpp import RuntimeStartError, with_fix
from mi_bot.schema import validate
from mi_bot.scrub import Scrubber, ScrubResult
from mi_bot.secrets.base import SecretError, SecretStore
from mi_bot.secrets.broker import Confirm, SecretBroker
from mi_bot.tools import Tool, ToolContext, ToolError, load_tools
from mi_bot.tools.base import Cancelled, Catalog
from mi_bot.tools.envfile import names_an_env_file, names_entry
from mi_bot.tools.web import placeholders
from mi_bot.uses import Uses

MAX_RETRIES = 2
RESULT_CHARS = 64 * 1024
_MI_CODE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


@dataclass
class TaskRequest:
    task: str
    context: dict[str, Any] | None = None
    secrets: list[str] | None = None
    max_steps: int | None = None
    cancel: threading.Event = field(default_factory=threading.Event)


@dataclass
class Outcome:
    status: str
    summary: str
    data: dict[str, Any] = field(default_factory=dict)
    finished_by: str | None = None  # "repeat": mi ended the task on a repeated write (B2)


@dataclass
class Tally:
    """How the task's tool calls ended, and where the model sent its secrets."""

    ok: int = 0
    failed: int = 0
    blocked: int = 0
    used: set[str] = field(default_factory=set)  # secrets that reached a call that succeeded
    # (name, site): a secret the model put in a call to that site's URL, whatever became of it
    aimed: set[tuple[str, str]] = field(default_factory=set)
    # (name, site): a secret whose name the model wrote as a header's value in such a call
    named_in_header: set[tuple[str, str]] = field(default_factory=set)
    # (name, site): a secret the broker handed to a call to that site's URL that succeeded.
    # A form's action may be on another host; the call the model aimed is what counts.
    reached: set[tuple[str, str]] = field(default_factory=set)
    # every site the model aimed a call at, or a request went to: a form's action, a redirect
    called: set[str] = field(default_factory=set)
    unseen: bool = False  # a configured command ran, and may have gone to any site


@dataclass
class Trace:
    """What happened, for evals and tests. Never logged, never returned to callers."""

    messages: list[list[dict[str, str]]] = field(default_factory=list)
    raw_outputs: list[str] = field(default_factory=list)
    actions: list[dict[str, Any]] = field(default_factory=list)
    tool_errors: list[str] = field(default_factory=list)
    retries: int = 0
    tokens_per_second: list[float] = field(default_factory=list)
    pre_scrub: dict[str, Any] | None = None
    # index into actions -> what mi added to that call ({"secret", "tool", "to"})
    attached: dict[int, list[dict[str, str]]] = field(default_factory=dict)


class TaskRunner:
    def __init__(
        self,
        config: Config,
        runtime,
        stores: dict[str, SecretStore],
        *,
        log: EventLog | None = None,
        confirm: Confirm | None = None,
        resolver: Resolver | None = None,
        ssl_context=None,
        tools: dict[str, Tool] | None = None,
        confirm_write=None,
        prompt_value=None,
        prompt_command=None,
        envfile_ops=None,
        history=None,
        uses: Uses | None = None,
        tokens: Tokens | None = None,
    ):
        self.config = config
        self.runtime = runtime
        self.stores = stores
        self.log = log
        self.confirm = confirm
        self.resolver = resolver
        self.ssl_context = ssl_context
        self.tools = tools if tools is not None else load_tools(config.tools.enabled_plugins)
        # env-file writes: (plan) -> yes/no/None (the CLI's y/N), and (key, file) -> a value
        self.confirm_write = confirm_write
        self.prompt_value = prompt_value
        # a command's typed value (push-one-secret P6): (label, text) -> the value, or None
        # with no way to ask. None here asks no one, so a test can't open a real dialog
        self.prompt_command = prompt_command
        # the env-file operations the caller may run: the config's list, as for an agent,
        # unless the surface says otherwise (a person's `mi ask`: every one). B1.
        self.envfile_ops = frozenset(
            config.security.agent_envfile_ops if envfile_ops is None else envfile_ops
        )
        self.uses = (
            uses if uses is not None else Uses(None, "agent", config=config)
        )  # in memory: tests
        self.tokens = tokens if tokens is not None else Tokens()
        self.history = history  # history.History: where values went; None records nothing
        self._person = history is not None and history.by == "you"  # who asks, and reads the hints
        self._lock = threading.Lock()
        self.last_trace: Trace | None = None

    # ------------------------------------------------------------------ public entry

    def run(self, request: TaskRequest) -> dict[str, Any]:
        task_id = pysecrets.token_hex(8)
        started = time.monotonic()
        trace = Trace()
        self.last_trace = trace
        scrub_all = Scrubber(self.config.security.scrub_high_entropy)
        scrub_hidden = Scrubber("off")
        broker: SecretBroker | None = None
        ctx: ToolContext | None = None
        steps = 0
        tally = Tally()
        self._event("task_start", task_id=task_id)

        def asks(*question) -> bool | None:
            """The task's time stands still while the user reads a question: a late yes still counts."""
            began = time.monotonic()
            try:
                return self.confirm(*question)
            finally:
                if ctx is not None:
                    ctx.deadline += time.monotonic() - began

        confirm = asks if self.confirm else None
        try:
            authorized, specs, entries = authorize(self.config, request.secrets, self._person)
            # before a model is started for nothing, and after that: a client isn't told that a key which isn't its own is locked
            self.uses.may(request.secrets or ())
            broker = SecretBroker(
                self.config, self.stores, authorized, scrub_all, confirm, self.log,
                task_id, hidden=scrub_hidden, specs=specs, entries=entries, record=self.uses,
                tokens=self.tokens,
            )  # fmt: skip
            policy = EgressPolicy(self.config, scrub_all, authorized, self.resolver, specs)
            catalog = self._catalog(authorized, specs, entries)
            catalog.task = request.task
            # an [envfiles] entry counts as one, however many keys its file has
            budget.check_inputs(request.task, request.context, catalog.size())
            deadline = started + self.config.limits.task_seconds
            ctx = ToolContext(
                self.config, policy, broker, scrub_all, scrub_hidden, deadline, task_id,
                self.uses, request.cancel, self.log, self.ssl_context,
            )  # fmt: skip
            context = request.context or {}
            ctx.state.update(
                task=request.task, context=context, os_confirm=confirm,
                cwd=context.get("cwd") if isinstance(context.get("cwd"), str) else None,
                confirm_write=self.confirm_write, prompt_value=self.prompt_value,
                prompt_command=self.prompt_command, history=self.history,
                allowed_envfile_ops=self.envfile_ops,  # "envfile_ops" is the record of what ran
            )  # fmt: skip
            if not self._lock.acquire(timeout=self.config.limits.queue_seconds):
                outcome = Outcome("error", "mi is busy with another task; try again shortly")
            else:
                # The task's time starts when it runs, not while it queued for the lock.
                ctx.deadline = time.monotonic() + self.config.limits.task_seconds
                try:
                    with self.runtime.session() as client, ctx.on_time():
                        outcome, steps = self._loop(request, client, ctx, catalog, trace, tally)
                finally:
                    self._lock.release()
        except budget.BudgetError as exc:
            outcome = Outcome("error", f"input rejected: {exc}")
        except PolicyError as exc:
            if exc.code == "literal_secret":
                # A configured secret the model typed (or copied) itself: end the task rather
                # than let it adjust and retry. Guessable values are never checked at all.
                outcome = Outcome(
                    "error", "stopped: a secret value appeared in model-written content",
                    {"error": "literal_secret"},
                )  # fmt: skip
            else:
                outcome = Outcome("needs_user", str(exc), {"error": exc.code})
        except CertError as exc:
            said = f"{exc}.{_sent_before(ctx)}"
            outcome = Outcome("needs_user", said, {"error": exc.code})
        except SecretError as exc:
            outcome = Outcome(
                "needs_user" if exc.needs_user else "error", str(exc), {"error": exc.code}
            )
        except ModelError as exc:
            said = f"the local model failed ({exc.code})"
            if exc.code == "timeout":
                said = f"the local model gave no answer in time. {_more_time(self.config)}"
            outcome = Outcome("error", said, {"error": exc.code})
        except RuntimeStartError as exc:
            outcome = Outcome("error", f"the local model could not start: {with_fix(str(exc))}")
        except Cancelled:
            outcome = Outcome("error", "the task was cancelled", {"error": "cancelled"})
        except TimeoutError:
            said = f"the task ran out of time. {_more_time(self.config)}"
            outcome = Outcome("error", said, {"error": "timeout"})
        except Exception as exc:  # noqa: BLE001 - a bug must not leak a message or kill the server
            outcome = Outcome(
                "error", f"internal error ({type(exc).__name__})", {"error": "internal"}
            )
        finally:
            if broker is not None:
                broker.wipe()
        person = self._person
        if outcome.status != "ok":  # what config would cover it: never changes the status
            missing = _missing(request.task, self.config, scrub_all)
            if missing:
                said = outcome.summary.rstrip()
                said += "" if said.endswith((".", "!", "?")) else "."
                outcome.data["missing"] = missing
                outcome.summary = f"{said} {_missing_sentence(missing, self.config, person)}"
        refused = rejected(ctx.answers, self.config) if ctx is not None else []
        if refused and outcome.status != "ok":  # why, perhaps: never changes the status (K2)
            said = outcome.summary.rstrip()
            said += "" if said.endswith((".", "!", "?")) else "."
            outcome.summary = f"{said} {rejected_sentence(refused, self.config, person)}"
        trace.pre_scrub = {
            "status": outcome.status,
            "summary": outcome.summary,
            "data": outcome.data,
        }
        result = ScrubResult()
        contract = scrub_all.scrub(trace.pre_scrub, result)
        contract["data"] = contract.get("data") or {}
        # mi's own words survive a registered value that happens to be one (LOG_LEVEL=error):
        # log.STATUSES is closed, so a redacted status would make task_end raise
        contract["status"] = outcome.status
        code = outcome.data.get("error")
        if outcome.status != "ok" and isinstance(code, str) and _MI_CODE.match(code):
            contract["data"]["error"] = code  # set by mi on every path that isn't ok
        # secrets mi added to a call: names, never values. A field name came from the page,
        # so it is scrubbed like any page text, and counted with the result's redactions.
        attached = (
            scrub_all.scrub([{**a, "to": _plain_to(a["to"])} for a in ctx.attached], result)
            if ctx is not None and ctx.attached
            else None
        )
        # a secret's name or its site can hold a value too (`password`)
        named = [{**r, "secret": scrub_all.scrub_text(r["secret"], result),
                  "site": scrub_all.scrub_text(r["site"], result)} for r in refused]  # fmt: skip
        # everything withheld during the task: from observations (tools) and from the result
        withheld = result.count + scrub_hidden.tally.count
        contract["data"]["mi"] = {
            "task_id": task_id, "steps": steps, "redactions": withheld,
            "blocked": tally.blocked, "failed": tally.failed,
        }  # fmt: skip
        if attached:
            contract["data"]["mi"]["attached"] = attached
        if refused:
            contract["data"]["mi"]["rejected"] = named
        if outcome.finished_by:
            contract["data"]["mi"]["finished_by"] = outcome.finished_by
        ops = ctx.state.get("envfile_ops") if ctx is not None else None
        if ops:  # what the env-file tool did: names, resolved paths and codes, never values
            contract["data"]["mi"]["envfile_ops"] = ops
        if result.count and self.log:
            self.log.warning_redacted(task_id, result.count, result.kinds)
        self._event(
            "task_end", task_id=task_id, status=contract["status"], steps=steps,
            duration_ms=int((time.monotonic() - started) * 1000),
        )  # fmt: skip
        return contract

    # ------------------------------------------------------------------ the loop

    def _loop(self, request, client, ctx: ToolContext, catalog: Catalog, trace: Trace, tally):
        max_steps = min(request.max_steps or self.config.limits.max_steps, 12)
        named = _named_in_task(request.task, catalog.secrets)
        ctx.state["named"] = named  # mi's fill picks the named one when two secrets fit
        # and fills a write only at a URL the task points at (tools/attach.py)
        ctx.state["task_urls"] = [  # a sentence's closing "." or ")" is not part of a URL
            url.rstrip(".,;:!?)")  # not "]": an IPv6 host ends in one
            for text in (request.task, *_strings(request.context))
            for url in _URL_IN_TEXT.findall(text)
        ]
        mentions = names_an_env_file(request.task, self.config)
        tools = [
            t
            for t in self.tools.values()
            if t.available(catalog) and (t.name != "envfile" or mentions)
        ]
        names_command = any(
            re.search(rf"(?<![\w-]){re.escape(c)}(?![\w-])", request.task, re.IGNORECASE)
            for c in catalog.commands
        )
        # a command takes the env file the task names, or a key of it: "set myapp's secrets
        # on staging", "set API_KEY on Railway from the myapp env file" (push-one-secret P9)
        takes_named_file = any(
            names_entry(request.task, entry)
            for spec in catalog.commands.values()
            for entry in _entries_taken(spec)
        )
        if (
            mentions
            and not named
            and not names_command
            and not request.secrets
            and not _task_sites(request)
        ):
            # A task about env files that names no site and no secret needs nothing else; a
            # small model offered every tool reached for read_secret first (eval, 2026-12-16),
            # and fill_form for a command's file (eval, 2026-12-19)
            keep = ("envfile", "run_command") if takes_named_file else ("envfile",)
            tools = [t for t in tools if t.name in keep]
        by_name = {t.name: t for t in tools}
        system = prompts.system_prompt(tools)
        first = prompts.task_message(request.task, request.context, catalog)
        history: list[tuple[str, str, str]] = []  # (action json, digest line, observation message)
        seen: dict[str, dict] = {}  # action json -> {"count", "ok"}: the loop breaker's memory
        last_result: Any = None
        framing = getattr(self.runtime, "framing", (64.0, 16.0))
        for step in range(1, max_steps + 1):
            if request.cancel.is_set():
                return Outcome("error", "the task was cancelled", {"error": "cancelled"}), step - 1
            ctx.require_time()
            catalog = self._refresh_catalog(catalog, ctx)
            schema = prompts.step_schema(tools, catalog)
            messages = self._messages(client, system, first, history, framing)
            parsed = self._decide(client, messages, schema, ctx, trace, framing)
            if parsed is None:
                return Outcome("error", "the local model could not produce a valid action",
                               {"error": "invalid_output"}), step  # fmt: skip
            trace.actions.append(parsed)
            action = parsed["action"]
            if action == "finish":
                data = dict(parsed.get("data") or {})
                if parsed.get("return_last_result") and last_result is not None:
                    data["result"] = _cap(ctx.scrub_all.scrub(last_result))
                done = parsed.get("done") is not False
                return _finished(parsed["summary"], done, data, request, named, tally), step
            if action == "refuse":
                return Outcome("error", f"Refused: {parsed['reason']}", {"refused": True}), step
            if action == "ask_user":
                return Outcome("needs_user", parsed["question"], {"question": True}), step
            tool = by_name[action]
            key = json.dumps(parsed, sort_keys=True)
            prior = seen.get(key)
            if prior is not None:
                # Deterministic loop breaker: small models tend to re-issue the same call,
                # whether it failed or already succeeded. Never run it twice.
                prior["count"] += 1
                if prior["count"] >= 3:
                    done = prior["observation"]
                    if prior["ok"] and done and isinstance(done.get("summary"), str):
                        # tier 1 repeats an env-file write that worked rather than finish
                        return _finished_by_repeat(done, request, named, tally), step
                    return Outcome("error", "the local model kept repeating the same call",
                                   {"error": "repeated_call", "result": _cap(ctx.scrub_all.scrub(last_result))}), step  # fmt: skip
                observation = dict(prompts.REPEATED_OK if prior["ok"] else prompts.REPEATED)
                trace.tool_errors.append("repeated_call")
            else:
                mark = len(ctx.attached)
                observation = self._run_tool(tool, parsed["args"], ctx, trace, tally)
                if ctx.attached[mark:]:
                    trace.attached[len(trace.actions) - 1] = ctx.attached[mark:]
                seen[key] = {
                    "count": 1, "ok": "error" not in observation,
                    # kept only for a call a repeat may finish with (B2): its own result,
                    # not whatever ran last
                    "observation": observation if tool.finishes_on_repeat(parsed["args"], ctx)
                    else None,
                }  # fmt: skip
                if "error" not in observation:
                    last_result = observation
            obs_msg = prompts.observation_message(action, observation, budget.OBSERVATION_CHARS)
            line = prompts.digest(parsed, observation)
            history.append((json.dumps(parsed, ensure_ascii=False), line, obs_msg))
        return Outcome("error", "the step limit was reached before the task finished",
                       {"error": "step_limit", "result": _cap(ctx.scrub_all.scrub(last_result))}), max_steps  # fmt: skip

    def _messages(self, client, system, first, history, framing):
        """Build the prompt, compacting history until it fits the context window."""
        for keep_full in (2, 1, 0):
            msgs = [{"role": "system", "content": system}, {"role": "user", "content": first}]
            cutoff = len(history) - keep_full
            digest = [
                f"step {i + 1}: {line}" for i, (_, line, _) in enumerate(history[: max(cutoff, 0)])
            ]
            if digest:
                msgs.append({"role": "user", "content": "Earlier steps: " + "; ".join(digest)})
            for action_json, _, obs in history[max(cutoff, 0) :]:
                msgs.append({"role": "assistant", "content": action_json})
                msgs.append({"role": "user", "content": obs})
            n = budget.count(client, msgs, framing)
            if budget.fits(n.tokens, self.config.runtime.ctx):
                return msgs
        raise budget.BudgetError("the task does not fit in the model's context window")

    def _decide(self, client, messages, schema, ctx: ToolContext, trace: Trace, framing):
        attempt_msgs = list(messages)
        estimate = budget.count(client, attempt_msgs, framing)
        for attempt in range(MAX_RETRIES + 1):
            ctx.require_time()
            timeout = max(1.0, min(self.config.limits.model_seconds, ctx.remaining()))
            trace.messages.append(attempt_msgs)
            result = client.chat(
                attempt_msgs, schema, max_tokens=budget.OUTPUT_RESERVE, timeout=timeout
            )
            if not estimate.exact and result.prompt_tokens:
                # Ollama: fail closed if the estimate was wrong or truncation may have happened.
                if result.prompt_tokens > estimate.tokens or (
                    result.prompt_tokens + budget.OUTPUT_RESERVE >= self.config.runtime.ctx
                ):
                    raise budget.BudgetError("the prompt may have been truncated by the runtime")
            if result.tokens_per_second:
                trace.tokens_per_second.append(result.tokens_per_second)
            trace.raw_outputs.append(result.content)
            self._event("model_call", task_id=ctx.task_id, status="ok",
                        duration_ms=int(result.seconds * 1000))  # fmt: skip
            errors = self._check(result.content, schema, ctx)
            if not errors:
                return json.loads(result.content)
            trace.retries += 1
            self._event("model_call", task_id=ctx.task_id, status="retry")
            attempt_msgs = list(messages) + [
                {"role": "assistant", "content": result.content[:2000]},
                {"role": "user", "content": prompts.retry_message(errors)},
            ]
            if attempt < MAX_RETRIES:
                n = budget.count(client, attempt_msgs, framing)
                if not budget.fits(n.tokens, self.config.runtime.ctx):
                    attempt_msgs = list(messages)
                estimate = budget.count(client, attempt_msgs, framing)
        return None

    def _check(self, content: str, schema, ctx: ToolContext) -> list[str]:
        try:
            value = json.loads(content)
        except ValueError:
            return ["not valid JSON"]
        errors = validate(value, schema)
        if errors:
            return errors
        for name in placeholders(content):
            if name not in ctx.policy.authorized:
                errors.append(f"unknown secret {name!r} in a placeholder")
        return errors

    def _run_tool(self, tool: Tool, args, ctx: ToolContext, trace: Trace, tally: Tally):
        started = time.monotonic()
        mark = len(ctx.broker.uses) if ctx.broker is not None else 0
        sent = len(ctx.sent_to)
        site = _site_of(args.get("url"))
        carried = set(placeholders(json.dumps(args)))  # what the call asked for, by name
        if isinstance(args.get("auth"), str):
            carried.add(args["auth"])
        # and what it typed: values the model may see. A hidden one the model never saw
        # (a 4-digit account number in an article's URL) is a coincidence, as to the policy.
        secrets = self.config.secrets
        carried |= {
            name
            for name in ctx.policy.scrubber.find(" ".join(_strings(args)))
            if name in secrets and self.config.model_visible(secrets[name])
        }
        status = "ok"
        try:
            observation = tool.run(args, ctx)
        except PolicyError as exc:
            status = "blocked"
            self._event("policy_block", task_id=ctx.task_id, tool=tool.name, status="blocked")
            if exc.code == "literal_secret":
                trace.tool_errors.append(exc.code)
                tally.blocked += 1  # ends the task, but still a step that ran
                raise
            observation = {"error": exc.code, "message": str(exc)}
        except ToolError as exc:
            status = "error"
            observation = {"error": exc.code, "message": str(exc)}
        except SecretError as exc:
            if exc.needs_user:
                tally.failed += 1
                raise
            status = "error"
            observation = {"error": exc.code, "message": str(exc)}
        except Cancelled:
            raise
        except TimeoutError:
            if ctx.remaining() <= 0:
                tally.failed += 1
                raise  # the whole task is out of time
            status = "timeout"
            observation = {"error": "timeout", "message": "the request timed out"}
        except OSError as exc:
            status = "error"
            observation = {"error": "network", "message": f"request failed ({type(exc).__name__})"}
        except Exception as exc:  # noqa: BLE001 - tool bugs become observations, without messages
            status = "error"
            observation = {"error": "tool_failed", "message": type(exc).__name__}
        tally.called.update(s for url in ctx.sent_to[sent:] if (s := _site_of(url)))
        tally.unseen = ctx.ran_command
        if site:
            # Aimed at the site, whatever came of it: what the call named or typed, and what
            # the broker handed it or saw it type
            tally.called.add(site)
            handed = ctx.broker.uses[mark:] if ctx.broker is not None else []
            tally.aimed.update((name, site) for name in carried | set(handed))
            written = _names_as_headers(args.get("headers"), ctx.policy.authorized)
            tally.named_in_header.update((name, site) for name in written)
        error_type = None  # why it failed, for the log: a code, never a message
        if "error" in observation:
            trace.tool_errors.append(observation["error"])
            error_type = error_code(observation["error"])
            if status == "blocked":
                tally.blocked += 1
            else:
                tally.failed += 1
        elif failed := _failed_answer(observation):
            status, error_type = "error", failed
            tally.failed += 1
        else:
            tally.ok += 1
            if ctx.broker is not None:
                tally.used.update(ctx.broker.uses[mark:])
                if site:
                    tally.reached.update((name, site) for name in ctx.broker.uses[mark:])
        self._event("tool_call", task_id=ctx.task_id, tool=tool.name, status=status,
                    error_type=error_type,
                    duration_ms=int((time.monotonic() - started) * 1000))  # fmt: skip
        return ctx.scrub_hidden.scrub(observation)

    # ------------------------------------------------------------------ helpers

    def _catalog(
        self, authorized: set[str], specs: dict[str, SecretSpec], entries: set[str]
    ) -> Catalog:
        secrets = {n: s for n, s in specs.items() if n in authorized}
        visible = {n for n, s in secrets.items() if self.config.model_visible(s)}
        # a command is offered when the task may use its secrets (its stdin one too, P9),
        # and its env file whole
        commands = {
            n: c
            for n, c in self.config.commands.items()
            if c.values <= authorized
            and not c.ssh  # RunCommand.over_ssh
            and (c.env_file is None or c.env_file.file in entries)
        }
        return Catalog(secrets, visible, commands, envfiles=self.config.envfiles)

    def _refresh_catalog(self, catalog: Catalog, ctx: ToolContext) -> Catalog:
        issued = {n: s for n, s in ctx.policy.specs.items() if n.startswith("issued_")}
        if not issued:
            return catalog
        return replace(catalog, secrets={**catalog.secrets, **issued})

    def _event(self, name: str, **fields) -> None:
        if self.log:
            self.log.event(name, **fields)


def _more_time(config: Config) -> str:
    """For a machine too slow for the limits. Both are named: one call to the model ends with the task's time too."""
    limits = config.limits
    return (f"One answer may take {limits.model_seconds} seconds and a task {limits.task_seconds}: the user can "
            "raise model_seconds and task_seconds, under [limits] in mi's config")  # fmt: skip


def _unknown_secret(config: Config, name: str, person: bool) -> PolicyError:
    """What to do next, for who asked. A client is told the same of a key that isn't its own."""
    from mi_bot.launch import mi_shell

    said, security = f"no secret named {name[:80]!r} is configured", config.security
    if person:
        said += f": `{mi_shell()} secrets list` shows them"
    elif name.partition(".")[0] in config.envfiles:
        ask = ", and envfile_set asks the user for one it lacks"
        said += "; list_secrets shows this env file's keys"
        said += ask if "set" in security.agent_envfile_ops else ""
    else:
        said += "; list_secrets shows them"
        said += ", and request_secret asks the user for a new one" * security.agent_request_secret
    return PolicyError("unknown_secret", said)


def authorize(
    config: Config, wanted: list[str] | None, person: bool = False
) -> tuple[set[str], dict[str, SecretSpec], set[str]]:
    """The secrets this task may use, the task's table of every secret it knows, and the
    [envfiles] entries it may use whole (a command may be handed their file).

    Each [envfiles] entry the task may use has its file's key names read now (structure
    only, no confirmation, values dropped), and each key becomes a secret NAME.KEY. A
    `secrets` list may name NAME (every key the file has now, and the file itself) or
    NAME.KEY. An entry whose file can't be read offers nothing; named in the list, it
    needs the user."""
    specs = dict(config.secrets)
    entries: set[str] = set()
    for name, entry in config.envfiles.items():
        named = wanted is not None and any(w == name or w.startswith(name + ".") for w in wanted)
        if wanted is not None and not named:
            continue  # not this task's: its file isn't read at all
        try:
            keys = envfiles.entry_keys(config, name)
        except SecretError as exc:
            if named:
                raise envfiles.EnvFileNeedsUser(
                    f"the env file of [envfiles.{name}] can't be read: {exc}",
                    getattr(exc, "code", "env_file_unreadable"),
                ) from None
            continue
        specs.update((spec.name, spec) for spec in map(entry.key_spec, keys))
        if wanted is None or name in wanted:
            entries.add(name)
    if wanted is None:
        return set(specs), specs, entries
    authorized: set[str] = set()
    for want in wanted:
        if want in config.envfiles:
            authorized.update(n for n in specs if n.startswith(want + "."))
        elif want in specs:
            authorized.add(want)
        else:
            raise _unknown_secret(config, want, person)
    return authorized, specs, entries


def _sent_before(ctx: ToolContext) -> str:
    """What a task had done when a certificate ended it. Its caller is told that one server got
    nothing, and may otherwise take it for the whole task, and repeat a change that was made."""
    did = [f"{_site_of(a.url)} answered the {a.method} with {a.status}" for a in ctx.answers]
    did += [f"{_site_of(url)} gave no answer to the {method}, which may have arrived"
            for method, url in ctx.state.get("no_answer", ())]  # fmt: skip
    did += ["a command ran"] if ctx.ran_command else []
    return f" Before that, {'; '.join(did)}." if did else ""


# A field name the page wrote, repeated to the caller only if it is a plain one
_PLAIN_FIELD = re.compile(r"[\w.\-\[\]]{1,64}", re.ASCII)


def _plain_to(to: str) -> str:
    """`field:<name>` as the caller sees it: an odd name becomes just `field`."""
    if not to.startswith("field:"):
        return to
    return to if _PLAIN_FIELD.fullmatch(to.removeprefix("field:")) else "field"


def _entries_taken(command) -> set[str]:
    """The [envfiles] entries a command takes from: its env_file's, and that of each
    ENTRY.KEY its env or stdin names."""
    taken = {key[0] for name in command.values if (key := split_key(name)) is not None}
    return taken | ({command.env_file.file} if command.env_file is not None else set())


# The services a task may name, by the word it uses (push-one-secret P15): each one's
# name as the hint shows it, the programs that reach it, and the sites of its APIs
_SERVICES = {
    "railway": ("Railway", {"railway"}, {"railway.app", "railway.com"}),
    "github": ("GitHub", {"gh"}, {"github.com"}),
    "cloudflare": ("Cloudflare", {"wrangler"}, {"cloudflare.com"}),
    "vercel": ("Vercel", {"vercel"}, {"vercel.com"}),
    "supabase": ("Supabase", {"supabase"}, {"supabase.com", "supabase.co"}),
}
_SERVICE_WORDS = {"railway": "railway", "github": "github", "gh": "github",
                  "cloudflare": "cloudflare", "wrangler": "cloudflare", "vercel": "vercel",
                  "supabase": "supabase"}  # fmt: skip
_SERVICE_IN_TASK = re.compile(
    r"(?<![\w.-])(" + "|".join(_SERVICE_WORDS) + r")(?![\w-]|\.\w)", re.IGNORECASE
)
# "NAME env file", "NAME's env file": NAME is an entry name when the whole word before
# "env file" is shaped like one, as written, and isn't a word that only says which file
# ("the env file", "a new env file")
_ENV_FILE_IN_TASK = re.compile(r"(?<!\S)(\S+?)(?:'s|\u2019s)?\s+env\s+file\b", re.IGNORECASE)
_NOT_AN_ENTRY = frozenset(
    "a an the this that these those my your our their his her its same new old other "
    "another each every any which what whose one no right wrong correct existing current "
    "whole entire local".split()
)


def _missing(task: str, config: Config, scrubber: Scrubber) -> list[dict[str, str]]:
    """The kinds of config that would cover a task that wasn't done (P15), found from the
    task text and the config alone. Each names only a service from _SERVICES or a whole
    word of the task, as written, shaped like an [envfiles] entry's name and holding no
    value the task registered: never a part of one, or a form the scrubber doesn't know."""
    if config.client:  # commands and env files are no use to one: they are this machine's
        return []
    if not (config.secrets or config.envfiles or config.commands):
        return [{"kind": "any"}]
    # a command's program, and the CLI a runner such as npx starts (npx wrangler ...)
    programs = {_program(p) for c in config.commands.values() for p in (c.path, *c.args_prefix[:1])}
    entries = [u for s in config.secrets.values() for u in s.allow_urls]
    for entry in config.envfiles.values():
        entries += [*entry.allow_urls, *(u for own in entry.keys.values()
                                         for u in own.get("allow_urls", ()))]  # fmt: skip
    sites = {_site_of(u) for u in entry_urls(entries)}
    missing: list[dict[str, str]] = []
    for word in _SERVICE_IN_TASK.findall(task):
        service = _SERVICE_WORDS[word.lower()]
        _, names, apis = _SERVICES[service]
        found = {"kind": "command", "for": service}
        if not (names & programs or apis & sites) and found not in missing:
            missing.append(found)
    for word in _ENV_FILE_IN_TASK.findall(task):
        name = word.strip("\"'`\u2018\u2019\u201c\u201d")
        found = {"kind": "env_file", "for": name}
        if (NAME_RE.match(name) and name.lower() not in _NOT_AN_ENTRY
                and name not in config.envfiles and found not in missing
                # never part of a registered value, however the task wrote it: the head
                # before a possessive, the tail after a "+", a word of one with a space
                and not scrubber.within(name)):  # fmt: skip
            missing.append(found)
    return missing


def _program(path: str) -> str:
    """A command's program by name: railway for /opt/homebrew/bin/railway or C:/x/gh.exe."""
    name = re.split(r"[\\/]", path)[-1].lower()
    return name.removesuffix(".exe")


def _missing_sentence(missing: list[dict[str, str]], config: Config, person: bool) -> str:
    """The one sentence a summary ends with, naming what `missing` lists. `person`: who reads
    it is at a terminal, without mi's tools."""
    if missing == [{"kind": "any"}]:
        asks = "`mi secrets add` adds an API key, "
        if not person:
            asks = "request_secret asks the user for an API key, "
            asks = asks if config.security.agent_request_secret else ""
        return (
            f"Nothing is configured yet: {asks}"
            "`mi commands add` sets up Railway, GitHub, Vercel or Cloudflare, and `mi config "
            "template` shows the rest."
        )
    wanted = [m["for"] for m in missing if m["kind"] == "command"]
    services = [_SERVICES[s][0] for s in wanted]
    entries = [m["for"] for m in missing if m["kind"] == "env_file"]
    parts, sections = [], []
    if services:
        parts.append(f"no command or secret reaches {' or '.join(services)}")
        sections.append("[commands]")
    if entries:
        parts.append(f"no [envfiles] entry is named {' or '.join(entries)}")
        sections.append("[envfiles]")
    said = ", and ".join(parts)
    said = f"{said[0].upper()}{said[1:]}"
    if entries or not set(wanted) <= PRESETS.keys():
        return f"{said}: see the {' and '.join(sections)} examples in `mi config template`."
    # the user can set one up without writing TOML (ask-for-a-key K4)
    return f"{said}: " + " or ".join(f"`mi commands add {s} KEY`" for s in wanted) + " adds one."


def _failed_answer(observation: dict[str, Any]) -> str:
    """Why a call that ran did not do its job, or "": an HTTP error status, or a command
    that exited non-zero or never finished. Its secrets do not count as used."""
    status, code = observation.get("status"), observation.get("exit_code")
    if observation.get("timed_out"):
        return "timed_out"
    if isinstance(status, int) and status >= 400:
        return "http_status"
    if isinstance(code, int) and code != 0:
        return "exit_code"
    return ""


def _named_in_task(task: str, names) -> set[str]:
    """The catalogued secrets the task text names, as whole words in any case.

    Only names with an underscore count (api_token, echo_token): no sentence uses one by
    accident. A plain-word name (address, email, github) is also an ordinary word, and
    "the street address on the page" is not a request to use the address secret.
    """
    return {
        n
        for n in names
        if "_" in n
        and re.search(rf"(?<![a-z0-9_]){re.escape(n)}(?![a-z0-9_])", task, re.IGNORECASE)
    }


def _names_as_headers(headers: Any, names) -> set[str]:
    """The secrets whose name is the whole value of a header: "Bearer echo_token", where a
    small model means the secret itself. A header that only mentions one, as in a title, is
    text about it, and so is a name anywhere in a body."""
    values = headers.values() if isinstance(headers, dict) else ()
    return {
        name
        for name in names
        for value in values
        if isinstance(value, str)
        # an optional auth scheme, then the name, bare or as a slip of a placeholder or of `auth`
        and re.fullmatch(
            rf"\s*(?:(?:bearer|basic|token|apikey)\s+)?[{{\s]*(?:(?:auth|secret)\s*:\s*)?{re.escape(name)}[}}\s]*",
            value,
            re.IGNORECASE,
        )
    }


def _finished(
    summary: str,
    done: bool,
    data: dict[str, Any],
    request: TaskRequest,
    named_in_task: set[str],
    tally: Tally,
    reporter: str = "The local model reported",
) -> Outcome:
    """The model finished. Whether that is "ok" is decided here, from what ran.

    A model that says it did not finish is believed: that can only make the status
    stricter. One that says it did is checked, because a small model that hits a wall
    tends to do something else and call it success: drop a blocked secret and send the
    request anyway, write the secret's name where its value should go, or summarize a run
    of errors as done.
    """
    given = set(request.secrets or ())
    named = given | named_in_task  # with a `secrets` list, the catalog holds only those
    missed = _missed_sites(request, named, tally)
    claimed = _claimed_sites(summary, request, named, tally)
    if not done:
        data["error"] = "model_not_done"
        why = "the local model said it did not finish"
    elif tally.failed + tally.blocked and not tally.ok:
        data["error"] = "no_step_succeeded"
        why = "every step failed or was blocked"
    elif named and not named & _with_entries(tally.used):
        unused = sorted(named)
        data["error"], data["secrets_unused"] = "secrets_unused", unused
        source = "it was given" if given else "the task names"
        why = f"it never used the secret(s) {source} ({', '.join(unused)})"
    elif missed:
        data["error"], data["sites"] = "not_sent_where_asked", missed
        why = f"no secret reached {', '.join(missed)}, where the task sent it"
    elif claimed:
        data["error"], data["sites"] = "claimed_site_not_called", claimed
        why = f"the summary names {', '.join(claimed)}, but no call went there"
    else:
        return Outcome("ok", summary, data)
    return Outcome("error", f"Not done: {why}. {reporter}: {summary}", data)


def _finished_by_repeat(
    observation: dict[str, Any], request: TaskRequest, named_in_task: set[str], tally: Tally
) -> Outcome:
    """The model made the same env-file write a third time after it had succeeded, instead
    of finishing (tier 1, docs/sdlc/release-blockers/spec.md B2). Finish for it, with the
    write's own summary, which mi wrote, and its result, checked as a model's finish is."""
    outcome = _finished(
        observation["summary"], True, {"result": _cap(observation)}, request, named_in_task,
        tally, reporter="The repeated call reported",
    )  # fmt: skip
    outcome.finished_by = "repeat"
    return outcome


def _missed_sites(request: TaskRequest, named: set[str], tally: Tally) -> list[str]:
    """Sites the task names, that the model put a named secret in a call to, and that no
    named secret reached in a call that succeeded.

    A small model that can't send a secret where it was asked tends to use it somewhere it
    may go and call that done. Only sites the task names count: a wrong host the model
    guessed and then corrected is not one the caller asked for. And only sites the model
    aimed a secret at: a page the task says to read is not where the secret was meant to go.
    Writing the secret's name as a header's value is aiming it too, unless a configured
    command ran: the program may have reached the site after mi refused the header.
    """
    if not named:
        return []
    asked = _task_sites(request)
    tried = tally.aimed if tally.unseen else tally.aimed | tally.named_in_header
    aimed = {site for name, site in tried if _with_entries({name}) & named and site in asked}
    reached = {site for name, site in tally.reached if _with_entries({name}) & named}
    return sorted(aimed - reached)


def _with_entries(names: set[str]) -> set[str]:
    """Names, plus the [envfiles] entry of each NAME.KEY: a task given `secrets: ["NAME"]`
    that used one of its keys used what it was given."""
    return set(names) | {name.partition(".")[0] for name in names if "." in name}


def _claimed_sites(summary: str, request: TaskRequest, named: set[str], tally: Tally) -> list[str]:
    """Sites the task names, that the model's summary names too, and that no call went to.

    A small model that can't send a secret where it was asked may send it somewhere it may
    go, never try the named site, and still say the secret went there. A summary that
    names a site the run never called rests on nothing. Only for tasks that name secrets,
    as with _missed_sites, and not once a configured command ran: mi can't see where a
    program went. Its cost: an honest summary that echoes a page the task only mentions,
    and that the model never opened, is reported as not done.
    """
    if not named or tally.unseen:
        return []
    return sorted((_task_sites(request) & _sites_in(summary)) - tally.called)


def _sites_in(text: str) -> set[str]:
    """Sites of the hosts the text writes out, in any case or script: those of its URLs,
    read as the task's are (localhost, [::1]), and dotted names written bare."""
    in_urls = {site for url in _URL_IN_TEXT.findall(text) if (site := _site_of(url))}
    return in_urls | {_site(host) for host in _HOST_IN_TEXT.findall(text)}


# A dotted name as prose writes a host: webhook.site, www.bbc.co.uk, bücher.de
_HOST_IN_TEXT = re.compile(r"(?<![\w.-])(?:[\w-]+\.)+[\w-]+")
_URL_IN_TEXT = re.compile(r"https?://[^\s\"'<>`]+", re.IGNORECASE)
# A country's second level, as in bbc.co.uk and one.ne.jp
_SECOND_LEVEL = {"ac", "co", "com", "edu", "go", "gob", "gov", "mil", "ne", "net", "or", "org"}
# Hosts that give each customer a subdomain, or several (a.s3.us-west-2.amazonaws.com): under
# one, the whole host is the site. The ones a caller is likeliest to meet, not the
# public-suffix list.
_SHARED_HOSTS = (
    "amazonaws.com", "appspot.com", "azurewebsites.net", "blogspot.com", "cloudfront.net",
    "firebaseapp.com", "fly.dev", "github.io", "gitlab.io", "glitch.me", "herokuapp.com",
    "myshopify.com", "netlify.app", "ngrok-free.app", "ngrok.io", "onrender.com",
    "pages.dev", "vercel.app", "web.app", "workers.dev",
)  # fmt: skip


def _task_sites(request: TaskRequest) -> set[str]:
    """Sites of the http(s) URLs in the task text and its context. A bare host is not
    counted: "config.toml" reads like one, and a wrong site here can only add errors."""
    texts = [request.task, *_strings(request.context)]
    return {site for text in texts for url in _URL_IN_TEXT.findall(text) if (site := _site_of(url))}


def _strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():  # a URL may be a key: {"https://x/submit": {...}}
            yield from _strings(key)
            yield from _strings(item)
    elif isinstance(value, list | tuple):
        for item in value:
            yield from _strings(item)


def _site_of(url: Any) -> str:
    if not isinstance(url, str):
        return ""
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return ""
    return _site(host) if host else ""


def _site(host: str) -> str:
    """The registrable part of a host, near enough without the public-suffix list:
    api.github.com and github.com are one site, as are www.bbc.co.uk and bbc.co.uk."""
    host = norm_host(host.rstrip(".,;:!?)]}'\""))  # bücher.de is xn--bcher-kva.de
    labels = host.split(".")
    if ":" in host or host.replace(".", "").isdigit() or len(labels) <= 2:
        return host  # an IP address, or already a site
    if any(host.endswith("." + shared) for shared in _SHARED_HOSTS):
        return host
    suffix = 2 if len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL else 1
    return ".".join(labels[-suffix - 1 :])


def _cap(value: Any) -> Any:
    """A result short enough to return. Its caller scrubs it first: after the cut, the head of a
    value that was at the edge would match nothing."""
    text = json.dumps(value, ensure_ascii=False, default=str)
    if len(text) <= RESULT_CHARS:
        return value
    return {"truncated": True, "preview": text[:RESULT_CHARS]}
