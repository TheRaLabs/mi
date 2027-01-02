"""Wires config, runtime, secret stores and the TaskRunner together.

The MCP server, the HTTP API and the CLI all go through one Service, so every interface
gets the same validation, the same scrubbing and the same output contract.
"""

from __future__ import annotations

import contextlib
import dataclasses
import secrets as pysecrets
import threading
import time
from pathlib import Path
from typing import Any

from mi_bot import __version__, hardware, installer, registry, waiting
from mi_bot import config as configuration
from mi_bot import confirm as questions
from mi_bot.agent import TaskRequest, TaskRunner
from mi_bot.config import ENVFILE_OPS, Config, EnvFileSpec, SecretSpec, scripts_setting
from mi_bot.confirm import os_command_prompt, os_confirm
from mi_bot.exchange import Tokens
from mi_bot.history import History
from mi_bot.locking import Locked, Thing
from mi_bot.log import EventLog, error_code, get_log
from mi_bot.mailmemory import Memory
from mi_bot.paths import Paths, get_paths
from mi_bot.secrets.base import DialogBusy, SecretStore
from mi_bot.secrets.stores import build_stores
from mi_bot.tools.base import ToolError
from mi_bot.tools.changes import when_asked
from mi_bot.tools.run_command import stop_all
from mi_bot.turns import Turns
from mi_bot.uses import Uses

PAUSE = 2  # seconds between a question that went by itself and the next
IN_FLIGHT = (
    4  # call_api's requests, call_command's programs, query_db's queries and mail's calls at once
)

# What each inject slot means, for the agent that phrases a task to mi: "form" reads like an
# http_request option, and a caller that guesses wrong spends whole tasks finding out.
SLOT_MEANINGS = {
    "auth": "Sent as the Authorization header of an API call that mi makes, or as the "
    "secret's `auth` says: header:NAME, or query:NAME in the URL. Leave that place to mi.",
    "form": "Typed into a field of an HTML form that mi opens on a web page and submits "
    "(fill_form). Give mi the page with the form, not the URL the form posts to.",
    "body": "Placed in the body of an API call that mi makes, JSON or form-encoded.",
}


# envfiles.run_op's name for each file, and the one that its tool has
_FILE_ARGS = {
    "keys": {"from": "file"}, "set": {"from": "file"}, "compare": {"from": "a", "to": "b"},
    "fill": {"from": "file", "example": "example"}, "copy": {"from": "from", "to": "to"},
    "move": {"from": "from", "to": "to"},
}  # fmt: skip


class SetupError(Exception):
    """mi is not installed or configured enough to run a task; the message says what to do."""


def _mi() -> str:
    # Whoever found mi in an MCP registry runs it with uvx, which installs no `mi`.
    from mi_bot.launch import mi_shell

    return mi_shell()


def _init_command() -> str:
    return f"`{_mi()} init`"


def contract(status: str, summary: str, data: dict | None = None) -> dict[str, Any]:
    return {"status": status, "summary": summary, "data": data or {}}


def resolve_model(config: Config, paths: Paths) -> tuple[str, str]:
    """(model id, path to its GGUF) for the llama.cpp backend."""
    manifest = installer.read_manifest(paths)
    models = manifest.get("models", {})
    model_id = config.runtime.model or manifest.get("default_model") or next(iter(models), "")
    if not model_id or model_id not in models:
        raise SetupError(f"no model is installed; run {_init_command()}")
    return model_id, models[model_id]["path"]


def _model_files(config: Config, paths: Paths) -> tuple[str, str]:
    """llama.cpp's server and the model, or SetupError."""
    binary = config.runtime.llama_server or (installer.read_manifest(paths).get("llama") or {}).get(
        "server"
    )
    if not binary or not Path(binary).exists():
        raise SetupError(f"llama.cpp is not installed; run {_init_command()}")
    model = config.runtime.model
    if model.endswith(".gguf"):  # an explicit file, for models outside the registry
        if not Path(model).exists():
            raise SetupError(f"runtime.model {model!r} does not exist")
        return binary, model
    return binary, resolve_model(config, paths)[1]


def build_runtime(config: Config, paths: Paths, log: EventLog | None):
    if config.runtime.backend == "ollama":
        from mi_bot.runtime.ollama import OllamaServer

        if not config.runtime.model:
            raise SetupError("set runtime.model to an Ollama model tag (e.g. qwen3.5:2b)")
        return OllamaServer(
            config.runtime.model, binary=config.runtime.ollama_binary, ctx=config.runtime.ctx,
            idle_seconds=config.runtime.idle_unload_seconds,
            require_containment=config.runtime.require_containment, log=log,
        )  # fmt: skip
    from mi_bot.runtime.llamacpp import LlamaServer

    binary, model_path = _model_files(config, paths)
    hw = hardware.detect()
    return LlamaServer(
        binary, model_path, ctx=config.runtime.ctx, threads=config.runtime.threads,
        cpu_only=config.runtime.gpu == "cpu" or hw.accel == "none",
        low_memory=hardware.low_memory(hw), idle_seconds=config.runtime.idle_unload_seconds,
        require_containment=config.runtime.require_containment, log=log,
        pid_file=paths.state_dir / "llama.pid",
    )  # fmt: skip


class Service:
    def __init__(
        self,
        config: Config,
        *,
        paths: Paths | None = None,
        runtime=None,
        stores: dict[str, SecretStore] | None = None,
        confirm=os_confirm,
        log: EventLog | None = None,
        caller: str = "agent",
        prompt_command=os_command_prompt,
        prompt_secret=os_command_prompt,
        **runner_kw,
    ):
        if caller not in ("agent", "person"):
            raise ValueError("caller is 'agent' or 'person'")
        self.config = config
        self.caller = caller
        self.paths = paths or get_paths()
        self.log = log if log is not None else get_log()
        self.history = History(self.paths.state_dir, "you" if caller == "person" else "agent")
        self.uses = self._uses(config)
        self.tokens = Tokens()  # what keys with an exchange were swapped for (next-asks X)
        self.known_mails = Memory()  # what mi remembers of the mails it has read (mailing.py)
        self._runtime = runtime
        self._runtime_error: str | None = None
        self._own_stores = stores is None  # built from the config, so rebuilt with it
        self.stores = stores if stores is not None else build_stores(config.stores)
        self.confirm = self._one_at_a_time(self._os_confirm if confirm is os_confirm else confirm)
        # request_secret's dialog (K1): one at a time, and the secrets kept in memory only
        self.prompt_secret = prompt_secret
        self.dialog_lock = Turns()
        self._session: dict[str, SecretSpec] = {}
        self._replaced: list[SecretSpec] = []  # out of _session, and maybe in a task still
        # a command's typed value: the OS's hidden dialog, unless the surface has a terminal
        self._ask_value = self._one_at_a_time(_envfile_dialog)
        self.runner_kw = {
            "prompt_value": self._ask_value, **runner_kw,
            "prompt_command": self._one_at_a_time(prompt_command),
        }  # fmt: skip
        self._runner: TaskRunner | None = None
        # stdio and HTTP handle requests on worker threads: build the runtime and runner once,
        # or two first calls could each start a model (and two task locks would exist).
        self._init_lock = threading.RLock()
        self._calls = Turns(IN_FLIGHT)
        self._task_lock = Turns()  # one task at a time, across config reloads
        self.busy_clients: set[str] = set()  # those with a call going (clients.py)
        self.holds: dict[
            tuple, float
        ] = {}  # until when a site takes no more of a key's requests (calling.py)

    @property
    def envfile_ops(self) -> frozenset[str]:
        """The env-file operations this caller may run (docs/sdlc/release-blockers/spec.md
        B1). An agent (MCP, HTTP) gets the config's list; only `mi run` and `mi ask`, a
        person at the CLI, say "person" and get every one."""
        return frozenset(
            ENVFILE_OPS if self.caller == "person" else self.config.security.agent_envfile_ops
        )

    def _os_confirm(self, *question) -> bool | None:
        return os_confirm(*question, seconds=self.config.limits.confirm_seconds)

    def _one_at_a_time(self, dialog):
        """A person can read one dialog at a time, and answers the one in front: a question, or
        a value to type. The next waits its turn, as long as a task would (direct-calls A5)."""
        if dialog is None:
            return None
        asks = self.in_turn(dialog)

        def ask(*args):
            seconds = self.config.limits.queue_seconds
            with waiting.Turn(time.monotonic() + seconds, _given_up) as turn:
                if not self.dialog_lock.acquire(
                    timeout=seconds, given_up=_given_up, waits=turn.stand
                ):
                    raise waiting.no_turn(_given_up)
                try:
                    return asks(*args)
                finally:
                    self.dialog_lock.release()

        return ask

    def in_turn(self, dialog):
        """The same among all of the user's mi: each session of an agent has its own (waiting.py). For who has
        `dialog_lock`."""

        def ask(*args):
            until = time.monotonic() + self.config.limits.queue_seconds
            with waiting.turn(_given_up, until, self.dialog_lock.since) as turn:
                if _given_up():
                    raise waiting.no_turn(_given_up)
                try:
                    answer = dialog(*args)
                except DialogBusy:  # it was never on the screen
                    raise
                except BaseException:
                    _pause(turn)
                    raise
                if _given_up():  # a yes may have come with it, or a key
                    _pause(turn)
                    if not getattr(questions.gone.get(), "heard", False):
                        raise waiting.no_turn(_given_up)
                return answer

        return ask

    def _uses(self, config: Config) -> Uses:
        return Uses(self.paths.state_dir, self.history.by, config.security.record_uses, config)

    # ---------------------------------------------------------------- the config, live

    def sync(self) -> dict[str, Any] | None:
        """Take up a config file that changed since it was read (K0): a secret removed from
        it is gone at the next call, and one added is there, with no reconnect. Returns the
        result to give instead when the file can't be used now: failing closed, since the
        edit may have been a revocation. A task already running keeps its own config. A mi that
        started with such a file has `config.unusable`, and comes through here all the same."""
        path = self.config.path
        if path is None:
            return None  # built in memory: a test
        with self._init_lock:
            if configuration.file_stamp(path) == self.config.stamp:
                return None
            try:
                new = configuration.load(path)
            except (ValueError, OSError) as exc:  # ConfigError is a ValueError
                # its text may quote the file, so an agent gets `said`
                wrong = getattr(exc, "said", "") or "it can't be read"
                said = (f"mi's config file, {path}, can't be used, so mi does nothing until the user fixes it "
                        f"(`{_mi()} doctor` shows them all that is wrong). It works again at the next call "
                        f"after that. What is wrong: {wrong}")  # fmt: skip
                if getattr(exc, "unknown", False):
                    # Maybe the session was open when mi was upgraded, and the file is right. Told only what
                    # is wrong, a user takes their own new limit out of it
                    said = (f"this session runs mi {__version__}, which doesn't know something in mi's config file, "
                            f"{path}, so it does nothing. If you upgraded mi, reconnect or restart this session (or "
                            "`mi serve`), and leave that in the file: the newer mi knows it. If not, the user has to fix "
                            f"the file (`{_mi()} doctor` shows them all that is wrong). Then it works again at the next "
                            f"call. What is wrong: {wrong}")  # fmt: skip
                return contract("needs_user", said, {"error": "config_error"})
            self._use(new)
        return None

    def _use(self, new: Config) -> None:
        if self._runtime is not None:  # a model already set up: [runtime] needs a restart
            new = dataclasses.replace(new, runtime=self.config.runtime)
        if self._own_stores:
            memory = self.stores.get("memory")
            self.stores = build_stores(new.stores)
            if memory is not None:
                self.stores["memory"] = memory
        taken = {*new.secrets, *new.envfiles}  # the file wins over a name kept in memory
        for name in taken & self._session.keys():
            self._replaced.append(self._session.pop(name))
        self.config = dataclasses.replace(new, secrets={**self._session, **new.secrets})
        self.uses = self._uses(new)
        self.tokens.drop()
        self._runner = None
        if self._task_lock.acquire(blocking=False):  # else the running task wipes them
            try:
                self._wipe(self._replaced)
            finally:
                self._task_lock.release()

    def keep_in_memory(self, spec: SecretSpec, value: str) -> None:
        """A secret for this process only (K1.3): never in the config file or the keychain."""
        from mi_bot.secrets.stores import MemoryStore

        with self._init_lock:
            if spec.name not in self._session:
                # a key nobody can guess: an entry of the config that names mi's memory can't
                # read this one, and so send it where the dialog didn't say
                spec = dataclasses.replace(spec, ref=f"memory://{pysecrets.token_hex(16)}")
            key = spec.ref.removeprefix("memory://")
            self.stores.setdefault("memory", MemoryStore()).values[key] = value
            self._session[spec.name] = spec
            self.config = dataclasses.replace(
                self.config, secrets={**self.config.secrets, spec.name: spec}
            )
            self._runner = None

    def _wipe(self, specs: list[SecretSpec]) -> None:
        """Drop these session keys' values: best effort, as SecretValue's wipe is."""
        while specs:
            self.stores["memory"].values.pop(specs.pop().ref.removeprefix("memory://"), None)

    def in_memory(self, name: str) -> bool:
        return name in self._session

    @property
    def runtime(self):
        with self._init_lock:
            if self._runtime is None:
                self._runtime = build_runtime(self.config, self.paths, self.log)
            return self._runtime

    @property
    def runner(self) -> TaskRunner:
        with self._init_lock:
            if self._runner is None:
                self._runner = TaskRunner(
                    self.config, self.runtime, self.stores, log=self.log, confirm=self.confirm,
                    envfile_ops=self.envfile_ops, history=self.history, uses=self.uses,
                    tokens=self.tokens, **self.runner_kw,
                )  # fmt: skip
            return self._runner

    # ------------------------------------------------------------------ operations

    def offers(self, tool: Any) -> bool:
        """Whether this caller has the operation at all. A client has only a few (clients.py)."""
        return True

    def can_run_tasks(self) -> bool:
        """Whether the local model is set up. Nothing is started for it: an agent asks for its tools at every start."""
        if self._runtime is not None or self.config.runtime.backend == "ollama":
            return True
        try:
            _model_files(self.config, self.paths)
        # mi may not look where they are, or didn't write the list of them
        except (SetupError, OSError, AttributeError, KeyError, TypeError):
            return False
        return True

    def run_task(self, args: Any, cancel=None) -> dict[str, Any]:
        if not isinstance(args, dict):
            return contract("error", "arguments must be an object")
        task = args.get("task")
        context = args.get("context")
        secrets = args.get("secrets")
        max_steps = args.get("max_steps")
        if not isinstance(task, str) or not task.strip():
            return contract("error", "`task` must be a non-empty string")
        if context is not None and not isinstance(context, dict):
            return contract("error", "`context` must be an object")
        if secrets is not None and (
            not isinstance(secrets, list) or not all(isinstance(s, str) for s in secrets)
        ):
            return contract("error", "`secrets` must be a list of secret names")
        if max_steps is not None and (
            not isinstance(max_steps, int)
            or isinstance(max_steps, bool)
            or not 1 <= max_steps <= 12
        ):
            return contract("error", "`max_steps` must be an integer from 1 to 12")
        request = TaskRequest(task, context, secrets, max_steps)
        if cancel is not None:
            request.cancel = cancel
        # The wait comes first and the config after it: a task that queued while the user
        # removed a secret must not run with it (K0.3)
        if not self._task_lock.acquire(timeout=self.config.limits.queue_seconds):
            return contract("error", "mi is busy with another task; try again shortly",
                            {"error": "busy"})  # fmt: skip
        try:
            if broken := self.sync():
                return broken
            try:
                runner = self.runner
            except SetupError as exc:
                return contract("needs_user", str(exc), {"error": "not_set_up"})
            return runner.run(request)
        finally:
            with self._init_lock:
                self._wipe(self._replaced)
            self._task_lock.release()

    def request_secret(self, args: Any) -> dict[str, Any]:
        """Ask the user for a key, or for a new value of one (K1): no model, no task."""
        from mi_bot import asking

        result = self.sync() or self._locked() or asking.request(self, args)
        self._log_call("request_secret", result)
        return result

    def check_secret(self, args: Any, cancel: threading.Event | None = None) -> dict[str, Any]:
        """Whether a site still accepts a secret (K2): no model, and only a verdict back."""
        from mi_bot import checking

        result = self.sync() or checking.check(self, args, cancel)
        self._log_call("check_secret", result)
        return result

    def call_api(self, args: Any, cancel: threading.Event | None = None) -> dict[str, Any]:
        """One request with a key (direct-calls C): no model, and no wait for a running task."""
        from mi_bot import calling

        broken = self.sync()
        if broken:
            result = broken
        elif not self.config.security.agent_call_api:
            result = contract("needs_user", "call_api is off: the user can turn it on in mi's config, "
                              "with agent_call_api = true under [security]. run_task works",
                              {"error": "call_api_off"})  # fmt: skip
        else:
            result = calling.call(self, args, cancel)
        self._log_call("call_api", result)
        return result

    def call_command(self, args: Any, cancel: threading.Event | None = None) -> dict[str, Any]:
        """One run of a configured command (next-asks C): no model, and no wait for a task. The
        switch is for agents: a person runs one with `mi commands run`."""
        from mi_bot import commanding

        broken = self.sync()
        if broken:
            result = broken
        elif self.caller == "agent" and not self.config.security.agent_call_command:
            result = contract("needs_user", "call_command is off: the user can turn it on in mi's "
                              "config, with agent_call_command = true under [security]. run_task "
                              "works", {"error": "call_command_off"})  # fmt: skip
        else:
            result = commanding.call(self, args, cancel)
        self._log_call("call_command", result)
        return result

    def query_db(self, args: Any, cancel: threading.Event | None = None) -> dict[str, Any]:
        """One read of a database (next-asks Q): no model, and no wait for a task. The switch is for
        agents: a person has `mi databases query`."""
        from mi_bot import querying

        broken = self.sync()
        if broken:
            result = broken
        elif self.caller == "agent" and not self.config.security.agent_query_db:
            result = contract("needs_user", "query_db is off: the user can turn it on in mi's config, "
                              "with agent_query_db = true under [security]",
                              {"error": "query_db_off"})  # fmt: skip
        else:
            result = querying.call(self, args, cancel)
        self._log_call("query_db", result)
        return result

    def read_mail(self, args: Any, cancel: threading.Event | None = None) -> dict[str, Any]:
        """A look into a mailbox (docs/sdlc/mail/spec.md E2): no model, and no wait for a task. The
        switch is for agents: a person has `mi mail read`."""
        return self._mail("read_mail", args, cancel)

    def draft_mail(self, args: Any, cancel: threading.Event | None = None) -> dict[str, Any]:
        """A draft in a mailbox (E7). Nothing here sends one."""
        return self._mail("draft_mail", args, cancel)

    def _mail(self, tool: str, args: Any, cancel: threading.Event | None) -> dict[str, Any]:
        from mi_bot import mailing

        broken = self.sync()
        if broken:
            result = broken
        elif self.caller == "agent" and not self.config.security.agent_read_mail:
            result = contract("needs_user", f"{tool} is off: the user can turn it on in mi's config, "
                              "with agent_read_mail = true under [security]",
                              {"error": f"{tool}_off"})  # fmt: skip
        else:
            result = mailing.call(self, tool, args, cancel)
        self._log_call(tool, result)
        return result

    def _locked(self) -> dict[str, Any] | None:
        """The result to give instead, while everything is locked."""
        try:
            self.uses.may()
        except Locked as exc:
            return contract("needs_user", str(exc), {"error": exc.code})
        return None

    @contextlib.contextmanager
    def in_flight(self):
        """One of the few requests, programs and queries that agents have going directly at once.
        A call that waits for its dialog isn't one of them, so an open question never holds up a
        read (C6)."""
        if not self._calls.acquire(timeout=self.config.limits.queue_seconds):
            raise ToolError("busy", "mi has as many calls going as it takes; try again shortly")
        try:
            yield
        finally:
            self._calls.release()

    def list_secrets(self) -> dict[str, Any]:
        from mi_bot import asking, commanding, login

        if broken := self.sync():
            return broken

        def locked(section: str, name: str) -> dict[str, Any]:
            return self.uses.locks.said(Thing(section, name))

        items = [
            {
                "name": name,
                "description": spec.description,
                "use_in": list(spec.inject),
                "allowed_urls": list(spec.allow_urls),
                "confirm": when_asked(self.config, spec.confirm, spec.allow_urls),
                **_sent_as(spec),
                **self.uses.caps.left(spec),
                **({"exchange": spec.exchange.said} if spec.exchange else {}),
                **_for_scripts(self.config, spec),
                **(
                    {"needs_login": asking.renew_with(self.config, name)}
                    if login.missing(self.stores, spec)
                    else {}
                ),
                **({"kept": "session"} if self.in_memory(name) else {}),
                **locked("secrets", name),
            }
            for name, spec in sorted(self.config.secrets.items())
        ]
        confirm_all = self.config.security.confirm_all
        items += [
            _envfile_item(self.config, name, spec) | locked("envfiles", name)
            for name, spec in sorted(self.config.envfiles.items())
        ]
        commands = [
            {
                "name": n, "description": c.description, **commanding.listed(self.config, c), **locked("commands", n),
            }  # what the program is handed: names only (push-one-secret P13)
            for n, c in sorted(self.config.commands.items())
        ]  # fmt: skip
        databases = [
            {"name": n, "description": d.description, "max_rows": d.max_rows,
             "timeout_seconds": d.timeout_seconds, "query_db_asks": bool(d.confirm or confirm_all),
             **locked("databases", n)}
            for n, d in sorted(self.config.databases.items())
        ]  # fmt: skip  # not the host or the user, nor where the URL is kept
        mailboxes = [
            {"name": n, "description": m.description, "folders": list(m.folders), "since_days": m.since_days,
             "max_messages": m.max_messages, "takes_drafts": bool(m.drafts),
             "asks": bool(m.confirm or confirm_all or self.config.secrets[m.secret].confirm),
             **({"only_from": list(m.senders)} if m.senders else {}), **locked("mail", n)}
            for n, m in sorted(self.config.mail.items())
        ]  # fmt: skip  # nor these of a mailbox, nor how many folders it has besides
        files = len(self.config.envfiles)
        summary = (
            f"{len(items) - files} secret(s), {files} env file(s) and {len(commands)} "
            f"command(s) configured{f', and {len(databases)} database(s)' if databases else ''}"
            f"{f', and {len(mailboxes)} mailbox(es)' if mailboxes else ''}"
        )
        if (
            not items and not commands and not databases and not mailboxes
        ):  # say where to start, rather than "0, 0 and 0"
            path = self.config.path or self.paths.config_file
            there = "" if path.exists() else ", which isn't there yet"  # a name with a typo, maybe
            summary = (
                "nothing is configured: no secrets, env files or commands. "
                + (
                    "request_secret asks the user for a key. "
                    if self.config.security.agent_request_secret
                    else ""
                )
                + "The user can also run `mi commands add`, or `mi commands add-ssh` for a server over SSH, or add them to "
                f"{path} (`mi config path`){there}; `mi config template` shows commented examples"
            )
        if everything := self._locked():
            summary += f". But {everything['summary']}"
        slots = {s for i in items for s in i["use_in"]} | {
            s for i in items for own in i.get("key_settings", {}).values()
            for s in own.get("inject", [])
        }  # fmt: skip
        legend = {slot: SLOT_MEANINGS[slot] for slot in sorted(slots)}
        off = [name for name, spec in sorted({**self.config.secrets, **self.config.envfiles}.items())
               if not spec.scripts and _could_be_for_scripts(self.config, spec)]  # fmt: skip
        # agents that weren't told this told the user to export the key (2027-01-02)
        scripts = (
            {"no_scripts_with": off, "to_allow_scripts": _how_to_allow_scripts(self.config, off)}
            if off
            else {}
        )
        return contract(
            "ok", summary, {"secrets": items, "use_in_meaning": legend, **scripts, "commands": commands,
                            **({"databases": databases} if databases else {}),
                            **({"mailboxes": mailboxes} if mailboxes else {})}
        )  # fmt: skip

    def health(self) -> dict[str, Any]:
        if broken := self.sync() or self._locked():
            return broken
        backend = self.config.runtime.backend
        data: dict[str, Any] = {
            "version": __version__,
            "backend": backend,
            "exposure_mode": self.config.security.exposure_mode,
            "context_budget": "exact" if backend == "llamacpp" else "estimated",
        }
        try:
            if backend == "llamacpp":
                reg = registry.load()
                explicit = self.config.runtime.model
                if explicit.endswith(".gguf"):  # same rule as build_runtime
                    data["model"] = Path(explicit).name
                    model = next((m for m in reg.models.values() if m.file == data["model"]), None)
                else:
                    model_id, _ = resolve_model(self.config, self.paths)
                    data["model"] = model_id
                    model = reg.models.get(model_id)
                if model:
                    data["model_source"] = f"{model.source_org} ({model.source_trust})"
            else:
                data["model"] = self.config.runtime.model
            runtime = self.runtime
            data["loaded"] = bool(getattr(runtime, "running", False))
            if backend == "llamacpp" and not data["loaded"]:
                _check_it_starts(runtime)
            data["containment"] = (
                runtime.containment.to_dict() if data["loaded"] else _expected(backend)
            )
        except SetupError as exc:
            security = self.config.security
            works = ["call_api"] if security.agent_call_api else []
            if security.agent_call_command and self.config.commands:
                works.append("call_command")
            if security.agent_query_db and self.config.databases:
                works.append("query_db")
            if security.agent_read_mail and self.config.mail:
                works.append("read_mail")
            if not works:
                return contract("needs_user", str(exc), data)
            data["run_task"] = str(exc)
            named = " and ".join(filter(None, (", ".join(works[:-1]), works[-1])))
            return contract("ok", f"{named} work{'s' * (len(works) == 1)}, and so does "
                            f"all that needs no model. run_task doesn't yet: {exc}", data)  # fmt: skip
        return contract("ok", "mi is ready", data)

    def envfile(self, op: str, args: Any) -> dict[str, Any]:
        """An env-file operation called directly over MCP: no model, no task."""
        from mi_bot import confirm, envfiles

        if not isinstance(args, dict):
            return contract("error", "arguments must be an object", {"error": "bad_args"})
        if broken := self.sync():
            return broken
        allowed_as = "set" if op == "fill" else op  # a fill is one `set` after another (K5.3)
        if allowed_as not in self.envfile_ops:  # off for agents unless the config lists it (B1)
            result = contract("needs_user", envfiles.off_for_agents(allowed_as, self.config),
                              {"op": op, "error": "agent_op_off"})  # fmt: skip
            self._log_envfile(op, result)
            return result
        names = _FILE_ARGS[op]
        for name in names.values():  # said here, since run_op has names of its own for them
            if not isinstance(args.get(name), str) or not args[name].strip():
                odd = sorted(set(args) - {*names.values(), "key", "overwrite", "reason", "cwd"})
                not_one = f"; there is no argument {', '.join(map(repr, odd))}" if odd else ""
                return contract("error", f"`{name}` must name a file{not_one}",
                                {"op": op, "error": "bad_args"})  # fmt: skip
        mapped = {slot: args[name] for slot, name in names.items()}
        if op in ("set", "copy", "move"):
            mapped |= {"key": args.get("key"), "overwrite": args.get("overwrite", False)}
        reason = args.get("reason") or ""
        if not isinstance(reason, str) or len(reason) > confirm.MAX_WORDS:
            return contract("error", f"`reason` is text of at most {confirm.MAX_WORDS} characters",
                            {"op": op, "error": "bad_args"})  # fmt: skip
        cwd = args.get("cwd") if isinstance(args.get("cwd"), str) else None

        spaced = []

        def prompt(key: str, file: str) -> str | None:
            value = self._ask_value(key, file, reason.strip())
            spaced.extend([key] if value and value != value.strip() else [])
            return value

        result = envfiles.run_op(op, mapped, cwd=cwd, config=self.config, prompt_value=prompt,
                                 os_confirm=self.confirm, history=self.history, uses=self.uses)  # fmt: skip
        if result["data"].get("error") == "key_exists":
            result["summary"] += (
                ". If the user wants it replaced, call this again with overwrite: true"
            )
        if spaced and result["status"] == "ok":
            result["summary"] += (f". What the user typed for {', '.join(spaced)} begins or ends with a space, and mi "
                                  "kept it: if that isn't part of it, they can set it again")  # fmt: skip
        self._log_envfile(op, result)
        return result

    def _log_envfile(self, op: str, result: dict[str, Any]) -> None:
        self._log_call(f"envfile_{op}", result)

    def _log_call(self, tool: str, result: dict[str, Any]) -> None:
        if self.log:
            self.log.event("tool_call", tool=tool, status=result["status"],
                           error_type=error_code(result["data"].get("error"))
                           if result["status"] != "ok" else None)  # fmt: skip

    def close(self) -> None:
        questions.close_all()
        stop_all()
        with self._init_lock:
            if self._runtime is not None:
                self._runtime.stop()
            self._wipe([*self._replaced, *self._session.values()])
            self._session, self._replaced = {}, []
            self.tokens.drop()


def _given_up() -> bool:
    """Whether the agent no longer waits for what the user is asked about."""
    return (left := questions.gone.get()) is not None and left.is_set()


def _pause(turn: waiting.Turn) -> None:
    """After a question that went with its agent: a click that was meant for it shouldn't answer the next. Where mi
    has the lock that all of the user's mi share, whoever gets that next sees to it."""
    if _given_up() and not turn.held:
        time.sleep(PAUSE)


def _envfile_dialog(*args) -> str | None:
    from mi_bot import confirm

    return confirm.os_envfile_prompt(*args)


def _sent_as(spec) -> dict[str, str]:
    """How a key is sent, where `use_in_meaning` doesn't say it already. The agent has to leave
    that header, or that name in the URL, to mi."""
    said = {} if spec.auth == "bearer" else {"auth": spec.auth}
    return said | ({"auth_prefix": spec.auth_prefix} if spec.auth_prefix else {})


def _for_scripts(config, spec: SecretSpec) -> dict[str, str]:
    """How an agent runs a script with this key, if it may. A client in a container has no `mi` there."""
    from mi_bot import gitting
    from mi_bot.policy import UrlRule
    from mi_bot.standin import sends_to

    if not spec.scripts or not _could_be_for_scripts(config, spec):
        return {}
    repositories = gitting.repositories(map(UrlRule.parse, spec.allow_urls))
    pushes = any(rule.method in (None, "POST") for rule in repositories)
    said = {"for_scripts": f"{_mi()} with {spec.name} -- {'git push' if pushes else 'COMMAND'}"}
    if len(repositories) == len(spec.allow_urls):  # git finds mi's address by itself
        return said
    return {**said, "script_sends_to": sends_to(spec)}


def _how_to_allow_scripts(config, names: list[str]) -> str:
    kinds = [(scripts_setting("NAME"), "NAME")] if any(n in config.secrets for n in names) else []
    if any(
        name in config.envfiles for name in names
    ):  # which has its own section, and a name for each key
        kinds.append((scripts_setting("NAME.KEY"), "NAME.KEY"))
    setting = ", or for an env file ".join(where for where, _ in kinds)
    commands = " or ".join(f"`{_mi()} with {name} -- COMMAND`" for _, name in kinds)
    return (f"The user writes {setting}, and then {commands} runs a script with a stand-in for the key. Ask for that: never tell "
            "them to put a key in a shell or a file for it.")  # fmt: skip


def _could_be_for_scripts(config, spec: SecretSpec | EnvFileSpec) -> bool:
    """Whether `scripts = true` is all that it takes, or has done."""
    somewhere = getattr(spec, "all_urls", spec.allow_urls)  # an env file's keys can have their own
    usable = somewhere and "auth" in spec.inject and spec.response != "status"
    return bool(usable and not config.client and config.security.agent_call_api)


def _envfile_item(config, name: str, spec) -> dict[str, Any]:
    """An [envfiles] entry as list_secrets shows it: each key is the secret NAME.KEY. Key
    names are read now, structure only; a file mi can't read shows why, never its text."""
    from mi_bot import envfiles
    from mi_bot.secrets.base import SecretError
    from mi_bot.standin import variable

    item: dict[str, Any] = {"name": name, "kind": "env_file", "path": spec.path,
                            "description": spec.description}  # fmt: skip
    if config.client:  # where it is on this machine is nothing it can use
        del item["path"]
    try:
        item["keys"] = envfiles.entry_keys(config, name)
    except SecretError as exc:
        item.update(keys=[], error=getattr(exc, "code", "env_file_unreadable"), problem=str(exc))
    somewhere = spec.all_urls
    item.update(
        use_in=list(spec.inject), allowed_urls=list(spec.allow_urls),
        key_settings={k: {f: list(v) if isinstance(v, tuple) else v for f, v in s.items()}
                      for k, s in spec.keys.items()},
        public_keys=list(spec.public_keys), confirm=when_asked(config, spec.confirm, somewhere),
        **_sent_as(spec),
    )  # fmt: skip
    if spec.scripts and _could_be_for_scripts(config, spec):
        item["for_scripts"] = f"{_mi()} with {name}.KEY -- COMMAND"
        item["script_sends_to"] = (f"${variable(name)}_KEY_API in place of the site, with $KEY as the key, where KEY is its name in "
                                   "capitals. The site itself refuses that key")  # fmt: skip
    return item


def _check_it_starts(runtime) -> None:
    """A llama-server that is there may lack a library, and run_task would be the first to find out."""
    from mi_bot.runtime.llamacpp import server_problem, with_fix

    binary = getattr(runtime, "binary", None)
    if binary and (problem := server_problem(binary)):
        raise SetupError(f"llama-server can't start: {with_fix(problem)}")


def _expected(backend: str) -> dict:
    from mi_bot.runtime import sandbox

    return sandbox.describe()["llama.cpp" if backend == "llamacpp" else "ollama"]
