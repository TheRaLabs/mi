"""Just-in-time secret access for one task.

The broker is created when a task starts and wiped when it ends (in a `finally`). It:

* refuses any secret outside the task's authorized set,
* asks the user (OS dialog) before first use when the secret or config says so,
* fetches from the store only on first use and caches for the rest of the task,
* registers every fetched value with the task's scrubber, so it is redacted from
  observations, results and model-written requests from then on.

A key of an [envfiles] entry (NAME.KEY) is fetched from the entry's file: one read per
entry per task, on the first use of any of its keys, and confirmed once per entry. Its
value is registered for redaction only (literal=False), in every form it could come back
in, and is never model-visible (part2-spec.md, Q7-Q13). A command can be handed an entry's
whole file (env_file): only one the task may use whole, after the same confirmation and
from the same read, with every value of the file registered first (part3-spec.md, S5).

A secret with an exchange (next-asks X) is never handed out. A tool that asks for it gets the
short-lived token that mi swapped it for, so whatever the tool does, it does with that.
"""

from __future__ import annotations

import time
from collections.abc import Callable

from mi_bot.config import Config, SecretSpec, split_key
from mi_bot.exchange import Token, Tokens, not_signed_in
from mi_bot.log import EventLog
from mi_bot.policy import PolicyError
from mi_bot.scrub import Scrubber
from mi_bot.secrets.base import (
    ConfirmationDenied,
    SecretNotFound,
    SecretStore,
    SecretValue,
    StoreUnavailable,
)
from mi_bot.uses import RECORD_THEIR_OWN, WEB_TOOLS, Uses

# (secret name, tool name, destination host or command) -> True (allow) / False / None (no UI)
Confirm = Callable[[str, str, str], bool | None]


class SecretBroker:
    def __init__(
        self,
        config: Config,
        stores: dict[str, SecretStore],
        authorized: set[str],
        scrubber: Scrubber,
        confirm: Confirm | None = None,
        log: EventLog | None = None,
        task_id: str | None = None,
        hidden: Scrubber | None = None,
        specs: dict[str, SecretSpec] | None = None,
        entries: set[str] | None = None,
        *,
        record: Uses,
        tokens: Tokens | None = None,
    ):
        self.config = config
        # the task's secrets: the configured ones, plus each [envfiles] key as NAME.KEY
        self.specs = dict(config.secrets if specs is None else specs)
        self.stores = stores
        self.authorized = set(authorized)
        # [envfiles] entries the task may use whole: a command may be handed their file
        self.entries = set(entries or ())
        self.scrubber = scrubber  # everything: applied to results leaving the process
        self.hidden = hidden  # only what the model may not see: applied to observations
        self.confirm = confirm
        self.log = log
        self.task_id = task_id
        self._cache: dict[str, SecretValue] = {}
        self._confirmed: set[str] = set()  # secret or [envfiles] entry names, said yes to
        self._files: dict = {}  # entry name -> its EnvFile, read once for this task
        self.record = record  # what keys were used for: a tool that doesn't say so itself (U4)
        self.uses: list[str] = []  # a name per value handed to a tool, in order (never values)
        self._wiped = False
        # what keys with an exchange were swapped for, and the task whose request that is: its
        # ToolContext says so itself
        self.tokens = tokens if tokens is not None else Tokens()
        self.ctx = None
        self._age = self.tokens.age  # before any value is read (Tokens.get)
        # those handed out, and whether each is from an earlier request
        self._given: dict[str, tuple[Token, bool]] = {}

    def spec(self, name: str) -> SecretSpec:
        if name not in self.specs or name not in self.authorized:
            raise PolicyError("unknown_secret", f"secret {name!r} is not available to this task")
        return self.specs[name]

    def ask(self, who: str, tool: str, destination: str) -> bool | None:
        """The OS confirmation for a secret, or for an [envfiles] entry by its name: asked at
        most once per task, since a yes holds for the rest of it."""
        if who in self._confirmed:
            return True
        if self.config.client:
            destination += f"\nasked by: your client {self.config.client}"
        answer = self.confirm(who, tool, destination) if self.confirm else None
        if self.log:
            status = {True: "ok", False: "denied", None: "needs_user"}[answer]
            self.log.event("confirm", task_id=self.task_id, tool=tool, status=status)
        if answer is True:
            self._confirmed.add(who)
        return answer

    def get(self, name: str, tool: str, destination: str, *, approved: bool = False) -> str:
        """`approved`: the user has just said yes to the very request this is for. That holds for
        nothing else, so it isn't remembered as the answer to `ask` is."""
        if self._wiped:
            raise RuntimeError("the broker for this task has been wiped")
        spec = self.spec(name)
        key = split_key(name)
        # what a tool that isn't mi's does with it nobody can tell, so it counts as a change (key-caps C7)
        counts = [] if tool in RECORD_THEIR_OWN else [(spec, "changes"), (spec, "uses")]
        self.record.may([name])  # no value is read of what is locked
        self.record.caps.check(counts)  # nobody is asked about what a limit refuses
        if not approved:
            self.approve(name, tool, destination)
        self.record.caps.take(counts)
        if name not in self._cache:
            started = time.monotonic()
            if key is not None:
                value = self._from_file(*key)
            else:
                value = self.fetch(spec)
            self._cache[name] = value
            if self.log:
                ms = int((time.monotonic() - started) * 1000)
                self.log.event("secret_fetch", task_id=self.task_id, status="ok", duration_ms=ms)
        value = self._cache[name].reveal()
        if spec.exchange is not None:
            value = self._swapped(spec, value)
        self._handed(name, tool, destination)
        self.uses.append(name)
        return value

    def fetch(self, spec: SecretSpec) -> SecretValue:
        """The value as its store has it now, taken out of everything from here on."""
        store = self.stores.get(spec.scheme)
        if store is None:
            raise StoreUnavailable(f"no store for {spec.scheme}:// references")
        try:
            value = store.fetch(spec.ref)
        except SecretNotFound:
            if spec.exchange is not None and spec.exchange.signed_in:
                raise not_signed_in(self.config, spec.name, self.record.by == "you") from None
            raise
        self.scrubber.add(spec.name, value.reveal())
        if self.hidden is not None and not self.config.model_visible(spec):
            self.hidden.add(spec.name, value.reveal())
        return value

    def approve(self, name: str, tool: str, destination: str) -> None:
        """Ask for this use, where the config says to. `get` does it too: asking first is for a
        request with several keys, so that none is swapped for a token before each has its yes."""
        if self.config.security.confirm_all or self._asks(self.spec(name), tool):
            key = split_key(name)
            answer = self.ask(key[0] if key else name, tool, destination)  # an entry asks once
            if answer is not True:
                raise ConfirmationDenied(
                    "the user did not approve this use of a secret"
                    if answer is False
                    else "this secret needs confirmation, but no confirmation dialog is available"
                )

    def _swapped(self, spec: SecretSpec, stored: str) -> str:
        if self.ctx is None:
            raise StoreUnavailable(f"{spec.name} is swapped for a token, which only a task can do")
        given = self.tokens.get(self.ctx, spec, stored, self._age)
        self._given[spec.name] = given
        return given[0].value

    def refused(self, name: str) -> bool:
        """A site answered 401 to a request with this key. mi forgets the token, so the next request
        gets another. Whether this one may be tried again with it: the token was from before, and
        may have been withdrawn since."""
        token, before = self._given.pop(name, (None, False))
        if token is not None:
            self.tokens.refused(name, token)
        return before

    def _asks(self, spec: SecretSpec, tool: str) -> bool:
        """Whether this use needs a yes from here. With "changes", what mi's own web tools send
        is asked about where the request is known (tools/changes.py). Any other tool asks, as
        with True: nobody can tell what it will do."""
        if spec.confirm == "changes":
            return tool not in WEB_TOOLS
        return bool(spec.confirm)

    def env_file(self, entry: str, tool: str, destination: str):
        """An [envfiles] entry's whole file, for a command to be handed (part3-spec.md S5):
        only an entry the task may use whole, after its confirmation (once per task, shared
        with its keys' HTTP use), from the task's one read of the file. Every value in the
        file is registered before the program can start, since the program may print any of
        them, and the entry is noted as used (a run that exits 0 counts it)."""
        if self._wiped:
            raise RuntimeError("the broker for this task has been wiped")
        if entry not in self.entries:
            raise PolicyError(
                "unknown_secret", f"the env file {entry!r} is not available to this task"
            )
        self.record.may([entry])
        if self.config.envfiles[entry].confirm or self.config.security.confirm_all:
            answer = self.ask(entry, tool, destination)
            if answer is not True:
                raise ConfirmationDenied(
                    "the user did not approve this use of an env file"
                    if answer is False
                    else "this env file needs confirmation, but no confirmation dialog is available"
                )
        env = self._read(entry)
        for key in env.keys():
            self._register(env, entry, key)
        self._handed(entry, tool, destination)
        self.uses.append(entry)
        return env

    def _handed(self, name: str, tool: str, destination: str) -> None:
        """A key or an env file given to a tool that records nothing itself, such as a
        plugin's: mi can't see what it does with it, so the handover is the record."""
        if tool not in RECORD_THEIR_OWN:
            self.record.start(tool, [name], self.scrubber, to=destination).end("handed over")

    def _from_file(self, entry: str, key: str) -> SecretValue:
        """One key of an [envfiles] entry. The file is read once per task, after the
        entry's confirmation; the key's value rules are checked now (B1)."""
        env = self._read(entry)
        value = env.value(key)  # value_unreadable, naming the rule and the line
        if not value:
            raise SecretNotFound(f"the env file of {entry} has no value for {key}")
        self._register(env, entry, key)
        return SecretValue(value)

    def _read(self, entry: str):
        """The entry's file, read once per task."""
        from mi_bot import envfiles

        env = self._files.get(entry)
        if env is None:
            envfiles.check_alone(self.config, entry)  # still its own file (a link since?)
            env = envfiles.read_env_file(envfiles.entry_path(self.config.envfiles[entry]))
            self._files[entry] = env
        return env

    def _register(self, env, entry: str, key: str) -> None:
        """Every form a key's value could come back in, for redaction only: hidden from the
        model in both exposure modes, and never part of the literal check (D1). Nothing for
        a key in the entry's public_keys."""
        from mi_bot import envfiles

        if key in self.config.envfiles[entry].public_keys:
            return
        for label, text in envfiles.value_forms(env, entry, key):
            self.scrubber.add(label, text, literal=False)
            if self.hidden is not None:
                self.hidden.add(label, text, literal=False)

    def note_use(self, name: str) -> None:
        """A use the broker didn't hand out itself: a value the model typed (direct mode),
        going where the policy allowed it, or a key of an env file a command was handed."""
        self.uses.append(name)

    def fetched(self) -> list[str]:
        return sorted(self._cache)

    def wipe(self) -> None:
        for value in self._cache.values():
            value.wipe()
        self._cache.clear()
        self._files.clear()  # env-file reads: plain strings, dropped (THREAT_MODEL.md)
        self._given.clear()
        self.ctx = None  # it holds this broker, and the two would outlive the task together
        self._wiped = True
