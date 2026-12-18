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
in, and is never model-visible (part2-spec.md, Q7-Q13).
"""

from __future__ import annotations

import time
from collections.abc import Callable

from mi_bot.config import Config, SecretSpec, split_key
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
    ):
        self.config = config
        # the task's secrets: the configured ones, plus each [envfiles] key as NAME.KEY
        self.specs = dict(config.secrets if specs is None else specs)
        self.stores = stores
        self.authorized = set(authorized)
        self.scrubber = scrubber  # everything: applied to results leaving the process
        self.hidden = hidden  # only what the model may not see: applied to observations
        self.confirm = confirm
        self.log = log
        self.task_id = task_id
        self._cache: dict[str, SecretValue] = {}
        self._confirmed: set[str] = set()  # secret or [envfiles] entry names, said yes to
        self._files: dict = {}  # entry name -> its EnvFile, read once for this task
        self.uses: list[str] = []  # a name per value handed to a tool, in order (never values)
        self._wiped = False

    def spec(self, name: str) -> SecretSpec:
        if name not in self.specs or name not in self.authorized:
            raise PolicyError("unknown_secret", f"secret {name!r} is not available to this task")
        return self.specs[name]

    def ask(self, who: str, tool: str, destination: str) -> bool | None:
        """The OS confirmation for a secret, or for an [envfiles] entry by its name: asked at
        most once per task, since a yes holds for the rest of it."""
        if who in self._confirmed:
            return True
        answer = self.confirm(who, tool, destination) if self.confirm else None
        if self.log:
            status = {True: "ok", False: "denied", None: "needs_user"}[answer]
            self.log.event("confirm", task_id=self.task_id, tool=tool, status=status)
        if answer is True:
            self._confirmed.add(who)
        return answer

    def get(self, name: str, tool: str, destination: str) -> str:
        if self._wiped:
            raise RuntimeError("the broker for this task has been wiped")
        spec = self.spec(name)
        key = split_key(name)
        if spec.confirm or self.config.security.confirm_all:
            answer = self.ask(key[0] if key else name, tool, destination)  # an entry asks once
            if answer is not True:
                raise ConfirmationDenied(
                    "the user did not approve this use of a secret"
                    if answer is False
                    else "this secret needs confirmation, but no confirmation dialog is available"
                )
        if name not in self._cache:
            started = time.monotonic()
            if key is not None:
                value = self._from_file(*key)
            else:
                store = self.stores.get(spec.scheme)
                if store is None:
                    raise StoreUnavailable(f"no store for {spec.scheme}:// references")
                value = store.fetch(spec.ref)
                self.scrubber.add(name, value.reveal())
                if self.hidden is not None and not self.config.model_visible(spec):
                    self.hidden.add(name, value.reveal())
            self._cache[name] = value
            if self.log:
                ms = int((time.monotonic() - started) * 1000)
                self.log.event("secret_fetch", task_id=self.task_id, status="ok", duration_ms=ms)
        self.uses.append(name)
        return self._cache[name].reveal()

    def _from_file(self, entry: str, key: str) -> SecretValue:
        """One key of an [envfiles] entry. The file is read once per task, after the
        entry's confirmation; the key's value rules are checked now (B1)."""
        from mi_bot import envfiles

        spec = self.config.envfiles[entry]
        env = self._files.get(entry)
        if env is None:
            envfiles.check_alone(self.config, entry)  # still its own file (a link since?)
            env = envfiles.read_env_file(envfiles.entry_path(spec))
            self._files[entry] = env
        value = env.value(key)  # value_unreadable, naming the rule and the line
        if not value:
            raise SecretNotFound(f"the env file of {entry} has no value for {key}")
        if key not in spec.public_keys:
            # every form it could come back in, for redaction only: hidden from the model
            # in both exposure modes, and never part of the literal check (D1)
            for label, text in envfiles.value_forms(env, entry, key):
                self.scrubber.add(label, text, literal=False)
                if self.hidden is not None:
                    self.hidden.add(label, text, literal=False)
        return SecretValue(value)

    def note_use(self, name: str) -> None:
        """A value the model typed itself (direct mode), going where the policy allowed it."""
        self.uses.append(name)

    def fetched(self) -> list[str]:
        return sorted(self._cache)

    def wipe(self) -> None:
        for value in self._cache.values():
            value.wipe()
        self._cache.clear()
        self._files.clear()  # env-file reads: plain strings, dropped (THREAT_MODEL.md)
        self._wiped = True
