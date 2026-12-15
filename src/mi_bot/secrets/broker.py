"""Just-in-time secret access for one task.

The broker is created when a task starts and wiped when it ends (in a `finally`). It:

* refuses any secret outside the task's authorized set,
* asks the user (OS dialog) before first use when the secret or config says so,
* fetches from the store only on first use and caches for the rest of the task,
* registers every fetched value with the task's scrubber, so it is redacted from
  observations, results and model-written requests from then on.
"""

from __future__ import annotations

import time
from collections.abc import Callable

from mi_bot.config import Config, SecretSpec
from mi_bot.log import EventLog
from mi_bot.policy import PolicyError
from mi_bot.scrub import Scrubber
from mi_bot.secrets.base import ConfirmationDenied, SecretStore, SecretValue, StoreUnavailable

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
    ):
        self.config = config
        self.stores = stores
        self.authorized = set(authorized)
        self.scrubber = scrubber  # everything: applied to results leaving the process
        self.hidden = hidden  # only what the model may not see: applied to observations
        self.confirm = confirm
        self.log = log
        self.task_id = task_id
        self._cache: dict[str, SecretValue] = {}
        self._confirmed: set[str] = set()
        self.uses: list[str] = []  # a name per value handed to a tool, in order (never values)
        self._wiped = False

    def spec(self, name: str) -> SecretSpec:
        if name not in self.config.secrets or name not in self.authorized:
            raise PolicyError("unknown_secret", f"secret {name!r} is not available to this task")
        return self.config.secrets[name]

    def get(self, name: str, tool: str, destination: str) -> str:
        if self._wiped:
            raise RuntimeError("the broker for this task has been wiped")
        spec = self.spec(name)
        if (spec.confirm or self.config.security.confirm_all) and name not in self._confirmed:
            answer = self.confirm(name, tool, destination) if self.confirm else None
            if self.log:
                status = {True: "ok", False: "denied", None: "needs_user"}[answer]
                self.log.event("confirm", task_id=self.task_id, tool=tool, status=status)
            if answer is not True:
                raise ConfirmationDenied(
                    "the user did not approve this use of a secret"
                    if answer is False
                    else "this secret needs confirmation, but no confirmation dialog is available"
                )
            self._confirmed.add(name)
        if name not in self._cache:
            store = self.stores.get(spec.scheme)
            if store is None:
                raise StoreUnavailable(f"no store for {spec.scheme}:// references")
            started = time.monotonic()
            value = store.fetch(spec.ref)
            self._cache[name] = value
            self.scrubber.add(name, value.reveal())
            if self.hidden is not None and not self.config.model_visible(spec):
                self.hidden.add(name, value.reveal())
            if self.log:
                ms = int((time.monotonic() - started) * 1000)
                self.log.event("secret_fetch", task_id=self.task_id, status="ok", duration_ms=ms)
        self.uses.append(name)
        return self._cache[name].reveal()

    def note_use(self, name: str) -> None:
        """A value the model typed itself (direct mode), going where the policy allowed it."""
        self.uses.append(name)

    def fetched(self) -> list[str]:
        return sorted(self._cache)

    def wipe(self) -> None:
        for value in self._cache.values():
            value.wipe()
        self._cache.clear()
        self._wiped = True
