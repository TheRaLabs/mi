"""The tool interface. Built-in tools and plugins implement the same contract.

A tool declares a JSON schema for its arguments (built per task, because enums like
"which secrets may be used for auth" depend on the task) and whether it receives secrets.
That is its author's word: every tool has the task's broker in its context, and what the
broker hands over is recorded with the tool's name.
"""

from __future__ import annotations

import contextlib
import ssl
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from mi_bot.config import Config, EnvFileSpec, SecretSpec
from mi_bot.log import EventLog
from mi_bot.policy import EgressPolicy
from mi_bot.scrub import Scrubber
from mi_bot.secrets.broker import SecretBroker
from mi_bot.uses import Uses


class ToolError(Exception):
    """A tool failed in a way the model may be able to fix. Code and message must hold no
    values: the code is logged, the message goes to the model."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass
class Catalog:
    """What the model may use in this task."""

    secrets: dict[str, SecretSpec]
    visible: set[str]  # secrets whose values the model may read
    commands: dict[str, Any]  # name -> CommandSpec
    task: str = ""  # the task's text, for tools whose schema depends on what it asks
    envfiles: dict[str, EnvFileSpec] = field(default_factory=dict)  # entries, for the prompt

    def for_slot(self, slot: str) -> list[str]:
        return sorted(n for n, s in self.secrets.items() if slot in s.inject and s.allow_urls)

    def lines(self) -> dict[str, list[str]]:
        """The catalog's lines, by the name each starts with: a secret's own name, or an
        [envfiles] entry's for the keys it lists. A key that goes somewhere its entry's line
        can't say (other URLs or slots) has a line of its own. Keys are NAME.KEY, and a
        configured name never holds a dot."""
        out: dict[str, list[str]] = {}
        for name in sorted(self.secrets):
            entry, dot, key = name.partition(".")
            spec = self.envfiles.get(entry) if dot else None
            line = entry if spec is not None and not spec.own_line(key) else name
            out.setdefault(line, []).append(name)
        return out

    def size(self) -> int:
        """What budget.MAX_CATALOG counts: the lines of the model's catalog. An [envfiles]
        entry is one, however many keys it lists (A5)."""
        return len(self.lines())


@dataclass(frozen=True)
class Answer:
    """One HTTP exchange: which secrets that very request carried, and the site's status."""

    method: str
    url: str
    status: int
    carried: frozenset[tuple[str, str]]  # (secret name, slot), never values


@dataclass
class ToolContext:
    config: Config
    policy: EgressPolicy
    broker: SecretBroker | None
    scrub_all: Scrubber  # every secret and issued credential in the task
    scrub_hidden: Scrubber  # only what the model must not see
    deadline: float
    task_id: str
    uses: Uses  # the record of what keys were used for (direct-calls U); no default, on purpose
    cancel: threading.Event  # set when the caller cancels: nothing is sent after that
    log: EventLog | None = None
    ssl_context: ssl.SSLContext | None = None
    # per-task tool state (cookie jar...). "of": the mailbox or the MCP server that all of it is for, which can be locked
    state: dict[str, Any] = field(default_factory=dict)
    sent_to: list[str] = field(default_factory=list)  # every URL a request went to, each hop
    answers: list[Answer] = field(default_factory=list)  # and how each was answered (K2)
    ran_command: bool = False  # a configured program ran: where it went, mi can't see
    # secrets mi added to a call the model left them out of: {"secret", "tool", "to"}
    attached: list[dict[str, str]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.broker is not None:  # it swaps a key for a token within this task's time and checks
            self.broker.ctx = self
        if self.policy is not None:  # it looks up hosts, which can take a while
            self.policy.still_wanted = self.require_time

    @contextlib.contextmanager
    def on_time(self) -> Iterator[None]:
        """What mi does with an answer counts as the task's time, however long a site's text makes
        it: past the deadline, the scrubbers raise. Not after: the result has to be scrubbed."""

        def tick() -> None:
            if self.remaining() <= 0:
                raise TimeoutError("the task deadline was reached")

        both = self.scrub_all, self.scrub_hidden
        before = [scrubber.tick for scrubber in both]
        for scrubber in both:
            scrubber.tick = tick
        try:
            yield
        finally:
            for scrubber, was in zip(both, before, strict=True):
                scrubber.tick = was

    def remaining(self) -> float:
        return self.deadline - time.monotonic()

    def require_time(self) -> None:
        """Before anything is sent or run: there is time left, and nobody cancelled."""
        if self.cancel.is_set():
            raise Cancelled()
        if self.remaining() <= 0:
            raise TimeoutError("the task deadline was reached")


class Cancelled(Exception):
    """The caller cancelled, perhaps while a dialog was open."""


class Tool:
    name: str = ""
    description: str = ""
    accepts_secrets: bool = False

    def available(self, catalog: Catalog) -> bool:
        return True

    def schema(self, catalog: Catalog) -> dict[str, Any]:
        raise NotImplementedError

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        raise NotImplementedError

    def finishes_on_repeat(self, args: dict[str, Any], ctx: ToolContext) -> bool:
        """Whether the model repeating this call a third time, after it succeeded, finishes
        the task with the result's own `summary` (agent.py, B2). Only for a call mi checked
        against the request, whose summary mi wrote: never one whose text a page wrote, or
        that the model may have picked wrongly."""
        return False
