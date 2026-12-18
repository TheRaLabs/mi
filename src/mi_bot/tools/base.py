"""The tool interface. Built-in tools and plugins implement the same contract.

A tool declares a JSON schema for its arguments (built per task, because enums like
"which secrets may be used for auth" depend on the task) and whether it can receive
secrets. A tool that cannot receive secrets never gets a broker.
"""

from __future__ import annotations

import ssl
import time
from dataclasses import dataclass, field
from typing import Any

from mi_bot.config import Config, SecretSpec
from mi_bot.log import EventLog
from mi_bot.policy import EgressPolicy
from mi_bot.scrub import Scrubber
from mi_bot.secrets.broker import SecretBroker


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

    def for_slot(self, slot: str) -> list[str]:
        return sorted(n for n, s in self.secrets.items() if slot in s.inject and s.allow_urls)


@dataclass
class ToolContext:
    config: Config
    policy: EgressPolicy
    broker: SecretBroker | None
    scrub_all: Scrubber  # every secret and issued credential in the task
    scrub_hidden: Scrubber  # only what the model must not see
    deadline: float
    task_id: str
    log: EventLog | None = None
    ssl_context: ssl.SSLContext | None = None
    state: dict[str, Any] = field(default_factory=dict)  # per-task tool state (cookie jar...)
    sent_to: list[str] = field(default_factory=list)  # every URL a request went to, each hop
    ran_command: bool = False  # a configured program ran: where it went, mi can't see
    # secrets mi added to a call the model left them out of: {"secret", "tool", "to"}
    attached: list[dict[str, str]] = field(default_factory=list)

    def remaining(self) -> float:
        return self.deadline - time.monotonic()

    def require_time(self) -> None:
        if self.remaining() <= 0:
            raise TimeoutError("the task deadline was reached")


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
