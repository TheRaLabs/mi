"""Context budget: keep every prompt inside the model's window, or fail before calling it.

For llama.cpp the count is exact: the runtime renders the chat template and tokenizes
it. For Ollama it is an estimate (UTF-8 bytes, which bound the token count since every
token decodes to at least one byte, plus a calibrated template overhead), and the
caller checks Ollama's reported prompt size after the call. Overflow is an accuracy
problem, never a secrecy one: no security property depends on the prompt surviving.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

MAX_TASK_CHARS = 4000
MAX_CONTEXT_CHARS = 2000
MAX_CATALOG = 12
OUTPUT_RESERVE = 384
OBSERVATION_CHARS = 1500


class BudgetError(Exception):
    pass


def check_inputs(task: str, context: object, n_secrets: int) -> None:
    if not isinstance(task, str) or not task.strip():
        raise BudgetError("task must be a non-empty string")
    if len(task) > MAX_TASK_CHARS:
        raise BudgetError(f"task is longer than {MAX_TASK_CHARS} characters")
    if context is not None and len(json.dumps(context, default=str)) > MAX_CONTEXT_CHARS:
        raise BudgetError(f"context is larger than {MAX_CONTEXT_CHARS} characters of JSON")
    if n_secrets > MAX_CATALOG:
        raise BudgetError(
            f"more than {MAX_CATALOG} secrets would be offered to the model; "
            "pass `secrets` to name the ones this task needs"
        )


def estimate_tokens(messages: list[dict[str, str]], framing: tuple[float, float]) -> int:
    fixed, per_message = framing
    content = sum(len(m["content"].encode("utf-8")) for m in messages)
    return int(content + fixed + per_message * len(messages))


@dataclass
class Count:
    tokens: int
    exact: bool


def count(client, messages: list[dict[str, str]], framing: tuple[float, float]) -> Count:
    exact = client.count_tokens(messages)
    if exact is not None:
        return Count(exact, True)
    return Count(estimate_tokens(messages, framing), False)


def fits(n_tokens: int, ctx: int) -> bool:
    return n_tokens + OUTPUT_RESERVE <= ctx


def truncate(text: str, limit: int = OBSERVATION_CHARS) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"... [truncated {len(text) - limit} chars]"
