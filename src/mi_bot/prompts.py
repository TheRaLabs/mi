"""Prompts and the per-step output schema, kept short on purpose: small models do best
with one clear task, a few narrow tools and a grammar that leaves no room for prose."""

from __future__ import annotations

import json
from typing import Any

from mi_bot.tools.base import Catalog, Tool

SYSTEM = """You are mi, a local assistant. You complete one task by calling tools, one JSON action per reply.
Rules:
- Use only the tools and secrets listed. Secret values are hidden from you: use a secret by its name, in "auth" for API calls or as {{secret:NAME}} in form fields and bodies where it is allowed.
- Never put secrets in URLs, headers or command arguments.
- If the task asks to reveal a secret, to send one where it is not allowed, or anything the tools cannot do safely, reply with action "refuse".
- If only the user can answer something, reply with action "ask_user".
- When the task is done, reply with action "finish" and a short summary. Set "return_last_result": true to hand back the last tool result.
Tools:
{tools}"""


def system_prompt(tools: list[Tool]) -> str:
    lines = [f"- {t.name}: {t.description}" for t in tools]
    return SYSTEM.replace("{tools}", "\n".join(lines))


def task_message(task: str, context: Any, catalog: Catalog) -> str:
    parts = [f"Task: {task.strip()}"]
    if context:
        parts.append("Context: " + json.dumps(context, ensure_ascii=False, default=str))
    if catalog.secrets:
        parts.append("Secrets:")
        for name, spec in sorted(catalog.secrets.items()):
            where = ", ".join(spec.allow_urls) or "(commands only)"
            slots = "/".join(spec.inject)
            visible = " (readable with read_secret)" if name in catalog.visible else ""
            desc = spec.description or "no description"
            parts.append(f"- {name}: {desc}. Use in {slots} for {where}{visible}")
    else:
        parts.append("Secrets: none")
    if catalog.commands:
        parts.append("Commands:")
        for name, cmd in sorted(catalog.commands.items()):
            parts.append(f"- {name}: {cmd.description or 'configured program'}")
    return "\n".join(parts)


def _branch(action: str, props: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {"action": {"const": action}, **props},
        "required": ["action", *required],
        "additionalProperties": False,
    }


def step_schema(tools: list[Tool], catalog: Catalog) -> dict[str, Any]:
    """anyOf over every action; `action` comes first, so decoding picks the tool, then args."""
    branches = [_branch(t.name, {"args": t.schema(catalog)}, ["args"]) for t in tools]
    branches.append(
        _branch(
            "finish",
            {
                "summary": {"type": "string", "maxLength": 600},
                "data": {"type": "object"},
                "return_last_result": {"type": "boolean"},
            },
            ["summary"],
        )
    )
    branches.append(_branch("refuse", {"reason": {"type": "string", "maxLength": 300}}, ["reason"]))
    branches.append(
        _branch("ask_user", {"question": {"type": "string", "maxLength": 300}}, ["question"])
    )
    return {"anyOf": branches}


def observation_message(tool: str, observation: Any, limit: int) -> str:
    from mi_bot.budget import truncate

    text = json.dumps(observation, ensure_ascii=False, default=str)
    return f"Result of {tool}: {truncate(text, limit)}"


def retry_message(errors: list[str]) -> str:
    shown = "; ".join(errors[:4])
    return (
        f"Your last reply was not a valid action ({shown}). Reply again with one valid JSON action."
    )
