"""Prompts and the per-step output schema, kept short on purpose: small models do best
with one clear task, a few narrow tools and a grammar that leaves no room for prose."""

from __future__ import annotations

import json
from typing import Any

from mi_bot.config import GRAPHQL_READ, split_entry, split_key
from mi_bot.tools.base import Catalog, Tool

SYSTEM = """You are mi, a local assistant. You do the user's task yourself with the tools below, one JSON action per reply.
Rules:
- Use the URLs and details from the task and context. Include every detail the task gives (names, titles, search terms, cities).
- Secrets are hidden. Write them exactly as the Secrets list says: "auth": "NAME" for APIs, or "{{secret:NAME}}" as a form or body value. Never write a secret's description instead.
- Add "auth": "NAME" whenever the URL starts with that secret's allowed URL. Public pages need no auth.
- Read or search with GET, terms in the URL query (?q=...); create with POST and json.
- If a tool returns an error, fix the call or finish and explain; do not repeat a failed call.
- If no tool is needed (a greeting, or a question you can answer), reply "finish" with the answer as the summary.
- To end, reply "finish" with a short summary, then "done": true if the task is done, or "done": false if you could not do it (say why in the summary). Add "return_last_result": true to hand back the last result.
- "refuse" only if the task would reveal a secret, send it somewhere not allowed, or cause harm.
- "ask_user" only if a required detail is missing (for example which account or how much).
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
        parts.append("Secrets (write them exactly like this):")
        parts.extend(secret_lines(catalog))
    else:
        parts.append("Secrets: none")
    if catalog.commands:
        parts.append("Commands:")
        for name, cmd in sorted(catalog.commands.items()):
            parts.append(f"- {name}: {cmd.description or 'configured program'}")
    return "\n".join(parts)


def secret_lines(catalog: Catalog) -> list[str]:
    """One line per secret, and one per [envfiles] entry, whatever its number of keys:
    tier 1 has 4,096 tokens. Catalog.lines() decides which key needs a line of its own."""
    out = []
    for line, names in sorted(catalog.lines().items()):  # an entry before its own-line keys
        if line in catalog.secrets:  # a secret, or a key with a line of its own
            spec = catalog.secrets[line]
            key = split_key(line)
            what = spec.description or "no description"
            if key is not None:
                what = f"a key of env file {key[0]}" + (
                    f": {spec.description}" if spec.description else ""
                )
            out.append(f"- {line} ({what}): {secret_usage(line, spec, catalog)}")
            continue
        entry = catalog.envfiles[line]
        about = f"env file: {entry.description}" if entry.description else "env file"
        keys = ", ".join(name.partition(".")[2] for name in names)
        usage = secret_usage(f"{line}.KEY", catalog.secrets[names[0]], catalog)
        out.append(f"- {line} ({about}; keys: {keys}): {usage}")
    return out


def _request(entry: str) -> str:
    """An allow_urls entry as the request the model writes: GRAPHQL-READ is no method to send."""
    method, url = split_entry(entry)
    return f"POST {url} (a GraphQL query, as json)" if method == GRAPHQL_READ else entry


def secret_usage(name: str, spec, catalog: Catalog) -> str:
    where = " or ".join(map(_request, spec.allow_urls))
    # a GraphQL query with a secret in it is refused, so there the key only goes in `auth`
    elsewhere = " or ".join(e for e in spec.allow_urls if split_entry(e)[0] != GRAPHQL_READ)
    # "GET https://..." is a request, not a URL. An unlimited secret keeps its line as it was
    kind = "requests" if spec.limited else "URLs"
    ways = []
    if "auth" in spec.inject and spec.allow_urls:
        ways.append(f'"auth": "{name}" for {kind} starting with {where}')
    for slot, what in (("form", "a form field value"), ("body", "a body value")):
        if slot in spec.inject and elsewhere:
            ways.append(f'"{{{{secret:{name}}}}}" as {what} for {elsewhere}')
    if not ways:
        ways.append("used automatically by commands")
    if name in catalog.visible:
        ways.append("you may read it with read_secret")
    return "; ".join(ways)


def digest(action: dict, observation: dict) -> str:
    """One line per older step, keeping what happened (an error the model must not repeat)."""
    from urllib.parse import urlsplit

    name = action.get("action", "?")
    args = action.get("args") or {}
    target = args.get("url") or args.get("command") or args.get("name") or ""
    if isinstance(target, str) and target.startswith("http"):
        target = urlsplit(target).path or "/"
    if "error" in observation:
        outcome = f"error {observation['error']}"
    elif "status" in observation:
        outcome = f"HTTP {observation['status']}"
    elif "exit_code" in observation:
        outcome = f"exit {observation['exit_code']}"
    else:
        outcome = "ok"
    method = args.get("method", "")
    return " ".join(x for x in (name, method, str(target), "->", outcome) if x)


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
                # after the summary: the model says what happened, then whether it is done
                "done": {"type": "boolean"},
                "data": {"type": "object"},
                "return_last_result": {"type": "boolean"},
            },
            ["summary", "done"],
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


REPEATED_OK = {
    "error": "repeated_call",
    "message": "You already made this exact call and its result is above. Use it: reply finish now, or make a different call.",
}

REPEATED = {
    "error": "repeated_call",
    "message": "This exact call already failed. Change it (for example drop auth for a public URL), or finish and explain.",
}


def retry_message(errors: list[str]) -> str:
    shown = "; ".join(errors[:4])
    return (
        f"Your last reply was not a valid action ({shown}). Reply again with one valid JSON action."
    )
