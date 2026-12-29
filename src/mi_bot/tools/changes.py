"""Ask before a change (docs/sdlc/direct-calls/spec.md A).

A key's `confirm = "changes"` lets reads through, and gives each other request a dialog of its
own that shows it. What a key brings back can carry its power (a session cookie, an issued
token), and mi can't recognise all of it, so while such a key is in play each change of the task
is asked about, whatever it carries. What a key may do at all is the policy's: check_limits.

`web.prepare` asks here after every check of its own and before any key is fetched.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass, field

from mi_bot import confirm
from mi_bot.config import READ_METHODS
from mi_bot.policy import PolicyError, UrlRule
from mi_bot.secrets.base import ConfirmationDenied
from mi_bot.tools.base import ToolContext, ToolError


@dataclass(frozen=True)
class Asked:
    """A request as an agent or the local model wrote it: secrets are still placeholders."""

    method: str
    url: str
    keys: frozenset[str] = frozenset()  # the configured ones it carries
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    kind: str = ""  # the body's media type
    form: dict[str, str] | None = None  # a form's fields, the page's own too
    typed: dict[str, str] = field(default_factory=dict)  # and those it filled in

    @property
    def changes(self) -> bool:
        return self.method not in READ_METHODS

    def shown(self) -> str:
        """The body for a person to read: a form as `name = value` lines, and JSON laid out, when
        that is the same text but for the spaces. If not (two equal names, a number written
        another way), it is shown as it is sent."""
        if self.form is not None:
            return "\n".join(f"{k} = {v}" for k, v in self.typed.items())
        try:
            data = json.loads(self.body)
            if isinstance(data, dict | list) and json.dumps(data) == self.body:
                return json.dumps(data, indent=2, ensure_ascii=False)
        except (ValueError, RecursionError):
            pass
        return self.body


def asking(ctx: ToolContext, names: Iterable[str]) -> list[str]:
    """Those of `names` whose user is asked before a change."""
    asks = {"changes"}
    if ctx.state.get("direct"):  # call_api (C5): where the config is silent, and with True
        asks |= {None, True}  # too, whose own question names the site and not the request
    return sorted(n for n in names if ctx.policy.specs[n].confirm in asks)


def _named(ctx: ToolContext, name: str, req: Asked) -> bool:
    """Whether the config is silent on `confirm`, and an entry names this very method (C5)."""
    spec = ctx.policy.specs[name]
    rules = [UrlRule.parse(entry) for entry in spec.allow_urls]
    return spec.confirm is None and any(r.method and r.allows(req.method, req.url) for r in rules)


def ask_first(ctx: ToolContext, req: Asked, *, hop: bool = False) -> None:
    """Ask the user before a change, where a key in play says to. `hop`: a redirect would send
    it. The yes was for the request the dialog showed, so a change isn't sent on by one (A2)."""
    if not req.changes:
        return
    asked = [n for n in asking(ctx, ctx.policy.in_play) if not _named(ctx, n, req)]
    if asked and hop:
        raise PolicyError("not_approved", "the user approved this change for another address")
    if asked:
        _ask(ctx, req, asked)


def _ask(ctx: ToolContext, req: Asked, asked: list[str]) -> None:
    carried = sorted(req.keys)
    title = confirm.change_title(carried, asked)
    hidden = len(set(req.form or ()) - set(req.typed))
    text = confirm.change_text(title, req.method, req.url, req.headers, req.shown(), hidden)
    if text is None:
        raise ToolError(
            "confirm_too_long",
            f"the user is asked before this {req.method}, and its URL and headers are too long "
            "for the dialog to show whole; make them shorter",
        )
    ask = ctx.broker.confirm if ctx.broker is not None else None
    answer = ask(title, "change", *text) if ask else None
    if ctx.log:
        status = {True: "ok", None: "needs_user"}.get(answer, "denied")
        ctx.log.event("confirm", task_id=ctx.task_id, status=status)
    if answer is None:
        raise ConfirmationDenied(
            f"the user is asked before a change with {', '.join(asked)}, and no dialog can be shown "
            "here (on Linux it needs a screen and zenity). The user can allow it in mi's config: "
            "confirm = false for the key"
        )
    if answer is not True:
        raise ConfirmationDenied(
            "the user did not approve this change, so nothing was sent. Ask them in the chat "
            "before you try it again"
        )
    ctx.require_time()  # it may have been cancelled while the dialog was open (A5)
    ctx.broker.approved(carried)
