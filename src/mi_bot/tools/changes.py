"""Ask before a change (docs/sdlc/direct-calls/spec.md A).

A key's `confirm = "changes"` lets reads through, and gives each other request a dialog of its
own that shows it. What a key brings back can carry its power (a session cookie, an issued
token), and mi can't recognise all of it, so while such a key is in play each change of the task
is asked about, whatever it carries. What a key may do at all is the policy's: check_limits.

`web.prepare` asks here after every check of its own and before any key is fetched.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from mi_bot import confirm
from mi_bot.config import Config, entry_urls, split_entry
from mi_bot.policy import PolicyError, UrlRule, norm_host, origin
from mi_bot.scrub import REDACTED, Scrubber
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
    typed: dict[str, str] = field(default_factory=dict)  # those it filled in
    preset: dict[str, str] = field(default_factory=dict)  # and those a person would see filled
    acts: str = ""  # what the policy judges it as (web.acts_as); not said: its method

    def shown(self, scrubber: Scrubber) -> list[str]:
        """The body for a person to read, by line: a form as `name = value`, each on one line
        whatever a value holds, and JSON laid out, when that is the same text but for the
        spaces. If not (two equal names, a number written another way), it is as it is sent.
        A secret's value, which the model may type when it may read it, is taken out: the text is
        an argument of the program that shows the dialog, and others can list those."""
        if self.form is not None:
            lines = [f"{k} = {v}" for k, v in self.typed.items()]
            # mi's words come first, where a typed value can't put them
            lines += [f"(filled in by the page) {k} = {v}" for k, v in self.preset.items()]
            return [_without_values(scrubber, line) for line in lines]
        # before it is laid out: after, a value could be in a form that isn't a registered one
        text = _without_values(scrubber, self.body)
        try:
            data = json.loads(text)
            if isinstance(data, dict | list) and json.dumps(data) == text:
                text = json.dumps(data, indent=2, ensure_ascii=False)
        except (ValueError, RecursionError):
            pass
        return text.split("\n") if text else []


def _without_values(scrubber: Scrubber, text: str) -> str:
    """`text` without the values mi has read. Only those: what merely looks like a key is the
    user's to see, since it is sent."""
    out, at = [], 0
    for start, stop in scrubber.spans(text):
        out += [text[at:start], REDACTED]
        at = stop
    return "".join([*out, text[at:]])


def asking(ctx: ToolContext, names: Iterable[str]) -> list[str]:
    """Those of `names` whose user is asked before a change."""
    asks = {"changes"}
    if ctx.state.get("direct"):  # call_api (C5): where the config is silent, and with True
        asks |= {None, True}  # too, whose own question names the site and not the request
    return sorted(n for n in names if ctx.policy.specs[n].confirm in asks)


def when_asked(config: Config, confirm: bool | str | None, entries: Iterable[str]) -> bool | str:
    """A key's `confirm` as `list_secrets` says it. Where the config is silent that isn't false: a change whose
    method no entry names is asked about all the same."""
    if config.security.confirm_all or confirm is not None:
        return config.security.confirm_all or confirm
    unnamed = any(split_entry(entry)[0] is None for entry in entries)
    return "changes" if unnamed and config.security.agent_call_api else False


def _named(ctx: ToolContext, name: str, req: Asked) -> bool:
    """Whether the config is silent on `confirm`, and an entry names this very method (C5)."""
    spec = ctx.policy.specs[name]
    rules = [UrlRule.parse(entry) for entry in spec.allow_urls]
    return spec.confirm is None and any(r.method and r.allows(req.method, req.url) for r in rules)


def ask_first(ctx: ToolContext, req: Asked, *, hop: bool = False) -> frozenset[str]:
    """Ask the user before a change, where a key in play says to, and return the keys the yes
    covers: those of this request, for this request. `hop`: a redirect would send it. The yes
    was for the one the dialog showed, so a change isn't sent on by one (A2)."""
    asked = [
        n
        for n in asking(ctx, ctx.policy.in_play)
        if not (ctx.policy.reads(n, req.acts or req.method, req.url) or _named(ctx, n, req))
    ]
    if asked and hop:
        raise PolicyError("not_approved", "the user approved this change for another address")
    if not asked:
        return frozenset()
    _ask(ctx, req, asked)
    return req.keys


def _as_looked_up(url: str) -> str:
    """The URL with its host as DNS is asked for it: a letter that only looks like another shows."""
    parts = urlsplit(url)
    if parts.netloc.isascii():
        return url
    port = f":{parts.port}" if parts.port else ""
    return parts._replace(netloc=norm_host(parts.hostname or "") + port).geturl()


def _holding(values: Iterable[str]) -> Scrubber:
    scrubber = Scrubber("off")
    for value in values:
        scrubber.add("site", value)
    return scrubber


def _address(ctx: ToolContext, req: Asked) -> str:
    """The URL for the dialog. A form's may hold the session its page began, which is taken out:
    the text is an argument of the program that shows it. But what counts as a session is up to
    the site that sets it, so one site could name part of another's address and hide where the
    change goes. So only the user's own values and those of the site it goes to are taken out,
    never of the host, and an address with another site's value isn't asked about but refused. So
    is one with a value of a token server (exchange.py), whichever site that is."""
    sites, url = ctx.state.get("site_values", {}), _as_looked_up(req.url)
    at = url.index("//") + 2 + len(urlsplit(url).netloc)
    rest = _without_values(_holding(sites.get(origin(req.url), ())), url[at:])
    if _holding(v for values in sites.values() for v in values).spans(rest):
        raise ToolError(
            "confirm_unclear",
            "the user is asked before this change, and its address holds a value that another "
            "site gave as a secret, or a token server, so the dialog can't show where it goes; "
            "nothing was sent",
        )
    return url[:at] + _without_values(ctx.scrub_all, rest)


_PLAIN = re.compile(r""";\s*charset=("?)(?:utf-?8|us-ascii)\1\s*(?=;|\Z)""", re.I)


def plain_charset(kind: str) -> bool:
    """Whether a Content-Type leaves no doubt that the text is UTF-8: it names that, or nothing at all."""
    return "charset" not in _PLAIN.sub("", kind.strip(), count=1).lower()


# a header in a form with files that says how a field is written: on one line, or going on in indented ones. Some
# servers end a line at a carriage return alone
_FIELD_SAYS = re.compile(
    r"(?:^|(?<=\r))[ \t]*content-(type|transfer-encoding)[ \t]*:((?:[^\r\n]|\r?\n[ \t]|\r[ \t])*)",
    re.I | re.M,
)


def _written_another_way(req: Asked) -> bool:
    """Whether the server unpacks or decodes the body, or a field of it, to something else than the dialog has."""
    said = {name.lower(): value.strip() for name, value in req.headers.items()}
    kind = said.get("content-type", "")
    if said.get("content-encoding", "identity").lower() != "identity" or not plain_charset(kind):
        return True
    fields = _FIELD_SAYS.findall(req.body) if kind.lower().startswith("multipart/") else ()
    return any(
        not plain_charset(how)
        if what.lower() == "type"
        else how.strip().lower() not in ("7bit", "8bit", "binary")
        for what, how in fields
    )


def _to_allow(ctx: ToolContext, req: Asked, asked: list[str]) -> str:
    """The setting that lets this request through unasked, the narrowest first. Its address is the config's own:
    the one an agent wrote could have a part of a secret in it."""
    always, narrow = "confirm = false for the key", []
    for name in asked:
        spec = ctx.policy.specs[name]
        there = [url for url in entry_urls(spec.allow_urls) if UrlRule.parse(url).matches(req.url)]
        if spec.confirm is not None or not there:  # naming the method does nothing then (_named)
            return always
        narrow.append(f'"{req.method} {max(there, key=len)}" in the allow_urls of {name}')
    return (
        f"{' and '.join(narrow)} (a longer address allows less). Or {always}, to allow every change"
    )


def _ask(ctx: ToolContext, req: Asked, asked: list[str]) -> None:
    if ctx.state.get("unshown") or _written_another_way(req):
        raise ToolError(
            "confirm_unclear",
            f"the user is asked before this {req.method}, and its body isn't plain text that a dialog can show as "
            "the server will read it; nothing was sent. Send it as UTF-8 text, or as a form with files. The user "
            "can allow it unseen in mi's config: an entry that names the method, or confirm = false",
        )
    carried = sorted(req.keys)
    title = confirm.change_title(carried, asked, ctx.config.client)
    hidden = len(set(req.form or ()) - {*req.typed, *req.preset})
    url = _address(ctx, req)
    text = confirm.change_text(
        title, req.method, url, req.headers, req.shown(ctx.scrub_all), hidden
    )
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
            f"here (on Linux it needs a screen and zenity). The user can allow it in mi's config: {_to_allow(ctx, req, asked)}"
        )
    if answer is not True:
        raise ConfirmationDenied(
            "the user did not approve this change, so nothing was sent. Ask them in the chat "
            "before you try it again"
        )
    ctx.require_time()  # it may have been cancelled while the dialog was open (A5)
