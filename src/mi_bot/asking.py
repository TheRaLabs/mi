"""`request_secret`: an agent asks the user for a key (docs/sdlc/ask-for-a-key/spec.md K1).

The agent names the key, says why, and proposes where mi may send it. The user reads all of
that in an OS dialog and types the value there: the dialog is the approval, so it shows
everything the agent chose, escaped, and nothing is asked when it can't be shown whole. mi
stores the value and registers it. The agent gets back names and verdicts.

A key mi already has can be replaced the same way, but never re-aimed: where it may go stays
what the config says.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from mi_bot import config as configuration
from mi_bot import confirm, faults, keyring
from mi_bot.config import (
    ENTRY_METHODS,
    GRAPHQL_READ,
    NAME_RE,
    READ_ENTRIES,
    SecretSpec,
    entry_urls,
    split_entry,
)
from mi_bot.envfiles import entry_path, set_by_hand
from mi_bot.paths import get_paths
from mi_bot.policy import PolicyError, UrlRule
from mi_bot.scrub import Scrubber
from mi_bot.secrets.base import SecretError
from mi_bot.secrets.stores import parse_dotenv_ref

MAX_URLS, MAX_URL, MAX_REASON = 3, 200, 200
MIN_VALUE = 8  # shorter is a typo or a PIN, and too little to redact safely
KEEP = ("keychain", "session")
# Headers an agent may not propose for a key, though a user's config may name them: a site's own
# cookies replace the first, and from the others a site learns where a request came from or was
# meant for. With text of the agent's before it, the key would end up in the links it builds
_NOT_A_KEYS = re.compile(
    r"cookie|origin|referer|via|forwarded|(?:.+-)?host|x-(?:forwarded|original|rewrite|real|http)-.+"
)
_HOST = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+")
_GRAPHQL = re.compile(r"/graphql(?:\.json)?/?\Z", re.I)
# where to change a value mi only reads
_ELSEWHERE = {"op": "1Password", "bw": "Bitwarden", "kpxc": "KeePassXC", "pass": "pass",
              "dotenv": "its .env file"}  # fmt: skip


class AskError(Exception):
    """The request can't go on. The message goes to the agent: never a value, and nothing
    from the config beyond the names it may already list."""

    def __init__(self, code: str, message: str, status: str = "error"):
        super().__init__(message)
        self.code, self.status = code, status


def request(service, args: Any) -> dict[str, Any]:
    """The whole operation, as a result contract."""
    from mi_bot.service import contract

    try:
        if not service.config.security.agent_request_secret:
            raise AskError(
                "off", "the user's mi config doesn't let agents ask for secrets "
                "(agent_request_secret under [security])", "needs_user")  # fmt: skip
        ask = _checked(args)
        if not service.dialog_lock.acquire(blocking=False):
            raise AskError("busy", "mi is already asking the user for a secret; try again after")
        try:
            now = service.config  # one look: another call may reload it at any moment
            replaces = ask["name"] in now.secrets
            summary, data = _replace(service, ask, now) if replaces else _add(service, ask)
        finally:
            service.dialog_lock.release()
        return contract("ok", summary, data)
    except AskError as exc:
        return contract(exc.status, str(exc), {"error": exc.code})
    except keyring.Busy:
        return contract("error", "another mi is storing this secret; try again after",
                        {"error": "busy"})  # fmt: skip
    except SecretError as exc:  # its messages never hold a value or a tool's output
        return contract("needs_user" if exc.needs_user else "error", str(exc),
                        {"error": exc.code})  # fmt: skip
    except OSError as exc:
        return contract("error", f"couldn't write it ({faults.why(exc)})", {"error": "os_error"})


# ------------------------------------------------------------------- what was asked


def _checked(args: Any) -> dict[str, Any]:
    if not isinstance(args, dict):
        raise AskError("bad_args", "arguments must be an object")
    if unknown := set(args) - {"name", "reason", "urls", "auth", "auth_prefix", "keep"}:
        raise AskError("bad_args", f"unknown argument(s): {', '.join(sorted(map(str, unknown)))}")
    name = args.get("name")
    if isinstance(name, str) and "." in name:
        raise AskError("env_file_key", "NAME.KEY is a key of an env file; envfile_set asks the "
                       "user for its value")  # fmt: skip
    name = name.strip().lower() if isinstance(name, str) else ""  # OPENAI_API_KEY is fine
    if not NAME_RE.fullmatch(name):
        raise AskError("bad_name", "`name` is letters, digits and _, starting with a letter "
                       "(at most 32), such as openai_api_key")  # fmt: skip
    reason = args.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        raise AskError("bad_reason", "`reason` tells the user why the key is needed")
    if len(reason.strip()) > MAX_REASON:
        raise AskError("bad_reason", f"`reason` is at most {MAX_REASON} characters")
    urls = args.get("urls")
    if urls is not None:
        if not isinstance(urls, list) or not 1 <= len(urls) <= MAX_URLS:
            raise AskError("bad_url", f"`urls` is a list of 1 to {MAX_URLS} URLs")
        urls = list(dict.fromkeys(map(_entry, urls)))
    auth, prefix = args.get("auth"), args.get("auth_prefix")
    if auth is not None and (not isinstance(auth, str) or auth == "basic" or not _sendable(auth)):
        raise AskError("bad_auth", "`auth` is bearer, or header:NAME such as header:X-Api-Key, and not "
                       "a header that mi or HTTP itself sets")  # fmt: skip
    if prefix is not None and not (isinstance(prefix, str) and _sendable(auth or "bearer", prefix)):
        raise AskError("bad_auth", "`auth_prefix` is the text an API wants before the key in a header, "
                       "such as \"Token \": give it with auth = header:NAME, in at most "
                       f"{configuration.MAX_PREFIX} printable ASCII characters")  # fmt: skip
    keep = args.get("keep", "keychain")
    if keep not in KEEP:
        raise AskError("bad_args", "`keep` is keychain or session")
    return {"name": name, "reason": reason.strip(), "urls": urls, "auth": auth,
            "auth_prefix": prefix, "keep": keep}  # fmt: skip


def _sendable(auth: str, prefix: str = "") -> bool:
    """Whether an agent may propose this: by the config's own rule, and one more."""
    raw = {"ref": "memory://k", "auth": auth, "auth_prefix": prefix}
    try:
        spec = configuration.parse({"secrets": {"k": raw}}).secrets["k"]
    except configuration.ConfigError:
        return False
    kind, name = spec.place
    return kind == "query" or not _NOT_A_KEYS.fullmatch(name.lower())


def _entry(entry: Any) -> str:
    """An allow_urls entry: a URL, or a method and a URL."""
    if not isinstance(entry, str) or len(entry) > MAX_URL:
        raise AskError("bad_url", f"each of `urls` is text of at most {MAX_URL} characters")
    method, url = split_entry(entry)
    if method is None and " " in entry:
        raise AskError("bad_url", "each of `urls` is a URL, or a method and a URL, such as GET "
                       f"https://api.openai.com/. Methods: {', '.join(ENTRY_METHODS)}")  # fmt: skip
    url = _url(url)
    # every query is a POST there, and would open a question of its own
    if method is None and _GRAPHQL.search(url):
        method = GRAPHQL_READ
    return f"{method} {url}" if method else url


def _url(url: Any) -> str:
    """An allow_urls prefix as the dialog will show it: https, a plain ASCII host, no
    credentials, query or fragment, so what the user reads is where it goes."""
    bad = AskError("bad_url", "each URL is an https:// address with a plain host name, and no "
                   "credentials, query or fragment, such as https://api.openai.com/")  # fmt: skip
    if not isinstance(url, str) or len(url) > MAX_URL:
        raise bad
    if not (url.isascii() and url.isprintable()) or any(c in url for c in ' \\"<>%'):
        raise bad
    try:
        parts = urlsplit(url)
        host, port = (parts.hostname or ""), parts.port
        configuration.validate_url_prefix(url, configuration.ToolsConfig(), "urls")
    except ValueError:  # ConfigError too
        raise bad from None
    if parts.scheme != "https" or not _HOST.fullmatch(host):
        raise bad
    return f"https://{host}{f':{port}' if port not in (None, 443) else ''}{parts.path or '/'}"


# ------------------------------------------------------------------------ the dialog


def _places(entries: Iterable[str]) -> list[str]:
    """The destinations as the dialog lists them, each once: the site it belongs to, which is
    what decides who gets the key, then the URL, then what mi may do there."""
    entries = list(entries)
    # an entry that may write covers every URL under it, one listed as GET too
    writers = [e for e in entries if split_entry(e)[0] not in READ_ENTRIES]
    graphql = {url for method, url in map(split_entry, entries) if method == GRAPHQL_READ}

    def may(url: str) -> str:
        if any(_covers(w, url) for w in writers):
            return "can write"
        return "read only, GraphQL" if url in graphql else "read only"

    return [f"{_site(url)}: {url} ({may(url)})" for url in dict.fromkeys(entry_urls(entries))]


def _covers(entry: str, url: str) -> bool:
    try:
        return UrlRule.parse(entry).matches(url)
    except PolicyError:  # the config takes a few addresses the policy never matches
        return split_entry(entry)[1] == url


def _sent_as(spec: SecretSpec) -> str:
    """Where in a request it may go, by the secret's own rules."""
    kind, name = spec.place
    header = (
        f"the header {name}" if kind == "header" else f"{name} in the URL, which a site may log"
    )
    header = {"bearer": "the Authorization header", "basic": "a password (basic auth)"}.get(
        spec.auth, header
    )
    if spec.auth_prefix:  # the agent's words
        header += f", after {confirm.in_quotes(spec.auth_prefix)}"
    said = {"auth": header, "form": "a field of a web form", "body": "part of a request's body"}
    return ", or ".join(said[slot] for slot in spec.inject)


def _type(service, ask: dict[str, Any], text: str, brief: str, by_hand: Callable[[], str]) -> str:
    """The value the user typed, trimmed and checked. `by_hand` gives the terminal command
    that does the same: it may have to look for a keychain, so only when it's needed."""
    if not confirm.fits(text):
        raise AskError("dialog_too_long", "the dialog shows every place the key may go or isn't "
                       "shown, and this one is too long. Use fewer or shorter URLs, or the user "
                       f"can do it in a terminal: {by_hand()}")  # fmt: skip
    try:
        value = service.in_turn(service.prompt_secret)(ask["name"], text, brief)
    except confirm.PromptCancelled:
        raise AskError("cancelled", "the user cancelled the dialog, or didn't answer it. Nothing "
                       "was stored. Ask them in the chat before you request it again",
                       "needs_user") from None  # fmt: skip
    if value is None:
        raise AskError("no_prompt", "no dialog can be shown here. The user can enter it in a "
                       f"terminal on the machine mi runs on: {by_hand()}", "needs_user")  # fmt: skip
    value = value.strip()  # a pasted key often brings a space or a newline along
    if len(value) < MIN_VALUE:
        raise AskError("value_too_short", f"what the user typed is under {MIN_VALUE} characters, "
                       "so nothing was stored", "needs_user")  # fmt: skip
    if problem := keyring.storable(value):
        raise AskError("value_unsupported", f"mi can't keep what the user typed: {problem}. "
                       "Nothing was stored", "needs_user")  # fmt: skip
    return value


# ----------------------------------------------------------------------- the two ways


def _add(service, ask: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    name, urls, auth = ask["name"], ask["urls"], ask["auth"] or "bearer"
    if name in service.config.envfiles:
        raise AskError("env_file_key", f"{name} is an env file; envfile_set asks the user for "
                       "one of its keys")  # fmt: skip
    if name in service.config.databases:
        raise AskError("bad_name", f"{name} is a database (query_db); use another name")
    if name in service.config.mail:
        raise AskError("bad_name", f"{name} is a mailbox (read_mail); use another name")
    if not urls:
        raise AskError("urls_needed", f"mi has no secret named {name}: give `urls`, where mi may "
                       "send it")  # fmt: skip
    if auth.startswith("query:"):  # a dialog that opens short wouldn't say it at once
        raise AskError("key_in_url", "a key in the URL can end up in a site's logs, so only the user "
                       "adds one. If the API takes it in no header, they can do it in a terminal: "
                       f"{_by_hand(service, ask, auth)}", "needs_user")  # fmt: skip
    session = ask["keep"] == "session"
    ref = f"memory://{name}" if session else f"keychain://mi/{name}"
    raw = {"ref": ref, "description": f"{name}, for {', '.join(sorted({*map(_host, entry_urls(urls))}))}",
           "allow_urls": urls, "inject": ["auth"], "auth": auth,
           **({"auth_prefix": ask["auth_prefix"]} if ask["auth_prefix"] else {}),
           "model_visible": False}  # fmt: skip  # in direct mode too: no prompt ever holds it
    if _proposes_changes(urls):
        # a method in the config is the user's word that call_api needn't ask before that
        # change. This one is the agent's, so the user is asked all the same (direct-calls C5)
        raw["confirm"] = "changes"
    places = _places(urls)
    text = confirm.ask_text(
        name, ask["reason"], places, _sent_as(_spec(name, raw)),
        "in memory, until mi stops" if session else "in your keychain, until you remove it",
    )  # fmt: skip
    brief = confirm.ask_brief(places)
    data = {"name": name, "kept": ask["keep"], "allowed_urls": urls, "auth": auth,
            **({"auth_prefix": ask["auth_prefix"]} if ask["auth_prefix"] else {}),
            "replaced": False}  # fmt: skip
    tools = " or ".join(
        (["call_api"] if service.config.security.agent_call_api else [])
        + (["run_task"] if service.can_run_tasks() else [])
    ) or "run_task"  # fmt: skip
    said = f"{name} is {{}}; mi may send it only to {', '.join(urls)}. Use it by name in {tools}"
    if any(split_entry(url)[0] == GRAPHQL_READ for url in urls):
        said += ". With GRAPHQL-READ it may only query there, and change nothing"
    if session:
        spec = _spec(name, raw)
        value = _type(service, ask, text, brief, lambda: _by_hand(service, ask, auth))
        if service.sync() or name in {*service.config.secrets, *service.config.envfiles}:
            raise _changed(name)  # the config has its own now, and the file wins
        service.keep_in_memory(spec, value)
        data["fingerprint"] = _recorded(service, "saved", spec, value)
        return said.format("kept in memory until mi stops"), data

    cfg_file = service.config.path or service.paths.config_file
    block = "\n".join(
        [f"\n[secrets.{name}]", *(f"{k} = {keyring.toml(v)}" for k, v in raw.items())]
    )
    block += "\n"
    store = service.stores.get("keychain")
    if problem := _keychain_problem(store):
        raise AskError("no_keychain", f"mi can't save it in the keychain: {problem}. With a "
                       "screen, ask again with keep = session to hold it in memory until mi "
                       "stops. Otherwise the user can enter it in a terminal on the machine mi "
                       f"runs on: {_by_hand(service, ask, auth)}")  # fmt: skip
    with keyring.item_lock(ref):  # held while the dialog is open: one request per item
        if keyring.not_addable(cfg_file, block):  # before the user is asked for anything
            raise AskError("not_addable", f"mi's config can't take a secret named {name} now; "
                           "the user can check it with `mi doctor`", "needs_user")  # fmt: skip
        if keyring.has(store, "mi", name):
            raise AskError("item_exists", f"the keychain already has an item mi/{name} that the "
                           "config doesn't list, so it was left alone; use another name")  # fmt: skip
        if shared := keyring.sharers(service.config, ref, name):
            raise AskError("shared_item", f"{', '.join(shared)} in mi's config already reads the "
                           f"keychain item mi/{name}, and may send it elsewhere; use another "
                           "name")  # fmt: skip
        value = _type(service, ask, text, brief, lambda: _by_hand(service, ask, auth))
        keyring.put(store, "mi", name, value, label=f"mi: {name}", replace=False)
        try:
            _read_back(store, ref, value)
            with keyring.config_lock(cfg_file):
                if keyring.not_addable(cfg_file, block):  # as the file is now
                    raise AskError("not_addable", "the config changed meanwhile and can't take "
                                   f"{name}; nothing was kept", "needs_user")  # fmt: skip
                if service.sync() or keyring.sharers(service.config, ref, name):
                    raise _changed(name)
                keyring.append(cfg_file, block)
        except BaseException:  # this call made the item, so nothing else needs it
            try:
                keyring.delete(store, "mi", name)
            except (SecretError, OSError):
                _recorded(service, "saved", _spec(name, raw), value, outcome="not_removed")
                raise AskError("item_left", f"{name} was not added to mi's config, but what the "
                               f"user typed is still in the keychain, as mi/{name}: they can "
                               "delete it there", "needs_user") from None  # fmt: skip
            raise
    data["fingerprint"] = _recorded(service, "saved", _spec(name, raw), value)
    service.sync()
    return said.format("saved in the keychain"), data


def _replace(service, ask: dict[str, Any], now) -> tuple[str, dict[str, Any]]:
    """`now`: the config the dialog shows, and the only one its answer approves."""
    spec = now.secrets[ask["name"]]
    name, session, stamp = spec.name, service.in_memory(spec.name), now.stamp
    item = keyring.split_item(spec.ref)
    if not session and item is None:
        raise AskError("kept_elsewhere", f"mi only reads {name}: {renew_with(now, name)}",
                       "needs_user")  # fmt: skip
    if now.model_visible(spec):
        raise AskError("model_visible", f"{name} is one the local model may read, so an agent "
                       f"can't ask for its value: the user sets it with `{_mi()} secrets rotate "
                       f"{name}`", "needs_user")  # fmt: skip
    if now.key_file(name):
        raise AskError("key_file", f"{name} is a key file, which nobody can type into a dialog: "
                       f"{renew_with(now, name)}", "needs_user")  # fmt: skip
    if spec.exchange and spec.exchange.signed_in:
        raise AskError("sign_in", f"{name} is a sign-in with a browser, and nothing to type into a dialog: "
                       f"{renew_with(now, name)}", "needs_user")  # fmt: skip
    shared = [] if session else keyring.sharers(now, spec.ref, name)
    if shared:  # one value, several sets of destinations: the dialog would show only one
        raise AskError("shared_item", f"{', '.join(shared)} in mi's config reads the same "
                       f"keychain item as {name}, so the user changes it, with `{_mi()} secrets "
                       f"rotate {name}`", "needs_user")  # fmt: skip
    if (ask["urls"] is not None and set(ask["urls"]) != set(map(_same_form, spec.allow_urls))) or (
        any(ask[k] is not None and ask[k] != getattr(spec, k) for k in ("auth", "auth_prefix"))
    ):
        raise AskError("fixed_in_config", f"{name} exists, and where it may go is the user's to "
                       "change, in mi's config. To ask for a new value, leave out `urls`, `auth` "
                       "and `auth_prefix`; for another destination, use another name")  # fmt: skip
    places = _places(spec.allow_urls)  # all of them: `_type` refuses what won't fit
    if spec.exchange:  # what is typed goes to the first one only
        places = [f"{_site(spec.exchange.url)}: {spec.exchange.url} (gives mi a token for it)",
                  *(f"(the token only) {place}" for place in places)]  # fmt: skip
    places += [f"the command {n}, from your config" for n in _used_by(now, name)]
    places += [f"the mail server {m.server}, for your mailbox {n}"
               for n, m in sorted(now.mail.items()) if m.secret == name]  # fmt: skip
    places = places or ["nowhere yet: your config lists no URL for it"]
    text = confirm.ask_text(
        name, ask["reason"], places,
        _sent_as(spec) if spec.allow_urls and not spec.exchange else "",
        "in memory, until mi stops" if session else "in your keychain, over the value there now",
        replaces=True,
    )  # fmt: skip
    brief = confirm.ask_brief(places, replaces=True)
    data = {"name": name, "kept": "session" if session else "keychain",
            "allowed_urls": list(spec.allow_urls), "auth": spec.auth, "replaced": True}  # fmt: skip

    def by_hand() -> str:
        if not session:
            return f"{_mi()} secrets rotate {name}"
        as_it_is = {**ask, "urls": spec.allow_urls, "auth_prefix": spec.auth_prefix}
        return _by_hand(service, as_it_is, spec.auth)

    if session:
        old = service.stores["memory"].fetch(spec.ref).reveal()
        value = _type(service, ask, text, brief, by_hand)
        _still_approved(service, name, stamp)
        service.keep_in_memory(spec, value)
    else:
        store = service.stores.get("keychain")
        if problem := _keychain_problem(store):  # it is kept there, so nowhere else will do
            raise AskError("no_keychain", f"{name} is kept in the keychain, and it can't be "
                           f"used now: {problem}. The user has to get it working first",
                           "needs_user")  # fmt: skip
        with keyring.item_lock(spec.ref):
            old = store.fetch(spec.ref).reveal() if keyring.has(store, *item) else None
            value = _type(service, ask, text, brief, by_hand)
            with keyring.config_lock(service.config.path or service.paths.config_file):
                _still_approved(service, name, stamp)
                keyring.put(store, *item, value, label=f"mi: {name}", replace=True)
                service.tokens.drop(name)
            try:
                _read_back(store, spec.ref, value)
            except BaseException:  # it was written all the same
                _recorded(service, "replaced", spec, value, outcome="verify_failed", old=old)
                raise
    data["unchanged"] = value == old
    data["fingerprint"] = service.history.fingerprint(value)
    if not data["unchanged"]:
        _recorded(service, "replaced", spec, value, old=old)
    else:
        return f"the user typed the value {name} already had, so nothing changed", data
    return f"{name} has a new value; where mi may send it hasn't changed", data


def _used_by(config, name: str) -> list[str]:
    """The commands that are handed the secret."""
    return sorted(n for n, c in config.commands.items() if name in c.values)


def _still_approved(service, name: str, stamp) -> None:
    """The dialog was the approval, and it showed the config as it was then. After any change
    to the file since, the value goes nowhere: another secret, a command or the exposure mode
    could each send it where the dialog didn't say."""
    if service.sync() or service.config.stamp != stamp:
        raise _changed(name)


def _changed(name: str) -> AskError:
    return AskError("changed_meanwhile", f"mi's config changed while the dialog for {name} was "
                    "open, so nothing was stored; request it again")  # fmt: skip


# ---------------------------------------------------------------------------- pieces


def _spec(name: str, raw: dict[str, Any]) -> SecretSpec:
    """The secret as the config file would define it, through the config's own checks."""
    try:
        return configuration.parse({"secrets": {name: raw}}).secrets[name]
    except configuration.ConfigError:
        raise AskError("bad_name", f"mi can't use the name {name}") from None


def _keychain_problem(store) -> str:
    return "mi has no keychain here" if store is None else store.problem()


def _read_back(store, ref: str, value: str) -> None:
    stored = store.fetch(ref)
    same = stored.reveal() == value
    stored.wipe()
    if not same:
        raise AskError("not_stored", "the keychain gave back something other than what was typed")


def _recorded(service, what: str, spec: SecretSpec, value: str, outcome: str = "ok",
              old: str | None = None) -> str | None:  # fmt: skip
    """A line of the user's history (K3); returns the fingerprint. The agent gets that too:
    the user typed the value just now, so it tests no guess. `old`: the value it replaces,
    which may still work."""
    where = "memory, until mi stops" if service.in_memory(spec.name) else spec.ref
    mark, known = service.history.fingerprint(value), Scrubber()
    for text in filter(None, (value, old)):
        known.add(spec.name, text)
    service.history.add(what, spec.name, where, fingerprint=mark, outcome=outcome, known=known)
    return mark


def _site(url: str) -> str:
    from mi_bot.agent import _site_of

    return _site_of(url)


def _host(url: str) -> str:
    return urlsplit(url).hostname or ""


def _same_form(entry: str) -> str:
    """A config entry in `_entry`'s form, to compare; as it is if it has none."""
    try:
        return _entry(entry)
    except AskError:
        return entry


def renew_with(config, name: str, *, person: bool = False) -> str:
    """What gets a secret a new value, for a result that says it was refused. `person`: who
    reads it is the user at a terminal, not an agent with mi's tools. Nor can an agent ask where no
    dialog can be shown: it gets the command for the user instead."""
    who = "change it" if person else "the user changes it"
    may_set = not person and "set" in config.security.agent_envfile_ops
    if "." in name:
        if may_set and confirm.can_ask(exactly=False):
            return "envfile_set asks the user for a new value"
        entry, _, key = name.partition(".")
        spec = config.envfiles.get(entry)
        return f"{who} with `{_set_again(config, entry_path(spec) if spec else None, key)}`"
    spec = config.secrets[name]
    if spec.exchange and spec.exchange.signed_in:
        command = f"`{_mi()} secrets login {name}`"
        return (
            f"{command} signs in" if person else f"the user signs in with {command}, in a terminal"
        )
    if not (spec.ref.startswith("memory://") or keyring.split_item(spec.ref)):
        where = f"{who} in {_ELSEWHERE.get(spec.scheme, 'the place it is kept')}"
        if spec.scheme != "dotenv":
            return where
        if may_set and confirm.can_ask(exactly=False):
            return f"{where} (envfile_set can ask for it)"
        return f"{where} (`{_set_again(config, *parse_dotenv_ref(spec.ref))}` asks for it)"
    if config.key_file(name):
        return f"`{_mi()} secrets rotate {name} --from-file FILE` gives it a new key"
    if (
        not person
        and config.security.agent_request_secret
        and confirm.can_ask()
        and not config.model_visible(spec)
        and not keyring.sharers(config, spec.ref, name)
    ):
        return "request_secret asks the user for a new value"
    if spec.ref.startswith("memory://"):  # rotate changes a keychain item
        return "it was typed for this session only, and lasts until mi stops"
    return f"`{_mi()} secrets rotate {name}` gives it a new value"


def _set_again(config, file: Path | None, key: str) -> str:
    """The command that asks for a key of a .env file again. A client in a container isn't told where that is."""
    if config.client or file is None:
        return f"{_mi()} envfile set --overwrite"
    return set_by_hand(file, key, overwrite=True)


def _mi() -> str:
    from mi_bot.launch import mi_shell

    return mi_shell()


def in_a_file(name: str) -> tuple[str, str]:
    """Where a key goes on a machine with no keychain, such as a server: the shell command that
    asks the user for it, and its reference. The file is beside mi's config."""
    from mi_bot.envfiles import set_command

    file, key = get_paths().config_file.parent.absolute() / "keys.env", name.upper()
    return set_command(_mi(), file, key), f"dotenv://{file}#{key}"


def _proposes_changes(entries: Iterable[str]) -> bool:
    """Whether an entry names a method that changes something."""
    return any(split_entry(e)[0] not in (None, *READ_ENTRIES) for e in entries)


def _by_hand(service, ask: dict[str, Any], auth: str) -> str:
    """The terminal command that does the same, for a machine with no dialog."""
    name = ask["name"]
    first, where = "", ["--keychain", f"keychain://mi/{name}", "--store"]
    if _keychain_problem(service.stores.get("keychain")):
        command, ref = in_a_file(name)
        first, where = f"{command} && ", ["--dotenv", shlex.quote(ref)]
    words = [_mi(), "secrets", "add", name, *where, "--hidden"]
    for url in ask["urls"] or []:
        words += ["--url", shlex.quote(url)]
    if auth != "bearer":
        words += ["--auth", auth]
    if ask["auth_prefix"]:
        words += ["--auth-prefix", shlex.quote(ask["auth_prefix"])]
    if _proposes_changes(ask["urls"] or []):  # as `_add` writes it
        words.append("--confirm-changes")
    return first + " ".join(words)
