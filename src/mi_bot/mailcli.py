"""`mi mail`: the user's side of `read_mail` and `draft_mail` (docs/sdlc/mail/spec.md E10). cli.py has the
rest of the command line, and this module's parser is one of its own."""

from __future__ import annotations

import json
import re
import shlex
import sys
import tomllib
from dataclasses import dataclass

from mi_bot import config, faults, hidden, keyring, mailing
from mi_bot.cli import _cut, _history, _plain, err, load_config, mi_shell
from mi_bot.confirm import PromptCut
from mi_bot.dbcli import EXITS
from mi_bot.paths import get_paths
from mi_bot.scrub import Scrubber
from mi_bot.secrets.base import SecretError, SecretValue
from mi_bot.secrets.stores import build_stores


@dataclass(frozen=True)
class Provider:
    """What a provider's own help says, at `docs`, read on 2026-12-30."""

    label: str
    domains: tuple[str, ...]
    host: str
    docs: str
    makes: str = ""  # where a person makes an app password there
    note: str = ""
    local: bool = False  # it wants the part before the @ as the user
    sign_in: bool = False  # it takes no password at all


_SWITCH = "IMAP has to be switched on in the settings there first"
PROVIDERS = {
    "fastmail": Provider(
        "Fastmail", ("fastmail.com", "fastmail.fm"), "imap.fastmail.com",
        "https://www.fastmail.com/help/articles/1500000278342",
        "Settings, Privacy & Security, Manage app passwords and access, New app password",
        note="Its Basic plan has no IMAP",
    ),
    "icloud": Provider(
        "iCloud", ("icloud.com", "me.com", "mac.com"), "imap.mail.me.com",
        "https://support.apple.com/en-us/102525",
        "https://account.apple.com, Sign-In and Security, App-Specific Passwords", local=True,
    ),
    "yahoo": Provider(
        "Yahoo", ("yahoo.com",), "imap.mail.yahoo.com", "https://help.yahoo.com/kb/SLN4075.html",
        "https://login.yahoo.com/account/security, External connections, Create app password",
    ),
    "gmx": Provider(
        "GMX", ("gmx.de", "gmx.net", "gmx.at", "gmx.ch"), "imap.gmx.net",
        "https://hilfe.gmx.net/pop-imap/imap/imap-serverdaten.html",
        "Account verwalten, Login & Sicherheit, App-Passwörter", note=_SWITCH,
    ),
    "gmx.com": Provider(
        "GMX", ("gmx.com",), "imap.gmx.com", "https://support.gmx.com/pop-imap/imap/server.html",
        "the security settings of your account", note=_SWITCH,
    ),
    "web.de": Provider(
        "WEB.DE", ("web.de",), "imap.web.de", "https://hilfe.web.de/pop-imap/imap/imap-serverdaten.html",
        "Account verwalten, Login & Sicherheit, App-Passwörter", note=_SWITCH,
    ),
    "mailbox.org": Provider(
        "mailbox.org", ("mailbox.org",), "imap.mailbox.org",
        "https://kb.mailbox.org/en/private/e-mail/e-mail-configuration/",
        "All settings, Security, Mail app passwords, where IMAP has to be allowed",
    ),
    "zoho": Provider(
        "Zoho", ("zoho.com", "zohomail.com"), "imap.zoho.com", "https://www.zoho.com/mail/help/imap-access.html",
        "https://accounts.zoho.com, Security, App passwords",
        note=f"{_SWITCH}. A paid organization has imappro.zoho.com, and other regions have others: give --host",
    ),
    "microsoft": Provider(
        "Outlook.com and Microsoft 365", ("outlook.com", "hotmail.com", "live.com", "msn.com"),
        "outlook.office365.com",
        "https://learn.microsoft.com/en-us/exchange/client-developer/legacy-protocols/how-to-authenticate-an-imap-pop-smtp-application-by-using-oauth",
        sign_in=True,
    ),
}  # fmt: skip
MICROSOFT_SCOPE = "https://outlook.office.com/IMAP.AccessAsUser.All"
GOOGLE = ("gmail.com", "googlemail.com")
GOOGLE_TERMS = (
    "Google's terms for AI tools (https://workspace.google.com/terms/ai-tools, 21 December 2026) say that an AI agent "
    "must reach Gmail through Google's own MCP servers: https://developers.google.com/workspace/guides/configure-mcp-servers. "
    "They name one exception, internal use that a Workspace admin turned on. If it covers you, give --host"
)  # fmt: skip


def add_parser(sub) -> None:
    s = sub.add_parser(
        "mail", help="mailboxes an agent may read, and leave drafts in; mi never sends"
    )
    ms = s.add_subparsers(dest="action", required=True)
    ms.add_parser("list")
    a = ms.add_parser(
        "add", help="add a mailbox: signs in once, and shows you its folders to choose from"
    )
    a.add_argument("name", help="what an agent calls it")
    a.add_argument(
        "--user", metavar="ADDRESS", help="your address there, or the user name it wants"
    )
    a.add_argument("--provider", choices=list(PROVIDERS), help="for an address of your own domain")
    a.add_argument("--host", help="its IMAP server, for any other provider")
    a.add_argument("--port", type=int, help="default 993; TLS from the start")
    a.add_argument("--password", metavar="NAME", help="a secret in mi's config that is its app password: its "
                   "name, never the password itself. Left out, mi asks for it, hidden")  # fmt: skip
    a.add_argument("--sign-in", metavar="NAME", help="in place of a password: a secret from `mi secrets login --mail`")  # fmt: skip
    a.add_argument(
        "--replace", action="store_true", help="replace a password that is in the keychain already"
    )
    a.add_argument("--folder", action="append", metavar="FOLDER", help="one an agent may read (repeatable; "
                   "left out, mi asks, or takes INBOX where nobody can answer)")  # fmt: skip
    a.add_argument("--drafts", metavar="FOLDER", help="let an agent leave drafts in this folder")
    a.add_argument("--description", help="what is in it, for the agent")
    a.add_argument(
        "--since-days", type=int, metavar="N", help="older mails aren't shown (default 90)"
    )
    a.add_argument("--max-messages", type=int, metavar="N", help="in one answer (default 25)")
    a.add_argument("--sender", action="append", metavar="ADDRESS", help="only mails from this address, or from a "
                   "whole domain: @example.com (repeatable; left out, mails from anybody)")  # fmt: skip
    a.add_argument("--links", action="store_true", help="show an agent where a link goes, and not its domain alone")  # fmt: skip
    a.add_argument("--confirm", action="store_true", help="ask before each search, mail and draft")
    ms.add_parser("remove", help="take a mailbox out of the config").add_argument("name")
    c = ms.add_parser("check", help="sign in, change nothing, and say what an agent may do there")
    c.add_argument("name")
    r = ms.add_parser("read", help="search it, or read one mail, as an agent would, and print the result contract")  # fmt: skip
    r.add_argument("name")
    r.add_argument("--folder")
    for flag, what in (("from", "in the sender's name or address"), ("to", "in a recipient's"),
                       ("subject", "in the subject"), ("text", "in the subject, the plain text or the name of an attached file")):  # fmt: skip
        r.add_argument(f"--{flag}", dest=f"q_{flag}", metavar="WORDS", help=what)
    r.add_argument("--since", metavar="DAY", help="from this day on, such as 2026-12-24")
    r.add_argument("--before", metavar="DAY")
    r.add_argument("--unread", action="store_true", help="only mails nobody has read")
    r.add_argument("--limit", type=int, metavar="N")
    r.add_argument("--id", help="in place of a search: the mail with this id")
    s.set_defaults(func=run)


def run(args) -> int:
    from mi_bot.service import Service

    cfg = load_config()
    if args.action == "list":
        for name, spec in sorted(cfg.mail.items()):
            more = f", drafts into {spec.drafts}" if spec.drafts else ""
            more += f", only from {', '.join(spec.senders)}" if spec.senders else ""
            more += ", asks before each use" if spec.confirm or cfg.security.confirm_all else ""
            print(
                f"{name:20} {spec.user} at {spec.server}  ({', '.join(spec.folders)}; {spec.since_days} days{more})"
            )
        return 0
    if args.action == "add":
        return _add(cfg, args)
    if args.name not in cfg.mail:
        err(f"mi: no mailbox named {args.name!r}")
        return 2
    if args.action == "remove":
        return _remove(cfg, args.name)
    service = Service(cfg, caller="person")
    try:
        if args.action == "check":
            return _check(service, args.name)
        asks = {key: getattr(args, f"q_{key}") for key in mailing.WORDS}
        asks |= {key: getattr(args, key) for key in ("folder", "since", "before", "limit", "id")}
        asks["unread"] = args.unread or None
        given = {key: value for key, value in asks.items() if value is not None}
        result = service.read_mail({"mailbox": args.name, **given})
    finally:
        service.close()
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return EXITS[result["status"]]


def _remove(cfg, name: str) -> int:
    cfg_file, spec = get_paths().config_file, cfg.mail[name]
    if problem := _cut(cfg_file, "mail", name):
        err(f"mi: not removed: {problem}")
        return 1
    print(f"removed {name} from {cfg_file}. Its {'sign-in' if spec.sign_in else 'password'} is still there: "
          f"`{mi_shell()} secrets remove {spec.secret} --delete-value`, and then withdraw it at the "
          "provider")  # fmt: skip
    return 0


# ------------------------------------------------------------------------------- add


class _Stop(Exception):
    """Nothing is added, and why. `code` is what mi exits with."""

    def __init__(self, message: str, code: int = 2):
        super().__init__(message)
        self.code = code


class _Typed:
    """The keychain as it will be: the password that was typed and isn't stored yet."""

    def __init__(self, ref: str, value: str, store):
        self._ref, self._value, self._store = ref, value, store

    def fetch(self, ref: str) -> SecretValue:
        return SecretValue(self._value) if ref == self._ref else self._store.fetch(ref)


def _question(text: str) -> str:
    sys.stderr.write(f"{text} ")
    sys.stderr.flush()
    if not (said := sys.stdin.readline()):  # Ctrl-D, which is no Enter
        raise EOFError
    return said.strip()


def _add(cfg, args) -> int:
    try:
        return _added(cfg, args)
    except _Stop as exc:
        err(f"mi: {exc}")
        return exc.code
    except (EOFError, KeyboardInterrupt):
        err("mi: cancelled; nothing stored")
        return 1


def _added(cfg, args) -> int:
    name, asks, cfg_file = args.name, sys.stdin.isatty(), get_paths().config_file
    if not config.NAME_RE.fullmatch(name):
        raise _Stop("a name is lowercase letters, digits and _ (max 32)")
    if args.password and args.sign_in:
        raise _Stop("give --password or --sign-in, not both")
    user = args.user or (_question("Your mail address:") if asks else "")
    if not user:
        raise _Stop("give --user, your address there")
    provider, host, user = _server(args, user, asks)
    if provider and provider.sign_in and not args.sign_in:
        raise _Stop(_needs_sign_in(name, user, args.provider))
    secret, value, block = args.password or args.sign_in, None, ""
    stores = build_stores(cfg.stores)
    if not secret:
        there = config.MailSpec(name, host, user, args.port or 993)
        secret, block, value = _password(cfg, args, provider, there, stores["keychain"], asks)
        stores["keychain"] = _Typed(f"keychain://mi/{secret}", value, stores["keychain"])
    settings = {"host": host, "port": args.port, "user": user,
                ("sign_in" if args.sign_in else "password"): secret, "description": args.description,
                "since_days": args.since_days, "max_messages": args.max_messages, "senders": args.sender,
                "links": args.links or None, "confirm": args.confirm or None}  # fmt: skip
    # the mailbox's own `confirm` is for later: whoever adds it is there now
    first = {**settings, "confirm": None, "folders": args.folder or ["INBOX"]}
    found = _looked(name, block + _block(name, first), stores)
    folders = args.folder or (_chosen(found["folders"]) if asks else ["INBOX"])
    for folder in args.folder or ():
        if found["opened"].get(folder) is None:
            raise _Stop(
                f"it has no folder {folder!r} that mi can open. It has: {_names(found['folders'])}"
            )
    drafts = _drafts(args, found["folders"], asks)
    block += _block(name, {**settings, "folders": folders, "drafts": drafts or None})
    _keep(cfg, cfg_file, block, secret, value, args.replace)
    only = f" from {', '.join(args.sender)} only" if args.sender else ""
    print(f"added the mailbox {name} to {cfg_file}: an agent may read {', '.join(folders)}{only}, "
          f"{'leave drafts in ' + drafts if drafts else 'write nothing'}, and never send\n"
          f"See what it sees:\n  {mi_shell()} mail read {name}")  # fmt: skip
    return 0


def _server(args, user: str, asks: bool) -> tuple[Provider | None, str, str]:
    """Whose server it is, its name, and the user as it wants it."""
    domain = user.rpartition("@")[2].lower()
    # by the whole domain: yahoo.co.jp is another company, and would be sent somebody's password
    provider = PROVIDERS.get(args.provider) or next(
        (p for p in PROVIDERS.values() if domain in p.domains), None
    )
    if args.host:
        provider = provider if args.provider or provider and provider.host == args.host else None
        return provider, args.host, user
    if provider:
        err(f"{provider.label}: {provider.host}" + (f". {provider.note}" if provider.note else ""))
        return provider, provider.host, user.partition("@")[0] if provider.local else user
    if domain in GOOGLE:
        raise _Stop(GOOGLE_TERMS)
    host = (
        _question("Its IMAP server, such as imap.example.com (your provider's help says it):")
        if asks
        else ""
    )
    if not host:
        raise _Stop(
            f"mi doesn't know the server of {_plain(domain)}: give --host, from your provider's help"
        )
    return None, host, user


def _needs_sign_in(name: str, user: str, provider: str | None) -> str:
    mine = f"{name[:24]}_signin"
    return ("Microsoft's servers take no password, so you sign in with a browser first, with an app of your own "
            f"({PROVIDERS['microsoft'].docs}):\n"
            f"  {mi_shell()} secrets login {mine} --mail --provider microsoft --client-id ID --scope {MICROSOFT_SCOPE}\n"
            f"then:\n  {mi_shell()} mail add {name} --user {shlex.quote(user)} --sign-in {mine}"
            + (f" --provider {provider}" if provider else ""))  # fmt: skip


def _password(
    cfg, args, provider: Provider | None, there: config.MailSpec, store, asks: bool
) -> tuple[str, str, str]:
    """The secret for a password that is typed here: its name, its block and the value."""
    secret = f"{args.name[:23]}_password"
    if secret in cfg.secrets:
        raise _Stop(f"mi's config has a secret {secret} already: use it with --password {secret}")
    if not asks:
        raise _Stop("mi asks for the password at a terminal; run this in one, or give --password NAME, a secret "
                    "that is in mi's config")  # fmt: skip
    if not store.available():
        raise _Stop("no keychain tool found (security or secret-tool). To keep the password in a private file, "
                    f"run:\n  {mi_shell()} envfile set ~/.config/mi/mail.env#PASSWORD\n"
                    f"  {mi_shell()} secrets add {secret} --dotenv dotenv:///full/path/to/mail.env#PASSWORD\n"
                    f"then give --password {secret}")  # fmt: skip
    item = ("mi", secret)
    try:
        if keyring.has(store, *item) and not args.replace:
            raise _Stop(f"keychain://mi/{secret} is there already; add --replace to change it", 1)
    except (SecretError, OSError) as exc:
        raise _Stop(f"the keychain can't be read ({faults.why(exc)})", 1) from None
    _reached(cfg, there)  # before a password is typed for it
    made = (
        f": {provider.makes}" if provider and provider.makes else ", in the security settings there"
    )
    err(f"mi needs an app password, not the one of your account. Make one at your provider{made}")
    try:
        value = hidden.ask("The app password (not shown): ").strip()
    except PromptCut as exc:
        raise _Stop(f"{exc}. Nothing stored") from None
    if not value:
        raise _Stop("no password typed; nothing stored", 1)
    if problem := keyring.storable(value):
        raise _Stop(f"the keychain can't hold this password: {problem}. Nothing stored")
    lines = [f"\n[secrets.{secret}]", f'ref = "keychain://mi/{secret}"',
             f"description = {keyring.toml(f'app password of the mailbox {args.name}')}", "model_visible = false"]  # fmt: skip
    return secret, "\n".join(lines) + "\n", value


def _block(name: str, settings: dict) -> str:
    lines = [
        f"{key} = {keyring.toml(value)}" for key, value in settings.items() if value is not None
    ]
    return "\n".join([f"\n[mail.{name}]", *lines]) + "\n"


def _reached(cfg, spec: config.MailSpec) -> None:
    from mi_bot.service import Service

    service = Service(cfg, caller="person")
    try:
        mailing.reach(service, spec)
    except Exception as exc:  # noqa: BLE001 - `said` tells a bug by its name only
        why, code = mailing.said(exc, Scrubber("off"))  # it was told nothing yet
        raise _Stop(f"not added: {_plain(why)}", code) from None
    finally:
        service.close()


def _looked(name: str, block: str, stores: dict) -> dict:
    """Sign in once, with the config as it would be. Nothing is written yet."""
    from mi_bot.service import Service

    cfg_file = get_paths().config_file
    if problem := keyring.not_addable(cfg_file, block):
        raise _Stop(f"not added: {problem}")
    trial = config.parse(tomllib.loads(config.text_of(cfg_file) + block))
    service, scrub = Service(trial, stores=stores, caller="person"), Scrubber("off")
    try:
        return mailing.look(service, trial.mail[name], scrub)
    except Exception as exc:  # noqa: BLE001 - `said` tells a bug by its name only
        why, code = mailing.said(exc, scrub)
        raise _Stop(f"not added: {_plain(why)}", code) from None
    finally:
        service.close()


def _opens(folders: list) -> list:
    return [f for f in folders if not f.flags & {"\\noselect", "\\nonexistent"}]


def _names(folders: list) -> str:
    return ", ".join(f.name for f in _opens(folders)[:100]) or "none"


def _chosen(folders: list) -> list[str]:
    """The folders an agent may read, by number. INBOX comes first."""
    there = sorted(_opens(folders), key=lambda f: (f.name.upper() != "INBOX", f.name.lower()))
    if not there:
        raise _Stop("the server lists no folder that mi can open", 1)
    err("Its folders:\n" + "\n".join(f"  {n:3}  {_plain(f.name)}" for n, f in enumerate(there, 1)))
    while True:
        said = _question("Which may an agent read? Numbers, such as 1,3 (Enter: 1):") or "1"
        numbers = [int(n) for n in re.findall(r"[0-9]{1,6}", said)]
        if (
            numbers
            and re.fullmatch(r"[0-9, ]+", said)
            and all(1 <= n <= len(there) for n in numbers)
        ):
            return [there[n - 1].name for n in dict.fromkeys(numbers)]
        err(f"Give numbers from 1 to {len(there)}")


def _drafts(args, folders: list, asks: bool) -> str:
    there = [f.name for f in _opens(folders)]
    if args.drafts:
        if args.drafts not in there:
            raise _Stop(f"it has no folder {args.drafts!r}. It has: {_names(folders)}")
        return args.drafts
    marked = next(
        (f.name for f in _opens(folders) if "\\drafts" in f.flags),
        "Drafts" if "Drafts" in there else "",
    )
    if not asks or not marked:
        return ""
    said = _question(f"May an agent leave drafts in {_plain(marked)}? You send them, or not [y/N]")
    return marked if said.lower() in ("y", "yes") else ""


def _keep(cfg, cfg_file, block: str, secret: str, value: str | None, replace: bool) -> None:
    """The password into the keychain and the block into the config, or neither."""
    ref, store = f"keychain://mi/{secret}", build_stores(cfg.stores)["keychain"]
    stored = False
    try:
        with keyring.config_lock(cfg_file):
            if problem := keyring.not_addable(cfg_file, block):
                raise _Stop(f"not added: {problem}. Nothing stored", 1)
            if value is not None:
                with keyring.item_lock(ref):
                    keyring.put(store, "mi", secret, value, label=f"mi: {secret}", replace=replace)
                    stored = True
            keyring.append(cfg_file, block)
    except keyring.Busy:
        raise _Stop(
            "another mi is changing the config or the keychain now; run this again", 1
        ) from None
    except (SecretError, OSError) as exc:
        at = f". The password is at {ref}: run this again with --password {secret} once that is in the config, or with --replace" if stored else ". Nothing stored"  # fmt: skip
        ours = stored or value is None  # then it is the config that couldn't be written
        why = faults.unwritten(cfg_file, exc) if ours else faults.why(exc)
        raise _Stop(f"not added: {why}{at}", 1) from None
    if value is not None:
        history = _history()
        history.add(
            "replaced" if replace else "saved", secret, ref, fingerprint=history.fingerprint(value)
        )
        print(f"stored the app password at {ref} (not shown)")


# ----------------------------------------------------------------------------- check


def _check(service, name: str) -> int:
    spec, security = service.config.mail[name], service.config.security
    scrub = Scrubber("off")
    try:
        found = mailing.look(service, spec, scrub)
    except Exception as exc:  # noqa: BLE001 - `said` tells a bug by its name only
        why, code = mailing.said(exc, scrub)
        err(f"mi: {_plain(why)}")
        return code
    lines = [f"signed in to {name}: {spec.user} at {spec.server}"]
    for folder, count in found["opened"].items():
        lines.append(f"NOT THERE    {folder}: the server opens no such folder" if count is None else
                     f"may read     {folder}: {count} mail(s) of the last {spec.since_days} days")  # fmt: skip
    lines.append(f"only from    {', '.join(spec.senders)}. Anybody can write such an address into a mail, unless "
                 "your provider refuses those" if spec.senders else
                 f"from         anybody. senders under [mail.{name}] in mi's config narrows that")  # fmt: skip
    there = {f.name for f in _opens(found["folders"])}
    missing = bool(spec.drafts) and spec.drafts not in there
    lines.append(f"NOT THERE    {spec.drafts}, the folder for drafts" if missing else
                 f"may write    drafts into {spec.drafts}, and nothing else. mi never sends" if spec.drafts else
                 "may write    nothing: the config names no folder for drafts")  # fmt: skip
    more = len(there - set(spec.folders) - {spec.drafts})
    if more:
        lines.append(f"never told   that there are {more} other folder(s)")
    lines.append("SHOWS CODES  show_codes is on: an agent can read sign-in codes and password resets, and with "
                 "those get into your other accounts" if spec.show_codes else
                 "holds back   mails that read like a sign-in code or a password reset. Some get through")  # fmt: skip
    lines.append("SHOWS LINKS  links is on: an agent can open what a mail links to" if spec.links else
                 "takes out    where a link goes, but for its domain")  # fmt: skip
    if found.get("weak"):
        lines.append("weak         the password can be guessed: a mail with a list of guesses would show an agent "
                     "which one mi takes out. Use an app password")  # fmt: skip
    if not security.agent_read_mail:
        lines.append("off          agent_read_mail = false, so no agent can use it now")
    print(scrub.scrub_text("\n".join(map(_plain, lines))))
    return 1 if missing or None in found["opened"].values() else 0
