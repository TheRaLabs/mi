"""Sign in with a browser, for an API that gives no key (docs/sdlc/next-asks/spec.md L): `mi secrets
login NAME`, for a person at a terminal. No agent tool leads here.

mi prints the service's address, and the person agrees there. The browser then comes back to a port
of this machine with a code, which mi swaps for a refresh token and puts in the OS keychain. From
then on exchange.py uses that. Neither the code nor a token is ever printed.

Anybody can send something to that port: a web page the person has open, another program, another
user of this machine. So an answer counts only with the `state` that mi made up for this one
sign-in, and a code is worth nothing without the `verifier` that never leaves mi (PKCE, RFC 7636).
"""

from __future__ import annotations

import base64
import errno
import hashlib
import hmac
import http.server
import os
import re
import secrets
import socket
import socketserver
import sys
import threading
import time
import tomllib
import webbrowser
from dataclasses import dataclass
from urllib.parse import parse_qs, parse_qsl, quote, urlencode, urlsplit

from mi_bot import checking, config, faults, keyring
from mi_bot.config import Config, SecretSpec
from mi_bot.exchange import REFRESH, Exchange
from mi_bot.paths import get_paths
from mi_bot.secrets.base import SecretError, SecretNotFound

WAIT = 300  # seconds for the person to agree
CALLBACK = "/callback"
NO_IPV6 = (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT)
LONG = 1500  # characters of a refresh token: the next one may not fit in the keychain
# RFC 6749, 4.1.2.1, and what each means. No other word of an answer is repeated
REFUSALS = {
    "access_denied": "you said no, or your organization doesn't allow this app",
    "invalid_scope": "it doesn't know one of the scopes, or this app may not ask for it",
    "unauthorized_client": "this client may not sign people in this way",
    "unsupported_response_type": "this client may not sign people in this way",
    "invalid_request": "something in the address isn't as it wants it",
    "server_error": "it has a problem of its own; try again later",
    "temporarily_unavailable": "it has a problem of its own; try again later",
}


class LoginError(Exception):
    """Nobody is signed in, and why, for the person. `code` is what mi exits with."""

    def __init__(self, message: str, code: int = 1):
        super().__init__(message)
        self.code = code


# --------------------------------------------------------------------------- the services


@dataclass(frozen=True)
class Provider:
    """What a service's own docs say, at `docs`, read on 2026-12-30."""

    label: str
    docs: str
    auth_url: str
    token_url: str
    client: str  # how to get a client of one's own there
    params: tuple[tuple[str, str], ...] = ()  # what else its address needs
    scope: str = ""  # without this one it gives no refresh token
    # where the browser comes back to. RFC 8252, 8.3 wants the number, not the name
    host: str = "127.0.0.1"
    port: int = 0  # 0: it takes any
    secret: bool = False  # a client there has a secret too
    withdraw: str = ""  # where a person takes the access back


PROVIDERS = {
    "google": Provider(
        "Google", "https://developers.google.com/identity/protocols/oauth2/native-app",
        "https://accounts.google.com/o/oauth2/v2/auth", "https://oauth2.googleapis.com/token",
        "in the Google Cloud console, under Google Auth platform, Clients, create one of the type Desktop app",
        # a refresh token, and one again when the person has agreed before
        params=(("access_type", "offline"), ("prompt", "consent")), secret=True,
        withdraw="https://myaccount.google.com/linkedapps",
    ),
    "microsoft": Provider(
        "Microsoft", "https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow",
        "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize",
        "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
        "in the Entra admin center, under App registrations, add one with the platform Mobile and desktop "
        "applications and the redirect URI http://localhost/callback",
        # its portal takes no http://127.0.0.1, and it ignores the port of localhost only
        scope="offline_access", host="localhost",
    ),
    "atlassian": Provider(
        "Atlassian", "https://developer.atlassian.com/cloud/jira/platform/oauth-2-3lo-apps/",
        "https://auth.atlassian.com/authorize", "https://auth.atlassian.com/oauth/token",
        "in the developer console, create an OAuth 2.0 integration with the callback URL "
        "http://127.0.0.1:8767/callback",
        params=(("audience", "api.atlassian.com"), ("prompt", "consent")), scope="offline_access",
        port=8767, secret=True,
    ),
}  # fmt: skip


def _provider(how: Exchange) -> Provider | None:
    """The one a key signs in at, by its address: the config names no provider."""
    host = urlsplit(how.auth_url or how.token_url).hostname
    return next((p for p in PROVIDERS.values()
                 if host in (urlsplit(p.auth_url).hostname, urlsplit(p.token_url).hostname)), None)  # fmt: skip


# ------------------------------------------------------------------------ mi secrets login


SETUP = ("provider", "tenant", "client_id", "client_secret", "scope", "url", "mail", "auth_url", "token_url",
         "redirect_port", "description", "replace")  # fmt: skip


def run(cfg: Config, args) -> str:
    """The whole command. Returns what to print at the end; raises LoginError."""
    from mi_bot.service import Service

    name, block = args.name, ""
    if name in cfg.secrets:
        if given := [f"--{flag.replace('_', '-')}" for flag in SETUP if getattr(args, flag)]:
            raise LoginError(f"{name} is in mi's config already, so leave out {', '.join(given)}. To set it up "
                             f"another way, change it there, or `{_mi()} secrets remove {name}` first", 2)  # fmt: skip
    else:
        block = _block(args)
        cfg = _with(block)
    spec = cfg.secrets[name]
    service = Service(cfg, caller="person")
    try:
        store = _ready(service, spec, new=bool(block), replace=args.replace)
        code, verifier, redirect = _ask(spec, browser=not args.no_browser)
        token = checking.redeem(service, name, code, verifier, redirect)
        _store(spec, store, token, block, replace=args.replace)
    except SecretError as exc:
        raise LoginError(f"{exc}. Nothing was stored") from None
    finally:
        service.close()
    return (f"signed in: {name} has a refresh token of {len(token)} characters at {spec.ref} (not shown)\n"
            + (f"added {name} to {get_paths().config_file}\n" if block else "")
            + (f"The keychain takes {keyring.MAX_VALUE} characters, and this isn't far below. If a later one is longer, "
               "mi can't keep it, and you have to sign in again\n" if len(token) > LONG else "")
            + f"See whether it gives mi a token: {_mi()} secrets test {name}")  # fmt: skip


def _block(args) -> str:
    """The config for a new sign-in."""
    name, provider = args.name, PROVIDERS.get(args.provider)
    if provider and (args.auth_url or args.token_url):
        raise LoginError("--provider fills in --auth-url and --token-url: leave those out", 2)
    if args.tenant and args.provider != "microsoft":
        raise LoginError("--tenant goes with --provider microsoft", 2)
    if args.tenant and not re.fullmatch(r"[A-Za-z0-9.-]+", args.tenant):
        raise LoginError("--tenant is an ID or a domain name, such as contoso.onmicrosoft.com", 2)
    if provider:
        tenant = args.tenant or "common"
        auth_url, token_url = (
            u.replace("{tenant}", tenant) for u in (provider.auth_url, provider.token_url)
        )
    elif args.auth_url and args.token_url:
        auth_url, token_url = args.auth_url, args.token_url
    else:
        raise LoginError(f"mi's config has no {name} yet, so say where to sign in: --provider "
                         f"{' or '.join(PROVIDERS)}, or --auth-url and --token-url from the service's docs", 2)  # fmt: skip
    if not args.client_id:
        how = f" For {provider.label}, {provider.client}." if provider else ""
        raise LoginError("give --client-id: mi has no client of its own, so make one at the service."
                         f"{how} {provider.docs if provider else ''}".rstrip(), 2)  # fmt: skip
    if provider and provider.secret and not args.client_secret:
        mine = f"{name[:25]}_client"
        raise LoginError(f"a client of {provider.label} has a secret too. Store it first:\n"
                         f"  {_mi()} secrets add {mine} --keychain keychain://mi/{mine} --store\n"
                         f"then give this command --client-secret {mine}", 2)  # fmt: skip
    scopes = " ".join(args.scope or ()).split()
    if provider and not scopes:
        raise LoginError(f"give --scope: what mi may do there, in {provider.label}'s words", 2)
    if provider and provider.scope and provider.scope not in scopes:
        scopes.append(provider.scope)
    if bool(args.url) and args.mail:
        raise LoginError("--mail is for a mailbox alone: leave out --url", 2)
    if not args.url and not args.mail:
        raise LoginError(
            "give --url: the API that takes the token, or 'GET https://...' to only read there", 2
        )
    top = {
        "ref": f"keychain://mi/{name}",
        "description": args.description,
        "allow_urls": args.url,
        "inject": ["auth"],
    }
    how = {"type": REFRESH, "auth_url": auth_url, "token_url": token_url, "client_id": args.client_id,
           "client_secret": args.client_secret, "scope": " ".join(scopes),
           "redirect_port": args.redirect_port or (provider.port if provider else 0)}  # fmt: skip
    lines = [f"\n[secrets.{name}]", *_lines(top), f"\n[secrets.{name}.exchange]", *_lines(how)]
    return "\n".join(lines) + "\n"


def _lines(table: dict) -> list[str]:
    return [f"{key} = {keyring.toml(value)}" for key, value in table.items() if value]


def _with(block: str) -> Config:
    """The config as it will be with the block. Raises a LoginError where it can't be."""
    file = get_paths().config_file
    if problem := keyring.not_addable(file, block):
        raise LoginError(f"not added: {problem}", 2)
    return config.parse(tomllib.loads(config.text_of(file) + block))


def _ready(service, spec: SecretSpec, *, new: bool, replace: bool):
    """The keychain, once all that could stop this is ruled out: nobody should sign in for nothing."""
    service.uses.may([spec.name])
    name, how = spec.name, spec.exchange
    if how is None or not how.signed_in:
        raise LoginError(
            f"{name} is a key, and not a sign-in: `{_mi()} secrets rotate {name}` replaces it", 2
        )
    if not how.auth_url:
        raise LoginError(f"mi doesn't know where to sign in for {name}: add auth_url under "
                         f"[secrets.{name}.exchange], from the service's docs", 2)  # fmt: skip
    item, store = keyring.split_item(spec.ref), service.stores["keychain"]
    if item is None:
        raise LoginError(f"mi keeps a sign-in in the OS keychain, and {name} is set to {spec.scheme}://. In mi's "
                         f'config, give it ref = "keychain://mi/{name}"', 2)  # fmt: skip
    if problem := store.problem():
        raise LoginError(f"mi keeps a sign-in in the OS keychain, and here {problem}", 2)
    if not sys.stdin.isatty():
        raise LoginError("only a person at a terminal can sign in; run it in one", 2)
    if new and not replace and _has(store, item):
        raise LoginError(
            f"{spec.ref} already exists and was left as it is; add --replace to change it"
        )
    if how.client_ref:
        try:
            service.stores[how.client_ref.partition("://")[0]].fetch(how.client_ref).wipe()
        except SecretNotFound:
            raise LoginError(
                f"{how.client_secret}, the client's secret, has no value yet"
            ) from None
    if shared := keyring.sharers(service.config, spec.ref, name):
        print(f"{', '.join(shared)} in your config reads the same item, so it changes too")
    return store


def _has(store, item: tuple[str, str]) -> bool:
    try:
        return keyring.has(store, *item)
    except OSError as exc:
        raise LoginError(f"the keychain can't be read ({faults.why(exc)})") from None


def _store(spec: SecretSpec, store, token: str, block: str, *, replace: bool) -> None:
    """Keep the token, and for a new sign-in its config. A mi that is getting a token with the old
    one has the item's lock, and is waited for: what it stores must not be on top of this."""
    from mi_bot import signins
    from mi_bot.history import History

    file, item = get_paths().config_file, keyring.split_item(spec.ref)
    history = History(get_paths().state_dir, "you")
    try:
        with keyring.item_turn(spec.ref, 60), keyring.config_lock(file):
            # as the file is now: the browser may have been open for minutes
            if block and (problem := keyring.not_addable(file, block)):
                raise LoginError(f"not added: {problem}. Nothing was stored")
            if not block and config.load(file).secrets.get(spec.name) != spec:
                raise LoginError("the config changed meanwhile. Nothing was stored; run this again")
            before = _has(store, item)
            keyring.put(store, *item, token, label=f"mi: {spec.name}", replace=replace or not block)
            try:
                if store.fetch(spec.ref).reveal() != token:
                    raise SecretError("the keychain gave back something other than what was stored")
                try:
                    signins.start(spec.ref, token)
                except OSError as exc:
                    raise SecretError(
                        f"mi can't write its note of the sign-in ({faults.why(exc)})"
                    ) from None
                if block:
                    keyring.append(file, block)
            except (SecretError, OSError) as exc:
                why = exc if isinstance(exc, SecretError) else faults.unwritten(file, exc)
                # where this made the item, nothing else needs it
                if not before and _deleted(store, item):
                    raise LoginError(f"{why}. Nothing was stored") from None
                history.add(
                    "replaced" if before else "saved", spec.name, spec.ref, outcome="verify_failed"
                )
                raise LoginError(f"{why}. What is at {spec.ref} now is from this sign-in; run this again"
                                 + (" with --replace" if block else "")) from None  # fmt: skip
    except keyring.Busy:
        raise LoginError(
            f"another mi is using {spec.ref}. Nothing was stored; run this again"
        ) from None
    except (config.ConfigError, OSError) as exc:
        why = exc if isinstance(exc, config.ConfigError) else faults.why(exc)
        raise LoginError(
            f"the sign-in couldn't be stored ({why}). Nothing changed; run this again"
        ) from None
    history.add(
        "replaced" if before else "saved",
        spec.name,
        spec.ref,
        fingerprint=history.fingerprint(token),
    )


def _deleted(store, item: tuple[str, str]) -> bool:
    try:
        keyring.delete(store, *item)
    except (SecretError, OSError):
        return False
    return True


# ------------------------------------------------------------------ the browser, and back


def _ask(spec: SecretSpec, *, browser: bool) -> tuple[str, str, str]:
    """Send the person to the service, and wait for the answer: the code, and what goes with it."""
    how, provider = spec.exchange, _provider(spec.exchange)
    state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
    host = provider.host if provider else "127.0.0.1"
    try:
        server = Callback(how.redirect_port, host, state)
    except OSError as exc:
        where = "127.0.0.1 and ::1" if host == "localhost" else "127.0.0.1"
        raise LoginError(f"mi can't wait on port {how.redirect_port or '(any)'} of {where} "
                         f"({faults.why(exc)}): another program has it") from None  # fmt: skip
    redirect, port = f"http://{server.host}{CALLBACK}", server.port
    try:
        url = address(how, provider, redirect, state, verifier)
        print(f"Open this address in your browser, and sign in there:\n\n{url}\n\n"
              f"mi waits for it at {redirect}, for {WAIT // 60} minutes. If the browser is on another "
              f"machine, run this there first, with the name of this one:\n  ssh -L {port}:127.0.0.1:{port} THIS_MACHINE",
              flush=True)  # fmt: skip
        if browser and _has_browser():
            # some wait until the browser is closed
            threading.Thread(target=webbrowser.open, args=(url,), daemon=True).start()
        answer = server.wait(WAIT)
    finally:
        server.close()
    site = provider.label if provider else urlsplit(how.auth_url).hostname
    if answer is None:
        raise LoginError(
            f"nobody signed in within {WAIT // 60} minutes. Nothing was stored; run this again"
        )
    code, error = answer
    if error:
        why = REFUSALS.get(error, "it gave a reason that mi doesn't know")
        raise LoginError(f"{site} didn't sign you in: {why}. Nothing was stored")
    return code, verifier, redirect


def _has_browser() -> bool:
    """Whether to open one. Not over ssh, where it would open on the wrong screen, nor with no screen,
    where a browser of the terminal would take this one over."""
    if os.environ.get("SSH_CONNECTION") or os.environ.get("SSH_TTY"):
        return False
    screen = os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
    return sys.platform in ("darwin", "win32") or bool(screen)


def address(
    how: Exchange, provider: Provider | None, redirect: str, state: str, verifier: str
) -> str:
    """Where the person signs in. What `auth_url` has in its own query goes before the provider's
    settings, and never before what makes this safe."""
    parts = urlsplit(how.auth_url)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    )
    query = {
        **dict(provider.params if provider else ()), **dict(parse_qsl(parts.query)),
        "response_type": "code", "client_id": how.client_id, "redirect_uri": redirect,
        **({"scope": how.scope} if how.scope else {}), "state": state,
        "code_challenge": challenge, "code_challenge_method": "S256",
    }  # fmt: skip
    return parts._replace(query=urlencode(query, quote_via=quote)).geturl()


def _page(text: str) -> bytes:
    return f'<!doctype html><html lang="en"><meta charset="utf-8"><title>mi</title><p>{text}</p></html>\n'.encode()


ANSWERED = _page("mi has the answer. Close this tab, and go back to the terminal.")
NOT_THIS = _page("This isn't the answer that mi waits for.")


class _Handler(http.server.BaseHTTPRequestHandler):
    server_version, sys_version = "mi", ""
    timeout = 10  # a browser opens connections ahead, and may say nothing on them

    def log_message(self, *args) -> None:  # the path has the code
        pass

    def do_GET(self) -> None:
        # as it was sent: `path` has // made into /
        callback = self.server.callback
        if not callback.take(self.requestline.split()[1], self.headers.get_all("Host")):
            return self.send_error(404)
        try:
            self._say(200, ANSWERED)
        finally:  # after the page, since mi stops listening now. And if nobody waits for the page
            callback.done.set()

    def send_error(self, code, message=None, explain=None) -> None:
        """http.server's own answer to all that isn't a GET, too. That one would repeat some of it."""
        self._say(404, NOT_THIS)

    def _say(self, status: int, page: bytes) -> None:
        self.send_response(status)
        for name, value in (("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(page))),
                            ("Content-Security-Policy", "default-src 'none'"), ("Cache-Control", "no-store"),
                            ("Referrer-Policy", "no-referrer"), ("X-Content-Type-Options", "nosniff"),
                            ("Connection", "close")):  # fmt: skip
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(page)


class _Port(socketserver.ThreadingTCPServer):
    """One address to listen on. In threads: a connection that says nothing mustn't hold up the one that
    counts."""

    daemon_threads = True
    # on Windows it would let another program take the port over
    allow_reuse_address = os.name != "nt"

    def __init__(self, ip: str, port: int, callback: Callback):
        self.address_family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        self.callback = callback
        super().__init__((ip, port), _Handler)

    def server_bind(self) -> None:
        if os.name == "nt":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def handle_error(self, request, client_address) -> None:  # it would print the request
        pass


class Callback:
    """Waits on this machine for the browser, and takes one answer."""

    def __init__(self, port: int, name: str, state: str):
        self._state, self._taking = state, threading.Lock()
        self.answer: tuple[str, str] | None = None  # (code, "") or ("", error)
        self.done = threading.Event()
        self._ports = self._bound(port, name)
        self.port = self._ports[0].server_address[1]
        self.host = f"{name}:{self.port}"
        for one in self._ports:
            threading.Thread(target=one.serve_forever, args=(0.1,), daemon=True).start()

    def _bound(self, port: int, name: str) -> list[_Port]:
        for tries in range(19, -1, -1):
            first = _Port("127.0.0.1", port, self)
            if name != "localhost":
                break
            # a browser may try ::1 first, and give the state to whoever listens there
            try:
                return [first, _Port("::1", first.server_address[1], self)]
            except OSError as exc:
                if exc.errno in NO_IPV6:
                    break
                first.server_close()
                if port or not tries:  # where any will do, another may be free on both
                    raise
        return [first]

    def take(self, target: str, hosts: list[str] | None) -> bool:
        """Whether a GET is the answer to this sign-in, and the first one."""
        path, _, query = target.partition("?")
        if path != CALLBACK or hosts != [self.host]:
            return False
        try:
            given = parse_qs(query, keep_blank_values=True, max_num_fields=20)
        except ValueError:
            return False
        state, answer = given.get("state", []), [given.get(key, []) for key in ("code", "error")]
        if len(state) != 1 or not hmac.compare_digest(
            state[0].encode("utf-8", "replace"), self._state.encode()
        ):
            return False
        if sorted(map(len, answer)) != [0, 1] or not all(
            text for texts in answer for text in texts
        ):
            return False
        with self._taking:
            if self.answer is not None:
                return False
            self.answer = ("".join(answer[0]), "".join(answer[1]))
        return True

    def wait(self, seconds: float) -> tuple[str, str] | None:
        until = time.monotonic() + seconds
        while not self.done.wait(0.2):  # in steps: on Windows, Ctrl-C can't end a long one
            if time.monotonic() > until:
                return None
        return self.answer

    def close(self) -> None:
        for one in self._ports:
            one.shutdown()
            one.server_close()


# ------------------------------------------------------------- what else says of a sign-in


def missing(stores: dict, spec: SecretSpec) -> bool:
    """Whether nobody has signed in for it, as far as the keychain says. False if mi can't tell."""
    item = keyring.split_item(spec.ref) if spec.exchange and spec.exchange.signed_in else None
    store = stores.get("keychain")
    if item is None or store is None or not store.available():
        return False
    try:
        return not keyring.has(store, *item)
    except (SecretError, OSError):
        return False


def withdraw(how: Exchange) -> str:
    """What only the person can do, once mi has forgotten the token."""
    provider = _provider(how)
    site = provider.label if provider else urlsplit(how.token_url).hostname
    where = (
        f": {provider.withdraw}"
        if provider and provider.withdraw
        else ", in your account's settings"
    )
    return f"mi's access at {site} is still there until you take it back{where}"


def _mi() -> str:
    from mi_bot.launch import mi_shell

    return mi_shell()
