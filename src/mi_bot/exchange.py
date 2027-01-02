"""Swap a key for a short-lived token (docs/sdlc/next-asks/spec.md X): what a GitHub App, a Google
service account and OAuth's client credentials need before their API takes a request. And what a
sign-in with a browser leaves (L, login.py): a refresh token, which many servers replace each time.

    [secrets.github_app.exchange]
    type = "github_app"
    app_id = "123456"
    installation_id = "7890123"

The broker asks for the token here (`Tokens.get`) and hands out that one, so for all that comes
after, the token is the key. The stored value goes to one place, the exchange's own URL, in a request
that only the config writes: no agent, model or answer has a say in it.

What comes back is as untrusted as any page, though it is about to be sent as a key. Of an answer
that isn't a token mi repeats a status, and one of OAuth's error codes, from a list of its own.
"""

from __future__ import annotations

import base64
import contextlib
import contextvars
import dataclasses
import hmac
import json
import re
import secrets
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import Future
from dataclasses import dataclass
from datetime import datetime
from http.client import HTTPException
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import quote_plus, urlencode

from mi_bot import decoding, faults, net, rs256
from mi_bot.scrub import Scrubber, entropy_bits
from mi_bot.secrets.base import SecretError, SecretNotFound

if TYPE_CHECKING:  # config imports this module
    from mi_bot.config import SecretSpec
    from mi_bot.signins import Note
    from mi_bot.tools.base import ToolContext

CLIENT, GITHUB, GOOGLE = "client_credentials", "github_app", "google_service_account"
REFRESH = "refresh_token"
# type -> the settings it needs, and those it may have. config.py refuses any other
SETTINGS = {
    CLIENT: (("token_url", "client_id"), ("scope", "audience", "client_auth")),
    GITHUB: (("app_id", "installation_id"), ("repositories", "permissions", "api_url")),
    GOOGLE: (("scopes",), ("subject",)),
    REFRESH: (("token_url", "client_id"), ("auth_url", "scope", "client_secret", "client_auth", "redirect_port")),
}  # fmt: skip
GITHUB_API = "https://api.github.com"
GOOGLE_URL = "https://oauth2.googleapis.com/token"  # never the token_uri of the key file (X4)
INSTALLATION = ("The installation's ID is the number at the end of the address you get to with Configure, "
                "under Settings, Applications (for an organization, under GitHub Apps)")  # fmt: skip
JWT_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"

FORM = {"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"}

PATIENCE = 2  # seconds of trying to put a new refresh token in the keychain
MARGIN = 60  # a token isn't used in the last seconds of its life: a request takes a while
LONGEST = {GITHUB: 3600}  # as its docs say. Its answer has a time of day, and clocks differ
MAX_KEPT = 24 * 3600  # however long a server says that a token lasts
# As a header or a URL can carry it (RFC 6750, 2.1, but wider). See `_is_key` too
_TOKEN = re.compile(r"[\x21-\x7e]{8,16384}")
# it goes in a form, so a space is fine (RFC 6749, A.17)
_REFRESH = re.compile(r"[\x20-\x7e]{8,16384}")
_JWT = re.compile(r"(?=(?<![\w-])([\w-]+\.[\w-]+\.[\w-]+))", re.ASCII)  # each, where they overlap
# RFC 6749, 5.2. Nothing else of a refusal is repeated: a description can quote the key
_CODES = ("invalid_request", "invalid_client", "invalid_grant", "unauthorized_client",
          "unsupported_grant_type", "invalid_scope")  # fmt: skip


class ExchangeError(SecretError):
    """No token. "exchange_refused": the server said no, so only the user can do something about it."""

    def __init__(self, message: str, code: str = "exchange_failed"):
        super().__init__(message)
        self.code, self.needs_user = code, code not in ("exchange_failed", "busy")


@dataclass(frozen=True)
class Exchange:
    """[secrets.NAME.exchange], as config.py checked it."""

    type: str
    token_url: str = ""
    client_id: str = ""
    scope: str = ""
    audience: str = ""
    client_auth: str = "body"  # or "basic"
    app_id: str = ""
    installation_id: str = ""
    repositories: tuple[str, ...] = ()
    permissions: tuple[tuple[str, str], ...] = ()
    api_url: str = GITHUB_API  # GitHub Enterprise Server has its own
    scopes: tuple[str, ...] = ()
    subject: str = ""
    auth_url: str = ""  # where a person signs in (login.py)
    redirect_port: int = 0  # 0: any that is free
    client_secret: str = ""  # the name of another secret
    client_ref: str = ""  # and where that one is kept, which config.py looked up

    @property
    def url(self) -> str:
        """The one address the stored value, or what it signed, is sent to."""
        if self.type == GITHUB:
            api = self.api_url.rstrip("/")
            return f"{api}/app/installations/{self.installation_id}/access_tokens"
        return GOOGLE_URL if self.type == GOOGLE else self.token_url

    @property
    def key_file(self) -> bool:
        """Whether the stored value is a file's text, which nobody types."""
        return self.type in (GITHUB, GOOGLE)

    @property
    def signed_in(self) -> bool:
        """Whether the stored value is what a sign-in with a browser gave."""
        return self.type == REFRESH

    @property
    def said(self) -> str:
        """For list_secrets."""
        if self.signed_in:
            return ("the user signed in with a browser. mi gets a token for that, which lasts as long as the "
                    "server says, and sends the token")  # fmt: skip
        lasts = "an hour" if self.key_file else "as long as the server says"
        return f"mi swaps this key for a token that lasts {lasts}, and sends the token"


# ----------------------------------------------------------------------- the tokens mi has


@dataclass(frozen=True, repr=False)
class Token:
    value: str
    mark: bytes  # of the entry and what it was got with (_origin)
    since: float  # by the clock on the wall: the other one stops while a laptop sleeps
    until: float


class Tokens:
    """The tokens of one Service, in memory only, one for each key. A token is for the entry and the
    value it was got with: with either changed, wherever that was done, it isn't used again."""

    def __init__(self):
        self._lock = threading.Lock()
        self._secret = secrets.token_bytes(32)
        self._kept: dict[str, Token] = {}
        self._turns: dict[str, threading.Lock] = {}
        # what else works as a key does, and until when to hide it: what went to get a token lately,
        # and each refresh token this mi had. No token is kept for longer (MAX_KEPT)
        self._working: dict[str, float] = {}
        self.age = 0  # goes up each time that tokens are dropped

    def get(self, ctx: ToolContext, spec: SecretSpec, stored: str, age: int) -> tuple[Token, bool]:
        """A token for the key, and whether it is one from before. `age`: ours, from before `stored`
        was read. If tokens were dropped since, that value may be the old one, so the token serves
        this task and isn't kept (X9)."""
        with self._turn(ctx, spec.name):  # others wait for the same token, and don't each get one
            if spec.exchange.signed_in:
                self._lately((stored,), MAX_KEPT)
            if token := self._usable(ctx, spec, _origin(spec, stored)):
                return token, True
            if spec.exchange.signed_in:
                return _to_its_end(lambda: self._renew(ctx, spec, age))
            token = _swap(ctx, spec, stored, self, self._mark(spec, stored))
            return self._keep(spec, token, age), False

    def _renew(self, ctx: ToolContext, spec: SecretSpec, age: int) -> tuple[Token, bool]:
        """`get` for a sign-in. A server may end it when a refresh token is used twice, and every mi
        on this machine has the same one. So they take turns, and each reads it again in its own (L4),
        with the note that they share (signins.py)."""
        from mi_bot import signins

        name = spec.name
        with _alone(ctx, spec):
            stored = ctx.broker.fetch(spec).reveal()
            try:
                note = signins.read(spec.ref)
            except signins.Unreadable:
                raise ExchangeError(f"mi can't read what it noted of {name}, so it can't tell whether its refresh token "
                                    f"was used already: {_renew(ctx, name)}", "exchange_not_saved") from None  # fmt: skip
            if note is None or not note.knows(stored):
                note = signins.begin(stored, note)
            # another of this mi's calls may have got it while this one waited
            if token := self._usable(ctx, spec, note.line):
                return token, True
            if note.lost:
                raise ExchangeError(f"mi used the refresh token of {name}, and what came in its place was lost: "
                                    f"{_renew(ctx, name)}", "exchange_not_saved")  # fmt: skip
            token = _swap(ctx, spec, stored, self, self._mark(spec, note.line), note)
            return self._keep(spec, token, age), False

    def _mark(self, spec: SecretSpec, origin: str) -> bytes:
        return hmac.digest(self._secret, repr((spec, origin)).encode(), "sha256")

    def _usable(self, ctx: ToolContext, spec: SecretSpec, origin: str) -> Token | None:
        """The token from before, if it is for this entry and of this origin, and still good."""
        token, now = self._kept.get(spec.name), time.time()
        if ctx.state.get("fresh_token") or not (token and token.since <= now < token.until):
            return None
        if token.mark != self._mark(spec, origin):
            return None
        _withhold(ctx, spec.name, token.value, *self._lately())
        return token

    def _keep(self, spec: SecretSpec, token: Token, age: int) -> Token:
        with self._lock:
            if age == self.age and token.until > token.since:
                self._kept[spec.name] = token
        return token

    @contextlib.contextmanager
    def _turn(self, ctx: ToolContext, name: str) -> Iterator[None]:
        with self._lock:
            turn = self._turns.setdefault(name, threading.Lock())
        while not turn.acquire(timeout=0.2):
            ctx.require_time()
        try:
            yield
        finally:
            turn.release()

    def _lately(self, texts: tuple[str, ...] = (), lasts: float = 0) -> tuple[str, ...]:
        """These, which work for so long from now, and all others that may still work."""
        with self._lock:
            now = time.time()
            self._working = {text: until for text, until in self._working.items() if until > now}
            self._working |= {text: now + lasts for text in texts}
            return tuple(self._working)

    def has(self, name: str) -> bool:
        """Whether a request with this key would need no new token now."""
        token = self._kept.get(name)
        return token is not None and token.since <= time.time() < token.until

    def refused(self, name: str, token: Token) -> None:
        """A site answered 401 to it. By now there may be a newer one, which stays."""
        with self._lock:
            if self._kept.get(name) is token:
                del self._kept[name]

    def drop(self, name: str | None = None) -> None:
        """Forget the token of a key whose value was replaced, or all of them."""
        with self._lock:
            self.age += 1
            self._kept = {k: t for k, t in self._kept.items() if name not in (None, k)}


def _origin(spec: SecretSpec, stored: str) -> str:
    """What a token was got with: the stored value. For a sign-in the line it is of, since its value
    changes each time that some mi gets a token; "" if that can't be told without the lock."""
    from mi_bot import signins

    if not spec.exchange.signed_in:
        return stored
    try:
        note = signins.read(spec.ref)
    except signins.Unreadable:
        return ""
    return note.line if note and note.knows(stored) else ""


@contextlib.contextmanager
def _alone(ctx: ToolContext, spec: SecretSpec) -> Iterator[None]:
    """The lock of the key's item, which every mi of this user shares. Whoever has it needs a request
    and a look at the keychain, so a longer wait won't help."""
    from mi_bot import keyring

    with contextlib.ExitStack() as held:
        try:
            held.enter_context(
                keyring.item_turn(spec.ref, 2 * ctx.config.limits.http_seconds, ctx.require_time)
            )
        except keyring.Busy:
            raise ExchangeError(
                f"another mi is changing {spec.name} now; try again shortly", "busy"
            ) from None
        except TimeoutError:  # this task's own time
            raise
        except OSError as exc:
            raise ExchangeError(f"mi couldn't lock {spec.name} against another mi ({faults.why(exc)}), so it "
                                "asked for no token") from None  # fmt: skip
        yield


def _to_its_end(work: Callable[[], Any]) -> Any:
    """Do it on a thread that mi waits for when it is told to stop. A client ends mi with a signal,
    and between a server's answer and the keychain that would lose the sign-in."""
    context, done = contextvars.copy_context(), Future()

    def run() -> None:
        try:
            done.set_result(context.run(work))
        except BaseException as exc:  # noqa: BLE001 - raised again where it is waited for
            done.set_exception(exc)

    threading.Thread(target=run, name="mi-renew", daemon=False).start()
    return done.result()


# ---------------------------------------------------------------------------- the request


@dataclass(frozen=True, repr=False)
class _Request:
    headers: dict[str, str]
    body: bytes | None
    sent: tuple[str, ...]  # each text in it that works as the key does, but for the key itself
    key: rs256.Key | None = None  # the one that signed it


def _swap(
    ctx: ToolContext, spec: SecretSpec, stored: str, tokens: Tokens, mark: bytes,
    note: Note | None = None,
) -> Token:  # fmt: skip
    """One exchange, or an ExchangeError that says why there is no token. `note`: of a sign-in."""
    how, name = spec.exchange, spec.name
    try:
        request = _request(how, stored, _client_secret(ctx, spec))
    except rs256.BadKey as exc:
        raise ExchangeError(f"mi can't use the key stored for {name}: {exc}. {_renew(ctx, name)}",
                            "exchange_bad_key") from None  # fmt: skip
    # a refresh token that was replaced works on at some servers, for minutes or for good
    sent = (*request.sent, stored) if how.signed_in else request.sent
    works = 600 if request.key else MAX_KEPT  # what a key signed ends by itself
    working = tokens._lately(sent, works)
    _withhold(ctx, name, *working)
    started = time.time()
    result = _answer(ctx, spec, request, note)
    # before anything else can go wrong: the old one may be dead (L3)
    new = _settle(ctx, spec, stored, result, note) if note else ""
    if new:
        tokens._lately((new,), works)
    if result.status not in (200, 201):
        raise _refusal(ctx, how, name, _site(how.url), result)
    known = Scrubber("off")
    for text in (stored, *working, *filter(None, [new])):
        known.add(name, text)
    try:
        value, lasts = _read(how, result, known, request.key)
    except ValueError as exc:
        raise ExchangeError(f"{_failed(name, how)}: {exc}") from None
    _withhold(ctx, name, value)
    return Token(value, mark, started, started + max(0, lasts - MARGIN))


def _settle(
    ctx: ToolContext, spec: SecretSpec, stored: str, result: net.HttpResult, note: Note
) -> str:
    """Keep the refresh token that came in place of the stored one, or "" if none did, and note it. An
    answer that can't be read may have had one: then the note goes on saying SENT."""
    from mi_bot import keyring, signins

    name, there = spec.name, stored
    data = _object(result) if result.status in (200, 201) else {}
    if data is None:
        return ""
    new = data.get("refresh_token")
    if new in (None, "", stored):
        _noted(spec, note.now(signins.READY))
        return ""
    item, store = keyring.split_item(spec.ref), ctx.broker.stores.get("keychain")
    if not _is_key(_REFRESH, new):
        why = "it isn't a text that mi can store"
    elif item is None or store is None:
        why = f'it can only do that in the OS keychain: {name} needs ref = "keychain://mi/{name}" in mi\'s config'
    else:
        _withhold(ctx, name, new)
        until = time.monotonic() + PATIENCE
        while True:
            try:
                keyring.put(store, *item, new, label=f"mi: {name}", replace=True)
                there = store.fetch(spec.ref).reveal()
                if there == new:
                    _noted(spec, note.replaced(new))
                    return new
                why = "the keychain gave back something else"
            except (SecretError, OSError, ValueError) as exc:  # a SecretError's text is mi's own
                why = faults.why(exc)
            if time.monotonic() > until:
                break
            time.sleep(PATIENCE / 5)
    if not _noted(spec, note.replaced(there, signins.SPENT)):
        with contextlib.suppress(OSError):
            signins.spoil(spec.ref)
    raise ExchangeError(f"{_site(spec.exchange.url)} gave a new refresh token for {name}, and mi couldn't keep it: {why}. "
                        f"The old one may not work any more: {_renew(ctx, name)}", "exchange_not_saved")  # fmt: skip


def _noted(spec: SecretSpec, note: Note) -> bool:
    """Say what came of it, and whether that worked. If not, the note goes on saying SENT."""
    from mi_bot import signins

    try:
        signins.write(spec.ref, note)
    except OSError:
        return False
    return True


def redeem(ctx: ToolContext, spec: SecretSpec, code: str, verifier: str, redirect: str) -> str:
    """The refresh token for what a browser came back with (login.py)."""
    how, name, site = spec.exchange, spec.name, _site(spec.exchange.url)
    secret = _client_secret(ctx, spec)
    request = _as_client(how, secret, grant_type="authorization_code", code=code, code_verifier=verifier,
                         redirect_uri=redirect)  # fmt: skip
    _withhold(ctx, name, code, verifier, *request.sent)
    result = _answer(ctx, spec, request)
    if result.status not in (200, 201):
        why = ("Check the client_id" + (" and the client's secret" if secret else ", and whether this client "
               "has a secret (client_secret)")) if _code(result) == "invalid_client" else "Try once more"  # fmt: skip
        raise ExchangeError(
            f"{site} didn't take the sign-in ({_status(result)}). {why}", "exchange_refused"
        )
    new, known = (_object(result) or {}).get("refresh_token"), Scrubber("off")
    if new and not _is_key(_REFRESH, new):
        raise ExchangeError(f"{_failed(name, how)}: its refresh token isn't one that mi can keep")
    for text in filter(None, (new, secret)):
        known.add(name, text)
    try:
        _read(how, result, known, None)
    except ValueError as exc:
        raise ExchangeError(f"{_failed(name, how)}: {exc}") from None
    if not new:
        raise ExchangeError(f"{site} gave no refresh token, so the sign-in would end within the hour. Many want "
                            "offline_access among the scopes", "exchange_refused")  # fmt: skip
    return new


def _answer(
    ctx: ToolContext, spec: SecretSpec, request: _Request, note: Note | None = None
) -> net.HttpResult:
    """What the server says, or an ExchangeError if it says nothing."""
    from mi_bot.policy import PolicyError

    failed = _failed(spec.name, spec.exchange)
    try:
        return _send(ctx, spec, request, note)
    except PolicyError as exc:  # its host isn't found, or is a private one
        code = "exchange_failed" if exc.code == "dns_failed" else exc.code
        raise ExchangeError(f"{failed}: {exc}", code) from None
    except TimeoutError:
        raise ExchangeError(f"{failed}: it didn't answer in time") from None
    except (OSError, HTTPException) as exc:  # its text may quote what was sent
        raise ExchangeError(f"{failed}: the connection failed ({faults.why(exc)})") from None


def _failed(name: str, how: Exchange) -> str:
    return f"mi couldn't swap {name} for a token at {_site(how.url)}"


def _client_secret(ctx: ToolContext, spec: SecretSpec) -> str:
    """The value of the secret that `client_secret` names, or "". The config says it goes there, so
    the task needn't be allowed to use it, and a client may not even know its name."""
    ref = spec.exchange.client_ref
    if not ref:
        return ""
    try:
        return ctx.broker.stores[ref.partition("://")[0]].fetch(ref).reveal()
    except (KeyError, SecretNotFound):
        raise ExchangeError(f"the client's secret that {spec.name} needs isn't where mi's config says",
                            "exchange_bad_key") from None  # fmt: skip


def _request(how: Exchange, stored: str, secret: str = "") -> _Request:
    """What the config says to send for a token."""
    if how.type == GITHUB:
        key = rs256.load(stored)
        signed = _signed(key, {"iss": how.app_id})
        wanted = {"repositories": list(how.repositories), "permissions": dict(how.permissions)}
        wanted = {k: v for k, v in wanted.items() if v}
        # no version header: an Enterprise Server may not know the one that github.com does
        headers = {"Accept": "application/vnd.github+json", "Authorization": f"Bearer {signed}",
                   **({"Content-Type": "application/json"} if wanted else {})}  # fmt: skip
        return _Request(headers, json.dumps(wanted).encode() if wanted else None, (signed,), key)
    if how.type == GOOGLE:
        email, key, kid = _service_account(stored)
        claims = {"iss": email, "scope": " ".join(how.scopes), "aud": GOOGLE_URL,
                  **({"sub": how.subject} if how.subject else {})}  # fmt: skip
        signed = _signed(key, claims, kid)
        return _Request(FORM, _form(grant_type=JWT_GRANT, assertion=signed), (signed,), key)
    if how.type == REFRESH:  # with no scope: a user may have granted less than was asked for
        request = _as_client(how, secret, grant_type=REFRESH, refresh_token=stored)
        return dataclasses.replace(request, sent=(*request.sent, *filter(None, [secret])))
    return _as_client(how, stored, grant_type=CLIENT, scope=how.scope, audience=how.audience)


def _as_client(how: Exchange, secret: str, **fields: str) -> _Request:
    """A form with the client's id and secret where the server wants them. An app on a person's own
    machine may have no secret."""
    if how.client_auth == "body" or not secret:
        return _Request(FORM, _form(**fields, client_id=how.client_id, client_secret=secret), ())
    # each is form-encoded before they are joined (RFC 6749, 2.3.1)
    pair = f"{quote_plus(how.client_id)}:{quote_plus(secret)}"
    basic = base64.b64encode(pair.encode()).decode()
    return _Request(FORM | {"Authorization": f"Basic {basic}"}, _form(**fields),
                    (quote_plus(secret), basic))  # fmt: skip


def _form(**fields: str) -> bytes:
    return urlencode({k: v for k, v in fields.items() if v}).encode()


def _signed(key: rs256.Key, claims: dict[str, Any], kid: str = "") -> str:
    """A JWT (RFC 7519) good for nine minutes. It starts a minute ago, since clocks differ: GitHub's
    docs ask for that, and for no more than ten minutes from now."""
    now = int(time.time())
    head = {"alg": "RS256", "typ": "JWT", **({"kid": kid} if kid else {})}
    parts = (head, {"iat": now - 60, "exp": now + 540, **claims})
    text = ".".join(_base64url(json.dumps(part, separators=(",", ":")).encode()) for part in parts)
    return f"{text}.{_base64url(rs256.sign(key, text.encode()))}"


def _is_from(key: rs256.Key, token: str) -> bool:
    """Whether a token is a JWT that this key signed, now or before."""
    text, _, signature = token.rpartition(".")
    try:
        made = base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4))
    except ValueError:
        return False
    return rs256.signed(key, text.encode(), made)


def _base64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _service_account(stored: str) -> tuple[str, rs256.Key, str]:
    """The three things mi takes from Google's key file."""
    try:
        data = json.loads(stored)
        found = [data[k] for k in ("client_email", "private_key")] + [
            data.get("private_key_id", "")
        ]
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        found = []
    if not (found and all(isinstance(text, str) for text in found)):
        raise rs256.BadKey("it isn't the JSON file of a service account's key, whole")
    return found[0], rs256.load(found[1]), found[2]


def _send(
    ctx: ToolContext, spec: SecretSpec, request: _Request, note: Note | None
) -> net.HttpResult:
    """The exchange's own request: under the checks, limits and record that each hop of `web._send`
    has, and with none of what a task may add to one. It has no cookies, a redirect isn't followed,
    and it isn't among the task's answers. A 401 here says nothing of the site the key is for."""
    from mi_bot import certs, signins
    from mi_bot.locking import Locked
    from mi_bot.tools.base import Cancelled

    policy, seconds, url, ended = ctx.policy, ctx.config.limits.http_seconds, spec.exchange.url, []
    names = [spec.name, *filter(None, [spec.exchange.client_secret])]

    def answered(status: int) -> None:
        ended.append(status)
        use.end(str(status))

    def leaving() -> None:
        ctx.uses.may(
            names, of=ctx.state.get("of")
        )  # connecting can take a while: is it still open?
        if note is None:
            return
        try:
            signins.write(spec.ref, note.now(signins.SENT))
        except OSError as exc:
            raise ExchangeError(f"mi couldn't write its note of {spec.name} ({faults.why(exc)}), so it asked for "
                                "no token") from None  # fmt: skip

    with ctx.state.get("in_flight", contextlib.nullcontext)():
        if unchanged := ctx.state.get("unchanged"):  # it may have waited: is the key still there?
            unchanged("sent again" if ctx.state.get("renewing") else "sent")
        policy.check_secure(url)
        pin, ips = policy.pin(url), policy.resolve(url)
        # the keys go to this server, however often it refuses them
        ctx.uses.caps.take(
            [(ctx.config.secrets[name], "uses") for name in names if name in ctx.config.secrets]
        )
        use = ctx.uses.start("exchange", names, ctx.scrub_all, method="POST", url=url)
        try:
            ctx.require_time()  # cancelled while it waited for its turn, or for the address?
            ctx.state["swapped"] = True
            until = time.monotonic() + seconds
            if not spec.exchange.signed_in:  # its answer may be the one copy of a new refresh token
                until = min(ctx.deadline, until)
            return net.exchange(
                "POST", url, ips, request.headers, request.body, timeout=seconds, deadline=until,
                max_bytes=ctx.config.limits.http_max_bytes, context=ctx.ssl_context, answered=answered, pin=pin,
                leaving=leaving,
            )  # fmt: skip
        except BaseException as exc:
            untrusted = isinstance(exc, net.CertUntrusted)
            if not ended:
                use.end(
                    "not_sent"
                    if untrusted or isinstance(exc, (Cancelled, ExchangeError, Locked))
                    else "no_answer"
                )
            if untrusted:
                raise certs.not_taken(exc, url) from None
            raise


# ----------------------------------------------------------------------------- the answer


def _read(
    how: Exchange, result: net.HttpResult, known: Scrubber, key: rs256.Key | None
) -> tuple[str, float]:
    """The token, and for how many seconds it can be kept. A ValueError says why there is none, in
    mi's own words."""
    data = _object(result)  # none if it was cut off: half an object isn't one
    if data is None:
        raise ValueError("its answer isn't a whole JSON object")
    kind, token = (
        data.get("token_type"),
        data.get("token" if how.type == GITHUB else "access_token"),
    )
    if kind is not None and not (isinstance(kind, str) and kind.lower() == "bearer"):
        raise ValueError("its token isn't a bearer token, and mi can't use another kind")
    if not _is_key(_TOKEN, token):
        raise ValueError("its answer has no token that mi can send")
    # sent on as a token, the key would reach the API after all. So would what it signed for an
    # earlier exchange, by another mi too: that one isn't known here, but its signature is
    if known.spans(token) or (key and any(_is_from(key, part) for part in _JWT.findall(token))):
        raise ValueError("what it gave back as the token has the key in it")
    return token, _lasts(how, data)


def _is_key(shape: re.Pattern[str], text: Any) -> bool:
    """Whether a server's text can be a key. One that could be guessed can also be a word, and mi takes
    a key out of everything: the server could blank out part of what the user is asked, and of the
    record. One that can't be is refused in a request (policy.check_literals), not blanked."""
    return isinstance(text, str) and shape.fullmatch(text) is not None and entropy_bits(text) >= 40


def _object(result: net.HttpResult) -> dict[str, Any] | None:
    try:
        data = json.loads(decoding.of(result))
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def _lasts(how: Exchange, data: dict[str, Any]) -> float:
    """0 where the answer doesn't say it in a way mi can use: then the token isn't kept."""
    try:
        if how.type == GITHUB:
            said = datetime.fromisoformat(data["expires_at"]).timestamp() - time.time()
        else:
            said = float(data["expires_in"])
    except (KeyError, TypeError, ValueError, OverflowError, OSError):
        return 0
    return min(said, LONGEST.get(how.type, MAX_KEPT)) if said > 0 else 0  # NaN isn't either


def _code(result: net.HttpResult) -> str:
    """OAuth's own word for what is wrong, or ""."""
    code = (_object(result) or {}).get("error")
    return code if isinstance(code, str) and code in _CODES else ""


def _status(result: net.HttpResult) -> str:
    return ", ".join(filter(None, (str(result.status), _code(result))))


def _refusal(ctx, how: Exchange, name: str, site: str, result: net.HttpResult) -> ExchangeError:
    status, said = result.status, _status(result)
    if not 400 <= status < 500 or status in (408, 429):  # it says nothing about the key
        more = ", and mi follows no redirect with a key" if 300 <= status < 400 else ""
        return ExchangeError(f"mi couldn't swap {name} for a token: {site} answered {said}{more}")
    said = f"{site} wouldn't swap {name} for a token ({said})."
    if how.signed_in:
        # only this code is about the client: Atlassian says unauthorized_client of a dead token
        why = ("The client_id or the client's secret isn't right any more. If they are"
               if _code(result) == "invalid_client" else
               "The sign-in has ended: it was withdrawn, or too old, or its token was used twice. To go on")  # fmt: skip
        return ExchangeError(f"{said} {why}: {_renew(ctx, name)}", "exchange_refused")
    wrong = {
        404: f"The app_id or the installation_id is wrong. {INSTALLATION}",
        422: "The app isn't installed for one of the repositories, or lacks one of the permissions, that "
        "the config asks for",
    }.get(status if how.type == GITHUB else 0)  # fmt: skip
    if wrong:  # no new key would help
        return ExchangeError(f"{said} {wrong}", "exchange_refused")
    why = {
        (GITHUB, 401): "The key isn't one of this app's, or this machine's clock is wrong",
        (
            GOOGLE,
            400,
        ): "The key was deleted or disabled, a scope isn't one, or this machine's clock is wrong",
    }.get((how.type, status), "The key no longer works, or the settings beside it don't match it")
    return ExchangeError(f"{said} {why}. If it is the key: {_renew(ctx, name)}", "exchange_refused")


def _site(url: str) -> str:
    from mi_bot.agent import _site_of

    return _site_of(url)


def not_signed_in(config, name: str, person: bool) -> ExchangeError:
    from mi_bot.asking import renew_with

    return ExchangeError(f"nobody has signed in for {name} yet: {renew_with(config, name, person=person)}",
                         "login_needed")  # fmt: skip


def _renew(ctx: ToolContext, name: str) -> str:
    from mi_bot.asking import renew_with

    return renew_with(ctx.config, name, person=ctx.uses.by == "you")


def _withhold(ctx: ToolContext, name: str, *texts: str) -> None:
    """From all that leaves mi, and from what the model sees. No address has one for a good reason, so
    a dialog doesn't leave it out of one: changes._address refuses that."""
    for text in texts:
        ctx.scrub_all.add(name, text)
        ctx.scrub_hidden.add(name, text)
    ctx.state.setdefault("site_values", {}).setdefault("exchange", set()).update(texts)


# ------------------------------------------------------------- mi secrets add, and rotate


class UsageError(ValueError):
    """What is wrong with what the user gave, in words for them."""


def from_args(args) -> tuple[dict[str, Any], str]:
    """The [secrets.NAME.exchange] that `mi secrets add` was asked for, and the text to store with
    --from-file. It fills in what follows from them: GitHub's address, and where the text is kept."""
    ways = {GITHUB: ("--github-app", args.github_app), GOOGLE: ("--google-scope", args.google_scope),
            CLIENT: ("--token-url", args.token_url)}  # fmt: skip
    chosen = [kind for kind, (_, given) in ways.items() if given]
    if len(chosen) > 1:
        raise UsageError(f"give one of {', '.join(ways[kind][0] for kind in chosen)}")
    kind = chosen[0] if chosen else ""
    for flag, of in (("installation", GITHUB), ("client_id", CLIENT), ("scope", CLIENT)):
        if getattr(args, flag) and kind != of:
            raise UsageError(f"--{flag.replace('_', '-')} goes with {ways[of][0]}")
    if args.from_file and kind == CLIENT:
        raise UsageError(f"--from-file {_FOR}")
    if not kind:  # with a file, it is a private key for SSH (docs/sdlc/ssh/spec.md S7)
        return {}, _text_for_keychain(args, "") if args.from_file else ""
    if kind == GITHUB:
        if not args.installation:
            raise UsageError(f"--github-app needs --installation. {INSTALLATION}")
        args.url = args.url or [f"{GITHUB_API}/"]
        table = {"app_id": args.github_app, "installation_id": args.installation}
    elif kind == GOOGLE:
        table = {"scopes": args.google_scope}
    else:
        if not args.client_id:
            raise UsageError(
                "--token-url needs --client-id. The secret beside it is the value to store"
            )
        table = {"token_url": args.token_url, "client_id": args.client_id,
                 **({"scope": args.scope} if args.scope else {})}  # fmt: skip
    if not args.url:
        raise UsageError("give --url: the API that takes the token")
    if kind != CLIENT and args.store:
        raise UsageError("a key file can't be typed: give --from-file FILE in place of --store")
    return {"type": kind, **table}, _text_for_keychain(args, kind) if args.from_file else ""


def _text_for_keychain(args, kind: str) -> str:
    from mi_bot.keyring import split_item

    if any((args.op, args.bw, args.kpxc, args.pass_, args.dotenv, args.ref)):
        raise UsageError(
            "--from-file stores the key in the keychain, so it goes with --keychain or alone"
        )
    args.keychain = args.keychain or f"keychain://mi/{args.name}"
    if split_item(args.keychain) is None:
        raise UsageError(
            "--from-file needs keychain://SERVICE/ACCOUNT, such as keychain://mi/github_app"
        )
    return text_of(kind, args.from_file)


_FOR = (
    "is for the key file of --github-app or --google-scope, a private key for SSH or a kubeconfig"
)


def _ssh_key(text: str, file: str) -> str:
    from mi_bot.keyring import MAX_VALUE
    from mi_bot.tools import ssh

    try:
        key = ssh.one_line(text)
    except ssh.BadKey as exc:
        raise UsageError(f"mi can't use the key in {file}: {exc}") from None
    if not key.startswith(
        "-----BEGIN OPENSSH"
    ):  # a GitHub App's looks like this, with its flag forgotten
        raise UsageError(f"--from-file {_FOR}. If {file} is one of those, `ssh-keygen -p -N '' -f {file}` writes it in "
                         "OpenSSH's own form, which mi can tell from the others")  # fmt: skip
    if len(key) > MAX_VALUE:
        raise UsageError(f"the key in {file} is too long for the keychain, as an RSA one of over 2048 bits is. Make "
                         "one for this alone with `ssh-keygen -t ed25519 -N '' -f NEW_FILE`, or keep this one in "
                         "another store")  # fmt: skip
    return key


def _kubeconfig(text: str, file: str) -> str:
    from mi_bot import kube
    from mi_bot.keyring import MAX_LONG

    try:
        text = kube.one_line(text, file)
    except kube.NoKubectl as exc:  # and nothing with the file
        raise UsageError(str(exc)) from None
    except kube.KubeError as exc:
        raise UsageError(f"mi can't use the kubeconfig in {file}: {exc}") from None
    if len(text) > MAX_LONG:
        raise UsageError(f"the kubeconfig in {file} is too long for the keychain ({len(text)} characters, and "
                         f"{MAX_LONG} fit): keep it in another store")  # fmt: skip
    return text


def text_of(kind: str, file: str) -> str:
    """What mi keeps of a key file: the key, on one line, since the macOS keychain gives a value of
    several lines back as hex. Of Google's, also the two names that go with it. No `kind`: an SSH key, or a
    kubeconfig."""
    from mi_bot import kube

    path = Path(file).expanduser()
    try:
        if path.stat().st_size > 64 * 1024:
            raise UsageError(f"{file} is too large for a key")
        text = path.read_text(encoding="utf-8-sig")
        if not kind:
            return _kubeconfig(text, file) if kube.is_kubeconfig(text) else _ssh_key(text, file)
        if kind == GITHUB:
            return rs256.load(text).one_line
        email, key, kid = _service_account(text)
    except (OSError, UnicodeError) as exc:
        raise UsageError(f"{file} can't be read ({faults.why(exc)})") from None
    except rs256.BadKey as exc:
        raise UsageError(f"mi can't use the key in {file}: {exc}") from None
    kept = {"client_email": email, "private_key": key.one_line, "private_key_id": kid}
    return json.dumps(kept, separators=(",", ":"))
