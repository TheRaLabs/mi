"""Swap a key for a short-lived token (docs/sdlc/next-asks/spec.md X): what a GitHub App, a Google
service account and OAuth's client credentials need before their API takes a request.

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
import hmac
import json
import re
import secrets
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from http.client import HTTPException
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import quote_plus, urlencode

from mi_bot import net, rs256
from mi_bot.scrub import Scrubber
from mi_bot.secrets.base import SecretError

if TYPE_CHECKING:  # config imports this module
    from mi_bot.config import SecretSpec
    from mi_bot.tools.base import ToolContext

CLIENT, GITHUB, GOOGLE = "client_credentials", "github_app", "google_service_account"
# type -> the settings it needs, and those it may have. config.py refuses any other
SETTINGS = {
    CLIENT: (("token_url", "client_id"), ("scope", "audience", "client_auth")),
    GITHUB: (("app_id", "installation_id"), ("repositories", "permissions", "api_url")),
    GOOGLE: (("scopes",), ("subject",)),
}
GITHUB_API = "https://api.github.com"
GOOGLE_URL = "https://oauth2.googleapis.com/token"  # never the token_uri of the key file (X4)
INSTALLATION = ("The installation's ID is the number at the end of the address you get to with Configure, "
                "under Settings, Applications (for an organization, under GitHub Apps)")  # fmt: skip
JWT_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"

MARGIN = 60  # a token isn't used in the last seconds of its life: a request takes a while
LONGEST = {GITHUB: 3600}  # as its docs say. Its answer has a time of day, and clocks differ
MAX_KEPT = 24 * 3600  # however long a server says that a token lasts
# As a header or a URL can carry it (RFC 6750, 2.1, but wider). Under 8 characters, it could be a
# word, and mi takes a token out of everything
_TOKEN = re.compile(r"[\x21-\x7e]{8,16384}")
_JWT = re.compile(r"(?=(?<![\w-])([\w-]+\.[\w-]+\.[\w-]+))", re.ASCII)  # each, where they overlap
# RFC 6749, 5.2. Nothing else of a refusal is repeated: a description can quote the key
_CODES = ("invalid_request", "invalid_client", "invalid_grant", "unauthorized_client",
          "unsupported_grant_type", "invalid_scope")  # fmt: skip


class ExchangeError(SecretError):
    """No token. "exchange_refused": the server said no, so only the user can do something about it."""

    def __init__(self, message: str, code: str = "exchange_failed"):
        super().__init__(message)
        self.code, self.needs_user = code, code != "exchange_failed"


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
        return self.type != CLIENT

    @property
    def said(self) -> str:
        """For list_secrets."""
        lasts = "an hour" if self.key_file else "as long as the server says"
        return f"mi swaps this key for a token that lasts {lasts}, and sends the token"


# ----------------------------------------------------------------------- the tokens mi has


@dataclass(frozen=True, repr=False)
class Token:
    value: str
    sent: tuple[str, ...]  # what of the key went to get it, which may work for minutes still
    mark: bytes  # of the entry and the stored value it was got with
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
        # what went to get a token lately, and until when it may work: a JWT is good for nine minutes
        self._sent: list[tuple[float, str]] = []
        self.age = 0  # goes up each time that tokens are dropped

    def get(self, ctx: ToolContext, spec: SecretSpec, stored: str, age: int) -> tuple[Token, bool]:
        """A token for the key, and whether it is one from before. `age`: ours, from before `stored`
        was read. If tokens were dropped since, that value may be the old one, so the token serves
        this task and isn't kept (X9)."""
        mark = hmac.digest(self._secret, repr((spec, stored)).encode(), "sha256")
        with self._turn(ctx, spec.name):  # others wait for the same token, and don't each get one
            token, now = self._kept.get(spec.name), time.time()
            usable = token and token.mark == mark and token.since <= now < token.until
            if usable and not ctx.state.get("fresh_token"):
                _withhold(ctx, spec.name, token.value, *token.sent)
                return token, True
            token = _swap(ctx, spec, stored, mark, self._lately)
            with self._lock:
                if age == self.age and token.until > token.since:
                    self._kept[spec.name] = token
            return token, False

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

    def _lately(self, texts: tuple[str, ...]) -> tuple[str, ...]:
        """These, which are about to be sent, and all others that may still work."""
        with self._lock:
            now = time.time()
            self._sent = [(until, text) for until, text in self._sent if until > now]
            self._sent += [(now + 600, text) for text in texts]
            return tuple(text for _, text in self._sent)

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


# ---------------------------------------------------------------------------- the request


@dataclass(frozen=True, repr=False)
class _Request:
    headers: dict[str, str]
    body: bytes | None
    sent: tuple[str, ...]  # each text in it that works as the key does, but for the key itself
    key: rs256.Key | None = None  # the one that signed it


def _swap(ctx: ToolContext, spec: SecretSpec, stored: str, mark: bytes, lately) -> Token:
    """One exchange, or an ExchangeError that says why there is no token. `lately`: Tokens'."""
    from mi_bot.policy import PolicyError

    how, name, site = spec.exchange, spec.name, _site(spec.exchange.url)
    failed = f"mi couldn't swap {name} for a token at {site}"
    try:
        request = _request(how, stored)
    except rs256.BadKey as exc:
        raise ExchangeError(f"mi can't use the key stored for {name}: {exc}. {_renew(ctx, name)}",
                            "exchange_bad_key") from None  # fmt: skip
    working = lately(request.sent)
    _withhold(ctx, name, *working)
    started = time.time()
    try:
        result = _send(ctx, name, how.url, request)
    except PolicyError as exc:  # its host isn't found, or is a private one
        code = "exchange_failed" if exc.code == "dns_failed" else exc.code
        raise ExchangeError(f"{failed}: {exc}", code) from None
    except TimeoutError:
        raise ExchangeError(f"{failed}: it didn't answer in time") from None
    except (OSError, HTTPException) as exc:  # its text may quote what was sent
        raise ExchangeError(f"{failed}: the connection failed ({type(exc).__name__})") from None
    if result.status not in (200, 201):
        raise _refusal(ctx, how, name, site, result)
    known = Scrubber("off")
    for text in (stored, *working):
        known.add(name, text)
    try:
        value, lasts = _read(how, result, known, request.key)
    except ValueError as exc:
        raise ExchangeError(f"{failed}: {exc}") from None
    _withhold(ctx, name, value)
    return Token(value, request.sent, mark, started, started + max(0, lasts - MARGIN))


def _request(how: Exchange, stored: str) -> _Request:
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
    headers = {"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"}
    if how.type == GOOGLE:
        email, key, kid = _service_account(stored)
        claims = {"iss": email, "scope": " ".join(how.scopes), "aud": GOOGLE_URL,
                  **({"sub": how.subject} if how.subject else {})}  # fmt: skip
        signed = _signed(key, claims, kid)
        return _Request(headers, _form(grant_type=JWT_GRANT, assertion=signed), (signed,), key)
    fields = {"grant_type": CLIENT, "scope": how.scope, "audience": how.audience}
    if how.client_auth == "body":
        body = _form(**fields, client_id=how.client_id, client_secret=stored)
        return _Request(headers, body, ())
    # each is form-encoded before they are joined (RFC 6749, 2.3.1)
    pair = f"{quote_plus(how.client_id)}:{quote_plus(stored)}"
    basic = base64.b64encode(pair.encode()).decode()
    return _Request(headers | {"Authorization": f"Basic {basic}"}, _form(**fields),
                    (quote_plus(stored), basic))  # fmt: skip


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


def _send(ctx: ToolContext, name: str, url: str, request: _Request) -> net.HttpResult:
    """The exchange's own request: under the checks, limits and record that each hop of `web._send`
    has, and with none of what a task may add to one. It has no cookies, a redirect isn't followed,
    and it isn't among the task's answers. A 401 here says nothing of the site the key is for."""
    from mi_bot import certs
    from mi_bot.tools.base import Cancelled

    policy, limits, ended = ctx.policy, ctx.config.limits, []

    def answered(status: int) -> None:
        ended.append(status)
        use.end(str(status))

    with ctx.state.get("in_flight", contextlib.nullcontext)():
        policy.check_secure(url)
        pin, ip = policy.pin(url), policy.resolve(url)
        use = ctx.uses.start("exchange", [name], ctx.scrub_all, method="POST", url=url)
        try:
            ctx.require_time()  # cancelled while it waited for its turn, or for the address?
            ctx.state["swapped"] = True
            return net.exchange(
                "POST", url, ip, request.headers, request.body, timeout=limits.http_seconds,
                max_bytes=limits.http_max_bytes, context=ctx.ssl_context, answered=answered, pin=pin,
                deadline=min(ctx.deadline, time.monotonic() + limits.http_seconds),
            )  # fmt: skip
        except BaseException as exc:
            untrusted = isinstance(exc, net.CertUntrusted)
            if not ended:
                use.end("not_sent" if untrusted or isinstance(exc, Cancelled) else "no_answer")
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
    if not (isinstance(token, str) and _TOKEN.fullmatch(token)):
        raise ValueError("its answer has no token that mi can send")
    # sent on as a token, the key would reach the API after all. So would what it signed for an
    # earlier exchange, by another mi too: that one isn't known here, but its signature is
    if known.spans(token) or (key and any(_is_from(key, part) for part in _JWT.findall(token))):
        raise ValueError("what it gave back as the token has the key in it")
    return token, _lasts(how, data)


def _object(result: net.HttpResult) -> dict[str, Any] | None:
    try:
        data = json.loads(result.body.decode("utf-8"))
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


def _refusal(ctx, how: Exchange, name: str, site: str, result: net.HttpResult) -> ExchangeError:
    status, code = result.status, (_object(result) or {}).get("error")
    said = f"{status}, {code}" if isinstance(code, str) and code in _CODES else f"{status}"
    if not 400 <= status < 500 or status in (408, 429):  # it says nothing about the key
        more = ", and mi follows no redirect with a key" if 300 <= status < 400 else ""
        return ExchangeError(f"mi couldn't swap {name} for a token: {site} answered {said}{more}")
    said = f"{site} wouldn't swap {name} for a token ({said})."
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


def _renew(ctx: ToolContext, name: str) -> str:
    from mi_bot.asking import renew_with

    return renew_with(ctx.config, name, person=ctx.uses.by == "you")


def _withhold(ctx: ToolContext, name: str, *texts: str) -> None:
    """From all that leaves mi, and from what the model sees."""
    for text in texts:
        ctx.scrub_all.add(name, text)
        ctx.scrub_hidden.add(name, text)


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
    if args.from_file and kind not in (GITHUB, GOOGLE):
        raise UsageError("--from-file is for the key file of --github-app or --google-scope")
    if not kind:
        return {}, ""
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


def text_of(kind: str, file: str) -> str:
    """What mi keeps of a key file: the key, on one line, since the macOS keychain gives a value of
    several lines back as hex. Of Google's, also the two names that go with it."""
    path = Path(file).expanduser()
    try:
        if path.stat().st_size > 64 * 1024:
            raise UsageError(f"{file} is too large for a key")
        text = path.read_text(encoding="utf-8-sig")
        if kind == GITHUB:
            return rs256.load(text).one_line
        email, key, kid = _service_account(text)
    except (OSError, UnicodeError) as exc:
        raise UsageError(f"{file} can't be read ({type(exc).__name__})") from None
    except rs256.BadKey as exc:
        raise UsageError(f"mi can't use the key in {file}: {exc}") from None
    kept = {"client_email": email, "private_key": key.one_line, "private_key_id": kid}
    return json.dumps(kept, separators=(",", ":"))
