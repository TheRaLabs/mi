"""Egress policy: where a secret may go, and in which part of a request.

The model is assumed hostile. Nothing here trusts its choices. A request is allowed to
carry a secret only when:

* the task is authorized to use that secret (the caller's `secrets` list, or all of them),
* the secret is placed in a slot its config allows (`auth`, `form`, `body`),
* the destination matches one of the secret's `allow_urls` on scheme, host, port, path
  prefix and, if the entry names one, method; over https unless the host is explicitly
  listed as insecure-OK,
* every limited secret (one whose entries name methods) the task used so far allows the
  write, if it is one: what such a secret brought back can carry its power,
* no task secret appears *literally* anywhere it was not injected by mi, in any encoding
  the scrubber knows,
* the host resolves to a public address (unless allowlisted), and the connection is then
  pinned to the addresses that passed, so DNS cannot change between the check and the connect.
"""

from __future__ import annotations

import ipaddress
import queue
import socket
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from urllib.parse import SplitResult, urlsplit

from mi_bot import faults
from mi_bot.config import GRAPHQL_READ, READ_METHODS, Config, SecretSpec, split_entry
from mi_bot.scrub import REDACTED, Scrubber

DEFAULT_PORTS = {"http": 80, "https": 443}
MAX_ADDRESSES = 4  # of a server's name, tried in turn


REDACTED_MARKER = REDACTED.rstrip("]")  # "[REDACTED": the scrubber's marker, handles too


class PolicyError(Exception):
    """A request was refused. `code` is stable and safe to show; the message has no values."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class UrlRule:
    scheme: str
    host: str
    port: int
    path: str
    method: str | None = None  # None: every method

    @classmethod
    def parse(cls, entry: str) -> UrlRule:
        method, prefix = split_entry(entry)
        parts = split_url(prefix)
        host = norm_host(parts.hostname or "")
        return cls(parts.scheme, host, port_of(parts), parts.path or "/", method)

    def allows(self, method: str, url: str) -> bool:
        """Whether a request may go there. GET allows HEAD too, which asks for less, and POST
        allows what mi has read as a GraphQL query, which is sent as one."""
        less = (self.method, method) in (("GET", "HEAD"), ("POST", GRAPHQL_READ))
        return (self.method in (None, method) or less) and self.matches(url)

    def matches(self, url: str) -> bool:
        """The URL alone. Never enough to send a secret: that is `allows`."""
        parts = split_url(url)
        path = parts.path or "/"
        return (
            parts.scheme == self.scheme
            and norm_host(parts.hostname or "") == self.host
            and port_of(parts) == self.port
            # GRAPHQL-READ is for the address itself. Under it could be an API that does what
            # its path says, whatever the body
            and (path == self.path if self.method == GRAPHQL_READ else path_within(path, self.path))
        )


def _sent_as(method: str) -> str:
    return "POST" if method == GRAPHQL_READ else method


def norm_host(host: str) -> str:
    host = host.strip().rstrip(".").lower()
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def port_of(parts: SplitResult) -> int:
    try:
        port = parts.port
    except ValueError:
        raise PolicyError("bad_url", "URL has an invalid port") from None
    return port or DEFAULT_PORTS.get(parts.scheme, 0)


def _split(url: str) -> SplitResult:
    try:
        return urlsplit(url)
    except ValueError:  # http://[x/
        raise PolicyError("bad_url", "the URL can't be read: its host isn't one") from None


def split_url(url: str) -> SplitResult:
    if not isinstance(url, str) or any(c <= " " or c == "\x7f" for c in url):
        raise PolicyError("bad_url", "URL contains whitespace or control characters")
    parts = _split(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise PolicyError("bad_url", "only absolute http(s) URLs are allowed")
    if parts.username is not None or parts.password is not None:
        raise PolicyError("bad_url", "URLs must not contain credentials")
    return parts


def origin(url: str) -> tuple[str, str, int]:
    parts = _split(url)
    return parts.scheme, norm_host(parts.hostname or ""), port_of(parts)


def server_of(url: str) -> str:
    """`host:port` as [tools.certs] names it, one spelling for each server."""
    parts = split_url(url)
    host, port = norm_host(parts.hostname or ""), port_of(parts)
    try:
        host = str(ipaddress.ip_address(host))  # an IPv6 address has many spellings
    except ValueError:
        pass
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def path_within(path: str, prefix: str) -> bool:
    """Prefix match that cannot be escaped with dot segments or encoded separators."""
    if prefix in ("", "/"):
        return True
    lowered = path.lower()
    if any(marker in lowered for marker in ("%2e", "%2f", "%5c", "\\")):
        return False
    # ";" path parameters: Tomcat/Spring normalise "..;" to ".."
    if {".", ".."} & {segment.split(";", 1)[0] for segment in path.split("/")}:
        return False
    if prefix.endswith("/"):
        return path.startswith(prefix)
    return path == prefix or path.startswith(prefix + "/")


def ip_blocked(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return not addr.is_global


# the endings of names that only a home or an office network has, or this machine
_LOCAL = (".lan", ".local", ".localhost", ".home.arpa", ".internal", ".home")


def looks_local(host: str) -> bool:
    """Whether a host is on the user's own network or machine, from its name alone."""
    try:
        return ip_blocked(host)
    except ValueError:  # a name
        return "." not in host or host.endswith(_LOCAL)


Resolver = Callable[[str, int], list[str]]


LOOK = 0.25  # seconds between two looks at whether an address is still wanted
LOOKUP = 20  # seconds for one, where nothing says how long ([limits] http_seconds)


def _ask_the_system(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [info[4][0] for info in infos]


def _mi() -> str:
    from mi_bot.launch import mi_shell

    return mi_shell()


def look_up(
    resolver: Resolver,
    host: str,
    port: int,
    seconds: float,
    still_wanted: Callable[[], None] = lambda: None,
) -> list[str]:
    """`resolver`'s answer, or TimeoutError. With no DNS server that answers, the system takes as long as it likes
    and can't be stopped. So it is asked in a thread of its own, which nobody waits for after that.
    `still_wanted` is called meanwhile, and raises when the caller is gone."""
    if resolver is system_resolver:  # which has a limit of its own
        resolver = _ask_the_system
    answers: queue.SimpleQueue = queue.SimpleQueue()

    def ask() -> None:
        try:
            answers.put((resolver(host, port), None))
        except BaseException as exc:  # noqa: BLE001 - it is the caller's, who raises it
            answers.put(([], exc))

    threading.Thread(target=ask, daemon=True).start()
    until = time.monotonic() + seconds
    while True:
        try:
            found, failed = answers.get(timeout=max(0, min(LOOK, until - time.monotonic())))
        except queue.Empty:
            still_wanted()
            if time.monotonic() >= until:
                raise TimeoutError("no DNS server answered") from None
            continue
        if failed is not None:
            raise failed
        return found


def system_resolver(host: str, port: int) -> list[str]:
    return look_up(_ask_the_system, host, port, LOOKUP)


def _not_found(exc: OSError, config: Config) -> str:
    late = isinstance(exc, TimeoutError)
    said = f"no DNS server answered within {config.limits.http_seconds} s, so " if late else ""
    return f"{said}the host could not be resolved{faults.no_proxy()}"


class EgressPolicy:
    def __init__(
        self,
        config: Config,
        scrubber: Scrubber,
        authorized: Iterable[str],
        resolver: Resolver | None = None,
        specs: dict[str, SecretSpec] | None = None,
    ):
        self.config = config
        self.scrubber = scrubber  # holds the values of every secret fetched in this task
        self.authorized = set(authorized)
        # the task's secrets: configured ones and each [envfiles] key (NAME.KEY)
        self.specs: dict[str, SecretSpec] = dict(config.secrets if specs is None else specs)
        # raises once nobody waits for the request any more (ToolContext)
        self.still_wanted: Callable[[], None] = lambda: None
        asks, seconds = resolver or _ask_the_system, config.limits.http_seconds
        self.resolver: Resolver = lambda host, port: look_up(
            asks, host, port, seconds, lambda: self.still_wanted()
        )
        self.limited: dict[str, SecretSpec] = {}  # the limited secrets this task has used
        # every configured key it has used: what one brings back can carry its power, so
        # the record of uses and the question before a change go by these (direct-calls)
        self.in_play: set[str] = set()

    # -- secrets ---------------------------------------------------------------------

    def register_issued(self, spec: SecretSpec) -> None:
        """A credential issued by a response (session token, cookie) becomes a task secret."""
        self.specs[spec.name] = spec
        self.authorized.add(spec.name)

    def spec(self, name: str) -> SecretSpec:
        if name not in self.specs or name not in self.authorized:
            raise PolicyError("unknown_secret", f"secret {name!r} is not available to this task")
        return self.specs[name]

    def check_slot(self, name: str, slot: str, method: str, url: str) -> SecretSpec:
        spec = self.spec(name)
        if slot not in spec.inject:
            raise PolicyError(
                "slot_not_permitted", f"secret {name!r} may not be placed in the {slot} slot"
            )
        self.check_secure(url)
        if not any(UrlRule.parse(entry).allows(method, url) for entry in spec.allow_urls):
            if any(UrlRule.parse(entry).matches(url) for entry in spec.allow_urls):
                raise PolicyError(
                    "method_not_allowed",
                    f"secret {name!r} may not be sent with {_sent_as(method)} to this URL "
                    f"(allowed: {', '.join(spec.allow_urls)})",
                )
            graphql = any(split_entry(entry)[0] == GRAPHQL_READ for entry in spec.allow_urls)
            raise PolicyError(
                "url_not_allowed",
                f"secret {name!r} may not be sent to this URL (allowed: {', '.join(spec.allow_urls) or 'none'}"
                f"{'; GRAPHQL-READ is for that exact address' if graphql else ''}); "
                "public URLs need no auth. Only the user can allow another address, in allow_urls in mi's config",
            )
        if name.startswith("issued_"):
            self._check_issued(method, url)
        return spec

    def _check_issued(self, method: str, url: str) -> None:
        """A credential an answer brought. The request that brought it may have carried a limited
        secret's session and no secret, or another secret beside it, so on a site a limited one
        has entries for, it goes only where that one may (direct-calls M2)."""
        parts = split_url(url)
        site = (parts.scheme, norm_host(parts.hostname or ""), port_of(parts))
        for name, spec in self.limited.items():
            rules = [UrlRule.parse(entry) for entry in spec.allow_urls]
            here = [r for r in rules if (r.scheme, r.host, r.port) == site]
            if here and not any(rule.allows(method, url) for rule in here):
                raise PolicyError(
                    "task_limited",
                    f"this task used {name!r}, and what it brought back may only go where that "
                    f"secret may (allowed: {', '.join(spec.allow_urls)})",
                )

    def graphql_keys(self, names: Iterable[str], url: str) -> list[str]:
        """Those of the task's secrets `names` with a GRAPHQL-READ entry for this URL."""
        return sorted(
            name
            for name in self.authorized.intersection(names, self.specs)
            if any(
                split_entry(entry)[0] == GRAPHQL_READ and UrlRule.parse(entry).matches(url)
                for entry in self.specs[name].allow_urls
            )
        )

    def reads(self, name: str, method: str, url: str) -> bool:
        """Whether a request changes nothing, as far as this secret's settings go: a GET or
        HEAD, or a GraphQL query where an entry of its own says so (next-asks G3)."""
        graphql = method == GRAPHQL_READ and bool(self.graphql_keys([name], url))
        return graphql or method in READ_METHODS

    def use(self, names: Iterable[str]) -> None:
        """The task is about to send a request with these secrets: from here on it has the
        limits of each limited one."""
        names = list(names)
        self.in_play.update(n for n in names if not n.startswith("issued_"))
        self.limited.update((n, self.specs[n]) for n in names if self.specs[n].limited)

    def check_limits(self, method: str, url: str) -> None:
        """Whether the task may still make this request, with or without a secret. What a
        limited secret brought back can carry its power (a session cookie, an issued token),
        and mi can't recognise all of it, so the task is limited, not each value."""
        if method in READ_METHODS:
            return
        for name, spec in self.limited.items():
            if not any(UrlRule.parse(entry).allows(method, url) for entry in spec.allow_urls):
                raise PolicyError(
                    "task_limited",
                    f"this task used {name!r}, which limits what the task may change (allowed: "
                    f"{', '.join(spec.allow_urls)}). This {_sent_as(method)} needs a task of its own that "
                    f"doesn't use {name!r}: finish and say so",
                )

    def permits(self, name: str, slot: str, method: str, url: str) -> bool:
        """`check_slot` as a question. mi's own fill (tools/attach.py) asks it before
        adding a secret the model left out, so the fill can't send what the model can't."""
        try:
            self.check_slot(name, slot, method, url)
        except PolicyError:
            return False
        return True

    def check_secure(self, url: str) -> None:
        parts = split_url(url)
        if parts.scheme != "https" and norm_host(parts.hostname or "") not in {
            norm_host(h) for h in self.config.tools.insecure_http_hosts
        }:
            raise PolicyError("insecure_scheme", "secrets are only sent over https")

    def check_literals(
        self, parts: Iterable[tuple[str, str]], method: str, url: str | None
    ) -> list[tuple[str, str]]:
        """Block any task secret the model typed literally instead of using a slot.

        `parts` are (text, where) pairs; `where` is the slot the text would travel in:
        "auth", "form" or "body", or "url", "header" or "args", which are never slots. A
        literal is tolerated only for a secret the model may see, only in a slot that
        secret's `inject` allows, and only toward one of its allowed URLs, with a method allowed
        there: the same rule
        as a placeholder, so typing a value can't do more than naming it.

        Returns the (name, slot) literals it tolerated: the request must carry them like
        placeholders, so every redirect hop re-checks them against its new URL.
        """
        tolerated: list[tuple[str, str]] = []
        for text, where in parts:
            if REDACTED_MARKER in text:
                # Copied from a scrubbed observation. Sent on, an echo of it reads exactly
                # like a redacted secret, and the caller cannot tell nothing leaked.
                raise PolicyError(
                    "redacted_marker",
                    "[REDACTED] marks a value mi withheld from you; it is not the value. "
                    "To use a secret, put {{secret:NAME}} in a slot its policy allows; "
                    "otherwise leave it out.",
                )
            for name in sorted(self.scrubber.find(text)):
                spec = self.specs.get(name)
                if name not in self.config.secrets:
                    if name in self.scrubber.low_entropy:
                        continue  # no oracle for guessable values, issued ones included
                    # mi-registered values (issued handles, cookies): never shown to the model,
                    # so a match is a coincidence or a copy of model-visible data; say so, but
                    # it is not worth ending the task over.
                    raise PolicyError(
                        "literal_issued",
                        f"a credential value appeared in model-written content; use auth: {name!r}",
                    )
                visible = spec is not None and self.config.model_visible(spec)
                if not visible and name in self.scrubber.low_entropy:
                    # The model never saw it; a match is a guess. Answering would turn this
                    # check into an oracle that enumerates PINs and the like, so stay silent.
                    continue
                if (
                    visible
                    and where in spec.inject
                    and url is not None
                    and any(UrlRule.parse(p).allows(method, url) for p in spec.allow_urls)
                ):
                    tolerated.append((name, where))
                    continue
                raise PolicyError(
                    "literal_secret",
                    f"a secret value appeared in model-written content; use a slot for {name!r}",
                )
        return tolerated

    # -- network ---------------------------------------------------------------------

    def pin(self, url: str) -> str | None:
        """The one certificate the server of this URL may show, or None for the usual check."""
        pin = self.config.tools.certs.get(server_of(url))
        if pin and split_url(url).scheme != "https":
            raise PolicyError(
                "insecure_scheme",
                "a certificate is pinned for this server ([tools.certs]), and plain http shows none: "
                "use https",
            )
        return pin

    def resolve(self, url: str) -> list[str]:
        """Resolve the host once and return the IPs to pin the connection to, each of them checked. A name can
        have several, such as `localhost` with ::1 and 127.0.0.1, and a server may listen on one only."""
        parts = split_url(url)
        host = norm_host(parts.hostname or "")
        allowed_private = {norm_host(h) for h in self.config.tools.allow_private_hosts}
        try:
            ips = self.resolver(host, port_of(parts))
        except OSError as exc:
            raise PolicyError("dns_failed", _not_found(exc, self.config)) from None
        permitted = [
            ip
            for ip in dict.fromkeys(ips)
            if not ip_blocked(ip) or host in allowed_private or ip in allowed_private
        ]
        if permitted:
            return permitted[:MAX_ADDRESSES]
        raise PolicyError(
            "private_address",
            "the host resolves to a private or local address, and "
            + ("the user hasn't let this client reach it" if self.config.client
               else "isn't in [tools] allow_private_hosts. Only the user can allow a server of their own, "
                    + (f"with `{_mi()} certs add https://HOST:PORT` in a terminal" if parts.scheme == "https"
                       else "there")),
        )  # fmt: skip
