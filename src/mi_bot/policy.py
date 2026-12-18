"""Egress policy: where a secret may go, and in which part of a request.

The model is assumed hostile. Nothing here trusts its choices. A request is allowed to
carry a secret only when:

* the task is authorized to use that secret (the caller's `secrets` list, or all of them),
* the secret is placed in a slot its config allows (`auth`, `form`, `body`),
* the destination URL matches one of the secret's `allow_urls` on scheme, host, port and
  path prefix, over https unless the host is explicitly listed as insecure-OK,
* no task secret appears *literally* anywhere it was not injected by mi, in any encoding
  the scrubber knows,
* the host resolves to a public address (unless allowlisted), and the connection is then
  pinned to that address, so DNS cannot change between the check and the connect.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from urllib.parse import SplitResult, urlsplit

from mi_bot.config import Config, SecretSpec
from mi_bot.scrub import REDACTED, Scrubber

DEFAULT_PORTS = {"http": 80, "https": 443}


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

    @classmethod
    def parse(cls, prefix: str) -> UrlRule:
        parts = split_url(prefix)
        return cls(parts.scheme, norm_host(parts.hostname or ""), port_of(parts), parts.path or "/")

    def matches(self, url: str) -> bool:
        parts = split_url(url)
        return (
            parts.scheme == self.scheme
            and norm_host(parts.hostname or "") == self.host
            and port_of(parts) == self.port
            and path_within(parts.path or "/", self.path)
        )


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


def split_url(url: str) -> SplitResult:
    if not isinstance(url, str) or any(c in url for c in "\r\n\t\0 "):
        raise PolicyError("bad_url", "URL contains whitespace or control characters")
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise PolicyError("bad_url", "only absolute http(s) URLs are allowed")
    if parts.username is not None or parts.password is not None:
        raise PolicyError("bad_url", "URLs must not contain credentials")
    return parts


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


Resolver = Callable[[str, int], list[str]]


def system_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [info[4][0] for info in infos]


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
        self.resolver = resolver or system_resolver

    # -- secrets ---------------------------------------------------------------------

    def register_issued(self, spec: SecretSpec) -> None:
        """A credential issued by a response (session token, cookie) becomes a task secret."""
        self.specs[spec.name] = spec
        self.authorized.add(spec.name)

    def spec(self, name: str) -> SecretSpec:
        if name not in self.specs or name not in self.authorized:
            raise PolicyError("unknown_secret", f"secret {name!r} is not available to this task")
        return self.specs[name]

    def check_slot(self, name: str, slot: str, url: str) -> SecretSpec:
        spec = self.spec(name)
        if slot not in spec.inject:
            raise PolicyError(
                "slot_not_permitted", f"secret {name!r} may not be placed in the {slot} slot"
            )
        self.check_secure(url)
        if not any(UrlRule.parse(prefix).matches(url) for prefix in spec.allow_urls):
            raise PolicyError(
                "url_not_allowed",
                f"secret {name!r} may not be sent to this URL (allowed: {', '.join(spec.allow_urls) or 'none'}); "
                "public URLs need no auth",
            )
        return spec

    def permits(self, name: str, slot: str, url: str) -> bool:
        """`check_slot` as a question. mi's own fill (tools/attach.py) asks it before
        adding a secret the model left out, so the fill can't send what the model can't."""
        try:
            self.check_slot(name, slot, url)
        except (PolicyError, ValueError):  # ValueError: a URL urlsplit can't read ("https://[x/")
            return False
        return True

    def check_secure(self, url: str) -> None:
        parts = split_url(url)
        if parts.scheme != "https" and norm_host(parts.hostname or "") not in {
            norm_host(h) for h in self.config.tools.insecure_http_hosts
        }:
            raise PolicyError("insecure_scheme", "secrets are only sent over https")

    def check_literals(
        self, parts: Iterable[tuple[str, str]], url: str | None
    ) -> list[tuple[str, str]]:
        """Block any task secret the model typed literally instead of using a slot.

        `parts` are (text, where) pairs; `where` is the slot the text would travel in:
        "auth", "form" or "body", or "url", "header" or "args", which are never slots. A
        literal is tolerated only for a secret the model may see, only in a slot that
        secret's `inject` allows, and only toward one of its allowed URLs: the same rule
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
                    and any(UrlRule.parse(p).matches(url) for p in spec.allow_urls)
                ):
                    tolerated.append((name, where))
                    continue
                raise PolicyError(
                    "literal_secret",
                    f"a secret value appeared in model-written content; use a slot for {name!r}",
                )
        return tolerated

    # -- network ---------------------------------------------------------------------

    def resolve(self, url: str) -> str:
        """Resolve the host once and return the IP to pin the connection to."""
        parts = split_url(url)
        host = norm_host(parts.hostname or "")
        allowed_private = {norm_host(h) for h in self.config.tools.allow_private_hosts}
        try:
            ips = self.resolver(host, port_of(parts))
        except OSError:
            raise PolicyError("dns_failed", "the host could not be resolved") from None
        for ip in ips:
            if not ip_blocked(ip) or host in allowed_private or ip in allowed_private:
                return ip
        raise PolicyError("private_address", "the host resolves to a private or local address")
