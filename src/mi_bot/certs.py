"""A server with a certificate of its own (docs/sdlc/next-asks/spec.md T): a Proxmox, a NAS, a
router. No public authority vouches for it, so the user does, once: `mi certs add` shows them
the certificate, and the config then pins it. net.py holds the check itself.

What a certificate says of itself is written by whoever made it. Here it is only shown to the
user, and nothing is decided by it.
"""

from __future__ import annotations

import dataclasses
import ipaddress
import os
import re
import shlex
import socket
import tomllib
from collections.abc import Callable, Iterable, Iterator
from datetime import UTC, date, datetime
from typing import Any

from mi_bot import net
from mi_bot.config import Config, ToolsConfig, entry_urls
from mi_bot.der import elements as _elements
from mi_bot.keyring import toml
from mi_bot.policy import (
    EgressPolicy,
    PolicyError,
    ip_blocked,
    look_up,
    norm_host,
    port_of,
    server_of,
    split_url,
    system_resolver,
)
from mi_bot.scrub import Scrubber
from mi_bot.secrets.base import SecretError


class CertError(SecretError):
    """mi didn't take a server's certificate. Only the user can say whose it is, so a task
    ends here: a model that went on would only look for a way around it."""

    needs_user = True

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def not_taken(exc: net.CertUntrusted, url: str) -> CertError:
    """What a result says of it: that this server got nothing, which says nothing of an
    earlier one. The host may be an agent's or a page's word, and the command is one to paste
    into a shell, so it is quoted."""
    from mi_bot.launch import mi_shell

    server = server_of(url)
    add = f"`{mi_shell()} certs add {shlex.quote('https://' + server)}`, in a terminal"
    if isinstance(exc, net.CertChanged):
        return CertError(
            "cert_changed",
            f"{server} showed another certificate than the one pinned for it, so no part of a "
            "request was sent to that server. Either its certificate was renewed, or something is "
            f"in between. Compare the new one on the server itself, then pin it with {add}",
        )
    return CertError(
        "cert_untrusted",
        f"mi can't verify the certificate of {server} ({str(exc.args[0]).rstrip('.')}), so no part "
        "of a request was sent to that server. If it has a certificate of its own, compare that on "
        f"the server itself, then pin it with {add}. If it is a public site, something may be in "
        f"between. {inspected()}",
    )


def inspected() -> str:
    """For a company's network that opens TLS to look into it: then no site shows its own certificate. To pin
    each of them would be the wrong way, and the user can do it once for all (docs/configuration.md)."""
    if file := os.environ.get("SSL_CERT_FILE"):
        there = "and it isn't among those" if os.path.isfile(file) else "but that file isn't there"
        return f"mi trusts the certificates in the file that SSL_CERT_FILE names, {there}"
    return (
        "A company's network that inspects TLS is: then the user need not pin each site, and can start mi with "
        "SSL_CERT_FILE set to a file that has the company's own certificate"
    )


def ask(
    config: Config, url: str, *, postgres: bool = False, mail: bool = False
) -> tuple[bytes, str, str]:
    """The certificate a server shows now, the address it was asked at, and its host if that
    isn't one mi may reach yet. The host is looked up once, as for a request, and the address
    is the one a request would go to; it gets none here. `postgres`: a database's server, `mail`: a mailbox's."""
    parts = split_url(url)
    host, port, private = norm_host(parts.hostname or ""), port_of(parts), ""
    found = look_up(system_resolver, host, port, config.limits.http_seconds)
    if postgres or mail:
        from mi_bot.postgres import ask_for_tls

        before = ask_for_tls if postgres else lambda raw: None
        return *_users_own(host, port, found, config.limits.http_seconds, before), ""

    def address(tools: ToolsConfig) -> str:
        now = dataclasses.replace(config, tools=tools)
        return EgressPolicy(now, Scrubber("off"), (), lambda *_: found).resolve(url)

    try:
        ip = address(config.tools)
    except PolicyError:  # a private address
        hosts = (*config.tools.allow_private_hosts, host)
        ip, private = address(dataclasses.replace(config.tools, allow_private_hosts=hosts)), host
    return net.shown_certificate(host, port, ip, config.limits.http_seconds), ip, private


def _users_own(
    host: str, port: int, found: list[str], seconds: float, before: Callable[[socket.socket], None]
) -> tuple[bytes, str]:
    """The certificate of a database's or a mailbox's server, and its address. As when mi reads it: each
    address is tried, and a private one needs no leave (querying._connect). `before`: how TLS starts."""
    failed: OSError = ConnectionRefusedError()
    for ip in dict.fromkeys(found):
        try:
            return net.shown_certificate(host, port, ip, seconds, before), ip
        except OSError as exc:
            failed = exc
    raise failed


# ------------------------------------------------------------------ reading a certificate


def described(der: bytes) -> tuple[list[str], date | None]:
    """The names a certificate gives itself, and its last day; ([], None) for one mi can't read."""
    try:
        ((_, whole),) = _elements(der)
        parts = [p for p in _elements(_elements(whole)[0][1]) if p[0] != 0xA0]  # the version
        # serial number, algorithm, issuer, validity, subject, key, and then the extensions
        (_, _, _, (_, validity), (_, subject), _), rest = parts[:6], parts[6:]
        names = [*_subject(subject), *(n for tag, e in rest if tag == 0xA3 for n in _san(e))]
        kind, text = _elements(validity)[1]
        until = text.decode("ascii")
        if kind == 0x17:  # UTCTime has two digits for the year (RFC 5280, 4.1.2.5.1)
            until = ("19" if until[:2] >= "50" else "20") + until
        return list(dict.fromkeys(names)), datetime.strptime(until[:8], "%Y%m%d").date()
    except (ValueError, IndexError):
        return [], None


def signed_with(der: bytes) -> str:
    """The hash that stands for a certificate in a channel binding (RFC 5929, 4.1): the one of its
    signature, or SHA-256 in place of a broken one. "" for a signature mi doesn't know."""
    try:
        ((_, whole),) = _elements(der)
        _, (_, algorithm), _ = _elements(whole)
        return _HASHES.get(_elements(algorithm)[0][1], "")
    except (ValueError, IndexError):
        return ""


_RSA, _ECDSA = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01", b"\x2a\x86\x48\xce\x3d\x04"
_HASHES = {  # by the signature's object identifier: with RSA, and with ECDSA
    _RSA + b"\x04": "sha256", _RSA + b"\x05": "sha256", _ECDSA + b"\x01": "sha256",  # MD5, SHA-1
    _RSA + b"\x0e": "sha224", _RSA + b"\x0b": "sha256", _RSA + b"\x0c": "sha384",
    _RSA + b"\x0d": "sha512", _ECDSA + b"\x03\x01": "sha224", _ECDSA + b"\x03\x02": "sha256",
    _ECDSA + b"\x03\x03": "sha384", _ECDSA + b"\x03\x04": "sha512",
}  # fmt: skip


def _subject(name: bytes) -> Iterator[str]:
    """The common name and the organisation."""
    for _, group in _elements(name):
        for _, pair in _elements(group):
            (_, oid), (kind, text) = _elements(pair)
            if oid in (b"\x55\x04\x03", b"\x55\x04\x0a"):  # 2.5.4.3 and 2.5.4.10
                yield text.decode("utf-16-be" if kind == 0x1E else "utf-8", "replace")


def _san(extensions: bytes) -> Iterator[str]:
    """The host names and addresses it says it is for (2.5.29.17)."""
    for _, extension in _elements(_elements(extensions)[0][1]):
        parts = _elements(extension)
        if parts[0][1] == b"\x55\x1d\x11":
            for tag, text in _elements(_elements(parts[-1][1])[0][1]):
                if tag == 0x82:
                    yield text.decode("utf-8", "replace")
                elif tag == 0x87:
                    yield str(ipaddress.ip_address(text))


def shown(der: bytes) -> str:
    """A certificate for the user to compare, its fingerprint in both ways it is written."""
    mark = net.fingerprint(der)
    digits = mark.removeprefix("sha256:").upper()
    lines = [f"  fingerprint  {mark}",
             f"               {':'.join(re.findall('..', digits))}"]  # fmt: skip
    names, until = described(der)
    if names:
        more = f", and {len(names) - 5} more" if len(names) > 5 else ""
        text = "".join(c if c.isprintable() else "?" for c in ", ".join(names[:5]))
        lines.append(f"  says it is   {text[:200]}{more} (anyone can write that)")
    if until:
        over = ", which has passed" if until < datetime.now(UTC).date() else ""
        lines.append(f"  last day     {until}{over}")
    return "\n".join(lines)


# ----------------------------------------------------------------------- the config file


class CantEdit(Exception):
    """The config isn't written in a way mi can edit; the message says what to write."""


def with_pin(text: str, server: str, pin: str, private: str = "") -> str:
    """The config with this pin, in place of an earlier one for the server, and with `private`
    among the hosts mi may reach on a private network."""
    if private:
        text = _with_private(text, private)
    want, certs, old = _tables(text, server)
    if old is None:
        line = f"{toml(server)} = {toml(pin)}\n"
        tries = _after(text, r"\[\s*tools\s*\.\s*certs\s*\]", line, f"[tools.certs]\n{line}")
        certs[server] = pin
    else:  # its line stays, with what the user wrote around the fingerprint
        tries = [text[: m.start()] + pin + text[m.end() :]
                 for m in re.finditer(re.escape(certs[old]), text)]  # fmt: skip
        certs[old] = pin
    return _first(tries, want, f"under [tools.certs]: {toml(server)} = {toml(pin)}")


def without_pin(text: str, server: str) -> str:
    want, certs, old = _tables(text, server)
    pin = certs.pop(old)
    lines = text.splitlines(keepends=True)
    tries = ["".join(lines[:i] + lines[i + 1 :]) for i, line in enumerate(lines) if pin in line]
    return _first(tries, want, f"[tools.certs] without {toml(old)}")


def _tables(text: str, server: str) -> tuple[dict[str, Any], dict[str, str], str | None]:
    """The whole config, its [tools.certs], and how that spells the server if it is there."""
    want = tomllib.loads(text)
    certs = want.setdefault("tools", {}).setdefault("certs", {})
    return want, certs, next((k for k in certs if server_of(f"https://{k}") == server), None)


def _with_private(text: str, host: str) -> str:
    want = tomllib.loads(text)
    tools = want.setdefault("tools", {})
    hosts = tools.get("allow_private_hosts")
    if hosts is None:
        line = f"allow_private_hosts = [{toml(host)}]\n"
        tries = _after(text, r"\[\s*tools\s*\]", line, f"[tools]\n{line}")
    else:
        opening = re.compile(r"^[ \t]*allow_private_hosts[ \t]*=[ \t]*\[", re.M)
        first = toml(host) + (", " if hosts else "")
        tries = [text[: m.end()] + first + text[m.end() :] for m in opening.finditer(text)]
    tools["allow_private_hosts"] = [host, *(hosts or [])]
    return _first(tries, want, f"under [tools], in allow_private_hosts: {toml(host)}")


def _after(text: str, header: str, line: str, block: str) -> Iterator[str]:
    """`text` with `line` right after each such header, or with a block of its own at the end."""
    for match in re.finditer(rf"^[ \t]*{header}[^\n]*\n?", text, re.M):
        yield text[: match.end()].rstrip("\n") + "\n" + line + text[match.end() :]
    yield (text.rstrip("\n") + "\n\n" if text.strip() else "") + block


def _first(tries: Iterable[str], want: dict[str, Any], by_hand: str) -> str:
    """The first text that says exactly what was meant. A match in a comment or in a value over
    several lines says something else, so it is never written."""
    for text in tries:
        try:
            if tomllib.loads(text) == want:
                return text
        except tomllib.TOMLDecodeError:
            continue
    raise CantEdit(f"mi can't edit this config safely. Write it by hand, {by_hand}")


# -------------------------------------------------------------------- pins and the keys


def named_servers(config: Config) -> set[str]:
    """Every server a key may be sent to, those that swap one for a token, and the mailboxes'."""
    specs = [*config.secrets.values(), *config.envfiles.values()]
    entries = [entry for spec in specs for entry in spec.allow_urls]
    for file in config.envfiles.values():
        entries += [entry for key in file.keys for entry in file.key_spec(key).allow_urls]
    swaps = [spec.exchange.url for spec in config.secrets.values() if spec.exchange]
    mail = {spec.server for spec in config.mail.values()}
    return mail | {server_of(url) for url in (*entry_urls(entries), *swaps)}


_LOCAL = (".lan", ".local", ".home.arpa", ".internal", ".home")


def unpinned(config: Config, entries: Iterable[str]) -> list[str]:
    """The servers in these allow_urls entries that look like ones on the user's own network,
    from the name alone, and have no pin yet."""
    found = []
    for url in entry_urls(entries):
        host = norm_host(split_url(url).hostname or "")
        try:
            local = ip_blocked(host)
        except ValueError:  # a name
            local = "." not in host or host.endswith(_LOCAL)
        if local and url.startswith("https://") and server_of(url) not in config.tools.certs:
            found.append(server_of(url))
    return list(dict.fromkeys(found))
