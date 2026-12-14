"""Secret store backends: 1Password, Bitwarden, KeePassXC, OS keychain, pass, memory.

Reference formats (the part after the scheme is passed to the CLI as-is):

    op://<vault>/<item>/<field>            1Password CLI (`op read`)
    bw://<item id or name>/<field>         Bitwarden CLI; field: password, username,
                                           totp, notes, uri, or a custom field name
    kpxc://<entry path>[#<attribute>]      keepassxc-cli; attribute defaults to Password
    keychain://<service>/<account>         macOS Keychain, libsecret, Windows Credential
                                           Manager (target name "<service>/<account>")
    pass://<path>[#<field>]                pass; first line, or a "field: value" line
    memory://<key>                         tests and evals only
"""

from __future__ import annotations

import json
import sys
from typing import Any

from mi_bot.secrets.base import (
    SecretError,
    SecretNotFound,
    SecretStore,
    SecretValue,
    StoreLocked,
    StoreUnavailable,
    find_binary,
    run_cli,
    split_ref,
    strip_one_newline,
)

_LOCKED_HINTS = (
    "not currently signed in",
    "not signed in",
    "session expired",
    "sign in",
    "vault is locked",
    "not logged in",
    "invalid credentials",
    "user interaction is not allowed",
    "authentication failed",
    "decryption failed",
)
_NOT_FOUND_HINTS = ("not found", "could not find", "isn't an item", "no item", "does not exist")


def _classify(code: int, err: str, tool: str) -> SecretError:
    if any(h in err for h in _LOCKED_HINTS):
        return StoreLocked(f"{tool} is locked or signed out; unlock it and retry")
    if any(h in err for h in _NOT_FOUND_HINTS):
        return SecretNotFound(f"{tool} has no such item")
    return SecretError(f"{tool} failed (exit {code})")


class OnePasswordStore:
    scheme = "op"

    def __init__(self, binary: str | None = None):
        self.binary = find_binary(binary, "op")

    def available(self) -> bool:
        return self.binary is not None

    def fetch(self, ref: str) -> SecretValue:
        split_ref(ref, "op")
        if not self.binary:
            raise StoreUnavailable("the 1Password CLI (op) is not installed")
        code, out, err = run_cli([self.binary, "read", "--no-newline", ref])
        if code != 0:
            raise _classify(code, err, "1Password")
        return SecretValue(out)


class BitwardenStore:
    scheme = "bw"
    BUILTIN = ("password", "username", "totp", "notes", "uri")

    def __init__(self, binary: str | None = None):
        self.binary = find_binary(binary, "bw")

    def available(self) -> bool:
        return self.binary is not None

    def fetch(self, ref: str) -> SecretValue:
        rest = split_ref(ref, "bw")
        item, _, field = rest.rpartition("/")
        if not item or not field:
            raise SecretNotFound("bw:// references need an item and a field")
        if not self.binary:
            raise StoreUnavailable("the Bitwarden CLI (bw) is not installed")
        if field in self.BUILTIN:
            code, out, err = run_cli([self.binary, "get", field, item, "--nointeraction"])
            if code != 0:
                raise _classify(code, err, "Bitwarden")
            return SecretValue(strip_one_newline(out))
        code, out, err = run_cli([self.binary, "get", "item", item, "--nointeraction"])
        if code != 0:
            raise _classify(code, err, "Bitwarden")
        try:
            fields = json.loads(out).get("fields") or []
        except (ValueError, AttributeError):
            raise SecretError("Bitwarden returned an unexpected item format") from None
        for entry in fields:
            if entry.get("name") == field and entry.get("value") is not None:
                return SecretValue(str(entry["value"]))
        raise SecretNotFound("the Bitwarden item has no such field")


class KeePassXCStore:
    scheme = "kpxc"

    def __init__(self, options: dict[str, Any], resolve: Any = None, binary: str | None = None):
        self.binary = find_binary(binary or options.get("binary"), "keepassxc-cli")
        self.database = options.get("database", "")
        self.key_file = options.get("key_file", "")
        self.password_ref = options.get("password_ref", "")
        self.resolve = resolve  # callable(ref) -> SecretValue, for password_ref

    def available(self) -> bool:
        return self.binary is not None and bool(self.database)

    def fetch(self, ref: str) -> SecretValue:
        rest = split_ref(ref, "kpxc")
        entry, _, attribute = rest.partition("#")
        if not self.binary:
            raise StoreUnavailable("keepassxc-cli is not installed")
        if not self.database:
            raise StoreUnavailable("set [stores.keepassxc] database in the config")
        argv = [self.binary, "show", "-q", "-s", "-a", attribute or "Password"]
        if self.key_file:
            argv += ["--key-file", self.key_file]
        stdin = None
        if self.password_ref:
            if self.resolve is None:
                raise StoreLocked("no way to unlock the KeePassXC database")
            unlock = self.resolve(self.password_ref)
            stdin = unlock.reveal().encode() + b"\n"
            unlock.wipe()
        else:
            argv.append("--no-password")
        argv += [self.database, entry]
        code, out, err = run_cli(argv, stdin=stdin)
        if code != 0:
            raise _classify(code, err, "KeePassXC")
        return SecretValue(strip_one_newline(out))


class PassStore:
    scheme = "pass"

    def __init__(self, binary: str | None = None):
        self.binary = find_binary(binary, "pass")

    def available(self) -> bool:
        return self.binary is not None

    def fetch(self, ref: str) -> SecretValue:
        path, _, field = split_ref(ref, "pass").partition("#")
        if not self.binary:
            raise StoreUnavailable("pass is not installed")
        code, out, err = run_cli([self.binary, "show", path])
        if code != 0:
            raise _classify(code, err, "pass")
        lines = out.decode("utf-8").splitlines()
        if not field:
            if not lines:
                raise SecretNotFound("the pass entry is empty")
            return SecretValue(lines[0])
        for line in lines[1:]:
            key, sep, value = line.partition(":")
            if sep and key.strip().lower() == field.lower():
                return SecretValue(value.strip())
        raise SecretNotFound("the pass entry has no such field")


class KeychainStore:
    """macOS Keychain, Linux libsecret, Windows Credential Manager."""

    scheme = "keychain"

    def __init__(self, binary: str | None = None, platform: str | None = None):
        self.platform = platform or sys.platform
        default = {"darwin": "security", "win32": ""}.get(self.platform, "secret-tool")
        self.binary = find_binary(binary, default) if default else None

    def available(self) -> bool:
        return self.platform == "win32" or self.binary is not None

    def fetch(self, ref: str) -> SecretValue:
        service, _, account = split_ref(ref, "keychain").partition("/")
        if not service:
            raise SecretNotFound("keychain:// references need a service")
        if self.platform == "win32":
            from mi_bot.secrets import wincred

            value = wincred.read(f"{service}/{account}" if account else service)
            if value is None:
                raise SecretNotFound("no such Windows credential")
            return SecretValue(value)
        if not self.binary:
            raise StoreUnavailable("no keychain tool found (security or secret-tool)")
        if self.platform == "darwin":
            argv = [self.binary, "find-generic-password", "-s", service]
            if account:
                argv += ["-a", account]
            argv.append("-w")
            code, out, err = run_cli(argv)
            if code == 44:
                raise SecretNotFound("no such keychain item")
            if code != 0:
                raise _classify(code, err, "Keychain")
            return SecretValue(strip_one_newline(out))
        argv = [self.binary, "lookup", "service", service]
        if account:
            argv += ["account", account]
        code, out, err = run_cli(argv)
        if code != 0 or not out:
            if code != 0 and any(h in err for h in _LOCKED_HINTS):
                raise StoreLocked("the secret service is locked")
            raise SecretNotFound("no such libsecret item")
        return SecretValue(strip_one_newline(out))


class MemoryStore:
    """For tests and evals. Never configured by `mi init`."""

    scheme = "memory"

    def __init__(self, values: dict[str, str] | None = None):
        self.values = dict(values or {})
        self.fetches: list[str] = []

    def available(self) -> bool:
        return True

    def fetch(self, ref: str) -> SecretValue:
        key = split_ref(ref, "memory")
        self.fetches.append(key)
        if key not in self.values:
            raise SecretNotFound("no such memory secret")
        return SecretValue(self.values[key])


def build_stores(store_options: dict[str, dict[str, Any]]) -> dict[str, SecretStore]:
    """The default store set, configured from [stores.*] in the config."""
    stores: dict[str, SecretStore] = {}
    stores["op"] = OnePasswordStore(store_options.get("onepassword", {}).get("binary"))
    stores["bw"] = BitwardenStore(store_options.get("bitwarden", {}).get("binary"))
    stores["pass"] = PassStore(store_options.get("pass", {}).get("binary"))
    stores["keychain"] = KeychainStore(store_options.get("keychain", {}).get("binary"))

    def resolve(ref: str) -> SecretValue:
        scheme = ref.split("://", 1)[0]
        if scheme == "kpxc" or scheme not in stores:
            raise StoreUnavailable("password_ref must point at another store")
        return stores[scheme].fetch(ref)

    stores["kpxc"] = KeePassXCStore(store_options.get("keepassxc", {}), resolve)
    return stores
