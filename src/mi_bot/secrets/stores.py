"""Secret store backends: 1Password, Bitwarden, KeePassXC, OS keychain, pass, .env, memory,
and any program that prints one value (command.py).

Reference formats (the part after the scheme is passed to the CLI as-is):

    op://<vault>/<item>/<field>            1Password CLI (`op read`)
    bw://<item id or name>/<field>         Bitwarden CLI; field: password, username,
                                           totp, notes, uri, or a custom field name.
                                           The session key comes from mi's BW_SESSION, or
                                           from [stores.bitwarden] session_ref
    kpxc://<entry path>[#<attribute>]      keepassxc-cli; attribute defaults to Password
    keychain://<service>/<account>         macOS Keychain, libsecret, Windows Credential
                                           Manager (target name "<service>/<account>")
    pass://<path>[#<field>]                pass; first line, or a "field: value" line
    dotenv://<absolute path>#<KEY>         a KEY=value file such as a project's .env; the
                                           path may start with ~ (dotenv:///home/me/app/.env#K)
    memory://<key>                         tests and evals only
    <NAME>://<path>[#<field>]              the program of [stores.command.NAME]
"""

from __future__ import annotations

import json
import os
import re
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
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
from mi_bot.secrets.command import CommandStore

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
_NOT_FOUND_HINTS = (
    "not found",
    "could not find",
    "isn't an item",
    "no item",
    "does not exist",
    "is not in the password store",
)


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
    """`bw` only answers with an unlocked vault, i.e. a session key in BW_SESSION.

    A long-running mi (the MCP server an agent starts) has no shell to `bw unlock` in, so
    `session_ref` names another store holding the key. mi fetches it for each call, hands
    it to `bw` in the environment (never argv), and wipes it afterwards.
    """

    scheme = "bw"
    BUILTIN = ("password", "username", "totp", "notes", "uri")

    def __init__(self, binary: str | None = None, *, session_ref: str = "", resolve: Any = None):
        self.binary = find_binary(binary, "bw")
        self.session_ref = session_ref
        self.resolve = resolve  # callable(ref) -> SecretValue, for session_ref

    def available(self) -> bool:
        return self.binary is not None

    def fetch(self, ref: str) -> SecretValue:
        rest = split_ref(ref, "bw")
        item, _, field = rest.rpartition("/")
        if not item or not field:
            raise SecretNotFound("bw:// references need an item and a field")
        if not self.binary:
            raise StoreUnavailable("the Bitwarden CLI (bw) is not installed")
        session = self._session()
        try:
            env = {"BW_SESSION": session.reveal()} if session is not None else None
            return self._get(item, field, env)
        finally:
            if session is not None:
                session.wipe()

    def _session(self) -> SecretValue | None:
        """The session key from session_ref, or None to use mi's own BW_SESSION."""
        if not self.session_ref:
            return None
        if self.resolve is None:
            raise StoreLocked("no way to fetch the Bitwarden session key at session_ref")
        # Fail closed: a missing or empty key never falls back to the BW_SESSION mi inherited.
        missing = StoreLocked(
            "no Bitwarden session key where [stores.bitwarden] session_ref points; "
            "run `bw unlock --raw` and store the key there"
        )
        try:
            session = self.resolve(self.session_ref)
        except SecretNotFound:
            raise missing from None
        if not len(session):
            session.wipe()
            raise missing
        return session

    def _run(self, argv: list[str], env: dict[str, str] | None) -> bytes:
        code, out, err = run_cli([self.binary, *argv, "--nointeraction"], env=env)
        if code == 0:
            return out
        error = _classify(code, err, "Bitwarden")
        if not isinstance(error, StoreLocked):
            raise error
        if self.session_ref:
            raise StoreLocked(
                "Bitwarden refused the session key at [stores.bitwarden] session_ref (the vault "
                "was locked or logged out since); store a fresh `bw unlock --raw` key there"
            )
        raise StoreLocked(
            "Bitwarden is locked: set [stores.bitwarden] session_ref, or give mi a BW_SESSION "
            "(https://github.com/TheRaLabs/mi/blob/main/docs/stores.md#bitwarden)"
        )

    def _get(self, item: str, field: str, env: dict[str, str] | None) -> SecretValue:
        if field in self.BUILTIN:
            return SecretValue(strip_one_newline(self._run(["get", field, item], env)))
        out = self._run(["get", "item", item], env)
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

    def problem(self, timeout: float = 5) -> str:
        """Why the keychain can't be used here, or "". Having the tool isn't enough on Linux:
        secret-tool only talks to a keyring, which a server with no desktop doesn't run. So it
        is asked for an item that isn't there: "no such item" (1, silent) is an answer, and
        never opens an unlock prompt."""
        if not self.available():
            return "no keychain tool found (security or secret-tool)"
        if self.platform in ("darwin", "win32"):
            return ""
        silent = "secret-tool is installed, but no keyring answers it"
        try:
            code, _, err = run_cli(
                [self.binary, "lookup", "service", "mi", "account", "is-anyone-there"],
                timeout=timeout,
            )
        except (SecretError, OSError):
            return silent
        return "" if code == 0 or (code == 1 and not err.strip()) else silent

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


_DOTENV_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
# One assignment's start: optional export, a name, "=". The loaders take any name (1KEY, a.b-c),
# and each must be seen, or a quoted value of one could be read as assignments
_DOTENV_ASSIGN = re.compile(r"[^\S\n]*(?:export[^\S\n]+)?([^\s=#]+)[^\S\n]*=[^\S\n]*")
# the escapes python-dotenv and docker compose both decode in "double quotes"
_DOTENV_ESCAPES = dict(zip('nrtabfv"\\', '\n\r\t\a\b\f\v"\\', strict=True))
_DOTENV_MAX_BYTES = 1 << 20


def parse_dotenv_ref(ref: str) -> tuple[Path, str]:
    """dotenv://<absolute path>#<KEY> -> (path, key). The path may hold a # and start with ~."""
    path, sep, key = split_ref(ref, "dotenv").rpartition("#")
    if not sep or not path or not _DOTENV_KEY.match(key):
        raise SecretNotFound("dotenv:// references need a path and a #KEY")
    try:
        file = Path(path).expanduser()
    except RuntimeError:  # ~nosuchuser: pathlib can't find that home
        raise SecretNotFound("dotenv:// references need a home directory that exists") from None
    if not file.is_absolute():
        raise SecretNotFound("dotenv:// references need an absolute path")
    return file, key


class DotenvStore:
    """One key of a KEY=value file, such as a project's .env, read when a task needs it.

    The file is read the way python-dotenv and docker compose agree on, and a value they
    would read differently is refused rather than guessed: see _dotenv_value. Errors name
    the problem, never a line of the file.
    """

    scheme = "dotenv"

    def available(self) -> bool:
        return True

    def fetch(self, ref: str) -> SecretValue:
        file, key = parse_dotenv_ref(ref)
        data = _read_regular_file(file, _DOTENV_MAX_BYTES + 1)
        if len(data) > _DOTENV_MAX_BYTES:
            raise SecretError("the .env file is over 1 MiB")
        try:
            text = data.decode("utf-8-sig").replace("\r\n", "\n")
        except UnicodeDecodeError:
            raise SecretError("the .env file is not UTF-8 text") from None
        value = _dotenv_value(text, key)
        if not value:
            raise SecretNotFound("the .env file has no value for that key")
        return SecretValue(value)


def _read_regular_file(file: Path, limit: int) -> bytes:
    """Up to limit bytes of a regular file. It is opened without blocking, so a FIFO, or a link
    to one, is refused at once instead of holding the task (and mi's task lock) until something
    writes to it."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(file, flags)
    except FileNotFoundError:
        raise SecretNotFound("no such .env file") from None
    except OSError:
        raise SecretError("the .env file could not be read") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise SecretError("the .env path is not a regular file")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            return fh.read(limit)
    except OSError:
        raise SecretError("the .env file could not be read") from None
    finally:
        os.close(fd)


def _dotenv_value(text: str, key: str) -> str | None:
    """The last value assigned to key. Lines that assign nothing are skipped.

    Unquoted: to the end of the line, less a " #" comment. 'Single': literal, may span
    lines. "Double": may span lines, backslash escapes. In either quote a backslash-escaped
    quote doesn't end the value. Refused, as python-dotenv and docker compose read them
    differently: a $ outside single quotes (compose expands $NAME, ${NAME} and $$); ${ and an
    escaped single quote or backslash inside them, and an escaped single quote inside double
    ones (python-dotenv expands or decodes those, compose doesn't). Refused too: a quote never
    closed, since nothing after it can be read reliably, and text after a closing quote.
    Only the key's own assignments are judged, except for the two file-level problems.
    """
    found: str | None = None
    for item in _dotenv_scan(text):
        if not isinstance(item, Assignment) or item.key != key:
            continue
        if item.problem:
            raise SecretError(item.problem)
        found = item.value
    return found


@dataclass(frozen=True)
class Assignment:
    """One KEY=value of a .env file, with where it sits in the (LF-normalized) text."""

    line: int  # 1-based line of the name
    key: str
    quote: str  # "", "'" or '"'
    raw: str  # the text between the quotes, or the unquoted value
    value: str  # mi's reading: what python-dotenv and docker compose both read
    written: str  # the value as written: quotes included, no comment
    problem: str  # a value rule this assignment breaks (today's rules), or ""
    strict_problem: str  # a rule only whole-file reading adds, or ""
    start: int  # offset of the line the assignment starts on
    end: int  # offset just past the newline ending its last line (or the text's end)
    value_end: int | None = None  # offset just past the value: its closing quote, or last character


@dataclass(frozen=True)
class _Stray:
    line: int  # a line that is not blank, a comment or an assignment


def _dotenv_scan(text: str):
    """Every assignment in `text`, in order, and every line that assigns nothing (_Stray).

    Raises for the two problems that make the rest of the file unreadable for any key: a
    quote never closed, and an escaped backslash before a closing quote."""
    pos, end, line = 0, len(text), 1
    while pos < end:
        eol = text.find("\n", pos)
        eol = end if eol < 0 else eol
        m = _DOTENV_ASSIGN.match(text, pos, eol)
        if not m:
            content = text[pos:eol].strip()
            if content and not content.startswith("#"):
                yield _Stray(line)
            pos, line = eol + 1, line + 1
            continue
        key, start, problem, strict = m.group(1), m.end(), "", ""
        quote = text[start : start + 1]
        if quote in ("'", '"'):
            try:
                close = _closing_quote(text, start + 1, quote)
            except SecretError as exc:
                raise SecretError(f"{exc} (line {line})") from None
            if close < 0:
                raise SecretError(f"the .env file has a quote that is never closed (line {line})")
            raw = text[start + 1 : close]
            written = text[start : close + 1]
            line_end = text.find("\n", close)
            line_end = end if line_end < 0 else line_end
            rest = text[close + 1 : line_end].strip()
            if rest and not rest.startswith("#"):
                problem = "the .env value for that key has text after its closing quote"
            next_pos = line_end + 1
        else:
            quote = ""
            raw = re.split(r"[^\S\n]#", text[start:eol], maxsplit=1)[0].strip()
            written = raw
            next_pos = eol + 1
            if raw.startswith("`"):
                strict = (
                    "the .env value for that key starts with a backtick (Node reads it as a quote)"
                )
            elif "#" in raw:
                strict = "the .env value for that key has a # with no space before it (Node cuts it there)"
        value = raw
        if not problem and quote != "'" and "$" in raw:
            problem = "the .env value for that key has a $ outside single quotes"
        if not problem and quote == "'" and ("\\'" in raw or "\\\\" in raw or "${" in raw):
            problem = "the .env value for that key has a \\', \\\\ or ${ in single quotes"
        if quote == '"':
            if not problem and "'" in re.findall(r"\\(.)", raw, flags=re.S):
                problem = "the .env value for that key has an escaped ' in double quotes"
            value = re.sub(r"\\(.)", lambda e: _DOTENV_ESCAPES.get(e[1], e[0]), raw, flags=re.S)
        yield Assignment(line, key, quote, raw, value, written, problem, strict, pos,
                         min(next_pos, end), start + len(written))  # fmt: skip
        line += text.count("\n", pos, next_pos)
        pos = next_pos


def _closing_quote(text: str, i: int, quote: str) -> int:
    while i < len(text):
        if text[i] == "\\":
            # an escaped backslash before the quote: compose ends the value there,
            # python-dotenv reads an escaped quote and goes on
            if text[i + 1 : i + 3] == "\\" + quote:
                raise SecretError("the .env file has a quoted value ending in an escaped backslash")
            i += 2
            continue
        if text[i] == quote:
            return i
        i += 1
    return -1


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
    bitwarden = store_options.get("bitwarden", {})
    keepassxc = store_options.get("keepassxc", {})
    # Stores that unlock through another store. One may not point at another (or itself):
    # bw -> kpxc -> bw would recurse forever, so the chain stops after one hop. A command store
    # has no such reference, so it may hold either key.
    unlock_refs = {"bw": bitwarden.get("session_ref"), "kpxc": keepassxc.get("password_ref")}

    def resolve(ref: str) -> SecretValue:
        scheme = ref.split("://", 1)[0]
        if scheme not in stores or unlock_refs.get(scheme):
            raise StoreUnavailable(
                "session_ref and password_ref must point at a store that needs no unlock "
                "reference of its own (such as op, keychain or pass)"
            )
        return stores[scheme].fetch(ref)

    stores: dict[str, SecretStore] = {}
    stores["op"] = OnePasswordStore(store_options.get("onepassword", {}).get("binary"))
    stores["bw"] = BitwardenStore(
        bitwarden.get("binary"), session_ref=bitwarden.get("session_ref", ""), resolve=resolve
    )
    stores["pass"] = PassStore(store_options.get("pass", {}).get("binary"))
    stores["keychain"] = KeychainStore(store_options.get("keychain", {}).get("binary"))
    stores["dotenv"] = DotenvStore()
    stores["kpxc"] = KeePassXCStore(keepassxc, resolve)
    for name, options in store_options.get("command", {}).items():  # never a name above: config.py
        stores[name] = CommandStore(name, **options)
    return stores
