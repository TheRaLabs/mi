"""Configuration: one TOML file, validated strictly.

Unknown keys are errors rather than warnings, because a typo in a security setting
(`alow_urls`) would otherwise silently fall back to a default.
"""

from __future__ import annotations

import base64
import dataclasses
import difflib
import errno
import hashlib
import ipaddress
import json
import os
import re
import sys
import tomllib
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from mi_bot import __version__, caps, faults, filelock
from mi_bot.caps import Cap
from mi_bot.exchange import REFRESH, SETTINGS, Exchange
from mi_bot.paths import get_paths
from mi_bot.secrets import SecretNotFound
from mi_bot.secrets.command import CommandStore
from mi_bot.secrets.stores import parse_dotenv_ref

NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
NAMES = "names are lowercase letters, digits and _, start with a letter, and have at most 32"
ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
STORE_SCHEMES = ("op", "bw", "kpxc", "keychain", "pass", "dotenv", "memory")
INJECT_SLOTS = ("auth", "form", "body")
# What http_request offers
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD")
READ_METHODS = ("GET", "HEAD")  # the ones that change nothing, on a site that follows HTTP
# In an allow_urls entry only, never sent: a POST whose body mi has read as a GraphQL query
# (graphql.py). It isn't in READ_METHODS, since such a POST is a read only to a key that says so
GRAPHQL_READ = "GRAPHQL-READ"
ENTRY_METHODS = (*METHODS, GRAPHQL_READ)  # what an allow_urls entry may start with
READ_ENTRIES = (*READ_METHODS, GRAPHQL_READ)  # and those that let a key change nothing
# A key of an [envfiles] entry, as a secret named NAME.KEY (64: what a placeholder can hold)
KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
KEY_SETTINGS = ("allow_urls", "inject", "auth", "auth_prefix", "basic_user", "response")
# Where `auth` puts the value: a header of that name, or a name in the URL's query
_AUTH = re.compile(r"bearer|basic|header:[A-Za-z0-9-]{1,64}|query:[A-Za-z0-9][A-Za-z0-9._~-]{0,63}")
MAX_PREFIX = 64
# Headers that some servers take the path from, in place of the one in the request: with a key
# for one path beside it, that is a way to another. A server may read _ as - (CGI, WSGI), and
# gunicorn has the last two
REROUTES = re.compile(
    r"x-(?:envoy-)?(?:original|rewrite|override|forwarded)-(?:url|uri|path|prefix)"
    r"|script-name|path-info"
)
# Headers that say where a request goes, how it is framed, or what mi made of its body: a key
# in one of them never worked, and text before it (auth_prefix) would let it say something
_STEERING = frozenset({
    "host", "content-length", "transfer-encoding", "connection", "upgrade", "te", "trailer", "expect",
    "content-type", "content-encoding", "accept-encoding", "range", "if-range",
})  # fmt: skip
LOOPBACK_HOSTS = ("127.0.0.1", "localhost")  # the server is IPv4 (AF_INET)
# What a command's environment holds before its secrets: these, when mi's own has them...
BASE_ENV_KEYS = ("LANG", "LC_ALL", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT")
# ...and these, which mi sets itself (HOME and the temp dirs point at a fresh directory)
MI_ENV_KEYS = ("PATH", "HOME", "TMPDIR", "TEMP", "TMP")
ENV_FILE_MARK = "{env_file}"  # in a command's args_prefix: where the program reads the file
# The env-file operations (envfiles.py). An agent caller (MCP, HTTP, run_task) may run only
# those security.agent_envfile_ops lists (docs/sdlc/release-blockers/spec.md B1).
ENVFILE_OPS = ("keys", "compare", "copy", "move", "set")


class ConfigError(ValueError):
    """What is wrong with the file, for the user. It may quote what the file says, and a key can be
    there in the wrong place. So `said`, for an agent, has none of what `_quoted` marks.
    `unknown`: it is a word that this mi doesn't know, and a newer one may."""

    def __init__(self, text: str, said: str = "", *, unknown: bool = False):
        super().__init__(re.sub(f"[{_OPEN}{_CLOSE}]", "", text))
        self.said = said or re.sub(f"{_OPEN}[^{_CLOSE}]*{_CLOSE}", "(not shown)", text)
        self.unknown = unknown


_OPEN, _CLOSE = "\x02", "\x03"


def _quoted(text: str) -> str:
    """What the file says, or the user wrote as a name, in a ConfigError."""
    return _OPEN + re.sub(f"[{_OPEN}{_CLOSE}]", "?", text) + _CLOSE


def split_entry(entry: str) -> tuple[str | None, str]:
    """An allow_urls entry as (method, URL prefix): "GET https://api.github.com/", or a URL
    alone, whose method is None: every one. Anything that wants the URL reads it from here."""
    method, space, url = entry.partition(" ")
    return (method, url) if space and method in ENTRY_METHODS else (None, entry)


def steers(header: str) -> bool:
    """Whether a header decides more than who is asking, so that no key may be sent in it."""
    return header.lower() in _STEERING or REROUTES.fullmatch(header.lower()) is not None


def place_of(auth: str) -> tuple[str, str]:
    """Where an `auth` puts the value: ("header", its name), or ("query", the name in the URL).
    Whatever has to know reads it from here."""
    kind, _, name = auth.partition(":")
    return (kind, name) if name else ("header", "Authorization")


def entry_urls(entries: Iterable[str]) -> list[str]:
    return [split_entry(entry)[1] for entry in entries]


@dataclass(frozen=True)
class SecretSpec:
    """A named secret and everything it is allowed to touch."""

    name: str
    ref: str
    description: str = ""
    allow_urls: tuple[str, ...] = ()
    inject: tuple[str, ...] = ("auth",)
    auth: str = "bearer"  # "bearer" | "basic" | "header:<Name>" | "query:<name>"
    auth_prefix: str = ""  # text before the value in a "header:" auth. Not a secret
    basic_user: str = ""
    # True: ask before each task's first use. "changes": only before a request that isn't a GET
    # or HEAD, each one (direct-calls A). None: the config doesn't say
    confirm: bool | str | None = None
    model_visible: bool | None = None  # None: follows security.exposure_mode
    response: str = "full"  # "full" | "status"
    scripts: bool = (
        False  # whether `mi with` may lend it to a command (docs/sdlc/scripts/spec.md W8)
    )
    locked: bool = (
        False  # can't be used until the user runs `mi allow NAME` (docs/sdlc/timed-access/spec.md)
    )
    # How often it may be used at most (key-caps C1). `_secret` reads these two as well
    max_changes: tuple[Cap, ...] = ()
    max_uses: tuple[Cap, ...] = ()
    # The value is swapped for a short-lived token, and goes nowhere else (next-asks X). The
    # settings above are then the token's. `_secret` reads it, not `_section`
    exchange: Exchange | None = None

    @property
    def scheme(self) -> str:
        return self.ref.split("://", 1)[0]

    @property
    def place(self) -> tuple[str, str]:
        return place_of(self.auth)

    @property
    def limited(self) -> bool:
        """Whether any of its entries names a method. A task that used it takes on its
        limits (EgressPolicy.check_limits)."""
        return any(split_entry(entry)[0] for entry in self.allow_urls)


@dataclass(frozen=True)
class EnvFileSpec:
    """An [envfiles.NAME] entry: one .env file, whose every key is a secret NAME.KEY.

    The file is read when a task starts, for its key names, so a key added to it is there
    at the next task. The settings below are defaults for every key; `keys` holds a key's
    own (a list of URLs replaces allow_urls for that key, it doesn't narrow it).
    """

    name: str
    path: str = ""  # required: checked in _envfile, so a missing one is a ConfigError
    description: str = ""
    allow_urls: tuple[str, ...] = ()
    inject: tuple[str, ...] = ("auth",)
    auth: str = "bearer"
    auth_prefix: str = ""
    basic_user: str = ""
    response: str = "full"
    confirm: bool | str | None = None  # as a secret's
    scripts: bool = False  # as a secret's, for each key
    locked: bool = False  # as a secret's, for the whole file
    public_keys: tuple[str, ...] = ()  # values never registered: URLs, refs, flags
    keys: dict[str, dict[str, Any]] = field(default_factory=dict)  # KEY -> its own settings
    only: tuple[str, ...] | None = None  # the keys a client may use (clients.py), never written

    @property
    def all_urls(self) -> list[str]:
        """Its own, and those of each key that has some."""
        return [
            *self.allow_urls,
            *(u for own in self.keys.values() for u in own.get("allow_urls", ())),
        ]

    def own_line(self, key: str) -> bool:
        """Whether the key goes somewhere its entry's line can't say: other URLs or slots.
        The model's catalog gives it a line of its own (and the budget counts it)."""
        own = self.keys.get(key, {})
        return any(f in own and tuple(own[f]) != getattr(self, f) for f in ("allow_urls", "inject"))

    def key_spec(self, key: str) -> SecretSpec:
        """The secret NAME.KEY. Never model-visible, in either exposure mode."""
        own = self.keys.get(key, {})
        settings = {f: getattr(self, f) for f in KEY_SETTINGS}
        if "auth" in own:  # the entry's prefix is for the entry's auth
            settings["auth_prefix"] = ""
        settings.update(own)
        return SecretSpec(
            name=f"{self.name}.{key}", ref=f"envfile://{self.name}#{key}",
            description=self.description, confirm=self.confirm, model_visible=False,
            scripts=self.scripts, **settings,
        )  # fmt: skip


def same_file(a: str | Path, b: str | Path) -> bool:
    """Whether two paths name one file. By the file's identity when both exist, so another
    case on a case-insensitive disk (APFS and NTFS by default), a hard link and a symlink
    all count; realpath keeps the case it was given, so comparing paths would miss the
    first two. Two files not there yet are the same when their directories are, and their
    names match in any case."""
    a, b = (
        Path(os.path.realpath(Path(a).expanduser())),
        Path(os.path.realpath(Path(b).expanduser())),
    )
    if a == b:  # symlinks resolved, a dangling one too
        return True
    there = os.path.exists(a), os.path.exists(b)
    try:
        if all(there):
            return os.path.samefile(a, b)
        if any(there):
            # one file, and a name that isn't there: a case variant of an existing file
            # would be there on a case-insensitive disk, so these are two files
            return False
        # neither there yet: one directory, and the name in any case (conservative on a
        # case-sensitive disk, where it only adds a dialog or a refusal)
        return os.path.samefile(a.parent, b.parent) and a.name.lower() == b.name.lower()
    except OSError:
        return False


@dataclass(frozen=True)
class DatabaseSpec:
    """A Postgres database an agent may read (docs/sdlc/next-asks/spec.md Q). It knows the name and
    the description: where the database is, and as whom mi signs in, is in the value `ref` names."""

    name: str
    ref: str  # where its connection URL is kept: postgres://user:password@host:port/database
    description: str = ""
    confirm: bool | None = None  # True: ask before each query, showing its SQL
    max_rows: int = 200
    timeout_seconds: int = 10  # for one query
    # let a role read here that could do harm by reading (dbroles.powers): a superuser, say
    allow_powerful_role: bool = False
    locked: bool = False  # as a secret's


@dataclass(frozen=True)
class MailSpec:
    """A mailbox an agent may read (docs/sdlc/mail/spec.md). It knows the name, the description and the
    folders: not the server, and not as whom mi signs in."""

    name: str
    host: str
    user: str
    port: int = 993
    password: str = ""  # the name of a secret
    sign_in: str = (
        ""  # or of one that is a sign-in with a browser, for a server that takes no password
    )
    description: str = ""
    folders: tuple[str, ...] = ("INBOX",)  # no other is shown, nor that it is there
    since_days: int = 90  # older mails aren't there for an agent
    max_messages: int = 25  # in one answer
    drafts: str = ""  # the folder that draft_mail may leave a draft in. "": it can't
    confirm: bool | None = None  # True: ask before each search, each mail and each draft
    show_codes: bool = False  # also mails that read like a sign-in code or a password reset
    senders: tuple[str, ...] = ()  # ann@example.com or @example.com: a mail of nobody else is there
    links: bool = False  # show where a link goes, and not its domain alone
    locked: bool = False  # as a secret's

    @property
    def secret(self) -> str:
        return self.password or self.sign_in

    @property
    def server(self) -> str:
        """`host:port`, as [tools.certs] names it."""
        from mi_bot.policy import server_of  # policy reads this module

        host = f"[{self.host}]" if ":" in self.host else self.host
        return server_of(f"https://{host}:{self.port}")


def split_key(name: str) -> tuple[str, str] | None:
    """NAME.KEY -> (NAME, KEY); None for any other name. [secrets] names hold no dot."""
    entry, dot, key = name.partition(".")
    return (entry, key) if dot else None


def scripts_setting(name: str) -> str:
    """What lets a script use this key, and where the user writes it."""
    entry, dot, _ = name.partition(".")
    return f"`scripts = true` under [{'envfiles' if dot else 'secrets'}.{entry}] in mi's config"


@dataclass(frozen=True)
class EnvFileUse:
    """A command's env_file: an [envfiles] entry handed to the program (part3-spec.md)."""

    file: str  # the entry's name
    via: str  # "stdin": the file's text, comments blanked; "env": each key as a variable
    keys: tuple[str, ...] | None = None  # "env" only: the keys handed over; None, every key


@dataclass(frozen=True)
class SshSpec:
    """The machine a command runs on, and how mi signs in there (docs/sdlc/ssh/spec.md S1)."""

    host: str
    user: str
    host_key: str  # its type and the key: the only one mi accepts from the host
    port: int = 22
    key: str = ""  # the name of a secret, which is a private key
    password: str = ""  # or of one that is the account's password

    @property
    def secret(self) -> str:
        return self.key or self.password

    @property
    def server(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.user}@{host}" + (f":{self.port}" if self.port != 22 else "")


@dataclass(frozen=True)
class CommandSpec:
    """A program the model may run. Allowing one delegates its secrets to it."""

    name: str
    path: str  # "" with `ssh`
    description: str = ""
    env: dict[str, str] = field(default_factory=dict)  # ENV_VAR -> secret name
    allow_args: tuple[str, ...] = ()  # if set, every arg must match one of these in full
    deny_args: tuple[str, ...] = ()  # no arg may match any of these anywhere (a search)
    pass_env: tuple[str, ...] = ()  # parent env vars passed through (non-secret, e.g. LANG)
    args_prefix: tuple[str, ...] = ()  # fixed leading args from config (e.g. a script path)
    arg_count: int = -1  # exactly how many arguments the model gives; -1 (unset): any number
    timeout_seconds: int = 30
    env_file: EnvFileUse | None = None  # an [envfiles] entry handed to the program
    # one secret's bare value on the program's stdin: a [secrets] name or ENTRY.KEY
    stdin: str | None = None
    # or a value the operator types into a hidden dialog each run: the key it goes to, as
    # the dialog shows it (`stdin = { prompt = "LABEL" }`, push-one-secret P2)
    stdin_prompt: str | None = None
    # HOME is the operator's own, so the program finds the login its CLI already has
    # (`railway login`) and refreshes it in place. That hands it every login under HOME
    real_home: bool = False
    # an OS dialog before each run, naming the program and its arguments (push-one-secret
    # P5). Left out: on with stdin or real_home, off otherwise; parse() resolves it
    confirm: bool | None = None
    # patterns for all the arguments as one line, each quoted as a shell would need it
    # (tools/lines.py): one must match it in full (docs/sdlc/ssh/spec.md S3, S11)
    allow_lines: tuple[str, ...] = ()
    deny_lines: tuple[str, ...] = ()  # none may match anywhere in it (a search)
    ask_other: bool = False  # a line that allow_lines doesn't list is asked about, not refused
    # it runs on another machine, over SSH: the arguments are the program there, and its own
    ssh: SshSpec | None = None
    # the same for a run whose arguments an agent wrote itself (call_command, next-asks C3).
    # Never written in the config: parse() works it out
    asks_directly: bool = True
    locked: bool = False  # as a secret's, for the command itself

    @property
    def values(self) -> set[str]:
        """Each value it is handed, by name: a secret, or a key of an env file (ENTRY.KEY)."""
        return {*self.env.values(), *filter(None, (self.stdin, self.ssh and self.ssh.secret))}

    @property
    def takes(self) -> list[str]:
        """What it is handed, by name: `values`, and the entry whose whole file it gets."""
        return sorted(self.values | ({self.env_file.file} if self.env_file else set()))


@dataclass(frozen=True)
class McpServerSpec:
    """Another MCP server, which `mi attach NAME` stands in front of (docs/sdlc/mcp-servers/spec.md):
    a program that mi starts and gives its keys as a command, or one at an address (`url`), to
    which mi sends the key as it sends any request with one."""

    name: str
    path: str = ""
    args: tuple[str, ...] = ()  # all of them: no agent adds one
    env: dict[str, str] = field(default_factory=dict)  # ENV_VAR -> secret name
    set_env: dict[str, str] = field(default_factory=dict)  # ENV_VAR -> text that isn't secret
    pass_env: tuple[str, ...] = ()
    real_home: bool = False
    description: str = ""
    allow_tools: tuple[str, ...] = ()  # if set, a tool's name must match one of these in full
    deny_tools: tuple[str, ...] = ()  # and may match none of these anywhere
    url: str = ""  # Streamable HTTP
    secret: str = ""  # the one key it takes, a [secrets] name or ENTRY.KEY
    locked: bool = False  # as a secret's, for the server itself

    @property
    def takes(self) -> list[str]:
        return [self.secret] if self.url else sorted(set(self.env.values()))

    def allows(self, tool: Any) -> bool:
        """Whether an agent gets this tool. As with a command's arguments: an allow pattern has to
        match all of the name, and a deny pattern any part, or any of what odd letters stand for."""
        if not isinstance(tool, str):
            return False
        if self.allow_tools and not any(re.fullmatch(p, tool) for p in self.allow_tools):
            return False
        names = {tool, unicodedata.normalize("NFKC", tool)}
        return not any(re.search(p, name) for p in self.deny_tools for name in names)


def sets_variable(command: CommandSpec, var: str) -> bool:
    """Whether `var` is a variable mi sets or passes for the command, so a key of its env
    file handed over as one would replace it (an accident guard, S2). Without case, since
    Windows variables have none, and so are the loader's LD_ and DYLD_ variables."""
    upper = var.upper()
    taken = (*MI_ENV_KEYS, *BASE_ENV_KEYS, *command.pass_env, *command.env)
    return upper in {t.upper() for t in taken} or upper.startswith(("LD_", "DYLD_"))


@dataclass(frozen=True)
class RuntimeConfig:
    backend: str = "llamacpp"
    model: str = ""  # registry id; empty = the installed default
    model_sources: str = "official"
    ctx: int = 4096
    threads: int = 0
    gpu: str = "auto"  # "auto" | "cpu"
    idle_unload_seconds: int = 300
    require_containment: str = "none"  # "none" | "network" | "network+filesystem"
    llama_server: str = ""  # explicit binary path; empty = installed one
    ollama_binary: str = "ollama"


@dataclass(frozen=True)
class SecurityConfig:
    exposure_mode: str = "reference"
    confirm_all: bool = False
    scrub_high_entropy: str = "redact"
    # copy, move and compare are opt-in: an agent may read the file a key lands in, and
    # compare tests guesses. keys shows names only; set writes what the user types.
    agent_envfile_ops: tuple[str, ...] = ("keys", "set")
    # an agent may ask for a key, which the user types into a dialog that shows where it may
    # go (docs/sdlc/ask-for-a-key/spec.md K1)
    agent_request_secret: bool = True
    # an agent may write a request itself, and mi sends it with a key (direct-calls C)
    agent_call_api: bool = True
    # and the arguments of a configured command (docs/sdlc/next-asks/spec.md C)
    agent_call_command: bool = True
    # and the SQL that reads one of the [databases] (next-asks Q)
    agent_query_db: bool = True
    # and one of the [mail] mailboxes, to read it and, where it has `drafts`, to leave a draft
    agent_read_mail: bool = True
    # what is recorded each time a key is used (docs/sdlc/direct-calls/spec.md U5): "path", the
    # URL without its query; "site", only the site; "off"
    record_uses: str = "path"


@dataclass(frozen=True)
class LimitsConfig:
    task_seconds: int = 180
    model_seconds: int = 60
    http_seconds: int = 20
    http_max_bytes: int = 1024 * 1024
    command_output_bytes: int = 64 * 1024
    max_steps: int = 6
    queue_seconds: int = 120
    confirm_seconds: int = 60  # how long a question stays open. No answer is a no


@dataclass(frozen=True)
class ToolsConfig:
    insecure_http_hosts: tuple[str, ...] = ()
    allow_private_hosts: tuple[str, ...] = ()
    enabled_plugins: tuple[str, ...] = ()
    # "host:port" -> "sha256:<hex>": the one certificate mi accepts from that server
    # (docs/sdlc/next-asks/spec.md T). parse() writes each server one way (policy.server_of)
    certs: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class ServerConfig:
    host: str = "127.0.0.1"
    port: int = 8765


@dataclass(frozen=True)
class Config:
    runtime: RuntimeConfig = field(default_factory=RuntimeConfig)
    security: SecurityConfig = field(default_factory=SecurityConfig)
    limits: LimitsConfig = field(default_factory=LimitsConfig)
    tools: ToolsConfig = field(default_factory=ToolsConfig)
    server: ServerConfig = field(default_factory=ServerConfig)
    secrets: dict[str, SecretSpec] = field(default_factory=dict)
    commands: dict[str, CommandSpec] = field(default_factory=dict)
    stores: dict[str, dict[str, Any]] = field(default_factory=dict)
    path: Path | None = None
    envfiles: dict[str, EnvFileSpec] = field(default_factory=dict)
    # the file as it was when it was read, so a running mi can tell that it changed (K0)
    stamp: str | None = field(default=None, compare=False)
    # set in what clients.py makes of a config for a client: the name the user gave it, and all
    # of the config, for a check that has to know of the entries the client may not
    client: str = ""
    whole: Config | None = field(default=None, repr=False, compare=False)
    databases: dict[str, DatabaseSpec] = field(default_factory=dict)
    mail: dict[str, MailSpec] = field(default_factory=dict)
    mcp_servers: dict[str, McpServerSpec] = field(default_factory=dict)

    def key_file(self, name: str) -> bool:
        """Whether a secret is a private key from a file, which nobody can type into a dialog."""
        spec = self.secrets.get(name)
        swapped = spec is not None and spec.exchange is not None and spec.exchange.key_file
        return swapped or any(c.ssh and c.ssh.key == name for c in self.commands.values())

    def model_visible(self, secret: SecretSpec) -> bool:
        if secret.model_visible is not None:
            return secret.model_visible
        return self.security.exposure_mode == "direct"


# --------------------------------------------------------------------------- loading


def _table(value: Any, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ConfigError(f"{where}: must be a table")
    return value


def _pick(table: dict[str, Any], where: str, allowed: set[str]) -> dict[str, Any]:
    unknown = sorted(set(_table(table, where)) - allowed)
    if unknown:
        likely = [difflib.get_close_matches(key, sorted(allowed), 1, 0.75) for key in unknown]
        meant = ", ".join(dict.fromkeys(name for found in likely for name in found))
        raise ConfigError(f"{where}: unknown key(s) {_quoted(str(unknown))} in mi {__version__}"
                          + (f". Did you mean {meant}?" if meant else ""), unknown=True)  # fmt: skip
    return table


def _entry(section: str, name: str) -> str:
    """Where an entry is, for a message. Refuses a name that none can have."""
    if not NAME_RE.fullmatch(name):
        raise ConfigError(f"{section}.{_quoted(name)}: {NAMES}")
    return f"{section}.{name}"


def _choice(value: Any, where: str, options: tuple[str, ...]) -> str:
    if value not in options:
        raise ConfigError(
            f"{where}: must be one of {list(options)}, got {_quoted(repr(value))}", unknown=True
        )
    return value


def _int(value: Any, where: str, lo: int, hi: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not lo <= value <= hi:
        raise ConfigError(f"{where}: must be an integer in [{lo}, {hi}]")
    return value


def _strs(value: Any, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{where}: must be a list of strings")
    return tuple(value)


def _section(cls, raw: dict[str, Any], where: str):
    fields = {f.name: f for f in dataclasses.fields(cls)}
    data = _pick(raw, where, set(fields))
    values = {}
    for key, value in data.items():
        f = fields[key]
        if f.default is not dataclasses.MISSING:
            default = f.default
        elif f.default_factory is not dataclasses.MISSING:
            default = f.default_factory()
        else:
            default = ""  # required fields in these dataclasses are all strings
        if key == "confirm" and cls in (SecretSpec, EnvFileSpec):
            if not isinstance(value, bool) and value != "changes":
                raise ConfigError(f'{where}.{key}: must be true, false or "changes"', unknown=True)
        elif default is None:  # optional bool (e.g. model_visible)
            if not isinstance(value, bool):
                raise ConfigError(f"{where}.{key}: must be true or false")
        elif isinstance(default, bool):
            if not isinstance(value, bool):
                raise ConfigError(f"{where}.{key}: must be true or false")
        elif isinstance(default, int):
            value = _int(value, f"{where}.{key}", 0, 10**9)
        elif isinstance(default, tuple):
            value = _strs(value, f"{where}.{key}")
        elif isinstance(default, str) and not isinstance(value, str):
            raise ConfigError(f"{where}.{key}: must be a string")
        values[key] = value
    for key, f in fields.items():  # an entry saved before its `ref` was typed
        if f.default is f.default_factory is dataclasses.MISSING and key not in values:
            raise ConfigError(f"{where}.{key}: is needed")
    return cls(**values)


def _named(cls, name: str, raw: dict[str, Any], where: str):
    """A [secrets], [envfiles], [commands] or [mcp_servers] table: its own name is the table's key, so a
    `name` inside it is refused rather than allowed to rename what the config calls `name`."""
    if "name" in _table(raw, where):
        raise ConfigError(f"{where}: unknown key(s) ['name']")
    return _section(cls, {"name": name, **raw}, where)


def _plain_http_allowed(host: str, tools: ToolsConfig) -> str:
    """What lets mi send a key to this host over plain http, ready for the config. A server of the user's own needs
    two settings, and the second would otherwise come up only at the first call."""
    from mi_bot.policy import looks_local  # policy reads this module

    def line(setting: str) -> str:
        # with what is listed now, but for this host with a port, which does nothing
        now = [h for h in getattr(tools, setting) if h.rpartition(":")[0].strip("[]") != host]
        hosts = ", ".join(json.dumps(h) for h in dict.fromkeys([*now, host]))
        return f"\n  {setting} = [{hosts}]"

    return ("\n  [tools]" + line("insecure_http_hosts")
            + (line("allow_private_hosts") if looks_local(host) else ""))  # fmt: skip


def validate_url_prefix(url: str, tools: ToolsConfig, where: str) -> None:
    parts = urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise ConfigError(f"{where}: {_quoted(repr(url))} is not an absolute http(s) URL")
    if parts.scheme == "http" and parts.hostname not in tools.insecure_http_hosts:
        raise ConfigError(
            f"{where}: {_quoted(repr(url))} uses plain http, and secrets only travel over https. To allow it for a "
            "server of your own, set this in mi's config (`mi config path`), in the [tools] that is there if there is "
            f"one. A host is listed without its port:{_quoted(_plain_http_allowed(parts.hostname, tools))}"
        )
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ConfigError(
            f"{where}: {_quoted(repr(url))} must not contain credentials, query or fragment"
        )


def _certs(raw: Any) -> dict[str, str]:
    """[tools.certs], with each server spelled as a lookup spells it."""
    from mi_bot.policy import PolicyError, server_of, split_url  # policy reads this module

    certs: dict[str, str] = {}
    for key, pin in _table(raw, "tools.certs").items():
        where = f"tools.certs.{_quoted(repr(key))}"
        try:
            parts = split_url(f"https://{key}")
            server = server_of(f"https://{key}")
            named = bool(parts.port) and not (parts.path or parts.query or parts.fragment)
        except (PolicyError, ValueError):
            named = False
        if not named:
            raise ConfigError(f'{where}: must be "host:port", such as "pve.lan:8006"')
        if server in certs:
            raise ConfigError(f"{where}: {_quoted(server)} is there twice")
        if not isinstance(pin, str) or not re.fullmatch(r"sha256:[0-9A-Fa-f]{64}", pin):
            raise ConfigError(f'{where}: must be "sha256:" and 64 hex digits, a certificate\'s '
                              "fingerprint (`mi certs add` writes it)")  # fmt: skip
        certs[server] = pin.lower()
    return certs


def _secret(
    name: str, raw: dict[str, Any], tools: ToolsConfig, commands: dict[str, CommandStore]
) -> SecretSpec:
    where = _entry("secrets", name)
    if name in ("cookie", "overflow") or name.startswith("issued_"):
        raise ConfigError(f"{where}: the name {name!r} is reserved for values mi registers itself")
    limits = {
        k: v for k in ("max_changes", "max_uses") if (v := _table(raw, where).get(k)) is not None
    }
    rest = {k: v for k, v in raw.items() if k != "exchange" and k not in limits}
    spec = _named(SecretSpec, name, rest, where)
    for limit, text in limits.items():
        if (found := caps.read(text)) is None:
            raise ConfigError(f'{where}.{limit}: is how often the key may be used, such as "20/day" or "5/hour", or a list '
                              f"of one of each, with a number from 1 to {caps.MOST:,}")  # fmt: skip
        spec = dataclasses.replace(spec, **{limit: found})
    _check_ref(spec.ref, f"{where}.ref", commands)
    _check_use(spec, where, tools)
    return _exchanged(spec, raw["exchange"], where, tools) if "exchange" in raw else spec


def _exchanged(spec: SecretSpec, raw: Any, where: str, tools: ToolsConfig) -> SecretSpec:
    """The secret with its [secrets.NAME.exchange]. Its value may go to that one address, so
    what else a config can do with a value is refused here (next-asks X1)."""
    if set(spec.inject) != {"auth"}:
        raise ConfigError(
            f'{where}.inject: a key that is swapped for a token goes in ["auth"] only'
        )
    if spec.model_visible:
        raise ConfigError(
            f"{where}.model_visible: a key that is swapped for a token is never shown"
        )
    at, where = where, f"{where}.exchange"
    kind = _choice(_table(raw, where).get("type"), f"{where}.type", tuple(SETTINGS))
    if not spec.allow_urls and kind != REFRESH:  # a sign-in can be for a mailbox alone ([mail])
        raise ConfigError(f"{at}.allow_urls: is needed: where mi may send the token")
    needed, optional = SETTINGS[kind]
    given = dict(_pick(raw, where, {"type", *needed, *optional}))
    for key in ("app_id", "installation_id"):  # both look like numbers, and may be written as one
        if isinstance(given.get(key), int) and not isinstance(given[key], bool):
            given[key] = str(given[key])
    allowed = _table(given.pop("permissions", {}), f"{where}.permissions")
    how = _section(Exchange, given, where)
    how = dataclasses.replace(how, permissions=tuple(allowed.items()))
    for key in needed:
        if not getattr(how, key):
            raise ConfigError(f"{where}.{key}: is needed")
    if "redirect_port" in given:
        _int(given.pop("redirect_port"), f"{where}.redirect_port", 1024, 65535)
    for key, value in given.items():
        if not all(
            text and text.isprintable() for text in ([value] if isinstance(value, str) else value)
        ):
            raise ConfigError(f"{where}.{key}: is empty, or has a character that isn't printable")
    _choice(how.client_auth, f"{where}.client_auth", ("body", "basic"))
    if how.installation_id and not re.fullmatch(r"[0-9]+", how.installation_id):
        raise ConfigError(f"{where}.installation_id: is a number")
    if any("/" in repository for repository in how.repositories):
        raise ConfigError(f"{where}.repositories: are names without their owner")
    for name, level in allowed.items():
        _choice(level, f"{where}.permissions.{_quoted(name)}", ("read", "write", "admin"))
    if any(" " in scope for scope in how.scopes):
        raise ConfigError(f"{where}.scopes: is a list with one scope in each text")
    _exchange_url(
        how.token_url or how.api_url, f"{where}.{'token' if how.token_url else 'api'}_url", tools
    )
    if how.auth_url:
        _exchange_url(how.auth_url, f"{where}.auth_url", tools)
    return dataclasses.replace(spec, exchange=how, model_visible=False)  # in direct mode too


def _client_secret(spec: SecretSpec, secrets: dict[str, SecretSpec]) -> SecretSpec:
    """A sign-in whose `client_secret` names another secret, with that one's reference: a client
    (clients.py) gets a config without the other one."""
    how = spec.exchange
    if how is None or not how.client_secret:
        return spec
    other = secrets.get(how.client_secret)
    # what it says isn't repeated: it may be the secret itself
    if other is None or other.exchange or other.ref == spec.ref:
        raise ConfigError(f"secrets.{spec.name}.exchange.client_secret: is the name of another secret in this "
                          "file, which has no exchange and a ref of its own")  # fmt: skip
    return dataclasses.replace(spec, exchange=dataclasses.replace(how, client_ref=other.ref))


def _exchange_url(url: str, where: str, tools: ToolsConfig) -> None:
    """An address of an exchange. It may have a query, as some have (`?tenant=...`)."""
    from mi_bot.policy import PolicyError, server_of  # policy reads this module

    validate_url_prefix(url.partition("?")[0], tools, where)
    try:
        server_of(url)
        plain = url.isascii() and "#" not in url
    except (PolicyError, ValueError):
        plain = False
    if not plain:
        raise ConfigError(f"{where}: {_quoted(repr(url))} isn't an address that mi can send to")


def _check_ref(ref: str, where: str, commands: dict[str, CommandStore]) -> None:
    schemes = (*STORE_SCHEMES, *commands)
    scheme, named, _ = ref.partition("://")
    if not named or scheme not in schemes:
        raise ConfigError(
            f"{where}: must start with one of {[s + '://' for s in schemes]} (`mi stores add` "
            "and [stores.command.NAME] add one)"
        )
    _command_ref(ref, where, commands)
    if scheme == "dotenv":
        try:
            parse_dotenv_ref(ref)
        except SecretNotFound as exc:
            raise ConfigError(f"{where}: {exc}") from None


def _check_use(spec, where: str, tools: ToolsConfig) -> None:
    """Where a secret may go and how it is sent: a secret, an [envfiles] entry, or one key."""
    for slot in spec.inject:
        _choice(slot, f"{where}.inject", INJECT_SLOTS)
    for entry in spec.allow_urls:
        method, url = split_entry(entry)
        # urlsplit drops a leading space, and the URL would then never match
        if (method or not entry.startswith(("https://", "http://"))) and re.search(r"\s", url):
            raise ConfigError(
                f"{where}.allow_urls: {_quoted(repr(entry))} is not a URL, or one method, one space and a URL "
                f"(such as 'GET https://api.github.com/'; methods: {', '.join(ENTRY_METHODS)})"
            )
        validate_url_prefix(url, tools, f"{where}.allow_urls")
    # A secret with no allow_urls can still be used, but only through [commands] env.
    if not _AUTH.fullmatch(spec.auth):
        raise ConfigError(
            f"{where}.auth: must be 'bearer', 'basic', 'header:<Name>' or 'query:<name>'"
        )
    kind, name = place_of(spec.auth)
    if kind == "header" and steers(name):
        raise ConfigError(f"{where}.auth: a key can't go in the {_quoted(name)} header, which says how or "
                          "where the request itself goes")  # fmt: skip
    if kind == "query" and any(split_entry(e)[0] == GRAPHQL_READ for e in spec.allow_urls):
        raise ConfigError(f"{where}.auth: a GRAPHQL-READ address takes no key in its URL, since "
                          "some servers go by that before the body")  # fmt: skip
    prefix = spec.auth_prefix
    if prefix and not spec.auth.startswith("header:"):
        raise ConfigError(f"{where}.auth_prefix: goes with auth = 'header:<Name>'")
    if prefix and name.lower() == "cookie":
        raise ConfigError(f"{where}.auth_prefix: the Cookie header takes none")
    if len(prefix) > MAX_PREFIX or not (prefix.isascii() and prefix.isprintable()):
        raise ConfigError(
            f"{where}.auth_prefix: is at most {MAX_PREFIX} printable ASCII characters"
        )
    _choice(spec.response, f"{where}.response", ("full", "status"))


def _no_overlap(secrets: dict[str, SecretSpec], envfiles: dict[str, EnvFileSpec]) -> None:
    """A file is one entry's, and a dotenv:// secret may not name a key in it: the key would
    be offered twice, and one's URLs and confirm would bypass the other's."""
    seen: list[tuple[str, str]] = []
    for name, entry in envfiles.items():
        prior = next((n for n, path in seen if same_file(path, entry.path)), None)
        if prior is not None:
            raise ConfigError(f"envfiles.{name}.path: [envfiles.{prior}] already names this file")
        seen.append((name, entry.path))
    for name, spec in secrets.items():
        if spec.scheme == "dotenv":
            file = parse_dotenv_ref(spec.ref)[0]
            entry = next((n for n, path in seen if same_file(path, file)), None)
            if entry is not None:
                raise ConfigError(
                    f"secrets.{name}.ref: [envfiles.{entry}] already makes every key of this "
                    f"file a secret; give the key its own settings under [envfiles.{entry}] "
                    "keys instead"
                )


def _key_name(key: Any, where: str) -> str:
    if not isinstance(key, str) or not KEY_RE.match(key):
        raise ConfigError(
            f"{where}: {_quoted(repr(key))} is not a variable name (letters, digits, _; max 64)"
        )
    return key


def _envfile(
    name: str, raw: dict[str, Any], tools: ToolsConfig, secrets: dict[str, SecretSpec]
) -> EnvFileSpec:
    where = _entry("envfiles", name)
    if name in ("cookie", "overflow") or name.startswith("issued_"):
        raise ConfigError(f"{where}: the name {name!r} is reserved for values mi registers itself")
    if name in secrets:
        raise ConfigError(f"{where}: [secrets.{name}] already has this name")
    keys_raw = _table(raw, where).get("keys", {})
    own = keys_raw.values() if isinstance(keys_raw, dict) else ()
    if any(isinstance(table, dict) and "exchange" in table for table in (raw, *own)):
        raise ConfigError(f"{where}: a key of an env file can't have an exchange. Keep it somewhere "
                          "else, and give it a [secrets] entry of its own")  # fmt: skip
    if "only" in raw:  # a client's (clients.py)
        raise ConfigError(f"{where}: unknown key(s) ['only']")
    if not isinstance(keys_raw, dict):
        raise ConfigError(f"{where}.keys: must be a table of KEY = [urls] or KEY = {{ ... }}")
    rest = {k: v for k, v in raw.items() if k != "keys"}
    spec = _named(EnvFileSpec, name, rest, where)
    try:
        absolute = bool(spec.path) and Path(spec.path).expanduser().is_absolute()
    except RuntimeError:  # ~nosuchuser: pathlib can't find that home
        raise ConfigError(
            f"{where}.path: no home directory for {_quoted(spec.path.split('/')[0])}"
        ) from None
    if not absolute:
        raise ConfigError(f"{where}.path: must be an absolute path, or start with ~")
    _check_use(spec, where, tools)
    for key in spec.public_keys:
        _key_name(key, f"{where}.public_keys")
    keys: dict[str, dict[str, Any]] = {}
    for key, own in keys_raw.items():
        at = f"{where}.keys.{_quoted(_key_name(key, f'{where}.keys'))}"
        if isinstance(own, list):
            own = {"allow_urls": own}  # a list of URLs replaces the entry's for this key
        if not isinstance(own, dict):
            raise ConfigError(f"{at}: must be a list of URLs or a table")
        own = dict(own)  # parse() never changes its input
        _pick(own, at, set(KEY_SETTINGS))
        for field_name, value in own.items():
            if field_name in ("allow_urls", "inject"):
                own[field_name] = _strs(value, f"{at}.{field_name}")
            elif not isinstance(value, str):
                raise ConfigError(f"{at}.{field_name}: must be a string")
        keys[key] = dict(own)
    spec = dataclasses.replace(spec, keys=keys)
    for key in keys:
        _check_use(spec.key_spec(key), f"{where}.keys.{_quoted(key)}", tools)
    return spec


def is_batch_file(path: str, platform: str | None = None) -> bool:
    import sys

    # Windows ignores trailing dots and spaces in file names, so "x.bat. " is still a batch file.
    return (platform or sys.platform) == "win32" and path.rstrip(" .").lower().endswith(
        (".cmd", ".bat")
    )


# What a host key is, and what ssh calls it. Not a certificate's or a security key's: those need
# more than one line to be checked
HOST_KEYS = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa")  # fmt: skip
# Neither may begin with -, as an option does, or hold what ssh gives a meaning: @ in a host, % or ${ }
_HOST = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,252}|[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*")
_USER = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@+-]{0,127}")
# What a command on this machine has, and one on another can't
_LOCAL_ONLY = ("path", "env", "env_file", "stdin", "args_prefix", "pass_env", "real_home", "allow_args",
               "deny_args", "arg_count")  # fmt: skip


def host_key_blob(host_key: str) -> bytes:
    """The key itself, of a `host_key` that is its type and the key. ValueError for any other."""
    kind, _, text = host_key.partition(" ")
    blob = base64.b64decode(text, validate=True)
    size = len(kind)
    if kind not in HOST_KEYS or blob[: 4 + size] != size.to_bytes(4, "big") + kind.encode():
        raise ValueError("not a host key")
    return blob


def _ssh(raw: Any, where: str, secrets: dict[str, SecretSpec], envfiles: dict[str, EnvFileSpec]):
    spec = _section(SshSpec, raw, where)
    if not _HOST.fullmatch(spec.host):
        raise ConfigError(
            f"{where}.host: {_quoted(repr(spec.host))} is not a host's name or address"
        )
    if not _USER.fullmatch(spec.user):
        raise ConfigError(
            f"{where}.user: {_quoted(repr(spec.user))} is not a user's name that mi gives to ssh"
        )
    _int(spec.port, f"{where}.port", 1, 65535)
    host_key = " ".join(spec.host_key.split()[:2])  # a comment may follow, as in a .pub file
    try:
        host_key_blob(host_key)
    except ValueError:
        raise ConfigError(
            f'{where}.host_key: must be the type and the key on one line, such as "ssh-ed25519 AAAA...", '
            "of a type mi knows (`mi commands add-ssh` reads it from the server and writes it)"
        ) from None
    if bool(spec.key) == bool(spec.password):
        raise ConfigError(f"{where}: needs one of key and password: the name of a secret")
    _secret_name(spec.secret, f"{where}.{'key' if spec.key else 'password'}", secrets, envfiles)
    return dataclasses.replace(spec, host_key=host_key)


def _check_lines(spec: CommandSpec, raw: dict[str, Any], where: str) -> None:
    """S3 and S11: one way to say what may run, and no setting that would be ignored."""
    for key in ("allow_lines", "deny_lines", "ask_other"):
        if key in raw and ("allow_args" in raw or "arg_count" in raw):
            raise ConfigError(
                f"{where}.{key}: can't go with allow_args or arg_count: say what may run in one way"
            )
    if spec.ask_other and not spec.allow_lines:
        raise ConfigError(
            f"{where}.ask_other: is about what allow_lines doesn't list, and there is none"
        )
    if spec.ask_other and spec.confirm is False:
        raise ConfigError(
            f"{where}.confirm: ask_other asks, so it can't be false; leave confirm out"
        )


def _command(
    name: str,
    raw: dict[str, Any],
    secrets: dict[str, SecretSpec],
    envfiles: dict[str, EnvFileSpec] | None = None,
) -> CommandSpec:
    where = _entry("commands", name)
    env = _env(raw, where, secrets, envfiles or {})
    if "asks_directly" in raw:  # worked out below, so written here it would be ignored
        raise ConfigError(f"{where}: unknown key(s) ['asks_directly']")
    rest = {k: v for k, v in raw.items() if k not in ("env", "env_file", "stdin", "ssh")}
    if "ssh" in raw:
        for key in _LOCAL_ONLY:
            if key in raw:
                raise ConfigError(f"{where}.{key}: can't go with ssh: the command runs on another machine, and "
                                  "gets no more than its line")  # fmt: skip
        rest["path"] = ""
    spec = _named(CommandSpec, name, rest, where)
    if "ssh" not in raw:
        _program(spec.path, where)
    _patterns(spec.allow_args + spec.deny_args + spec.allow_lines + spec.deny_lines, where)
    _int(spec.timeout_seconds, f"{where}.timeout_seconds", 1, 600)
    if "arg_count" in raw:
        _int(spec.arg_count, f"{where}.arg_count", 0, 32)
    _check_lines(spec, raw, where)
    spec = dataclasses.replace(spec, env=env)
    if "ssh" in raw:
        # what no line lists is asked about whoever wrote it: over SSH it can be anything (S3)
        asks = not spec.allow_lines if spec.confirm is None else spec.confirm
        ssh = _ssh(raw["ssh"], f"{where}.ssh", secrets, envfiles or {})
        return dataclasses.replace(spec, ssh=ssh, confirm=asks, asks_directly=asks)
    use = _env_file_use(raw["env_file"], spec, envfiles or {}) if "env_file" in raw else None
    stdin, prompt = raw.get("stdin"), None
    if isinstance(stdin, dict) and stdin:  # a typed value (P2)
        prompt = _pick(stdin, f"{where}.stdin", {"prompt"}).get("prompt")
        if not isinstance(prompt, str) or not ENV_NAME_RE.match(prompt):
            raise ConfigError(
                f"{where}.stdin.prompt: must be the variable name the value is for, such as "
                '"ANTHROPIC_API_KEY"'
            )
        stdin = None
    elif stdin is not None:
        if not isinstance(stdin, str) or not stdin:
            raise ConfigError(
                f'{where}.stdin: must name one secret, such as "myapp.API_KEY" (one value only), '
                'or be { prompt = "KEY" } for a value typed each run'
            )
        _secret_name(stdin, f"{where}.stdin", secrets, envfiles or {})
    if raw.get("stdin") is not None:
        if use is not None and use.via == "stdin":
            raise ConfigError(
                f'{where}.stdin: env_file with via = "stdin" is already the program\'s stdin'
            )
    if any(ENV_FILE_MARK in arg for arg in spec.args_prefix):
        if use is None or use.via != "stdin":
            raise ConfigError(
                f'{where}.args_prefix: {ENV_FILE_MARK} needs env_file with via = "stdin" '
                "(it becomes /dev/stdin, where the program reads the file)"
            )
        if sys.platform == "win32":
            raise ConfigError(f"{where}.args_prefix: {ENV_FILE_MARK} has no /dev/stdin on Windows")
    if prompt is not None and spec.confirm is False:
        raise ConfigError(
            f"{where}.confirm: stdin's prompt asks for the value before each run, so it can't "
            "be false; leave confirm out"
        )
    if spec.confirm is None:  # a prompt's value dialog is its confirmation (P3)
        confirm = stdin is not None or prompt is not None or spec.real_home
    else:
        confirm = spec.confirm
    # an agent may give it any argument, and nobody said that it needn't ask (next-asks C3)
    limited = spec.allow_args or spec.allow_lines or spec.arg_count == 0
    anything = spec.confirm is None and not limited
    return dataclasses.replace(
        spec, env_file=use, stdin=stdin, stdin_prompt=prompt, confirm=confirm,
        asks_directly=confirm or anything,
    )  # fmt: skip


def _env(
    raw: Any, where: str, secrets: dict[str, SecretSpec], envfiles: dict[str, EnvFileSpec]
) -> dict[str, str]:
    """The `env` of a program: which variable gets which secret."""
    env = _table(raw, where).get("env", {})
    if not isinstance(env, dict):
        raise ConfigError(f'{where}.env: must be a table of ENV_VAR = "secret_name"')
    for var, secret in env.items():
        if not ENV_NAME_RE.match(var):
            raise ConfigError(
                f"{where}.env: {_quoted(repr(var))} is not a valid environment variable name"
            )
        _secret_name(secret, f"{where}.env.{_quoted(var)}", secrets, envfiles)
    return dict(env)


def _program(path: str, where: str) -> None:
    if is_batch_file(path):
        raise ConfigError(
            f"{where}.path: .cmd/.bat files are run through cmd.exe, which re-parses arguments "
            "(& | % ^) and expands %VARIABLES% from the injected environment; point at the .exe"
        )
    if not Path(path).is_absolute():
        raise ConfigError(f"{where}.path: must be an absolute path (no PATH lookup at runtime)")


def _patterns(patterns: tuple[str, ...], where: str) -> None:
    for pattern in patterns:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ConfigError(f"{where}: bad regex {_quoted(f'{pattern!r}: {exc}')}") from None


def _mcp_server(
    name: str,
    raw: dict[str, Any],
    secrets: dict[str, SecretSpec],
    envfiles: dict[str, EnvFileSpec],
    tools: ToolsConfig,
) -> McpServerSpec:
    where = _entry("mcp_servers", name)
    if "url" in _table(raw, where):
        return _mcp_site(name, raw, secrets, envfiles, tools)
    if "secret" in raw:
        raise ConfigError(f"{where}.secret: goes with url. A program gets its keys in env")
    env, plain = _env(raw, where, secrets, envfiles), raw.get("set_env", {})
    if not isinstance(plain, dict) or not all(isinstance(text, str) for text in plain.values()):
        raise ConfigError(f'{where}.set_env: must be a table of ENV_VAR = "text"')
    rest = {k: v for k, v in raw.items() if k not in ("env", "set_env")}
    spec = _named(McpServerSpec, name, rest, where)
    _program(spec.path, where)
    _patterns(spec.allow_tools + spec.deny_tools, where)
    # without case: Windows' variables have none
    taken = {var.upper() for var in (*MI_ENV_KEYS, *BASE_ENV_KEYS, *spec.pass_env, *env)}
    for var in plain:
        if not ENV_NAME_RE.fullmatch(var):
            raise ConfigError(
                f"{where}.set_env: {_quoted(repr(var))} is not a valid environment variable name"
            )
        if var.upper() in taken:
            raise ConfigError(f"{where}.set_env: {_quoted(var)} is set already: by env or pass_env, or by mi "
                              "itself (PATH, HOME, the temp dirs, the language)")  # fmt: skip
    return dataclasses.replace(spec, env=env, set_env=dict(plain))


def _mcp_site(
    name: str,
    raw: dict[str, Any],
    secrets: dict[str, SecretSpec],
    envfiles: dict[str, EnvFileSpec],
    tools: ToolsConfig,
) -> McpServerSpec:
    """An MCP server at an address. Whether its key may go there is checked when it does."""
    where = f"mcp_servers.{name}"
    _pick(
        raw,
        f"{where} (with url)",
        {"url", "secret", "description", "allow_tools", "deny_tools", "locked"},
    )
    spec = _named(McpServerSpec, name, raw, where)
    try:  # the query is the server's own setting, such as ?profile=work
        bare = urlsplit(spec.url)._replace(query="").geturl()
    except ValueError:  # "https://[x/"
        bare = ""
    validate_url_prefix(bare, tools, f"{where}.url")
    if not (spec.url.isascii() and spec.url.isprintable()) or " " in spec.url:
        raise ConfigError(f"{where}.url: must be written as it is sent, in plain letters")
    entry = split_key(spec.secret)
    if entry is not None:
        _secret_name(spec.secret, f"{where}.secret", secrets, envfiles)
    elif spec.secret not in secrets:  # one with an exchange is fine: mi sends its token
        raise ConfigError(
            f"{where}.secret: must name one secret, and {_quoted(repr(spec.secret))} is none"
        )
    _patterns(spec.allow_tools + spec.deny_tools, where)
    if entry is None:
        _countable(secrets[spec.secret], f"{where}.secret", "an MCP server")
    return spec


def _secret_name(
    secret: Any, where: str, secrets: dict[str, SecretSpec], envfiles: dict[str, EnvFileSpec]
) -> None:
    """A secret a command or an MCP server names, in `env` or `stdin`: a [secrets] name, or
    NAME.KEY for one key of an [envfiles] entry (the key is read at task time)."""
    key = split_key(secret) if isinstance(secret, str) else None
    if key is not None:
        if key[0] not in envfiles or not KEY_RE.match(key[1]):
            raise ConfigError(
                f"{where}: {_quoted(repr(secret))} is not an [envfiles] entry's NAME.KEY"
            )
    elif not isinstance(secret, str) or secret not in secrets:
        raise ConfigError(f"{where}: unknown secret {_quoted(repr(secret))}")
    elif secrets[secret].exchange:
        program = "an MCP server" if where.startswith("mcp_servers.") else "a command"
        raise ConfigError(f"{where}: {secret} is swapped for a token when mi sends a request, and "
                          f"{program} would get the key itself")  # fmt: skip
    if where.startswith("mcp_servers.") and key is None:
        _countable(secrets[secret], where, "an MCP server")


def _countable(secret: SecretSpec, where: str, who: str) -> None:
    """A limit that mi couldn't keep is refused, rather than one that isn't there (key-caps C8)."""
    if secret.max_changes or secret.max_uses:
        raise ConfigError(f"{where}: {secret.name} has a limit (max_changes or max_uses), and mi can't count how often "
                          f"{who} uses it. Take the limit off, or use another key here")  # fmt: skip


def _env_file_use(raw: Any, command: CommandSpec, envfiles: dict[str, EnvFileSpec]) -> EnvFileUse:
    where = f"commands.{command.name}.env_file"
    if not isinstance(raw, dict):
        raise ConfigError(f'{where}: must be a table, e.g. {{ file = "NAME", via = "stdin" }}')
    _pick(raw, where, {"file", "via", "keys"})
    if not isinstance(raw.get("file"), str) or raw["file"] not in envfiles:
        raise ConfigError(f"{where}.file: must name an [envfiles] entry")
    if "via" not in raw:
        raise ConfigError(f'{where}.via: required: "stdin" or "env"')
    via = _choice(raw["via"], f"{where}.via", ("stdin", "env"))
    if "keys" not in raw:
        return EnvFileUse(raw["file"], via)
    if via != "env":
        raise ConfigError(f'{where}.keys: only with via = "env" (stdin hands over the whole file)')
    keys = _strs(raw["keys"], f"{where}.keys")
    if not keys:
        raise ConfigError(f"{where}.keys: list at least one key, or leave keys out for every key")
    for key in keys:
        if sets_variable(command, _key_name(key, f"{where}.keys")):
            raise ConfigError(
                f"{where}.keys: {_quoted(key)} would replace a variable mi sets for the command "
                "(PATH, HOME, the temp dirs, its pass_env and env, LD_* and DYLD_*)"
            )
    return EnvFileUse(raw["file"], via, tuple(dict.fromkeys(keys)))


def _database(
    name: str, raw: dict[str, Any], commands: dict[str, CommandStore], taken: Iterable[str]
) -> DatabaseSpec:
    where = _entry("databases", name)
    if name in taken:  # the record of uses goes by the name alone
        raise ConfigError(f"{where}: a secret or an env file already has this name")
    spec = _named(DatabaseSpec, name, raw, where)
    _check_ref(spec.ref, f"{where}.ref", commands)
    _int(spec.max_rows, f"{where}.max_rows", 1, 10_000)
    _int(spec.timeout_seconds, f"{where}.timeout_seconds", 1, 600)
    return spec


# ann@example.com, or @example.com for everybody there, and no *, which would look as if it worked. Not for a domain below it: that can be somebody else's
_SENDER = re.compile(
    r"(?:[A-Za-z0-9.!#$%&'+/=?^_`{|}~-]{1,64})?@(?=.{1,253}\Z)(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z0-9-]{2,63}"
)


def _mail(
    name: str, raw: dict[str, Any], secrets: dict[str, SecretSpec], taken: Iterable[str]
) -> MailSpec:
    where = _entry("mail", name)
    if name in taken:  # the record of uses goes by the name alone
        raise ConfigError(f"{where}: a secret, an env file or a database already has this name")
    spec = _named(MailSpec, name, raw, where)
    try:
        ipaddress.ip_address(spec.host)
    except ValueError:
        if not re.fullmatch(
            r"(?=.{1,253}\Z)[A-Za-z0-9_-]{1,63}(?:\.[A-Za-z0-9_-]{1,63})*", spec.host
        ):
            raise ConfigError(f"{where}.host: must be the mail server's name alone, such as "
                              '"imap.example.com"') from None  # fmt: skip
    _int(spec.port, f"{where}.port", 1, 65535)
    _int(spec.since_days, f"{where}.since_days", 1, 36_500)
    _int(spec.max_messages, f"{where}.max_messages", 1, 100)
    if not 1 <= len(spec.folders) <= 50:
        raise ConfigError(f"{where}.folders: lists 1 to 50 folders")
    texts = {"user": [spec.user], "folders": spec.folders, "drafts": [spec.drafts or "-"]}
    for key, values in texts.items():
        if not all(v and len(v) <= 250 and v.isprintable() and v == v.strip() for v in values):
            raise ConfigError(
                f"{where}.{key}: is empty, too long, or has a character that isn't printable"
            )
    if len({_folder(folder) for folder in spec.folders}) < len(spec.folders):
        raise ConfigError(f"{where}.folders: names a folder twice")
    if "senders" in raw:
        if (
            not 1 <= len(spec.senders) <= 50
        ):  # an empty list would read like nobody, and mean anybody
            raise ConfigError(
                f"{where}.senders: lists 1 to 50 senders. Leave it out for mails from anybody"
            )
        if not all(_SENDER.fullmatch(sender) for sender in spec.senders):
            raise ConfigError(f'{where}.senders: each is an address, "ann@example.com", or a whole domain, '
                              '"@example.com", in plain letters')  # fmt: skip
        spec = dataclasses.replace(spec, senders=tuple(dict.fromkeys(map(str.lower, spec.senders))))
    if bool(spec.password) == bool(spec.sign_in):
        raise ConfigError(f"{where}: needs `password` or `sign_in`, and not both: the name of a secret in "
                          "this file, never the password itself")  # fmt: skip
    # what it says isn't repeated: it may be the password itself
    key, secret = ("password" if spec.password else "sign_in"), secrets.get(spec.secret)
    if secret is None:
        raise ConfigError(f"{where}.{key}: is the name of a secret in this file, and there is none of that "
                          "name. (Never write the password itself here)")  # fmt: skip
    _countable(secret, f"{where}.{key}", "a mailbox")
    if bool(secret.exchange and secret.exchange.signed_in) != bool(spec.sign_in) or (
        secret.exchange and not spec.sign_in
    ):
        raise ConfigError(f"{where}.{key}: " + (
            "is a secret from `mi secrets login`, with an exchange of the type refresh_token" if spec.sign_in
            else "is a secret without an exchange. For a sign-in with a browser, use sign_in"))  # fmt: skip
    return spec


def _folder(name: str) -> str:
    """How a folder's name is compared: INBOX is one in any case (RFC 3501, 5.1), and no other is."""
    return "INBOX" if name.upper() == "INBOX" else name


def _command_stores(raw: Any) -> dict[str, CommandStore]:
    """[stores.command.NAME]: a program that prints one value (next-asks S)."""
    stores = {}
    for name, options in _table(raw, "stores.command").items():
        where = _entry("stores.command", name)
        if name in (*STORE_SCHEMES, "envfile"):  # it would answer for the real one
            raise ConfigError(f"{where}: mi already has {name}:// references; use another name")
        store = _named(CommandStore, name, options, where)
        if not store.argv or not Path(store.argv[0]).is_absolute():
            raise ConfigError(f"{where}.argv: must start with the program's absolute path (no PATH "
                              "lookup at runtime)")  # fmt: skip
        if is_batch_file(store.argv[0]):
            raise ConfigError(
                f"{where}.argv: .cmd/.bat files are run through cmd.exe, which re-parses arguments "
                "(& | % ^); point at the .exe"
            )
        args = store.argv[1:]
        if not any("{path}" in arg for arg in args):  # every reference would get one value
            raise ConfigError(f"{where}.argv: an argument after the program must have {{path}}")
        if store.json_field and any("{field}" in arg for arg in args):
            raise ConfigError(f"{where}.json_field: mi takes the #field out of the JSON itself, so "
                              "argv can't have {field}")  # fmt: skip
        if not all(ENV_NAME_RE.fullmatch(var) for var in store.pass_env):  # not quoted: NAME=value?
            raise ConfigError(f"{where}.pass_env: must be names of variables, without values")
        _int(store.timeout_seconds, f"{where}.timeout_seconds", 1, 120)
        stores[name] = store
    return stores


def _command_ref(ref: str, where: str, commands: dict[str, CommandStore]) -> None:
    """Refuse a reference its command store couldn't run, before a task is the first to."""
    if store := commands.get(ref.split("://", 1)[0]):
        try:
            store.filled(ref)
        except SecretNotFound as exc:
            raise ConfigError(f"{where}: {exc}") from None


def _bitwarden(raw: Any, commands: dict[str, CommandStore]) -> None:
    where = "stores.bitwarden"
    if not isinstance(raw, dict):
        raise ConfigError(f"{where}: must be a table")
    unknown = set(raw) - {"binary", "session_ref"}
    if unknown:
        raise ConfigError(f"{where}: unknown keys {_quoted(str(sorted(unknown)))}")
    ref = raw.get("session_ref", "")
    # "" means unset; anything else, falsy or not, must be a reference to another store.
    if not isinstance(ref, str) or (
        ref and not ("://" in ref and ref.split("://", 1)[0] in (*STORE_SCHEMES, *commands))
    ):
        raise ConfigError(
            f'{where}.session_ref: must be a reference to another store, e.g. "keychain://mi/bw-session"'
        )
    _command_ref(ref, f"{where}.session_ref", commands)


def parse(data: dict[str, Any], path: Path | None = None) -> Config:
    top = _pick(
        data,
        "config",
        {
            "runtime",
            "security",
            "limits",
            "tools",
            "server",
            "secrets",
            "envfiles",
            "commands",
            "stores",
            "databases",
            "mail",
            "mcp_servers",
        },  # fmt: skip
    )
    runtime = _section(RuntimeConfig, top.get("runtime", {}), "runtime")
    _choice(runtime.backend, "runtime.backend", ("llamacpp", "ollama"))
    _choice(runtime.model_sources, "runtime.model_sources", ("official", "official+community"))
    _choice(runtime.gpu, "runtime.gpu", ("auto", "cpu"))
    _choice(
        runtime.require_containment,
        "runtime.require_containment",
        ("none", "network", "network+filesystem"),
    )
    _int(runtime.ctx, "runtime.ctx", 1024, 131072)

    security = _section(SecurityConfig, top.get("security", {}), "security")
    _choice(security.exposure_mode, "security.exposure_mode", ("reference", "direct"))
    _choice(security.scrub_high_entropy, "security.scrub_high_entropy", ("redact", "warn", "off"))
    _choice(security.record_uses, "security.record_uses", ("path", "site", "off"))
    for op in security.agent_envfile_ops:
        _choice(op, "security.agent_envfile_ops", ENVFILE_OPS)

    limits = _section(LimitsConfig, top.get("limits", {}), "limits")
    _int(limits.max_steps, "limits.max_steps", 1, 12)
    _int(limits.confirm_seconds, "limits.confirm_seconds", 10, 3600)
    tools = _section(ToolsConfig, top.get("tools", {}), "tools")
    tools = dataclasses.replace(tools, certs=_certs(tools.certs))

    server = _section(ServerConfig, top.get("server", {}), "server")
    if server.host not in LOOPBACK_HOSTS:
        raise ConfigError("server.host: mi only listens on loopback (127.0.0.1 or localhost)")
    _int(server.port, "server.port", 1024, 65535)

    stores = _table(top.get("stores", {}), "stores")  # first: a secret may name one
    command_stores = _command_stores(stores.get("command", {}))
    _bitwarden(stores.get("bitwarden", {}), command_stores)
    raw_secrets = _table(top.get("secrets", {}), "secrets")
    secrets = {n: _secret(n, raw, tools, command_stores) for n, raw in raw_secrets.items()}
    secrets = {n: _client_secret(spec, secrets) for n, spec in secrets.items()}
    raw_envfiles = _table(top.get("envfiles", {}), "envfiles")
    envfiles = {name: _envfile(name, raw, tools, secrets) for name, raw in raw_envfiles.items()}
    _no_overlap(secrets, envfiles)
    raw_commands = _table(top.get("commands", {}), "commands")
    commands = {name: _command(name, raw, secrets, envfiles) for name, raw in raw_commands.items()}
    raw_databases = _table(top.get("databases", {}), "databases")
    databases = {name: _database(name, raw, command_stores, {*secrets, *envfiles})
                 for name, raw in raw_databases.items()}  # fmt: skip
    raw_mail = _table(top.get("mail", {}), "mail")
    mail = {name: _mail(name, raw, secrets, {*secrets, *envfiles, *databases})
            for name, raw in raw_mail.items()}  # fmt: skip
    raw_servers = _table(top.get("mcp_servers", {}), "mcp_servers")
    servers = {
        name: _mcp_server(name, raw, secrets, envfiles, tools) for name, raw in raw_servers.items()
    }
    return Config(
        runtime, security, limits, tools, server, secrets, commands, stores, path, envfiles,
        databases=databases, mail=mail, mcp_servers=servers,
    )  # fmt: skip


def file_stamp(path: Path) -> str | None:
    """What changes when the file's text does; None when there is no file. Its time and size
    wouldn't do: Windows' clock moves in steps, so a quick second save can keep both, and it
    may be the one that takes a secret away."""
    try:
        return _stamp(filelock.patiently(path.read_bytes))
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:  # no config's stamp: `load` is tried, and says so
        return f"unreadable ({type(exc).__name__})"


def _stamp(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def load(path: Path | None = None) -> Config:
    path = path or get_paths().config_file
    try:
        raw = filelock.patiently(path.read_bytes)  # what is parsed is what is stamped
    except (FileNotFoundError, NotADirectoryError):
        return Config(path=path)
    except OSError as exc:
        if os.path.isdir(path):  # of which Windows says "permission denied"
            wrong, do = "is a folder, and mi's config is a file", ". Move it away"
        else:
            wrong = f"can't be read ({faults.why(exc)})"
            do = f". If it is yours: chmod 600 {path}" if exc.errno == errno.EACCES else ""
        raise ConfigError(f"{path} {wrong}{do}", f"it {wrong}") from None
    try:
        data = tomllib.loads(raw.decode("utf-8-sig"))
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(
            f"{path}: {toml_problem(exc)}", f"it isn't valid TOML{_at(exc)}"
        ) from None
    except UnicodeDecodeError:
        raise ConfigError(f"{path}: isn't UTF-8 text. Save it as UTF-8") from None
    return dataclasses.replace(parse(data, path), stamp=_stamp(raw))


def text_of(path: Path) -> str:
    """The file's text, for one who changes it: without the byte-order mark that some editors write
    (`keyring.replace_text` puts it back), and with \\n for each line's end. "" if it isn't there."""
    if not path.exists():
        return ""
    return filelock.patiently(lambda: path.read_text(encoding="utf-8-sig"))


def toml_problem(exc: tomllib.TOMLDecodeError) -> str:
    """What the parser says, but for a table that is there twice, of which it speaks in Python."""
    twice = re.match(r"Cannot declare \((.*)\) twice", str(exc))
    names = re.findall(r"'([^']*)'", twice[1]) if twice else []
    return f"[{'.'.join(names)}] is there twice{_at(exc)}" if names else str(exc)


def _at(exc: tomllib.TOMLDecodeError) -> str:
    place = re.search(r" \(at [^()]*\)$", str(exc))
    return place[0] if place else ""


UNREAD = "not read"  # the stamp of `unusable`: no file has it


def unusable(path: Path) -> Config:
    """In place of a config that can't be used, for a mi that starts all the same: it has nothing
    of the file's, and its stamp makes `Service.sync` read the file at each call, until it can be."""
    return Config(path=path, stamp=UNREAD)


def port_of(path: Path) -> int | None:
    """The port of a config that can't be used, if that much of it can be read."""
    try:
        server = tomllib.loads(text_of(path)).get("server", {})
        return _int(_table(server, "server").get("port"), "server.port", 1024, 65535)
    except (OSError, ValueError):
        return None


# --------------------------------------------------------------------------- writing

TEMPLATE = """\
# mi configuration. Every key is explained at
# https://github.com/TheRaLabs/mi/blob/main/docs/configuration.md

[runtime]
backend = "{backend}"            # "llamacpp" (default) or "ollama"
model = "{model}"
model_sources = "{model_sources}"   # "official" or "official+community"
ctx = {ctx}
gpu = "{gpu}"                  # "auto" or "cpu"
idle_unload_seconds = 300        # unload the model from RAM after this much idle time
require_containment = "none"     # "none", "network" or "network+filesystem"

[security]
exposure_mode = "reference"      # "reference": the model never sees secret values
                                 # "direct": the model may read values (see THREAT_MODEL.md)
confirm_all = false              # ask before every secret use
scrub_high_entropy = "redact"    # "redact", "warn" or "off"
# Env-file operations an agent may run through mi (MCP tools, HTTP, run_task). Add
# "compare", "copy" or "move" only for agents that can't read env files: copy and move can
# put a key in a file the agent reads, and compare lets it test guesses at a value.
# `mi envfile` and `mi ask` on your own terminal can always run all five.
agent_envfile_ops = ["keys", "set"]
# Whether an agent may ask you for a key it needs. You type it into a dialog that shows
# where mi may send it; the agent never sees it.
agent_request_secret = true
agent_call_api = true            # an agent may write the request a key is sent with (call_api)
agent_call_command = true        # and the arguments of a command below (call_command)
agent_query_db = true            # and the SQL that reads a database below (query_db)
agent_read_mail = true           # and read a mailbox below (read_mail), or leave a draft (draft_mail)
record_uses = "path"             # each use of a key, for `mi history --uses`: "path"|"site"|"off"

[server]
port = 8765                      # HTTP server; always bound to 127.0.0.1

[tools]
insecure_http_hosts = []         # hosts allowed over plain http (testing only)
allow_private_hosts = []         # private/loopback hosts the model may reach
enabled_plugins = []

# A server with a certificate of its own, such as a Proxmox or a NAS: the one certificate mi
# accepts from it. `mi certs add https://pve.lan:8006` shows it, asks you and writes this.
#
# [tools.certs]
# "pve.lan:8006" = "sha256:..."            # 64 hex digits

# Add secrets like this. The model only ever sees the name and description.
#
# [secrets.github]
# ref = "op://Personal/GitHub/token"      # op:// bw:// kpxc:// keychain:// pass:// dotenv://
#                                         # or one of [stores.command], below
# description = "GitHub personal access token"
# allow_urls = ["https://api.github.com/"] # "GET https://api.github.com/" would only let it read
#                                          # GraphQL: "GRAPHQL-READ https://api.github.com/graphql"
# inject = ["auth"]                        # where the value may go: auth, form, body
#   auth: http_request's auth; form: a field fill_form submits on an HTML page with a form;
#   body: an http_request body (use this to send a secret straight to an endpoint)
# auth = "bearer"                          # "bearer", "basic", "header:X-Api-Key", or
#                                          # "query:api_key": in the URL, which sites often log
# auth_prefix = "Token "                   # with "header:...": text before the value
# confirm = "changes"                      # OS prompt before each change; true: before any use
# scripts = true                           # a script may use it, and never has it: mi with NAME -- COMMAND
# locked = true                            # can't be used until you run `mi allow NAME`, and then for an hour
#
# An API that wants a short-lived token: mi swaps the key for one, and sends the key nowhere else.
# `mi secrets add` writes this with --github-app, --google-scope or --token-url.
#
# [secrets.github_app.exchange]             # beside a [secrets.github_app] as above
# type = "github_app"                       # or "google_service_account", "client_credentials"
# app_id = "123456"
# installation_id = "7890123"
#
# An API that gives no key, such as Google Calendar: `mi secrets login NAME` signs you in with a
# browser, writes this and keeps the sign-in in the keychain. It works on until you withdraw it.
#
# [secrets.calendar.exchange]
# type = "refresh_token"
# auth_url = "https://accounts.google.com/o/oauth2/v2/auth"
# token_url = "https://oauth2.googleapis.com/token"
# client_id = "1234-abc.apps.googleusercontent.com"   # of the app you made there
# client_secret = "calendar_client"         # the name of another secret, never the secret itself
# scope = "https://www.googleapis.com/auth/calendar.readonly"
#
# A project's .env file: every key in it is a secret named NAME.KEY, read each task.
#
# [envfiles.myapp]
# path = "~/repos/myapp/.env"
# description = "myapp's API keys"
# allow_urls = ["https://api.stripe.com/"]  # where most keys may go
# keys = {{ BUNNY_KEY = ["https://video.bunnycdn.com/"] }}  # replaces allow_urls for that key
# public_keys = ["SITE_URL"]                # values that aren't secret (never redacted)
# confirm = false                           # OS prompt before a task first uses the file
#
# Commands delegate a secret to another program; restrict their arguments.
#
# [commands.gh]
# path = "/opt/homebrew/bin/gh"
# env = {{ GH_TOKEN = "github" }}
# deny_args = ["^--hostname", "^--repo=.*@"]
#
# A command can take an [envfiles] entry: its text on stdin, or its keys as variables.
#
# [commands.set_secrets]
# path = "/opt/homebrew/bin/supabase"
# args_prefix = ["secrets", "set", "--env-file", "{{env_file}}"]  # {{env_file}}: /dev/stdin
# env_file = {{ file = "myapp", via = "stdin" }}  # or via = "env", keys = ["A", "B"]
# allow_args = ["^--project-ref=[a-z]{{20}}$"]
# arg_count = 1                  # exactly one argument, so never a second project
#
# `mi commands add railway|github|vercel|cloudflare KEY` writes a block like this next one.
# A command can take one secret's value on stdin, here a key of an env file, and the
# model chooses only the service. mi runs commands with an empty HOME; real_home gives
# this one yours, so railway uses your own `railway login`. PROJECT_ID is in
# `railway status --json` from your linked repo: mi's working directory isn't linked.
#
# [commands.railway_anthropic_key]
# path = "/opt/homebrew/bin/railway"
# description = "sets ANTHROPIC_API_KEY in production; its one argument is the service, such as myapp-worker"
# args_prefix = ["variable", "set", "ANTHROPIC_API_KEY", "--stdin", "--skip-deploys",
#                "--project", "PROJECT_ID", "--environment", "production", "--service"]
# allow_args = ["^myapp-(server|worker)$"]
# real_home = true                           # your HOME, and so every login in it
# stdin = "myapp.ANTHROPIC_API_KEY"          # the bare value: no KEY=, no newline
#                                            # or {{ prompt = "ANTHROPIC_API_KEY" }}: you type it
# confirm = true                             # the default with stdin or real_home
#
# A command can run on a server of yours, over SSH: the agent never sees the key. `mi commands add-ssh`
# shows the server's host key, asks you and writes this. Guide: docs/ssh.md
#
# [commands.nas]
# description = "the NAS in the cupboard"
# allow_lines = ["df -h", "systemctl status [a-z0-9][a-z0-9@.-]*"]  # one must match the whole line. It
#                                            # works for a command with a path too, in place of allow_args
# ask_other = true                           # ask about any other line; left out: refuse it
# [commands.nas.ssh]
# host = "nas.lan"
# user = "agent"
# host_key = "ssh-ed25519 AAAA..."
# key = "nas_key"                            # the name of a secret; or password = "nas_password"
#
# Or a Railway project token for production instead of your login: it names the project
# and environment, so drop real_home and "--project", "PROJECT_ID", and add
# env = {{ RAILWAY_TOKEN = "railway" }} to the command. Then store and register the token in
# one step (the OS keychain tool asks for it, so it never reaches your shell history):
#   mi secrets add railway --keychain keychain://mi/railway --store
#
# A Postgres database an agent may read and never change. It knows the name only: the connection
# URL (postgres://user:password@host:5432/database) is a secret, kept where `ref` says.
# `mi databases role app` prints the SQL for a role that can only read, and `check` looks at it.
#
# [databases.app]
# ref = "keychain://mi/app-database"
# description = "the app's database: users, orders"
# confirm = false                            # true: ask before each query, showing its SQL
# max_rows = 200
# timeout_seconds = 10
# allow_powerful_role = false                # true: also as a superuser, say. Better: another role
#
# A mailbox an agent may read. mi has no code that sends, moves or deletes a mail. `mi mail add work`
# asks for all of it, and signs in once to show you the folders. `password` is a secret's name.
#
# [mail.work]
# host = "imap.fastmail.com"
# user = "me@example.com"
# password = "work_password"                 # or sign_in = "...", from `mi secrets login --mail`
# folders = ["INBOX", "Invoices"]            # an agent gets no other, nor its name
# since_days = 90
# max_messages = 25
# drafts = "Drafts"                          # leave it out, and an agent can't write one
# confirm = false                            # true: ask before each search, mail and draft
# senders = ["@supplier.com", "ann@example.com"]   # an agent sees no other's mails. Left out: anybody's
# links = false                              # true: an agent sees where a link goes, not its domain alone
# show_codes = false                         # true: also sign-in codes and password resets
#
# Another MCP server, with a key your agent never has. `mi servers add` writes this, and prints the
# line for the agent, whose config then names `mi attach github` in place of the server and its key.
#
# [mcp_servers.github]
# path = "/opt/homebrew/bin/github-mcp-server"
# args = ["stdio"]
# env = {{ GITHUB_PERSONAL_ACCESS_TOKEN = "github" }}   # which variable gets which secret
# set_env = {{ GITHUB_TOOLSETS = "issues" }}            # and settings that aren't secret
# allow_tools = ["get_.*", "list_.*"]        # a name must match one in full; deny_tools: none, anywhere
#
# Or one at an address. Its key may have an exchange, as the calendar above has.
#
# [mcp_servers.calendar]
# url = "https://calendarmcp.googleapis.com/mcp/v1"
# secret = "calendar"                        # its allow_urls must have "POST " and this address
#
# Any other store with a command that prints one value: ref = "vault://secret/myapp#api_key" then
# runs this one. `mi stores add vault|doppler|infisical|aws|gcloud|gopass` writes such a block.
#
# [stores.command.vault]
# argv = ["/opt/homebrew/bin/vault", "kv", "get", "-field={{field}}", "{{path}}"]
# real_home = true                           # your HOME, for its login; it gets no variable
#                                            # of yours but those in pass_env = ["NAME"]
{store_block}"""


def render_template(
    *,
    backend: str = "llamacpp",
    model: str = "",
    model_sources: str = "official",
    ctx: int = 4096,
    gpu: str = "auto",
    store_block: str = "",
) -> str:
    text = TEMPLATE.format(
        backend=backend,
        model=model,
        model_sources=model_sources,
        ctx=ctx,
        gpu=gpu,
        store_block=store_block,
    )
    parse(tomllib.loads(text))  # the template must always be valid
    return text
