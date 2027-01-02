"""Clients: agents in a container or a VM, each with a token of its own and some of the keys
(docs/sdlc/validated-gaps/spec.md D2).

mi's main token gives an agent everything mi does on this machine: commands, env files, every
key. A client's gives it a few operations with the keys the user listed. Its token alone says
who it is. The Host header doesn't, since the caller writes it.

What a client may do is a list, twice: `Client.secrets` and `private_hosts`, which only ever
narrow the config, and the operations of `ForClient`, which has no others.
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
from collections.abc import Collection
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from mi_bot import __version__, faults, keyring
from mi_bot.agent import TaskRunner
from mi_bot.config import KEY_RE, Config, EnvFileSpec, ToolsConfig, entry_urls, split_key
from mi_bot.history import History
from mi_bot.paths import ensure_private_dir
from mi_bot.policy import norm_host
from mi_bot.secrets.base import SecretError
from mi_bot.service import Service, SetupError, contract
from mi_bot.tools import FillForm, HttpRequest, InspectForm
from mi_bot.uses import Use, Uses

NAME = re.compile(r"[a-z][a-z0-9_-]{0,31}")
TAKEN = ("agent", "you")  # what the records call an agent on this machine, and a person


class ClientsError(Exception):
    """The clients can't be read or changed; the message says why."""


@dataclass(frozen=True)
class Client:
    name: str
    token: str  # its SHA-256: the token itself is random, so its hash says nothing of it
    secrets: tuple[str, ...]  # names in [secrets] or [envfiles], or ENTRY.KEY
    private_hosts: tuple[str, ...] = ()


def nameable(name: str) -> bool:
    return bool(NAME.fullmatch(name)) and name not in TAKEN


# ------------------------------------------------------------------------------ the file


def load(file: Path) -> dict[str, Client]:
    """Every client, by name. A file that others can write, or that isn't as mi writes it, is an
    error, and then no client's token works."""
    try:
        if os.name == "posix" and stat.S_IMODE(file.stat().st_mode) & 0o077:
            raise ClientsError(f"{file} is open to other users; chmod 600 it")
        found = json.loads(file.read_text(encoding="utf-8"))
        return {name: _client(name, **entry) for name, entry in found.items()}
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise ClientsError(f"{file} can't be read ({faults.why(exc)})") from None
    except (ValueError, TypeError, AttributeError):
        raise ClientsError(f"{file} isn't as mi wrote it") from None


def _client(name: str, *, token: Any, secrets: Any, private_hosts: Any) -> Client:
    lists = secrets, private_hosts
    if not (nameable(name) and re.fullmatch(r"[0-9a-f]{64}", token)):
        raise ValueError
    if not all(isinstance(each, list) and all(isinstance(s, str) for s in each) for each in lists):
        raise ValueError
    return Client(name, token, tuple(secrets), tuple(private_hosts))


def save(file: Path, clients: dict[str, Client]) -> None:
    """Under `keyring.config_lock(file)`, with what `load` gave there."""
    kept = {c.name: {"token": c.token, "secrets": c.secrets, "private_hosts": c.private_hosts}
            for c in clients.values()}  # fmt: skip
    ensure_private_dir(file.parent)
    keyring.replace_text(file, json.dumps(kept, indent=2) + "\n")  # 0600 when it is new


def new_token() -> tuple[str, str]:
    """A token, and what mi keeps of it."""
    token = secrets.token_urlsafe(32)
    return token, _hash(token)


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8", "surrogateescape")).hexdigest()


def holding(file: Path, header: str | None) -> Client | None:
    """The client whose token an Authorization header has."""
    if not header or not header.startswith("Bearer "):
        return None
    given, found = _hash(header[7:].strip()), None
    try:
        for client in load(file).values():  # all of them, so the time says nothing of which
            if hmac.compare_digest(client.token, given):
                found = client
    except ClientsError:  # `mi doctor` and `mi clients list` say why
        return None
    return found


def problem(config: Config, wanted: Collection[str], hosts: Collection[str]) -> str:
    """Why a client can't be given these, or "". Each has to be in the config already: a typo
    would otherwise be a key that is quietly missing, or that one added later answers to."""
    for name in wanted:
        entry = split_key(name)
        known = entry and entry[0] in config.envfiles and KEY_RE.fullmatch(entry[1])
        if not (known or name in config.secrets or name in config.envfiles):
            return f"no secret named {name!r} is configured"
    allowed = set(map(norm_host, config.tools.allow_private_hosts))
    for host in hosts:
        if norm_host(host) not in allowed:
            return (f"mi itself may not reach {host} on your private network: add it to "
                    "allow_private_hosts under [tools] first")  # fmt: skip
    return ""


def out_of_reach(config: Config, client: Client) -> list[str]:
    """The private hosts its keys go to, and the client may not."""
    mine = narrowed(config, client)
    specs = [*mine.secrets.values(), *mine.envfiles.values()]
    specs += [spec.key_spec(key) for spec in mine.envfiles.values() for key in spec.keys]
    hosts = {
        norm_host(urlsplit(url).hostname or "") for s in specs for url in entry_urls(s.allow_urls)
    }
    allowed = set(map(norm_host, config.tools.allow_private_hosts))
    return sorted(hosts & allowed - set(map(norm_host, mine.tools.allow_private_hosts)))


# ------------------------------------------------------------------- what one may do with it


def narrowed(config: Config, client: Client, session: Collection[str] = ()) -> Config:
    """The config as this client may use it. Every part is named here, so one that is added to
    the config later isn't a client's until someone says so. `session`: the secrets an agent on
    this machine asked for, which are in memory only, and aren't in the user's list."""
    hosts = set(map(norm_host, config.tools.allow_private_hosts))
    envfiles = {name: _entry(spec, client) for name, spec in config.envfiles.items()}
    return Config(
        runtime=config.runtime,
        limits=config.limits,
        # what [security] says is a limit, so all of it holds. The ways to ask the user for a new
        # value are off, or a refusal would send the client to an operation it hasn't
        security=dataclasses.replace(
            config.security, exposure_mode="reference", agent_envfile_ops=(),
            agent_request_secret=False,
        ),
        tools=ToolsConfig(
            insecure_http_hosts=config.tools.insecure_http_hosts,
            allow_private_hosts=tuple(h for h in client.private_hosts if norm_host(h) in hosts),
            certs=config.tools.certs,
        ),
        # its tasks have no read_secret, so the local model can't use a value it may see
        secrets={
            name: dataclasses.replace(config.secrets[name], model_visible=False)
            for name in client.secrets
            if name in config.secrets and name not in session
        },
        envfiles={name: spec for name, spec in envfiles.items() if spec.only != ()},
        client=client.name,
        whole=config,
    )  # fmt: skip


def _entry(spec: EnvFileSpec, client: Client) -> EnvFileSpec:
    """An [envfiles] entry with the keys this client may use, and nothing about the others."""
    if spec.name in client.secrets:
        return spec
    keys = [split_key(name) for name in client.secrets]
    only = tuple(k[1] for k in keys if k and k[0] == spec.name)
    return dataclasses.replace(
        spec, only=only, keys={k: own for k, own in spec.keys.items() if k in only},
        public_keys=tuple(k for k in spec.public_keys if k in only),
    )  # fmt: skip


class ClientChanged(SecretError):
    code = "client_changed"
    needs_user = True


class _Uses(Uses):
    """No key leaves before its use is recorded (G11), after every wait: for a dialog, a place,
    a site's name. So this is where a client is looked up once more."""

    def __init__(self, view: ForClient):
        whole = view._whole
        super().__init__(whole.uses.folder, view._client.name, whole.uses.detail, view.config)
        self._view = view

    def start(self, *args, **kw) -> Use:
        if self._view._now() != self._view._client:
            raise ClientChanged("the user changed what this client may use, so this wasn't sent")
        return super().start(*args, **kw)


class ForClient:
    """What one request of a client runs against: mi's operations on a config that has only what
    the client may use. It isn't a Service with some of it turned off. An operation that isn't
    written here isn't there, so one added to Service later is off for clients."""

    OPERATIONS = ("call_api", "run_task", "list_secrets", "check_secret", "health")

    caller, envfile_ops = "agent", frozenset()
    _log_call, in_memory, _locked = Service._log_call, Service.in_memory, Service._locked

    def __init__(self, whole: Service, client: Client):
        self._whole, self._client = whole, client
        self.paths, self.log = whole.paths, whole.log
        self.confirm, self.in_flight = whole.confirm, whole.in_flight
        self.tokens = whole.tokens  # what a key is swapped for, which no caller sees
        self.holds = whole.holds
        self.history = History(self.paths.state_dir, client.name)
        # how to reach a site. The rest of it is for asking the user for a value
        self.runner_kw = {
            k: v for k, v in whole.runner_kw.items() if k in ("resolver", "ssl_context")
        }
        self._session: dict[str, Any] = {}
        self._task_lock, self._init_lock = whole._task_lock, whole._init_lock
        self._replaced, self._wipe = whole._replaced, whole._wipe
        self._take_up()

    def offers(self, tool: Any) -> bool:
        return tool in self.OPERATIONS

    def can_run_tasks(self) -> bool:
        return self._whole.can_run_tasks()

    def _take_up(self) -> None:
        whole = self._whole
        with self._init_lock:  # a reload changes these one after the other
            self.config = narrowed(whole.config, self._client, whole._session)
            self.stores, self.uses = whole.stores, _Uses(self)

    def _now(self) -> Client | None:
        """The client as the user has it now; None once it is gone, or can't be known."""
        try:
            return load(self.paths.clients_file).get(self._client.name)
        except ClientsError:
            return None

    def sync(self) -> dict[str, Any] | None:
        """As Service's, for the client's own entry too: a task that waited for its turn has what
        the client may use by then, and nothing if it was removed (R2.5)."""
        if self._whole.sync():  # what it says names other keys, and a file of the user's computer
            return contract("needs_user", "mi's config on the user's computer can't be used, so mi does "
                            "nothing until they fix it. `mi doctor` tells them what is wrong",
                            {"error": "config_error"})  # fmt: skip
        now = self._now()
        if now is None or now.token != self._client.token:  # another may have its name
            return contract("needs_user", "the user has taken this client's access away, so "
                            "nothing was done", {"error": ClientChanged.code})  # fmt: skip
        self._client = now
        self._take_up()
        return None

    @property
    def runner(self) -> TaskRunner:
        web = {tool.name: tool for tool in (HttpRequest(), InspectForm(), FillForm())}
        try:
            runtime = self._whole.runtime
        except SetupError:  # its text may name a file here, and a command the agent would run there
            raise SetupError("run_task needs mi's local model, which isn't set up on the user's "
                             "computer: they can do that there. call_api needs none") from None  # fmt: skip
        return TaskRunner(
            self.config, runtime, self.stores, log=self.log, confirm=self.confirm,
            tools=web, history=self.history, uses=self.uses, tokens=self.tokens,
            **self.runner_kw,
        )  # fmt: skip

    # ------------------------------------------------------------------------- operations

    def run_task(self, args: Any, cancel=None) -> dict[str, Any]:
        return self._alone(Service.run_task, args, cancel)

    def call_api(self, args: Any, cancel=None) -> dict[str, Any]:
        return self._alone(Service.call_api, args, cancel)

    def check_secret(self, args: Any, cancel=None) -> dict[str, Any]:
        return self._alone(Service.check_secret, args, cancel)

    def _alone(self, operation, *args) -> dict[str, Any]:
        """One call of a client at a time, of those that send something (R2.6)."""
        name, busy = self._client.name, self._whole.busy_clients
        with self._init_lock:
            if name in busy:
                return contract("error", "mi takes one call at a time from this client, and one is "
                                "still going; try again after", {"error": "busy"})  # fmt: skip
            busy.add(name)
        try:
            return operation(self, *args)
        finally:
            with self._init_lock:
                busy.discard(name)

    def list_secrets(self) -> dict[str, Any]:
        result = Service.list_secrets(self)
        if result["data"].get("secrets") == []:  # Service's words say how to add one here
            result["summary"] = "there is no secret this client may use. The user can give it one"
        return result

    def health(self) -> dict[str, Any]:
        return self._locked() or contract("ok", "mi is up", {"version": __version__})
