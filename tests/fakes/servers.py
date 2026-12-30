"""A command on a server, for tests: its config, a store with its key, and an agent's call of it."""

from __future__ import annotations

import json
import subprocess

from fakes.model import ScriptedRuntime, act
from mi_bot.config import parse
from mi_bot.mcp.protocol import Dispatcher, Session
from mi_bot.paths import get_paths
from mi_bot.secrets.base import SecretNotFound, SecretValue
from mi_bot.service import Service
from mi_bot.uses import Uses

# A host key with the right form, for what never gets as far as a server
HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPPhWYdSDw9qgiQz8ZoS1VjDdyGagsbeEsmYj/KFcFTg"
SSH = {"host": "nas.lan", "user": "agent", "host_key": HOST_KEY, "key": "nas_key"}


class Keys:
    """A store with these values, by name."""

    def __init__(self, **values):
        self.values, self.fetched = values, []

    def available(self):
        return True

    def problem(self):
        return ""

    def fetch(self, ref):
        self.fetched.append(ref)
        try:
            return SecretValue(self.values[ref.rpartition("/")[2]])
        except KeyError:
            raise SecretNotFound("no such item") from None


def table(ssh=None, *, secrets=("nas_key", "nas_password"), **command):
    """The config with one command, `nas`, that runs where `ssh` says."""
    return {"secrets": {n: {"ref": f"keychain://mi/{n}"} for n in secrets},
            "commands": {"nas": {"ssh": {**SSH, **(ssh or {})}, **command}}}  # fmt: skip


def service(tables, keys=None, *, confirm=None, steps=(), person=False, **kw):
    return Service(parse(tables), stores={"keychain": keys or Keys()}, confirm=confirm,
                   runtime=ScriptedRuntime([*steps, act("finish", summary="done")]),
                   caller="person" if person else "agent", **kw)  # fmt: skip


def call(svc, *words, command="nas", session=None, req_id=1):
    """As an agent does: tools/call, through the dispatcher."""
    reply = Dispatcher(svc).handle({"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {
        "name": "call_command", "arguments": {"command": command, "args": list(words)}}}, session or Session())  # fmt: skip
    json.dumps(reply, ensure_ascii=False).encode()  # as stdio writes it
    return reply["result"]["structuredContent"]


def listed(svc) -> dict:
    """The command as list_secrets shows it to an agent."""
    reply = Dispatcher(svc).handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                    "params": {"name": "list_secrets", "arguments": {}}}, Session())  # fmt: skip
    (command,) = reply["result"]["structuredContent"]["data"]["commands"]
    return command


def recorded():
    return Uses(get_paths().state_dir, "you").read()


def processes() -> dict[int, tuple[int, str]]:
    """Every process: its parent, and its command line."""
    out = subprocess.run(["ps", "-axww", "-o", "pid=,ppid=,args="], capture_output=True, text=True,
                         errors="replace").stdout  # fmt: skip
    rows = (line.split(None, 2) for line in out.splitlines())
    return {int(r[0]): (int(r[1]), r[2] if len(r) > 2 else "") for r in rows}


def below(pid: int) -> dict[int, str]:
    """The processes that `pid` started, and theirs."""
    found, everyone = {}, processes()
    parents = {pid}
    while parents:
        children = {p: args for p, (parent, args) in everyone.items() if parent in parents}
        found |= children
        parents = set(children)
    return found
