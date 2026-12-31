"""`mi commands add-ssh` (docs/sdlc/ssh/spec.md S7): a command that runs on a server, once the user has
said at the terminal which host key is the server's. cli.py has the rest of the command line."""

from __future__ import annotations

import re
import shlex
import subprocess
import sys
import tomllib
from pathlib import Path

from mi_bot import config, faults, keyring
from mi_bot.cli import _yes, err, load_config, mi_shell
from mi_bot.config import HOST_KEYS, host_key_blob
from mi_bot.keyring import toml
from mi_bot.paths import ensure_private_dir, get_paths
from mi_bot.tools import ssh
from mi_bot.tools.base import ToolError

_TARGET = re.compile(
    r"(?P<user>[^@\s]+(?:@[^@\s]+)?)@(?:\[(?P<six>[^\]\s]+)\]|(?P<host>[^:@\s]+))(?::(?P<port>[0-9]{1,5}))?"
)
# A name that systemd or docker takes, and no option: `-Hroot@elsewhere` would send systemctl there
_NAME = "[A-Za-z0-9][A-Za-z0-9@_.:-]*"
READS = [
    "uptime", "uname -a", "df -h", "free -h",
    f"systemctl status {_NAME}", "systemctl --failed", "systemctl list-units --type=service",
    f"journalctl -u {_NAME} -n [0-9]{{1,3}} --no-pager",
    "docker ps( -a)?",
]  # fmt: skip


def add_parser(sub) -> None:
    a = sub.add_parser("add-ssh", help="add a command that runs on a server, after you compare its "
                       "host key (at a terminal)")  # fmt: skip
    a.add_argument("name", help="what an agent calls it, such as nas")
    a.add_argument("target", metavar="USER@HOST[:PORT]")
    way = a.add_mutually_exclusive_group()
    way.add_argument("--key", metavar="SECRET", help="sign in with this secret, a private key "
                     "(`mi secrets add NAME --from-file FILE` keeps one)")  # fmt: skip
    way.add_argument(
        "--password", metavar="SECRET", help="or with this one, the account's password"
    )
    a.add_argument("--allow-line", action="append", default=[], metavar="PATTERN",
                   help="a line that needs no question, as a pattern that matches all of it (repeatable). "
                   "With none, each run asks you")  # fmt: skip
    a.add_argument("--reads", action="store_true",
                   help="allow a short list of common commands that only read: " + ", ".join(
                       x.replace(_NAME, "NAME").replace("[0-9]{1,3}", "N") for x in READS))  # fmt: skip
    a.add_argument("--ask-other", action="store_true",
                   help="ask you about a line that isn't allowed, instead of refusing it")  # fmt: skip
    a.add_argument("--description", help="what the server is, for the agent")


def add(args) -> int:
    """Everything it shows goes to stderr, where the question is: it must not come after it."""
    cfg, cfg_file = load_config(), get_paths().config_file
    if problem := ssh.supported():
        err(f"mi: {problem}")
        return 2
    target = _TARGET.fullmatch(args.target)
    if target is None:
        err("mi: give USER@HOST or USER@HOST:PORT, such as agent@nas.lan")
        return 2
    user, host = target["user"], target["host"] or target["six"]
    port = int(target["port"] or 22)
    old = cfg.commands.get(args.name)
    renew = _same_server(old, user, host, port) and not _says_more(args)
    if old is not None and not renew:
        err(f"mi: {args.name} is there already. To pin a new host key for it, give only its name and "
            f"{old.ssh.server if old.ssh else 'its server'}; to write it anew, first run `{mi_shell()} commands "
            f"remove {args.name}`")  # fmt: skip
        return 2
    if not renew and not (args.key or args.password):
        err("mi: say how mi signs in: --key SECRET or --password SECRET, the name of one in "
            f"`{mi_shell()} secrets list`")  # fmt: skip
        return 2
    # what the config would refuse is said before the server is asked, with a key that has the right form
    if not renew and (problem := _problem(cfg_file, _block(args, user, host, port, _ANY_KEY))):
        err(f"mi: not added: {problem}")
        return 2
    try:
        host_key = _shown_key(host, port)
    except (OSError, ToolError, NoKey, subprocess.TimeoutExpired) as exc:
        said = str(exc) if isinstance(exc, ToolError | NoKey) else faults.why(exc)
        err(f"mi: no host key from {host} on port {port}: {said}; nothing changed")
        return 1
    kind, mark = host_key.partition(" ")[0], ssh.fingerprint(host_key_blob(host_key))
    file = f"/etc/ssh/ssh_host_{kind.split('-')[1] if kind != 'ssh-rsa' else 'rsa'}_key.pub"
    err(f"{host} (port {port}) shows this host key:\n  {kind}\n  {mark}")
    if renew and old.ssh.host_key == host_key:
        print("it is the one pinned already; nothing changed")
        return 0
    where = host if port == 22 else f"[{host}]:{port}"
    err("Compare it before you say yes. On the server itself, at its own screen or in its provider's "
        f"console, run:\n  ssh-keygen -lf {file}\nOr, if you have signed in to it from this computer "
        f"before, see what you accepted then:\n  ssh-keygen -l -F {shlex.quote(where)}")  # fmt: skip
    if renew:
        err("Another one is pinned now, and this would replace it:\n  "
            f"{ssh.fingerprint(host_key_blob(old.ssh.host_key))}")  # fmt: skip
    if not sys.stdin.isatty():
        err("mi: only a person at a terminal can pin a host key; nothing changed")
        return 2
    if not _yes(f"mi: is this {host}, and may agents run commands there as {user}?"):
        err("mi: nothing changed")
        return 1
    if renew:
        problem, block = _replace(cfg_file, cfg, args.name, host_key), ""
    else:
        block = _block(args, user, host, port, host_key)
        problem = _append(cfg_file, block)
    if problem:
        err(f"mi: not added: {problem}")
        return 1
    if renew:
        print(f"pinned the new host key of {args.name} in {cfg_file}")
        return 0
    print(f"added the command {args.name} to {cfg_file}:\n{block}")
    asks = "" if args.allow_line or args.reads else " (it asks you first, as every run of it will)"
    print(f"Try it{asks}:\n  {mi_shell()} commands run {args.name} uptime")
    return 0


# the form of a key, for a look at the rest of the block: no server has this one
_ANY_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"


def _same_server(old, user: str, host: str, port: int) -> bool:
    return bool(old and old.ssh) and (old.ssh.user, old.ssh.host, old.ssh.port) == (
        user,
        host,
        port,
    )


def _says_more(args) -> bool:
    return bool(args.key or args.password or args.allow_line or args.reads or args.ask_other or args.description)  # fmt: skip


def _block(args, user: str, host: str, port: int, host_key: str) -> str:
    lines = [f"\n[commands.{args.name}]"]
    if args.description:
        lines.append(f"description = {toml(args.description)}")
    if allowed := [*args.allow_line, *(READS if args.reads else ())]:
        lines += ["allow_lines = [", *(f"    {toml(pattern)}," for pattern in allowed), "]"]
    if args.ask_other:
        lines.append("ask_other = true")
    lines += [f"\n[commands.{args.name}.ssh]", f"host = {toml(host)}", f"user = {toml(user)}"]
    if port != 22:
        lines.append(f"port = {port}")
    way = ("key", args.key) if args.key else ("password", args.password)
    return "\n".join([*lines, f"host_key = {toml(host_key)}", f"{way[0]} = {toml(way[1])}"]) + "\n"


class NoKey(Exception):
    """The server gave no host key that mi can pin."""


def _shown_key(host: str, port: int) -> str:
    """The host key a server shows now, the best kind it has. ssh-keyscan reads no config, and signs in
    to nothing."""
    done = subprocess.run(
        [ssh.program("ssh-keyscan"), "-T", str(ssh.CONNECT), "-p", str(port), "-t", "ed25519,ecdsa,rsa", "--", host],
        capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL, check=False,
        env=ssh.environment("/"), timeout=ssh.CONNECT * 4,
    )  # fmt: skip
    # it names the server's software in a comment, up to OpenSSH 9 on stderr and since then on stdout
    for line in (done.stdout + "\n" + done.stderr).splitlines():
        software = re.search(r"^# .*? SSH-(.*)", line)
        if software and ssh.NOT_UNIX.search(software[1]):
            raise NoKey("it says that it runs Windows, or is a device with a command line of its own. mi can't keep "
                        "an agent's words apart for the shell there")  # fmt: skip
    keys = [
        " ".join(line.split()[1:3]) for line in done.stdout.splitlines() if line and line[0] != "#"
    ]
    for kind in HOST_KEYS:
        for key in keys:
            if key.startswith(f"{kind} "):
                try:
                    host_key_blob(key)
                except ValueError:
                    continue
                return key
    raise NoKey("it didn't answer as an SSH server, or has no kind of key that mi knows")


def _problem(cfg_file: Path, block: str) -> str:
    return keyring.not_addable(cfg_file, block)


def _append(cfg_file: Path, block: str) -> str:
    try:
        with keyring.config_lock(cfg_file):
            if problem := _problem(cfg_file, block):
                return problem
            keyring.append(cfg_file, block)
    except keyring.Busy:
        return f"{cfg_file} is locked by another mi"
    except OSError as exc:
        return faults.unwritten(cfg_file, exc)
    return ""


def _replace(cfg_file: Path, cfg, name: str, host_key: str) -> str:
    """Put the new host key in place of the old one, and change nothing else: the file must then say
    exactly that. Not when the command has changed since the user was asked."""
    try:
        with keyring.config_lock(cfg_file):
            if config.load(cfg_file).commands.get(name) != cfg.commands[name]:
                return "the config changed meanwhile; run this again"
            text = config.text_of(cfg_file)
            want = tomllib.loads(text)
            old, want["commands"][name]["ssh"]["host_key"] = want["commands"][name]["ssh"]["host_key"], host_key  # fmt: skip
            for match in re.finditer(re.escape(old), text):  # another server may have the same one
                new = text[: match.start()] + host_key + text[match.end() :]
                if tomllib.loads(new) == want:
                    ensure_private_dir(cfg_file.parent)
                    keyring.replace_text(cfg_file, new)
                    return ""
    except config.ConfigError as exc:
        return str(exc)
    except keyring.Busy:
        return f"{cfg_file} is locked by another mi"
    except OSError as exc:
        return faults.unwritten(cfg_file, exc)
    return f"mi can't edit this config safely. Write it by hand, under [commands.{name}.ssh]: host_key = {toml(host_key)}"  # fmt: skip
