"""A command on another machine (docs/sdlc/ssh/spec.md): how mi signs in with OpenSSH's own `ssh`, and
what it makes of how that ended. run_command.py runs it, as it runs any other program.

- The words an agent gives are one argument of `ssh`, behind `--`, and quoted for the shell there
  (lines.py). Everything else in the command line is from the config, which has checked it.
- No file has the key or the password. A key goes to an `ssh-agent` of this run alone, on stdin. A
  password is a variable of `ssh`'s, which a script prints for it.
- `ssh` gets no setting of the user's or the system's, and nothing of mi's environment: a file an
  agent can write, or a variable that whoever started mi set, could otherwise name a program for it to run.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import os
import re
import select
import shutil
import socket
import subprocess
import sys
import threading
import time
import unicodedata
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from mi_bot.config import CommandSpec, SshSpec
from mi_bot.tools.base import Cancelled, ToolContext, ToolError
from mi_bot.tools.envfile import NeedsUser
from mi_bot.tools.lines import quoted

# Where OpenSSH's programs are looked for. Never on PATH, which is whoever's started mi
FOLDERS = ("/usr/bin", "/bin", "/usr/local/bin", "/run/current-system/sw/bin")
CONNECT = 10  # seconds for ssh to reach a server
STARTS = 10  # and for ssh-agent to answer
MAX_SOCKET = 103  # bytes in a Unix socket's path: macOS has room for 104, with the zero at its end
ALIAS = "mi"  # what the server is called in the run's known_hosts, whatever its address is
PASSWORD = "MI_SSH_PASSWORD"  # noqa: S105 - the variable's name

# ssh runs it to ask for the password. Where printf isn't a part of the shell itself the password would
# be an argument of another program, which others can see: it then prints nothing
_ASKPASS = f"""#!/bin/sh
[ "$(command -v printf)" = printf ] && printf '%s\\n' "${PASSWORD}"
"""
# ssh-agent, for as long as mi keeps this shell's stdin open: if mi is killed, it goes too
_AGENT = '"$1" -D -a "$2" & read -r _; kill $!'


# What a server calls its software, where its shell isn't a Unix one: Windows' own OpenSSH, Bitvise's for
# Windows, MikroTik's and Cisco's. Quotes don't keep an agent's words apart there
NOT_UNIX = re.compile(r"Windows|WinSSHD|ROSSSH|Cisco", re.I)
# ssh runs it once it has signed in, and sends the line only after it: it waits for mi's word, and ends
# ssh if that isn't "go", or if mi is gone
_GATE = 'read -r word < {gate}; [ "$word" = go ] || kill $PPID'


def supported() -> str:
    """Why mi can't sign in to a server from here, or ""."""
    if sys.platform == "win32":  # its ssh-agent is one service for all, and it has no /bin/sh
        return "mi runs commands over SSH from Linux and macOS only, not from Windows"
    return ""


def program(name: str) -> str:
    if path := shutil.which(name, path=os.pathsep.join(FOLDERS)):
        return path
    raise ToolError("command_missing", f"{name} isn't in {' or '.join(FOLDERS)}: install OpenSSH's client")  # fmt: skip


def needs(ssh: SshSpec) -> list[str]:
    return ["ssh", "ssh-agent", "ssh-add"] if ssh.key else ["ssh"]


def environment(folder: str) -> dict[str, str]:
    """All that any of these programs gets. LC_ALL: mi reads what ssh says, and passes bytes on."""
    return {"PATH": os.defpath, "HOME": folder, "LC_ALL": "C"}


def check_words(words: list[str]) -> None:
    """S2. A word that stays one word can still be too much for a shell: a newline in quotes, in csh,
    or a first word that sets a variable for the program after it."""
    if not words or not words[0]:
        raise ToolError("arg_not_allowed", "args is the command to run there: the program, then its arguments")  # fmt: skip
    if words[0].startswith("-") or "=" in words[0]:
        raise ToolError("arg_not_allowed", "the first of args is a program's name, with no - at its start and no =")  # fmt: skip
    for n, word in enumerate(words, 1):
        if any(unicodedata.category(c) == "Cc" for c in word):
            raise ToolError("arg_not_allowed", f"argument {n} has a newline or another control character")  # fmt: skip


# ------------------------------------------------------------------------------- the key

_PEM = re.compile(r"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----(.*?)-----END \1-----", re.S)
_OPENSSH = b"openssh-key-v1\0"


class BadKey(Exception):
    """Why ssh can't sign in with a key. The message has nothing of the key in it."""


def private_key(text: str) -> str:
    """A private key as ssh-add reads it, in lines and with one at its end. Its line breaks may be gone,
    or written as \\n: the macOS keychain takes a value of one line only, and other stores do that too."""
    found = _PEM.search(text.replace("\\r", "").replace("\\n", "\n"))
    if found is None:
        raise BadKey(
            "it isn't a whole private key, from -----BEGIN to -----END (the file without .pub)"
        )
    kind, body = found.groups()
    locked = "ENCRYPTED" in kind or "ENCRYPTED" in body
    try:
        data = b"" if locked else base64.b64decode("".join(body.split()), validate=True)
    except ValueError:
        raise BadKey("it is damaged") from None
    if kind == "OPENSSH PRIVATE KEY" and not locked:
        if not data.startswith(_OPENSSH):
            raise BadKey("it is damaged")
        # the first field is the cipher's name, after its length (PROTOCOL.key)
        locked = data[len(_OPENSSH) :][:8] != b"\0\0\0\x04none"
    if locked:
        raise BadKey("it has a passphrase, which nobody could type here. Make a key for this alone, with "
                     "`ssh-keygen -t ed25519 -N '' -f NEW_FILE`, and put NEW_FILE.pub on the server")  # fmt: skip
    text, width = base64.b64encode(data).decode(), 70 if kind.startswith("OPENSSH") else 64
    lines = [text[i : i + width] for i in range(0, len(text), width)]
    return "\n".join([f"-----BEGIN {kind}-----", *lines, f"-----END {kind}-----", ""])


def one_line(text: str) -> str:
    return private_key(text).replace("\n", "")


def fingerprint(blob: bytes) -> str:
    """A host key's, as ssh-keygen -l writes it."""
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


# --------------------------------------------------------------------------------- a run


class Login:
    """One run's way in. `folder` is the run's own, and only the user can open it."""

    def __init__(self, spec: CommandSpec, folder: str, seconds: float):
        self.name, self.ssh, self.folder, self.seconds = spec.name, spec.ssh, folder, seconds
        self.said = ""  # ssh's own words, apart from what the program there wrote to stderr
        self.not_unix = False
        self._value = ""

    def take(self, value: str) -> list[str]:
        """The secret, checked. Returns what else to look for in the output: a key in its lines."""
        secret = self.ssh.secret
        if self.ssh.password:
            if not value or not value.isprintable() or len(value.encode()) > 1000:
                raise NeedsUser("password_unusable", f"the value of {secret} can't be a password for ssh: it is "
                                "empty or too long, or has a line break or another character that nobody types")  # fmt: skip
            self._value = value
            return []
        try:
            self._value = private_key(value)
        except BadKey as exc:
            raise NeedsUser("key_unusable", f"mi can't sign in with {secret}: {exc}") from None
        return [self._value, *(x for x in self._value.split("\n")[1:-2] if len(x) >= 20)]

    def argv(self, line: str) -> list[str]:
        (Path(self.folder) / "known_hosts").write_text(f"{ALIAS} {self.ssh.host_key}\n")
        kind = self.ssh.host_key.partition(" ")[0]
        options = {
            "UserKnownHostsFile": f"{self.folder}/known_hosts", "GlobalKnownHostsFile": "/dev/null",
            "HostKeyAlias": ALIAS, "StrictHostKeyChecking": "yes", "UpdateHostKeys": "no",
            # ssh-rsa is also the name of a signature with SHA-1, which nobody should take
            "HostKeyAlgorithms": "rsa-sha2-512,rsa-sha2-256" if kind == "ssh-rsa" else kind,
            "PreferredAuthentications": "publickey" if self.ssh.key else "password,keyboard-interactive",
            "BatchMode": "yes" if self.ssh.key else "no", "NumberOfPasswordPrompts": "1",
            "PubkeyAuthentication": "yes" if self.ssh.key else "no",
            "IdentityFile": "none",  # or it tries the user's own in ~/.ssh, whatever HOME says
            "ForwardAgent": "no", "ForwardX11": "no", "ClearAllForwardings": "yes", "Tunnel": "no",
            "PermitLocalCommand": "yes", "LocalCommand": _GATE.format(gate=quoted(f"{self.folder}/gate")),
            "ProxyCommand": "none", "ControlMaster": "no", "ControlPath": "none",
            "RequestTTY": "no", "ConnectTimeout": str(int(max(1, min(CONNECT, self.seconds - 1)))),
            "ServerAliveInterval": "15", "LogLevel": "DEBUG1",
            "IgnoreUnknown": "WarnWeakCrypto", "WarnWeakCrypto": "no",  # new in OpenSSH 10
        }  # fmt: skip
        flags = [part for key, value in options.items() for part in ("-o", f"{key}={value}")]
        return [program("ssh"), "-F", "none", "-E", f"{self.folder}/log", *flags,
                "-p", str(self.ssh.port), "-l", self.ssh.user, "--", self.ssh.host, line]  # fmt: skip

    @contextlib.contextmanager
    def open(self, ctx: ToolContext) -> Iterator[dict[str, str]]:
        """What has to be there while ssh runs, and the variables that tell it so."""
        pipes = []
        try:
            # pipes and not files: a server can have ssh say anything, the password it got too
            for name in ("log", "gate"):
                os.mkfifo(f"{self.folder}/{name}", 0o600)
                pipes.append(os.open(f"{self.folder}/{name}", os.O_RDWR | os.O_NONBLOCK))
            ended = threading.Event()
            listener = threading.Thread(target=self._listen, args=(*pipes, ended), daemon=True)
            listener.start()
            try:
                with self._asked() if self.ssh.password else self._agent(ctx) as more:
                    yield more
            finally:
                ended.set()
                listener.join()
        finally:
            for pipe in pipes:
                os.close(pipe)

    def _listen(self, log: int, gate: int, ended: threading.Event) -> None:
        """Take in what ssh says, and once it has said what the server's software is, let it go on or not."""
        said, answered, waits = b"", False, select.poll()
        waits.register(log, select.POLLIN)
        while True:
            last = ended.is_set()  # looked at first: what ssh said before it ended is there by then
            if not waits.poll(0 if last else 20):
                if last:
                    break
                continue
            said = (said + os.read(log, 65536))[:MAX_SAID]
            if not answered and (found := _SOFTWARE.search(said)):
                answered, self.not_unix = (
                    True,
                    bool(NOT_UNIX.search(found[1].decode("utf-8", "replace"))),
                )
                os.write(gate, b"no\n" if self.not_unix else b"go\n")
        self.said = said.decode("utf-8", "replace")

    @contextlib.contextmanager
    def _asked(self) -> Iterator[dict[str, str]]:
        script = Path(self.folder) / "askpass"
        script.write_text(_ASKPASS)
        script.chmod(0o700)
        # DISPLAY: before OpenSSH 8.4 it asks a script only where it believes there is a screen
        yield {"SSH_ASKPASS": str(script), "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": "none",
               PASSWORD: self._value}  # fmt: skip

    @contextlib.contextmanager
    def _agent(self, ctx: ToolContext) -> Iterator[dict[str, str]]:
        """An ssh-agent with this key alone, which it forgets by itself soon after the run's time."""
        from mi_bot.tools.run_command import _stop

        path = f"{self.folder}/agent"
        if len(os.fsencode(path)) > MAX_SOCKET:
            raise ToolError("ssh_failed", "the folder for temporary files has too long a name for a socket")  # fmt: skip
        env = environment(self.folder) | {"SSH_AUTH_SOCK": path, "SSH_ASKPASS_REQUIRE": "never"}
        agent = subprocess.Popen(
            ["/bin/sh", "-c", _AGENT, "sh", program("ssh-agent"), path], env=env, cwd=self.folder,
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True,
        )  # fmt: skip
        try:
            until = time.monotonic() + STARTS
            while not _answers(path):
                if ctx.cancel.is_set():
                    raise Cancelled()
                if time.monotonic() > until:
                    raise ToolError("ssh_failed", "mi couldn't start an ssh-agent for the key")
                time.sleep(0.01)
            self._add(env)
            yield {"SSH_AUTH_SOCK": path}
        finally:
            _stop(agent)
            agent.stdin.close()

    def _add(self, env: dict[str, str]) -> None:
        life = str(int(self.seconds) + CONNECT)
        try:
            added = subprocess.run(
                [program("ssh-add"), "-q", "-t", life, "-"], input=self._value.encode(), env=env,
                cwd=self.folder, capture_output=True, timeout=STARTS * 2, start_new_session=True,
                check=False,
            )  # fmt: skip
        except subprocess.TimeoutExpired:
            raise ToolError("ssh_failed", "ssh-add didn't answer") from None
        if added.returncode:
            raise NeedsUser("key_unusable", f"ssh-add doesn't take the value of {self.ssh.key} as a private key")  # fmt: skip

    def failed(self, obs: dict[str, Any]) -> tuple[str, str, bool] | None:
        """Why ssh itself ended the run, if it did: a code, what to say, and whether only the user can put it
        right. `ssh_failed` is all it can't tell apart, and the program may have run then. ssh ends with
        255 for itself, and with the program's own code otherwise, which may be 255 too."""
        if self.not_unix:
            return "not_unix", (f"{self.ssh.host} says that it runs Windows, or is a device with a command line of its own. mi "
                                "can't keep an agent's words apart for the shell there, so it sent nothing and nothing ran"), False  # fmt: skip
        said = "\n".join(x for x in self.said.splitlines() if not x.startswith(_NO_FAILURE))
        # a connection that ends while the program runs is the one thing it doesn't say in its own log
        lost = _LOST.search(obs["stderr"])
        if obs["exit_code"] != 255 or not (said.strip() or lost):
            return None
        ssh, code = (
            self.ssh,
            next((code for code, words in _SAID if words.search(said)), "ssh_failed"),
        )
        if code == "host_key_changed":
            return code, (
                f"{ssh.host} didn't show the host key that is pinned for {self.name}, so mi sent it no key and "
                "no password, and nothing ran. Either the server was set up again, or something is in between. "
                f"Compare the new one on the server itself, then pin it with `{_mi()} commands add-ssh "
                f"{self.name} {ssh.server}`, in a terminal"), True  # fmt: skip
        if code == "login_refused":
            where = (
                f"its public half has to be in the file ~/.ssh/authorized_keys of {ssh.user} there"
            )
            return code, f"{ssh.server} didn't accept {ssh.secret}, so nothing ran" + (f": {where}" if ssh.key else ""), True  # fmt: skip
        if code == "unreachable":
            return code, f"mi couldn't reach {ssh.host} on port {ssh.port}, so nothing ran", False
        if code == "askpass":
            return "ssh_failed", ("ssh couldn't run mi's script for the password, so nothing ran: programs can't be "
                                  f"run in {os.path.dirname(self.folder)}"), True  # fmt: skip
        return code, (
            f"ssh lost or gave up the connection to {ssh.host}. If the program had started, it may have done part "
            f"of its work, or still be running there. `ssh -v -p {ssh.port} {ssh.user}@{ssh.host}` in a terminal "
            "says more"), False  # fmt: skip


# ssh's own words, by what they mean. The first that fits counts: a server that isn't the right one could
# have ssh say the others
_SAID = tuple((code, re.compile(words, re.M)) for code, words in (
    ("host_key_changed", r"^Host key verification failed|no matching host key type found"),
    ("askpass", r"^ssh_askpass: "),
    ("login_refused", r"^\S+: Permission denied \(|Too many authentication failures"),
    ("unreachable", r"^ssh: (?:connect to host|Could not resolve hostname) |^Connection timed out during banner"),
))  # fmt: skip


_SOFTWARE = re.compile(
    rb"^debug1: Remote protocol version [^,]*, remote software version (.*)\n", re.M
)
MAX_SAID = 256 * 1024
# What it also says when all is well
_NO_FAILURE = (
    "debug1: ",
    "Authenticated to ",
    "Transferred: ",
    "Bytes per second: ",
    "Warning: ",
    "** ",
)
_LOST = re.compile(r"^Connection to \S+ closed by remote host\.\r?\n\Z", re.M)


def _answers(path: str) -> bool:
    with socket.socket(socket.AF_UNIX) as probe:
        try:
            probe.connect(path)
        except OSError:
            return False
    return True


def _mi() -> str:
    from mi_bot.launch import mi_shell

    return mi_shell()
