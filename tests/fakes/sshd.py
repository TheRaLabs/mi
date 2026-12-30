"""A real sshd for tests, on a port of its own and as this user, so it needs no root: it takes a key,
and no password. What a session runs gets a HOME of the test's."""

from __future__ import annotations

import contextlib
import getpass
import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

SSHD = shutil.which("sshd", path="/usr/sbin:/usr/local/sbin:/sbin:/run/current-system/sw/bin")
MISSING = "" if SSHD and os.name == "posix" and os.getuid() else "needs an sshd, and not to be root"


def keygen(file: Path, *args: str) -> Path:
    """A key pair with no passphrase, unless `args` say otherwise."""
    subprocess.run(["ssh-keygen", "-q", "-N", "", "-C", "made-up", "-f", str(file), *(args or ("-t", "ed25519"))],
                   check=True, capture_output=True, stdin=subprocess.DEVNULL)  # fmt: skip
    return file


def public(file: Path) -> str:
    """Its type and the key, with no comment."""
    return " ".join(Path(f"{file}.pub").read_text().split()[:2])


class Sshd:
    user = getpass.getuser() if os.name == "posix" else ""

    def __init__(self, folder: Path, *keys: Path, host_keys: tuple = (), options: tuple = ()):
        folder.mkdir()
        self.folder, self.host_keys = folder, host_keys or (keygen(folder / "host"),)
        self.log = folder / "sshd.log"
        self.home = folder / "home"
        self.home.mkdir()
        (folder / "authorized").write_text("\n".join(map(public, keys)) + "\n")
        self.options = options
        for _ in range(20):  # another test may take the port between here and there
            with socket.socket() as free:
                free.bind(("127.0.0.1", 0))
                self.port = free.getsockname()[1]
            if self._started():
                return
        raise AssertionError(self.log.read_text())

    def _started(self) -> bool:
        config = self.folder / "config"
        config.write_text("\n".join([
            f"Port {self.port}", "ListenAddress 127.0.0.1", "PidFile none", "StrictModes no", "UsePAM no",
            *(f"HostKey {k}" for k in self.host_keys), f"AuthorizedKeysFile {self.folder / 'authorized'}",
            "PasswordAuthentication no", "KbdInteractiveAuthentication no", "LogLevel DEBUG2",
            f"SetEnv HOME={self.home}", *self.options]) + "\n")  # fmt: skip
        self.proc = subprocess.Popen(
            [SSHD, "-D", "-E", str(self.log), "-f", str(config)], stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
        )  # fmt: skip
        until = time.monotonic() + 60
        while self.proc.poll() is None and time.monotonic() < until:
            with contextlib.suppress(OSError):
                socket.create_connection(("127.0.0.1", self.port), 1).close()
                return self.proc.poll() is None  # and not another's, on a port it couldn't have
            time.sleep(0.02)
        self.proc.kill()
        self.proc.wait()
        return False

    def ssh(self, **more) -> dict:
        """The [commands.NAME.ssh] for it."""
        return {"host": "127.0.0.1", "user": self.user, "port": self.port,
                "host_key": public(self.host_keys[0]), "key": "nas_key", **more}  # fmt: skip

    def close(self) -> None:
        self.proc.terminate()
        self.proc.wait(60)
