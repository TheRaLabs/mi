"""OS-level containment for the model runtime.

The model runtime processes prompts that can contain secrets (in `direct` mode) and
untrusted text. It never needs the network, so where the OS lets us, it gets none:

* macOS: `sandbox-exec` (Seatbelt). The llama-server profile denies all network except
  Unix sockets inside its private socket dir (so not the DNS responder, docker.sock or any
  other local daemon) and all file writes outside that dir, so it is
  `network: os` and `filesystem: os`. The Ollama profile allows TCP to this host only
  (Ollama and its runner talk over 127.0.0.1; Seatbelt's "localhost" also matches the
  host's other interface addresses, which still never leaves the machine) and denies
  every off-host connection, so it is `network: os` only.
* Linux: `unshare -rn` runs llama-server in a fresh network namespace with only a
  (down) loopback; it still serves on a path-based Unix socket, which works across
  namespaces. That is `network: os`. Inside that namespace, on a kernel with Landlock
  ABI >= 3 (6.2+), `landlock.py` makes it read-only everywhere except its socket dir and
  then execs it: `filesystem: os`. Landlock does not cover metadata (mode, owner, xattrs,
  timestamps) of files the user owns; THREAT_MODEL.md G6 lists that residual. Each half
  is probed once and used alone when the other is missing: an older kernel gives
  `filesystem: none`, a host without unprivileged user namespaces `network: none`.
  Ollama on Linux gets nothing: its TCP port would be unreachable from a separate
  namespace.
* Windows: nothing OS-level (`none`/`none`); the guarantee rests on flags and a
  scrubbed environment. `mi doctor` and `health` say so.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from functools import cache
from pathlib import Path

SANDBOX_EXEC = "/usr/bin/sandbox-exec"

UNIX_ONLY_PROFILE = """(version 1)
(allow default)
(deny network*)
(allow network* (local unix (subpath (param "SOCKDIR"))))
(allow network* (remote unix (subpath (param "SOCKDIR"))))
(deny file-write*)
(allow file-write* (subpath (param "SOCKDIR")))
(allow file-write-data (literal "/dev/null"))
"""

LOOPBACK_PROFILE = """(version 1)
(allow default)
(deny network*)
(allow network* (local unix))
(allow network* (remote unix))
(allow network-bind (local ip "localhost:*"))
(allow network-inbound (local ip "localhost:*"))
(allow network-outbound (remote ip "localhost:*"))
"""

LEVELS = {"none": 0, "network": 1, "network+filesystem": 2}


@dataclass(frozen=True)
class Containment:
    network: str  # "os" | "none"
    filesystem: str  # "os" | "none"
    mechanism: str  # "sandbox-exec" | "unshare" | "landlock" | "unshare+landlock" | "none"

    def level(self) -> int:
        if self.network != "os":
            return 0
        return 2 if self.filesystem == "os" else 1

    def meets(self, required: str) -> bool:
        return self.level() >= LEVELS[required]

    def to_dict(self) -> dict:
        return {"network": self.network, "filesystem": self.filesystem, "mechanism": self.mechanism}


NONE = Containment("none", "none", "none")


@cache
def unshare_available() -> bool:
    if not sys.platform.startswith("linux") or not shutil.which("unshare"):
        return False
    try:
        proc = subprocess.run(
            ["unshare", "-rn", "true"], capture_output=True, timeout=5, check=False,
            stdin=subprocess.DEVNULL,
        )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


LANDLOCK = str(Path(__file__).with_name("landlock.py"))


def landlock_prefix(rw_dir: str) -> list[str]:
    """argv that runs a command read-only everywhere except rw_dir (Linux, Landlock)."""
    # -I -S: no environment, user site or .pth files; the launcher needs only the stdlib.
    return [sys.executable, "-I", "-S", LANDLOCK, rw_dir, "--"]


@cache
def landlock_available() -> bool:
    """Landlock ABI >= 3, proved by running the launcher itself once, end to end."""
    if not sys.platform.startswith("linux"):
        return False
    try:
        with tempfile.TemporaryDirectory() as rw_dir:  # an OSError with no disk to write on
            proc = subprocess.run(
                [*landlock_prefix(rw_dir), "true"], capture_output=True, timeout=10,
                check=False, stdin=subprocess.DEVNULL,
            )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


def wrap(
    argv: list[str], kind: str, sockdir: Path | None, platform: str | None = None
) -> tuple[list[str], Containment]:
    """Return argv wrapped in the strongest containment available, and what it gives."""
    platform = platform or sys.platform
    if kind not in ("unix-only", "loopback"):
        raise ValueError(kind)
    if platform == "darwin" and os.path.exists(SANDBOX_EXEC):
        if kind == "unix-only":
            if sockdir is None:
                raise ValueError("unix-only containment needs the socket dir")
            real = os.path.realpath(sockdir)  # /tmp is a symlink to /private/tmp
            wrapped = [SANDBOX_EXEC, "-D", f"SOCKDIR={real}", "-p", UNIX_ONLY_PROFILE, *argv]
            return wrapped, Containment("os", "os", "sandbox-exec")
        return [SANDBOX_EXEC, "-p", LOOPBACK_PROFILE, *argv], Containment(
            "os", "none", "sandbox-exec"
        )
    if platform.startswith("linux") and kind == "unix-only":
        if sockdir is None:
            raise ValueError("unix-only containment needs the socket dir")
        prefix, network, filesystem, used = [], "none", "none", []
        if unshare_available():
            prefix += ["unshare", "-rn"]
            network = "os"
            used.append("unshare")
        if landlock_available():  # after unshare: it must still write its uid/gid maps
            prefix += landlock_prefix(os.path.realpath(sockdir))
            filesystem = "os"
            used.append("landlock")
        if used:
            return [*prefix, *argv], Containment(network, filesystem, "+".join(used))
    return list(argv), NONE


def describe() -> dict:
    """What this host can provide, for `mi doctor`."""
    probe = Path(os.sep)  # nothing is run with it, and there may be no temp folder to write in
    llama = wrap(["true"], "unix-only", probe)[1] if os.name == "posix" else NONE
    ollama = wrap(["true"], "loopback", None)[1]
    return {"llama.cpp": llama.to_dict(), "ollama": ollama.to_dict()}
