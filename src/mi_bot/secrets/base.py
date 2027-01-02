"""The SecretStore interface and the in-memory secret container.

Stores are thin wrappers around each password manager's own CLI. Rules every store keeps:

* a secret value never appears in a subprocess argv (visible to other local users via
  `ps`); only references do, unlock passwords go through stdin and session keys through
  the environment;
* a CLI's stderr is never copied into an exception message, since it may echo input;
* nothing is written to disk.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from typing import Protocol


class SecretError(Exception):
    """Base error. `code` is stable; messages never contain values or CLI output."""

    code = "secret_error"
    needs_user = False


class StoreLocked(SecretError):
    code = "store_locked"
    needs_user = True


class StoreUnavailable(SecretError):
    code = "store_unavailable"
    needs_user = True


class SecretNotFound(SecretError):
    code = "not_found"


class DialogBusy(SecretError):
    code = "busy"


class GivenUp(DialogBusy):
    """The agent stopped waiting before the question had its turn."""

    code = "cancelled"


class ConfirmationDenied(SecretError):
    code = "confirmation_denied"
    needs_user = True


class SecretValue:
    """Holds a value in a mutable buffer so it can be zeroed when the task ends.

    Best effort only: `reveal()` has to produce a Python str for HTTP headers and
    environment variables, and CPython strings are immutable, so copies can outlive
    `wipe()` until garbage collection. THREAT_MODEL.md states this limit.
    """

    __slots__ = ("_buf",)

    def __init__(self, data: bytes | bytearray | str):
        if isinstance(data, str):
            data = data.encode("utf-8")
        self._buf = bytearray(data)

    def reveal(self) -> str:
        return self._buf.decode("utf-8")

    def wipe(self) -> None:
        for i in range(len(self._buf)):
            self._buf[i] = 0
        self._buf = bytearray()

    def __len__(self) -> int:
        return len(self._buf)

    def __repr__(self) -> str:
        return "SecretValue(***)"

    __str__ = __repr__


class SecretStore(Protocol):
    scheme: str

    def fetch(self, ref: str) -> SecretValue: ...

    def available(self) -> bool: ...


def strip_one_newline(data: bytes) -> bytes:
    if data.endswith(b"\r\n"):
        return data[:-2]
    if data.endswith(b"\n"):
        return data[:-1]
    return data


def find_binary(configured: str | None, default: str) -> str | None:
    if configured:
        return configured if os.path.exists(configured) else None
    return shutil.which(default)


def run_cli(
    argv: list[str],
    *,
    stdin: bytes | None = None,
    env: dict[str, str] | None = None,
    timeout: float = 30,
) -> tuple[int, bytes, str]:
    """Run a store CLI. Returns (exit code, stdout bytes, lowercased stderr for matching).

    `env` adds to (and overrides) mi's own environment; the CLI inherits the rest.
    """
    full_env = {**os.environ, **env} if env else None
    try:
        proc = subprocess.run(
            argv,
            input=stdin,
            stdin=None if stdin is not None else subprocess.DEVNULL,
            capture_output=True,
            env=full_env,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        raise StoreUnavailable(f"{os.path.basename(argv[0])} is not installed") from None
    except subprocess.TimeoutExpired:
        raise StoreLocked(
            f"{os.path.basename(argv[0])} did not answer (waiting for an unlock prompt?)"
        ) from None
    finally:
        if full_env:
            full_env.clear()  # drop our references to any session key; best effort
    return proc.returncode, proc.stdout, proc.stderr.decode("utf-8", "replace").lower()


def split_ref(ref: str, scheme: str) -> str:
    prefix = scheme + "://"
    if not ref.startswith(prefix) or len(ref) == len(prefix):
        raise SecretNotFound(f"not a {scheme}:// reference")
    return ref[len(prefix) :]
