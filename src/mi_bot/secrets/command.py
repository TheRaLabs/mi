"""A store that is any program which prints one value (docs/sdlc/next-asks/spec.md S).

    [stores.command.vault]
    argv = ["/opt/homebrew/bin/vault", "kv", "get", "-field={field}", "{path}"]
    real_home = true

`ref = "vault://secret/myapp#api_key"` then runs it with secret/myapp and api_key filled in.

The program is the user's choice, and so is every reference: no agent or model can write one.
mi runs it the way it runs a `[commands]` program, not the way it runs `op` or `bw`: with no
shell, in an empty folder, and with none of mi's own environment beyond what `pass_env` names.
mi often runs inside an agent's session, whose variables and working folder the user didn't
choose for this program, and many of these CLIs take their server's address from there.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass

from mi_bot import faults
from mi_bot.secrets.base import (
    SecretError,
    SecretNotFound,
    SecretValue,
    StoreLocked,
    StoreUnavailable,
    split_ref,
    strip_one_newline,
)

MAX_OUTPUT = 64 * 1024
_MARK = re.compile(r"\{(path|field)\}")


@dataclass(frozen=True)
class CommandStore:
    """One [stores.command.NAME] table. config.py checks it; `filled` checks each reference."""

    name: str
    argv: tuple[str, ...] = ()
    pass_env: tuple[str, ...] = ()  # variables of mi's own environment the program gets too
    # HOME is the user's own, so the program finds its login. That hands it every login there,
    # so the config has to say so, as for a command
    real_home: bool = False
    timeout_seconds: int = 30
    # the program prints a JSON object, and #field names the member of it that is the value
    json_field: bool = False

    @property
    def scheme(self) -> str:
        return self.name

    def available(self) -> bool:
        return os.path.isfile(self.argv[0]) and os.access(self.argv[0], os.X_OK)

    def filled(self, ref: str) -> tuple[list[str], str]:
        """What to run for `ref`, and its field. The config's own check of a reference, too."""
        path, mark, field = split_ref(ref, self.name).partition("#")
        if not path or (mark and not field) or not ref.isprintable():
            raise SecretNotFound(f"{self.name}:// references are PATH or PATH#FIELD, in plain text")
        in_argv = any("{field}" in arg for arg in self.argv)
        if in_argv and not field:
            raise SecretNotFound(f"{self.name}:// references need a #field")
        if field and not (in_argv or self.json_field):  # ignored, it would be the wrong value
            raise SecretNotFound(f"{self.name}:// references take no #field: its argv has none")
        values, argv = {"path": path, "field": field}, [self.argv[0]]
        for arg in self.argv[1:]:
            argv.append(_MARK.sub(lambda m: values[m[1]], arg))  # once: a path isn't a template
            if _MARK.match(arg) and argv[-1].startswith("-"):
                raise SecretNotFound(f"the program of the {self.name} store would read a path or "
                                     "#field that starts with - as an option")  # fmt: skip
        return argv, field

    def fetch(self, ref: str) -> SecretValue:
        argv, field = self.filled(ref)
        folder = tempfile.mkdtemp(prefix="mi-store-")
        try:
            code, out = self._run(argv, folder)
        finally:
            shutil.rmtree(folder, ignore_errors=True)
        if code != 0:  # signed out, no such secret, no network: only the program knows which
            raise StoreUnavailable(f"the program of the {self.name} store failed (exit {code}); "
                                   "the user can run it in a terminal to see why")  # fmt: skip
        try:
            value = strip_one_newline(out).decode("utf-8")
            if field and self.json_field:
                value = self._member(value, field)
            data = value.encode("utf-8")  # JSON can spell half a character
        except UnicodeError:  # its message quotes what it couldn't read
            raise SecretError(f"the {self.name} store printed something other than text") from None
        if not value.strip():
            raise SecretNotFound(f"the {self.name} store printed no value")
        return SecretValue(data)

    def _member(self, text: str, field: str) -> str:
        try:
            found = json.loads(text)
        except (ValueError, RecursionError):
            found = None
        if not isinstance(found, dict):
            raise SecretError(f"the {self.name} store printed something other than a JSON object, "
                              "so it has no #field")  # fmt: skip
        value = found.get(field)
        if isinstance(value, int) and not isinstance(value, bool):  # a PIN, say
            value = str(value)
        if not isinstance(value, str):
            raise SecretNotFound(f"the JSON the {self.name} store printed has no such text field")
        return value

    def _env(self, folder: str) -> dict[str, str]:
        from mi_bot.config import BASE_ENV_KEYS  # config imports this module

        home = os.path.expanduser("~") if self.real_home else folder
        path = os.pathsep.join([os.path.dirname(self.argv[0]), os.defpath])
        env = {"PATH": path, "HOME": home, "TMPDIR": folder, "TEMP": folder, "TMP": folder}
        return env | {k: os.environ[k] for k in (*BASE_ENV_KEYS, *self.pass_env) if k in os.environ}

    def _run(self, argv: list[str], folder: str) -> tuple[int, bytes]:
        """The exit code and stdout. It gets no stdin, and on POSIX no terminal either, so a
        question it asks can't wait for an answer. stderr is dropped unread. If it doesn't end
        by itself it is killed, on POSIX with everything it started."""
        posix = os.name == "posix"
        try:
            proc = subprocess.Popen(
                argv, env=self._env(folder), cwd=folder, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=posix,
                creationflags=0 if posix else subprocess.CREATE_NEW_PROCESS_GROUP,
            )  # fmt: skip
        except OSError as exc:
            raise StoreUnavailable(f"the program of the {self.name} store can't be started "
                                   f"({faults.why(exc)})") from None  # fmt: skip
        read: list[bytes] = []
        # a thread, since Windows can't wait for a pipe and a deadline at once
        reader = threading.Thread(
            target=lambda: read.append(proc.stdout.read(MAX_OUTPUT + 1)), daemon=True
        )
        reader.start()
        ends = time.monotonic() + self.timeout_seconds
        try:
            reader.join(self.timeout_seconds)
            if not reader.is_alive():
                if len(read[0]) > MAX_OUTPUT:  # it may never stop, so it isn't waited for
                    raise SecretError(f"the {self.name} store printed over 64 KiB")
                return proc.wait(max(0.1, ends - time.monotonic())), read[0]
        except subprocess.TimeoutExpired:
            pass
        finally:
            if proc.returncode is None:  # not waited for yet, so the id is still its own
                with contextlib.suppress(OSError):
                    os.killpg(proc.pid, signal.SIGKILL) if posix else proc.kill()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(5)
                reader.join(5)
            if not reader.is_alive():  # closing it under a read would block
                proc.stdout.close()
        raise StoreLocked(f"the program of the {self.name} store didn't finish in "
                          f"{self.timeout_seconds} s (waiting for a sign-in?)")  # fmt: skip
