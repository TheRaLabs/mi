"""llama-server process management.

Started on demand, unloaded after idle. Hardening, all of it deliberate:

* listens on a Unix socket in a fresh 0700 dir (POSIX) or 127.0.0.1:<random> (Windows);
* requires a random per-launch API key, passed by environment, never argv;
* runs with a scrubbed environment: no LLAMA_* (llama-server reads LLAMA_ARG_* env vars,
  which can switch on its shell tool, agent mode or a peer-to-peer tunnel), no HF_*,
  no proxies, no HOME;
* never gets --slot-save-path, --tools, --agent, --connect, --metrics, --props or a
  log file; gets --offline, --no-webui, --no-slots, --cache-ram 0, --reasoning off;
* runs under OS containment where available (runtime/sandbox.py).
"""

from __future__ import annotations

import atexit
import collections
import contextlib
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

from mi_bot.log import EventLog
from mi_bot.paths import is_runtime_dir, new_runtime_dir
from mi_bot.runtime import sandbox
from mi_bot.runtime.client import Endpoint, OpenAIClient

PASS_ENV = (
    "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL", "CUDA_VISIBLE_DEVICES",
    "HIP_VISIBLE_DEVICES", "ROCR_VISIBLE_DEVICES", "VK_ICD_FILENAMES", "VK_DRIVER_FILES",
    "LD_LIBRARY_PATH",
)  # fmt: skip
FORBIDDEN_FLAGS = (
    "--slot-save-path", "--tools", "--agent", "-ag", "--connect", "--metrics", "--props",
    "--log-file", "--log-prompts-dir", "--mcp-servers-config", "--mcp-servers-json",
    "--ui-mcp-proxy", "--path", "-hf", "--hf-repo", "--host", "--port", "--api-key",
)  # fmt: skip


class RuntimeStartError(Exception):
    pass


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def peak_rss_children_mb() -> float:
    """Peak RSS of any waited-for child process (POSIX). macOS reports bytes, Linux KiB."""
    if os.name != "posix":
        return 0.0
    import resource  # POSIX only: importing it at module level broke every entry point on Windows

    peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    return peak / (1024 * 1024) if sys.platform == "darwin" else peak / 1024


def current_rss_mb(pid: int) -> float:
    if os.name != "posix":
        return 0.0
    try:
        out = subprocess.run(
            ["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True, check=False
        ).stdout.strip()
        return int(out) / 1024 if out else 0.0
    except (OSError, ValueError):
        return 0.0


# What a dynamic loader says when a library is missing: glibc's ld.so, then macOS dyld.
LOADER_ERRORS = (
    re.compile(r"error while loading shared libraries: ([^\s:]+)"),
    re.compile(r"Library not loaded: (\S+)"),
)


def missing_library(text: str) -> str | None:
    """The file name of a library the loader could not find, from its error, else None."""
    for pattern in LOADER_ERRORS:
        match = pattern.search(text)
        if match:
            return match.group(1).rsplit("/", 1)[-1]
    return None


def base_env(binary: str) -> dict[str, str]:
    """The environment llama-server gets, before its API key and HOME."""
    env = {k: os.environ[k] for k in PASS_ENV if k in os.environ}
    if os.name == "nt":
        sysroot = os.environ.get("SYSTEMROOT", r"C:\Windows")
        env["PATH"] = os.pathsep.join([str(Path(binary).parent), sysroot + r"\System32"])
    else:
        env["PATH"] = "/usr/bin:/bin"
    return env


# What to install when llama-server lacks a library (the README's Linux note)
LIBRARY_PACKAGES = {"libgomp.so.1": "apt install libgomp1 (Debian, Ubuntu)"}


def with_fix(problem: str) -> str:
    """Why llama-server doesn't start, and what to install where that is a library mi knows."""
    fix = next((v for k, v in LIBRARY_PACKAGES.items() if problem.endswith(" " + k)), "")
    return problem + (f". To fix: {fix}" if fix else "")


def server_problem(binary: str) -> str | None:
    """Why `llama-server --version` fails, for `mi doctor` and `mi init`; None when it runs.

    A minimal Linux image lacks libgomp, and the model then fails at its first task with
    nothing but an exit code (release audit B3), so name the library here.
    """
    if not os.path.isfile(binary):
        return "not found"
    try:
        proc = subprocess.run(
            [binary, "--version"], capture_output=True, timeout=60, check=False,
            stdin=subprocess.DEVNULL, env=base_env(binary),
        )  # fmt: skip
    except subprocess.TimeoutExpired:
        return "--version did not finish in 60 s"
    except OSError as exc:
        return f"cannot run it (errno {exc.errno})"
    if proc.returncode == 0:
        return None
    lib = missing_library(proc.stderr.decode("utf-8", "replace"))
    return (
        f"missing shared library {lib}" if lib else f"--version exited with code {proc.returncode}"
    )


class LlamaServer:
    name = "llamacpp"

    def __init__(
        self,
        binary: str,
        model_path: str,
        *,
        ctx: int = 4096,
        threads: int = 0,
        cpu_only: bool = False,
        low_memory: bool = False,
        idle_seconds: int = 300,
        require_containment: str = "none",
        start_timeout: float = 180,
        extra_args: tuple[str, ...] = (),
        log: EventLog | None = None,
        pid_file: Path | None = None,
    ):
        for flag in extra_args:
            if flag.split("=", 1)[0] in FORBIDDEN_FLAGS:
                raise ValueError(f"{flag} is not allowed for the mi runtime")
        self.binary = binary
        self.model_path = model_path
        self.ctx = ctx
        self.threads = threads
        self.cpu_only = cpu_only
        self.low_memory = low_memory
        self.idle_seconds = idle_seconds
        self.require_containment = require_containment
        self.start_timeout = start_timeout
        self.extra_args = tuple(extra_args)
        self.log = log
        self.pid_file = pid_file
        self.containment = sandbox.NONE
        self.stderr_tail: collections.deque[str] = collections.deque(maxlen=40)
        self._proc: subprocess.Popen | None = None
        self._client: OpenAIClient | None = None
        self._sockdir: Path | None = None
        self._lock = threading.RLock()
        self._busy = 0
        self._last_used = 0.0
        self._timer: threading.Timer | None = None
        self.last_peak_rss_mb = 0.0

    # -- argv and environment ----------------------------------------------------------

    def argv(self, listen: str, port: int | None = None) -> list[str]:
        args = [
            self.binary, "-m", self.model_path, "--host", listen, "-c", str(self.ctx),
            "-np", "1", "--no-webui", "--no-slots", "--cache-ram", "0", "--offline",
            "--reasoning", "off", "-lv", "1",
            # Some templates (Gemma 4) still open a thought channel with --reasoning off; it
            # sits outside the grammar and burned every output token. Budget 0 ends it at once.
            "--reasoning-budget", "0",
        ]  # fmt: skip
        if port is not None:
            args += ["--port", str(port)]
        if self.threads > 0:
            args += ["-t", str(self.threads)]
        if self.cpu_only:
            args += ["-ngl", "0"]
        if self.cpu_only or self.low_memory:
            args += ["--no-repack"]  # measured: repack doubles RSS on CPU (2.75 GB -> 1.64 GB)
        if self.low_memory:
            # Read large per-layer embedding tables from disk on demand instead of keeping
            # them resident. Measured on Gemma 4 E2B: 3567 MB -> 1763 MB RSS, ~10% slower.
            # No effect on models without such tensors.
            args += ["--lazy-mode", "on"]
        return args + list(self.extra_args)

    def env(self, api_key: str, home: Path | None) -> dict[str, str]:
        env = base_env(self.binary)
        if os.name != "nt" and home is not None:
            env["HOME"] = str(home)
        env["LLAMA_API_KEY"] = api_key
        return env

    # -- lifecycle -----------------------------------------------------------------------

    @property
    def running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    @property
    def pid(self) -> int | None:
        return self._proc.pid if self._proc else None

    def client(self) -> OpenAIClient:
        with self._lock:
            if not self.running:
                self._start()
            if self._client is None:
                raise RuntimeStartError("llama-server is not running")
            return self._client

    @contextlib.contextmanager
    def session(self):
        """Hold the runtime loaded for the duration of a task; idle timer runs after."""
        with self._lock:
            self._busy += 1
            self._cancel_timer()
        try:
            yield self.client()
        finally:
            with self._lock:
                self._busy -= 1
                self._last_used = time.monotonic()
                if self._busy == 0 and self.idle_seconds > 0:
                    self._timer = threading.Timer(self.idle_seconds, self._idle_check)
                    self._timer.daemon = True
                    self._timer.start()

    def _idle_check(self) -> None:
        with self._lock:
            if self._busy == 0 and time.monotonic() - self._last_used >= self.idle_seconds - 0.05:
                self.stop()

    def _cancel_timer(self) -> None:
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None

    def _start(self) -> None:
        if self._proc is not None:  # our previous runtime died on its own: clear it
            self._cleanup()
        self._kill_stale()
        sockdir = new_runtime_dir()
        api_key = secrets.token_urlsafe(32)
        if os.name == "posix":
            sock = str(Path(os.path.realpath(sockdir)) / "llama.sock")
            argv = self.argv(sock)
            endpoint = Endpoint(unix_path=sock, api_key=api_key)
            argv, containment = sandbox.wrap(argv, "unix-only", sockdir)
        else:
            port = free_port()
            argv = self.argv("127.0.0.1", port)
            endpoint = Endpoint(host="127.0.0.1", port=port, api_key=api_key)
            containment = sandbox.NONE
        if not containment.meets(self.require_containment):
            shutil.rmtree(sockdir, ignore_errors=True)
            raise RuntimeStartError(
                f"runtime.require_containment={self.require_containment!r}, but this host "
                f"provides network={containment.network}, filesystem={containment.filesystem}"
            )
        started = time.monotonic()
        proc = subprocess.Popen(
            argv,
            env=self.env(api_key, sockdir),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            cwd=str(sockdir),
            start_new_session=os.name == "posix",
        )
        self._proc, self._sockdir, self.containment = proc, sockdir, containment
        if not getattr(self, "_atexit", False):
            atexit.register(self.stop)  # backstop for any interpreter exit
            self._atexit = True
        drain = threading.Thread(target=self._drain, args=(proc,), daemon=True)
        drain.start()
        if self.pid_file is not None and os.name == "posix":
            # One record per owning mi process, so concurrent mi instances (mi serve beside
            # an MCP client) never take each other's live runtime for a stale one. The child
            # is identified by its unique socket path, not by name.
            record = self._record_path(self.pid_file, os.getpid())
            record.parent.mkdir(parents=True, exist_ok=True)
            record.write_text(json.dumps({"pid": proc.pid, "sock": sock, "owner": os.getpid()}))
        client = OpenAIClient(endpoint, exact_tokens=True)
        while True:
            if proc.poll() is not None:
                drain.join(timeout=2)  # its stderr may name a library the loader lacked
                lib = missing_library("\n".join(self.stderr_tail))
                self._cleanup()
                raise RuntimeStartError(
                    f"llama-server exited during startup (code {proc.returncode})"
                    + (f": missing shared library {lib}" if lib else "")
                )
            if client.health(timeout=2):
                break
            if time.monotonic() - started > self.start_timeout:
                self.stop()
                raise RuntimeStartError("llama-server did not become ready in time")
            time.sleep(0.2)
        self._client = client
        if self.log:
            ms = int((time.monotonic() - started) * 1000)
            self.log.event("runtime_start", tool="llamacpp", status="ok", duration_ms=ms)

    def _drain(self, proc: subprocess.Popen) -> None:
        for line in proc.stderr or ():
            self.stderr_tail.append(line.decode("utf-8", "replace").rstrip())

    def stop(self) -> None:
        with self._lock:
            self._cancel_timer()
            proc = self._proc
            if proc is None:
                return
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=10)
            self.last_peak_rss_mb = peak_rss_children_mb()
            self._cleanup()
            if self.log:
                self.log.event("runtime_stop", tool="llamacpp", status="ok")

    def _cleanup(self) -> None:
        if self._sockdir is not None:
            shutil.rmtree(self._sockdir, ignore_errors=True)
        if self.pid_file is not None:
            self._record_path(self.pid_file, os.getpid()).unlink(missing_ok=True)
        self._proc, self._client, self._sockdir = None, None, None

    @staticmethod
    def _record_path(pid_file: Path, owner: int) -> Path:
        return pid_file.with_name(f"{pid_file.stem}-{owner}{pid_file.suffix}")

    def _kill_stale(self) -> None:
        """A mi that was SIGKILLed can leave its llama-server holding RAM. Reap only runtimes
        whose owning mi is gone: another live mi's runtime is in use, not stale."""
        if self.pid_file is None or os.name != "posix":
            return
        name = re.compile(
            rf"{re.escape(self.pid_file.stem)}-(\d+){re.escape(self.pid_file.suffix)}"
        )
        for record in self.pid_file.parent.glob(f"{self.pid_file.stem}-*{self.pid_file.suffix}"):
            match = name.fullmatch(record.name)
            if not match or _alive(int(match.group(1))):
                continue
            try:
                info = json.loads(record.read_text())
                pid, sock = int(info["pid"]), str(info["sock"])
                cmd = subprocess.run(
                    ["ps", "-o", "command=", "-p", str(pid)],
                    capture_output=True,
                    text=True,
                    check=False,
                ).stdout
                if sock and sock in cmd:  # our child: its argv holds this launch's socket
                    os.kill(pid, 15)
                sockdir = Path(sock).parent
                if is_runtime_dir(sockdir):
                    shutil.rmtree(sockdir, ignore_errors=True)  # its socket dir in /tmp
            except (OSError, ValueError, KeyError, TypeError):
                pass  # no stale process, or not one of ours
            record.unlink(missing_ok=True)


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True  # exists, owned by someone else
    return True
