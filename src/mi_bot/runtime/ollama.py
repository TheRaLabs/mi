"""Optional Ollama backend, for users who already have Ollama and its models.

mi never talks to an Ollama daemon it did not start: an existing daemon's effective
cloud setting cannot be verified (a config change needs a restart to apply). Instead mi
launches its own private `ollama serve` on a random loopback port with
OLLAMA_NO_CLOUD=1, using the user's installed binary and model store, and:

* refuses to start if ~/.ollama/server.json explicitly enables cloud
  ("disable_ollama_cloud": false);
* refuses model names with a cloud tag or suffix;
* asks /api/show before the first prompt and refuses any model that carries
  remote-model metadata (remote_host / remote_model);
* runs under a loopback-only macOS sandbox where available.

Token accounting here is an estimate (Ollama's templates are opaque), calibrated at
load and checked after every call; see budget.py.
"""

from __future__ import annotations

import atexit
import contextlib
import json
import os
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path

from mi_bot.log import EventLog
from mi_bot.runtime import sandbox
from mi_bot.runtime.client import Endpoint, OpenAIClient
from mi_bot.runtime.llamacpp import RuntimeStartError, free_port

CLOUD_TAG = re.compile(r"(^|[:\-_/])cloud($|[:\-_/])", re.I)


class OllamaRefused(RuntimeStartError):
    pass


def check_server_json(home: Path | None = None) -> None:
    path = (home or Path.home()) / ".ollama" / "server.json"
    if not path.exists():
        return
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise OllamaRefused(f"{path} is unreadable; fix or remove it") from None
    if isinstance(data, dict) and data.get("disable_ollama_cloud") is False:
        raise OllamaRefused(
            f'{path} sets "disable_ollama_cloud": false; mi only runs Ollama with cloud disabled'
        )


def check_model_name(model: str) -> None:
    if not model or CLOUD_TAG.search(model):
        raise OllamaRefused(f"refusing Ollama model {model!r}: cloud models are never allowed")


class OllamaServer:
    name = "ollama"

    def __init__(
        self,
        model: str,
        *,
        binary: str = "ollama",
        ctx: int = 4096,
        idle_seconds: int = 300,
        require_containment: str = "none",
        start_timeout: float = 60,
        log: EventLog | None = None,
        home: Path | None = None,
    ):
        check_model_name(model)
        self.model = model
        self.binary = shutil.which(binary) or binary
        self.ctx = ctx
        self.idle_seconds = idle_seconds
        self.require_containment = require_containment
        self.start_timeout = start_timeout
        self.log = log
        self.home = home
        self.containment = sandbox.NONE
        self.framing = (64.0, 16.0)  # (fixed, per-message) token overhead, calibrated at start
        self._proc: subprocess.Popen | None = None
        self._client: OpenAIClient | None = None
        self._lock = threading.RLock()
        self._busy = 0
        self._timer: threading.Timer | None = None

    @property
    def running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def env(self, port: int) -> dict[str, str]:
        keep = ("PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "TEMP", "TMP", "TMPDIR", "LANG",
                "OLLAMA_MODELS", "CUDA_VISIBLE_DEVICES", "HIP_VISIBLE_DEVICES")  # fmt: skip
        env = {k: os.environ[k] for k in keep if k in os.environ}
        if self.home is not None:
            env["HOME"] = str(self.home)
        env.update(
            OLLAMA_NO_CLOUD="1",
            OLLAMA_HOST=f"127.0.0.1:{port}",
            OLLAMA_CONTEXT_LENGTH=str(self.ctx),
            OLLAMA_KEEP_ALIVE=f"{max(self.idle_seconds, 1)}s",
        )
        return env

    def client(self) -> OpenAIClient:
        with self._lock:
            if not self.running:
                self._start()
            if self._client is None:
                raise RuntimeStartError("ollama is not running")
            return self._client

    @contextlib.contextmanager
    def session(self):
        with self._lock:
            self._busy += 1
            if self._timer:
                self._timer.cancel()
        try:
            yield self.client()
        finally:
            with self._lock:
                self._busy -= 1
                if self._busy == 0 and self.idle_seconds > 0:
                    self._timer = threading.Timer(self.idle_seconds, self._idle_stop)
                    self._timer.daemon = True
                    self._timer.start()

    def _idle_stop(self) -> None:
        with self._lock:
            if self._busy == 0:
                self.stop()

    def _start(self) -> None:
        check_server_json(self.home)
        port = free_port()
        argv, containment = sandbox.wrap([self.binary, "serve"], "loopback", None)
        if not containment.meets(self.require_containment):
            raise RuntimeStartError(
                f"runtime.require_containment={self.require_containment!r} is not available for Ollama here"
            )
        proc = subprocess.Popen(
            argv,
            env=self.env(port),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=os.name == "posix",
        )
        self._proc, self.containment = proc, containment
        if not getattr(self, "_atexit", False):
            atexit.register(self.stop)  # backstop for any interpreter exit
            self._atexit = True
        endpoint = Endpoint(host="127.0.0.1", port=port)
        started = time.monotonic()
        while True:
            if proc.poll() is not None:
                self._proc = None
                raise RuntimeStartError(
                    f"ollama serve exited during startup (code {proc.returncode})"
                )
            with contextlib.suppress(Exception):  # not up yet
                if endpoint.request("GET", "/api/version", None, 2)[0] == 200:
                    break
            if time.monotonic() - started > self.start_timeout:
                self.stop()
                raise RuntimeStartError("ollama serve did not become ready in time")
            time.sleep(0.2)
        try:
            self._check_remote(endpoint)
            self._client = OpenAIClient(endpoint, model=self.model, exact_tokens=False)
            self.framing = self._calibrate(endpoint)
        except Exception:
            self.stop()
            raise
        if self.log:
            self.log.event("runtime_start", tool="ollama", status="ok")

    def _check_remote(self, endpoint: Endpoint) -> None:
        status, data = endpoint.request("POST", "/api/show", {"model": self.model}, 30)
        if status != 200 or not isinstance(data, dict):
            raise OllamaRefused(f"Ollama does not have model {self.model!r} (ollama pull it first)")
        if data.get("remote_host") or data.get("remote_model"):
            raise OllamaRefused(f"refusing {self.model!r}: Ollama reports it as a remote model")

    def _calibrate(self, endpoint: Endpoint) -> tuple[float, float]:
        """Measure template overhead: prompt tokens minus content bytes, for 1 and 3 messages."""

        def overhead(messages: list[dict[str, str]]) -> float:
            body = {"model": self.model, "messages": messages, "stream": False,
                    "options": {"num_predict": 1, "num_ctx": self.ctx}}  # fmt: skip
            status, data = endpoint.request("POST", "/api/chat", body, 120)
            if status != 200 or not isinstance(data, dict):
                raise RuntimeStartError("Ollama calibration request failed")
            content = sum(len(m["content"].encode()) for m in messages)
            return max(0.0, float(data.get("prompt_eval_count", 0)) - content)

        one = overhead([{"role": "user", "content": "hi"}])
        three = overhead(
            [
                {"role": "system", "content": "s"},
                {"role": "user", "content": "u"},
                {"role": "assistant", "content": "a"},
            ]
        )
        per_message = max(0.0, (three - one) / 2)
        fixed = max(0.0, one - per_message)
        # x1.5 margin + 64: an estimate, not a bound, and disclosed as such.
        return fixed * 1.5 + 64, per_message * 1.5

    def stop(self) -> None:
        with self._lock:
            if self._timer:
                self._timer.cancel()
            proc = self._proc
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
            self._proc, self._client = None, None
