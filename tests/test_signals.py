"""A terminated mi must not leave its model runtime holding RAM (regression: SIGTERM
skipped `finally`, so an orphaned llama-server kept ~1.6 GB resident)."""

import json
import os
import signal
import stat
import subprocess
import sys
import time

import pytest

from fakes import HERE
from fakes.model import act

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX signals")


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    # a zombie still answers kill(0); ask ps for its state
    state = subprocess.run(
        ["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True
    ).stdout.strip()
    return bool(state) and not state.startswith("Z")


def test_sigterm_stops_the_runtime(tmp_path):
    binary = tmp_path / "llama-server"
    binary.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{HERE / "fake_runtime.py"}" "$@"\n')
    binary.chmod(binary.stat().st_mode | stat.S_IXUSR)
    model = tmp_path / "fake.gguf"
    model.write_text(json.dumps({"responses": [json.dumps(act("finish", summary="hi"))]}))
    cfg = tmp_path / "config.toml"
    cfg.write_text(
        f'[runtime]\nllama_server = "{binary}"\nmodel = "{model}"\nidle_unload_seconds = 600\n'
    )
    home = tmp_path / "home"
    env = {**os.environ, "MI_CONFIG": str(cfg), "MI_HOME": str(home)}
    proc = subprocess.Popen(
        [sys.executable, "-m", "mi_bot", "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, env=env, text=True,
    )  # fmt: skip
    msg = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "run_task", "arguments": {"task": "hi"}},
    }
    proc.stdin.write(json.dumps(msg) + "\n")
    proc.stdin.flush()
    reply = json.loads(proc.stdout.readline())
    assert reply["result"]["structuredContent"]["status"] == "ok"
    pid_file = home / "state" / f"llama-{proc.pid}.pid"  # one record per owning mi process
    runtime_pid = json.loads(pid_file.read_text())["pid"]
    assert alive(runtime_pid), "the runtime should be loaded (idle unload is 10 minutes)"
    proc.send_signal(signal.SIGTERM)
    proc.wait(timeout=20)
    deadline = time.monotonic() + 15
    while alive(runtime_pid) and time.monotonic() < deadline:
        time.sleep(0.2)
    try:
        assert not alive(runtime_pid), "mi was terminated but its llama-server is still running"
    finally:
        if alive(runtime_pid):
            os.kill(runtime_pid, signal.SIGKILL)
