"""A terminated mi must not leave its model runtime holding RAM (regression: SIGTERM
skipped `finally`, so an orphaned llama-server kept ~1.6 GB resident)."""

import http.client
import json
import os
import signal
import stat
import subprocess
import sys
import time

import pytest

from fakes import HERE, ports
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


@pytest.mark.parametrize("surface", ["mcp", "serve"])
def test_sigterm_stops_a_command_that_an_agent_runs(tmp_path, surface):
    """It runs in a worker thread, which ends with mi and cleans up nothing."""
    began, home = tmp_path / "began", tmp_path / "home"
    code = f"import os, time; open({str(began)!r}, 'w').write(str(os.getpid())); time.sleep(60)"
    (tmp_path / "config.toml").write_text(
        f'[commands.c]\npath = "{sys.executable}"\nargs_prefix = ["-c", {json.dumps(code)}]\narg_count = 0\n'
        "timeout_seconds = 60\n"
    )
    port = ports.unused()
    env = {**os.environ, "MI_CONFIG": str(tmp_path / "config.toml"), "MI_HOME": str(home)}
    argv = [
        sys.executable,
        "-m",
        "mi_bot",
        *(["mcp"] if surface == "mcp" else ["serve", "--port", str(port)]),
    ]
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, env=env, text=True)  # fmt: skip
    until, ran = time.monotonic() + 60, 0
    try:
        if surface == "mcp":
            proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                "name": "call_command", "arguments": {"command": "c"}}}) + "\n")  # fmt: skip
            proc.stdin.flush()
        else:
            while True:
                try:
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
                    token = (home / "state" / "http-token").read_text().strip()
                    conn.request(
                        "POST",
                        "/v1/command",
                        '{"command": "c"}',
                        {"Authorization": f"Bearer {token}"},
                    )
                    break
                except OSError:
                    assert time.monotonic() < until
                    time.sleep(0.05)
        while not (began.exists() and began.read_text()):
            assert proc.poll() is None and time.monotonic() < until
            time.sleep(0.02)
        ran = int(began.read_text())
        assert alive(ran)
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=60)
        assert not alive(ran), "mi was terminated but the program it ran goes on"
    finally:
        if proc.poll() is None:
            proc.kill()
        if ran and alive(ran):
            os.kill(ran, signal.SIGKILL)


PUT_BACK = """
import signal
from mi_bot import signals

def ends(number, _):
    raise SystemExit(128 + number)

MINE = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
real = signal.signal
for number in MINE:
    real(number, ends)

def put(number, handler):  # mi takes SIGINT's first, and puts SIGHUP's back first
    was = real(number, handler)
    if number == (signal.SIGHUP if handler is ends else signal.SIGINT) and when.pop((handler is ends), None):
        signal.raise_signal(signal.SIGHUP if handler is ends else signal.SIGTERM)  # once
    return was

signal.signal = put
for when in ({True: "as they are put back"}, {False: "as they are taken"}):
    try:
        with signals.held():
            signal.raise_signal(signal.SIGTERM)
    except SystemExit as exc:
        print(exc.code, [signal.getsignal(number) is ends for number in MINE], when)
try:
    with signals.held():
        signal.raise_signal(signal.SIGINT)
        signal.raise_signal(signal.SIGTERM)
except SystemExit as exc:
    print(exc.code)
"""


@pytest.mark.skipif(os.name != "posix", reason="POSIX signals")
def test_a_signal_while_the_handlers_change_leaves_none_that_only_notes():
    """Else the next one would be noted in a list that nobody reads any more, and mi couldn't be ended."""
    said = subprocess.run(
        [sys.executable, "-c", PUT_BACK], capture_output=True, text=True, timeout=20
    )
    assert said.stdout.splitlines() == ["143 [True, True, True] {}"] * 2 + ["143"], said
