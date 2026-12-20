import json
import os
import signal
import stat
import subprocess
import sys
import time

import pytest

from fakes import HERE
from mi_bot.runtime import sandbox
from mi_bot.runtime.client import Endpoint, ModelError
from mi_bot.runtime.llamacpp import (
    FORBIDDEN_FLAGS,
    LlamaServer,
    RuntimeStartError,
    server_problem,
)


@pytest.fixture
def fake_binary(tmp_path):
    if os.name == "nt":
        path = tmp_path / "llama-server.cmd"
        path.write_text(f'@"{sys.executable}" "{HERE / "fake_runtime.py"}" %*\r\n')
    else:
        path = tmp_path / "llama-server"
        path.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{HERE / "fake_runtime.py"}" "$@"\n')
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return str(path)


def model_cfg(tmp_path, **cfg):
    path = tmp_path / "model.json"
    path.write_text(json.dumps(cfg))
    return str(path)


def read_record(server: LlamaServer):
    return json.loads((server._sockdir / "record.json").read_text())


def test_argv_has_hardening_flags_and_nothing_forbidden():
    s = LlamaServer("/bin/llama-server", "/m.gguf", ctx=4096, low_memory=True)
    argv = s.argv("/tmp/x/llama.sock")
    for flag in ["--no-webui", "--no-slots", "--offline", "--no-repack"]:
        assert flag in argv
    assert argv[argv.index("--cache-ram") + 1] == "0"
    assert argv[argv.index("--reasoning") + 1] == "off"
    assert argv[argv.index("--reasoning-budget") + 1] == "0"
    assert argv[argv.index("-np") + 1] == "1"
    for flag in ("--slot-save-path", "--tools", "--agent", "--connect", "--metrics", "--props"):
        assert flag not in argv
    assert not any("key" in a.lower() for a in argv)  # API key never on argv


def test_low_memory_reads_big_embeddings_lazily():
    argv = LlamaServer("/b", "/m", low_memory=True).argv("/s.sock")
    assert argv[argv.index("--lazy-mode") + 1] == "on"
    assert "--lazy-mode" not in LlamaServer("/b", "/m").argv("/s.sock")


def test_cpu_only_disables_gpu_and_repack():
    argv = LlamaServer("/b", "/m", cpu_only=True).argv("/s.sock")
    assert argv[argv.index("-ngl") + 1] == "0" and "--no-repack" in argv
    assert "--no-repack" not in LlamaServer("/b", "/m").argv("/s.sock")


@pytest.mark.parametrize("flag", ["--tools=all", "--connect", "--slot-save-path=/tmp/x", "--host"])
def test_forbidden_extra_args_rejected(flag):
    assert flag.split("=")[0] in FORBIDDEN_FLAGS
    with pytest.raises(ValueError):
        LlamaServer("/b", "/m", extra_args=(flag,))


def test_environment_is_scrubbed(monkeypatch):
    for var in (
        "LLAMA_ARG_TOOLS",
        "LLAMA_ARG_CONNECT",
        "HF_TOKEN",
        "HTTPS_PROXY",
        "OPENAI_API_KEY",
        "AWS_SECRET_ACCESS_KEY",
    ):
        monkeypatch.setenv(var, "x")
    env = LlamaServer("/b", "/m").env("k3y", None)
    assert env["LLAMA_API_KEY"] == "k3y"
    assert not [
        k
        for k in env
        if k.startswith(("LLAMA_ARG", "HF_"))
        or "PROXY" in k
        or "SECRET" in k
        or k == "OPENAI_API_KEY"
    ]
    if os.name == "posix":
        assert env["PATH"] == "/usr/bin:/bin"


@pytest.mark.skipif(os.name != "posix", reason="unix socket path")
def test_start_serves_with_key_and_rejects_without(tmp_path, fake_binary, monkeypatch):
    monkeypatch.setenv("LLAMA_ARG_TOOLS", "all")
    s = LlamaServer(fake_binary, model_cfg(tmp_path), idle_seconds=0)
    try:
        with s.session() as client:
            result = client.chat([{"role": "user", "content": "hi"}], {"type": "object"})
            assert json.loads(result.content)["action"] == "finish"
            assert client.count_tokens([{"role": "user", "content": "hello"}]) > 0
            keyless = Endpoint(unix_path=client.endpoint.unix_path)
            status, _ = keyless.request("POST", "/v1/chat/completions", {"messages": []})
            assert status == 401
            rec = read_record(s)
            assert "LLAMA_ARG_TOOLS" not in rec["env_names"]
            assert rec["home"] == os.path.realpath(s._sockdir) or rec["home"] == str(s._sockdir)
            mode = stat.S_IMODE(os.stat(s._sockdir).st_mode)
            assert mode == 0o700
    finally:
        s.stop()
    assert not s.running


@pytest.mark.skipif(os.name != "posix", reason="unix socket path")
def test_idle_unload_and_reload(tmp_path, fake_binary):
    s = LlamaServer(fake_binary, model_cfg(tmp_path), idle_seconds=1)
    try:
        with s.session():
            first_pid = s.pid
        assert s.running
        deadline = time.monotonic() + 5
        while s.running and time.monotonic() < deadline:
            time.sleep(0.1)
        assert not s.running, "model was not unloaded after idle"
        with s.session():
            assert s.running and s.pid != first_pid
    finally:
        s.stop()


@pytest.mark.skipif(os.name != "posix", reason="unix socket path")
def test_startup_failure_cleans_up(tmp_path, fake_binary):
    s = LlamaServer(fake_binary, model_cfg(tmp_path, exit_code=3), idle_seconds=0)
    with pytest.raises(RuntimeStartError, match="code 3"):
        s.client()
    assert s._sockdir is None and not s.running


LOADER_ERROR = (
    "{0}: error while loading shared libraries: libgomp.so.1: "
    "cannot open shared object file: No such file or directory"
)


def script(tmp_path, body: str) -> str:
    path = tmp_path / "llama-server"
    path.write_text("#!/bin/sh\n" + body + "\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return str(path)


@pytest.mark.skipif(os.name == "nt", reason="a POSIX loader message")
def test_a_missing_shared_library_is_named_when_the_server_will_not_start(tmp_path):
    # python:3.11-slim lacks libgomp: the release audit saw only "code 127"
    binary = script(tmp_path, f'echo "{LOADER_ERROR.format("$0")}" >&2\nexit 127')
    s = LlamaServer(binary, model_cfg(tmp_path), idle_seconds=0)
    with pytest.raises(RuntimeStartError, match=r"code 127\).*libgomp\.so\.1"):
        s.client()


@pytest.mark.skipif(os.name == "nt", reason="a POSIX loader message")
def test_the_start_error_waits_for_the_end_of_the_servers_stderr(tmp_path):
    # the exit can be seen before the stderr reader has the line: wait for its end
    late = f'(sleep 0.4; echo "{LOADER_ERROR.format("$0")}" >&2) &\nexit 127'
    s = LlamaServer(script(tmp_path, late), model_cfg(tmp_path), idle_seconds=0)
    with pytest.raises(RuntimeStartError, match=r"libgomp\.so\.1"):
        s.client()


@pytest.mark.skipif(os.name == "nt", reason="POSIX shell scripts")
def test_server_problem_names_a_missing_library_and_passes_a_working_binary(tmp_path):
    (tmp_path / "bad").mkdir()
    (tmp_path / "good").mkdir()
    bad = script(tmp_path / "bad", f'echo "{LOADER_ERROR.format("$0")}" >&2\nexit 127')
    good = script(tmp_path / "good", 'echo "version: 1 (fake)"')
    assert server_problem(bad) == "missing shared library libgomp.so.1"
    assert server_problem(good) is None
    assert server_problem(str(tmp_path / "absent")) == "not found"


def test_required_containment_is_enforced(tmp_path, fake_binary, monkeypatch):
    monkeypatch.setattr(sandbox, "wrap", lambda argv, kind, d, platform=None: (argv, sandbox.NONE))
    s = LlamaServer(fake_binary, model_cfg(tmp_path), require_containment="network")
    with pytest.raises(RuntimeStartError, match="require_containment"):
        s.client()


def test_network_only_host_refuses_network_and_filesystem(tmp_path, fake_binary, monkeypatch):
    """Linux without Landlock gives unshare alone; network+filesystem must refuse there."""
    net_only = sandbox.Containment("os", "none", "unshare")
    monkeypatch.setattr(sandbox, "wrap", lambda argv, kind, d, platform=None: (argv, net_only))
    s = LlamaServer(fake_binary, model_cfg(tmp_path), require_containment="network+filesystem")
    with pytest.raises(RuntimeStartError, match="filesystem=none"):
        s.client()


def test_unreachable_runtime_is_a_model_error():
    with pytest.raises(ModelError) as e:
        Endpoint(unix_path="/nonexistent/x.sock" if os.name == "posix" else None, port=1).request(
            "GET", "/health"
        )
    assert e.value.code == "unavailable"


# Another mi process that owns a runtime: prints its child's pid and socket dir, then holds
# the runtime until stdin closes (or it is killed).
OWNER = """
import sys
from pathlib import Path
from mi_bot.runtime.llamacpp import LlamaServer
s = LlamaServer(sys.argv[1], sys.argv[2], idle_seconds=0, pid_file=Path(sys.argv[3]))
s.client()
print(s.pid, s._sockdir, flush=True)
sys.stdin.read()
s.stop()
"""


def start_owner(tmp_path, fake_binary, pid_file):
    proc = subprocess.Popen(
        [sys.executable, "-c", OWNER, fake_binary, model_cfg(tmp_path), str(pid_file)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )  # fmt: skip
    pid, sockdir = proc.stdout.readline().split()
    return proc, int(pid), sockdir


def running(pid: int) -> bool:
    out = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True)
    return bool(out.stdout.strip()) and not out.stdout.strip().startswith("Z")


def test_a_runtime_that_died_leaves_no_socket_dir(tmp_path, fake_binary):
    # Dogfood: a runtime killed under a live mi serve was relaunched in a fresh dir and its
    # old socket dir stayed in /tmp, one per crash.
    server = LlamaServer(fake_binary, model_cfg(tmp_path), idle_seconds=0)
    try:
        server.client()
        first_dir = server._sockdir
        # Kill the runtime itself: on Windows _proc is the .cmd wrapper's cmd.exe, and
        # killing that leaves the fake running in (and holding) the socket dir.
        os.kill(read_record(server)["pid"], getattr(signal, "SIGKILL", signal.SIGTERM))
        server._proc.wait(timeout=10)
        server.client()  # relaunches
        assert server.running and server._sockdir != first_dir
        assert not first_dir.exists()
    finally:
        server.stop()


@pytest.mark.skipif(os.name != "posix", reason="pid file cleanup is POSIX")
def test_a_second_mi_leaves_a_live_mi_runtime_alone(tmp_path, fake_binary):
    # Codex review, reproduced in dogfood: `mi run` beside `mi serve` killed serve's live
    # model, because both used one pid file and the reaper never asked if its owner lived.
    pid_file = tmp_path / "llama.pid"
    owner, child, _ = start_owner(tmp_path, fake_binary, pid_file)
    second = LlamaServer(fake_binary, model_cfg(tmp_path), idle_seconds=0, pid_file=pid_file)
    try:
        second.client()
        time.sleep(0.3)
        assert running(child)
    finally:
        second.stop()
        owner.stdin.close()
        owner.wait(timeout=10)
    assert not running(child)  # its own mi still stops it


@pytest.mark.skipif(os.name != "posix", reason="pid file cleanup is POSIX")
def test_stale_server_from_a_killed_mi_is_reaped(tmp_path, fake_binary):
    pid_file = tmp_path / "llama.pid"
    owner, orphan, sockdir = start_owner(tmp_path, fake_binary, pid_file)
    owner.kill()  # mi SIGKILLed: no finally, no atexit; its child runs on in its own session
    owner.wait(timeout=10)
    assert running(orphan)
    second = LlamaServer(fake_binary, model_cfg(tmp_path), idle_seconds=0, pid_file=pid_file)
    try:
        second.client()
        deadline = time.monotonic() + 10
        while running(orphan) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not running(orphan)
        assert not os.path.exists(sockdir)  # and its socket dir left in /tmp
    finally:
        second.stop()
        if running(orphan):
            os.kill(orphan, 9)
