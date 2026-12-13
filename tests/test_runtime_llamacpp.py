import json
import os
import stat
import sys
import time

import pytest

from fakes import HERE
from mi_bot.runtime import sandbox
from mi_bot.runtime.client import Endpoint, ModelError
from mi_bot.runtime.llamacpp import FORBIDDEN_FLAGS, LlamaServer, RuntimeStartError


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


@pytest.mark.skipif(os.name != "posix", reason="pid file cleanup is POSIX")
def test_stale_server_from_a_killed_mi_is_reaped(tmp_path, fake_binary):
    pid_file = tmp_path / "llama.pid"
    first = LlamaServer(fake_binary, model_cfg(tmp_path), idle_seconds=0, pid_file=pid_file)
    first.client()
    orphan = first._proc
    first._proc = None  # simulate mi dying without stopping its child
    second = LlamaServer(fake_binary, model_cfg(tmp_path), idle_seconds=0, pid_file=pid_file)
    try:
        second.client()
        orphan.wait(timeout=10)
        assert orphan.returncode is not None
    finally:
        second.stop()
        if orphan.poll() is None:
            orphan.kill()
