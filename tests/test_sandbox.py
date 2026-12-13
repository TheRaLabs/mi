"""Proves runtime containment deterministically: a probe child is started through the exact
wrapper each runtime uses, and must be denied what its profile denies. A mutation run
(no wrapper) must succeed, which proves the external check can fail."""

import os
import shutil
import socket
import subprocess
import sys

import pytest

from fakes import HERE
from mi_bot.paths import new_runtime_dir
from mi_bot.runtime import sandbox

PROBE = str(HERE / "net_probe.py")


def run_probe(argv_prefix, *args):
    out = subprocess.run(
        [*argv_prefix, sys.executable, PROBE, *args], capture_output=True, text=True, timeout=30
    )
    return out.stdout.strip() or out.stderr.strip()


def host_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("192.0.2.1", 9))  # TEST-NET: routing lookup only, no packet is sent
        ip = s.getsockname()[0]
        s.close()
        return None if ip.startswith("127.") else ip
    except OSError:
        return None


@pytest.fixture
def listeners():
    socks = []

    def listen(ip):
        s = socket.socket()
        s.bind((ip, 0))
        s.listen(8)
        socks.append(s)
        return s.getsockname()[1]

    external_ip = host_ip()
    yield {
        "loopback": ("127.0.0.1", listen("127.0.0.1")),
        "external": (external_ip, listen(external_ip)) if external_ip else ("1.1.1.1", 443),
        "external_is_local": external_ip is not None,
    }
    for s in socks:
        s.close()


def wrapper(kind, sockdir):
    argv, containment = sandbox.wrap(["__CMD__"], kind, sockdir)
    return argv[: argv.index("__CMD__")], containment


@pytest.fixture
def sockdir():
    d = new_runtime_dir()
    yield d
    import shutil

    shutil.rmtree(d, ignore_errors=True)


def test_llama_profile_matrix(listeners, sockdir):
    prefix, containment = wrapper("unix-only", sockdir)
    if containment.network != "os":
        pytest.skip(f"no OS network containment on this host ({sys.platform})")
    lo_ip, lo_port = listeners["loopback"]
    ex_ip, ex_port = listeners["external"]
    assert run_probe(prefix, "tcp", lo_ip, str(lo_port)) != "ok", "loopback must be denied"
    external = run_probe(prefix, "tcp", ex_ip, str(ex_port))
    assert external != "ok", "external must be denied"
    if not listeners["external_is_local"]:
        assert external == "errno=1"  # only EPERM proves the sandbox (not a missing network)
    unix_path = os.path.join(os.path.realpath(sockdir), "t.sock")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(unix_path)
    srv.listen(1)
    try:
        assert run_probe(prefix, "unix", unix_path) == "ok", "its unix socket must work"
    finally:
        srv.close()


def test_llama_profile_filesystem(sockdir, tmp_path):
    prefix, containment = wrapper("unix-only", sockdir)
    if containment.filesystem != "os":
        pytest.skip("no OS filesystem containment on this host")
    outside = tmp_path / "leak.txt"
    assert run_probe(prefix, "write", str(outside)) != "ok"
    assert not outside.exists()
    inside = os.path.join(os.path.realpath(sockdir), "ok.txt")
    assert run_probe(prefix, "write", inside) == "ok"
    # mutation: unwrapped, the same write succeeds, so the check above can fail
    assert run_probe([], "write", str(outside)) == "ok" and outside.exists()


NON_LOCAL = ("192.0.2.1", "9")  # TEST-NET-1: never this host; a wrapped probe sends nothing


def test_ollama_profile_matrix(listeners):
    prefix, containment = wrapper("loopback", None)
    if containment.network != "os":
        pytest.skip("no loopback-only containment on this host")
    lo_ip, lo_port = listeners["loopback"]
    assert run_probe(prefix, "tcp", lo_ip, str(lo_port)) == "ok", "loopback must be allowed"
    # Seatbelt's "localhost" covers every address of this host, so the off-host check uses a
    # non-local address; EPERM (errno 1) is the sandbox, unlike the timeout an unwrapped
    # connect gets.
    assert run_probe(prefix, "tcp", *NON_LOCAL) == "errno=1", "off-host traffic must be denied"


def test_llama_profile_denies_off_host(sockdir):
    prefix, containment = wrapper("unix-only", sockdir)
    if containment.network != "os":
        pytest.skip("no OS network containment on this host")
    result = run_probe(prefix, "tcp", *NON_LOCAL)
    assert result != "ok"
    if containment.mechanism == "sandbox-exec":
        assert result == "errno=1"


def test_mutation_unwrapped_probe_reaches_external(listeners):
    if not listeners["external_is_local"]:
        pytest.skip("no non-loopback interface to stand in for 'external'")
    ex_ip, ex_port = listeners["external"]
    assert run_probe([], "tcp", ex_ip, str(ex_port)) == "ok"


def test_containment_levels():
    full = sandbox.Containment("os", "os", "sandbox-exec")
    net = sandbox.Containment("os", "none", "unshare")
    assert full.meets("network+filesystem") and net.meets("network")
    assert not net.meets("network+filesystem") and not sandbox.NONE.meets("network")
    assert sandbox.NONE.meets("none")


def test_platform_mapping(tmp_path):
    argv, c = sandbox.wrap(["x"], "unix-only", tmp_path, platform="win32")
    assert argv == ["x"] and c == sandbox.NONE
    argv, c = sandbox.wrap(["x"], "loopback", None, platform="linux")
    assert c.network == "none"  # Ollama's TCP port would be unreachable from a netns


def test_llama_profile_denies_other_unix_sockets(sockdir):
    """Review N1: unix sockets outside the runtime's own dir (mDNSResponder, docker.sock...)
    are local egress paths; only the socket dir is allowed."""
    prefix, containment = wrapper("unix-only", sockdir)
    if containment.mechanism != "sandbox-exec":
        pytest.skip("Seatbelt-specific")
    other = new_runtime_dir()  # short path: AF_UNIX paths are capped at ~104 bytes on macOS
    outside = os.path.join(os.path.realpath(other), "daemon.sock")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(outside)
    srv.listen(1)
    try:
        assert run_probe(prefix, "unix", outside) != "ok"
        assert run_probe([], "unix", outside) == "ok"  # mutation: unwrapped it connects
    finally:
        srv.close()
        shutil.rmtree(other, ignore_errors=True)
