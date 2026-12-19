"""The local HTTP server: loopback only, token, Host and Origin checks, MCP and REST."""

import http.client
import json
import os
import socket
import threading

import pytest
from test_sandbox import host_ip

from fakes.model import ScriptedRuntime, act
from mi_bot import auth
from mi_bot.config import ConfigError, parse
from mi_bot.log import EventLog
from mi_bot.mcp.http import make_server
from mi_bot.mcp.protocol import MODERN
from mi_bot.paths import get_paths
from mi_bot.secrets.stores import MemoryStore
from mi_bot.service import Service

TOKEN = "t0ken-" + "x" * 30


@pytest.fixture
def server(tmp_path):
    svc = Service(
        parse({}), runtime=ScriptedRuntime([act("finish", summary="done")] * 5),
        stores={"memory": MemoryStore()}, confirm=lambda *a: True,
        log=EventLog(tmp_path / "mi.log", echo_warnings=False),
    )  # fmt: skip
    srv = make_server(svc, TOKEN, 0)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()
    srv.server_close()


def call(port, method, path, body=None, headers=None, token=TOKEN, host=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    h = {"Content-Type": "application/json"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    if host:
        conn.putrequest(method, path, skip_host=True)
        conn.putheader("Host", host)
        for k, v in h.items():
            conn.putheader(k, v)
        data = json.dumps(body).encode() if body is not None else b""
        conn.putheader("Content-Length", str(len(data)))
        conn.endheaders(data)
    else:
        h.update(headers or {})
        conn.request(method, path, json.dumps(body) if body is not None else None, h)
    resp = conn.getresponse()
    raw = resp.read()
    return resp.status, json.loads(raw) if raw else None


def test_health_and_rest_task(server):
    status, body = call(server, "GET", "/v1/health")
    assert status == 200 and body["data"]["backend"] == "llamacpp"
    status, body = call(server, "POST", "/v1/tasks", {"task": "hello"})
    assert status == 200 and body["status"] == "ok"
    status, body = call(server, "GET", "/v1/secrets")
    assert status == 200 and body["data"]["secrets"] == []


@pytest.mark.parametrize("token", [None, "wrong", TOKEN + "x"])
def test_token_required(server, token):
    assert call(server, "GET", "/v1/health", token=token)[0] == 401


def test_dns_rebinding_host_rejected(server):
    assert call(server, "GET", "/v1/health", host=f"evil.example:{server}")[0] == 403
    assert call(server, "GET", "/v1/health", host=f"localhost:{server}")[0] == 200


@pytest.mark.parametrize(
    "origin, ok", [("https://evil.example", False), ("null", False), ("http://127.0.0.1:{p}", True)]
)
def test_origin_checked(server, origin, ok):
    status, _ = call(server, "GET", "/v1/health", headers={"Origin": origin.format(p=server)})
    assert (status == 200) is ok


def test_unreachable_from_non_local_interface(server):
    ip = host_ip()
    if ip is None:
        pytest.skip("host has no non-loopback interface")
    with pytest.raises(OSError):
        socket.create_connection((ip, server), timeout=3)


def test_refuses_to_bind_anything_but_loopback():
    with pytest.raises(ValueError):
        make_server(None, TOKEN, 0, host="0.0.0.0")
    with pytest.raises(ConfigError):
        parse({"server": {"host": "0.0.0.0"}})


def test_mcp_over_http_both_eras(server):
    legacy = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "2025-06-18"},
    }
    status, body = call(server, "POST", "/mcp", legacy)
    assert status == 200 and body["result"]["protocolVersion"] == "2025-06-18"
    note = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    assert call(server, "POST", "/mcp", note)[0] == 202
    meta = {"io.modelcontextprotocol/protocolVersion": MODERN}
    modern = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {"_meta": meta}}
    hdrs = {"MCP-Protocol-Version": MODERN, "Mcp-Method": "tools/list"}
    status, body = call(server, "POST", "/mcp", modern, headers=hdrs)
    assert status == 200 and body["result"]["resultType"] == "complete"


def test_mcp_http_header_mismatch_and_errors(server):
    meta = {"io.modelcontextprotocol/protocolVersion": MODERN}
    msg = {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {"_meta": meta}}
    status, body = call(server, "POST", "/mcp", msg, headers={"MCP-Protocol-Version": "2025-06-18"})
    assert status == 400 and body["error"]["code"] == -32020
    status, body = call(
        server,
        "POST",
        "/mcp",
        msg,
        headers={"MCP-Protocol-Version": MODERN, "Mcp-Method": "tools/call"},
    )
    assert status == 400 and body["error"]["code"] == -32020
    bad = {
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/list",
        "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": "2030-01-01"}},
    }
    status, body = call(server, "POST", "/mcp", bad, headers={"MCP-Protocol-Version": "2030-01-01"})
    assert status == 400 and body["error"]["code"] == -32022
    unknown = {"jsonrpc": "2.0", "id": 5, "method": "prompts/list", "params": {"_meta": meta}}
    status, body = call(server, "POST", "/mcp", unknown, headers={"MCP-Protocol-Version": MODERN})
    assert status == 404 and body["error"]["code"] == -32601
    assert call(server, "GET", "/mcp")[0] == 405


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_token_file_is_private_and_checked():
    paths = get_paths()
    token = auth.load_token(paths, create=True)
    assert oct(paths.token_file.stat().st_mode & 0o777) == "0o600"
    assert auth.load_token(paths) == token
    paths.token_file.chmod(0o644)
    with pytest.raises(auth.TokenError, match="readable by other users"):
        auth.load_token(paths)


def test_token_compare():
    assert auth.check(f"Bearer {TOKEN}", TOKEN)
    assert not auth.check(f"Basic {TOKEN}", TOKEN) and not auth.check(None, TOKEN)
