import io
import json
import os
import secrets
import stat
import string
import subprocess
import sys

import pytest

from fakes import HERE
from fakes.model import ScriptedRuntime, act
from mi_bot.config import parse
from mi_bot.log import EventLog
from mi_bot.mcp import stdio
from mi_bot.mcp.protocol import MODERN, SUPPORTED, Dispatcher, Session
from mi_bot.secrets.stores import MemoryStore
from mi_bot.service import Service


@pytest.fixture(params=["random", "no_digit"])
def canary(request, canary):
    """The conftest canary, and one with no digit: the entropy heuristic needs a digit, so it
    misses that one every time (and ~0.4% of random canaries). Only exact matching on a
    fetched value catches it."""
    if request.param == "no_digit":
        return "cnry_" + "".join(secrets.choice(string.ascii_letters + "-_") for _ in range(32))
    return canary


@pytest.fixture
def service(tmp_path, canary):
    cfg = parse(
        {
            # every env-file operation on for agents, so all five tools are listed (B1)
            "security": {"agent_envfile_ops": ["keys", "compare", "copy", "move", "set"]},
            "commands": {"x": {"path": sys.executable}},  # without one call_command isn't listed
            "secrets": {
                "tok": {
                    "ref": "memory://tok",
                    "description": "a token",
                    "allow_urls": ["https://api.example/"],
                    "model_visible": True,
                }
            },
        }
    )
    # The model reads the secret, then echoes it in its summary. A model can only leak a value
    # it was shown, and every value shown to it is fetched through the broker, so the exact
    # scrubber must catch this one every time, whatever the value looks like.
    script = [
        {"action": "read_secret", "args": {"name": "tok"}},
        act("finish", summary=f"done; token was {canary}"),
    ]
    svc = Service(
        cfg, runtime=ScriptedRuntime(script),
        stores={"memory": MemoryStore({"tok": canary})}, confirm=lambda *a: True,
        log=EventLog(tmp_path / "mi.log", echo_warnings=False),
    )  # fmt: skip
    return svc


TOOLS = ["call_api", "call_command", "run_task", "list_secrets", "request_secret", "check_secret",
         "health"]  # fmt: skip
# the env-file operations (docs/sdlc/env-file-commands/part1-spec.md, P6)
ENVFILE = ["envfile_keys", "envfile_compare", "envfile_copy", "envfile_move", "envfile_set",
           "envfile_fill"]  # fmt: skip


def rpc(method, params=None, id=1, modern=False):
    params = dict(params or {})
    if modern:
        params["_meta"] = {
            "io.modelcontextprotocol/protocolVersion": MODERN,
            "io.modelcontextprotocol/clientInfo": {"name": "test", "version": "1"},
            "io.modelcontextprotocol/clientCapabilities": {},
        }
    msg = {"jsonrpc": "2.0", "method": method, "params": params}
    if id is not None:
        msg["id"] = id
    return msg


def test_legacy_handshake_and_tools(service):
    d, s = Dispatcher(service), Session()
    init = d.handle(
        rpc(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "c", "version": "1"},
            },
        ),
        s,
    )
    assert init["result"]["protocolVersion"] == "2025-06-18"
    assert init["result"]["capabilities"] == {"tools": {"listChanged": True}}
    assert d.handle(rpc("notifications/initialized", id=None), s) is None
    assert d.handle(rpc("ping"), s)["result"] == {}
    tools = d.handle(rpc("tools/list"), s)["result"]["tools"]
    assert [t["name"] for t in tools] == [*TOOLS, *ENVFILE]
    assert "resultType" not in d.handle(rpc("tools/list"), s)["result"]


def test_legacy_version_negotiation_falls_back_to_latest_legacy(service):
    r = Dispatcher(service).handle(rpc("initialize", {"protocolVersion": "1999-01-01"}), Session())
    assert r["result"]["protocolVersion"] == "2025-11-25"


def test_modern_stateless_discover_and_list(service):
    d = Dispatcher(service)
    disc = d.handle(rpc("server/discover", modern=True), Session())["result"]
    assert disc["resultType"] == "complete" and MODERN in disc["supportedVersions"]
    assert disc["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] == "mi"
    assert disc["ttlMs"] > 0 and disc["cacheScope"] == "private"
    listed = d.handle(rpc("tools/list", modern=True), Session())["result"]
    assert listed["resultType"] == "complete" and len(listed["tools"]) == len(TOOLS + ENVFILE)
    assert "ttlMs" in listed


def told(service, method, modern=False):
    return Dispatcher(service).handle(rpc(method, {}, modern=modern), Session())["result"][
        "instructions"
    ]


def test_the_instructions_say_how_a_server_over_ssh_gets_its_password(service, monkeypatch):
    """Claude declines to type a server's password, and then has to know that the user can give it to mi: with nothing
    set up it said only that mi "has no secrets or commands" (docs/agent-wont-take-a-password.md)."""
    from mi_bot import cli, launch

    monkeypatch.setattr(launch, "mi_command", lambda: ("uvx", ["mi-subagent", "mcp"]))
    monkeypatch.setattr(sys, "platform", "linux")
    for text in (told(service, "initialize"), told(service, "server/discover", modern=True)):
        assert len(text) <= 2048  # Claude Code cuts them there
        lines = [x for x in text.split("`") if x.startswith("uvx mi-subagent ")]
        assert len(lines) == 3
        cert, add, server = (cli.build_parser().parse_args(x.split()[2:]) for x in lines)
        assert (
            add.store and add.keychain == f"keychain://mi/{add.name}"
        )  # mi asks for it, not the agent
        assert server.password == add.name and server.reads and server.ask_other
        # from nas-lab.lan, Claude made the name nas-lab, which mi refuses
        assert "only a-z, 0-9 and _, never a hyphen" in text
        assert cert.server.startswith(
            "https://"
        )  # for a Proxmox at home: Claude guessed at a setting instead


def test_the_instructions_leave_ssh_out_where_mi_has_none(service, monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    text = told(service, "initialize")
    assert "add-ssh" not in text and "certs add" in text


def test_modern_unsupported_version(service):
    msg = rpc("tools/list", modern=True)
    msg["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] = "2099-01-01"
    r = Dispatcher(service).handle(msg, Session())
    assert r["error"]["code"] == -32022 and r["error"]["data"]["supported"] == list(SUPPORTED)


def test_run_task_result_is_scrubbed_and_structured(service, canary):
    r = Dispatcher(service).handle(
        rpc("tools/call", {"name": "run_task", "arguments": {"task": "x"}}, modern=True), Session()
    )
    result = r["result"]
    assert result["structuredContent"]["status"] == "ok" and result["isError"] is False
    assert canary not in json.dumps(r)
    assert json.loads(result["content"][0]["text"]) == result["structuredContent"]


def test_list_secrets_shows_names_never_values(service, canary):
    r = Dispatcher(service).handle(
        rpc("tools/call", {"name": "list_secrets", "arguments": {}}), Session()
    )
    payload = r["result"]["structuredContent"]
    assert payload["data"]["secrets"][0]["name"] == "tok"
    assert canary not in json.dumps(r) and "memory://" not in json.dumps(r)


def test_list_secrets_says_what_each_slot_means():
    """Dogfood: Claude read use_in ["form"] as an http_request option, and spent two tasks
    finding out it means fill_form on a page. Every slot a secret can name is explained."""
    from mi_bot.config import INJECT_SLOTS
    from mi_bot.service import SLOT_MEANINGS

    assert set(SLOT_MEANINGS) == set(INJECT_SLOTS)
    assert "fill_form" in SLOT_MEANINGS["form"] and "page" in SLOT_MEANINGS["form"]


def test_list_secrets_carries_the_slot_legend(service):
    r = Dispatcher(service).handle(
        rpc("tools/call", {"name": "list_secrets", "arguments": {}}), Session()
    )
    data = r["result"]["structuredContent"]["data"]
    used = {slot for item in data["secrets"] for slot in item["use_in"]}
    assert used and used <= set(data["use_in_meaning"])


@pytest.mark.parametrize(
    "args", [{}, {"task": ""}, {"task": "x", "secrets": "tok"}, {"task": "x", "max_steps": 99}]
)
def test_bad_run_task_arguments(service, args):
    r = Dispatcher(service).handle(
        rpc("tools/call", {"name": "run_task", "arguments": args}), Session()
    )
    assert r["result"]["structuredContent"]["status"] == "error" and r["result"]["isError"]


def test_unknown_method_and_tool(service):
    d = Dispatcher(service)
    assert d.handle(rpc("resources/list"), Session())["error"]["code"] == -32601
    assert (
        d.handle(rpc("tools/call", {"name": "rm", "arguments": {}}), Session())["error"]["code"]
        == -32602
    )
    assert (
        d.handle({"jsonrpc": "1.0", "id": 1, "method": "x"}, Session())["error"]["code"] == -32600
    )


def test_stdio_transport_in_process(service, canary):
    lines = [
        rpc("initialize", {"protocolVersion": "2025-11-25"}, id=1),
        rpc("notifications/initialized", id=None),
        rpc("tools/call", {"name": "run_task", "arguments": {"task": "x"}}, id=2),
        rpc("tools/list", id=3, modern=True),
    ]
    stdin = io.BytesIO(b"".join(json.dumps(m).encode() + b"\n" for m in lines) + b"not json\n")
    stdout = io.BytesIO()
    stdio.serve(service, stdin, stdout)
    replies = [json.loads(line) for line in stdout.getvalue().splitlines()]
    by_id = {r.get("id"): r for r in replies}
    assert by_id[1]["result"]["protocolVersion"] == "2025-11-25"
    assert by_id[2]["result"]["structuredContent"]["status"] == "ok"
    assert by_id[2]["result"]["structuredContent"]["data"]["mi"]["redactions"] >= 1  # it was there
    assert by_id[3]["result"]["resultType"] == "complete"
    assert by_id[None]["error"]["code"] == -32700
    assert canary not in stdout.getvalue().decode()
    assert len(replies) == 4  # nothing but MCP messages on stdout


@pytest.mark.skipif(os.name != "posix", reason="fake llama-server uses a unix socket")
def test_mi_mcp_subprocess_with_fake_llama_server(tmp_path, monkeypatch):
    """The real entry point (`python -m mi_bot mcp`), real Service and LlamaServer, fake model."""
    binary = tmp_path / "llama-server"
    binary.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{HERE / "fake_runtime.py"}" "$@"\n')
    binary.chmod(binary.stat().st_mode | stat.S_IXUSR)
    model = tmp_path / "fake.gguf"
    model.write_text(
        json.dumps({"responses": [json.dumps(act("finish", summary="hello from the fake model"))]})
    )
    cfg = tmp_path / "config.toml"
    cfg.write_text(
        f'[runtime]\nllama_server = "{binary}"\nmodel = "{model}"\nidle_unload_seconds = 0\n'
    )
    env = {**os.environ, "MI_CONFIG": str(cfg), "MI_HOME": str(tmp_path / "home")}
    msgs = [
        rpc("initialize", {"protocolVersion": "2025-06-18"}, id=1),
        rpc("tools/call", {"name": "run_task", "arguments": {"task": "say hi"}}, id=2),
    ]
    proc = subprocess.run(
        [sys.executable, "-m", "mi_bot", "mcp"], input="".join(json.dumps(m) + "\n" for m in msgs),
        capture_output=True, text=True, env=env, timeout=120,
    )  # fmt: skip
    replies = {json.loads(line)["id"]: json.loads(line) for line in proc.stdout.splitlines()}
    assert replies[2]["result"]["structuredContent"]["summary"] == "hello from the fake model", (
        proc.stderr
    )


def test_health_with_explicit_gguf_path(tmp_path):
    """Regression: health said 'no model is installed' when runtime.model was a .gguf path."""
    gguf = tmp_path / "Qwen3.5-2B-Q4_K_M.gguf"
    gguf.write_bytes(b"GGUF")
    svc = Service(
        parse({"runtime": {"model": str(gguf)}}), runtime=ScriptedRuntime([]),
        stores={}, log=EventLog(tmp_path / "mi.log"),
    )  # fmt: skip
    result = svc.health()
    assert result["status"] == "ok", result
    assert result["data"]["model"] == "Qwen3.5-2B-Q4_K_M.gguf"
    assert result["data"]["model_source"] == "lmstudio-community (community)"


def test_service_builds_one_runtime_under_concurrent_first_calls(tmp_path, monkeypatch):
    """Review 1.2: two first calls on worker threads must not start two runtimes."""
    import threading
    import time as _time

    import mi_bot.service as service_mod

    built = []

    def slow_build(config, paths, log):
        _time.sleep(0.3)
        built.append(1)
        return ScriptedRuntime([])

    monkeypatch.setattr(service_mod, "build_runtime", slow_build)
    svc = Service(parse({}), stores={}, log=EventLog(tmp_path / "mi.log"))
    threads = [threading.Thread(target=lambda: svc.runner) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(built) == 1


def test_importable_without_the_resource_module(tmp_path):
    """Review 1.1: `resource` is POSIX-only; importing it at module level broke Windows."""
    code = "import sys; sys.modules['resource'] = None; import mi_bot.agent, mi_bot.service, mi_bot.cli; print('ok')"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert out.stdout.strip() == "ok", out.stderr


def test_stdio_survives_a_non_string_method(service):
    """Round-7 nit 2: one malformed line must not kill the server."""
    lines = [b'{"jsonrpc":"2.0","id":1,"method":5}\n', b'{"jsonrpc":"2.0","method":null}\n',
             json.dumps(rpc("tools/list", id=2)).encode() + b"\n"]  # fmt: skip
    stdout = io.BytesIO()
    stdio.serve(service, io.BytesIO(b"".join(lines)), stdout)
    replies = {
        json.loads(line).get("id"): json.loads(line) for line in stdout.getvalue().splitlines()
    }
    assert replies[1]["error"]["code"] == -32600 and "tools" in replies[2]["result"]


# ----------------------------------------------------- [envfiles] in list_secrets (part 2, Q16)


def test_list_secrets_shows_an_env_file_entry_with_names_never_values(tmp_path, canary):
    env = tmp_path / ".env"
    env.write_text(f"STRIPE_KEY={canary}\nSITE=https://app.example/\n")
    cfg = parse(
        {
            "envfiles": {
                "app": {
                    "path": str(env),
                    "description": "the app's keys",
                    "allow_urls": ["https://api.stripe.com/"],
                    "keys": {"BUNNY": ["https://video.bunnycdn.com/"]},
                    "public_keys": ["SITE"],
                    "confirm": True,
                }
            }
        }
    )
    svc = Service(cfg, runtime=ScriptedRuntime([]), stores={}, confirm=lambda *a: True,
                  log=EventLog(tmp_path / "mi.log", echo_warnings=False))  # fmt: skip

    def listed():
        r = Dispatcher(svc).handle(
            rpc("tools/call", {"name": "list_secrets", "arguments": {}}), Session()
        )
        assert canary not in json.dumps(r)
        return r["result"]["structuredContent"]["data"]["secrets"]

    assert listed() == [
        {
            "name": "app", "kind": "env_file", "path": str(env), "description": "the app's keys",
            "keys": ["STRIPE_KEY", "SITE"], "use_in": ["auth"],
            "allowed_urls": ["https://api.stripe.com/"],
            "key_settings": {"BUNNY": {"allow_urls": ["https://video.bunnycdn.com/"]}},
            "public_keys": ["SITE"], "confirm": True,
        }
    ]  # fmt: skip
    env.write_text(f"STRIPE_KEY={canary}\nzebra kumquat\n")
    (item,) = listed()
    assert item["keys"] == [] and item["error"] == "env_file_refused"
    assert "line 2" in item["problem"] and "zebra" not in item["problem"]
    # confirm_all asks for every entry, so the listing says it does
    svc.config = parse({"security": {"confirm_all": True}, "envfiles": {"app": {"path": str(env)}}})
    (item,) = listed()
    assert item["confirm"] is True


# ------------------------------------------- commands in list_secrets (push-one-secret P13)


def _listed(tmp_path, cfg) -> dict:
    svc = Service(cfg, runtime=ScriptedRuntime([]), stores={}, confirm=lambda *a: True,
                  log=EventLog(tmp_path / "mi.log", echo_warnings=False))  # fmt: skip
    r = Dispatcher(svc).handle(
        rpc("tools/call", {"name": "list_secrets", "arguments": {}}), Session()
    )
    return r["result"]["structuredContent"]


def test_list_secrets_shows_what_each_command_is_handed(tmp_path, canary):
    env = tmp_path / ".env"
    env.write_text(f"ANTHROPIC_API_KEY={canary}\n")
    cfg = parse(
        {
            "secrets": {"railway": {"ref": "memory://railway"}},
            "envfiles": {"app": {"path": str(env)}},
            "commands": {
                "push": {"path": sys.executable, "description": "pushes the key",
                         "env": {"RAILWAY_TOKEN": "railway"}, "stdin": "app.ANTHROPIC_API_KEY"},
                "plain": {"path": sys.executable},
                "login": {"path": sys.executable, "real_home": True},
                "typed": {"path": sys.executable, "stdin": {"prompt": "API_KEY"}},
            },
        }
    )  # fmt: skip
    listed = _listed(tmp_path, cfg)
    assert canary not in json.dumps(listed)
    for command in listed["data"]["commands"]:  # what an agent needs for call_command (C7)
        rules = {k: command.pop(k) for k in ("args_prefix", "allow_args", "deny_args", "arg_count",
                                             "call_command_asks")}  # fmt: skip
        assert rules == {"args_prefix": [], "allow_args": [], "deny_args": [], "arg_count": None,
                         "call_command_asks": True}  # fmt: skip
    assert listed["data"]["commands"] == [
        {"name": "login", "description": "", "secrets": [], "env": {}, "stdin": None,
         "real_home": True, "confirm": True},
        {"name": "plain", "description": "", "secrets": [], "env": {}, "stdin": None,
         "real_home": False, "confirm": False},
        {"name": "push", "description": "pushes the key",
         "secrets": ["app.ANTHROPIC_API_KEY", "railway"], "env": {"RAILWAY_TOKEN": "railway"},
         "stdin": "app.ANTHROPIC_API_KEY", "real_home": False, "confirm": True},
        # a typed value (P2): its label, and no secret
        {"name": "typed", "description": "", "secrets": [], "env": {},
         "stdin": {"prompt": "API_KEY"}, "real_home": False, "confirm": True},
    ]  # fmt: skip


def test_list_secrets_says_when_nothing_is_configured(tmp_path):
    summary = _listed(tmp_path, parse({}))["summary"]
    assert "nothing is configured" in summary
    assert "mi config template" in summary and "mi config path" in summary
    configured = parse({"secrets": {"railway": {"ref": "memory://railway"}}})
    assert "nothing is configured" not in _listed(tmp_path, configured)["summary"]
