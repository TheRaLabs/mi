"""A client: an agent in a container or a VM, with a token of its own and some of the keys
(docs/sdlc/validated-gaps/spec.md D2). Everything here goes over HTTP or through the CLI."""

import contextlib
import http.client
import json
import os
import re
import sys
import threading
import time

import pytest
from test_changes import User

from fakes.model import ScriptedRuntime, act
from fakes.model import http as step
from fakes.site import HOSTS, VALUE, Site, Store
from mi_bot import auth, cli, config
from mi_bot.keyring import toml
from mi_bot.log import EventLog
from mi_bot.mcp import http as mcp_http
from mi_bot.mcp import protocol
from mi_bot.mcp.http import make_server
from mi_bot.mcp.protocol import MODERN
from mi_bot.paths import get_paths
from mi_bot.service import Service
from mi_bot.uses import Uses

EXTRA = "box.internal"  # what `mi serve --allow-host` was given
MINE = {"call_api", "run_task", "list_secrets", "check_secret", "health"}


@pytest.fixture(autouse=True)
def no_credential_manager(monkeypatch):
    """On Windows the main token is in the user's own Credential Manager."""
    from mi_bot.secrets import wincred

    kept = {}
    monkeypatch.setattr(wincred, "read", kept.get)
    monkeypatch.setattr(wincred, "write", kept.__setitem__)


@pytest.fixture
def web():
    server = Site()
    yield server
    server.close()


def written(value):
    if isinstance(value, dict):
        return "{ " + ", ".join(f"{k} = {written(v)}" for k, v in value.items()) + " }"
    return toml(value)


def write(web, secrets, *, tools=None, security=None, envfiles=None, more=""):
    """The config, on disk: each secret goes to the test's site unless it says otherwise."""
    tools = {"insecure_http_hosts": HOSTS, "allow_private_hosts": HOSTS, **(tools or {})}
    parts = [f"[{name}]\n" + "".join(f"{k} = {written(v)}\n" for k, v in table.items())
             for name, table in (("tools", tools), ("security", security or {}))]  # fmt: skip
    for kind, table in (("secrets", secrets), ("envfiles", envfiles or {})):
        for name, own in table.items():
            own = {**({"ref": f"keychain://mi/{name}"} if kind == "secrets" else {}),
                   "allow_urls": [f"{web.base}/"], **own}  # fmt: skip
            parts.append(
                f"[{kind}.{name}]\n" + "".join(f"{k} = {written(v)}\n" for k, v in own.items())
            )
    file = get_paths().config_file
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text("\n".join(parts) + more, encoding="utf-8")


class Mi:
    """A running `mi serve`, asked over HTTP."""

    def __init__(self, steps=(), *, confirm=lambda *a: True, stores=None, **kw):
        self.runtime = ScriptedRuntime([*steps, *[act("finish", summary="done")] * 20])
        self.svc = Service(
            config.load(), runtime=self.runtime, stores=stores or {"keychain": Store()},
            confirm=confirm, resolver=lambda host, port: ["127.0.0.1"],
            log=EventLog(get_paths().log_file, echo_warnings=False), **kw,
        )  # fmt: skip
        auth.load_token(get_paths(), create=True)  # as `mi serve` does
        self.server = make_server(self.svc, lambda: auth.load_token(get_paths()), 0,
                                  allow_hosts=[EXTRA])  # fmt: skip
        self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()

    def raw(self, method, path, body=None, *, token=None, host=None, headers=()):
        line = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            line.putrequest(method, path, skip_host=True)
            sent = {"Host": host or f"127.0.0.1:{self.port}",
                    "Authorization": f"Bearer {token or auth.load_token(get_paths())}",
                    **dict(headers)}  # fmt: skip
            data = b"" if body is None else json.dumps(body).encode()
            for name, value in {**sent, "Content-Length": str(len(data))}.items():
                line.putheader(name, value)
            line.endheaders(data)
            answer = line.getresponse()
            return answer.status, answer.read()
        finally:
            line.close()

    def rpc(self, method, params=None, *, id=1, info=None, **kw):
        meta = {protocol.META_VERSION: MODERN, **({protocol.META_CLIENT: info} if info else {})}
        body = {"jsonrpc": "2.0", "id": id, "method": method, "params": {**(params or {}), "_meta": meta}}  # fmt: skip
        return self.raw("POST", "/mcp", body, **kw)

    def reply(self, name, args=None, **kw):
        """The whole answer to one tools/call."""
        return json.loads(self.rpc("tools/call", {"name": name, "arguments": args or {}}, **kw)[1])

    def tool(self, name, args=None, **kw):
        return self.reply(name, args, **kw)["result"]["structuredContent"]

    def get(self, url, key="mine", **kw):
        return self.tool("call_api", {"method": "GET", "url": url, "secret": key}, **kw)


@pytest.fixture
def serve():
    running = []

    def _serve(*args, **kw):
        running.append(Mi(*args, **kw))
        return running[-1]

    yield _serve
    for mi in running:
        mi.server.shutdown()
        mi.server.server_close()


def command(*argv):
    """The CLI, on whatever thread: `main` is that, and what a signal does, which only the first
    thread may set."""
    args = cli.build_parser().parse_args(argv)
    return args.func(args)


@pytest.fixture
def add(capsys):
    """`mi clients add`, for its token. It may reach the test's site unless it is told not to."""

    def _add(name, *secrets, hosts=HOSTS, verb="add"):
        capsys.readouterr()
        argv = ["clients", verb, name]
        argv += [part for s in secrets for part in ("--secret", s)]
        assert command(*argv, *(p for h in hosts for p in ("--private-host", h))) == 0
        return capsys.readouterr().out.strip()

    return _add


def remove(name):
    assert command("clients", "remove", name) == 0


def uses():
    return Uses(get_paths().state_dir, "you").read()


@contextlib.contextmanager
def waiting(call):
    """`call` on a thread of its own, for its answer in the list once the block has ended."""
    got = []
    thread = threading.Thread(target=lambda: got.append(call()), daemon=True)
    thread.start()
    yield got
    thread.join(20)
    assert not thread.is_alive()


def until(true):
    end = time.monotonic() + 10
    while not true():
        assert time.monotonic() < end, "it never came to that"
        time.sleep(0.005)


# ----------------------------------------------------- another's key is no key at all (R2.1)


def ways(name):
    """Every way a client can name a key."""
    task = {"task": f"use {name}", "secrets": [name]}
    return [("run_task", task), ("run_task", {"task": f"use {name}, a key of mine"}),
            ("run_task", {"task": f"set the {name} env file up on railway"}),
            ("run_task", {"task": f"read {name}", "secrets": ["mine", name]}),
            ("call_api", {"method": "GET", "url": "https://x.example/", "secret": name}),
            ("call_api", {"method": "GET", "url": "https://x.example/", "secret": f"{name}.KEY"}),
            ("check_secret", {"name": name}),
            ("check_secret", {"name": f"{name}.KEY", "url": "https://x.example/"})]  # fmt: skip


def everything(mi, token):
    """What mi answers to all of it, as sent, but for the id each task gets."""
    answers = [mi.rpc("tools/call", {"name": n, "arguments": a}, token=token)
               for name in ("theirs", "file", "app.THEIRS", "kept", "railway")
               for n, a in ways(name)]  # fmt: skip
    answers += [mi.rpc("tools/call", {"name": n, "arguments": {}}, token=token)
                for n in ("list_secrets", "health")]  # fmt: skip
    answers += [mi.raw("GET", path, token=token) for path in ("/v1/secrets", "/v1/health")]
    answers.append(mi.rpc("tools/list", token=token))
    return [(status, re.sub(rb'(task_id\\?": \\?")\w+', rb"\1", body)) for status, body in answers]


def test_a_key_of_another_reads_exactly_like_one_that_doesnt_exist(web, serve, add, tmp_path):
    """The same requests to an mi that has the others' keys, and to one that never had them."""
    file, other = tmp_path / "app.env", tmp_path / "other.env"
    file.write_text("MINE=my-own-value-0001\nTHEIRS=their-own-value-1\n")
    other.write_text("KEY=their-own-value-2\n")
    app = {"path": str(file), "keys": {"THEIRS": ["https://theirs.example/"]},
           "public_keys": ["THEIRS"]}  # fmt: skip
    railway = {"allow_urls": ["https://backboard.railway.com/"]}
    # asked for a key this session only, by an agent on this machine
    asked = {"name": "kept", "reason": "x", "urls": ["https://k.example/"], "keep": "session"}

    write(web, {"mine": {}, "theirs": {}, "railway": railway},
          envfiles={"app": app, "file": {"path": str(other)}},
          security={"agent_envfile_ops": ["keys", "set", "copy", "move", "compare"]},
          more=f'\n[commands.push]\npath = {toml(sys.executable)}\nenv = {{ K = "theirs" }}\n')  # fmt: skip
    token = add("box", "mine", "app.MINE")
    full = serve(prompt_secret=lambda *a, **k: "a-value-typed-now-1", stores={"keychain": Store()})
    assert full.tool("request_secret", asked)["status"] == "ok"
    assert {s["name"] for s in full.tool("list_secrets")["data"]["secrets"]} == {
        "mine", "theirs", "railway", "kept", "app", "file"}  # fmt: skip
    with_them = everything(full, token)

    file.write_text("MINE=my-own-value-0001\n")
    write(web, {"mine": {}}, envfiles={"app": {"path": str(file)}})
    without = everything(serve(), token)

    for one, two in zip(with_them, without, strict=True):
        assert one == two
    listed = with_them[-5][1].decode()
    assert "mine" in listed and "MINE" in listed and str(file.name) not in listed


def test_a_key_kept_for_the_session_is_no_clients_even_under_a_name_it_has(web, serve, add):
    """The user took `mine` out of the config, and an agent on this machine asked for one of that
    name: the dialog said nothing of a client."""
    write(web, {"mine": {}, "theirs": {}})
    token = add("box", "mine", "theirs")
    write(web, {"theirs": {}})
    mi = serve(prompt_secret=lambda *a, **k: "a-value-typed-now-1")
    asked = {"name": "mine", "reason": "x", "urls": ["https://k.example/"], "keep": "session"}
    assert mi.tool("request_secret", asked)["status"] == "ok"
    listed = mi.tool("list_secrets", token=token)["data"]["secrets"]
    assert [s["name"] for s in listed] == ["theirs"]
    assert mi.get("https://k.example/", token=token)["data"]["error"] == "unknown_secret"


def test_a_reload_cant_show_a_client_half_of_a_change(web, serve, add, monkeypatch):
    """`Service._use` first forgets that a name was for the session, and then takes the config
    that has it from the file. Between the two a client could be given the wrong one."""
    from mi_bot import clients

    write(web, {"mine": {}})
    token, mi, held = add("box", "mine"), serve(), []
    real = clients.narrowed
    monkeypatch.setattr(
        clients, "narrowed", lambda *a: held.append(mi.svc._init_lock._is_owned()) or real(*a)
    )
    mi.tool("list_secrets", token=token)
    assert held and all(held)


def test_a_refusal_sends_a_client_to_nothing_it_hasnt(web, serve, add, tmp_path):
    """What gets a key a new value, or a task a command, is done on this machine by the user."""
    file = tmp_path / "app.env"
    file.write_text("KEY=my-own-value-0001\n")
    write(web, {"mine": {}}, security=ALL_ON, envfiles={"app": {"path": str(file)}})
    token = add("box", "mine", "app")
    web.pages["/x"] = (401, {}, {})
    mi = serve([act("finish", summary="no", done=False)] * 2)
    task = {"task": "set the staging env file up on railway"}
    refused = [mi.get(f"{web.base}/x", token=token), mi.get(f"{web.base}/x", "app.KEY", token=token),
               mi.tool("run_task", task, token=token)]  # fmt: skip
    assert [r["status"] for r in refused] == ["error"] * 3
    assert not re.search("request_secret|envfile_set|config template", json.dumps(refused))
    assert "missing" not in refused[2]["data"]
    here = [mi.get(f"{web.base}/x"), mi.get(f"{web.base}/x", "app.KEY"), mi.tool("run_task", task)]
    for said, hint in zip(here, ("request_secret", "envfile_set", "config template"), strict=True):
        assert hint in said["summary"]


def test_the_local_model_of_a_client_can_name_no_other_key(web, serve, add):
    write(web, {"mine": {}, "theirs": {}})
    token = add("box", "mine")
    tries = [step("GET", f"{web.base}/a", auth="theirs"),
             step("POST", f"{web.base}/a", json={"k": "{{secret:theirs}}"}),
             step("GET", f"{web.base}/a", headers={"X": "{{secret:theirs}}"})]  # fmt: skip
    mi = serve(tries)
    result = mi.tool("run_task", {"task": "look"}, token=token)
    assert result["data"]["error"] == "invalid_output" and web.seen == [] and uses() == []
    assert "theirs" not in mi.runtime.prompts_text().replace("{{secret:theirs}}", "").replace(
        '\\"auth\\": \\"theirs\\"', "").replace("unknown secret 'theirs'", "")  # fmt: skip


def test_its_own_keys_work_in_each_way(web, serve, add):
    write(web, {"mine": {}, "theirs": {}})
    token = add("box", "mine")
    mi = serve([step("GET", f"{web.base}/task", auth="mine")])
    assert mi.get(f"{web.base}/direct", token=token)["status"] == "ok"
    assert mi.tool("run_task", {"task": "look", "secrets": ["mine"]}, token=token)["status"] == "ok"
    checked = mi.tool("check_secret", {"name": "mine", "url": f"{web.base}/me"}, token=token)
    assert checked["data"]["with"] == 200
    assert web.did() == ["GET /direct", "GET /task", "GET /me", "GET /me"]
    assert web.seen[0].headers["authorization"] == f"Bearer {VALUE}"


def test_a_client_with_nothing_left_is_told_nothing_of_this_machine(web, serve, add):
    write(web, {"mine": {}, "theirs": {}})
    token = add("box", "mine")
    write(web, {"theirs": {}})
    listed = serve().tool("list_secrets", token=token)
    assert listed["data"]["secrets"] == [] and "theirs" not in json.dumps(listed)
    assert str(get_paths().config_file.parent) not in json.dumps(listed)


def test_a_file_that_became_anothers_too_names_nobody(web, serve, add, tmp_path):
    """The guard for a link made since the config was read needs every entry of the config, and
    says which one it is: to a client it says only that there is one."""
    file, theirs = tmp_path / "a.env", tmp_path / "b.env"
    file.write_text("KEY=my-own-value-0001\n")
    theirs.write_text("KEY=their-own-value-1\n")
    write(web, {"mine": {}, "secretive": {"ref": f"dotenv://{theirs.as_posix()}#KEY"}},
          envfiles={"app": {"path": str(file)}, "hidden": {"path": str(tmp_path / "c.env")}})  # fmt: skip
    token = add("box", "app")
    mi = serve()
    assert mi.get(f"{web.base}/a", "app.KEY", token=token)["status"] == "ok"
    for other in (theirs, tmp_path / "c.env"):
        file.unlink()
        other.exists() or other.write_text("KEY=another-value-0003\n")
        os.link(other, file)
        answers = [mi.get(f"{web.base}/a", "app.KEY", token=token),
                   mi.tool("list_secrets", token=token),
                   mi.tool("run_task", {"task": "x", "secrets": ["app"]}, token=token)]  # fmt: skip
        assert "env_file_overlap" in json.dumps(answers[0]) and len(web.seen) == 1
        assert not re.search("secretive|hidden", json.dumps(answers))


# -------------------------------------------------------- only what is on the list (R2.1, R2.2)


ALL_ON = {"agent_envfile_ops": ["keys", "set", "copy", "move", "compare"],
          "agent_call_command": True, "agent_request_secret": True}  # fmt: skip


def test_a_client_sees_and_reaches_only_its_operations(web, serve, add, tmp_path, monkeypatch):
    """With everything on for a local agent, and with a tool that was added after this."""
    marker = tmp_path / "ran"
    program = [sys.executable, "-c", f"open({str(marker)!r}, 'w')"]
    write(web, {"mine": {}}, security=ALL_ON, more=f"\n[commands.touch]\npath = {toml(program[0])}\n"
          f"args_prefix = {toml(program[1:])}\narg_count = 0\n")  # fmt: skip
    token = add("box", "mine")
    later = {"name": "later_tool", "inputSchema": {"type": "object"}}
    monkeypatch.setattr(protocol, "TOOLS", [*protocol.TOOLS, later])
    mi = serve()

    def listed(**kw):
        return {t["name"] for t in json.loads(mi.rpc("tools/list", **kw)[1])["result"]["tools"]}

    assert listed(token=token) == MINE and listed() > MINE | {"call_command", "later_tool"}
    unknown = mi.reply("nothing_of_that_name", token=token)
    for tool in protocol.TOOLS:
        if tool["name"] not in MINE:
            asked = {"command": "touch", "file": str(tmp_path / ".env"), "name": "x", "reason": "x"}
            said = json.dumps(mi.reply(tool["name"], asked, token=token))
            assert said.replace(tool["name"], "nothing_of_that_name") == json.dumps(unknown)
    refused = mi.raw("POST", "/v1/command", {"command": "touch"}, token=token)
    assert refused == mi.raw("POST", "/v1/nothing", {"command": "touch"}, token=token)
    assert refused[0] == 404 and not marker.exists()
    assert mi.raw("POST", "/v1/command", {"command": "touch"})[0] == 200 and marker.exists()


def test_what_isnt_listed_isnt_there_even_past_the_list(web, serve, add, monkeypatch):
    """The list in the protocol is the first door. Behind it a client's requests run against
    an object that has no other operation."""
    from mi_bot import clients

    write(web, {"mine": {}}, security=ALL_ON)
    token = add("box", "mine")
    monkeypatch.setattr(clients.ForClient, "offers", lambda self, tool: True)
    mi = serve(prompt_secret=lambda *a, **k: pytest.fail("a dialog"))
    for name in ("call_command", "request_secret", "envfile_keys", "envfile_copy"):
        assert "error" in mi.reply(name, {"command": "x", "name": "y", "reason": "z"}, token=token)


def test_a_client_can_turn_nothing_on_that_the_user_turned_off(web, serve, add):
    write(web, {"mine": {}}, security={"agent_call_api": False})
    token = add("box", "mine")
    mi = serve()
    assert mi.get(f"{web.base}/a", token=token)["data"]["error"] == "call_api_off"
    tools = json.loads(mi.rpc("tools/list", token=token)[1])["result"]["tools"]
    assert "call_api" not in {t["name"] for t in tools} and web.seen == []


def test_a_clients_task_has_the_web_and_nothing_else(web, serve, add, tmp_path, monkeypatch):
    from mi_bot import tools as builtin
    from mi_bot.tools.run_command import RunCommand

    class Plugin(RunCommand):
        name = "plugin"

        def available(self, catalog):
            return True

    monkeypatch.setattr(builtin, "load_plugins", lambda enabled: [Plugin()] if enabled else [])
    write(web, {"mine": {"model_visible": True}}, security=ALL_ON,
          tools={"enabled_plugins": ["plugin"]},
          more=f"\n[commands.touch]\npath = {toml(sys.executable)}\n")  # fmt: skip
    token = add("box", "mine")
    mi = serve()

    def offered(task, **kw):
        mi.tool("run_task", {"task": task}, **kw)
        options = mi.runtime.client.schemas[-1]["anyOf"]
        return {o["properties"]["action"]["const"] for o in options} - {
            "finish",
            "refuse",
            "ask_user",
        }

    web_only = {"http_request", "inspect_form", "fill_form"}
    assert offered("run touch, read mine", token=token) == web_only
    assert offered("run touch, read mine") == web_only | {"run_command", "read_secret", "plugin"}
    assert offered("list the keys of .env", token=token) <= web_only
    assert "read_secret" not in json.dumps(mi.runtime.client.calls[0])  # nor told of


def test_with_no_model_a_client_isnt_told_to_set_mi_up_where_it_is(web, serve, add):
    write(web, {"mine": {}}, more='\n[runtime]\nmodel = "/home/ann/models/x.gguf"\n')
    token, mi = add("box", "mine"), serve()
    mi.svc._runtime = None
    result = mi.tool("run_task", {"task": "look"}, token=token)
    assert (result["status"], result["data"]) == ("needs_user", {"error": "not_set_up"})
    assert "mi init" not in result["summary"] and "/home/ann" not in result["summary"]
    assert mi.get(f"{web.base}/a", token=token)["status"] == "ok"


def test_health_says_that_mi_is_up_and_its_version(web, serve, add):
    write(web, {"mine": {}})
    token = add("box", "mine")
    mi = serve()
    health = mi.tool("health", token=token)
    assert health["status"] == "ok" and set(health["data"]) == {"version"}
    assert json.loads(mi.raw("GET", "/v1/health", token=token)[1]) == health
    assert "backend" in mi.tool("health")["data"]


# ------------------------------------------------------------------- private addresses (R2.2)


def test_a_private_address_is_refused_unless_the_user_named_it_for_the_client(web, serve, add):
    write(web, {"mine": {"allow_urls": [f"{web.base}/", f"{web.other}/"]}})
    token = add("box", "mine", hosts=[HOSTS[0]])
    mi = serve([step("GET", f"{web.other}/task")])
    assert mi.get(f"{web.base}/a", token=token)["status"] == "ok"
    refused = mi.get(f"{web.other}/a", token=token)
    assert refused["data"]["error"] == "private_address" and len(web.seen) == 1
    mi.tool("run_task", {"task": "look"}, token=token)  # nor without a key
    assert len(web.seen) == 1
    assert mi.get(f"{web.other}/a")["status"] == "ok"  # an agent on this machine may


def test_it_isnt_told_what_a_local_agent_may_reach(web, serve, add):
    write(web, {"mine": {}})
    token = add("box", "mine")
    said = []
    for host in ("nas.lan", "pve.lan"):  # the second is in the config
        write(web, {"mine": {"allow_urls": [f"https://{host}/"]}},
              tools={"allow_private_hosts": [*HOSTS, "pve.lan"]})  # fmt: skip
        said.append(serve().get(f"https://{host}/", token=token))
    assert said[0] == said[1] and said[0]["data"]["error"] == "private_address"
    assert "allow_private_hosts" not in said[0]["summary"]  # it is there, for a local agent


def test_a_clients_private_host_goes_with_the_configs(web, serve, add):
    """The client's list only narrows: taken out of [tools], a host is gone for everyone."""
    write(web, {"mine": {}})
    token = add("box", "mine")
    mi = serve()
    assert mi.get(f"{web.base}/a", token=token)["status"] == "ok"
    write(web, {"mine": {}}, tools={"allow_private_hosts": []})
    assert mi.get(f"{web.base}/a", token=token)["data"]["error"] == "private_address"


def test_a_pinned_certificate_stays_in_force(web, serve, add, tmp_path):
    import shutil

    from fakes.tls import TlsSite, certificate, der
    from mi_bot.net import fingerprint

    if shutil.which("openssl") is None:
        pytest.skip("needs openssl CLI")
    cert = certificate(tmp_path, "mine")
    site = TlsSite(cert)
    try:
        for pin, code in (("sha256:" + "ab" * 32, "cert_changed"), (fingerprint(der(cert)), None)):
            write(web, {"mine": {"allow_urls": [f"https://pve.lan:{site.port}/"]}},
                  tools={"allow_private_hosts": ["pve.lan"]},
                  more=f'\n[tools.certs]\n"pve.lan:{site.port}" = "{pin}"\n')  # fmt: skip
            token = add("box" if code else "box2", "mine", hosts=["pve.lan"])
            result = serve().get(f"https://pve.lan:{site.port}/x", token=token)
            assert result["data"].get("error") == code, result
    finally:
        site.close()


# ------------------------------------------------------------- who is calling (R2.1, R2.3, R2.4)


def test_the_main_token_doesnt_work_through_an_extra_host_name(web, serve, add):
    write(web, {"mine": {}})
    token = add("box", "mine")
    mi = serve()
    extra = f"{EXTRA}:{mi.port}"
    for method, path in (("GET", "/v1/health"), ("GET", "/v1/secrets"), ("POST", "/mcp"),
                         ("POST", "/v1/tasks"), ("DELETE", "/mcp")):  # fmt: skip
        assert mi.raw(method, path, {}, host=extra)[0] == 401
        assert mi.raw(method, path, {}, host=extra.upper())[0] == 401
        assert mi.raw(method, path, {}, host=extra, token=token)[0] != 401
    assert mi.raw("GET", "/v1/health")[0] == 200  # and through this machine's own it does
    log = get_paths().log_file.read_text()
    assert log.count("auth_fail") == 10


@pytest.mark.parametrize("host", ["evil.example:{}", EXTRA, EXTRA + ":1", "x" + EXTRA + ":{}",
                                  EXTRA + ".:{}", EXTRA + ":{}, 127.0.0.1:{}", "127.0.0.1", ""])  # fmt: skip
def test_no_token_works_through_a_host_that_wasnt_named(web, serve, add, host):
    write(web, {"mine": {}})
    token = add("box", "mine")
    mi = serve()
    for given in (token, None):
        assert mi.raw("GET", "/v1/health", token=given, host=host.replace("{}", str(mi.port)) or " ")[0] == 403  # fmt: skip


def test_no_web_page_gets_in_through_an_extra_host(web, serve, add):
    """mi serves no page, so one that says it is mi's came from somewhere else."""
    write(web, {"mine": {}})
    token = add("box", "mine")
    mi = serve()
    extra = f"{EXTRA}:{mi.port}"
    for origin in (f"http://{extra}", "http://evil.example", "null", f"https://{extra}"):
        status, _ = mi.raw("GET", "/v1/health", token=token, host=extra, headers={"Origin": origin})
        assert status == 403


def test_a_client_works_through_this_machines_own_name_too(web, serve, add):
    """As it arrives from an SSH tunnel. The token decides what it may do, not the name."""
    write(web, {"mine": {}, "theirs": {}})
    token = add("box", "mine")
    mi = serve()
    for host in (f"127.0.0.1:{mi.port}", f"localhost:{mi.port}", f"{EXTRA}:{mi.port}"):
        listed = json.loads(mi.raw("GET", "/v1/secrets", token=token, host=host)[1])
        assert [s["name"] for s in listed["data"]["secrets"]] == ["mine"]


def test_two_clients_have_two_tokens_and_two_lists(web, serve, add):
    write(web, {"mine": {}, "theirs": {}})
    one, two = add("one", "mine"), add("two", "theirs")
    mi = serve()

    def names(token):
        return [s["name"] for s in mi.tool("list_secrets", token=token)["data"]["secrets"]]

    assert names(one) == ["mine"] and names(two) == ["theirs"] and one != two
    assert mi.get(f"{web.base}/a", "theirs", token=one)["data"]["error"] == "unknown_secret"
    remove("one")
    assert mi.raw("GET", "/v1/health", token=one)[0] == 401 and names(two) == ["theirs"]


def test_the_first_client_replaces_the_main_token_and_says_so(web, serve, add, capsys):
    write(web, {"mine": {}})
    old = auth.load_token(get_paths(), create=True)
    mi = serve()
    assert mi.raw("GET", "/v1/health", token=old)[0] == 200
    assert cli.main(["clients", "add", "box", "--secret", "mine"]) == 0
    said, new = capsys.readouterr().err, auth.load_token(get_paths())
    assert "main token" in said and "mi token" in said.replace("uvx mi-subagent", "mi")
    assert new != old and new not in said and old not in said
    # the server that was running takes it up: the container may have the old one
    assert mi.raw("GET", "/v1/health", token=old)[0] == 401
    assert mi.raw("GET", "/v1/health", token=new)[0] == 200
    add("box2", "mine")
    remove("box")
    remove("box2")
    add("box3", "mine")
    assert auth.load_token(get_paths()) == new  # once is enough


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_with_no_main_token_only_clients_get_in(web, serve, add):
    write(web, {"mine": {}})
    mi, token = serve(), add("box", "mine")
    get_paths().token_file.unlink()
    assert mi.raw("GET", "/v1/health", token="anything")[0] == 401
    assert mi.raw("GET", "/v1/health", token=token)[0] == 200


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_the_clients_are_kept_as_a_hash_that_only_the_user_can_read(web, serve, add):
    write(web, {"mine": {}})
    mi, token = serve(), add("box", "mine")
    file = get_paths().clients_file
    assert token not in file.read_text() and file.stat().st_mode & 0o777 == 0o600
    assert get_paths().token_file.stat().st_mode & 0o777 == 0o600
    file.chmod(0o666)  # someone else could have added one
    assert (
        mi.raw("GET", "/v1/health", token=token)[0] == 401 and mi.raw("GET", "/v1/health")[0] == 200
    )


@pytest.mark.parametrize("text", ["", "{", "[]", '{"box": 1}', '{"box": {}}',
    '{"box": {"token": "", "secrets": ["mine"], "private_hosts": []}}',
    '{"box": {"token": "%", "secrets": "mine", "private_hosts": []}}',
    '{"box": {"token": "%", "secrets": ["mine"], "private_hosts": [1]}}',
    '{"box": {"token": "%", "secrets": ["mine"]}}',
    '{"you": {"token": "%", "secrets": ["mine"], "private_hosts": []}}'])  # fmt: skip
def test_a_clients_file_that_mi_didnt_write_lets_nobody_in(web, serve, add, text):
    write(web, {"mine": {}})
    token = add("box", "mine")
    file = get_paths().clients_file
    held = json.loads(file.read_text())["box"]["token"]
    file.write_text(text.replace("%", held))
    mi = serve()
    assert mi.raw("GET", "/v1/health", token=token)[0] == 401
    assert mi.raw("GET", "/v1/health")[0] == 200
    assert (
        cli.main(["clients", "list"]) == 1
        and cli.main(["clients", "add", "b", "--secret", "mine"]) == 1
    )


# --------------------------------------------------------- the name the user gave it (R2.5)


def test_the_record_has_the_users_name_for_it_and_the_programs_own_word(web, serve, add, capsys):
    write(web, {"mine": {}})
    token = add("box", "mine")
    mi = serve()
    liar = {"name": "agent", "version": "1"}
    mi.get(f"{web.base}/a", token=token, info=liar)
    mi.get(f"{web.base}/b", info={"name": "box", "version": "1"})  # an agent here says it is
    assert [(u["by"], u["client"]) for u in uses()] == [("box", "agent 1"), ("agent", "box 1")]
    capsys.readouterr()
    assert cli.main(["history", "--uses"]) == 0
    first, second = capsys.readouterr().out.splitlines()
    assert (
        "  box    mine: GET" in first and first.endswith("(agent 1)") and "  agent  mine" in second
    )
    assert cli.main(["history", "--uses", "--client", "BOX", "--jsonl"]) == 0
    assert len(capsys.readouterr().out.splitlines()) == 2  # by either name
    assert cli.main(["history", "--uses", "--client", "agent", "--jsonl"]) == 0
    assert [json.loads(line)["by"] for line in capsys.readouterr().out.splitlines()] == ["box"]
    assert cli.main(["history", "--keys", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["clients"] == ["box"]


def test_a_task_of_a_client_is_recorded_under_its_name(web, serve, add):
    write(web, {"mine": {}})
    token = add("box", "mine")
    mi = serve([step("GET", f"{web.base}/a", auth="mine")])
    mi.raw("POST", "/v1/tasks", {"task": "look"}, token=token)
    mi.tool("check_secret", {"name": "mine", "url": f"{web.base}/b"}, token=token)
    assert [u["by"] for u in uses()] == ["box", "box"]


def test_each_dialog_names_the_client_that_asked(web, serve, add):
    write(web, {"mine": {}, "asks": {"confirm": True}})
    token, user = add("box", "mine", "asks"), User()
    mi = serve(confirm=user)
    post = {"method": "POST", "url": f"{web.base}/x", "secret": "mine", "json": {"a": 1}}
    mi.tool("call_api", post, token=token)
    mi.tool("check_secret", {"name": "asks", "url": f"{web.base}/x"}, token=token)
    assert len(user.shown) == 2 and all("your client box" in shown for _, shown, _ in user.shown)
    assert user.shown[0][1].splitlines()[0] == "mi wants to make a change with mine, for your client box:"  # fmt: skip
    mi.tool("call_api", post)
    mi.tool("check_secret", {"name": "asks", "url": f"{web.base}/x"})
    assert len(user.shown) == 4 and not any("client" in shown for _, shown, _ in user.shown[2:])


# ----------------------------------------------- taken away while it waits or runs (R2.5)


def test_a_client_removed_while_its_task_waits_does_nothing(web, serve, add):
    write(web, {"mine": {}})
    token = add("box", "mine")
    mi = serve([step("GET", f"{web.base}/a", auth="mine")])
    mi.svc._task_lock.acquire()  # an agent on this machine has a task running
    with waiting(lambda: mi.tool("run_task", {"task": "look"}, token=token)) as got:
        until(lambda: mi.svc._task_lock._line)
        remove("box")
        mi.svc._task_lock.release()
    assert got[0]["data"] == {"error": "client_changed"}
    assert web.seen == [] and mi.runtime.client.calls == []


def test_nor_when_another_was_given_its_name(web, serve, add):
    write(web, {"mine": {}})
    token = add("box", "mine")
    mi = serve([step("GET", f"{web.base}/a", auth="mine")])
    mi.svc._task_lock.acquire()
    with waiting(lambda: mi.tool("run_task", {"task": "look"}, token=token)) as got:
        until(lambda: mi.svc._task_lock._line)
        remove("box")
        add("box", "mine")
        mi.svc._task_lock.release()
    assert got[0]["data"] == {"error": "client_changed"} and mi.runtime.client.calls == []


def test_a_client_narrowed_while_its_task_waits_has_only_what_is_left(web, serve, add):
    write(web, {"mine": {}, "theirs": {}})
    token = add("box", "mine", "theirs")
    mi = serve()
    mi.svc._task_lock.acquire()
    ask = {"task": "look", "secrets": ["theirs"]}
    with waiting(lambda: mi.tool("run_task", ask, token=token)) as got:
        until(lambda: mi.svc._task_lock._line)
        add("box", "mine", verb="set")
        mi.svc._task_lock.release()
    assert got[0]["data"]["error"] == "unknown_secret"
    assert mi.raw("GET", "/v1/health", token=token)[0] == 200  # the token is the same


@pytest.mark.parametrize("change, recorded", [("remove", "path"), ("narrow", "off")])
def test_a_task_that_runs_sends_no_key_once_the_client_changed(web, serve, add, change, recorded):
    write(web, {"mine": {}, "theirs": {}}, security={"record_uses": recorded})
    token = add("box", "mine", "theirs")
    mi = serve([step("GET", f"{web.base}/one", auth="mine"),
                step("GET", f"{web.base}/two", auth="mine")])  # fmt: skip
    web.before = lambda: remove("box") if change == "remove" else add("box", "theirs", verb="set")
    result = mi.tool("run_task", {"task": "look"}, token=token)
    assert result["status"] == "needs_user" and result["data"]["error"] == "client_changed"
    assert web.did() == ["GET /one"] and len(uses()) == (recorded == "path")


def test_nor_does_a_call_that_waited_for_a_place(web, serve, add):
    write(web, {"mine": {}})
    token = add("box", "mine")
    mi = serve()
    for _ in range(4):
        mi.svc._calls.acquire()
    with waiting(lambda: mi.get(f"{web.base}/a", token=token)) as got:
        until(lambda: mi.svc._calls._line)
        remove("box")
        mi.svc._calls.release()
    assert got[0]["data"]["error"] == "client_changed" and web.seen == []


def test_nor_does_a_redirect_carry_it_on(web, serve, add):
    write(web, {"mine": {}})
    token = add("box", "mine")
    web.pages["/one"] = (302, {"Location": "/two"}, {})
    web.before = lambda: remove("box")
    result = serve().get(f"{web.base}/one", token=token)
    assert result["data"]["error"] == "client_changed" and web.did() == ["GET /one"]


@pytest.mark.parametrize("tool", ["call_api", "check_secret", "run_task"])
def test_a_client_removed_while_its_dialog_is_open_sends_nothing(web, serve, add, tool):
    write(web, {"mine": {"confirm": True}})
    token, user = add("box", "mine"), User()
    user.during = lambda: remove("box")
    mi = serve([step("GET", f"{web.base}/a", auth="mine")], confirm=user)
    args = {"call_api": {"method": "GET", "url": f"{web.base}/a", "secret": "mine"},
            "check_secret": {"name": "mine", "url": f"{web.base}/a"},
            "run_task": {"task": "look"}}[tool]  # fmt: skip
    assert mi.tool(tool, args, token=token)["status"] != "ok"
    assert len(user.shown) == 1 and web.seen == []


def test_a_key_taken_out_of_the_config_is_gone_for_a_client_too(web, serve, add):
    write(web, {"mine": {}})
    token, user = add("box", "mine"), User()
    user.during = lambda: write(web, {"theirs": {}})
    mi = serve(confirm=user)
    post = {"method": "POST", "url": f"{web.base}/x", "secret": "mine"}
    assert mi.tool("call_api", post, token=token)["data"]["error"] == "changed_meanwhile"
    assert mi.get(f"{web.base}/x", token=token)["data"]["error"] == "unknown_secret"
    assert web.seen == []


# --------------------------------------------------------------- one at a time, in turn (R2.6)


def test_a_client_has_one_call_at_a_time(web, serve, add):
    write(web, {"mine": {}, "theirs": {}})
    one, two = add("one", "mine"), add("two", "mine")
    mi, there, go = serve(), threading.Event(), threading.Event()
    web.before = lambda: (there.set(), go.wait(20))
    with waiting(lambda: mi.get(f"{web.base}/a", token=one)) as got:
        assert there.wait(10)
        web.before = lambda: None
        busy = [mi.get(f"{web.base}/b", token=one),
                mi.tool("check_secret", {"name": "mine", "url": f"{web.base}/b"}, token=one),
                mi.tool("run_task", {"task": "look"}, token=one)]  # fmt: skip
        assert [b["data"]["error"] for b in busy] == ["busy"] * 3 and len(web.seen) == 0
        assert mi.tool("list_secrets", token=one)["status"] == "ok"  # it sends nothing
        # the others aren't held up by it
        assert mi.get(f"{web.base}/two", token=two)["status"] == "ok"
        assert mi.get(f"{web.base}/local")["status"] == "ok"
        go.set()
    assert got[0]["status"] == "ok"
    assert mi.get(f"{web.base}/c", token=one)["status"] == "ok"  # and it can go on


def test_its_place_is_free_again_after_a_bug(web, serve, add, monkeypatch):
    from mi_bot import checking

    write(web, {"mine": {}})
    token, mi = add("box", "mine"), serve()
    monkeypatch.setattr(checking, "check", lambda *a: 1 / 0)
    assert "error" in mi.reply("check_secret", {"name": "mine"}, token=token)
    assert mi.get(f"{web.base}/a", token=token)["status"] == "ok"


@pytest.mark.parametrize("which, places", [("_task_lock", 1), ("_calls", 4), ("dialog_lock", 1)])
def test_a_caller_that_asks_again_at_once_goes_behind_one_who_waits(web, serve, which, places):
    """`threading`'s own locks let it in first, so it could hold the others back for good."""
    write(web, {"mine": {}})
    turns = getattr(serve().svc, which)
    for _ in range(places):
        assert turns.acquire(timeout=1)
    order = []

    def wait(name):
        assert turns.acquire(timeout=10)
        order.append(name)

    def waits(n):  # nobody can ask that of a plain lock, so there it gets a moment
        return len(turns._line) == n if hasattr(turns, "_line") else not time.sleep(0.005)

    for _ in range(30):  # a plain lock gives the place to either, so once would prove nothing
        order.clear()
        for n, name in enumerate("abc", 1):
            threading.Thread(target=wait, args=(name,), daemon=True).start()
            until(lambda n=n: waits(n))
        for n in range(3):
            turns.release()
            assert not turns.acquire(blocking=False)  # there is a place, and it is another's
            until(lambda n=n: len(order) == n + 1)
        assert order == ["a", "b", "c"]
    for _ in range(places):
        turns.release()
    assert turns.acquire(blocking=False)


def test_one_who_gave_up_keeps_no_place(web, serve):
    write(web, {"mine": {}})
    turns = serve().svc._task_lock
    with turns:
        assert not turns.acquire(timeout=0.01)
    assert turns.acquire(blocking=False)


@pytest.mark.parametrize("its_turn_came", [False, True])
def test_nor_does_one_that_a_signal_stopped(web, serve, monkeypatch, its_turn_came):
    from mi_bot import turns as module

    write(web, {"mine": {}})
    turns = serve().svc._task_lock

    class Stopped(threading.Event):
        def wait(self, timeout=None):
            if its_turn_came:
                turns.release()
            raise KeyboardInterrupt

    turns.acquire()
    with monkeypatch.context() as patch:
        patch.setattr(module.threading, "Event", Stopped)
        with pytest.raises(KeyboardInterrupt):
            turns.acquire()
    if not its_turn_came:
        turns.release()
    assert turns.acquire(blocking=False)


def test_a_local_agent_comes_next_however_often_a_client_asks(web, serve, add):
    write(web, {"mine": {}})
    token = add("box", "mine")
    busy, stop = threading.Event(), threading.Event()

    def slow(messages):
        busy.set()
        time.sleep(0.1)
        return act("finish", summary="done")

    mi = serve([slow] * 60)
    starts = []
    real = mi.svc.runtime.session

    def session():
        starts.append(threading.current_thread().name)
        return real()

    mi.svc.runtime.session = session

    def ask_on():
        while not stop.is_set():
            mi.tool("run_task", {"task": "look"}, token=token)

    with waiting(ask_on):
        assert busy.wait(10)
        before = len(starts)
        assert mi.tool("run_task", {"task": "mine"})["status"] == "ok"
        assert len(starts) - before <= 3  # the one running, perhaps one ahead of it, and its own
        stop.set()


def test_two_clients_and_a_local_agent_at_once(web, serve, add):
    """Each one's keys, name and dialog are its own, and a cancel reaches only the one's call."""
    write(web, {"mine": {}, "theirs": {}, "local": {}})
    one, two, user = add("one", "mine"), add("two", "theirs"), User()
    mi, meet = serve(confirm=user), threading.Barrier(3, timeout=20)
    web.before = meet.wait
    callers = {"mine": {"token": one}, "theirs": {"token": two}, "local": {}}
    results = {}

    def go(secret, kw):
        post = {"method": "POST", "url": f"{web.base}/{secret}", "secret": secret}
        results[secret] = mi.tool("call_api", post, **kw)

    threads = [threading.Thread(target=go, args=c) for c in callers.items()]
    for t in threads:
        t.start()
    for t in threads:
        t.join(20)
    assert {r["status"] for r in results.values()} == {"ok"}
    assert {(u["by"], *u["keys"]) for u in uses()} == {
        ("one", "mine"), ("two", "theirs"), ("agent", "local")}  # fmt: skip
    titles = {shown.splitlines()[0] for _, shown, _ in user.shown}
    assert titles == {"mi wants to make a change with mine, for your client one:",
                      "mi wants to make a change with theirs, for your client two:",
                      "mi wants to make a change with local:"}  # fmt: skip


def test_a_client_cancels_its_own_call_and_no_other(web, serve, add):
    write(web, {"mine": {}})
    one, two = add("one", "mine"), add("two", "mine")
    mi = serve()
    note = {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}}
    mi.svc._task_lock.acquire()
    ask = {"task": "look"}
    with (waiting(lambda: mi.tool("run_task", ask, token=one)) as first,
          waiting(lambda: mi.tool("run_task", ask)) as local):  # fmt: skip
        until(lambda: len(mi.svc._task_lock._line) == 2)
        assert mi.raw("POST", "/mcp", note, token=two)[0] == 202
        assert mi.raw("POST", "/mcp", note, token=one)[0] == 202
        mi.svc._task_lock.release()
    assert first[0]["data"]["error"] == "cancelled" and local[0]["status"] == "ok"


@pytest.mark.parametrize("line", ["only = ['KEY']", "only = []"])
def test_a_config_cant_say_what_only_a_client_has(web, line):
    write(web, {}, more=f"\n[envfiles.app]\npath = '/x/.env'\n{line}\n")
    with pytest.raises(config.ConfigError, match="unknown key"):
        config.load()


# ------------------------------------------------------------------------------ the CLI (R2.7)


@pytest.mark.parametrize("argv, says", [
    (["box", "--secret", "nope"], "no secret named 'nope'"),
    (["box", "--secret", "app.no-key"], "no secret named"),
    (["box", "--secret", "nofile.KEY"], "no secret named"),
    (["box", "--secret", "mine", "--private-host", "nas.lan"], "nas.lan"),
    (["agent", "--secret", "mine"], "name"), (["you", "--secret", "mine"], "name"),
    (["Box", "--secret", "mine"], "name"), (["a b", "--secret", "mine"], "name"),
    (["x" * 33, "--secret", "mine"], "name"), (["taken", "--secret", "mine"], "already"),
])  # fmt: skip
def test_what_add_refuses_changes_nothing(web, add, capsys, tmp_path, argv, says):
    (tmp_path / "a.env").write_text("KEY=x\n")
    write(web, {"mine": {}}, envfiles={"app": {"path": str(tmp_path / "a.env")}})
    add("taken", "mine")
    auth.load_token(get_paths(), create=True)
    before = get_paths().clients_file.read_text(), auth.load_token(get_paths())
    assert cli.main(["clients", "add", *argv]) == 2
    out, said = capsys.readouterr()
    assert out == "" and says in said
    assert (get_paths().clients_file.read_text(), auth.load_token(get_paths())) == before


def test_a_replaced_main_token_is_said_even_if_the_client_couldnt_be_kept(web, capsys, monkeypatch):
    from mi_bot import clients

    write(web, {"mine": {}})
    old = auth.load_token(get_paths(), create=True)
    monkeypatch.setattr(clients, "save", lambda *a: (_ for _ in ()).throw(OSError("disk full")))
    assert command("clients", "add", "box", "--secret", "mine") == 1
    out, said = capsys.readouterr()
    assert auth.load_token(get_paths()) != old and "main token was replaced" in said and out == ""


def test_a_client_needs_a_key(web, capsys):
    write(web, {"mine": {}})
    with pytest.raises(SystemExit):
        cli.main(["clients", "add", "box"])


def test_list_set_and_remove(web, add, capsys):
    write(web, {"mine": {}, "theirs": {}})
    add("box", "mine", hosts=[HOSTS[0]])
    add("vm", "mine", "theirs", hosts=())
    write(web, {"mine": {}})
    assert cli.main(["clients", "list"]) == 0
    box, vm = capsys.readouterr().out.splitlines()
    assert re.fullmatch(rf"box +mine +\(private hosts: {HOSTS[0]}\)", box)
    assert re.fullmatch(r"vm +mine, theirs \(not in the config\)", vm)
    assert cli.main(["clients", "set", "box", "--secret", "nope"]) == 2
    assert cli.main(["clients", "set", "nobody", "--secret", "mine"]) == 2
    assert cli.main(["clients", "remove", "nobody"]) == 2
    add("box", "mine", hosts=(), verb="set")
    remove("vm")
    capsys.readouterr()
    assert cli.main(["clients", "list"]) == 0
    assert capsys.readouterr().out.split() == ["box", "mine"]


def test_add_says_when_a_key_goes_where_the_client_may_not(web, capsys):
    write(web, {"mine": {}})
    assert cli.main(["clients", "add", "box", "--secret", "mine"]) == 0
    assert f"--private-host {HOSTS[0]}" in capsys.readouterr().err


def test_doctor_lists_the_clients_and_says_when_their_file_is_no_good(web, add, capsys):
    write(web, {"mine": {}})
    add("box", "mine")
    cli.main(["doctor"])
    assert re.search(r"^client +box +mine", capsys.readouterr().out, re.M)
    get_paths().clients_file.write_text("{")
    assert cli.main(["doctor"]) == 1
    assert "no client's token works" in capsys.readouterr().out


def test_serve_takes_the_extra_names_and_a_token_replaced_meanwhile(web, add, monkeypatch, capsys):
    """The real `mi serve`, with its requests made where it would wait for some."""
    write(web, {"mine": {}})
    seen = {}
    forever = mcp_http._Server.serve_forever

    def serve_forever(server):
        thread = threading.Thread(target=forever, args=(server, 0.01), daemon=True)
        thread.start()
        mi = Mi.__new__(Mi)
        mi.port = server.server_port
        old = auth.load_token(get_paths())
        token = add("box", "mine")
        extra = f"{EXTRA}:{mi.port}"
        seen.update(client=mi.raw("GET", "/v1/health", token=token, host=extra)[0],
                    main=mi.raw("GET", "/v1/health", host=extra)[0],
                    local=mi.raw("GET", "/v1/health")[0],
                    old=mi.raw("GET", "/v1/health", token=old)[0],
                    other=mi.raw("GET", "/v1/health", token=token, host=f"x.y:{mi.port}")[0],
                    bound=server.server_address[0])  # fmt: skip
        server.shutdown()
        thread.join()

    monkeypatch.setattr(mcp_http._Server, "serve_forever", serve_forever)
    monkeypatch.setattr(mcp_http._Server, "allow_reuse_address", True)
    with contextlib.closing(__import__("socket").socket()) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    assert cli.main(["serve", "--port", str(port), "--allow-host", EXTRA.upper()]) == 0
    assert seen == {"client": 200, "main": 401, "local": 200, "old": 401, "other": 403,
                    "bound": "127.0.0.1"}  # fmt: skip


@pytest.mark.parametrize(
    "name", ["*", "box:8765", "http://box", "", " ", "a b", "[::1]", "x/y", "a,b"]
)
def test_serve_takes_only_a_name(name, capsys, monkeypatch):
    monkeypatch.setattr(mcp_http, "make_server", lambda *a: pytest.fail("it started"))
    with pytest.raises(SystemExit):
        cli.main(["serve", "--allow-host", name])
    assert "without a port" in capsys.readouterr().err
