"""`mi servers` (docs/sdlc/mcp-servers/spec.md M8 and M9), and what the rest of the command line says
of an attached MCP server."""

import json
import os
import subprocess
import sys
import tomllib

import pytest

from fakes import HERE
from fakes.mcp_site import McpSite
from mi_bot import cli, config
from mi_bot.config import ConfigError, parse
from mi_bot.paths import get_paths

SERVER = str(HERE / "mcp_server.py")
KEY = "ghp_9f8Kq2LmZx7Tb4WnA1sD3fG5hJ6kL"  # made up
SECRETS = """[secrets.github]
ref = "keychain://mi/github"
[secrets.reader]
ref = "keychain://mi/reader"
allow_urls = ["GET https://api.github.com/"]
"""


@pytest.fixture(autouse=True)
def some_secrets():
    file = get_paths().config_file
    file.parent.mkdir(parents=True)
    file.write_text(SECRETS)


def run(capsys, *argv):
    code = cli.main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def add(capsys, *given, name="s", program=(sys.executable, SERVER)):
    return run(capsys, "servers", "add", name, *given, "--", *program)


def entry(name="s"):
    return tomllib.loads(get_paths().config_file.read_text())["mcp_servers"][name]


def test_add_writes_the_block_and_prints_the_line_for_each_agent(capsys, monkeypatch):
    monkeypatch.setattr(
        cli.shutil, "which", lambda name, path=None: name if os.path.isabs(name) else None
    )
    code, out, _ = add(
        capsys, "--env", "TOKEN=github", "--set", "MODE=read", "--allow-tool", "get_.*", "--deny-tool",
        "x", "--pass-env", "LANGUAGE", "--description", "a server", "--real-home",
        program=(sys.executable, SERVER, "--flag", "two words", "--", "-y"),
    )  # fmt: skip
    assert code == 0
    assert entry() == {
        "path": sys.executable, "args": [SERVER, "--flag", "two words", "--", "-y"],
        "description": "a server", "real_home": True, "pass_env": ["LANGUAGE"],
        "allow_tools": ["get_.*"], "deny_tools": ["x"], "env": {"TOKEN": "github"},
        "set_env": {"MODE": "read"},
    }  # fmt: skip
    assert "claude mcp add --scope user s -- uvx mi-subagent attach s" in out
    assert "codex mcp add s -- uvx mi-subagent attach s" in out and "[mcp_servers.s]" in out
    assert (
        '{"mcpServers": {"s": {"command": "uvx", "args": ["mi-subagent", "attach", "s"]}}}' in out
    )
    assert "take the old entry out" in out


def test_npx_uvx_and_docker_get_the_users_home(capsys, tmp_path, monkeypatch):
    tools = tmp_path / "bin"
    tools.mkdir()
    for name in ("npx", "uvx", "docker", "other"):
        (tools / f"{name}.exe").write_text("x")
        (tools / f"{name}.exe").chmod(0o755)
        path = str(tools / f"{name}.exe")
        assert add(capsys, name=name, program=(path, "-y", "pkg"))[0] == 0
        assert entry(name).get("real_home", False) == (name != "other")
        assert entry(name)["path"] == path


@pytest.mark.parametrize("given, program", [
    (["--set", f"TOKEN={KEY}"], ()), (["--set", f"X={KEY}"], ()), (["--set", "DB_PASSWORD=hunter2"], ()),
    (["--env", f"TOKEN={KEY}"], ()), (["--env", "TOKEN=sk-short.key"], ()),
    ([], ("--token", KEY)), ([], (f"--token={KEY}",)), ([], ("--api-key", "k3j9x0abq7")),
    ([], ("postgres://me:hunter2@db.lan/app",)),
])  # fmt: skip
def test_a_key_typed_as_text_is_refused_and_not_repeated(capsys, given, program):
    code, out, err = add(capsys, *given, program=(sys.executable, SERVER, *program))
    assert code == 2 and "mi secrets add s --keychain keychain://mi/s --store" in err
    assert "get a new one" in err and "--env" in err
    for typed in (KEY, "hunter2", "sk-short", "k3j9x0abq7"):
        assert typed not in out + err
    assert get_paths().config_file.read_text() == SECRETS


@pytest.mark.parametrize("given, program, why", [
    (["--env", "TOKEN=nope"], (), "no secret named 'nope'"), (["--env", "TOKEN"], (), "VAR=SECRET"),
    (["--set", "A=1", "--set", "A=2"], (), "A twice"), (["--set", "a-b=1"], (), "VAR=TEXT"),
    (["--set", "PATH=/x"], (), "PATH is set already"), (["--allow-tool", "("], (), "bad regex"),
    ([], ("no-such-program-here",), "isn't installed"),
])  # fmt: skip
def test_what_add_refuses_changes_nothing(capsys, given, program, why):
    code, _, err = add(capsys, *given, program=program or (sys.executable, SERVER))
    assert code == 2 and why in err and get_paths().config_file.read_text() == SECRETS


def test_a_setting_that_is_no_key_is_let_through(capsys, tmp_path):
    folder = tmp_path / "x_2523xd5141clzb12zc6_c_m0000gn"  # as macOS names its own
    folder.mkdir()
    plain = [
        f"FILE={folder / 'new'}",
        "MODE=read-only",
        "URL=https://api.example.com/v1",
        "MAX_TOKENS=4096",
        "ID=12345",
    ]
    program = (
        sys.executable,
        SERVER,
        "@modelcontextprotocol/server-everything",
        "/a/b",
        "--port=80",
    )
    given = [word for text in plain for word in ("--set", text)]
    assert add(capsys, *given, program=program)[0] == 0


def test_add_twice_and_a_dry_run(capsys):
    code, out, _ = add(capsys, "--dry-run")
    assert code == 0 and out.startswith("[mcp_servers.s]")
    assert get_paths().config_file.read_text() == SECRETS
    assert add(capsys)[0] == 0
    code, _, err = add(capsys)
    assert code == 2 and "mi servers remove s" in err


def test_a_key_that_may_only_read_is_said_to_reach_the_server(capsys):
    assert "note: reader is limited" in add(capsys, "--env", "T=reader")[1]
    assert "note:" not in add(capsys, "--env", "T=github", name="t")[1]
    out = run(capsys, "doctor")[1]
    assert "reader is limited to some methods, but the MCP server s gets it too" in out
    assert "github is limited" not in out


def test_doctor_lists_them_and_says_when_a_program_is_gone(capsys, tmp_path):
    get_paths().config_file.write_text(
        ""
    )  # no key: doctor says so of one whose keychain isn't there
    program = tmp_path / "server.exe"
    program.write_text("x")
    program.chmod(0o755)
    add(capsys, program=(str(program),))
    code, out, _ = run(capsys, "doctor")
    assert code == 0 and f"mcp server   s: {program}\n" in out
    program.unlink()
    code, out, _ = run(capsys, "doctor")
    assert code == 1 and f"[mcp_servers.s] runs {program}, and there is no such program" in out


def test_list_and_config_show_say_what_each_gets_and_no_key(capsys):
    add(
        capsys,
        "--env",
        "TOKEN=github",
        "--allow-tool",
        "get_.*",
        "--deny-tool",
        "del",
        "--real-home",
    )
    file = get_paths().config_file
    file.write_text(file.read_text().replace("args = [", f'args = ["--key={KEY}", '))
    out = run(capsys, "servers", "list")[1]
    assert KEY not in out and "gets: TOKEN=github; your HOME" in out
    assert "tools: get_.*" in out and "not: del" in out
    assert (
        "# the MCP server s gets: your HOME; env TOKEN=github" in run(capsys, "config", "show")[1]
    )


def test_remove_and_a_secret_a_server_uses(capsys):
    add(capsys, "--env", "TOKEN=github", "--set", "A=b")
    code, _, err = run(capsys, "secrets", "remove", "github")
    assert code == 1 and "used by the MCP server s" in err
    assert run(capsys, "servers", "remove", "s")[0] == 0
    assert get_paths().config_file.read_text() == SECRETS
    code, _, err = run(capsys, "servers", "remove", "s")
    assert code == 2 and "no MCP server named 's'" in err


# --------------------------------------------------------------------- the program itself


def mi(tmp_path, *argv, said=""):
    (tmp_path / "keys.json").write_text(json.dumps({"mi/github": KEY}))
    env = {**os.environ, "PYTHONPATH": str(HERE.parent)}
    return subprocess.run(
        [sys.executable, str(HERE / "mi_with_keys.py"), str(tmp_path / "keys.json"),
         str(tmp_path / "locks"), *argv],
        env=env, capture_output=True, text=True, timeout=60, input=said,
    )  # fmt: skip


def test_check_starts_it_and_says_which_tools_the_agent_gets(tmp_path):
    seen = tmp_path / "seen"
    added = mi(tmp_path, "servers", "add", "s", "--env", "KEY=github", "--set", f"SEEN={seen}",
               "--allow-tool", "e.*", "--", sys.executable, SERVER)  # fmt: skip
    assert added.returncode == 0, added.stderr
    done = mi(tmp_path, "servers", "check", "s")
    assert done.returncode == 0, done.stderr
    lines = done.stdout.splitlines()
    assert lines[0] == "s started: fake 1.0, MCP 2025-11-25"
    assert "  yes  echo" in lines and "  no   delete_it" in lines
    assert lines[-1] == "your agent gets 2 of its 7 tool(s)"
    assert b"tools/call" not in seen.read_bytes()  # it only looks
    uses = mi(tmp_path, "history", "--uses").stdout
    assert "you    github: s starts: " in uses and "[exit 0]" in uses


def test_check_says_why_it_doesnt_work(tmp_path):
    for args, why in (
        ("exit", "ended before it answered initialize"),
        ("", "no such keychain item"),
    ):
        mi(tmp_path, "servers", "add", "s", "--env", f"KEY={'github' if args else 'reader'}", "--",
           sys.executable, SERVER, *([args, "3"] if args else []))  # fmt: skip
        done = mi(tmp_path, "servers", "check", "s")
        assert done.returncode == 1 and why in done.stderr and done.stdout == ""
        mi(tmp_path, "servers", "remove", "s")


def test_a_server_with_no_key_is_recorded_as_that(tmp_path):
    mi(tmp_path, "servers", "add", "s", "--", sys.executable, SERVER)
    assert mi(tmp_path, "servers", "check", "s").returncode == 0
    assert "no key: s starts: " in mi(tmp_path, "history", "--uses").stdout


# ------------------------------------------------------------------ H5, a server at an address


URL = "https://mcp.example.com/v1"
MORE = """[secrets.site]
ref = "keychain://mi/github"
allow_urls = ["https://mcp.example.com/"]
"""


def write(more=MORE):
    get_paths().config_file.write_text(SECRETS + more)


def test_add_a_server_at_an_address(capsys, monkeypatch):
    write()
    monkeypatch.setattr(cli.shutil, "which", lambda name, path=None: None)
    code, out, _ = run(capsys, "servers", "add", "s", "--url", f"{URL}?profile=a", "--secret", "site",
                       "--allow-tool", "get_.*", "--deny-tool", "x", "--description", "d")  # fmt: skip
    assert code == 0 and entry() == {"url": f"{URL}?profile=a", "secret": "site", "description": "d",
                                     "allow_tools": ["get_.*"], "deny_tools": ["x"]}  # fmt: skip
    assert "claude mcp add --scope user s -- uvx mi-subagent attach s" in out and "note:" not in out
    out = run(capsys, "servers", "list")[1]
    assert f"{URL}?profile=a" in out and "gets: site" in out
    assert "# the MCP server s gets: site" in run(capsys, "config", "show")[1]
    out = run(capsys, "doctor")[
        1
    ]  # its exit code is about the keychain too, which may not be there
    assert f"mcp server   s: {URL}\n" in out and "[mcp_servers.s]" not in out
    assert "used by the MCP server s" in run(capsys, "secrets", "remove", "site")[2]


@pytest.mark.parametrize("given, why", [
    (["--url", URL], "--url goes with --secret"), (["--secret", "site"], "or --url URL"), ([], "give -- PROGRAM"),
    (["--url", URL, "--secret", "site", "--env", "A=site"], "are for a server that mi starts"),
    (["--url", URL, "--secret", "site", "--", "npx"], "are for a server that mi starts"),
    (["--url", URL, "--secret", "nope"], "no secret named 'nope'"),
    (["--url", URL, "--secret", "github"], f'add "POST {URL}" to its allow_urls'),
    (["--url", "https://api.github.com/mcp", "--secret", "reader"], 'add "POST https://api.github.com/mcp"'),
    (["--url", "http://mcp.example.com/", "--secret", "site"], "https"),
])  # fmt: skip
def test_what_add_refuses_of_an_address(capsys, given, why):
    write()
    before = get_paths().config_file.read_text()
    code, _, err = run(capsys, "servers", "add", "s", *given)
    assert code == 2 and why in err and get_paths().config_file.read_text() == before


@pytest.mark.parametrize("given", [
    ["--url", URL, "--secret", KEY], ["--url", f"{URL}?api_key={KEY}", "--secret", "site"],
    ["--url", "https://me:hunter2@mcp.example.com/", "--secret", "site"],
])  # fmt: skip
def test_a_key_typed_for_an_address_is_refused_and_not_repeated(capsys, given):
    write()
    code, out, err = run(capsys, "servers", "add", "s", *given)
    assert code == 2 and "Nothing was added" in err and KEY not in out + err
    assert "hunter2" not in out + err and "mcp_servers" not in get_paths().config_file.read_text()


@pytest.mark.parametrize("unbuffered", ["", "1"])  # python -u
def test_attach_to_an_address_as_an_agents_program_starts_it(tmp_path, unbuffered, monkeypatch):
    monkeypatch.setenv("PYTHONUNBUFFERED", unbuffered)
    site = McpSite(stream=True)
    url = site.url.replace("mcp.test", "127.0.0.1")
    hosts = '[tools]\ninsecure_http_hosts = ["127.0.0.1"]\nallow_private_hosts = ["127.0.0.1"]\n'
    entry = f'[secrets.site]\nref = "keychain://mi/github"\nallow_urls = ["{url}"]\n[mcp_servers.s]\nurl = "{url}"\n'
    hello = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n'
    call = '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"headers","arguments":{}}}\n'
    write(hosts + entry + 'secret = "site"\n')
    done = mi(tmp_path, "attach", "s", said=hello + call)  # one after the other, as a pipe has them
    first, second = done.stdout.splitlines()
    assert done.returncode == 0 and '"name": "site"' in first
    assert "Bearer [REDACTED]" in second and KEY not in done.stdout + done.stderr
    # a key in the wrong place: the agent's program keeps what mi writes to stderr
    write(hosts + entry + f'secret = "{KEY}"\n')
    done = mi(tmp_path, "attach", "s", said=hello)
    assert done.returncode == 1 and "must name one secret" in done.stdout
    assert "must name one secret" in done.stderr and KEY not in done.stdout + done.stderr
    site.close()


def test_a_key_that_keeps_its_answers_back_is_refused_by_add_and_doctor_too(capsys):
    write(MORE + 'response = "status"\n')
    code, _, err = run(capsys, "servers", "add", "s", "--url", URL, "--secret", "site")
    assert code == 2 and 'response = "status"' in err and "not added" in err
    write(MORE + f'response = "status"\n[mcp_servers.s]\nurl = "{URL}"\nsecret = "site"\n')
    code, out, _ = run(capsys, "doctor")
    assert code == 1 and f"[mcp_servers.s] is at {URL}, and site has response" in out


def test_doctor_says_when_a_key_may_not_go_to_its_server(capsys):
    write(MORE + f'[mcp_servers.s]\nurl = "{URL}"\nsecret = "github"\n')
    code, out, _ = run(capsys, "doctor")
    assert code == 1 and f"[mcp_servers.s] is at {URL}, and secret 'github' may not be sent" in out
    assert f'add "POST {URL}" to its allow_urls' in out


@pytest.mark.parametrize("stream", [False, True])
def test_check_a_server_at_an_address(tmp_path, stream):
    site = McpSite(stream=stream)
    url = site.url.replace("mcp.test", "127.0.0.1")
    write('[tools]\ninsecure_http_hosts = ["127.0.0.1"]\nallow_private_hosts = ["127.0.0.1"]\n[secrets.site]\n'
          f'ref = "keychain://mi/github"\nallow_urls = ["{url}"]\n')  # fmt: skip
    added = mi(
        tmp_path, "servers", "add", "s", "--url", url, "--secret", "site", "--deny-tool", "delete"
    )
    assert added.returncode == 0, added.stderr
    done = mi(tmp_path, "servers", "check", "s")
    assert done.returncode == 0, done.stderr
    lines = done.stdout.splitlines()
    assert lines[0] == "s answered: site 1, MCP 2025-06-18" and "  no   delete_it" in lines
    assert lines[-1] == "your agent gets 3 of its 4 tool(s)"
    assert site.did() == ["initialize", "notifications/initialized", "tools/list", "DELETE"]
    uses = mi(tmp_path, "history", "--uses").stdout
    assert "you    site: s: tools/list  [answered]" in uses and "s: ends its session  [202]" in uses
    site.takes = lambda header: False
    done = mi(tmp_path, "servers", "check", "s")
    assert done.returncode == 1 and "IGNORE" not in done.stderr
    assert "127.0.0.1 answered 401 to a request with site" in done.stderr
    site.close()


# ------------------------------------------------------------------------- M1, the config


@pytest.mark.parametrize("change, why", [
    ({"path": "server"}, "absolute path"), ({"args": "x"}, "list of strings"),
    ({"env": {"T": "nope"}}, "unknown secret"), ({"env": {"T-T": "tok"}}, "variable name"),
    ({"env": {"T": "app"}}, "an MCP server would get the key itself"),
    ({"set_env": {"T": 1}}, "set_env"), ({"set_env": "x"}, "set_env"), ({"set_env": {"A B": "x"}}, "variable name"),
    ({"set_env": {"t": "x"}}, "t is set already"), ({"set_env": {"HOME": "x"}}, "HOME is set already"),
    ({"set_env": {"Tmp": "x"}}, "set already"), ({"set_env": {"LANG": "x"}}, "set already"),
    ({"pass_env": ["P"], "set_env": {"P": "x"}}, "set already"),
    ({"allow_tools": ["("]}, "bad regex"), ({"deny_tools": ["["]}, "bad regex"),
    ({"allow_args": ["x"]}, "unknown key"), ({"name": "x"}, "unknown key"), ({"timeout_seconds": 5}, "unknown key"),
])  # fmt: skip
def test_what_the_config_refuses(change, why):
    app = {"ref": "keychain://mi/a", "allow_urls": ["https://api.github.com/"], "exchange": {
        "type": "client_credentials", "token_url": "https://t.example/", "client_id": "x"}}  # fmt: skip
    spec = {"path": sys.executable, "env": {"T": "tok"}, **change}
    table = {"secrets": {"tok": {"ref": "keychain://mi/t"}, "app": app}, "mcp_servers": {"s": spec}}
    with pytest.raises(ConfigError, match=why):
        parse(table)
    parse({**table, "mcp_servers": {"s": {"path": sys.executable, "env": {"T": "tok"}}}})


@pytest.mark.parametrize("name", ["S", "a b", "s\n", "", "a" * 33, "a.b"])
def test_a_name_follows_the_rule_of_a_commands(name):
    with pytest.raises(ConfigError, match="names are lowercase"):
        parse({"mcp_servers": {name: {"path": sys.executable}}})


@pytest.mark.parametrize("given", ["myapp", "myapp."])
def test_an_env_file_without_one_of_its_keys_is_explained(capsys, tmp_path, given):
    file = get_paths().config_file
    file.parent.mkdir(parents=True, exist_ok=True)
    before = f"[envfiles.myapp]\npath = {json.dumps(str(tmp_path / 'settings'))}\nallow_urls = ['https://x.test/']\n"
    file.write_text(before)
    for how in (
        ["--url", "https://x.test/mcp", "--secret", given],
        ["--env", f"KEY={given}", "--", sys.executable],
    ):
        assert cli.main(["servers", "add", "s", *how]) == 2
        said = capsys.readouterr().err
        assert (
            "myapp is an env file" in said
            and "such as myapp.API_KEY" in said
            and "secrets list" in said
        )
    assert file.read_text() == before


def test_a_batch_file_is_refused_as_it_is_for_a_command(monkeypatch):
    monkeypatch.setattr(config.sys, "platform", "win32")
    with pytest.raises(ConfigError, match=".cmd/.bat"):
        parse({"mcp_servers": {"s": {"path": "C:\\nodejs\\npx.cmd"}}})
