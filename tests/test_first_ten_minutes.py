"""What somebody new to mi types, and what goes wrong. Each message says what is wrong and what to do
in words, and where it gives a command, the test runs that very command."""

import json
import os
import shlex
import socket
import stat
import subprocess
import sys

import pytest

from fakes import ports
from fakes.keychain import TOOLS, Keychain
from fakes.model import ScriptedRuntime
from mi_bot import cli, config, envfiles, keyring
from mi_bot.log import EventLog
from mi_bot.mcp.protocol import Dispatcher, Session
from mi_bot.paths import get_paths
from mi_bot.secrets.stores import MemoryStore
from mi_bot.service import Service
from mi_bot.uses import Uses

posix = pytest.mark.skipif(os.name != "posix", reason="POSIX shell, modes and fake keychain tools")
VALUE = "sk-typed-by-the-user-0001"
DB_URL = "postgres://mi_shop:made-up-pass-7Q@db.example:5432/shop"


@pytest.fixture(autouse=True)
def _alone(tmp_path, monkeypatch):
    monkeypatch.setattr(keyring, "lock_dir", lambda: tmp_path / "locks")
    monkeypatch.chdir(tmp_path)


def write(text: str):
    path = get_paths().config_file
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def mi(capsys, *argv):
    capsys.readouterr()
    try:
        code = cli.main(list(argv))
    except SystemExit as exc:
        code = exc.code
    out, err = capsys.readouterr()
    return code, out, err


class Terminal:
    def isatty(self):
        return True


def typing(monkeypatch, value=VALUE):
    monkeypatch.setattr(cli.sys, "stdin", Terminal())
    monkeypatch.setattr("getpass.getpass", lambda prompt="": value)


def suggested(said: str) -> list[str]:
    """The commands a message gives, each on a line of its own."""
    return [line.strip() for line in said.splitlines() if line.startswith("  ") and "mi" in line]


def follow(capsys, command: str) -> str:
    """Run what mi told the user to run: mkdir for real, mi in this process."""
    said = ""
    for part in command.split(" && "):
        argv = shlex.split(part)
        if argv[0] == "mkdir":
            subprocess.run(["/bin/mkdir", *argv[1:]], check=True)
            continue
        words = argv[2:] if argv[:2] == ["uvx", "mi-subagent"] else argv[1:]
        code, out, err = mi(capsys, *words)
        assert code == 0, (part, err)
        said += out
    return said


def service(tmp_path, text="", **kw):
    write(text)
    kw.setdefault("stores", {"memory": MemoryStore({"tok": VALUE})})
    return Service(config.load(), runtime=ScriptedRuntime([]), confirm=lambda *a: True,
                   log=EventLog(tmp_path / "mi.log", echo_warnings=False), **kw)  # fmt: skip


def call(svc, name, /, **args):
    asked = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
             "params": {"name": name, "arguments": args}}  # fmt: skip
    return Dispatcher(svc).handle(asked, Session())["result"]["structuredContent"]


TOK = '[secrets.tok]\nref = "memory://tok"\nallow_urls = ["https://api.example/"]\n'


# -------------------------------------------------------------------------------- mi serve


def test_a_taken_port_is_said_with_another_one(capsys, monkeypatch):
    monkeypatch.setattr("mi_bot.auth.load_token", lambda *a, **k: "t")  # Windows has one per user
    with socket.create_server(("127.0.0.1", 0)) as taken:
        port = taken.getsockname()[1]
        code, _, err = mi(capsys, "serve", "--port", str(port))
    assert code == 1 and f"can't listen on port {port}: another `mi serve`" in err
    (other,) = suggested(err)
    assert shlex.split(other)[-2:] == ["--port", str(port + 1 if port < 65535 else 8765)]


@pytest.mark.parametrize("port", ["99999", "0", "-1", "http"])
def test_what_is_no_port_is_said(capsys, port):
    code, _, err = mi(capsys, "serve", f"--port={port}")
    assert code == 2 and "a port is a number from 1 to 65535" in err


# ---------------------------------------------------------------- a disk mi can't write on


@pytest.fixture
def shut(tmp_path):
    """A place no folder can be made in: a file is there. (A read-only disk needs a container.)"""
    file = tmp_path / "shut"
    file.write_text("")
    return file


CHANGES = [("secrets", "add", "z", "--op", "op://a/b/c"), ("secrets", "remove", "tok"),
           ("databases", "add", "d", "--ref", "op://a/b/c"), ("databases", "remove", "shop"),
           ("commands", "remove", "hello"), ("clients", "add", "box", "--secret", "tok"),
           ("certs", "remove", "https://pve.lan:1")]  # fmt: skip
ALL = (TOK + '[databases.shop]\nref = "op://a/b/c"\n'
       f"[commands.hello]\npath = {json.dumps(sys.executable)}\n"
       f'[tools.certs]\n"pve.lan:1" = "sha256:{"0" * 64}"\n')  # fmt: skip


@pytest.mark.parametrize("argv", CHANGES, ids=" ".join)
def test_a_change_of_the_config_needs_no_folder_but_its_own(capsys, monkeypatch, shut, argv):
    """The locks of keychain items are every mi's of this user, so MI_HOME doesn't move them. The config's
    lock is beside the config."""
    path = write(ALL)
    monkeypatch.setattr(keyring, "lock_dir", lambda: shut / "locks")
    code, _, err = mi(capsys, *argv)
    assert code == 0, err
    assert argv[0] == "clients" or path.read_text() != ALL
    assert not [x for x in path.parent.iterdir() if "lock" in x.name]


def test_locks_that_cant_be_written_are_named_and_not_the_keychain(capsys, monkeypatch, shut):
    monkeypatch.setattr(keyring, "lock_dir", lambda: shut / "locks")
    with pytest.raises(OSError) as told, keyring.item_lock("keychain://mi/tok"):
        pass
    for part in (f"can't write in {shut / 'locks'}", "wherever MI_HOME is", "Make that folder one you can write in"):  # fmt: skip
        assert part in str(told.value)
    write(ALL)
    code, out, _ = mi(capsys, "doctor")
    (line,) = [x for x in out.splitlines() if x.startswith("locks ")]
    assert code == 1 and str(shut / "locks") in line


@posix
@pytest.mark.skipif(getattr(os, "getuid", int)() == 0, reason="root writes anywhere")
def test_a_config_in_a_folder_you_cant_write_in_is_what_the_message_names(capsys):
    path = write(ALL)
    path.parent.chmod(0o500)
    try:
        code, _, err = mi(capsys, "secrets", "remove", "tok")
        assert code != 0 and str(path) in err.splitlines()[-1] and path.read_text() == ALL
    finally:
        path.parent.chmod(0o700)


def test_no_use_can_be_recorded_so_nothing_is_sent_and_the_agent_is_told_why(tmp_path, capsys):
    """The event log can't be written either, and that is no reason to fail."""
    svc = service(tmp_path, TOK)
    get_paths().state_dir.parent.mkdir(exist_ok=True)
    get_paths().state_dir.write_text("")
    svc.log = EventLog(get_paths().state_dir / "mi.log")
    svc.runner_kw["resolver"] = lambda host, port: ["93.184.216.34"]
    told = call(svc, "call_api", method="GET", url="https://api.example/", secret="tok")
    assert told["status"] == "needs_user" and told["data"] == {"error": "not_recorded"}
    assert "state folder" in told["summary"] and "Error" not in told["summary"]
    call(svc, "health")
    call(svc, "check_secret", name="tok")
    assert capsys.readouterr().err.count("mi.log can't be written") == 1  # said once


@posix
def test_mi_serve_says_where_its_token_would_go(capsys):
    get_paths().state_dir.parent.mkdir(exist_ok=True)
    get_paths().state_dir.write_text("")
    code, _, err = mi(capsys, "serve")
    assert code == 1 and str(get_paths().state_dir) in err and "MI_HOME" in err


def test_any_other_disk_fault_is_one_line_too(capsys, monkeypatch):
    def full(*args):
        raise OSError(28, "No space left on device", "/x/installed.json")

    monkeypatch.setattr(cli.installer, "read_manifest", full)
    code, out, err = mi(capsys, "models", "list")
    assert code == 1 and err == "mi: /x/installed.json: no space left on device\n"


# --------------------------------------------------------------------------------- mi doctor


def doctor(capsys) -> tuple[int, str]:
    """Its exit code, and what it finds wrong."""
    code, out, _ = mi(capsys, "doctor")
    kinds = ("wrong ", "warning ", "secrets ", "env files ")
    return code, "\n".join(line for line in out.splitlines() if line.startswith(kinds))


def test_doctor_names_what_cant_work(capsys, tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path))  # no store's tool is there
    (tmp_path / "text").write_text("not a program")
    gone = (tmp_path / "gone").as_posix()
    write(f'[envfiles.app]\npath = "{gone}/.env"\n[secrets.github]\nref = "op://a/b/c"\n'
          f'[secrets.filed]\nref = "dotenv://{gone}.env#K"\n[databases.shop]\nref = "pass://x"\n'
          f'[stores.command.vault]\nargv = ["{gone}", "{{path}}"]\n[secrets.kept]\nref = "vault://a"\n'
          f'[commands.gh]\npath = "{gone}/gh"\n')  # fmt: skip
    code, said = doctor(capsys)
    assert code == 1
    for line in ("[envfiles.app] is", "[secrets.github] needs 1Password's command-line tool, op",
                 "[secrets.filed] is kept in", "[databases.shop] needs pass", "[commands.gh] runs",
                 "[secrets.kept] needs the program of [stores.command.vault]", "env files    app"):  # fmt: skip
        assert line in said, line


def test_doctor_has_nothing_to_say_of_what_works(capsys, tmp_path):
    (tmp_path / ".env").write_text("K=v\n")
    (tmp_path / ".env").chmod(0o600)
    at = (tmp_path / ".env").as_posix()
    write(f'[envfiles.app]\npath = "{at}"\n[commands.py]\npath = {json.dumps(sys.executable)}\n').chmod(0o600)  # fmt: skip
    code, said = doctor(capsys)
    assert (
        code == 0
        and said == "secrets      none in [secrets]\nenv files    app " + said.split("app ")[1]
    )
    assert "\n" not in said.split("app ")[1]


def test_doctor_reads_no_value_and_runs_no_store(capsys, tmp_path, monkeypatch):
    def never(*args, **kw):
        raise AssertionError("read")

    (tmp_path / ".env").write_text("K=v\n")
    at = (tmp_path / ".env").as_posix()
    write(f'[envfiles.app]\npath = "{at}"\n[secrets.a]\nref = "op://a/b/c"\n[secrets.b]\nref = '
          '"pass://x"\n[databases.d]\nref = "dotenv:///x/.env#K"\n')  # fmt: skip
    for tool in ("OnePasswordStore", "PassStore", "KeychainStore", "DotenvStore"):
        monkeypatch.setattr(f"mi_bot.secrets.stores.{tool}.fetch", never)
    monkeypatch.setattr(envfiles, "read_env_file", never)
    assert "[envfiles" not in doctor(capsys)[1]


@posix
@pytest.mark.parametrize(
    "mode, may", [(0o644, "read"), (0o666, "read and change"), (0o620, "change")]
)
def test_doctor_names_files_that_are_open_to_others(capsys, tmp_path, mode, may):
    files = [tmp_path / name for name in ("a.env", "b.env", "c.env")]
    for file in files:
        file.write_text("K=v\n")
        file.chmod(mode)
    cfg = write(f'[envfiles.app]\npath = "{files[0]}"\n[secrets.k]\nref = "dotenv://{files[1]}#K"\n'
                f'[databases.d]\nref = "dotenv://{files[2]}#K"\n')  # fmt: skip
    cfg.chmod(mode)
    code, said = doctor(capsys)
    warned = [line for line in said.splitlines() if line.startswith("warning")]
    assert code == 0 and len(warned) == 4
    for line, file in zip(warned, [cfg, *files], strict=True):
        assert f"others may {may} {file} (mode {mode:o}): " in line
        subprocess.run(shlex.split(line.rpartition(": ")[2]), check=True)  # what it says to run
        assert stat.S_IMODE(file.stat().st_mode) == 0o600
    assert "warning" not in doctor(capsys)[1]


@posix
def test_a_key_written_into_an_open_file_comes_with_a_note(capsys, tmp_path, monkeypatch):
    typing(monkeypatch)
    file = tmp_path / ".env"
    file.write_text("OLD=1\n")
    file.chmod(0o644)
    code, out, err = mi(capsys, "envfile", "set", ".env#OLD", "--overwrite")
    assert code == 0 and "others may read" in err and "chmod 600" in err and json.loads(out)
    assert stat.S_IMODE(file.stat().st_mode) == 0o644  # the user's to change: a server may read it
    file.chmod(0o600)
    err = mi(capsys, "envfile", "set", ".env#OLD", "--overwrite")[2]
    assert err == f"mi: took {len(VALUE)} characters\n"  # and no note


# ----------------------------------------------------------------------- mi secrets test


@pytest.fixture
def app(tmp_path):
    (tmp_path / ".env").write_text('KEY=made-up-value-0001\nEMPTY=\nLINES="a\nb"\nODD=$x\n')
    at = (tmp_path / ".env").as_posix()
    return write(f'[envfiles.app]\npath = "{at}"\nallow_urls = ["https://api.example/"]\n')


@pytest.mark.parametrize("name, code, says", [
    ("app.KEY", 0, "app.KEY: read 18 characters from"), ("app.NOPE", 1, "has no NOPE"),
    ("app.EMPTY", 1, "has no value for EMPTY"), ("app.LINES", 1, "it holds a line break"),
    ("app.ODD", 1, "outside single quotes"), ("app", 2, "name one key, app.KEY"),
    ("nope", 2, "secrets list` shows them"), ("nope.KEY", 2, "secrets list` shows them"),
])  # fmt: skip
def test_a_key_of_an_env_file_can_be_tested_by_its_name(capsys, app, name, code, says):
    got, out, err = mi(capsys, "secrets", "test", name)
    assert got == code and says in out + err and "made-up-value" not in out + err


@pytest.mark.parametrize("more, code", [
    ('allow_urls = ["https://a.example/"]', 1), ("", 0),  # it is for a command, say: a PEM key
    ('allow_urls = ["https://a.example/"]\nauth = "query:key"', 0),  # percent-encoded there
    ('allow_urls = ["https://a.example/"]\ninject = ["body"]', 0),
])  # fmt: skip
def test_a_value_no_request_can_carry_is_found_before_a_request(capsys, tmp_path, more, code):
    (tmp_path / "k.env").write_text('K="one\ntwo"\n')
    write(f'[secrets.k]\nref = "dotenv://{(tmp_path / "k.env").as_posix()}#K"\n{more}\n')
    got, _, err = mi(capsys, "secrets", "test", "k")
    assert got == code and ("no request can carry it" in err) == bool(code)


# --------------------------------------------------------------------- the first key


@posix
@pytest.mark.parametrize("platform", sorted(TOOLS))
@pytest.mark.parametrize("more", [[], ["--store"]])
def test_no_place_for_the_key_gives_the_keychain_command(
    capsys, tmp_path, monkeypatch, platform, more
):
    keychain = Keychain(tmp_path, monkeypatch, platform)
    monkeypatch.setattr(cli.sys, "stdin", Terminal())
    code, _, err = mi(capsys, "secrets", "add", "stripe", "--api", "stripe", *more)
    assert code == 2 and "--op op://" in err
    (command,) = suggested(err)
    assert command.endswith("--api stripe --keychain keychain://mi/stripe --store")
    follow(capsys, command)
    assert keychain.items() == {"mi/stripe": keychain.typed}
    assert config.load().secrets["stripe"].allow_urls == ("https://api.stripe.com/",)


@posix
def test_and_with_no_keychain_the_ones_for_a_file(capsys, tmp_path, monkeypatch):
    Keychain(tmp_path, monkeypatch, "linux")
    monkeypatch.setenv("FAKE_KEYCHAIN_FAIL", "check")  # there is a tool, and nothing answers it
    typing(monkeypatch)
    asked = ("--url", "GET https://api.example/", "--description", "it's mine")
    code, _, err = mi(capsys, "secrets", "add", "stripe", *asked)
    commands = suggested(err)
    assert code == 2 and len(commands) == 2
    for command in commands:
        follow(capsys, command)
    spec = config.load().secrets["stripe"]
    assert spec.allow_urls == ("GET https://api.example/",) and spec.description == "it's mine"
    assert mi(capsys, "secrets", "test", "stripe")[0] == 0


@posix
def test_a_database_with_no_keychain_gets_commands_that_work(capsys, tmp_path, monkeypatch):
    Keychain(tmp_path, monkeypatch, "linux")
    monkeypatch.setenv("FAKE_KEYCHAIN_FAIL", "check")
    typing(monkeypatch, DB_URL)
    code, _, err = mi(capsys, "databases", "add", "shop", "--store", "--description", "the shop")
    commands = suggested(err)
    assert code == 2 and len(commands) == 2 and "nothing stored" in err
    for command in commands:
        follow(capsys, command)
    spec = config.load().databases["shop"]
    assert spec.ref == f"dotenv://{get_paths().config_file.parent}/keys.env#SHOP"
    assert spec.description == "the shop"


def test_a_key_with_no_url_can_go_nowhere_and_that_is_said(capsys):
    code, out, _ = mi(capsys, "secrets", "add", "k", "--op", "op://a/b/c")
    assert code == 0 and "no site yet" in out
    line = out.splitlines()[-1].strip()
    path = get_paths().config_file
    path.write_text(path.read_text().replace("[secrets.k]\n", f"[secrets.k]\n{line}\n"))
    assert config.load().secrets["k"].allow_urls == ("https://api.example.com/",)
    said = mi(capsys, "secrets", "add", "k2", "--op", "op://a/b/c", "--url", "https://a.example/")
    assert "no site" not in said[1]


def test_advice_about_the_token_and_init_is_true(capsys, monkeypatch):
    monkeypatch.setattr("mi_bot.secrets.wincred.read", lambda target: None)
    code, _, err = mi(capsys, "token")
    assert code == 2 and "serve` makes one" in err and "init" not in err
    assert "init" not in next(x for x in mi(capsys, "doctor")[1].splitlines() if "http token" in x)
    told = " ".join(mi(capsys, "--help")[1].split("positional")[0].split())
    assert "secrets add" in told and "init` first" not in told and "Only `mi run`" in told


# --------------------------------------------------------------------------------- names


@pytest.mark.parametrize("argv", [("secrets", "add", "{}", "--op", "op://a/b/c"),
                                  ("databases", "add", "{}", "--ref", "op://a/b/c"),
                                  ("databases", "role", "{}")], ids=lambda a: " ".join(a[:2]))  # fmt: skip
@pytest.mark.parametrize("name, like", [("my key", "my_key"), ("bad.name", "bad_name"),
                                        ("GitHub", "github"), ("1password", ""), ("k" * 33, "k" * 32)])  # fmt: skip
def test_what_a_name_may_be_is_said(capsys, argv, name, like):
    code, out, err = mi(capsys, *(word.format(name) for word in argv))
    assert code == 2 and "names are lowercase letters, digits and _" in err and not out
    assert err.rstrip().endswith(f"such as {like}") if like else "such as" not in err
    assert not get_paths().config_file.exists()


@pytest.mark.parametrize("name, section, says", [
    ("tok", "secrets", "there is a secret tok already"), ("app", "secrets", "by an env file"),
    ("shop", "secrets", "by a database"), ("tok", "databases", "by a secret"),
    ("app", "databases", "by an env file"), ("shop", "databases", "there is a database shop already"),
])  # fmt: skip
def test_a_name_that_is_taken_is_said(capsys, name, section, says):
    text = TOK + '[envfiles.app]\npath = "~/x/.env"\n[databases.shop]\nref = "op://a/b/c"\n'
    path = write(text)
    flag = "--op" if section == "secrets" else "--ref"
    code, _, err = mi(capsys, section, "add", name, flag, "op://a/b/d")
    assert code == 2 and says in err and "Cannot declare" not in err and path.read_text() == text
    if "already" in says:  # and what it says to run makes room
        assert f"{section} remove {name}` first" in err
        assert mi(capsys, section, "remove", name)[0] == 0
        assert mi(capsys, section, "add", name, flag, "op://a/b/d")[0] == 0


def test_the_role_for_a_database_that_is_there_is_still_printed(capsys):
    write('[databases.shop]\nref = "op://a/b/c"\n')
    code, out, _ = mi(capsys, "databases", "role", "shop")
    assert code == 0 and "CREATE ROLE" in out


# ------------------------------------------------------------------------- mi envfile set


def test_a_key_that_is_there_comes_with_the_command_that_replaces_it(capsys, tmp_path, monkeypatch):
    typing(monkeypatch)
    (tmp_path / "my app").mkdir()
    file = tmp_path / "my app" / ".env"
    file.write_text("K=old\n")
    target = f"{file}#K" if os.name == "posix" else "my app/.env#K"
    code, out, _ = mi(capsys, "envfile", "set", target)
    said = json.loads(out)
    assert code == 1 and said["data"]["error"] == "key_exists" and file.read_text() == "K=old\n"
    if os.name == "posix":
        follow(capsys, said["summary"].partition("To replace it: ")[2])
        assert VALUE in file.read_text()


def test_nothing_typed_writes_nothing(capsys, tmp_path, monkeypatch):
    typing(monkeypatch, "")
    code, out, _ = mi(capsys, "envfile", "set", ".env#K")
    assert code != 0 and json.loads(out)["data"]["error"] == "empty_value"
    assert not (tmp_path / ".env").exists()


def test_an_agent_is_told_how_to_replace_one(tmp_path):
    (tmp_path / ".env").write_text("K=old\n")
    svc = service(tmp_path, prompt_value=lambda *a: VALUE)
    svc._ask_value = lambda *a: VALUE
    asked = {"file": ".env", "key": "K", "cwd": str(tmp_path)}
    told = call(svc, "envfile_set", **asked)
    assert told["data"]["error"] == "key_exists" and "overwrite: true" in told["summary"]
    assert call(svc, "envfile_set", **asked, overwrite=True)["status"] == "ok"


@pytest.mark.parametrize("tool, args, names", [
    ("envfile_keys", {"path": ".env"}, "`file` must name a file; there is no argument 'path'"),
    ("envfile_set", {"key": "K"}, "`file` must"), ("envfile_fill", {"file": ".env"}, "`example` must"),
    ("envfile_compare", {"a": ".env"}, "`b` must"), ("envfile_copy", {"key": "K", "to": "x"}, "`from` must"),
])  # fmt: skip
def test_a_missing_argument_has_the_tools_own_name(tmp_path, tool, args, names):
    ops = '[security]\nagent_envfile_ops = ["keys", "set", "compare", "copy"]\n'
    told = call(service(tmp_path, ops), tool, **args)
    assert told["data"]["error"] == "bad_args" and told["summary"].startswith(names)


# ------------------------------------------------------------------- what an agent asks for


@pytest.mark.parametrize("security, name, says, never", [
    ("", "nope", ["list_secrets shows them", "request_secret asks"], "envfile_set"),
    ("agent_request_secret = false", "nope", ["list_secrets shows them"], "request_secret"),
    ("", "app.NOPE", ["this env file's keys", "envfile_set asks"], "request_secret"),
    ("agent_envfile_ops = []", "app.NOPE", ["this env file's keys"], "envfile_set"),
])  # fmt: skip
@pytest.mark.parametrize("tool", ["call_api", "check_secret"])
def test_a_secret_mi_hasnt_comes_with_the_next_step(tmp_path, tool, security, name, says, never):
    (tmp_path / ".env").write_text("KEY=made-up\n")
    at = (tmp_path / ".env").as_posix()
    svc = service(tmp_path, f'[security]\n{security}\n[envfiles.app]\npath = "{at}"\n')
    asked = {"call_api": {"method": "GET", "url": "https://a.example/", "secret": name},
             "check_secret": {"name": name, "url": "https://a.example/"}}  # fmt: skip
    told = call(svc, tool, **asked[tool])
    assert told["data"] == {"error": "unknown_secret"} and never not in told["summary"]
    assert all(part in told["summary"] for part in says)


def test_a_person_is_told_the_command_and_no_tool(capsys):
    write(TOK)
    _, _, err = mi(capsys, "secrets", "test", "nope", "--url", "https://a.example/")
    assert "secrets list` shows them" in err and "list_secrets" not in err
    _, out, _ = mi(capsys, "commands", "run", "hllo")
    assert "commands list` shows them" in out and "list_secrets" not in out


def test_the_header_is_left_to_mi_by_the_argument_that_is_there(tmp_path):
    told = call(service(tmp_path, TOK), "call_api", method="GET", url="https://api.example/",
                secret="tok", headers={"Authorization": "Bearer x"})  # fmt: skip
    assert "use `secret`" in told["summary"] and "`auth`" not in told["summary"]


def test_reasons_are_in_words(tmp_path):
    """A Python class's name says nothing to an agent's user."""
    svc = service(tmp_path, TOK + '[tools]\nallow_private_hosts = ["api.example"]\n')
    svc.runner_kw["resolver"] = lambda host, port: ["127.0.0.1"]
    port = ports.unused()
    write(
        TOK.replace("example/", f"example:{port}/")
        + '[tools]\nallow_private_hosts = ["api.example"]\n'
    )
    url = f"https://api.example:{port}/"
    told = call(svc, "call_api", method="GET", url=url, secret="tok")
    assert told["data"]["error"] == "network" and "nothing answers at that port" in told["summary"]
    assert "Error" not in call(svc, "check_secret", name="tok", url=url)["summary"]


# ---------------------------------------------------------------------------- smaller ones


def test_the_cli_that_is_missing_has_its_own_name(capsys, tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path))
    _, _, err = mi(capsys, "commands", "add", "github", "KEY", "--repo", "OWNER/REPO")
    assert "install the GitHub CLI" in err
    _, _, err = mi(capsys, "commands", "add", "vercel", "KEY", "--project", "x")
    assert "install the Vercel CLI" in err


def test_a_removed_keys_own_file_is_no_other_place(capsys, tmp_path, monkeypatch):
    typing(monkeypatch)
    (tmp_path / "keys").mkdir()
    file = (tmp_path / "keys" / ".env").as_posix()
    assert mi(capsys, "envfile", "set", f"{file}#K")[0] == 0
    assert mi(capsys, "secrets", "add", "k", "--dotenv", f"dotenv://{file}#K")[0] == 0
    code, out, _ = mi(capsys, "secrets", "remove", "k")
    assert (
        code == 0
        and f"still in {tmp_path / 'keys' / '.env'}, as K" in out
        and "here too" not in out
    )
    # a place it was copied to is one
    assert mi(capsys, "envfile", "cp", f"{file}#K", str(tmp_path / ".env"))[0] == 0
    assert mi(capsys, "secrets", "add", "k", "--dotenv", f"dotenv://{file}#K")[0] == 0
    _, out, _ = mi(capsys, "secrets", "remove", "k")
    assert out.count(str(tmp_path / ".env")) == 1 and "here too" in out


@posix
def test_a_typo_in_a_pass_path_is_no_such_item(capsys, tmp_path, monkeypatch):
    tool = tmp_path / "bin" / "pass"
    tool.parent.mkdir()
    tool.write_text('#!/bin/sh\necho "Error: $2 is not in the password store." >&2\nexit 1\n')
    tool.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tool.parent}:/bin:/usr/bin")
    write('[secrets.k]\nref = "pass://githb"\n')
    code, _, err = mi(capsys, "secrets", "test", "k")
    assert code == 1 and err == "mi: k: pass has no such item\n"


@pytest.mark.parametrize("value, code, says", [
    ("mysql://a:made-up-1@c/d", 2, "isn't a URL mi can use"), (DB_URL, 0, ""), (None, 0, "no key there yet"),
])  # fmt: skip
def test_a_databases_url_in_a_file_is_read_before_it_is_added(capsys, tmp_path, value, code, says):
    if value:
        (tmp_path / "db.env").write_text(f"U={value}\n")
    ref = f"dotenv://{(tmp_path / 'db.env').as_posix()}#U"
    got, out, err = mi(capsys, "databases", "add", "shop", "--ref", ref)
    assert got == code and says in err and "made-up" not in out + err
    assert ("shop" in config.load().databases) == (code == 0)


def test_the_history_marks_a_swap_as_the_guide_says(capsys):
    """docs/configuration.md: `mi history --uses` shows each swap as `exchange`."""
    from mi_bot.scrub import Scrubber

    uses = Uses(get_paths().state_dir, "agent")
    uses.start(
        "exchange", ["app"], Scrubber(), method="POST", url="https://auth.example/token"
    ).end("200")
    uses.start("call_api", ["app"], Scrubber(), method="GET", url="https://api.example/x").end(
        "200"
    )
    lines = mi(capsys, "history", "--uses")[1].splitlines()
    assert "exchange" in lines[0] and "exchange" not in lines[1]


def test_an_empty_config_by_a_name_that_isnt_there_is_said(tmp_path):
    get_paths().config_file.parent.mkdir(parents=True)
    svc = Service(config.load(), runtime=ScriptedRuntime([]), log=EventLog(tmp_path / "mi.log"))
    assert "isn't there yet" in svc.list_secrets()["summary"]
