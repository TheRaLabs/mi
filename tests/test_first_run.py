"""What stopped somebody who installed mi on a fresh Linux machine: no screen, no libgomp, a server of their own on
`localhost`, a key pasted in two lines. Each through the command or the tool they used."""

import dataclasses
import json
import os
import select
import shlex
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from fakes import FakeCLI, ports
from fakes.keychain import Keychain
from fakes.model import ScriptedRuntime
from fakes.site import VALUE, Site, service
from mi_bot import certs, cli, config, confirm, hidden, launch, net, withcli
from mi_bot.mcp.protocol import Dispatcher, Session
from mi_bot.paths import get_paths
from mi_bot.runtime.client import ModelError
from mi_bot.runtime.llamacpp import RuntimeStartError
from mi_bot.service import Service

posix = pytest.mark.skipif(os.name != "posix", reason="POSIX shell and terminals")
CAN_ASK = confirm.can_ask  # before conftest puts its own answer there
NO_GOMP = ("$0: error while loading shared libraries: libgomp.so.1: cannot open shared object file: "
           "No such file or directory")  # fmt: skip


@pytest.fixture(autouse=True)
def _nobody_is_asked(monkeypatch):
    """A test that forgets to say who answers would open a real dialog on the developer's screen."""
    monkeypatch.setattr("mi_bot.service._envfile_dialog", lambda *_: None)


@pytest.fixture
def web():
    server = Site()
    yield server
    server.close()


@pytest.fixture
def no_screen(monkeypatch):
    """No dialog can be shown, as mi finds out on a Linux server."""
    monkeypatch.setattr(confirm, "can_ask", lambda **_: False)


def tool(svc, name, **args):
    """As an agent does: tools/call, through the dispatcher."""
    reply = Dispatcher(svc).handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                    "params": {"name": name, "arguments": args}}, Session())  # fmt: skip
    return reply["result"]["structuredContent"]


def write(text: str) -> Path:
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
    return code, *capsys.readouterr()


def keys_file(tmp_path, text) -> Path:
    file = tmp_path / "keys.env"
    file.write_text(text)
    return file


# ------------------------------------------------------------ 1: a change, and nobody to ask


def test_a_refused_change_says_the_narrowest_setting_that_allows_it(web):
    svc = service(tok={"allow_urls": [f"{web.base}/", f"{web.base}/v1/"]}, confirm=lambda *_: None)
    result = tool(svc, "call_api", method="POST", url=f"{web.base}/v1/x-agents-own-words", secret="tok")  # fmt: skip
    assert result["data"]["error"] == "confirmation_denied" and web.seen == []
    said = result["summary"]
    entry = f"POST {web.base}/v1/"
    assert f'"{entry}"' in said and said.index(entry) < said.index("confirm = false")
    assert "agents-own-words" not in said  # it could be a part of a secret
    # and that setting does what it says
    allowed = service(tok={"allow_urls": [f"{web.base}/", entry]}, confirm=lambda *_: None)
    assert tool(allowed, "call_api", method="POST", url=f"{web.base}/v1/x", secret="tok")["status"] == "ok"  # fmt: skip


@pytest.mark.parametrize("set_to", [True, "changes"])
def test_a_setting_that_would_not_help_is_not_offered(web, set_to):
    """With `confirm` set, naming the method changes nothing."""
    svc = service(tok={"allow_urls": [f"{web.base}/"], "confirm": set_to}, confirm=lambda *_: None)
    said = tool(svc, "call_api", method="POST", url=f"{web.base}/x", secret="tok")["summary"]
    assert "confirm = false" in said and '"POST ' not in said


@pytest.mark.parametrize("key, security, said", [
    ({}, {}, "changes"), ({"confirm": False}, {}, False), ({"confirm": True}, {}, True),
    ({"confirm": "changes"}, {}, "changes"), ({}, {"confirm_all": True}, True), ({"confirm": False}, {"confirm_all": True}, True),
    ({"allow_urls": ["GET https://a.test/", "POST https://a.test/"]}, {}, False),  # each that may go is named
    ({"allow_urls": ["GET https://a.test/", "https://b.test/"]}, {}, "changes"),
    ({"allow_urls": []}, {}, False), ({}, {"agent_call_api": False}, False),  # run_task doesn't ask
])  # fmt: skip
def test_list_secrets_says_when_the_user_is_asked(tmp_path, key, security, said):
    key = {"allow_urls": ["https://a.test/"], **key}
    file = keys_file(tmp_path, "K=1\n")
    parsed = config.parse({"security": security, "secrets": {"tok": {"ref": "keychain://mi/tok", **key}},
                           "envfiles": {"app": {"path": str(file), **key}}})  # fmt: skip
    listed = tool(Service(parsed), "list_secrets")["data"]["secrets"]
    assert [(item["name"], item["confirm"]) for item in listed] == [("tok", said), ("app", said)]


def test_list_secrets_looks_at_each_keys_own_addresses(tmp_path):
    entry = {"path": str(keys_file(tmp_path, "K=1\n")), "allow_urls": ["GET https://a.test/"],
             "keys": {"K": ["https://b.test/"]}}  # fmt: skip
    (item,) = tool(Service(config.parse({"envfiles": {"app": entry}})), "list_secrets")["data"]["secrets"]  # fmt: skip
    assert item["confirm"] == "changes"


@pytest.mark.parametrize("extra, warned", [
    (["--url", "https://a.test/"], True), (["--url", "GET https://a.test/", "--url", "https://b.test/"], True),
    (["--url", "GET https://a.test/"], False), ([], False), (["--url", "https://a.test/", "--confirm-changes"], False),
])  # fmt: skip
def test_adding_a_key_says_that_changes_are_refused_here(capsys, no_screen, extra, warned):
    code, out, _ = mi(capsys, "secrets", "add", "tok", "--op", "op://a/b/c", *extra)
    assert code == 0 and ("no dialog can be shown here" in out) is warned
    if warned:
        url = next(word for word in reversed(extra) if word.startswith("https://"))
        assert f'"POST {url}"' in out


@pytest.mark.parametrize("security", ["confirm_all = true", "agent_call_api = false"])
def test_no_advice_where_naming_a_method_would_not_help(capsys, no_screen, security):
    write(f"[security]\n{security}\n")
    code, out, _ = mi(capsys, "secrets", "add", "tok", "--op", "op://a/b/c", "--url", "https://a.test/")  # fmt: skip
    assert code == 0 and "POST" not in out


def test_adding_a_key_at_a_screen_says_nothing_of_it(capsys):
    code, out, _ = mi(capsys, "secrets", "add", "tok", "--op", "op://a/b/c", "--url", "https://a.test/")  # fmt: skip
    assert code == 0 and "dialog" not in out


@posix
def test_whether_a_dialog_can_be_shown(tmp_path, monkeypatch):
    monkeypatch.setattr(confirm, "can_ask", CAN_ASK)
    for name in ("DISPLAY", "WAYLAND_DISPLAY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("PATH", str(tmp_path / "none"))
    assert not confirm.can_ask()
    monkeypatch.setenv("DISPLAY", ":0")
    assert not confirm.can_ask() and not confirm.can_ask(
        exactly=False
    )  # a screen, and no program for it
    monkeypatch.setenv("PATH", str(FakeCLI(tmp_path, "kdialog", default={"code": 0}).dir))
    assert not confirm.can_ask() and confirm.can_ask(exactly=False)
    monkeypatch.setenv("PATH", str(FakeCLI(tmp_path, "zenity", default={"code": 0}).dir))
    assert confirm.can_ask()
    monkeypatch.delenv("DISPLAY")
    assert not confirm.can_ask()


# ------------------------------------------------------ 2: a new value, and no dialog for it


def key_at(web, file, secret) -> tuple[Service, str]:
    """mi with the key of this file as `tok`, or as `app.TOK`, and an address that it may go to."""
    base = web.base.replace("api.mock.test", "127.0.0.1")
    table = (f"[envfiles.app]\npath = '{file}'" if "." in secret else
             f"[secrets.tok]\nref = 'dotenv://{file.as_posix()}#TOK'")  # fmt: skip
    # pytest's folders have names that look like a key, and the command is to be followed
    write('[security]\nscrub_high_entropy = "off"\n'
          '[tools]\ninsecure_http_hosts = ["127.0.0.1"]\nallow_private_hosts = ["127.0.0.1"]\n'
          f'{table}\nallow_urls = ["{base}/"]\n')  # fmt: skip
    web.pages["/x"] = (401, {}, {})
    return Service(config.load(), runtime=ScriptedRuntime([])), f"{base}/x"


def typed(monkeypatch, *values):
    """A person at the terminal, who types these."""
    answers = iter(values)
    monkeypatch.setattr(cli.sys, "stdin", type("Terminal", (), {"isatty": lambda self: True})())
    monkeypatch.setattr("getpass.getpass", lambda prompt="": next(answers))


@posix
@pytest.mark.parametrize("secret", ["tok", "app.TOK"])
def test_a_refused_key_comes_with_a_command_that_replaces_it(capsys, tmp_path, monkeypatch, web, no_screen, secret):  # fmt: skip
    (tmp_path / "my keys").mkdir()
    file = keys_file(tmp_path / "my keys", f"TOK={VALUE}\n")
    svc, url = key_at(web, file, secret)
    said = tool(svc, "call_api", method="GET", url=url, secret=secret)["summary"]
    assert "envfile_set" not in said  # it couldn't ask for it either
    argv = shlex.split(said.split("`")[1])
    typed(monkeypatch, "tok-the-new-one-0002", "tok-the-new-one-0002")
    assert cli.main(argv[argv.index("envfile") :]) == 0, capsys.readouterr()
    assert "tok-the-new-one-0002" in file.read_text() and VALUE not in file.read_text()


def test_with_a_screen_the_agent_is_told_of_its_own_tool(tmp_path, web):
    svc, url = key_at(web, keys_file(tmp_path, f"TOK={VALUE}\n"), "tok")
    assert "(envfile_set can ask for it)" in tool(svc, "call_api", method="GET", url=url, secret="tok")["summary"]  # fmt: skip


def test_a_client_in_a_container_is_not_told_where_the_file_is(tmp_path, no_screen):
    from mi_bot.asking import renew_with

    file = keys_file(tmp_path, f"TOK={VALUE}\n")
    parsed = config.parse({"secrets": {"tok": {"ref": f"dotenv://{file.as_posix()}#TOK"}}})
    assert str(tmp_path) not in renew_with(dataclasses.replace(parsed, client="box"), "tok")


@posix
@pytest.mark.parametrize("overwrite", [True, False])
def test_envfile_set_with_no_dialog_gives_a_command_that_works(capsys, tmp_path, monkeypatch, overwrite):  # fmt: skip
    monkeypatch.setattr(launch, "mi_shell", lambda: "uvx mi-subagent")  # which installs no `mi`
    file = tmp_path / "a b.env"
    if overwrite:
        file.write_text(f"TOK={VALUE}\n")
    svc = Service(config.parse({}))
    result = tool(svc, "envfile_set", file=str(file), key="TOK", overwrite=overwrite)
    assert result["data"]["error"] == "no_prompt"
    command = result["summary"].split("mi runs on: ")[1]
    assert command.startswith("uvx mi-subagent envfile set ")
    assert ("--overwrite" in command) is overwrite
    typed(monkeypatch, "tok-the-new-one-0002", "tok-the-new-one-0002")
    assert cli.main(shlex.split(command)[2:]) == 0, capsys.readouterr()
    assert "tok-the-new-one-0002" in file.read_text()


@posix
def test_a_path_that_quoting_would_respell_is_left_out(tmp_path):
    (tmp_path / "it's").mkdir()
    svc = Service(config.parse({}))
    said = tool(svc, "envfile_set", file=str(tmp_path / "it's" / ".env"), key="TOK")["summary"]
    assert said.split("mi runs on: ")[1] == f"{cli.mi_shell()} envfile set 'FILE#TOK'"


# --------------------------------------------------------------- 3: a server on localhost


@pytest.fixture
def dialed(monkeypatch):
    """Every address that mi connects to, in order. `to`: where one of them really leads."""
    real, tried = socket.create_connection, []
    to = {}

    def connect(address, timeout=None, *rest, **kw):
        tried.append((address[0], timeout))
        return real(to.get(address[0], address), timeout, *rest, **kw)

    monkeypatch.setattr(net.socket, "create_connection", connect)
    return type("Dialed", (), {"tried": tried, "to": to, "hosts": lambda self: [a for a, _ in tried]})()  # fmt: skip


def at(svc, *addresses, private=None):
    """The site's name leads to these."""
    svc.runner_kw["resolver"] = lambda host, port: list(addresses)
    if private is not None:
        tools = dataclasses.replace(svc.config.tools, allow_private_hosts=private)
        svc.config = dataclasses.replace(svc.config, tools=tools)
    return svc


def test_a_server_that_listens_on_one_of_two_addresses_is_found(web, dialed):
    dialed.to["::1"] = ("127.0.0.1", ports.unused())  # nothing answers there
    svc = at(service(tok={"allow_urls": [f"{web.base}/"]}), "::1", "127.0.0.1")
    result = tool(svc, "call_api", method="POST", url=f"{web.base}/x", secret="tok", json={"a": 1})
    assert result["status"] == "ok" and web.did() == ["POST /x"]
    assert dialed.hosts() == ["::1", "127.0.0.1"]


def test_every_address_that_is_tried_passed_the_check(web, dialed):
    """One that may be reached doesn't open the rest of what the name leads to."""
    leads_to = ["10.0.0.5", "127.0.0.1", "169.254.169.254", "::1"]
    tok = {"allow_urls": [f"{web.base}/"]}
    svc = at(service(tok=tok), *leads_to, private=("127.0.0.1",))
    assert tool(svc, "call_api", method="GET", url=f"{web.base}/x", secret="tok")["status"] == "ok"
    dialed.to["127.0.0.1"] = ("127.0.0.1", ports.unused())
    result = tool(svc, "call_api", method="GET", url=f"{web.base}/x", secret="tok")
    assert result["data"]["error"] == "network" and dialed.hosts() == ["127.0.0.1"] * 2
    svc = at(service(tok=tok), *leads_to, private=())
    result = tool(svc, "call_api", method="GET", url=f"{web.base}/x", secret="tok")
    assert result["data"]["error"] == "private_address" and len(dialed.tried) == 2


def test_a_name_with_many_addresses_gets_a_few_tries(web, dialed):
    dialed.to.update({f"10.0.0.{n}": ("127.0.0.1", ports.unused()) for n in range(9)})
    svc = at(service(tok={"allow_urls": [f"{web.base}/"]}), *dialed.to)
    assert tool(svc, "call_api", method="GET", url=f"{web.base}/x", secret="tok")["status"] == "error"  # fmt: skip
    assert dialed.hosts() == [f"10.0.0.{n}" for n in range(4)]


def test_a_request_that_was_begun_is_never_sent_again(web, dialed):
    """The first address takes the request and hangs up. The second would get it a second time."""
    got = []
    with socket.create_server(("127.0.0.1", 0)) as first:

        def hang_up():
            conn = first.accept()[0]
            got.append(conn.recv(65536))
            conn.close()

        threading.Thread(target=hang_up, daemon=True).start()
        dialed.to["::1"] = first.getsockname()[:2]
        svc = at(service(tok={"allow_urls": [f"{web.base}/"]}), "::1", "127.0.0.1")
        result = tool(svc, "call_api", method="POST", url=f"{web.base}/x", secret="tok", json={})
    assert (
        result["data"]["error"] == "outcome_unknown"
        and len(got) == 1
        and got[0].startswith(b"POST /x")
    )
    assert web.seen == [] and dialed.hosts() == ["::1"]


def test_the_addresses_share_the_time_there_is(dialed, monkeypatch):
    """Or the first one that says nothing would use it up."""

    def silent(address, timeout=None):
        dialed.tried.append((address[0], timeout))
        raise TimeoutError

    monkeypatch.setattr(net.socket, "create_connection", silent)
    with pytest.raises(TimeoutError):
        net.exchange("GET", "http://a.test/", ["192.0.2.1", "192.0.2.2"], timeout=8)
    (_, first), (_, second) = dialed.tried
    assert 3 < first <= 4 and 7 < second <= 8  # of which the first used nothing here


def test_certs_add_tries_each_address_too(monkeypatch):
    shown = []

    def show(host, port, ip, *_):
        shown.append(ip)
        if ip == "::1":
            raise ConnectionRefusedError
        return b"der"

    monkeypatch.setattr(certs, "system_resolver", lambda *_: ["::1", "127.0.0.1"])
    monkeypatch.setattr(certs.net, "shown_certificate", show)
    assert certs.ask(config.parse({}), "https://localhost:8443") == (b"der", "127.0.0.1", "localhost")  # fmt: skip
    assert shown == ["::1", "127.0.0.1"]


@pytest.mark.parametrize("url, before", [
    ("http://localhost:9999/", ""), ("http://localhost:9999/", '[tools]\ninsecure_http_hosts = ["localhost:9999", "a.lan"]\n'),
    ("GET http://127.0.0.1:9999/v1/", ""), ("http://[::1]:9999/", '[tools]\ninsecure_http_hosts = ["[::1]:9999"]\n'),
])  # fmt: skip
def test_the_settings_for_plain_http_work_as_they_are_printed(capsys, url, before):
    add = ["secrets", "add", "local", "--op", "op://a/b/c", "--url", url]
    write(before)
    code, _, err = mi(capsys, *add)
    assert code == 2 and "without its port" in err
    printed = err[err.index("  [tools]") :]
    write(printed)
    assert mi(capsys, *add)[0] == 0
    now = config.load()
    (host,) = now.tools.allow_private_hosts  # so the first call doesn't ask for a second setting
    assert host in now.tools.insecure_http_hosts and ("a.lan" in printed) is ("a.lan" in before)


def test_a_public_host_gets_no_line_for_a_private_one(capsys):
    err = mi(capsys, "secrets", "add", "x", "--op", "op://a/b/c", "--url", "http://a.example/")[2]
    assert 'insecure_http_hosts = ["a.example"]' in err and "allow_private_hosts" not in err


def test_an_agent_is_not_told_what_the_file_says_of_hosts():
    with pytest.raises(config.ConfigError) as caught:
        config.parse({"tools": {"insecure_http_hosts": ["sk-in-the-wrong-place"]},
                      "secrets": {"k": {"ref": "op://a/b/c", "allow_urls": ["http://a.test/"]}}})  # fmt: skip
    assert "sk-in" in str(caught.value) and "sk-in" not in caught.value.said


# --------------------------------------------------------- 4 and 8: the model doesn't answer


@posix
def test_health_says_that_the_model_cant_start(tmp_path):
    binary, model = tmp_path / "llama-server", tmp_path / "fake.gguf"
    binary.write_text(f'#!/bin/sh\necho "{NO_GOMP}" >&2\nexit 127\n')
    binary.chmod(0o755)
    model.write_text("")
    svc = Service(
        config.parse({"runtime": {"llama_server": str(binary), "model": str(model)}}), log=None
    )
    health = tool(svc, "health")
    assert "ready" not in health["summary"] and "run_task doesn't yet" in health["summary"]
    assert health["data"]["run_task"].endswith("libgomp.so.1. To fix: apt install libgomp1 (Debian, Ubuntu)")  # fmt: skip
    said = tool(svc, "run_task", task="say hello")["summary"]
    assert "libgomp.so.1. To fix: apt install libgomp1" in said
    binary.write_text("#!/bin/sh\nexit 0\n")  # once it is fixed, with no restart
    assert tool(svc, "health")["summary"] == "mi is ready"


class Stuck(ScriptedRuntime):
    def __init__(self, failure):
        super().__init__([])
        self.failure = failure

    def session(self):
        raise self.failure


@pytest.mark.parametrize("failure", [ModelError("timeout", "no"), TimeoutError()])
def test_a_timeout_names_the_limits(failure):
    limits = {"model_seconds": 61, "task_seconds": 181}
    svc = Service(config.parse({"limits": limits}), runtime=Stuck(failure))
    result = tool(svc, "run_task", task="say hello")
    assert result["data"]["error"] == "timeout"
    for part in ("model_seconds", "61", "task_seconds", "181", "[limits]"):
        assert part in result["summary"]


@pytest.mark.parametrize("failure, said", [
    (ModelError("http_error", "no"), "the local model failed (http_error)"),
    (RuntimeStartError("llama-server did not become ready in time"), "could not start: llama-server did not become ready in time."),
])  # fmt: skip
def test_other_failures_say_what_they_did(failure, said):
    assert said in tool(Service(config.parse({}), runtime=Stuck(failure)), "run_task", task="say hello")["summary"]  # fmt: skip


# --------------------------------------------------------------- 5: a key in more than one line


def at_a_terminal(pastes, *argv, timeout=120, **kw):
    """Python with these arguments, at a real terminal: (exit code, all it showed). Each of `pastes` goes in at once, at
    the next prompt."""
    import pty

    ours, its = pty.openpty()
    kw = {"stdin": its, "stdout": its, "stderr": its, "start_new_session": True, **kw}
    proc = subprocess.Popen([sys.executable, *argv], **kw)
    os.close(its)
    shown, sent, until = b"", 0, time.monotonic() + timeout
    while time.monotonic() < until:
        if select.select([ours], [], [], 0.1)[0]:
            try:
                piece = os.read(ours, 4096)
            except OSError:  # how Linux says that the other end is gone
                break
            if not piece:
                break
            shown += piece
        if sent < min(len(pastes), shown.count(b"(not shown): ") + shown.count(b"Again: ")):
            os.write(ours, pastes[sent].encode())
            sent += 1
    os.close(ours)
    try:
        return proc.wait(20), shown.decode().replace("\r", "")
    finally:
        proc.kill()  # one that still waits for an answer


FIRST, SECOND = "sk-first-half-of-it-0001", "second-half-of-it-0002"


@posix
@pytest.mark.parametrize("paste", [f"{FIRST}\n{SECOND}\n", f"{FIRST}\n{SECOND}", f"{FIRST}\n\n{SECOND}\n"])  # fmt: skip
def test_a_key_pasted_in_two_lines_is_refused(tmp_path, paste):
    """Also where the last line has no end: a terminal keeps that to itself."""
    file = tmp_path / ".env"
    code, shown = at_a_terminal([paste] * 2, "-m", "mi_bot", "envfile", "set", f"{file}#K")
    assert code == 1 and "more than one line" in shown and not file.exists()
    assert FIRST not in shown and SECOND not in shown


@posix
@pytest.mark.parametrize("end", ["\n", "\n\n"])  # copying a whole line brings its end along
def test_a_key_in_one_line_is_stored_and_its_length_said(tmp_path, end):
    file = tmp_path / ".env"
    code, shown = at_a_terminal([FIRST + end] * 2, "-m", "mi_bot", "envfile", "set", f"{file}#K")
    assert code == 0 and f"took {len(FIRST)} characters\n" in shown, shown
    assert file.read_text() == f"K='{FIRST}'\n" and FIRST not in shown


@posix
def test_the_terminal_is_as_it_was_afterwards():
    """After a refused paste and after Ctrl-D too, or nobody would see what they type in their shell."""
    code = ("import termios; from mi_bot import confirm, hidden\n"
            "was = termios.tcgetattr(0)\n"
            "for n in range(2):\n"
            "    try: hidden.ask('(not shown): ')\n"
            "    except (confirm.PromptCut, EOFError) as e: print(type(e).__name__, termios.tcgetattr(0) == was)\n")  # fmt: skip
    ended, shown = at_a_terminal(["a\nb\n", "\x04"], "-c", code)
    assert ended == 0 and "PromptCut True" in shown and "EOFError True" in shown, shown


@posix
def test_the_prompt_is_seen_where_stderr_goes_to_a_file(tmp_path):
    import fcntl
    import termios

    file = tmp_path / ".env"
    with open(tmp_path / "log", "w") as log:
        code, shown = at_a_terminal(
            [FIRST + "\n"] * 2, "-m", "mi_bot", "envfile", "set", f"{file}#K", stderr=log,
            preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0),
        )  # fmt: skip
    assert code == 0 and "(not shown): " in shown and "Again: " in shown


@posix
def test_a_command_that_takes_a_typed_value_doesnt_run_with_half_of_it(monkeypatch):
    monkeypatch.setattr(hidden, "ask", cut_short)
    typed(monkeypatch)
    with pytest.raises(confirm.PromptCut):
        cli._prompt_command("KEY", "the text")
    ran = config.parse({"commands": {"c": {"path": sys.executable, "args_prefix": ["-c", "0"], "arg_count": 0,
                                           "stdin": {"prompt": "K"}}}})  # fmt: skip
    svc = Service(ran, caller="person", prompt_command=cli._prompt_command)
    result = svc.call_command({"command": "c", "args": []})
    assert result["data"]["error"] == "more_than_one_line" and "Nothing ran" in result["summary"]


def cut_short(prompt):
    raise confirm.PromptCut()


def test_a_connection_url_in_two_lines_is_refused(capsys, tmp_path, monkeypatch):
    if os.name != "posix":
        pytest.skip("fake keychain tools")
    keychain = Keychain(tmp_path, monkeypatch, "darwin")
    monkeypatch.setattr(hidden, "ask", cut_short)
    typed(monkeypatch)
    code, _, err = mi(capsys, "databases", "add", "shop", "--store")
    assert code == 2 and "more than one line" in err and keychain.items() == {}


def test_windows_looks_for_the_rest_of_a_paste(monkeypatch):
    """Its console hands over one key at a time, and `getpass` stops at the first line's end."""
    waiting = list("second\r")
    fake = type(sys)("msvcrt")
    fake.kbhit, fake.getwch = lambda: bool(waiting), lambda: waiting.pop(0)
    monkeypatch.setitem(sys.modules, "msvcrt", fake)
    monkeypatch.setattr(hidden, "termios", None)
    monkeypatch.setattr(hidden.os, "name", "nt")
    monkeypatch.setattr(sys, "__stdin__", sys.stdin)
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "first")
    with pytest.raises(confirm.PromptCut):
        hidden.ask("K: ")
    assert waiting == [] and hidden.ask("K: ") == "first"
    waiting[:] = ["\n"]
    assert hidden.ask("K: ") == "first"


def test_a_space_at_an_end_is_kept_and_said(capsys, tmp_path, monkeypatch):
    file = tmp_path / ".env"
    typed(monkeypatch, f" {VALUE}", f" {VALUE}")
    code, out, err = mi(capsys, "envfile", "set", f"{file}#K")
    assert code == 0 and "begins or ends with a space" in err and VALUE not in out + err
    assert file.read_text() == f"K=' {VALUE}'\n"


@pytest.mark.parametrize("value, said", [(f"{VALUE} ", True), (VALUE, False)])
def test_a_space_typed_into_the_dialog_is_said_too(tmp_path, value, said):
    svc = Service(config.parse({}))
    svc._ask_value = lambda *_: value
    result = tool(svc, "envfile_set", file=str(tmp_path / ".env"), key="K")
    assert result["status"] == "ok" and ("begins or ends with a space" in result["summary"]) is said
    assert VALUE not in json.dumps(result)


@posix
def test_a_line_break_that_a_paste_brought_into_a_dialog_goes(tmp_path, monkeypatch):
    """A field keeps it, unseen, and no request could carry the key then."""
    zenity = FakeCLI(tmp_path, "zenity", default={"code": 0, "stdout": f"{VALUE}\n\n"})
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setenv("PATH", f"{zenity.dir}{os.pathsep}{os.environ['PATH']}")
    assert confirm.os_secret_prompt("x") == VALUE


LONG = "sk-proj-" + "aB3" * 52  # 164 characters, as OpenAI's keys of a project have


@posix
@pytest.mark.parametrize("platform, key", [("darwin", LONG), ("linux", LONG), ("darwin", "j" * 3700)])  # fmt: skip
def test_a_long_key_is_stored_whole(capsys, tmp_path, monkeypatch, platform, key):
    """macOS's `security` asks with getpass(3), which drops what comes after 128 characters. So mi asks."""
    keychain = Keychain(tmp_path, monkeypatch, platform)
    monkeypatch.setenv("FAKE_KEYCHAIN_TYPED", key)
    monkeypatch.setattr(cli.sys, "stdin", type("Terminal", (), {"isatty": lambda self: True})())
    argv = ["secrets", "add", "tok", "--keychain", "keychain://mi/tok", "--store"]
    code, out, err = mi(capsys, *argv)
    assert code == 0 and f"stored {len(key)} characters" in out, err
    assert keychain.items() == {"mi/tok": key} and key not in str(keychain.calls()) + out + err
    assert ("takes one line" in err) is (
        platform == "linux"
    )  # said before secret-tool asks: mi can't see what it drops
    monkeypatch.setenv("FAKE_KEYCHAIN_TYPED", key[::-1])
    code, out, err = mi(capsys, "secrets", "rotate", "tok")
    assert code == 0 and keychain.items() == {"mi/tok": key[::-1]}, err


@posix
@pytest.mark.parametrize(
    "typed_, says",
    [("", "no value was typed"), ("pass wörd", "plain letters"), ("j" * 3701, "over 3700")],
)
def test_what_macos_cant_keep_is_refused_and_changes_nothing(capsys, tmp_path, monkeypatch, typed_, says):  # fmt: skip
    keychain = Keychain(tmp_path, monkeypatch, "darwin")
    monkeypatch.setenv("FAKE_KEYCHAIN_TYPED", typed_)
    monkeypatch.setattr(cli.sys, "stdin", type("Terminal", (), {"isatty": lambda self: True})())
    code, out, err = mi(
        capsys, "secrets", "add", "tok", "--keychain", "keychain://mi/tok", "--store"
    )
    assert code == 1 and says in err and keychain.items() == {} and "wörd" not in out + err
    assert not get_paths().config_file.exists()


@posix
@pytest.mark.parametrize("platform, length, said", [("darwin", 128, True), ("darwin", 127, False), ("linux", 128, False)])  # fmt: skip
def test_a_key_that_an_older_mi_may_have_cut_is_said(capsys, tmp_path, monkeypatch, platform, length, said):  # fmt: skip
    keychain = Keychain(tmp_path, monkeypatch, platform)
    keychain.db.write_text(json.dumps({"mi/tok": "k" * length}))
    write('[secrets.tok]\nref = "keychain://mi/tok"\nallow_urls = ["https://api.example.com/"]\n')
    code, out, err = mi(capsys, "secrets", "test", "tok")
    assert code == 0 and f"fetched {length} characters" in out, err
    assert ("secrets rotate tok" in out) is said


HOW_LONG = (
    "from mi_bot import hidden; v = hidden.ask('Key (not shown): '); print(len(v), ascii(v[-9:]))"
)


@posix
@pytest.mark.parametrize("size", [1023, 1024, 6000])
def test_a_line_longer_than_a_terminal_keeps_is_taken_whole(size):
    """macOS drops what comes after 1,023 characters, the Enter too, and Linux after 4,095."""
    code, shown = at_a_terminal(["k" * (size - 3) + "END\n"], "-c", HOW_LONG, timeout=30)
    assert code == 0 and f"{size} 'kkkkkkEND'" in shown, shown[-300:]
    assert shown.count("k") == 6  # only what the test printed


@posix
@pytest.mark.parametrize("keys, got", [
    ("abx\x7fc\n", "3 'abc'"),  # Backspace
    ("ab\u00e9\x7fc\n", "3 'abc'"),  # over one that is two bytes
    ("\x7f\x7fabc\n", "3 'abc'"),
    ("wrong\x15abc\n", "3 'abc'"),  # Ctrl-U
    ("ab\x04c\n", "3 'abc'"),  # Ctrl-D in the middle
    ("one wrong \x17abc\n", "7 'one abc'"),  # Ctrl-W
    ("wrong\x17\x17abc\n", "3 'abc'"),
    ("p\u00e4ss\r", "4 'p\\xe4ss'"),
])  # fmt: skip
def test_the_keys_that_change_a_line_still_do(keys, got):
    code, shown = at_a_terminal([keys], "-c", HOW_LONG, timeout=30)
    assert code == 0 and got in shown, shown


# ------------------------------------------------------------------ 6 and 7: mi with


PRINT = "import json, os; print(json.dumps(dict(os.environ)))"


def lent(tmp_path, url, name="openai", more=""):
    file = keys_file(tmp_path, f"K={VALUE}\n")
    write(
        f'[secrets.{name}]\nref = "dotenv://{file.as_posix()}#K"\nscripts = true\nallow_urls = ["{url}"]\n{more}'
    )


@posix
@pytest.mark.parametrize("name, url, sets", [
    ("openai", "https://openrouter.ai/api/v1/", {"OPENAI_API_KEY": "", "OPENAI_BASE_URL": "/openrouter.ai/api/v1"}),
    ("openai", "POST https://llm.corp.example/v2/chat/completions", {"OPENAI_BASE_URL": "/llm.corp.example/v2"}),
    ("openai_key", "https://llm.corp.example/", {"OPENAI_API_KEY": "", "OPENAI_BASE_URL": "/llm.corp.example/v1"}),
    ("anthropic", "https://llm.corp.example/claude/v1/", {"ANTHROPIC_API_KEY": "", "ANTHROPIC_BASE_URL": "/llm.corp.example/claude"}),
    ("stripe", "https://api.stripe.com/", {"STRIPE_API_KEY": "", "STRIPE_BASE_URL": "/api.stripe.com"}),
])  # fmt: skip
def test_mi_with_says_where_the_key_is_and_an_env_line_that_works(capfd, tmp_path, monkeypatch, name, url, sets):  # fmt: skip
    for var in sets:
        monkeypatch.delenv(var, raising=False)
    lent(tmp_path, url, name)
    command = ["--", sys.executable, "-c", PRINT]
    assert cli.main(["with", name, *command]) == 0
    out, err = capfd.readouterr()
    assert not {*sets} & {*json.loads(out)}
    for var in (f"MI_{name.upper()}_KEY", f"MI_{name.upper()}_URL"):
        assert var in err and var in json.loads(out)
    line = next(x for x in err.splitlines() if x.startswith("  --env"))
    assert cli.main(["with", name, *shlex.split(line), *command]) == 0
    out, err = capfd.readouterr()
    got = json.loads(out)
    for var, end in sets.items():
        assert got[var].endswith(end) and (end or got[var] == got[f"MI_{name.upper()}_KEY"])
    assert err == ""  # it was told


def test_mi_with_says_nothing_where_the_sdk_finds_it(capfd, tmp_path):
    lent(tmp_path, "https://api.openai.com/v1/")
    assert cli.main(["with", "openai", "--", sys.executable, "-c", PRINT]) == 0
    assert capfd.readouterr().err == ""


@posix
def test_with_two_keys_the_line_names_each(capfd, tmp_path):
    lent(tmp_path, "https://api.openai.com/v1/", more=f'[secrets.acme]\nref = "dotenv://{(tmp_path / "keys.env").as_posix()}#K"\n'
         'scripts = true\nallow_urls = ["https://acme.example/"]\n')  # fmt: skip
    command = ["--", sys.executable, "-c", PRINT]
    assert cli.main(["with", "openai", "acme", *command]) == 0
    err = capfd.readouterr().err
    assert "openai goes" not in err
    (line,) = [x for x in err.splitlines() if x.startswith("  --env")]
    assert cli.main(["with", "openai", "acme", *shlex.split(line), *command]) == 0
    out, err = capfd.readouterr()
    got = json.loads(out)
    assert got["ACME_API_KEY"] == got["MI_ACME_KEY"] != got["OPENAI_API_KEY"] and err == ""


@pytest.mark.parametrize("terminal", [True, False])
def test_a_typo_is_answered_for_who_made_it(capsys, tmp_path, monkeypatch, terminal):
    """A person has no tool named list_secrets, and an agent's shell is no terminal."""
    lent(tmp_path, "https://api.openai.com/v1/")
    monkeypatch.setattr(sys.stderr, "isatty", lambda: terminal)
    monkeypatch.setattr(withcli.shutil, "which", lambda name: sys.executable)
    assert cli.main(["with", "openia", "--", "python"]) == 2
    err = capsys.readouterr().err
    assert ("secrets list` shows them" in err) is terminal
    assert ("list_secrets" in err and "request_secret" in err) is not terminal


# ---------------------------------------------------------------------------- 9: small ones


def test_an_empty_list_says_what_to_do(capsys):
    code, out, _ = mi(capsys, "secrets", "list")
    assert code == 0 and "no key is configured" in out and "secrets add NAME" in out


def test_a_scan_of_nothing_doesnt_pass_for_a_clean_one(capsys, tmp_path, monkeypatch):
    for name in ("HOME", "USERPROFILE", "APPDATA", "XDG_CONFIG_HOME", "CODEX_HOME"):
        monkeypatch.setenv(name, str(tmp_path / "nobody"))
    out = mi(capsys, "scan")[1]
    assert "nothing was checked" in out and "scan --list" in out and "scan PATH" in out
    (tmp_path / "empty").mkdir()
    assert "nothing was checked" in mi(capsys, "scan", str(tmp_path / "empty"))[1]
    keys_file(tmp_path / "empty", "nothing here\n")
    out = mi(capsys, "scan", str(tmp_path / "empty"))[1]
    assert "No key found" in out and "nothing was checked" not in out


def test_an_address_that_isnt_allowed_says_who_can_allow_it(web):
    svc = service(tok={"allow_urls": [f"{web.base}/a/"]})
    result = tool(svc, "call_api", method="GET", url=f"{web.base}/b", secret="tok")
    assert result["data"]["error"] == "url_not_allowed"
    assert "Only the user can allow another address" in result["summary"]
    assert "allow_urls" in result["summary"]


@posix
@pytest.mark.parametrize("given, needs", [
    (["--dotenv", "{home}/my keys.env#K"], "dotenv://{home}/my keys.env#K"), (["--dotenv", "{home}/.env"], "dotenv://{home}/.env#KEY"),
    (["--dotenv", "~/.env#K"], "dotenv://{home}/.env#K"),
])  # fmt: skip
def test_a_place_without_its_scheme_is_given_back_with_it(capsys, tmp_path, monkeypatch, given, needs):  # fmt: skip
    monkeypatch.setenv("HOME", str(tmp_path))
    for name in (".env", "my keys.env"):
        (tmp_path / name).write_text(f"K={VALUE}\nKEY={VALUE}\n")
    given = [word.format(home=tmp_path) for word in given]
    code, _, err = mi(capsys, "secrets", "add", "tok", *given, "--url", "https://a.test/")
    line = next(x for x in err.splitlines() if x.startswith("  --"))
    assert code == 2 and shlex.split(line) == [given[0], needs.format(home=tmp_path)]
    assert mi(capsys, "secrets", "add", "tok", *shlex.split(line), "--url", "https://a.test/")[0] == 0  # fmt: skip


@pytest.mark.parametrize(
    "flag", ["--op", "--bw", "--kpxc", "--keychain", "--pass", "--dotenv", "after the #"]
)
def test_a_key_given_as_its_own_place_is_not_repeated(capsys, tmp_path, flag):
    place = VALUE
    if flag == "after the #":  # PATH#KEY reads as "your key goes here"
        flag, place = "--dotenv", f"{keys_file(tmp_path, 'OTHER=1')}#sk_live_made_up_0001"
    code, out, err = mi(capsys, "secrets", "add", "tok", flag, place, "--url", "https://a.test/")
    assert "sk_live" not in out + err
    assert code == 2 and VALUE not in out + err and f"{flag[2:]}://" in err
    assert not get_paths().config_file.exists()
