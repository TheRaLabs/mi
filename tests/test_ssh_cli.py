"""Setting up a command for a server, and one with sudo, from the terminal (docs/sdlc/ssh/spec.md S7, S8)."""

import json
import os
import re
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

from fakes.keychain import TOOLS, Keychain
from fakes.servers import HOST_KEY, Keys, call, service
from fakes.sshd import MISSING, Sshd, keygen, public
from mi_bot import cli, config, keyring, presets, sshcli
from mi_bot.config import parse
from mi_bot.paths import get_paths
from mi_bot.tools import ssh
from mi_bot.tools.base import ToolError

real = pytest.mark.skipif(bool(MISSING), reason=MISSING or "-")
posix = pytest.mark.skipif(
    os.name != "posix", reason="mi runs commands over SSH from Linux and macOS"
)
SECRETS = '# mine\n[secrets.nas_key]\nref = "keychain://mi/nas_key"\n'


class Terminal:
    """Who is at the keyboard, and what they answer."""

    def __init__(self, answer="y", tty=True, before=lambda: None):
        self.answer, self.tty, self.before = answer, tty, before

    def isatty(self):
        return self.tty

    def readline(self):
        self.before()
        return self.answer + "\n"


@pytest.fixture
def mi(capsys, monkeypatch):
    def run(*argv, **terminal):
        monkeypatch.setattr(cli.sys, "stdin", Terminal(**terminal))
        code = cli.main([str(a) for a in argv])
        out = capsys.readouterr()
        return code, out.out, out.err

    return run


def cfg_file() -> Path:
    file = get_paths().config_file
    file.parent.mkdir(parents=True, exist_ok=True)
    return file


@pytest.fixture(scope="module")
def key(tmp_path_factory):
    if os.name != "posix" or shutil.which("ssh-keygen") is None:
        pytest.skip("needs ssh-keygen")
    return keygen(tmp_path_factory.mktemp("key") / "k")


@pytest.fixture(scope="module")
def server(key, tmp_path_factory):
    folder = tmp_path_factory.mktemp("sshd")
    hosts = tuple(keygen(folder / kind, "-t", kind) for kind in ("rsa", "ecdsa", "ed25519"))
    sshd = Sshd(folder / "server", key, host_keys=hosts)
    yield sshd
    sshd.close()


def target(server) -> str:
    return f"{server.user}@127.0.0.1:{server.port}"


# ------------------------------------------------------------------- S7, add-ssh


@real
def test_adding_a_server_shows_its_key_asks_and_works(mi, server, key):
    cfg_file().write_text(SECRETS)
    code, out, said = mi("commands", "add-ssh", "nas", target(server), "--key", "nas_key", "--allow-line",
                         "echo [a-z]+", "--reads", "--description", "the NAS")  # fmt: skip
    assert code == 0, said
    host = server.host_keys[2]  # ed25519, the best of the three
    mark = subprocess.run(
        ["ssh-keygen", "-lf", f"{host}.pub"], capture_output=True, text=True
    ).stdout.split()[1]
    assert mark in said and "ssh-ed25519" in said and "ssh_host_ed25519_key.pub" in said
    assert f"ssh-keygen -l -F '[127.0.0.1]:{server.port}'" in said  # as ssh names it there
    assert said.index(mark) < said.index("[y/N]")
    text = cfg_file().read_text()
    assert text.startswith(SECRETS)
    spec = config.load().commands["nas"]
    assert (
        spec.ssh.host_key == public(host)
        and spec.ssh.port == server.port
        and spec.ssh.key == "nas_key"
    )
    assert spec.allow_lines == ("echo [a-z]+", *sshcli.READS) and spec.description == "the NAS"
    assert "commands run nas uptime" in out
    svc = service(tomllib.loads(text), Keys(nas_key=key.read_text()))
    result = call(svc, "echo", "hello")
    assert result["data"]["stdout"] == "hello\n", result
    assert call(svc, "uptime")["status"] == "ok"
    assert call(svc, "rm", "x")["data"]["error"] == "line_not_allowed"


@real
@pytest.mark.parametrize("terminal, code", [
    ({"answer": "n"}, 1), ({"answer": ""}, 1), ({"answer": "yes please"}, 1), ({"tty": False}, 2),
])  # fmt: skip
def test_anything_but_a_yes_at_a_terminal_adds_nothing(mi, server, terminal, code):
    cfg_file().write_text(SECRETS)
    got, _, said = mi("commands", "add-ssh", "nas", target(server), "--key", "nas_key", **terminal)
    assert got == code and "SHA256:" in said and cfg_file().read_text() == SECRETS
    assert ("only a person at a terminal" in said) is (code == 2)


@posix
@pytest.mark.parametrize("args, why", [
    (["nas", "nas.lan", "--key", "nas_key"], "USER@HOST"), (["nas", "a@b@c@nas", "--key", "nas_key"], "USER@HOST"),
    (["nas", "agent@nas.lan:x", "--key", "nas_key"], "USER@HOST"), (["nas", "agent@nas.lan"], "--key SECRET"),
    (["nas", "agent@nas.lan", "--key", "nope"], "unknown secret 'nope'"),
    (["Nas", "agent@nas.lan", "--key", "nas_key"], "lowercase"),
    (["nas", "agent@-oProxyCommand=x", "--key", "nas_key"], "not a host"),
    (["nas", "-l@nas.lan", "--key", "nas_key"], ""), (["nas", "agent@nas.lan:0", "--key", "nas_key"], "port"),
    (["nas", "agent@nas.lan", "--key", "nas_key", "--allow-line", "("], "bad regex"),
    (["nas", "agent@nas.lan", "--key", "nas_key", "--ask-other"], "ask_other"),
])  # fmt: skip
def test_what_the_config_would_refuse_is_said_before_the_server_is_asked(
    mi, monkeypatch, args, why
):
    monkeypatch.setattr(sshcli, "_shown_key", lambda *a: pytest.fail("the server was asked"))
    cfg_file().write_text(SECRETS)
    try:
        code, _, said = mi("commands", "add-ssh", *args)
    except SystemExit as exc:  # argparse's own
        code, said = exc.code, ""
    assert code == 2 and why in said and cfg_file().read_text() == SECRETS


@posix
def test_no_server_there(mi):
    cfg_file().write_text(SECRETS)
    code, _, said = mi("commands", "add-ssh", "nas", "agent@127.0.0.1:1", "--key", "nas_key")
    assert code == 1 and "no host key from 127.0.0.1" in said and cfg_file().read_text() == SECRETS


def shows(monkeypatch, text):
    """A server that ssh-keyscan says this of."""
    monkeypatch.setattr(ssh, "supported", lambda: "")
    monkeypatch.setattr(ssh, "program", lambda name: f"/usr/bin/{name}")
    done = subprocess.CompletedProcess([], 0, stdout=text, stderr="")
    monkeypatch.setattr(sshcli.subprocess, "run", lambda *a, **k: done)


@real
@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_a_windows_server_is_refused(mi, key, tmp_path, monkeypatch, stream):
    """Its shell doesn't read quotes as a Unix one does, so an agent's words could be more than words. A real
    server says it here, and a real ssh-keyscan reads it: up to OpenSSH 9 it says so on stderr, and since then
    on stdout, so each is tried whatever this machine has."""
    folder = tmp_path / "bin"
    folder.mkdir()
    (folder / "ssh-keyscan").write_text(
        f"""#!/bin/sh
{ssh.program("ssh-keyscan")} "$@" > {tmp_path}/said 2>&1
grep '^#' {tmp_path}/said {">&2" if stream == "stderr" else ""}
grep -v '^#' {tmp_path}/said
"""
    )
    (folder / "ssh-keyscan").chmod(0o755)
    server = Sshd(tmp_path / "server", key, options=("VersionAddendum for_Windows_9.5",))
    try:
        cfg_file().write_text(SECRETS)
        monkeypatch.setattr(ssh, "FOLDERS", (str(folder),))
        code, _, said = mi("commands", "add-ssh", "nas", target(server), "--key", "nas_key")
    finally:
        server.close()
    assert "for_Windows" in (tmp_path / "said").read_text()
    assert code == 1 and "Windows" in said and cfg_file().read_text() == SECRETS


def test_what_a_server_calls_its_key_has_to_be_one(mi, monkeypatch):
    cfg_file().write_text(SECRETS)
    kind = HOST_KEY.split()[1]
    shows(
        monkeypatch,
        f"nas.lan ssh-ed25519 AAAA\x1b[2J\nnas.lan ssh-rsa {kind}\nnas.lan\nnas.lan ssh-dss AAAA\n",
    )
    code, _, said = mi("commands", "add-ssh", "nas", "agent@nas.lan", "--key", "nas_key")
    assert code == 1 and "\x1b" not in said and cfg_file().read_text() == SECRETS


ENTRY = """
[commands.nas]
allow_lines = ["uptime"]   # keep
[commands.nas.ssh]
host = "nas.lan"
user = "agent"
host_key = "{key}"  # and this
key = "nas_key"

[commands.other.ssh]
host = "other.lan"
user = "agent"
host_key = "{key}"
key = "nas_key"
"""
NEW_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"


def test_a_new_host_key_replaces_the_old_one_and_nothing_else(mi, monkeypatch):
    before = SECRETS + ENTRY.replace("{key}", HOST_KEY)
    cfg_file().write_text(before)
    shows(monkeypatch, f"nas.lan {NEW_KEY}\n")
    code, out, said = mi("commands", "add-ssh", "nas", "agent@nas.lan")
    assert code == 0 and "pinned the new host key" in out
    for host_key in (HOST_KEY, NEW_KEY):  # the old one is shown too
        assert ssh.fingerprint(config.host_key_blob(host_key)) in said
    assert cfg_file().read_text() == before.replace(HOST_KEY, NEW_KEY, 1)  # not the other server's
    code, out, _ = mi("commands", "add-ssh", "nas", "agent@nas.lan")
    assert code == 0 and "nothing changed" in out


def test_a_config_that_changed_while_the_question_was_open_is_left_alone(mi, monkeypatch):
    before = SECRETS + ENTRY.replace("{key}", HOST_KEY)
    changed = before.replace('user = "agent"', 'user = "root"', 1)
    cfg_file().write_text(before)
    shows(monkeypatch, f"nas.lan {NEW_KEY}\n")
    code, _, said = mi("commands", "add-ssh", "nas", "agent@nas.lan", before=lambda: cfg_file().write_text(changed))  # fmt: skip
    assert code == 1 and "changed meanwhile" in said and cfg_file().read_text() == changed


@pytest.mark.parametrize("args", [
    ["nas", "agent@nas.lan", "--key", "nas_key"], ["nas", "root@nas.lan"], ["nas", "agent@nas.lan:23"],
    ["nas", "agent@nas.lan", "--reads"],
])  # fmt: skip
def test_a_name_that_is_taken_is_not_written_over(mi, monkeypatch, args):
    before = SECRETS + ENTRY.replace("{key}", HOST_KEY)
    cfg_file().write_text(before)
    shows(monkeypatch, f"nas.lan {NEW_KEY}\n")
    code, _, said = mi("commands", "add-ssh", *args)
    assert code == 2 and "there already" in said and cfg_file().read_text() == before


@pytest.mark.parametrize("line, listed", [
    ("uptime", True), ("df -h", True), ("systemctl status nginx", True), ("systemctl status user@1000.service", True),
    ("journalctl -u nginx.service -n 100 --no-pager", True), ("docker ps -a", True), ("systemctl --failed", True),
    ("systemctl status -Hroot@evil", False), ("systemctl status --root=/x", False), ("systemctl status a b", False),
    ("systemctl restart nginx", False), ("journalctl -u nginx -n 1000 --no-pager", False), ("df -h /", False),
    ("journalctl -u nginx -n 5 --no-pager --vacuum-time=1s", False), ("docker ps -a --no-trunc", False),
    ("systemctl status 'nginx; id'", False), ("uptime\n", False),
])  # fmt: skip
def test_what_reads_lists(line, listed):
    assert any(re.fullmatch(pattern, line) for pattern in sshcli.READS) is listed


# ------------------------------------------------------------------- the key's file


@pytest.fixture(params=sorted(TOOLS))
def keychain(request, tmp_path, monkeypatch, key):
    monkeypatch.setenv("FAKE_KEYCHAIN_STDIN", "1")
    monkeypatch.setattr(keyring, "lock_dir", lambda: tmp_path / "locks")
    return Keychain(tmp_path, monkeypatch, request.param)


@posix
def test_a_key_file_goes_into_the_keychain_and_comes_back_whole(mi, keychain, key):
    code, out, said = mi("secrets", "add", "nas_key", "--from-file", key)
    assert code == 0, said
    kept = keychain.items()["mi/nas_key"]
    assert keyring.storable(kept) == "" and ssh.private_key(kept) == key.read_text()
    assert config.load().secrets["nas_key"].ref == "keychain://mi/nas_key"
    assert "add-ssh NAME USER@HOST --key nas_key" in out and f"Now delete {key}" in out
    lines = [x for x in key.read_text().splitlines()[2:-1] if x]
    said_all = (
        out
        + said
        + keychain.log.read_text()
        + (get_paths().state_dir / "history.jsonl").read_text()
    )
    assert not any(line in said_all + cfg_file().read_text() for line in lines)


@posix
def test_a_key_file_it_cant_keep_is_refused_with_what_to_do(
    mi, keychain, key, tmp_path, monkeypatch
):
    monkeypatch.setenv("PATH", f"{os.environ['PATH']}:/usr/bin")
    files = {
        "over 2048 bits": ("-t", "rsa", "-b", "4096"),
        "passphrase": ("-t", "ed25519", "-N", "made-up"),
    }
    for why, args in files.items():
        file = keygen(tmp_path / why.split()[0], *args)
        code, _, said = mi("secrets", "add", "nas_key", "--from-file", file)
        assert code == 2 and why in said and "ssh-keygen -t ed25519" in said
    code, _, said = mi("secrets", "add", "nas_key", "--from-file", f"{key}.pub")
    assert code == 2 and "without .pub" in said
    pem = keygen(
        tmp_path / "pem", "-t", "ecdsa", "-m", "PEM"
    )  # as a GitHub App's, with no --github-app
    code, _, said = mi("secrets", "add", "nas_key", "--from-file", pem)
    assert code == 2 and "--github-app" in said and f"ssh-keygen -p -N '' -f {pem}" in said
    assert keychain.items() == {} and not cfg_file().exists()
    subprocess.run(
        ["ssh-keygen", "-q", "-p", "-N", "", "-f", str(pem)], check=True, capture_output=True
    )
    assert (
        mi("secrets", "add", "nas_key", "--from-file", pem)[0] == 0
    )  # and what it says to do works


@posix
def test_a_key_file_is_replaced_from_a_file_and_not_typed(mi, keychain, key, tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", f"{os.environ['PATH']}:/usr/bin")
    new = keygen(tmp_path / "new")
    assert mi("secrets", "add", "nas_key", "--from-file", key)[0] == 0
    cfg_file().write_text(cfg_file().read_text() + ENTRY.replace("{key}", HOST_KEY))
    code, _, said = mi("secrets", "rotate", "nas_key")
    assert code == 2 and "--from-file" in said
    assert mi("secrets", "rotate", "nas_key", "--from-file", new)[0] == 0
    assert ssh.private_key(keychain.items()["mi/nas_key"]) == new.read_text()


def test_a_key_a_server_needs_isnt_removed(mi):
    cfg_file().write_text(SECRETS + ENTRY.replace("{key}", HOST_KEY))
    code, _, said = mi("secrets", "remove", "nas_key")
    assert code == 1 and "used by the commands nas, other" in said


# ---------------------------------------------------------------- S8, list and doctor


def test_list_show_and_remove(mi):
    text = SECRETS + ENTRY.replace("{key}", HOST_KEY)
    cfg_file().write_text(text)
    out = mi("commands", "list")[1]
    assert re.search(r"^nas +ssh agent@nas\.lan  \(signs in with nas_key\)$", out, re.M)
    assert "nas gets: to sign in to agent@nas.lan, nas_key" in mi("config", "show")[1]
    assert mi("commands", "remove", "nas")[0] == 0
    left = tomllib.loads(cfg_file().read_text())
    assert list(left["commands"]) == ["other"] and cfg_file().read_text().startswith(SECRETS)


def test_doctor_looks_for_ssh_and_asks_no_server(mi, tmp_path, monkeypatch):
    cfg_file().write_text(SECRETS + ENTRY.replace("{key}", HOST_KEY))
    monkeypatch.setattr(ssh, "supported", lambda: "")
    monkeypatch.setattr(cli, "_store_problem", lambda store: "")  # a Linux may have no keychain
    asked = []
    monkeypatch.setattr(ssh, "program", lambda name: asked.append(name) or f"/usr/bin/{name}")
    code, out, _ = mi("doctor")
    assert "server       nas: agent@nas.lan, with nas_key\n" in out and code == 0
    assert asked == ["ssh", "ssh-agent", "ssh-add"] * 2  # looked for, for each of the two

    def missing(name):
        raise ToolError("command_missing", f"{name} isn't here")

    monkeypatch.setattr(ssh, "program", missing)
    code, out, _ = mi("doctor")
    assert (
        code == 1
        and "wrong        [commands.nas] runs on agent@nas.lan, and ssh isn't here\n" in out
    )


# -------------------------------------------------------------------------- sudo


@pytest.fixture
def sudo(tmp_path, monkeypatch):
    """A sudo, and a program that belongs to root, as far as mi can tell."""
    if os.name != "posix":
        pytest.skip("sudo is for Unix")
    (tmp_path / "sudo").write_text("#!/bin/sh\n")
    (tmp_path / "sudo").chmod(0o755)
    monkeypatch.setattr(presets, "SUDO", str(tmp_path))
    return "/bin/ls"


def test_sudo_runs_one_program_with_the_lines_that_are_allowed(mi, sudo, tmp_path):
    code, out, said = mi("commands", "add", "sudo", "--program", sudo, "--allow", "install (nginx|curl)", "--allow", "update")  # fmt: skip
    assert code == 0, said
    spec = config.load().commands["sudo_ls"]
    assert spec.path == str(tmp_path / "sudo") and spec.args_prefix == (
        "-k",
        "-S",
        "-p",
        "",
        "--",
        sudo,
    )
    assert (
        spec.allow_lines == ("install (nginx|curl)", "update")
        and spec.stdin_prompt == "SUDO_PASSWORD"
    )
    assert spec.confirm and not spec.real_home and spec.env == {} and "type your password" in out


@pytest.mark.parametrize("args, why", [
    (["--program", "ls", "--allow", "x"], "absolute path"), (["--program", "/nowhere/x", "--allow", "x"], "absolute path"),
    (["--program", "/bin/ls"], "--allow PATTERN"), (["--program", "/bin/ls", "--allow", "("], "bad regex"),
])  # fmt: skip
def test_what_sudo_refuses(mi, sudo, args, why):
    code, _, said = mi("commands", "add", "sudo", *args)
    assert code == 2 and why in said and not cfg_file().exists()


def test_sudo_refuses_a_program_that_an_agent_could_replace(mi, sudo, tmp_path):
    """Root would then run whatever it put there. tests/test_ssh_docker.py has folders of root's in one of
    the user's, which only root can make."""
    if os.geteuid() == 0:
        pytest.skip("root may write everywhere")
    mine, still_mine = tmp_path / "tool", tmp_path / "read-only"
    for file, mode in ((mine, 0o755), (still_mine, 0o555)):  # its owner can make it writable again
        file.write_text("#!/bin/sh\n")
        file.chmod(mode)
    link, to_folder, twice = tmp_path / "link", tmp_path / "folder", tmp_path / "twice"
    link.symlink_to("/bin/ls")
    to_folder.symlink_to("/bin")  # the program and its folder are root's, and the way to them isn't
    twice.symlink_to("folder/../bin/ls")
    for program in (mine, still_mine, link, to_folder / "ls", twice):
        code, _, said = mi("commands", "add", "sudo", "--program", program, "--allow", "x")
        assert code == 2 and "belongs to root" in said, program
        assert not cfg_file().exists()


@posix
def test_the_password_dialog_shows_the_exact_command_and_it_is_kept_nowhere(tmp_path, monkeypatch):
    """With a sudo of the test's, which says what it got. tests/test_ssh_docker.py has the real one."""
    fake = tmp_path / "sudo"
    fake.write_text('#!/bin/sh\nprintf "[%s]" "$@"\ncat\n')
    fake.chmod(0o755)
    monkeypatch.setattr(presets, "SUDO", str(tmp_path))
    name, block = presets.sudo_block("/bin/ls", ["install (nginx|curl)"])
    asked = []

    def types(label, text, brief=""):
        asked.append((label, text))
        return "made-up-login-1"

    svc = service(parse_raw(block), prompt_command=types)
    result = call(svc, "install", "nginx", command=name)
    assert result["status"] == "ok"
    assert result["data"]["stdout"] == "[-k][-S][-p][][--][/bin/ls][install][nginx][REDACTED]"
    ((label, text),) = asked
    assert label == "SUDO_PASSWORD" and "'/bin/ls'" in text and "'nginx'" in text
    assert call(svc, "install", "evil", command=name)["data"]["error"] == "line_not_allowed"
    assert len(asked) == 1
    state = "".join(p.read_text() for p in get_paths().state_dir.rglob("*") if p.is_file())
    assert "made-up-login-1" not in state + json.dumps(result) and "SUDO_PASSWORD" in state


def parse_raw(block: str) -> dict:
    data = tomllib.loads(block)
    parse(data)
    return data


@posix
def test_a_program_that_mi_may_not_stop_is_said_to_go_on(monkeypatch):
    """sudo's runs as root. It isn't an error of mi's, and it isn't said to be stopped."""
    from mi_bot.tools import run_command

    stop = run_command._stop
    monkeypatch.setattr(run_command, "_stop", lambda proc: stop(proc) and False)
    data = {
        "commands": {
            "c": {"path": "/bin/sleep", "arg_count": 1, "confirm": False, "timeout_seconds": 1}
        }
    }
    result = call(service(data), "5", command="c")
    assert result["data"]["error"] == "timed_out" and result["data"]["still_running"] is True
    assert "couldn't stop it" in result["summary"] and "was stopped" not in result["summary"]
