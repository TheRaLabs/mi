"""A command on a server (docs/sdlc/ssh/spec.md), through `call_command`. Most of it runs against a real
sshd that the test starts as this user (tests/fakes/sshd.py), which takes keys and no password.
tests/test_ssh_docker.py has the passwords, the other shells and the older versions."""

import base64
import contextlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import unicodedata
from pathlib import Path

import pytest
from test_changes import User
from test_lines import SAY, WORDS

from fakes import HERE
from fakes.servers import (
    HOST_KEY,
    Keys,
    below,
    call,
    processes,
    recorded,
    service,
    table,
)
from fakes.sshd import MISSING, Sshd, keygen, public
from mi_bot import confirm as dialogs
from mi_bot import paths
from mi_bot.config import ConfigError, parse
from mi_bot.log import EventLog
from mi_bot.mcp.protocol import Dispatcher, Session
from mi_bot.paths import get_paths
from mi_bot.tools import run_command, ssh
from mi_bot.tools.lines import line_of

real = pytest.mark.skipif(bool(MISSING), reason=MISSING or "-")
posix = pytest.mark.skipif(
    os.name != "posix", reason="mi runs commands over SSH from Linux and macOS"
)
ANY = {"allow_lines": ["(?s).*"]}  # every line, unasked


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    """A key of each kind, made once: name -> its file."""
    if os.name != "posix" or shutil.which("ssh-keygen") is None:
        pytest.skip("needs ssh-keygen")
    folder = tmp_path_factory.mktemp("keys")
    kinds = {
        "ed25519": ("-t", "ed25519"), "ecdsa256": ("-t", "ecdsa", "-b", "256"),
        "ecdsa384": ("-t", "ecdsa", "-b", "384"), "ecdsa521": ("-t", "ecdsa", "-b", "521"),
        "rsa2048": ("-t", "rsa", "-b", "2048"), "rsa4096": ("-t", "rsa", "-b", "4096"),
        "rsa_pem": ("-t", "rsa", "-b", "2048", "-m", "PEM"), "ecdsa_pem": ("-t", "ecdsa", "-m", "PEM"),
        "rsa_pkcs8": ("-t", "rsa", "-b", "2048", "-m", "PKCS8"),
    }  # fmt: skip
    return {name: keygen(folder / name, *args) for name, args in kinds.items()}


@pytest.fixture(scope="module")
def server(keys, tmp_path_factory):
    folder = tmp_path_factory.mktemp("sshd")
    hosts = tuple(keygen(folder / kind, "-t", kind) for kind in ("ed25519", "ecdsa", "rsa"))
    sshd = Sshd(folder / "server", *keys.values(), host_keys=hosts)
    yield sshd
    sshd.close()


@pytest.fixture
def folders(monkeypatch):
    """Each run's folder, so that a test can look for what it left."""
    made, make = [], paths.new_runtime_dir

    def new():
        made.append(make())
        return made[-1]

    monkeypatch.setattr(run_command, "new_runtime_dir", new)
    return made


def nas(server, key: Path, *, confirm=None, ssh=None, value=None, **rules):
    """The service of an agent that may run anything on the test's server."""
    return service(table({**server.ssh(), **(ssh or {})}, **(rules or ANY)),
                   Keys(nas_key=value or key.read_text()), confirm=confirm or User())  # fmt: skip


def wait_for(path: Path) -> None:
    """Until a file is there: as long as a busy machine may need."""
    until = time.monotonic() + 60
    while not path.exists():
        assert time.monotonic() < until, f"no {path.name}"
        time.sleep(0.01)


def waits(began: Path, go: Path) -> str:
    """A program for the server's shell: it says that it began, and ends once `go` is there. Or in a minute, so
    that a test that fails leaves nothing for long."""
    return (
        f"touch {began}; i=0; while [ ! -e {go} ] && [ $i -lt 600 ]; do sleep 0.1; i=$((i+1)); done"
    )


def made_up_key() -> str:
    """The form of a private key, for the faked programs."""
    text = base64.b64encode(b"openssh-key-v1\0\0\0\0\x04none" + b"made-up" * 9).decode()
    return f"-----BEGIN OPENSSH PRIVATE KEY-----{text}-----END OPENSSH PRIVATE KEY-----"


def there(folders) -> list[str]:
    """What there is of these runs now: folders, and processes that name one."""
    names = [str(f) for f in folders]
    found = [args for _, args in processes().values() if any(n in args for n in names)]
    return found + [n for n in names if os.path.exists(n)]


def left(folders) -> list[str]:
    """What stays of them: a process that was stopped may take a moment to go."""
    until = time.monotonic() + 30
    while (found := there(folders)) and time.monotonic() < until:
        time.sleep(0.05)
    return found


# ------------------------------------------------------------- S2, what the server is sent


@real
def test_what_an_agent_writes_never_becomes_syntax_there(server, keys):
    svc = nas(server, keys["ed25519"])
    for start in range(0, len(WORDS), 20):  # an agent gives 32 at most
        words = WORDS[start : start + 20]
        result = call(svc, sys.executable, "-c", SAY, *words)
        assert result["status"] == "ok", result
        assert json.loads(result["data"]["stdout"]) == words
    assert list(server.home.iterdir()) == []  # nothing was made by a redirect


@pytest.mark.parametrize("words, why", [
    ([], "the program"), ([""], "the program"), (["", "ls"], "the program"), (["-oProxyCommand=x"], "no - at"),
    (["-l", "root"], "no - at"), (["PATH=/tmp", "ls"], "no ="), (["ls", "a\nb"], "argument 2"),
    (["ls", "a\tb"], "argument 2"), (["ls\r"], "argument 1"), (["ls", "\x1b[2J"], "argument 2"),
    (["ls", "\x7f"], "argument 2"), (["ls", "\x9b"], "argument 2"),
])  # fmt: skip
def test_a_line_that_is_more_than_words_is_refused(monkeypatch, words, why):
    monkeypatch.setattr(ssh, "supported", lambda: "")
    user, store = User(), Keys(nas_key="x")
    result = call(service(table(**ANY), store, confirm=user), *words)
    assert result["data"]["error"] == "arg_not_allowed" and why in result["summary"]
    assert user.shown == [] and store.fetched == [] and recorded() == []


@pytest.mark.parametrize("field, value", [
    ("host", "-oProxyCommand=touch /tmp/x"), ("host", "root@nas"), ("host", "nas lan"), ("host", ""),
    ("host", "ssh://nas"), ("host", "nas;id"), ("host", "nas%h"), ("host", "${HOME}"), ("host", "nas,other"),
    ("host", "nas\n"), ("user", "-oProxyCommand=x"), ("user", ""), ("user", "a b"), ("user", "%u"),
    ("user", "${HOME}"), ("user", "a;b"), ("user", "a\n"), ("user", "a`id`"), ("port", 0), ("port", 65536),
    ("port", "22"), ("host_key", "ssh-ed25519"), ("host_key", "ssh-ed25519 AAAA"), ("host_key", ""),
    ("host_key", "ssh-rsa " + HOST_KEY.split()[1]), ("host_key", "ssh-dss AAAAB3NzaC1kc3M="),
    ("host_key", HOST_KEY.replace(" ", "\n")[:20]), ("key", "nobody"), ("key", ""), ("password", "nas_password"),
    ("identity", "~/.ssh/id_rsa"),
])  # fmt: skip
def test_what_ssh_would_read_as_more_is_a_config_error(field, value):
    with pytest.raises(ConfigError, match=r"commands\.nas\.ssh"):
        parse(table({field: value}))


@pytest.mark.parametrize("host", ["nas", "nas.lan", "my_server", "10.0.0.4", "::1", "fe80::1", "2001:db8::10.0.0.1"])  # fmt: skip
def test_hosts_it_takes(host):
    spec = parse(table({"host": host, "host_key": f"{HOST_KEY} root@nas"})).commands["nas"].ssh
    assert spec.host == host and spec.host_key == HOST_KEY  # the comment of a .pub file is dropped


@pytest.mark.parametrize("field, value", [
    ("path", "/bin/ls"), ("env", {"A": "nas_key"}), ("env_file", {"file": "x", "via": "stdin"}),
    ("stdin", "nas_key"), ("args_prefix", ["sudo"]), ("pass_env", ["HOME"]), ("real_home", True),
    ("allow_args", ["a"]), ("deny_args", ["a"]), ("arg_count", 1),
])  # fmt: skip
def test_what_belongs_to_a_program_here_cant_go_with_it(field, value):
    with pytest.raises(ConfigError, match=rf"commands\.nas\.{field}: can't go with ssh"):
        parse(table(**{field: value}))


def test_a_key_that_is_swapped_for_a_token_cant_sign_in():
    data = table()
    data["secrets"]["nas_key"] |= {"allow_urls": ["https://api.github.com/"], "exchange": {
        "type": "github_app", "app_id": "1", "installation_id": "2"}}  # fmt: skip
    with pytest.raises(ConfigError, match="swapped for a token"):
        parse(data)


def test_not_from_windows(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    store = Keys(nas_key="x")
    result = call(service(table(**ANY), store), "ls")
    assert result["data"]["error"] == "not_supported" and "Windows" in result["summary"]
    assert store.fetched == []


# ------------------------------------------------------------------------ S3, the dialog


@pytest.fixture
def anywhere(monkeypatch):
    """No OpenSSH is needed up to the dialog."""
    monkeypatch.setattr(ssh, "supported", lambda: "")
    monkeypatch.setattr(ssh, "program", lambda name: f"/usr/bin/{name}")


def test_the_dialog_shows_the_exact_line_and_where(anywhere):
    user, store = User(False), Keys(nas_key="x")
    svc = service(table({"port": 2222}), store, confirm=user)
    words = ["echo", "a b", "it's", "back\\slash", "$HOME", "plain"]
    result = call(svc, *words)
    assert result["status"] == "needs_user" and store.fetched == [] and recorded() == []
    ((tool, text, brief),) = user.shown
    for shown in (text, brief):
        assert "On nas.lan, as the user agent:" in shown
        assert line_of(words) in shown  # as it is sent, with none of its quotes changed
    assert tool == "run_command" and "port 2222 with nas_key" in text


def test_nothing_in_the_dialog_can_pass_for_something_else(anywhere):
    user = User(False)
    words = ["ls", "\u202egnp.exe", "zero\u200bwidth", "\u3164", "אבג", "דהו", "\\u05d0", "x" * 300]
    call(service(table(), confirm=user), *words)
    ((_, text, brief),) = user.shown
    assert text.isascii() and brief.isascii()
    for part in (
        "\\u202egnp.exe",
        "zero\\u200bwidth",
        "\\u3164",
        "\\u05d0\\u05d1\\u05d2",
        "\\u05d3",
    ):
        assert part in text and part in brief
    # what an agent wrote with a backslash has two in the line, so it isn't taken for a letter mi escaped
    assert "\\\\'u05d0'" in text
    assert "".join(brief.split()).count("x" * 300) == 1  # whole, in lines that fit
    assert all(len(line) <= dialogs.LINE + 4 for line in text.splitlines())
    assert not any(unicodedata.bidirectional(c) in ("R", "AL") for c in text)


def test_a_line_too_long_to_show_whole_is_not_asked_about(anywhere):
    user = User()
    result = call(service(table(), confirm=user), "echo", *["x" * 500] * 4)
    assert result["data"]["error"] == "confirm_too_long" and "allow_lines" in result["summary"]
    assert user.shown == [] and recorded() == []


# ------------------------------------------------------------------------------ S5, keys


@real
@pytest.mark.parametrize("kind", ["ed25519", "ecdsa256", "ecdsa384", "ecdsa521", "rsa2048", "rsa4096",
                                  "rsa_pem", "ecdsa_pem", "rsa_pkcs8"])  # fmt: skip
def test_each_kind_of_key_signs_in_however_a_store_kept_it(server, keys, kind):
    text = keys[kind].read_text()
    for kept in (
        text,
        ssh.one_line(text),
        text.replace("\n", "\r\n"),
        text.replace("\n", "\\n"),
        text.strip(),
    ):
        result = call(nas(server, keys[kind], value=kept), "echo", "in")
        assert result["status"] == "ok" and result["data"]["stdout"] == "in\n"


@posix
def test_a_key_comes_back_byte_for_byte(keys):
    for kind, file in keys.items():
        text = file.read_text()
        assert "\n" not in ssh.one_line(text)
        assert ssh.private_key(ssh.one_line(text)) == text, kind


@real
def test_each_kind_of_host_key_is_checked(server, keys):
    for host in server.host_keys:
        svc = nas(server, keys["ed25519"], ssh={"host_key": public(host)})
        assert call(svc, "echo", "in")["status"] == "ok", host


@posix
@pytest.mark.parametrize("args, why", [
    (("-t", "ed25519", "-N", "made-up"), "passphrase"), (("-t", "rsa", "-m", "PEM", "-N", "made-up"), "passphrase"),
    (("-t", "ecdsa", "-m", "PKCS8", "-N", "made-up"), "passphrase"), (None, "whole private key"),
    ("cut", "whole private key"), ("damaged", "damaged"), ("empty", "damaged"),
])  # fmt: skip
def test_a_key_it_cant_use_is_refused_with_what_to_do(tmp_path, keys, folders, args, why):
    if isinstance(args, tuple):
        subprocess.run(["ssh-keygen", "-q", *args, "-f", str(tmp_path / "k")], check=True)
        text = (tmp_path / "k").read_text()
    else:
        text = {None: Path(f"{keys['ed25519']}.pub").read_text(), "cut": keys["ed25519"].read_text()[:200],
                "damaged": keys["ed25519"].read_text().replace("b3Bl", "b3Bk"),
                "empty": "-----BEGIN OPENSSH PRIVATE KEY-----\n-----END OPENSSH PRIVATE KEY-----"}[args]  # fmt: skip
    result = call(service(table(**ANY), Keys(nas_key=text)), "ls")
    assert result["status"] == "needs_user" and result["data"]["error"] == "key_unusable"
    assert why in result["summary"] and "nas_key" in result["summary"]
    assert "ssh-keygen -t ed25519" in result["summary"] or why != "passphrase"
    assert left(folders) == []


@real
def test_a_key_that_only_ssh_add_finds_wrong(server, keys, folders):
    """It has the form of one, and is of another kind than it says."""
    text = keys["ecdsa_pem"].read_text().replace("EC PRIVATE", "RSA PRIVATE")
    result = call(nas(server, keys["ed25519"], value=text), "ls")
    assert result["data"]["error"] == "key_unusable" and "ssh-add" in result["summary"]
    assert recorded()[0]["outcome"] == "not_started" and left(folders) == []


# --------------------------------------------------------- S4 and S5, where the secret is


# What a program on the same machine finds while a run is going: the arguments of every process, and
# each file in the folders of mi's runs
LOOK = """
import glob, json, os, stat, subprocess
found = {"args": subprocess.run(["ps", "-axww", "-o", "args="], capture_output=True, text=True, errors="replace").stdout}
for folder in glob.glob("/tmp/mi-*"):
    try:
        if os.stat(folder).st_uid == os.getuid():
            for name in os.listdir(folder) if os.path.isdir(folder) else ():
                path = os.path.join(folder, name)
                mode = os.lstat(path).st_mode
                found[path] = open(path, errors="replace").read() if stat.S_ISREG(mode) else ""
                found.setdefault("modes", {})[path] = oct(os.stat(folder).st_mode & 0o777)
    except OSError as exc:  # of a test that runs beside this one, and is done, or lets nobody read it
        found.setdefault("skipped", {})[folder] = repr(exc)
open(%r, "w").write(json.dumps(found))
"""


@real
def test_no_part_of_the_key_is_on_disk_or_in_arguments(server, keys, tmp_path, folders):
    file = tmp_path / "found"
    log = EventLog(get_paths().log_file)
    # it starts Python and lists every process, which took a busy machine longer than the usual 30 seconds
    svc = nas(server, keys["ed25519"], **ANY, timeout_seconds=300)
    svc.log = log
    (tmp_path / "look.py").write_text(LOOK % str(file))
    result = call(svc, sys.executable, str(tmp_path / "look.py"))
    assert result["status"] == "ok", result
    found = json.loads(file.read_text())
    mine = {
        Path(path).name: text for path, text in found.items() if path.startswith(str(folders[0]))
    }
    # it did look in the right place, and nothing there was shut to it
    assert mine.keys() == {"agent", "gate", "known_hosts", "log"}
    assert str(folders[0]) not in found.get("skipped", {})
    assert mine["known_hosts"] == f"mi {public(server.host_keys[0])}\n"
    assert {mode for path, mode in found["modes"].items() if path.startswith(str(folders[0]))} == {
        "0o700"
    }
    assert "ssh-agent -D -a" in found["args"] and "StrictHostKeyChecking=yes" in found["args"]
    state = "".join(p.read_text() for p in get_paths().state_dir.rglob("*") if p.is_file())
    assert "nas_key" in state and '"tool":"call_command"' in state
    lines = [x for x in keys["ed25519"].read_text().splitlines() if "-----" not in x]
    for line in lines[1:]:  # the first is the same in every key
        assert not any(line in text for text in (*mine.values(), found["args"], state))


@real
def test_the_key_is_taken_out_of_what_comes_back(server, keys):
    """All of it, and also only a few of its lines, with no help from what looks like a key."""
    data = table(server.ssh(), **ANY) | {"security": {"scrub_high_entropy": "off"}}
    svc = service(data, Keys(nas_key=ssh.one_line(keys["rsa2048"].read_text())))
    lines = keys["rsa2048"].read_text().splitlines()
    for command in (["cat"], ["head", "-n", "4"], ["tail", "-n", "5"], ["sed", "-n", "7,9p"]):
        text = call(svc, *command, str(keys["rsa2048"]))["data"]["stdout"]
        assert "[REDACTED]" in text and not any(line in text for line in lines if len(line) > 40)


@real
def test_nothing_of_mis_environment_decides_what_runs(server, keys, tmp_path, monkeypatch):
    """Not PATH, and none of the variables that OpenSSH's programs run something for."""
    trap = tmp_path / "bin"
    trap.mkdir()
    for name in ("ssh", "ssh-add", "ssh-agent", "sh", "askpass", "printf"):
        (trap / name).write_text(f"#!/bin/sh\necho {name} >> {tmp_path}/trapped\n")
        (trap / name).chmod(0o755)
    for name, value in {
        "PATH": f"{trap}:{os.environ['PATH']}", "SSH_AUTH_SOCK": str(tmp_path / "other-agent"),
        "SSH_ASKPASS": str(trap / "askpass"), "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": ":0",
        "SSH_SK_PROVIDER": "/x.so", "SSH_SK_HELPER": str(trap / "askpass"), "SSH_AGENT_PID": "1",
        "ENV": str(trap / "sh"), "BASH_ENV": str(trap / "sh"), "SHELL": str(trap / "sh"), "HOME": str(tmp_path),
        "MADE_UP": "from mi",
    }.items():  # fmt: skip
        monkeypatch.setenv(name, value)
    (tmp_path / ".ssh").mkdir()
    (tmp_path / ".ssh" / "config").write_text(f"Host *\n  ProxyCommand {trap / 'ssh'}\n")
    result = call(nas(server, keys["ed25519"]), "env")
    assert result["status"] == "ok" and not (tmp_path / "trapped").exists()
    assert (
        "MADE_UP" not in result["data"]["stdout"]
        and "SSH_AUTH_SOCK" not in result["data"]["stdout"]
    )


@pytest.fixture
def fake(tmp_path, monkeypatch):
    """OpenSSH's programs, faked (fakes/fake_ssh.py). Call it with what `ssh` says and how it ends."""
    if os.name != "posix":
        pytest.skip("mi runs commands over SSH from Linux and macOS")
    folder = tmp_path / "fake-bin"
    folder.mkdir()
    log = tmp_path / "ssh.log"
    script = tmp_path / "fake_ssh.py"
    shutil.copy(HERE / "fake_ssh.py", script)
    for name in ("ssh", "ssh-agent", "ssh-add"):
        (folder / name).write_text(
            f'#!/bin/sh\nexec "{sys.executable}" -I -S "{script}" {name} "$@"\n'
        )
        (folder / name).chmod(0o755)
    monkeypatch.setattr(ssh, "FOLDERS", (str(folder),))

    def says(**kw):
        Path(f"{script}.json").write_text(json.dumps({"log": str(log), **kw}))
        log.write_text("")
        return lambda: [json.loads(line) for line in log.read_text().splitlines()]

    return says


def with_password(value="pw made-up 1", **kw):
    svc = service(
        table({"key": "", "password": "nas_password"}, **ANY), Keys(nas_password=value), **kw
    )
    return svc


@pytest.mark.parametrize("value", ["pw made-up 1", "back\\nslash $HOME `id` \"'%s", "-n", "pä ß 日", " spaces "])  # fmt: skip
def test_a_password_goes_through_a_variable_that_a_script_prints(fake, folders, value):
    runs = fake(prints=f"it was {value}\n")
    result = call(with_password(value), "id")
    (ran,) = runs()
    assert ran["password"] == f"{value}\n" and result["status"] == "ok"
    assert result["data"]["stdout"] == "it was [REDACTED]\n"
    assert ran["folder"] == "0o700" and ran["modes"]["askpass"] == "0o700"
    assert not any(value in text for text in ran["files"].values() if len(value) > 3)
    assert not any(value in arg for arg in ran["args"] if len(value) > 3)
    environment = {
        "PATH",
        "HOME",
        "LC_ALL",
        "SSH_ASKPASS",
        "SSH_ASKPASS_REQUIRE",
        "DISPLAY",
        ssh.PASSWORD,
    }
    assert ran["env"].keys() - {"PWD", "SHLVL", "_", "__CF_USER_TEXT_ENCODING"} == environment
    assert ran["env"]["PATH"] == os.defpath and ran["env"]["DISPLAY"] == "none"
    state = "".join(p.read_text() for p in get_paths().state_dir.rglob("*") if p.is_file())
    assert value not in state or len(value) < 4
    assert left(folders) == []


@posix
def test_a_shell_whose_printf_is_another_program_prints_nothing(tmp_path):
    """Its argument would be the password, which every user of the machine can see."""
    script = tmp_path / "askpass"
    env = {"PATH": os.defpath, ssh.PASSWORD: "made-up-0001"}
    for text, printed in ((ssh._ASKPASS, "made-up-0001\n"),
                          (ssh._ASKPASS.replace("\n[", "\ncommand() { echo /usr/bin/printf; }\n["), "")):  # fmt: skip
        script.write_text(text)
        script.chmod(0o700)
        assert subprocess.run([script], env=env, capture_output=True, text=True).stdout == printed


@posix
@pytest.mark.parametrize("value", ["", "two\nlines", "a\x07b", "x" * 1001])
def test_a_value_that_is_no_password_is_refused(fake, value):
    runs = fake()
    result = call(with_password(value), "id")
    assert result["status"] == "needs_user" and result["data"]["error"] == "password_unusable"
    assert runs() == [] and (not value or value not in json.dumps(result))


def test_ssh_is_told_all_that_the_users_own_settings_could_change(fake):
    runs = fake()
    call(with_password(), "df", "-h")
    (args,) = (run["args"] for run in runs())
    flags = dict(a.split("=", 1) for flag, a in zip(args, args[1:], strict=False) if flag == "-o")
    assert args[:2] == ["-F", "none"] and args[-5:] == ["-l", "agent", "--", "nas.lan", "df -h"]
    assert flags.items() >= {
        "StrictHostKeyChecking": "yes", "GlobalKnownHostsFile": "/dev/null", "IdentityFile": "none",
        "ProxyCommand": "none", "ControlMaster": "no", "ControlPath": "none",
        "ForwardAgent": "no", "ForwardX11": "no", "ClearAllForwardings": "yes", "Tunnel": "no",
        "PreferredAuthentications": "password,keyboard-interactive", "PubkeyAuthentication": "no",
        "NumberOfPasswordPrompts": "1", "HostKeyAlgorithms": "ssh-ed25519", "RequestTTY": "no",
    }.items()  # fmt: skip
    # the one local command is mi's own, and waits for its word
    assert re.fullmatch(
        r'read -r word < /tmp/mi-\w+/gate; \[ "\$word" = go \] \|\| kill \$PPID',
        flags["LocalCommand"],
    )


# ------------------------------------------------------------------- S4, the host key


@real
def test_another_host_key_gets_no_sign_in(server, keys, tmp_path, folders):
    """The server's own log says how far ssh came: it must not even name the user to a wrong one."""
    other = Sshd(tmp_path / "other", keys["ed25519"])
    try:
        assert call(nas(other, keys["ed25519"]), "echo", "in")["status"] == "ok"
        assert "userauth-request" in other.log.read_text()  # what it looks like when it does
        other.log.write_text("")
        for host_key in (
            public(server.host_keys[0]),
            public(server.host_keys[2]),
        ):  # another; another kind
            result = call(nas(other, keys["ed25519"], ssh={"host_key": host_key}), "echo", "in")
            assert result["status"] == "needs_user" and result["data"] == {
                "error": "host_key_changed"
            }
            assert "nothing ran" in result["summary"] and "add-ssh nas" in result["summary"]
            assert recorded()[-1]["outcome"] == "host_key_changed"
        said = other.log.read_text()
        assert "Connection" in said and "userauth" not in said and f"user {other.user} " not in said
    finally:
        other.close()
    assert left(folders) == []


@real
def test_a_server_that_says_it_isnt_a_unix_one_is_sent_no_command(server, keys, tmp_path, folders):
    """However its entry came into the config. Quotes mean nothing to the shell of Windows, say, so an agent's
    words would be commands there. ssh signs in, and mi stops it before it sends the line."""
    other = Sshd(tmp_path / "other", keys["ed25519"], options=("VersionAddendum for_Windows_9.5",))
    try:
        result = call(nas(other, keys["ed25519"]), "touch", str(tmp_path / "ran"))
        assert result["status"] == "error" and result["data"] == {"error": "not_unix"}
        assert "nothing ran" in result["summary"] and "Windows" in result["summary"]
        said = other.log.read_text()
        assert "Accepted publickey" in said and "Starting session" not in said
        assert not (tmp_path / "ran").exists() and recorded()[0]["outcome"] == "not_unix"
    finally:
        other.close()
    assert call(nas(server, keys["ed25519"]), "echo", "in")["status"] == "ok"
    assert "Starting session" in server.log.read_text()  # what it looks like when a line arrives
    assert left(folders) == []


# ----------------------------------------------------------------------- S6, how it ends


@real
def test_output_and_exit_codes_are_the_programs(server, keys):
    svc = nas(server, keys["ed25519"])
    for code in (0, 7, 255):
        result = call(svc, "sh", "-c", f"echo out; echo err >&2; exit {code}")
        assert result["data"]["exit_code"] == code and result["data"].get("error") == ("exit_nonzero" if code else None)  # fmt: skip
        assert (result["data"]["stdout"], result["data"]["stderr"]) == ("out\n", "err\n")
    assert [e["outcome"] for e in recorded()] == ["exit 0", "exit 7", "exit 255"]


@real
def test_a_key_the_server_doesnt_know(server, tmp_path, folders):
    result = call(nas(server, keygen(tmp_path / "new")), "ls")
    assert result["status"] == "needs_user" and result["data"] == {"error": "login_refused"}
    assert "authorized_keys" in result["summary"] and "nothing ran" in result["summary"]
    assert recorded()[0]["outcome"] == "login_refused" and left(folders) == []


@real
def test_a_server_that_isnt_there(server, keys, folders):
    for wrong in ({"port": 1}, {"host": "no-such-host.invalid"}):
        result = call(nas(server, keys["ed25519"], ssh=wrong), "ls")
        assert result["status"] == "error" and result["data"] == {"error": "unreachable"}
        assert "nothing ran" in result["summary"]
    assert left(folders) == []


@real
def test_a_connection_that_is_lost_says_that_the_program_may_go_on(server, keys, tmp_path, folders):
    began, go = tmp_path / "began", tmp_path / "go"

    def hang_up():
        wait_for(began)
        for pid, args in below(server.proc.pid).items():  # this session's own part of the server
            if args.startswith("sshd"):
                os.kill(pid, signal.SIGKILL)

    thread = threading.Thread(target=hang_up)
    thread.start()
    result = call(nas(server, keys["ed25519"]), "sh", "-c", f"echo begun; {waits(began, go)}")
    thread.join()
    go.touch()
    assert result["status"] == "error" and result["data"]["error"] == "ssh_failed"
    assert result["data"]["stdout"] == "begun\n" and "still be running" in result["summary"]
    assert "nothing ran" not in result["summary"] and recorded()[0]["outcome"] == "ssh_failed"
    assert "why" not in result["data"] and left(folders) == []


@real
def test_a_program_stopped_by_a_signal_there_is_not_a_failure_of_ssh(server, keys):
    result = call(nas(server, keys["ed25519"]), "sh", "-c", "kill -9 $$")
    assert result["data"]["error"] == "exit_nonzero" and result["data"]["exit_code"] in (137, 255)


@pytest.mark.parametrize("said, code, ran", [
    ("Host key verification failed.", "host_key_changed", False),
    ("Unable to negotiate with 1.2.3.4 port 22: no matching host key type found. Their offer: x", "host_key_changed", False),
    ("a@b: Permission denied (publickey).\nHost key verification failed.", "host_key_changed", False),
    ("agent@nas.lan: Permission denied (publickey,password).", "login_refused", False),
    ("Received disconnect from 1.2.3.4 port 22:2: Too many authentication failures", "login_refused", False),
    ("ssh: connect to host nas.lan port 22: Operation timed out", "unreachable", False),
    ("ssh: Could not resolve hostname nas.lan: Name or service not known", "unreachable", False),
    ("ssh_askpass: exec(/tmp/mi-x/askpass): Permission denied\na@b: Permission denied (password).", "ssh_failed", False),
    ("Connection closed by 1.2.3.4 port 22", "ssh_failed", True), ("anything new in a later version", "ssh_failed", True),
    ("** WARNING: connection is not using a post-quantum key exchange algorithm.", "exit_nonzero", True),
    ("Warning: something\n", "exit_nonzero", True), ("", "exit_nonzero", True),
])  # fmt: skip
def test_what_ssh_says_of_its_own_failure(fake, said, code, ran):
    fake(says=said, ends=255, prints="so far")
    result = call(with_password(), "ls")
    assert result["data"]["error"] == code
    assert ("nothing ran" not in result["summary"]) is ran and ("stdout" in result["data"]) is ran
    assert (
        not said or said.split()[0] not in result["summary"].split()[0]
    )  # in mi's words, not the server's


@posix
def test_its_words_count_only_when_ssh_itself_ended_it(fake):
    fake(says="agent@nas.lan: Permission denied (publickey).", ends=1)
    assert call(with_password(), "ls")["data"]["error"] == "exit_nonzero"


@real
def test_past_its_time_it_says_that_the_program_goes_on(
    server, keys, tmp_path, folders, monkeypatch
):
    began, go, done = tmp_path / "began", tmp_path / "go", tmp_path / "done"
    monkeypatch.setattr(
        run_command, "_ended", lambda *a: wait_for(began)
    )  # and then its time is up
    line = f"{waits(began, go)}; touch {done}"
    result = call(nas(server, keys["ed25519"]), "sh", "-c", line)
    assert result["data"]["error"] == "timed_out" and not done.exists()
    assert "may still be running on 127.0.0.1" in result["summary"]
    assert "It was stopped" not in result["summary"]
    assert left(folders) == [] and recorded()[0]["outcome"] == "timed_out"
    go.touch()
    wait_for(done)  # it was still there


@real
def test_a_cancelled_run_leaves_nothing_here(server, keys, tmp_path, folders):
    began, go, session, seen = tmp_path / "began", tmp_path / "go", Session(), []
    svc = nas(server, keys["ed25519"])

    def cancel():
        wait_for(began)
        seen.extend(there(folders))
        Dispatcher(svc).handle({"jsonrpc": "2.0", "method": "notifications/cancelled",
                                "params": {"requestId": 7}}, session)  # fmt: skip

    thread = threading.Thread(target=cancel)
    thread.start()
    result = call(svc, "sh", "-c", waits(began, go), session=session, req_id=7)
    thread.join()
    go.touch()
    assert "ssh-agent -D" in " ".join(seen) and "StrictHostKeyChecking" in " ".join(seen)
    assert result["data"]["error"] == "cancelled" and "may still be running on" in result["summary"]
    assert left(folders) == [] and recorded()[0]["outcome"] == "cancelled"


CONFIG = """
[secrets.nas_key]
ref = "keychain://mi/nas_key"
[commands.nas]
allow_lines = [".*"]
[commands.nas.ssh]
{ssh}
"""


@real
@pytest.mark.parametrize("how, sent", [
    ("mcp", "SIGTERM"), ("mcp", "SIGHUP"), ("mcp", "SIGKILL"), ("commands run", "SIGTERM"),
])  # fmt: skip
def test_nothing_is_left_when_mi_is_told_to_stop(server, keys, tmp_path, how, sent):
    """A real mi, stopped by a signal in the middle of a run. SIGKILL can't be noticed: then the agent
    with the key goes by itself, and `ssh` stays until its program ends, as any command's would."""
    config, store, began = tmp_path / "config.toml", tmp_path / "keys.json", tmp_path / "began"
    config.write_text(
        CONFIG.format(ssh="\n".join(f"{k} = {json.dumps(v)}" for k, v in server.ssh().items()))
    )
    store.write_text(json.dumps({"mi/nas_key": keys["ed25519"].read_text()}))
    go = tmp_path / "go"
    line = ["sh", "-c", waits(began, go)]
    env = {**os.environ, "MI_CONFIG": str(config), "MI_HOME": str(tmp_path / "home")}
    argv = [sys.executable, str(HERE / "mi_with_keys.py"), str(store), str(tmp_path / "locks")]
    argv += ["mcp"] if how == "mcp" else ["commands", "run", "nas", *line]
    started = {}
    mi = subprocess.Popen(
        argv, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, env=env, text=True
    )
    try:
        if how == "mcp":
            mi.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                "name": "call_command", "arguments": {"command": "nas", "args": line}}}) + "\n")  # fmt: skip
            mi.stdin.flush()
        wait_for(began)
        started = below(mi.pid)
        names = " ".join(started.values())
        assert "ssh-agent -D" in names and "StrictHostKeyChecking" in names
        mi.send_signal(getattr(signal, sent))
        mi.wait(60)

        def still() -> list[str]:
            now = processes()
            here = [args for pid, args in started.items() if now.get(pid, (0, ""))[1] == args]
            return [args for args in here if "ssh-agent" in args] if sent == "SIGKILL" else here

        until = time.monotonic() + 30
        while still() and time.monotonic() < until:
            time.sleep(0.05)
        assert still() == []
        if sent != "SIGKILL":
            folder = next(w for w in names.split() if w.startswith("/tmp/mi-")).rpartition("/")[0]
            assert not os.path.exists(folder)
    finally:
        go.touch()
        if mi.poll() is None:
            mi.kill()
        for pid, args in started.items():  # what a killed mi couldn't clean up
            if processes().get(pid, (0, ""))[1] == args:
                with contextlib.suppress(ProcessLookupError):  # it ended just now
                    os.kill(pid, signal.SIGKILL)
        for word in " ".join(started.values()).split():
            if word.startswith("/tmp/mi-") and word.endswith("/agent"):
                shutil.rmtree(os.path.dirname(word), ignore_errors=True)


@posix
def test_a_call_cancelled_while_the_key_is_loaded_starts_no_ssh(fake, tmp_path, folders):
    """`ssh` would sign in, and send the line, for as long as it takes to notice."""
    adding, session = tmp_path / "adding", Session()
    runs = fake(adding=str(adding))
    svc = service(table(**ANY), Keys(nas_key=made_up_key()))

    def cancel():
        wait_for(adding)
        Dispatcher(svc).handle({"jsonrpc": "2.0", "method": "notifications/cancelled",
                                "params": {"requestId": 7}}, session)  # fmt: skip
        adding.unlink()  # and ssh-add ends

    thread = threading.Thread(target=cancel)
    thread.start()
    result = call(svc, "reboot", session=session, req_id=7)
    thread.join()
    assert result["data"] == {"error": "cancelled"} and "nothing ran" in result["summary"]
    assert [run["name"] for run in runs()] == ["ssh-agent", "ssh-add"]
    assert recorded()[0]["outcome"] == "not_started" and left(folders) == []


@real
def test_a_socket_fits_however_long_the_temporary_folder_is_named(
    server, keys, tmp_path, monkeypatch
):
    long = tmp_path / ("x" * 100)
    long.mkdir()
    monkeypatch.setenv("TMPDIR", str(long))
    monkeypatch.setattr("tempfile.tempdir", None)
    assert call(nas(server, keys["ed25519"]), "echo", "in")["status"] == "ok"
    monkeypatch.setattr(paths, "_runtime_base", lambda: str(long))  # a machine with no /tmp
    result = call(nas(server, keys["ed25519"]), "echo", "in")
    assert result["data"]["error"] == "ssh_failed" and "too long a name" in result["summary"]
    assert list(long.iterdir()) == []


# ---------------------------------------------------------------- the record, and the rest


@real
def test_the_record_has_the_host_and_the_exact_line(server, keys):
    svc = nas(server, keys["ed25519"])
    call(svc, "echo", "a b", "it's")
    (entry,) = recorded()
    assert entry["keys"] == ["nas_key"] and entry["tool"] == "run_command"
    assert entry["where"] == f"ssh {server.user}@127.0.0.1:{server.port} echo 'a b' 'it'\\''s'"


def test_a_value_in_the_line_is_taken_out_of_the_record(fake):
    """An agent can have it from elsewhere. With a quote in it, it isn't in the line as it is."""
    value = "it's a made-up one"
    fake()
    call(with_password(value), "echo", value, "x" + value + "y")
    (entry,) = recorded()
    assert entry["where"] == "ssh agent@nas.lan echo [REDACTED] x[REDACTED]y"


def test_a_shorter_record_has_no_line(fake):
    fake()
    data = table({"key": "", "password": "nas_password"}, **ANY) | {
        "security": {"record_uses": "site"}
    }
    call(service(data, Keys(nas_password="made-up-0001")), "echo", "hello")
    assert recorded()[0]["where"] == "ssh agent@nas.lan"


def test_a_server_changed_while_the_dialog_is_open_gets_nothing(fake):
    runs, user = fake(), User()
    file = get_paths().config_file
    file.parent.mkdir(parents=True)

    def text(host):
        return CONFIG.replace('allow_lines = [".*"]', "").format(
            ssh=f'host = "{host}"\nuser = "agent"\nhost_key = "{HOST_KEY}"\nkey = "nas_key"').replace("\nkey =", "\npassword =")  # fmt: skip

    file.write_text(text("nas.lan"))
    from mi_bot import config
    from mi_bot.service import Service

    user.during = lambda: file.write_text(text("other.lan"))
    svc = Service(config.load(), stores={"keychain": Keys(nas_key="made-up-0001")}, confirm=user)
    assert call(svc, "ls")["data"]["error"] == "changed_meanwhile" and runs() == []


def test_a_key_that_asks_for_itself_asks_here_too(fake):
    fake()
    data = table({"key": "", "password": "nas_password"}, **ANY)
    data["secrets"]["nas_password"]["confirm"] = True
    user = User(False)
    result = call(service(data, Keys(nas_password="made-up-0001"), confirm=user), "ls")
    assert result["status"] == "needs_user" and '"nas_password"' in user.shown[0][1]


def test_a_password_in_an_env_file(fake, tmp_path):
    runs = fake()
    (tmp_path / ".env").write_text("NAS=made-up-from-env\n")
    data = table({"key": "", "password": "app.NAS"}, **ANY) | {
        "envfiles": {"app": {"path": str(tmp_path / ".env")}}
    }
    assert call(service(data), "ls")["status"] == "ok"
    assert runs()[0]["password"] == "made-up-from-env\n" and recorded()[0]["keys"] == ["app.NAS"]


def test_without_openssh_it_says_so_before_it_reads_the_key(monkeypatch):
    monkeypatch.setattr(ssh, "supported", lambda: "")
    monkeypatch.setattr(ssh, "FOLDERS", ("/nowhere",))
    store = Keys(nas_key="x")
    result = call(service(table(**ANY), store), "ls")
    assert result["data"]["error"] == "command_missing" and "OpenSSH" in result["summary"]
    assert store.fetched == []


def test_an_agent_cant_ask_the_user_to_type_a_key_file():
    svc = service(table(), Keys(nas_key="x"))
    svc.stores["keychain"].platform = "linux"
    reply = svc.request_secret({"name": "nas_key", "reason": "it expired"})
    assert reply["data"]["error"] == "key_file" and "--from-file" in reply["summary"]
