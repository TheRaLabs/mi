"""Adding a key on a machine with no screen: every command mi suggests there has to work."""

import json
import os
import shlex
import subprocess

import pytest

from fakes.keychain import Keychain
from fakes.model import ScriptedRuntime
from mi_bot import cli, config, keyring
from mi_bot.envfiles import windows_word
from mi_bot.paths import get_paths
from mi_bot.secrets.stores import KeychainStore
from mi_bot.service import Service

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX shell and fake keychain tools")

VALUE = "sk-typed-by-the-user-0001"
NEW = {"name": "openai", "reason": "to list your models", "urls": ["https://api.openai.com/"]}


class _Terminal:
    def isatty(self):
        return True


@pytest.fixture(params=["no tool", "no keyring"])
def server(request, tmp_path, monkeypatch):
    """A Linux machine whose keychain can't be used: no secret-tool, or one nothing answers."""
    monkeypatch.setattr(keyring, "lock_dir", lambda: tmp_path / "locks")
    keychain = Keychain(tmp_path, monkeypatch, "linux")
    monkeypatch.setenv("FAKE_KEYCHAIN_FAIL", "check")
    if request.param == "no tool":
        (tmp_path / "keychain-bin" / "secret-tool").unlink()
    monkeypatch.setattr(cli.sys, "stdin", _Terminal())
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": VALUE)
    return keychain


def make(tmp_path):
    return Service(config.load(), runtime=ScriptedRuntime([]), prompt_secret=lambda *_: None)


def follow(command: str) -> None:
    """Run what mi told the user to run: `&&` between commands, mkdir for real, mi in-process."""
    for part in command.split(" && "):
        argv = shlex.split(part)
        if argv[0] == "mkdir":
            subprocess.run(["/bin/mkdir", *argv[1:]], check=True)
            continue
        start = next(i for i, a in enumerate(argv) if a in ("envfile", "secrets"))
        assert cli.main(argv[start:]) == 0, part


# ---------------------------------------------------------------- an agent asks for a key


@pytest.mark.parametrize("keep", ["keychain", "session"])
@pytest.mark.parametrize("auth", [None, "header:X-Api-Key"])
def test_the_suggested_command_adds_the_key(tmp_path, server, keep, auth):
    asked = {**NEW, "keep": keep, **({"auth": auth} if auth else {})}
    result = make(tmp_path).request_secret(asked)
    said = result["summary"]
    assert result["status"] != "ok" and "--store" not in said and "exited" not in said
    follow(said.split("mi runs on: ", 1)[1])
    cfg = config.load()
    spec = cfg.secrets["openai"]
    assert spec.ref.startswith("dotenv://") and spec.auth == (auth or "bearer")
    assert spec.allow_urls == ("https://api.openai.com/",)
    assert not spec.model_visible  # the local model never sees it, as from the dialog
    file = get_paths().config_file.parent / "keys.env"
    assert file.stat().st_mode & 0o777 == 0o600 and VALUE in file.read_text()
    assert cli.main(["secrets", "test", "openai"]) == 0


def test_a_saved_key_whose_keychain_is_gone_is_not_sent_round_in_circles(tmp_path, server):
    cfg = get_paths().config_file
    cfg.parent.mkdir(parents=True)
    cfg.write_text('[secrets.openai]\nref = "keychain://mi/openai"\n'
                   'allow_urls = ["https://api.openai.com/"]\n')  # fmt: skip
    result = make(tmp_path).request_secret({"name": "openai", "reason": "expired"})
    assert result["status"] == "needs_user" and result["data"] == {"error": "no_keychain"}
    assert "keep = session" not in result["summary"]  # it can't be moved to memory that way


# -------------------------------------------------------------- the user at the terminal


def test_store_with_no_keychain_says_how_to_use_a_file(server, capsys):
    argv = ["secrets", "add", "railway", "--keychain", "keychain://mi/railway", "--store"]
    assert cli.main(argv) != 0
    err = capsys.readouterr().err
    command = next(line.strip() for line in err.splitlines() if "envfile set" in line)
    ref = shlex.split(next(w for w in err.splitlines() if "--dotenv" in w))
    follow(command)
    follow(shlex.join(["mi", "secrets", "add", "railway", *ref[ref.index("--dotenv") :][:2]]))
    capsys.readouterr()
    assert cli.main(["secrets", "test", "railway"]) == 0


@pytest.mark.parametrize("before", ["no folder", "no file", "no key", "empty key"])
def test_adding_a_reference_to_nothing_warns_with_the_command(tmp_path, server, capsys, before):
    file = tmp_path / "my keys" / ".env"
    if before != "no folder":
        file.parent.mkdir()
    if before.endswith("key"):
        file.write_text("OTHER=1\n" if before == "no key" else "NEW_KEY=\n")
    ref = f"dotenv://{file}#NEW_KEY"
    assert cli.main(["secrets", "add", "new_key", "--dotenv", ref]) == 0  # saved all the same
    err = capsys.readouterr().err
    assert "warning" in err
    follow(next(line.strip() for line in err.splitlines() if "envfile set" in line))
    capsys.readouterr()
    assert cli.main(["secrets", "test", "new_key"]) == 0


def test_adding_a_reference_that_works_says_nothing_more(tmp_path, server, capsys):
    file = tmp_path / ".env"
    file.write_text(f"NEW_KEY={VALUE}\n")
    assert cli.main(["secrets", "add", "new_key", "--dotenv", f"dotenv://{file}#NEW_KEY"]) == 0
    out, err = capsys.readouterr()
    assert err == "" and VALUE not in out


def test_a_missing_folder_comes_with_the_command_that_makes_it(tmp_path, server, capsys):
    target = f"{tmp_path / 'my keys'}/.env#NEW_KEY"
    assert cli.main(["envfile", "set", target]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["data"]["error"] == "no_such_directory"
    follow(result["summary"].split(": ", 1)[1])
    assert (tmp_path / "my keys").stat().st_mode & 0o777 == 0o700
    assert cli.main(["envfile", "set", target]) == 0


def test_a_file_where_the_folder_should_be_gets_no_mkdir(tmp_path, server, capsys):
    (tmp_path / "keys").write_text("")
    assert cli.main(["envfile", "set", f"{tmp_path}/keys/.env#K"]) == 1
    assert "mkdir" not in capsys.readouterr().out


# ------------------------------------------------------------------------------- doctor


def test_doctor_doesnt_offer_a_keychain_that_doesnt_answer(server, capsys):
    cli.main(["doctor"])
    line = next(x for x in capsys.readouterr().out.splitlines() if "keychain:" in x)
    assert "available" not in line


@pytest.mark.parametrize("platform", ["linux", "darwin"])
def test_doctor_says_a_working_keychain_is_available(tmp_path, monkeypatch, capsys, platform):
    Keychain(tmp_path, monkeypatch, platform)
    cli.main(["doctor"])
    assert "keychain: available" in capsys.readouterr().out


def test_a_keyring_that_hangs_is_a_problem_not_a_wait(tmp_path):
    tool = tmp_path / "secret-tool"
    tool.write_text("#!/bin/sh\nexec sleep 30\n")
    tool.chmod(0o755)
    assert "answer" in KeychainStore(str(tool), platform="linux").problem(timeout=0.2)


def test_no_suggested_command_replaces_a_key_that_has_a_value(tmp_path, server):
    file = get_paths().config_file.parent / "keys.env"
    file.parent.mkdir(parents=True)
    file.write_text("OPENAI=sk-one-the-user-still-needs\n")
    assert "--overwrite" not in make(tmp_path).request_secret(NEW)["summary"]


@pytest.mark.parametrize("path, word", [
    (r"C:\A&B\my keys\.env#K", r'"C:\A&B\my keys\.env#K"'),  # & would start another command
    (r"C:\%PATH%\.env#K", "FILE#KEY"), (r"C:\$(calc)\.env#K", "FILE#KEY"),
    ("C:\\a\u201d; calc\\.env#K", "FILE#KEY"),  # PowerShell ends a string at a curly quote too
])  # fmt: skip
def test_a_windows_path_cant_become_another_command(path, word):
    assert windows_word(path) == word
