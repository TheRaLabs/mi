import os
import sys

import pytest

from fakes import FakeCLI
from mi_bot import confirm


def test_message_names_secret_tool_destination():
    text = confirm.message("github", "http_request", "api.github.com")
    assert '"github"' in text and "http_request" in text and "api.github.com" in text


@pytest.mark.skipif(sys.platform != "darwin", reason="osascript path")
@pytest.mark.parametrize("reply, expected", [("Allow\n", True), ("Deny\n", False)])
def test_macos_dialog_text_is_an_argument_not_script(tmp_path, monkeypatch, reply, expected):
    cli = FakeCLI(tmp_path, "osascript", default={"stdout": reply, "code": 0})
    monkeypatch.setenv("PATH", f"{cli.dir}{os.pathsep}{os.environ['PATH']}")
    hostile = 'evil.example" & do shell script "touch /tmp/pwned'
    assert confirm.os_confirm("gh", "http_request", hostile) is expected
    argv = cli.calls()[0]["argv"]
    script_lines = [argv[i + 1] for i, a in enumerate(argv) if a == "-e"]
    assert all(hostile not in line for line in script_lines)  # never spliced into AppleScript
    assert hostile in argv[-1]  # passed as `item 1 of argv`


def test_headless_linux_returns_none(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    assert confirm.os_confirm("gh", "http_request", "api.github.com") is None


@pytest.mark.skipif(os.name != "posix", reason="POSIX fake zenity")
def test_linux_zenity_uses_no_markup(tmp_path, monkeypatch):
    cli = FakeCLI(tmp_path, "zenity", default={"code": 0})
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setenv("PATH", f"{cli.dir}{os.pathsep}{os.environ['PATH']}")
    assert confirm.os_confirm("gh", "fill_form", "<b>shop</b>.example") is True
    assert "--no-markup" in cli.calls()[0]["argv"]
