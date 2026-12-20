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
    # Deny is the default, as on macOS and Windows: Enter never allows
    assert {"--no-markup", "--default-cancel"} <= set(cli.calls()[0]["argv"])


@pytest.mark.skipif(os.name != "posix", reason="POSIX fake zenity")
def test_the_value_dialog_on_linux_says_what_it_is_for(tmp_path, monkeypatch):
    """A bare password prompt could collect a login password typed by habit."""
    cli = FakeCLI(tmp_path, "zenity", default={"code": 0, "stdout": "typed-value\n"})
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setenv("PATH", f"{cli.dir}{os.pathsep}{os.environ['PATH']}")
    assert confirm.os_secret_prompt("Type the value for API_KEY\nin /p/.env") == "typed-value"
    argv = cli.calls()[0]["argv"]
    assert "--hide-text" in argv and any("API_KEY" in a for a in argv)


@pytest.mark.skipif(os.name != "posix", reason="POSIX fake zenity")
def test_a_cancelled_value_dialog_is_not_no_dialog(tmp_path, monkeypatch):
    cli = FakeCLI(tmp_path, "zenity", default={"code": 1})
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setenv("PATH", f"{cli.dir}{os.pathsep}{os.environ['PATH']}")
    with pytest.raises(confirm.PromptCancelled):
        confirm.os_secret_prompt("Type the value for API_KEY")


def test_the_value_dialog_gets_longer_than_its_own_timeout(monkeypatch):
    seen = {}

    def fake_run(argv, env=None, timeout=None):
        seen["timeout"] = timeout
        raise confirm.subprocess.TimeoutExpired(argv, timeout)

    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(confirm, "_run", fake_run)
    with pytest.raises(confirm.PromptCancelled):
        confirm.os_secret_prompt("x")
    assert seen["timeout"] > confirm.HIDDEN_TIMEOUT


def test_the_macos_value_dialog_turns_a_give_up_into_a_cancel():
    """display dialog's "giving up" returns success with whatever is in the field: the script
    must make it an error, or an empty value would be written and reported ok."""
    script = "\n".join(confirm._APPLESCRIPT_HIDDEN)
    assert "gave up of" in script and "-128" in script


@pytest.mark.skipif(os.name != "posix", reason="POSIX fake osascript")
@pytest.mark.parametrize(
    ("code", "stderr", "expect"),
    [(1, "execution error: User canceled. (-128)", "cancelled"),
     (1, "execution error: No user interaction allowed. (-1713)", None)],
)  # fmt: skip
def test_macos_cancel_and_no_session_are_told_apart(tmp_path, monkeypatch, code, stderr, expect):
    cli = FakeCLI(tmp_path, "osascript", default={"code": code, "stderr": stderr})
    monkeypatch.setenv("PATH", f"{cli.dir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setattr(confirm.sys, "platform", "darwin")  # on every OS: the branch is pure
    if expect == "cancelled":
        with pytest.raises(confirm.PromptCancelled):
            confirm.os_secret_prompt("x")
    else:
        assert confirm.os_secret_prompt("x") is None


# ------------------------------------------------ a command's run dialog (push-one-secret P5)

RUN_TEXT = "/usr/bin/prog\n 1  'a\\\\nb_c'"


@pytest.mark.skipif(sys.platform != "darwin", reason="osascript path")
def test_the_run_dialog_reaches_osascript_verbatim(tmp_path, monkeypatch):
    cli = FakeCLI(tmp_path, "osascript", default={"stdout": "Allow\n", "code": 0})
    monkeypatch.setenv("PATH", f"{cli.dir}{os.pathsep}{os.environ['PATH']}")
    assert confirm.os_confirm("cmd", "run_command", RUN_TEXT) is True
    assert cli.calls()[0]["argv"][-1] == confirm.message("cmd", "run_command", RUN_TEXT)


@pytest.mark.skipif(os.name != "posix", reason="POSIX fake zenity")
def test_the_run_dialog_reaches_zenity_verbatim(tmp_path, monkeypatch):
    cli = FakeCLI(tmp_path, "zenity", default={"code": 0})
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setenv("PATH", f"{cli.dir}{os.pathsep}{os.environ['PATH']}")
    assert confirm.os_confirm("cmd", "run_command", RUN_TEXT) is True
    argv = cli.calls()[0]["argv"]
    # --no-markup: gtk_label_set_text, which shows the text as it is (no g_strcompress)
    assert "--no-markup" in argv and "--default-cancel" in argv  # Deny is the default
    assert argv[argv.index("--text") + 1] == confirm.message("cmd", "run_command", RUN_TEXT)


@pytest.mark.skipif(os.name != "posix", reason="POSIX fake kdialog")
def test_kdialog_never_shows_a_run_dialog(tmp_path, monkeypatch):
    # it decodes \\ and \n (Utils::parseString) and elides wide lines (KSqueezedTextLabel)
    cli = FakeCLI(tmp_path, "kdialog", default={"code": 0})
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setenv("PATH", str(cli.dir))  # kdialog, and no zenity
    assert confirm.os_confirm("cmd", "run_command", RUN_TEXT) is None
    assert cli.calls() == []
    assert confirm.os_confirm("gh", "http_request", "api.github.com") is True  # as before


def test_the_run_message_names_the_command():
    text = confirm.message("railway_x", "run_command", RUN_TEXT)
    assert text == f'mi wants to run the command "railway_x":\n\n{RUN_TEXT}\n\nAllow this run?'
