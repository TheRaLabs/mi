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
    shown = [strip_mnemonics(g_strcompress(a)) for a in argv if a.startswith("--text=")]
    assert "--hide-text" in argv and shown == ["--text=Type the value for API_KEY\nin /p/.env"]


@pytest.mark.skipif(os.name != "posix", reason="POSIX fake zenity")
@pytest.mark.parametrize("reason", ["", "it is needed"])
def test_an_env_files_dialog_on_linux_shows_its_real_name(tmp_path, monkeypatch, reason):
    """zenity drops a lone `_`, so my_app would read myapp, which may be another project."""
    cli = FakeCLI(tmp_path, "zenity", default={"code": 0, "stdout": "typed-value\n"})
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setenv("PATH", f"{cli.dir}{os.pathsep}{os.environ['PATH']}")
    assert confirm.os_envfile_prompt("API_KEY", "/p/my_app/.env", reason) == "typed-value"
    (text,) = [a for a in cli.calls()[0]["argv"] if a.startswith("--text=")]
    assert "API__KEY\nin /p/my__app/.env" in text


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


def _answered(*answers: tuple[str, str]) -> confirm.subprocess.CompletedProcess:
    """The value dialog's own script, run with each dialog it opens answered by the next
    (text, button). It logs how each was opened: its text, whether hidden, its middle button."""
    fakes = ", ".join(
        f'{{text returned:"{text}", button returned:"{button}", gave up:false}}'
        for text, button in answers
    )
    argv, opened = ["osascript", "-e", "property n : 0"], 0
    for line in confirm._APPLESCRIPT_HIDDEN:
        if line.startswith("set r to display dialog"):
            opened += 1
            line = (
                'log typed & "|" & hide & "|" & other\n'
                f"set n to n + 1\nset r to item n of {{{fakes}}}"
            )
        argv += ["-e", line]
    assert opened == 1
    return confirm.subprocess.run([*argv, "x"], capture_output=True, text=True, timeout=30)


@pytest.mark.skipif(sys.platform != "darwin", reason="runs osascript")
def test_the_macos_value_dialog_shows_what_was_typed_only_when_asked():
    proc = _answered(("abc", "Show"), ("abcd", "Hide"), ("abcde", "Set"))
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == "abcde\n"  # what the last dialog held, not an earlier one
    assert proc.stderr.splitlines() == ["|true|Show", "abc|false|Hide", "abcd|true|Show"]


@pytest.mark.skipif(sys.platform != "darwin", reason="runs osascript")
def test_the_macos_value_dialog_opens_hidden_and_sets_at_once():
    proc = _answered(("abc", "Set"))
    assert (proc.stdout, proc.stderr.splitlines()) == ("abc\n", ["|true|Show"])


@pytest.mark.skipif(sys.platform != "darwin", reason="compiles AppleScript")
def test_the_macos_value_dialogs_script_compiles(tmp_path):
    argv = ["osacompile", "-o", str(tmp_path / "x.scpt")]
    for line in confirm._APPLESCRIPT_HIDDEN:
        argv += ["-e", line]
    proc = confirm.subprocess.run(argv, capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr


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


# ------------------------------------------------ a command's value dialog (push-one-secret P6)


def g_strcompress(text: str) -> str:
    """A port of GLib's g_strcompress (glib/gstrfuncs.c), which zenity --entry runs on its
    --text: \\b \\f \\n \\r \\t \\v decode, up to three octal digits make one byte, and any
    other escaped character stands for itself (so \\\\ is one backslash)."""
    simple = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v"}
    out, i = [], 0
    while i < len(text):
        ch = text[i]
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        i += 1
        if i == len(text):  # "g_strcompress: trailing \": the output stops here
            break
        nxt = text[i]
        if nxt in "01234567":
            j, code = i, 0
            while j < i + 3 and j < len(text) and text[j] in "01234567":
                code = code * 8 + int(text[j])
                j += 1
            out.append(chr(code & 0xFF))
            i = j
            continue
        out.append(simple.get(nxt, nxt))
        i += 1
    return "".join(out)


def strip_mnemonics(text: str) -> str:
    """What gtk_label_set_text_with_mnemonic shows: "__" is one underscore, and "_x" is an
    underlined x, so the underscore itself is not shown."""
    out, i = [], 0
    while i < len(text):
        if text[i] == "_" and i + 1 < len(text):
            out.append(text[i + 1])
            i += 2
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def test_the_gtk_decoder_ports_decode_as_glib_does():
    # the ports must be able to fail: undoubled text does not survive them
    assert g_strcompress("a\\nb\\\\c\\101") == "a\nb\\cA"
    assert strip_mnemonics("MY_KEY a__b") == "MYKEY a_b"


# a newline (escaped by command_text), a literal \n, a backslash and an underscore
VALUE_ARGS = ["line\nbreak", "a\\nb", "C:\\dir\\", "MY_VAR_NAME", "\\101_"]


def _value_text() -> str:
    details = confirm.command_text("/usr/bin/prog", VALUE_ARGS, None, {"RAILWAY_TOKEN": "rw_t"},
                                   typed=True)  # fmt: skip
    return confirm.value_text("ANTHROPIC_API_KEY", details)


@pytest.mark.skipif(os.name != "posix", reason="POSIX fake zenity")
def test_the_value_dialog_reaches_zenity_entry_as_built(tmp_path, monkeypatch):
    cli = FakeCLI(tmp_path, "zenity", default={"code": 0, "stdout": "typed-value\n"})
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setenv("PATH", f"{cli.dir}{os.pathsep}{os.environ['PATH']}")
    text = _value_text()
    assert confirm.os_command_prompt("ANTHROPIC_API_KEY", text) == "typed-value"
    argv = cli.calls()[0]["argv"]
    assert "--entry" in argv and "--hide-text" in argv
    (given,) = [a.removeprefix("--text=") for a in argv if a.startswith("--text=")]
    assert strip_mnemonics(g_strcompress(given)) == text  # what zenity shows: mi's text


@pytest.mark.skipif(sys.platform != "darwin", reason="osascript path")
def test_the_value_dialog_reaches_osascript_verbatim(tmp_path, monkeypatch):
    cli = FakeCLI(tmp_path, "osascript", default={"stdout": "typed-value\n", "code": 0})
    monkeypatch.setenv("PATH", f"{cli.dir}{os.pathsep}{os.environ['PATH']}")
    text = _value_text()
    assert confirm.os_command_prompt("ANTHROPIC_API_KEY", text) == "typed-value"
    assert cli.calls()[0]["argv"][-1] == text  # item 1 of argv: no decoding


@pytest.mark.skipif(os.name != "posix", reason="POSIX fake kdialog")
def test_kdialog_never_shows_a_value_dialog(tmp_path, monkeypatch):
    cli = FakeCLI(tmp_path, "kdialog", default={"code": 0, "stdout": "typed-value\n"})
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setenv("PATH", str(cli.dir))  # kdialog, and no zenity
    assert confirm.os_command_prompt("ANTHROPIC_API_KEY", _value_text()) is None
    assert cli.calls() == []
    assert confirm.os_secret_prompt("Type the value for K") == "typed-value"  # as before


@pytest.mark.skipif(os.name != "posix", reason="POSIX fake kdialog")
def test_kdialog_asks_for_a_file_in_a_folder_with_an_apostrophe(tmp_path, monkeypatch):
    cli = FakeCLI(tmp_path, "kdialog", default={"code": 0, "stdout": "typed-value\n"})
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setenv("PATH", str(cli.dir))
    for reason in ("", "it is needed"):
        assert confirm.os_envfile_prompt("K", "/p/Luke's app/.env", reason) == "typed-value"
        assert any("in /p/Luke's app/.env" in a for a in cli.calls()[-1]["argv"])
    assert confirm.os_envfile_prompt("K", "/p/a\\nb/.env") is None  # kdialog would decode it


def test_a_windows_path_is_shown_with_its_own_separators(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    asked = []
    monkeypatch.setattr(confirm, "os_secret_prompt", lambda text: asked.append(text) or "typed")
    assert confirm.os_envfile_prompt("K", "C:\\app\\.env") == "typed"
    assert "in C:\\app\\.env" in asked[0]


def test_the_value_dialog_keeps_every_line_within_60():
    text = _value_text()
    assert all(len(line) <= 60 for line in text.split("\n"))
    long = confirm.command_text("/p", ["z" * 1400], None, {}, typed=True)
    assert all(len(line) <= 60 for line in confirm.value_text("K", long).split("\n"))


def test_an_agents_words_break_between_words_and_lose_nothing():
    said = "To call https://postman-echo.com/headers with your demo API key, as you asked. " * 2
    lines = confirm.quoted(said.strip())
    assert len(lines) > 1 and all(len(line) <= confirm.LINE + 4 for line in lines)
    for line in lines[:-1]:  # each ends at a space, so no word is cut
        assert line.endswith(" "), lines
    head, *rest = [line.removeprefix(confirm._INDENT) for line in lines]
    assert head + "".join(r.removeprefix(confirm._INDENT) for r in rest) == f"'{said.strip()}'"


def test_a_word_longer_than_a_line_is_still_shown_whole():
    lines = confirm.quoted("see " + "x" * 200 + " now")
    assert all(len(line) <= confirm.LINE + len(confirm._INDENT) for line in lines)
    assert "".join(line.strip() for line in lines).count("x") == 200
    assert len(lines[0]) == confirm.LINE  # not a short line: its only space comes too early
