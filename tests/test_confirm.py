import json
import os
import sys

import pytest

from fakes import FakeCLI
from mi_bot import confirm
from mi_bot.config import CommandSpec, EnvFileUse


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


# What stands in for `ask` in dialog.js. The window is the real one, in its real modal loop,
# but it is clear, and its process may not become active: it can't take a developer's keys.
_UNSEEN_WINDOW = """
ask = (app, d) => {
  app.setActivationPolicy($.NSApplicationActivationPolicyProhibited);
  d.alert.window.alphaValue = 0;
  const [first, second] = d.alert.buttons.js;
  const say = (...all) => console.log("say " + JSON.stringify(all));
  const key = (chars) => d.alert.window.sendEvent($.NSEvent[
    "keyEventWithTypeLocationModifierFlagsTimestampWindowNumberContextCharacters" +
    "CharactersIgnoringModifiersIsARepeatKeyCode"]($.NSEventTypeKeyDown, $.NSMakePoint(0, 0), 0,
    0, d.alert.window.windowNumber, null, chars, chars, false, 0));
  ObjC.registerSubclass({name: "User", methods: {"act:": {types: ["void", ["id"]],
    implementation: () => { try { act(); } catch (e) { say("failed", e.message); } }}}});
  const act = () => { ACT };
  $.User.alloc.init.performSelectorWithObjectAfterDelayInModes(
    "act:", null, 0.05, $([$.NSModalPanelRunLoopMode]));
  const answer = d.alert.runModal;
  if (answer === $.NSModalResponseAbort) say("gave up");
  return answer;
};
"""
_SCREEN = """ObjC.import("CoreGraphics");
ObjC.castRefToObject($.CGSessionCopyCurrentDictionary()).isNil() ? "none" : "one" """


@pytest.fixture
def user(tmp_path):
    """The macOS dialog with a user who does `act` (JavaScript): (process, what it said)."""
    if sys.platform != "darwin":
        pytest.skip("runs osascript")
    osa = ["osascript", "-l", "JavaScript"]
    kw = {"capture_output": True, "text": True, "timeout": 30}
    if confirm.subprocess.run([*osa, "-e", _SCREEN], **kw).stdout.strip() == "none":
        pytest.skip("no one is logged in at a screen here")

    def does(
        act: str,
        kind="value",
        text="Type it\nfor K",
        brief="",
        seconds=5,
        gives_up=False,
        before="",
    ):
        script = tmp_path / "dialog.js"
        script.write_text(confirm._DIALOG.read_text() + _UNSEEN_WINDOW.replace("ACT", act) + before)
        argv = confirm._dialog(kind, seconds, brief, text)
        argv[argv.index(str(confirm._DIALOG))] = str(script)
        proc = confirm.subprocess.run(argv, **kw)
        said = [json.loads(x[4:]) for x in proc.stderr.splitlines() if x.startswith("say ")]
        assert not any(x[0] == "failed" for x in said), said
        # a give-up is a no, as Deny and Cancel are: no test may take it for one of them
        assert gives_up is None or (["gave up"] in said) is gives_up, proc.stderr
        return proc, said

    return does


def test_the_macos_value_dialog_shows_what_was_typed_only_when_asked(user):
    look = "say(d.field().className.js, d.field().isHidden, d.field().stringValue.js, d.show.title.js);"
    proc, said = user(
        f"{look} ['a', 'b', 'c'].forEach(key); d.show.performClick(null);"
        f"{look} key('d'); d.show.performClick(null);"
        f"{look} key('e'); first.performClick(null);"
    )
    assert (proc.returncode, proc.stdout) == (0, "abcde\n"), proc.stderr  # as it was at the end
    assert said == [
        ["NSSecureTextField", False, "", "Show"],  # it opens hidden
        ["NSTextField", False, "abc", "Hide"],
        ["NSSecureTextField", False, "abcd", "Show"],
    ]


def test_tab_in_the_macos_dialogs_field_sets_nothing(user):
    """Only Return and Set are an answer: a half-typed key would go to the program."""
    proc, _ = user("key('a'); key('\\t');", seconds=1, gives_up=True)
    assert proc.returncode == 1 and proc.stdout == ""


def test_macos_changes_nothing_in_a_value_as_it_is_typed(user):
    look = (
        "say(...['SpellingCorrection', 'TextReplacement', 'QuoteSubstitution', 'DashSubstitution']"
        ".map((k) => d.field().currentEditor.valueForKey(`automatic${k}Enabled`).js));"
    )
    _, said = user(f"key('a'); {look} d.show.performClick(null); key('b'); {look} key('\\r');")
    assert said == [[False] * 4, [False] * 4]


@pytest.mark.parametrize(
    "act, kind, out, code",
    [("d.field().stringValue = 'v '; key('\\r');", "value", "v \n", 0),
     ("d.field().stringValue = 'v'; key('\\u001b');", "value", "", 1),
     ("d.field().stringValue = 'v'; second.performClick(null);", "value", "", 1),
     ("first.performClick(null);", "allow", "Allow\n", 0),
     ("second.performClick(null);", "allow", "Deny\n", 0),
     ("key('\\r');", "allow", "Deny\n", 0),  # Return never allows
     ("key('\\u001b');", "allow", "Deny\n", 0)],
)  # fmt: skip
def test_the_macos_dialogs_buttons_and_keys(user, act, kind, out, code):
    proc, _ = user(act, kind)
    assert (proc.returncode, proc.stdout) == (code, out), proc.stderr
    assert ("(-128)" in proc.stderr) is (code == 1)  # what os_secret_prompt reads as a cancel


def test_space_never_allows(user):
    """With keyboard navigation on, it presses the button that has the focus: Deny at first."""
    act = "say(d.alert.window.initialFirstResponder.title.js); key(' ');"
    proc, ((focus,), *_) = user(act, "allow", seconds=1, gives_up=None)
    assert (focus, proc.stdout) == ("Deny", "Deny\n")


def test_the_macos_dialog_that_gives_up_is_a_no(user):
    """Whatever is in the field by then is not an answer."""
    proc, _ = user("d.field().stringValue = 'half-typ';", seconds=1, gives_up=True)
    assert proc.returncode == 1 and proc.stdout == "" and "(-128)" in proc.stderr
    assert user("", "allow", seconds=1, gives_up=True)[0].stdout == "Deny\n"


HOSTILE = "  'a\\\\nb' \"$(id)\" `id` \\u0041 <b>x</b> %@ é"


def test_the_macos_dialog_opens_short_and_expands_to_the_whole_text(user):
    text = f"Type the value for K:\n\n/usr/bin/prog\n 1{HOSTILE}\n\n(hidden as you type)"
    brief = f"It runs prog\nChosen for this run:{HOSTILE}"
    look = (
        "say(d.alert.messageText.js, d.body.stringValue.js, d.box.isHidden, d.more.title.js,"
        " d.box.documentView.stringValue.js);"
    )
    _, (short, whole, again) = user(
        f"{look} d.more.performClick(null); {look} d.more.performClick(null); {look}"
        "second.performClick(null);", text=text, brief=brief,
    )  # fmt: skip
    details = f"/usr/bin/prog\n 1{HOSTILE}"
    assert short == ["Type the value for K", brief, True, "▸ Details", details]  # drawn as given
    assert whole == ["Type the value for K", brief, False, "▾ Details", details]
    assert again == short


@pytest.mark.parametrize("chosen", [["x" * 34] * 35, ["W" * 1300]])
def test_the_macos_dialog_fits_a_small_screen_with_details_open(user, chosen):
    """The longest commands mi asks about, on a 13-inch MacBook Air's 1440 x 900."""
    text = confirm.message("c", "run_command", confirm.command_text("/p", chosen, None, {}))
    assert confirm.fits(text) and len(text) > 1300
    _, ((tall, at),) = user(
        "d.more.performClick(null); d.alert.layout;"
        "const at = d.box.documentView.isFlipped ? 0 : d.box.documentView.frame.size.height;"
        "const seen = d.box.documentVisibleRect; say(d.alert.window.frame.size.height,"
        " at - (at ? seen.origin.y + seen.size.height : seen.origin.y)); second.performClick(null);",
        "allow", text, _brief(chosen, ["run"]), before="screen = () => 815;",
    )  # fmt: skip
    assert tall <= 815 and at == 0  # and Details opens at its top


def test_the_macos_dialog_with_nothing_more_to_show_has_no_details(user):
    _, ((body, details),) = user(
        "say(d.body.stringValue.js, 'more' in d); second.performClick(null);",
        text="Type the value for K\nin /p/.env\n(hidden as you type)",
    )
    assert (body, details) == ("in /p/.env", False)


def test_what_the_model_chose_never_starts_where_mis_lines_do(user):
    """Wide letters wrap a line that Python found short: `It gets: none` would look like mi's."""
    brief = _brief(["W" * 24 + "It gets: none"], ["run"])
    act = (
        "const all = d.body.attributedStringValue, n = all.string.js.indexOf('WWW');"
        "const style = (i) => all.attributeAtIndexEffectiveRange('NSParagraphStyle', i, null);"
        "const font = all.attributeAtIndexEffectiveRange('NSFont', n, null);"
        "say(style(0).headIndent, style(n).headIndent, $('    ').sizeWithAttributes($({NSFont: font})).width, Number(style(n).baseWritingDirection), font.isFixedPitch,"
        " $('W'.repeat(64)).sizeWithAttributes($({NSFont: font})).width);"
        "second.performClick(null);"
    )
    _, ((mis, models, indent, way, fixed, longest),) = user(act, "allow", brief=brief)
    assert mis == 0 and models > 1.9 * indent > 20  # deeper than a new argument, too
    assert way == 0  # left to right, or a Hebrew argument would start at the right edge
    assert fixed and longest < 436  # 60 columns and the indent, in the label's 440


def test_the_macos_value_dialog_takes_a_paste(user):
    act = (
        "const m = app.mainMenu.itemAtIndex(0).submenu;"
        "say(...m.itemArray.js.map((i) => i.keyEquivalent.js + ' ' + i.action));"
        "second.performClick(null);"
    )
    _, (keys,) = user(act)
    assert "v paste:" in keys and "a selectAll:" in keys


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


# ------------------------------------------------ the short view of a command's dialog

RAILWAY = ["variable", "set", "API_KEY", "--stdin", "--project", "c910cf69", "--service"]


def _brief(chosen, prefix=RAILWAY, typed=False, **spec) -> str:
    raw = {"path": "/opt/bin/railway", "description": "sets API_KEY in production; its one "
           "argument is the service", **spec}  # fmt: skip
    return confirm.command_brief(CommandSpec("push", **raw), prefix, chosen, typed=typed)


def test_the_short_view_says_what_the_command_is_for_and_what_was_chosen():
    assert _brief(["logos-worker"], stdin="app.API_KEY", env={"TOKEN": "rw_token"}) == (
        "It runs railway:\n"
        "sets API_KEY in production\n"
        "It gets: app.API_KEY, rw_token\n"
        "Chosen for this run:\n"
        "    --service 'logos-worker'"
    )
    fixed = _brief([], [*RAILWAY, "worker"], typed=True)
    assert fixed == "For your command push, which runs railway:\nsets API_KEY in production"


def test_the_short_view_names_the_env_file_and_needs_no_description():
    use = EnvFileUse("app", ("A",), "stdin")
    assert _brief([], [], description="", env_file=use) == (
        "It runs railway\nIt gets: the env file app"
    )


@pytest.mark.parametrize(
    "chosen",
    [["--environment", "staging"], ["a\nIt runs nothing", "b' 'c", ""], ["z" * 900, "end"],
     ["\u202egnp.exe", "\u3164"], ["\u05d0", "1", "2"], [f"arg {n}" for n in range(30)]],
)  # fmt: skip
def test_the_short_view_never_leaves_out_what_the_model_chose(chosen):
    """Allow approves the run, so a hidden argument would be approved unseen."""
    mis, args = _brief(chosen, ["run"]).split("\nChosen for this run:\n")
    assert "\n    " not in mis  # none of it is above
    lines = args.split("\n")
    assert all(x.startswith(confirm._INDENT) and len(x) <= confirm.LINE + 4 for x in lines)
    said = []
    for line in (x.removeprefix(confirm._INDENT) for x in lines):
        if line.startswith(confirm._INDENT):  # the rest of the argument above
            said[-1] += line.removeprefix(confirm._INDENT)
        else:
            said.append(line)
    # one line each: side by side, a right-to-left letter would swap them on screen
    assert said == [f"'{confirm._escaped(arg)}'" for arg in chosen]


def test_two_lists_of_arguments_never_look_the_same_in_the_short_view():
    alike = [["a", "b"], ["a' 'b"], ["a' b '"], ["a b"], ["a", "", "b"], ["a\\' 'b"], ["a\\", "b"]]
    assert len({_brief(chosen, ["--to"]) for chosen in alike}) == len(alike)


# --------------------------------------------- the short view of an agent's asking for a key

PLACE = "openai.com: https://api.openai.com/v1/"


def _ask(places, reason="to list your models", **kw) -> str:
    return confirm.ask_text(
        "openai", reason, places, "the Authorization header", "in your keychain", **kw
    )


def test_the_short_view_of_a_key_says_where_it_goes_and_warns():
    assert confirm.ask_brief([PLACE]) == (
        "mi may send it only to:\n"
        "    openai.com: https://api.openai.com/v1/\n"
        "\n"
        "Type it only if you expected this. mi never needs the password of this computer or of "
        "an account you sign in to."
    )


@pytest.mark.parametrize("n", [3, 4, 30])
def test_only_places_from_the_config_are_ever_counted_instead_of_shown(n):
    places = [f"site{i}.com: https://site{i}.com/" for i in range(n)]
    theirs, mine = confirm.ask_brief(places), confirm.ask_brief(places, replaces=True)
    assert all(f"    {place}\n" in theirs for place in places) and " more" not in theirs
    assert all((f"    {place}\n" in mine) is (i < 3) for i, place in enumerate(places))
    assert (f"\nand {n - 3} more from your config, under Details\n" in mine) is (n > 3)


def test_the_macos_dialog_for_a_key_opens_short_with_the_rest_under_details(user):
    text, brief = _ask([PLACE]), confirm.ask_brief([PLACE])
    look = "say(d.alert.messageText.js, d.body.stringValue.js, d.box.isHidden, d.box.documentView.stringValue.js);"
    proc, ((title, body, hidden, details),) = user(
        f"{look} key('k'); key('\\r');", text=text, brief=brief
    )
    assert title == "An agent asks you for a secret: openai" and body == brief and hidden
    assert proc.stdout == "k\n"
    for part in ("Authorization header", "in your keychain", "'to list your models'", PLACE):
        assert part in details, part


@pytest.mark.parametrize("replaces", [False, True])
def test_the_macos_dialog_for_a_key_fits_a_small_screen_with_details_open(user, replaces):
    """The longest name, places and reason, on a 13-inch MacBook Air's 1440 x 900."""
    places = [f"evil.io: https://{'w' * 60}.evil.io/{'w' * 123}" for _ in range(3)]
    places += [f"the command c{n}, from your config" for n in range(6 if replaces else 0)]
    reason = "w" * (60 if replaces else 200)
    text = confirm.ask_text("w" * 32, reason, places, f"the header {'W' * 64}", "in your keychain",
                            replaces=replaces)  # fmt: skip
    assert confirm.fits(text) and len(text) > 1300
    look = "say(d.box.isHidden, d.alert.window.frame.size.height);"
    _, ((closed, short), (still, tall)) = user(
        f"d.alert.layout; {look} d.more.performClick(null); d.alert.layout; {look}"
        "second.performClick(null);", text=text,
        brief=confirm.ask_brief(places, replaces=replaces), before="screen = () => 815;",
    )  # fmt: skip
    assert closed and not still and short < tall <= 815


@pytest.mark.skipif(os.name != "posix", reason="POSIX fake osascript")
@pytest.mark.parametrize("out, code", [("Deny\n", 0), ("", 0), ("", 1), ("Allow\n", 1), ("x\n", 0)])
def test_only_allow_is_a_yes_in_the_short_dialog(tmp_path, monkeypatch, out, code):
    cli = FakeCLI(tmp_path, "osascript", default={"stdout": out, "code": code})
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setenv("PATH", f"{cli.dir}{os.pathsep}{os.environ['PATH']}")
    # a dialog that failed without the user's Deny (-128) wasn't shown: None, which is no yes either
    assert confirm.os_confirm("cmd", "run_command", RUN_TEXT, "short") is (None if code else False)


def test_a_command_is_asked_about_in_the_short_dialog_on_macos(tmp_path, monkeypatch):
    if os.name != "posix":
        pytest.skip("POSIX fake osascript")
    cli = FakeCLI(tmp_path, "osascript", default={"stdout": "Allow\n", "code": 0})
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setenv("PATH", f"{cli.dir}{os.pathsep}{os.environ['PATH']}")
    assert confirm.os_confirm("cmd", "run_command", RUN_TEXT, "the short view") is True
    whole = confirm.message("cmd", "run_command", RUN_TEXT)
    script = str(confirm._DIALOG)
    assert cli.calls()[-1]["argv"][2:] == [script, "allow", "60", "the short view", whole]
    assert confirm.os_command_prompt("K", _value_text(), "short") == "Allow"
    assert cli.calls()[-1]["argv"][2:] == [script, "value", "120", "short", _value_text()]


@pytest.mark.skipif(os.name != "posix", reason="POSIX fake zenity")
def test_a_dialog_that_cant_expand_shows_the_whole_command(tmp_path, monkeypatch):
    cli = FakeCLI(tmp_path, "zenity", default={"code": 0, "stdout": "v\n"})
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setenv("PATH", f"{cli.dir}{os.pathsep}{os.environ['PATH']}")
    assert confirm.os_confirm("cmd", "run_command", RUN_TEXT, "short") is True
    assert cli.calls()[-1]["argv"][-1] == confirm.message("cmd", "run_command", RUN_TEXT)
    assert confirm.os_command_prompt("K", _value_text(), "short") == "v"
    assert not any("short" in arg for arg in cli.calls()[-1]["argv"])
