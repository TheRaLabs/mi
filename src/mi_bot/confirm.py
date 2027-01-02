"""Per-use confirmation with an OS dialog.

The dialog text is built by mi from config names and the already-validated destination
host, never from model output, and it reaches the OS through argv or environment
variables rather than being spliced into a script, so a hostname cannot inject markup or
AppleScript.

Returns True (allowed), False (denied or timed out), or None (no dialog available here,
e.g. a headless Linux box), which the task reports as `needs_user`.

A command's run dialog (docs/sdlc/push-one-secret/spec.md P5) is the exception: it shows
model-chosen arguments, after they passed the command's rules. `command_text` numbers each
one on its own line, escaped, in lines of 60 characters, and the dialog goes only to a
backend that shows text as it is given: never kdialog, which decodes escapes and elides
wide lines. So does a command's value dialog (P6), which shows the same text, with zenity's
`--entry` escapes undone in advance.

On macOS both of them open short (`command_brief`): what the command is for, the secrets it
gets, and every argument the model chose, whole. The rest, which config fixed, is one click
away under Details (dialog.js). Elsewhere the dialog can't expand, so it shows the whole text.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import threading
import time
import unicodedata
from contextvars import ContextVar
from pathlib import Path
from typing import Protocol

from mi_bot import signals, waiting

TIMEOUT = 60  # [limits] confirm_seconds is another
LOOK = 0.25  # seconds between two looks at whether the agent still waits
LAST = 5  # seconds that the program has beyond its own limit

_DIALOG = Path(__file__).with_name("dialog.js")


def _dialog(kind: str, seconds: int, brief: str, text: str) -> list[str]:
    """The argv of mi's own macOS dialog. dialog.js says what each part is."""
    return ["osascript", "-l", "JavaScript", str(_DIALOG), kind, str(seconds), brief, text]


_APPLESCRIPT = [
    "on run argv",
    'display dialog (item 1 of argv) with title "mi" buttons {"Deny", "Allow"} '
    'default button "Deny" cancel button "Deny" with icon caution giving up after SECONDS',
    "return button returned of result",
    "end run",
]

_POWERSHELL = (
    "try { Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop; "
    "$r = [System.Windows.Forms.MessageBox]::Show($env:MI_CONFIRM_TEXT, 'mi', 'YesNo', "
    "'Warning', 'Button2'); if ($r -eq 'Yes') { exit 0 } else { exit 1 } } catch { exit 2 }"
)


def message(secret: str, tool: str, destination: str) -> str:
    if tool == "run_command":  # a command's run dialog: `destination` is command_text's
        return f'mi wants to run the command "{secret}":\n\n{destination}\n\nAllow this run?'
    if tool == "allow":  # both are lockcli.py's
        return f"{secret}\n\n{destination}\n\nAllow it?"
    if tool == "change":  # `secret` is change_title's, `destination` is change_text's
        return f"{secret}\n\n{destination}\n\nAllow this request?"
    if tool == "mcp_server":  # `destination` is its name in the config
        return (f'mi wants to give the secret "{secret}"\nto your MCP server {destination}, which keeps '
                "it for as long\nas your agent uses that server.\n\nAllow it?")  # fmt: skip
    if tool == "script":  # `destination` is the command line, which an agent wrote
        destination = _escaped(destination)  # first, since that can make it ten times as long
        more = (
            f"\n... and {len(destination) - MAX_COMMAND:,} more characters"
            if len(destination) > MAX_COMMAND
            else ""
        )
        shown = "\n".join(_lines(destination[:MAX_COMMAND], "")) + more
        return (f'mi wants to let a command use the secret "{secret}"\nfor as long as it runs, without showing it '
                f"the value:\n\n{shown}\n\nAllow it?")  # fmt: skip
    # a path, which an agent may have named: see `plain`. A task's question says envfile_set
    if tool.startswith(("envfile ", "envfile_")):
        destination = "\n".join(_lines(destination, ""))
    return (
        f'mi wants to use the secret "{secret}"\n'
        f"for: {tool}\nto: {destination}\n\nAllow it for this task?"
    )


class Gone(Protocol):
    def is_set(self) -> bool: ...


# Set when the agent gives up its call. Then the question about it goes, so that nobody answers it
# for nothing and the next one isn't kept waiting
gone: ContextVar[Gone | None] = ContextVar("gone", default=None)


class Waiting:
    """`gone` for one call: whether the agent cancelled it, or has left altogether (`left`). A call whose
    agent had left while it asked the user is over, so that ends it too: a yes may come all the same. `heard`:
    the call looks at `cancel` after each answer. Of one that doesn't, no answer counts any more (Service.in_turn)."""

    def __init__(self, cancel: threading.Event, left: Gone | None, heard: bool = False):
        self._cancel, self._left, self.heard = cancel, left, heard

    def is_set(self) -> bool:
        if self._left is not None and self._left.is_set():
            self._cancel.set()
        return self._cancel.is_set()


_open: set[subprocess.Popen] = set()  # the programs that show a question now
_opening = threading.Lock()  # held while one is started


def close_all() -> None:
    """mi ends, and its questions with it: an answer to one would tell nobody anything. Who waits for one has
    been told before (`gone`), so none is started after this."""
    with _opening:
        for proc in _open:
            proc.kill()


def can_ask(*, exactly: bool = True) -> bool:
    """Whether a dialog can be shown here, as far as mi can tell without showing one: macOS and Windows say no
    only when it is tried. `exactly`: one that shows text as it is given, which kdialog doesn't."""
    if sys.platform in ("darwin", "win32"):
        return True
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return False
    return bool(shutil.which("zenity") or (not exactly and shutil.which("kdialog")))


def _run(
    argv: list[str], env: dict[str, str] | None = None, timeout: int = TIMEOUT + LAST
) -> subprocess.CompletedProcess:
    """Show one question, and wait for the answer. Every dialog of mi's comes through here, so here each
    waits until the user has no other one in front of them."""
    left = gone.get()

    def over() -> bool:
        return left is not None and left.is_set()

    with waiting.turn(over) as turn:
        turn.take()
        ends = time.monotonic() + timeout
        # In mi's first thread a signal raises wherever mi is, and where nobody would end the program. So it waits
        # for the next look
        with signals.held() as told:
            with _opening:
                if over() or told:
                    raise subprocess.TimeoutExpired(argv, 0)
                proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, text=True, env=env)  # fmt: skip
                _open.add(proc)
            try:
                with proc:
                    while True:
                        try:
                            out, err = proc.communicate(timeout=LOOK)
                            # The program has its own limit, LAST seconds before this one, and then says no. Or it
                            # was ended from here (`close_all`)
                            late = time.monotonic() > ends - LAST - 0.5
                            turn.unanswered = late or proc.returncode < 0 or over()
                            return subprocess.CompletedProcess(argv, proc.returncode, out, err)
                        except subprocess.TimeoutExpired:
                            if time.monotonic() < ends and not over() and not told:
                                continue
                            turn.unanswered = True
                            proc.kill()
                            raise subprocess.TimeoutExpired(argv, timeout) from None
                        except BaseException:
                            proc.kill()
                            raise
            finally:
                with _opening:
                    _open.discard(proc)


def _mac_answer(proc: subprocess.CompletedProcess) -> bool | None:
    """-128 is the user's Deny. Any other failure means no dialog could be shown: nobody is at a
    screen here (ssh, a daemon), which has another way out than asking them again."""
    if proc.returncode != 0:
        return False if "-128" in (proc.stderr or "") else None
    return proc.stdout.strip() == "Allow"


def os_confirm(
    secret: str, tool: str, destination: str, brief: str = "", *, seconds: int = TIMEOUT
) -> bool | None:
    """`brief`: a command's short view (`command_brief`), where a dialog can expand. A change's
    is what is shown where one can't, too: its whole text may be too long for that."""
    if tool == "change" and brief and sys.platform != "darwin":
        destination = brief
    text, limit = message(secret, tool, destination), seconds + LAST
    try:
        if sys.platform == "darwin" and brief:
            return _mac_answer(_run(_dialog("allow", seconds, brief, text), timeout=limit))
        if sys.platform == "darwin":
            argv = ["osascript"]
            for line in _APPLESCRIPT:
                argv += ["-e", line.replace("SECONDS", str(seconds))]
            return _mac_answer(_run([*argv, text], timeout=limit))
        if sys.platform == "win32":
            env = {**os.environ, "MI_CONFIRM_TEXT": text}
            proc = _run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", _POWERSHELL],
                env,
                timeout=limit,
            )
            # 2: it couldn't be shown (a service, ssh), which isn't the user's no
            return {0: True, 1: False}.get(proc.returncode)
        if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            return None
        if shutil.which("zenity"):
            # --default-cancel: Deny is the default, as on macOS and Windows
            argv = ["zenity", "--question", "--no-markup", "--default-cancel", "--title=mi",
                    f"--timeout={seconds}"]  # fmt: skip
            return _run([*argv, "--text", text], timeout=limit).returncode == 0
        # kdialog decodes \\ and \n and elides wide lines: never for a dialog with a command line in it or
        # a change, which must show a model's or an agent's words exactly (P5)
        if shutil.which("kdialog") and tool not in ("run_command", "change", "script"):
            return (
                _run(["kdialog", "--title", "mi", "--yesno", text], timeout=limit).returncode == 0
            )
        return None
    except subprocess.TimeoutExpired:
        return False
    except OSError:  # the program that shows it isn't there
        return None


LINE = 60  # no dialog backend has to wrap or elide a line this short
MAX_COMMAND = 600  # of one that `mi with` runs: it may do anything, so its start says what it is
MAX_TEXT, MAX_LINES = 1500, 40  # a run dialog shows the whole command, or isn't shown
_INDENT = "    "  # a continuation line: as wide as a number's prefix, and no number
# printable to Python, and blank on screen: the Hangul fillers and Braille's empty cell
_BLANK = {0x115F, 0x1160, 0x2800, 0x3164, 0xFFA0}
# marks that show as nothing: the grapheme joiner, Khmer's inherent vowels, and what selects
# a character's variant (an emoji's is left alone)
_UNSEEN = {0x034F, 0x17B4, 0x17B5, *range(0x180B, 0x1810), *range(0xFE00, 0xFE10),
           *range(0xE0100, 0xE01F0)}  # fmt: skip
_ESCAPES = {"\\": "\\\\", "'": "\\'", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def command_text(
    path: str,
    argv: list[str],
    stdin: str | None,
    env: dict[str, str],
    env_file=None,
    *,
    real_home: bool = False,
    typed: bool = False,
) -> str:
    """What a command's run dialog shows: the program, every argument numbered on its own
    line between quotes, then what mi hands the program. mi builds all of it; only the
    arguments come from the model, and they are escaped so none can fake or hide a line.
    Lines longer than 60 characters are split, and a continuation carries no number.
    `typed`: stdin is the value the dialog asks for (P6), not a secret named `stdin`."""
    lines = _lines(_escaped(path), "")
    for n, arg in enumerate(argv, 1):
        lines += _lines(f"'{_escaped(arg)}'", f"{n:>2}  ")
    if typed:
        lines.append("stdin: the value you type here")
    elif stdin is not None:
        lines += _lines(f"stdin: the value of {stdin}", "")
    for var, secret in env.items():
        lines += _lines(f"env: {var} from {secret}", "")
    if env_file is not None and env_file.via == "stdin":
        lines += _lines(f"stdin: the env file {env_file.file}", "")
    elif env_file is not None:
        keys = ", ".join(env_file.keys) if env_file.keys else "every key"
        lines += _lines(f"env: {keys} {'from' if env_file.keys else 'of'} the env file "
                        f"{env_file.file}", "")  # fmt: skip
    if real_home:
        lines.append("HOME: yours, so the program has your logins")
    return "\n".join(lines)


MAX_WORDS = 200  # of an agent's own words in a dialog


def command_brief(spec, prefix: list[str], chosen: list[str], *, typed: bool = False) -> str:
    """The short view of a command's dialog, whose Details have the whole text. Of the command
    it leaves out only what config fixed: what the model chose for this run is here, whole and
    escaped, or Allow would approve something the dialog didn't show. It is indented, so it
    can't pass for a line of mi's, and each argument has a line of its own: on one line, a
    right-to-left letter would change the order they are drawn in."""
    program = _escaped(os.path.basename(spec.path))
    runs = f"For your command {spec.name}, which runs {program}" if typed else f"It runs {program}"
    # the description's first clause: what follows tells the model how to call it
    does = re.split(r"[.;:]\s|\n", spec.description.strip(), maxsplit=1)[0].rstrip(".;: ")
    does = does if len(does) <= MAX_WORDS else does[:MAX_WORDS] + "..."
    lines = [f"{runs}:", _escaped(does)] if does else [runs]
    gets = [spec.stdin, *spec.env.values(), spec.env_file and f"the env file {spec.env_file.file}"]
    if gets := list(dict.fromkeys(filter(None, gets))):
        lines.append(f"It gets: {', '.join(gets)}")
    if chosen:
        # the option the first one answers, such as --service, when config ends with it
        first = f"{_escaped(prefix[-1])} " if prefix and prefix[-1].startswith("-") else ""
        lines.append("Chosen for this run:")
        for n, arg in enumerate(chosen):
            shown = f"{'' if n else first}'{_escaped(arg)}'"
            lines += [_INDENT + x for x in _lines(shown, "", words=True)]
    return "\n".join(lines)


def remote_text(spec, line: str) -> tuple[str, str]:
    """What the dialog before a run on another machine shows (docs/sdlc/ssh/spec.md S3): the line exactly
    as it is sent, where, and as whom. All of it is in the short view too: the agent chose all of it."""
    # not between quotes of mi's, so its own need no escape, and quoted() writes no lone backslash that
    # could pass for one of these. In letters that run right to left, two words would swap places
    shown = "".join(
        f"\\u{ord(c):04x}" if unicodedata.bidirectional(c) in ("R", "AL", "AN") else c
        for c in _escaped(line, keep="'\\")
    )
    where = _lines(f"On {spec.ssh.host}, as the user {spec.ssh.user}:", "", words=True)
    brief = "\n".join([*where, *(_INDENT + x for x in _lines(shown, "", words=True))])
    more = _lines(f"mi signs in on port {spec.ssh.port} with {spec.ssh.secret}", "", words=True)
    return "\n".join([brief, *more]), brief


MAX_BODY = 20_000  # characters of a change's body that Details can hold
SHORT_BODY = 10  # lines of it a dialog with Details opens with


def change_title(carried: list[str], in_play: list[str], client: str = "") -> str:
    """The first line of a change's dialog: the keys it uses, or those the task used before."""
    whose = f", for your client {client}" if client else ""
    if carried:
        return f"mi wants to make a change with {', '.join(carried)}{whose}:"
    return f"mi wants to make a change, in a task that has used {', '.join(in_play)}{whose}:"


def change_text(
    title: str, method: str, url: str, headers: dict[str, str], body: list[str], hidden: int = 0
) -> tuple[str, str] | None:
    """What the dialog before a change shows (docs/sdlc/direct-calls/spec.md A4): the request as
    it will be sent, but for the keys, which are only named. The method, the URL and the
    headers are whole, or there is no dialog: None. A body too long for a dialog is cut.

    Returns (the whole text, the short one): the short one, "" when nothing was cut, is what
    a dialog that can't scroll shows, and what one that can opens with. The agent's words are
    escaped, and the body's lines indented, so none can pass for a line of mi's. `body` is by
    line: a newline inside one of them is shown as `\\n`."""
    head = _lines(f"{method} {_escaped(url)}", "")
    for name, value in headers.items():
        head += _lines(f"header {_escaped(name)}: {_escaped(value)}", "")
    tail = [f"and {hidden} hidden field(s) the page adds"] if hidden else []
    label = "body" if body else "" if hidden else "no body"
    return _whole_or_cut(title, head, label, body, tail)


def query_text(
    database: str, sql: str, values: list[str | None], reason: str = ""
) -> tuple[str, str, str]:
    """What the dialog before a query shows (next-asks Q1): its title, and the SQL as
    `change_text` shows a body. The agent's reason, and the values for $1 and on, whole or counted,
    come before it, since the SQL could end in lines that look like them."""
    title = f"mi wants to read the database {database}, and can change nothing in it:"
    given = [f"${n} = {'NULL' if v is None else in_quotes(v)}" for n, v in enumerate(values, 1)]
    counted = [f"with {len(values)} value(s) for it, too long to show here"]
    why = ["Why, in the agent's own words:", *quoted(reason)] if reason else []
    body, whole = sql.split("\n"), [x for v in given for x in _lines(v, "")]
    shown = _whole_or_cut(title, [*why, *whole], "SQL", body, [])
    return title, *(shown or _whole_or_cut(title, [*why, *counted], "SQL", body, []))


def mail_text(mailbox: str, folder: str, asks: dict[str, str]) -> tuple[str, str, str]:
    """What the dialog before a look into a mailbox shows (docs/sdlc/mail/spec.md): its title, and what
    is asked for, each of an agent's words on a line of its own."""
    title = f"mi wants to read the mailbox {mailbox}, and can change nothing in it:"
    lines = _lines(f"folder {_escaped(folder)}", "") if folder else []
    for name, words in asks.items():
        lines += _lines(f"{name} {in_quotes(words)}", "", words=True)
    return title, "\n".join(lines), ""


def draft_text(
    mailbox: str, folder: str, to: list[str], cc: list[str], subject: str, text: str, answers: str
) -> tuple[str, str, str] | None:
    """What the dialog before a draft shows: every address and the subject whole, which mail it `answers`, if any, and
    the text as `change_text` shows a body. None if the addresses don't fit."""
    title = f"mi wants to leave a draft in {mailbox}, and sends nothing:"
    head = _lines(f"folder {_escaped(folder)}", "")
    for label, people in (("to", to), ("cc", cc)):
        for person in people:
            head += _lines(f"{label} {_escaped(person)}", "")
    head += _lines(f"subject {in_quotes(subject)}", "", words=True)
    if answers:
        head += _lines(f"answers {_escaped(answers)}", "", words=True)
    shown = _whole_or_cut(title, head, "text", text.split("\n"), [])
    return (title, *shown) if shown else None


def _whole_or_cut(
    title: str, head: list[str], label: str, body: list[str], tail: list[str]
) -> tuple[str, str] | None:
    """`change_text`'s two texts. `head` and `tail` are whole in both, or there is no dialog."""
    lines, sizes = _body_lines(body)
    size = len("\n".join(body))
    label = [f"{label}, {size:,} characters:"] if body else [label] if label else []

    def whole(body_lines: list[str], more: list[str]) -> str:
        return "\n".join([*head, *label, *body_lines, *more, *tail])

    def shown(text: str) -> bool:
        return fits(message(title, "change", text))

    can_expand = sys.platform == "darwin"
    most = SHORT_BODY if can_expand else MAX_LINES
    if shown(whole(lines, [])) and len(lines) <= most:
        return whole(lines, []), ""

    def rest(kept: int) -> list[str]:
        if can_expand:
            return ["(the rest of it is under Details)"]
        return [f"(cut here: {sum(sizes[kept:]):,} more characters aren't shown)"]

    kept = 0
    if not shown(whole([], rest(0))):
        return None
    while kept < most and shown(whole(lines[: kept + 1], rest(kept + 1))):
        kept += 1
    full, over = lines, []
    if size > MAX_BODY:
        room, held = MAX_BODY, []
        for line in body:
            held.append(line[:room])
            room -= len(line) + 1
            if room <= 0:
                break
        full, _ = _body_lines(held)
        over = [f"(cut here: {size - MAX_BODY:,} more characters aren't shown)"]
    return whole(full, over), whole(lines[:kept], rest(kept))


def _body_lines(body: list[str]) -> tuple[list[str], list[int]]:
    """A body's lines for a dialog, escaped and indented, and how many characters of it each
    shows. A line that continues the one before is indented further."""
    lines, sizes = [], []
    for line in body:
        for n, part in enumerate(_lines(_escaped(line), "", words=True)):
            lines.append(_INDENT + part)
            sizes.append(len(part) - (len(_INDENT) if n else 0))
    return lines, sizes


def value_text(label: str, details: str, task: str = "", heading: str = "The task") -> str:
    """What a command's value dialog shows (P6): what the value is for, then the whole
    command as the run dialog shows it, then `task`, what the agent asked mi to do, or why
    (`heading` says which), as its own words (ask-for-a-key K5.4). `label` is a variable name,
    checked at load."""
    said, why = task.strip(), []
    if said:
        cut = f" (its first {MAX_WORDS} characters)" if len(said) > MAX_WORDS else ""
        why = [f"{heading}, in the agent's own words{cut}:", *quoted(said[:MAX_WORDS]), ""]
    return "\n".join([f"Type the value for {label}", "", details, "", *why, "(hidden as you type)"])


def in_quotes(words: str) -> str:
    """A few of an agent's own words, inside a line of mi's."""
    return f"'{_escaped(words)}'"


def quoted(words: str) -> list[str]:
    """An agent's own words, for a dialog: escaped, between quotes, in short lines, so they
    can't pass for mi's or hide part of the dialog."""
    return [_INDENT + line for line in _lines(in_quotes(words), "", words=True)]


def ask_text(
    name: str, reason: str, places: list[str], sent_as: str, kept: str, *, replaces: bool = False
) -> str:
    """What request_secret's dialog shows (docs/sdlc/ask-for-a-key/spec.md K1.2): the key,
    every place mi may send it, how, where it is kept, then the agent's reason as its own
    words. `name` and `places` were checked to be plain, or come from the user's config."""
    lines = [f"An agent asks you for {'a new value for' if replaces else 'a secret'}: {name}", ""]
    lines.append("mi may send it only to:")
    for place in places:
        lines += [_INDENT + line for line in _lines(_escaped(place), "")]
    if sent_as:
        lines += _lines(f"as: {sent_as}", "", words=True)
    lines += [f"kept: {kept}", "", "Why, in the agent's own words:", *quoted(reason), ""]
    lines += [
        "Type it only if you expected this. mi never needs the",
        "password of this computer or of an account you sign in to.",
        "(hidden as you type)",
    ]
    return "\n".join(lines)


MAX_PLACES = 3  # as many as an agent may name (asking.MAX_URLS)


def ask_brief(places: list[str], *, replaces: bool = False) -> str:
    """The short view of `ask_text`, which is under Details: where the key may go, since
    typing it approves that, and the warning. Every place an agent names is here, whole. When
    a key is replaced they are the user's own config's, or the few approved before for a key
    in memory, so a long list is counted. The agent's reason isn't here: it could be written
    to talk the user into typing a password."""
    shown = places[:MAX_PLACES] if replaces else places
    lines = ["mi may send it only to:"]
    for place in shown:
        lines += [_INDENT + line for line in _lines(_escaped(place), "")]
    if more := len(places) - len(shown):
        lines.append(f"and {more} more from your config, under Details")
    lines += ["", "Type it only if you expected this. mi never needs the password of this "
              "computer or of an account you sign in to."]  # fmt: skip
    return "\n".join(lines)


def plain(path: str) -> bool:
    """Whether every dialog shows `path` as it is: nothing `_escaped` would change, but for a
    quote, and for Windows' own separator (kdialog and zenity decode a backslash)."""
    path = path.replace("'", "")
    path = path.replace("\\", "") if sys.platform == "win32" else path
    return _escaped(path) == path


def fits(text: str) -> bool:
    """Whether a dialog's whole text is short enough to show."""
    return len(text) <= MAX_TEXT and text.count("\n") < MAX_LINES


def _escaped(text: str, keep: str = "") -> str:
    """`keep`: what is shown as it is, though it has an escape."""
    out, marks, before = [], 0, ""
    for ch in text:
        # accents drawn over the character before: real text has one or two, and a tall
        # enough stack covers the lines above it
        marks = marks + 1 if unicodedata.category(ch)[0] == "M" else 0
        emoji = ord(ch) == 0xFE0F and before == "So"
        before = unicodedata.category(ch)
        if marks > 2 or (ord(ch) in _UNSEEN and not emoji):
            out.append(f"\\u{ord(ch):04x}" if ord(ch) < 0x10000 else f"\\U{ord(ch):08x}")
        elif ch in _ESCAPES and ch not in keep:
            out.append(_ESCAPES[ch])
        elif ch.isprintable() and ord(ch) not in _BLANK:
            out.append(ch)
        else:  # control, format (bidi, zero-width) and separator characters
            code = ord(ch)
            out.append(f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}" if code < 0x10000
                       else f"\\U{code:08x}")  # fmt: skip
    return "".join(out)


def _lines(text: str, first: str, *, words: bool = False) -> list[str]:
    """`text` in lines of LINE characters: the first after `first`, the rest indented.
    `words`: end a line after its last space instead, if that leaves it at least half full,
    so that no text makes many short lines. The space stays, so nothing shown is lost."""
    size, parts, at = LINE - len(_INDENT), [], 0
    while len(text) - at > size:
        space = text.rfind(" ", at + size // 2, at + size) if words else -1
        cut = space + 1 or at + size
        parts.append(text[at:cut])
        at = cut
    head, *rest = [*parts, text[at:]]
    return [first + head] + [_INDENT + line for line in rest]


# A value typed into a hidden field: for `mi envfile set` with no terminal. The text shown is
# built by mi from a key name and a file path, and reaches the OS through argv or the
# environment, as above. The answer comes back on the dialog's stdout, never through argv.
HIDDEN_TIMEOUT = 120  # the value dialog's own limit; the process is given a little more


class PromptCancelled(Exception):
    """The user cancelled the value dialog, or let it time out."""


class PromptsDiffer(Exception):
    """The value was typed twice at a terminal, and the two differ."""


class PromptCut(Exception):
    """What was pasted at a terminal has more than one line, and mi takes one (hidden.py)."""

    def __init__(self) -> None:
        super().__init__(
            "what you pasted has more than one line, and mi takes one. Copy it again without the line break"
        )


_POWERSHELL_HIDDEN = (
    "$c = Get-Credential -UserName 'value' -Message $env:MI_PROMPT_TEXT; "
    "if ($c) { [Console]::Out.Write($c.GetNetworkCredential().Password); exit 0 } else { exit 1 }"
)


def _zenity_entry_text(text: str) -> str:
    """`text` as zenity --entry needs it to show `text`: it runs g_strcompress, which
    decodes backslash escapes, then reads `_` as a mnemonic. Doubling both undoes each."""
    return text.replace("\\", "\\\\").replace("_", "__")


def os_command_prompt(label: str, text: str, brief: str = "") -> str | None:
    """A command's value dialog (P6), or `request_secret`'s: `text` shown exactly, or no dialog
    (None). `brief`: its short view (`command_brief`, `ask_brief`), where a dialog can expand."""
    return os_secret_prompt(text, verbatim=True, brief=brief)


def os_envfile_prompt(key: str, file: str, reason: str = "") -> str | None:
    """The dialog for an env-file key's value. A path is escaped unless every dialog shows it
    as it is: an agent may have named the folder. Its `reason` is shown only by a dialog that shows it exactly, and whole;
    otherwise the question is asked without it."""
    asked = [
        f"Type the value for {key}",
        *_lines(f"in {file if plain(file) else _escaped(file)}", ""),
    ]
    end = "(hidden as you type)"
    if reason:
        text = "\n".join([*asked, "", "Why, in the agent's own words:", *quoted(reason), "", end])
        if fits(text) and (value := os_secret_prompt(text, verbatim=True)) is not None:
            return value
    text = "\n".join([*asked, end])
    if not fits(text):
        return None
    # an escape needs a dialog that doesn't decode it
    return os_secret_prompt(text) if plain(file) else os_secret_prompt(text, verbatim=True)


def os_secret_prompt(text: str, *, verbatim: bool = False, brief: str = "") -> str | None:
    """The value typed; None if there is no dialog here. Raises PromptCancelled when the
    user cancels or the dialog times out, so that isn't reported as "no dialog".
    `verbatim`: the dialog must show `text` exactly, as a command's does (P5): kdialog,
    which decodes escapes, is never used. zenity's decoding is always undone in advance, or
    `my_app` would show as `myapp`."""
    limit = HIDDEN_TIMEOUT + LAST
    try:
        if sys.platform == "darwin":
            proc = _run(_dialog("value", HIDDEN_TIMEOUT, brief, text), timeout=limit)
        elif sys.platform == "win32":
            env = {**os.environ, "MI_PROMPT_TEXT": text}
            argv = ["powershell", "-NoProfile", "-Command", _POWERSHELL_HIDDEN]
            proc = _run(argv, env, timeout=limit)
        elif not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            return None
        elif shutil.which("zenity"):
            # --entry, so the dialog says what the value is for: a bare password prompt
            # could collect a login password the user typed by habit
            argv = ["zenity", "--entry", "--hide-text", "--title=mi",
                    f"--text={_zenity_entry_text(text)}",
                    f"--timeout={HIDDEN_TIMEOUT}"]  # fmt: skip
            proc = _run(argv, timeout=limit)
        elif shutil.which("kdialog") and not verbatim:
            proc = _run(["kdialog", "--title", "mi", "--password", text], timeout=limit)
        else:
            return None
    except OSError:
        return None
    except subprocess.TimeoutExpired:
        raise PromptCancelled() from None
    if proc.returncode != 0:
        # macOS: -128 is the user's Cancel (or a give-up); anything else, such as -1713 with
        # no GUI session, means no dialog could be shown, which needs the terminal instead
        if sys.platform == "darwin" and "-128" not in (proc.stderr or ""):
            return None
        raise PromptCancelled()
    # the dialog's own line break, and any that a paste brought along at an end
    return proc.stdout.strip("\r\n")
