"""Per-use confirmation with an OS dialog.

The dialog text is built by mi from config names and the already-validated destination
host, never from model output, and it reaches the OS through argv or environment
variables rather than being spliced into a script, so a hostname cannot inject markup or
AppleScript.

Returns True (allowed), False (denied or timed out), or None (no dialog available here,
e.g. a headless Linux box), which the task reports as `needs_user`.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys

TIMEOUT = 60

_APPLESCRIPT = [
    "on run argv",
    'display dialog (item 1 of argv) with title "mi" buttons {"Deny", "Allow"} '
    'default button "Deny" cancel button "Deny" with icon caution giving up after 60',
    "return button returned of result",
    "end run",
]

_POWERSHELL = (
    "Add-Type -AssemblyName System.Windows.Forms; "
    "$r = [System.Windows.Forms.MessageBox]::Show($env:MI_CONFIRM_TEXT, 'mi', 'YesNo', "
    "'Warning', 'Button2'); if ($r -eq 'Yes') { exit 0 } else { exit 1 }"
)


def message(secret: str, tool: str, destination: str) -> str:
    return (
        f'mi wants to use the secret "{secret}"\n'
        f"for: {tool}\nto: {destination}\n\nAllow it for this task?"
    )


def _run(
    argv: list[str], env: dict[str, str] | None = None, timeout: int = TIMEOUT + 5
) -> subprocess.CompletedProcess:
    return subprocess.run(
        argv,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
        stdin=subprocess.DEVNULL,
        check=False,
    )


def os_confirm(secret: str, tool: str, destination: str) -> bool | None:
    text = message(secret, tool, destination)
    try:
        if sys.platform == "darwin":
            argv = ["osascript"]
            for line in _APPLESCRIPT:
                argv += ["-e", line]
            proc = _run([*argv, text])
            return proc.returncode == 0 and proc.stdout.strip() == "Allow"
        if sys.platform == "win32":
            env = {**os.environ, "MI_CONFIRM_TEXT": text}
            proc = _run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", _POWERSHELL], env
            )
            return proc.returncode == 0
        if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            return None
        if shutil.which("zenity"):
            argv = ["zenity", "--question", "--no-markup", "--title=mi", f"--timeout={TIMEOUT}"]
            return _run([*argv, "--text", text]).returncode == 0
        if shutil.which("kdialog"):
            return _run(["kdialog", "--title", "mi", "--yesno", text]).returncode == 0
        return None
    except (OSError, subprocess.TimeoutExpired):
        return False


# A value typed into a hidden field: for `mi envfile set` with no terminal. The text shown is
# built by mi from a key name and a file path, and reaches the OS through argv or the
# environment, as above. The answer comes back on the dialog's stdout, never through argv.
_APPLESCRIPT_HIDDEN = [
    "on run argv",
    'set r to display dialog (item 1 of argv) with title "mi" default answer "" with hidden '
    'answer buttons {"Cancel", "Set"} default button "Set" cancel button "Cancel" '
    "giving up after 120",
    # a dialog that gives up returns success with whatever is in the field: make it a cancel
    "if gave up of r then error number -128",
    "return text returned of r",
    "end run",
]

HIDDEN_TIMEOUT = 120  # the value dialog's own limit; the process is given a little more


class PromptCancelled(Exception):
    """The user cancelled the value dialog, or let it time out."""


_POWERSHELL_HIDDEN = (
    "$c = Get-Credential -UserName 'value' -Message $env:MI_PROMPT_TEXT; "
    "if ($c) { [Console]::Out.Write($c.GetNetworkCredential().Password); exit 0 } else { exit 1 }"
)


def os_secret_prompt(text: str) -> str | None:
    """The value typed; None if there is no dialog here. Raises PromptCancelled when the
    user cancels or the dialog times out, so that isn't reported as "no dialog"."""
    limit = HIDDEN_TIMEOUT + 5
    try:
        if sys.platform == "darwin":
            argv = ["osascript"]
            for line in _APPLESCRIPT_HIDDEN:
                argv += ["-e", line]
            proc = _run([*argv, text], timeout=limit)
        elif sys.platform == "win32":
            env = {**os.environ, "MI_PROMPT_TEXT": text}
            argv = ["powershell", "-NoProfile", "-Command", _POWERSHELL_HIDDEN]
            proc = _run(argv, env, timeout=limit)
        elif not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            return None
        elif shutil.which("zenity"):
            # --entry, so the dialog says what the value is for: a bare password prompt
            # could collect a login password the user typed by habit
            argv = ["zenity", "--entry", "--hide-text", "--title=mi", f"--text={text}",
                    f"--timeout={HIDDEN_TIMEOUT}"]  # fmt: skip
            proc = _run(argv, timeout=limit)
        elif shutil.which("kdialog"):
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
    value = proc.stdout
    return value[:-1] if value.endswith("\n") else value
