"""A value typed at the terminal and not shown. `getpass` takes one line and throws the rest away, so a key
pasted with a line break in it would be stored cut short, and nobody would know before a site refused it."""

from __future__ import annotations

import getpass
import os
import select
import sys
import time

from mi_bot.confirm import PromptCut

try:
    import termios
except ImportError:  # Windows
    termios = None  # type: ignore[assignment]

REST = 0.2  # seconds for the rest of a paste to arrive. Nobody types on that soon after Enter


def ask(prompt: str) -> str:
    """One line. Raises PromptCut if more came with it, and EOFError for Ctrl-D."""
    fd = _terminal()
    if fd is not None:
        line, rest = _read(fd, prompt)
    else:
        line = getpass.getpass(prompt)
        rest = _rest_on_windows() if os.name == "nt" and sys.stdin is sys.__stdin__ else ""
    if rest.strip():  # an empty line, which copying a whole line brings along, is nothing lost
        raise PromptCut()
    return line


def _terminal() -> int | None:
    """The terminal that mi reads from, if it is one that can be told not to show what is typed."""
    if termios is None:
        return None
    try:
        fd = sys.stdin.fileno()
        termios.tcgetattr(fd)
    except (AttributeError, OSError, ValueError, termios.error):
        return None
    return fd


def _read(fd: int, prompt: str) -> tuple[str, str]:
    """A line, and what came right behind it."""
    was = termios.tcgetattr(fd)
    silent, at_once = [*was], [*was]
    silent[3] = was[3] & ~termios.ECHO
    # where the terminal hands over whole lines, a last one that has no end yet looks like nothing
    at_once[3] = silent[3] & ~termios.ICANON
    at_once[6] = [*was[6]]
    at_once[6][termios.VMIN], at_once[6][termios.VTIME] = 1, 0
    rest = b""
    try:
        termios.tcsetattr(fd, termios.TCSAFLUSH, silent)
        _show(prompt)
        line = sys.stdin.readline()
        termios.tcsetattr(fd, termios.TCSANOW, at_once)
        while line and select.select([fd], [], [], REST)[0] and (more := os.read(fd, 4096)):
            rest += more
    finally:
        termios.tcsetattr(fd, termios.TCSAFLUSH, was)
        _show("\n")
    if not line:
        raise EOFError
    return line.removesuffix("\n"), rest.decode("utf-8", "replace")


def _show(text: str) -> None:
    """On the terminal itself, as `getpass` does: with stderr in a file, mi would wait and nobody would know."""
    try:
        with open("/dev/tty", "w") as screen:
            screen.write(text)
    except OSError:
        sys.stderr.write(text)
        sys.stderr.flush()


def _rest_on_windows() -> str:
    import msvcrt

    time.sleep(REST)
    rest = ""
    while msvcrt.kbhit():
        rest += msvcrt.getwch()
    return rest
