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
    """A line, and what came right behind it. Key by key: a terminal that puts the line together itself keeps 1,023
    characters on macOS and 4,095 on Linux, drops the rest, and shows nothing of a last line that has no end yet."""
    was = termios.tcgetattr(fd)
    now = [*was[:6], [*was[6]]]
    now[3] &= ~(termios.ECHO | termios.ICANON)
    now[6][termios.VMIN], now[6][termios.VTIME] = 1, 0
    line, rest, ended = b"", b"", False
    try:
        termios.tcsetattr(fd, termios.TCSAFLUSH, now)
        _show(prompt)
        while not ended:
            line, ended, rest = _typed(line, os.read(fd, 4096), was[6])
        while select.select([fd], [], [], REST)[0] and (more := os.read(fd, 4096)):
            rest += more
    finally:
        termios.tcsetattr(fd, termios.TCSAFLUSH, was)
        _show("\n")
    return line.decode("utf-8", "surrogateescape"), rest.decode("utf-8", "replace")


def _typed(line: bytes, keys: bytes, special: list) -> tuple[bytes, bool, bytes]:
    """The line after these keys, whether it ended, and what follows it. `special`: the terminal's own keys."""
    if not keys:  # the terminal is gone
        raise EOFError
    for at in range(len(keys)):
        key = keys[at : at + 1]
        if key == b"\n":
            return line, True, keys[at + 1 :]
        if key == special[termios.VEOF]:  # Ctrl-D: it ends nothing that was begun
            if not line:
                raise EOFError
        elif key in (special[termios.VERASE], b"\x7f", b"\b"):
            line = line.decode("utf-8", "surrogateescape")[:-1].encode("utf-8", "surrogateescape")
        elif key == special[termios.VKILL]:  # Ctrl-U: all of it
            line = b""
        elif key == special[termios.VWERASE]:  # Ctrl-W: the last word
            line = line.rstrip()
            line = line[: len(line) - len(line.split()[-1])] if line else line
        else:
            line += key
    return line, False, b""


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
