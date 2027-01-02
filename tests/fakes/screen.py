"""The user's screen, for tests of mi's questions: programs in place of osascript, zenity and kdialog. Each
writes down what it shows, and waits until the test answers it. For mi in this process and for others."""

import os
import signal
import subprocess
import time
from pathlib import Path

_PROGRAM = """#!/bin/sh
# one line for each question: what it says, without its line breaks
printf '%s\\t%s\\n' "$$" "$(printf '%s' "$*" | tr '\\n\\t' '  ')" >> "{folder}/opened"
n=0
until [ -e "{folder}/$$" ]; do  # not for ever, if the test itself was killed
  n=$((n + 1)); [ "$n" -lt 3000 ] && [ -d "{folder}" ] || exit 1
  sleep 0.02
done
said=$(cat "{folder}/$$")
echo "$$" >> "{folder}/answered"
[ "$said" = no ] && {{ echo "-128" >&2; exit 1; }}
echo "$said"
"""


class Screen:
    def __init__(self, folder: Path):
        self.folder, bins = folder, folder / "bin"
        bins.mkdir(parents=True)
        for name in ("osascript", "zenity", "kdialog"):
            (bins / name).write_text(_PROGRAM.format(folder=folder))
            (bins / name).chmod(0o755)
        self.env = {"PATH": f"{bins}{os.pathsep}{os.environ['PATH']}", "DISPLAY": ":99"}

    def _lines(self, name: str) -> list[str]:
        file = self.folder / name
        return file.read_text().splitlines() if file.exists() else []

    def opened(self) -> list[tuple[int, str]]:
        """Every question so far, in order: its program, and its words."""
        return [
            (int(pid), words)
            for pid, _, words in (x.partition("\t") for x in self._lines("opened"))
        ]

    def on_it(self) -> list[int]:
        """The questions that are on the screen now."""
        return [pid for pid, _ in self.opened() if alive(pid)]

    def wait(self, many: int, seconds: float = 20) -> tuple[int, str]:
        """The question that makes it so many, once it is there."""
        until = time.monotonic() + seconds
        while len(self.opened()) < many:
            assert time.monotonic() < until, f"no question {many}: {self.opened()}"
            time.sleep(0.02)
        return self.opened()[many - 1]

    def answer(self, pid: int, said: str = "Allow") -> None:
        new = self.folder / f"new-{pid}"
        new.write_text(said)
        new.rename(self.folder / str(pid))

    def close(self) -> list[str]:
        """The end of a test: what it left on the screen, which goes now. With mi gone, and told to go in any way
        but SIGKILL, there should be nothing."""
        until = time.monotonic() + 5
        while self.on_it() and time.monotonic() < until:
            time.sleep(0.02)
        left = []
        for pid in self.on_it():
            what = subprocess.run(
                ["ps", "-o", "command=", "-p", str(pid)], capture_output=True, text=True
            ).stdout
            if str(self.folder) in what:  # and not another program that has its number by now
                left.append(what[:200])
                os.kill(pid, signal.SIGKILL)
        return left


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def ends(pid: int, seconds: float = 10) -> bool:
    until = time.monotonic() + seconds
    while alive(pid):
        if time.monotonic() > until:
            return False
        time.sleep(0.02)
    return True
