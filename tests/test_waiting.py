"""Questions of two mi: the user has one screen, so one is on it at a time, and the others wait in line."""

import errno
import json
import os
import queue
import re
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from fakes.screen import alive
from mi_bot import confirm, filelock, keyring, waiting
from mi_bot.secrets.base import DialogBusy, GivenUp

posix = pytest.mark.skipif(
    os.name != "posix", reason="a stand-in for the dialog's program, as a script"
)
ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def locks(tmp_path, monkeypatch):
    """The folder that all of a user's mi share, for those of a test."""
    folder = tmp_path / "shared-locks"
    monkeypatch.setenv("MI_LOCK_DIR", str(folder))
    monkeypatch.setattr(keyring, "lock_dir", lambda: folder)
    return folder


def in_line(locks):
    """Those that wait. Who has its question open waits no more."""
    return sorted(locks.glob("waits-*")) if locks.exists() else []


def until(what, seconds=20):
    ends = time.monotonic() + seconds
    while not what():
        assert time.monotonic() < ends
        time.sleep(0.02)


class Mi:
    """One agent's session: a mi of its own, with a home of its own."""

    def __init__(self, folder, name, **limits):
        config = folder / name / "config" / "config.toml"
        config.parent.mkdir(parents=True)
        config.write_text(
            '[stores.command.fake]\nargv = ["/bin/echo", "made-up-{path}"]\n'
            f'[secrets.key_of_{name}]\nref = "fake://0123456789"\nallow_urls = ["https://127.0.0.1:9/"]\n'
            'confirm = true\n[tools]\nallow_private_hosts = ["127.0.0.1"]\n[limits]\n'
            + "".join(f"{k} = {v}\n" for k, v in limits.items())
        )
        self.name, self.asked = name, 0
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "mi_bot", "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            env={**os.environ, "MI_HOME": str(folder / name)},
        )  # fmt: skip
        self.heard = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.proc.stdout:
            self.heard.put(json.loads(line))

    def send(self, method, **params):
        message = {"jsonrpc": "2.0", "method": method, "params": params}
        if not method.startswith("notifications/"):
            self.asked += 1
            message["id"] = self.asked
        self.proc.stdin.write(json.dumps(message).encode() + b"\n")
        self.proc.stdin.flush()

    def ask(self):
        """A use of its key, which the user has to allow. Nothing answers there, so a yes ends in `network`."""
        arguments = {"method": "GET", "url": "https://127.0.0.1:9/", "secret": f"key_of_{self.name}"}  # fmt: skip
        self.send("tools/call", name="call_api", arguments=arguments)

    def answer(self, seconds=20):
        return self.heard.get(timeout=seconds)["result"]["structuredContent"]["data"]["error"]


@pytest.fixture
def mi(tmp_path, locks):
    started = []

    def start(name, **limits):
        started.append(Mi(tmp_path, name, **limits))
        return started[-1]

    yield start
    for one in started:  # as an agent does it. SIGKILL would leave its question on the screen
        one.proc.terminate()
    for one in started:
        one.proc.wait(20)
        one.proc.stdin.close()


def whose(words):
    return re.search("key_of_([a-z]+)", words)[1]


@posix
def test_two_mi_ask_one_after_the_other_in_the_order_they_came(screen, mi, locks):
    first, second, third = mi("a"), mi("b"), mi("c")
    first.ask()
    pid, words = screen.wait(1)
    assert whose(words) == "a"
    third.ask()  # comes before the second, whose mi started before it
    until(lambda: len(in_line(locks)) == 1)
    second.ask()
    until(lambda: len(in_line(locks)) == 2)
    time.sleep(0.5)
    assert screen.on_it() == [pid]
    screen.answer(pid, "Allow")
    assert first.answer() == "network"
    for number, whom, said, comes in ((2, "c", "Deny", "confirmation_denied"), (3, "b", "Allow", "network")):  # fmt: skip
        pid, words = screen.wait(number)
        assert whose(words) == whom and screen.on_it() == [pid]
        if sys.platform != "darwin" and said == "Deny":
            said = "no"  # zenity says it with its exit code
        screen.answer(pid, said)
        assert {"b": second, "c": third}[whom].answer() == comes
    until(lambda: not list(locks.glob("*")))  # and nothing is left behind


@posix
def test_a_second_question_of_one_mi_keeps_its_place_before_a_later_one_of_another(
    screen, mi, locks
):
    first, second = mi("a"), mi("b")
    first.ask()
    pid, _ = screen.wait(1)
    for number, one in enumerate((first, second, first), 1):
        one.ask()
        until(lambda number=number: len(in_line(locks)) == number)
    order = []
    for number in range(2, 5):
        screen.answer(pid)
        pid, words = screen.wait(number)
        order.append(whose(words))
        assert screen.on_it() == [pid]
    screen.answer(pid)
    assert order == ["a", "b", "a"]


@posix
def test_a_mi_that_is_killed_frees_its_turn(screen, mi, locks):
    first, second, third = mi("a"), mi("b"), mi("c")
    first.ask()
    dead, _ = screen.wait(1)
    for number, one in enumerate((second, third), 1):
        one.ask()
        until(lambda number=number: len(in_line(locks)) == number)
    second.proc.kill()  # one that waits
    first.proc.kill()  # and one that asks. Its dialog stays until it gives up by itself
    pid, words = screen.wait(2)
    screen.answer(dead)
    assert whose(words) == "c"
    screen.answer(pid)
    assert third.answer() == "network"
    until(lambda: not in_line(locks))


@posix
def test_a_question_whose_agent_gave_up_leaves_the_line(screen, mi, locks):
    first, second, third = mi("a"), mi("b"), mi("c")
    first.ask()
    pid, _ = screen.wait(1)
    for number, one in enumerate((second, third), 1):
        one.ask()
        until(lambda number=number: len(in_line(locks)) == number)
    second.send("notifications/cancelled", requestId=1)
    assert second.answer() == "cancelled"  # at once, though the first is still open
    assert len(in_line(locks)) == 1
    screen.answer(pid)
    pid, words = screen.wait(2)
    assert whose(words) == "c"
    screen.answer(pid)


@posix
def test_nobody_waits_longer_than_the_config_says(screen, mi, locks):
    first, second = mi("a"), mi("b", queue_seconds=1)
    first.ask()
    pid, _ = screen.wait(1)
    second.ask()
    assert second.answer() == "busy" and alive(pid)
    assert len(screen.opened()) == 1
    screen.answer(pid)


@posix
@pytest.mark.parametrize("how", ["a cancel", "mi is told to end"])
def test_a_click_meant_for_one_that_went_cant_answer_the_next_of_another_mi(screen, mi, locks, how):
    first, second = mi("a"), mi("b")
    first.ask()
    pid, _ = screen.wait(1)
    second.ask()
    until(lambda: len(in_line(locks)) == 1)
    if how == "a cancel":
        first.send("notifications/cancelled", requestId=1)
    else:
        first.proc.terminate()
    until(lambda: not alive(pid))
    went = time.monotonic()
    other, _ = screen.wait(2)
    assert time.monotonic() - went > 1
    screen.answer(other)


@posix
def test_nor_where_the_mi_that_ends_asked_in_its_first_thread(screen, mi, locks, tmp_path):
    """As `mi attach` does, and a command in a terminal: there the signal ends the question itself."""
    config = tmp_path / "attached" / "config" / "config.toml"
    config.parent.mkdir(parents=True)
    config.write_text(
        '[stores.command.fake]\nargv = ["/bin/echo", "made-up-{path}"]\n'
        '[secrets.key_of_a]\nref = "fake://0123456789"\nconfirm = true\n'
        f'[mcp_servers.s]\npath = {json.dumps(sys.executable)}\nenv = {{ KEY = "key_of_a" }}\n'
    )
    first = subprocess.Popen([sys.executable, "-m", "mi_bot", "attach", "s"], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, env={**os.environ, "MI_HOME": str(tmp_path / "attached")})  # fmt: skip
    first.stdin.write(b'{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}\n')
    first.stdin.flush()
    try:
        pid, words = screen.wait(1)
        assert whose(words) == "a"
        second = mi("b")
        second.ask()
        until(lambda: len(in_line(locks)) == 1)
        first.terminate()  # and the agent's end of the pipe is still open
        until(lambda: not alive(pid))
        went = time.monotonic()
        other, _ = screen.wait(2)
        assert time.monotonic() - went > 1
        screen.answer(other)
    finally:
        first.terminate()
        first.communicate(timeout=20)


TOLD_TO_END = """
import os, signal, subprocess, sys, time
from mi_bot import confirm, launch

def told():
    os.kill(os.getpid(), int(sys.argv[3]))
    time.sleep(0.05)  # Python runs its handler between two steps of the program, so here at the latest

def shown():
    return os.path.exists(sys.argv[2])

if sys.argv[1] != "between two looks":
    class Popen(subprocess.Popen):
        def __init__(self, *args, **kw):
            if sys.argv[1] == "just before it opens":
                os._exit(99)  # it does all the same
            if sys.argv[1] == "while it can't be opened":
                told()
                raise FileNotFoundError
            super().__init__(*args, **kw)
            while not shown():
                time.sleep(0.02)
            told()

        def kill(self):
            if sys.argv[1] == "while it is ended":  # so this is the second one
                told()
            super().kill()
    subprocess.Popen = Popen

class Gone:
    def is_set(self):
        if sys.argv[1] == "between two looks" and shown():
            told()
        if sys.argv[1] == "just before it opens" and confirm._opening.locked():
            told()
        return False

confirm.gone.set(Gone())
sys.exit(launch.run(lambda: confirm.os_confirm("k", "call_api", "x", seconds=60)))
"""


@posix
@pytest.mark.parametrize(
    "number, code", [(signal.SIGTERM, 143), (signal.SIGINT, 130)], ids=["SIGTERM", "Ctrl-C"]
)
@pytest.mark.parametrize("when", ["just before it opens", "while it opens", "while it can't be opened", "while it is ended",
                                  "between two looks"])  # fmt: skip
def test_a_signal_ends_the_question_whenever_it_comes(screen, when, number, code):
    """In its first thread a signal raises wherever mi is. Before mi knew the program, or while it looked whether
    the agent still waits, nobody ended the program: mi hung, or went and left the question on the screen. And
    what ends mi isn't lost because there is no program."""
    told = subprocess.run(
        [sys.executable, "-c", TOLD_TO_END, when, str(screen.folder / "opened"), str(int(number))],
        timeout=30,
    )
    assert told.returncode == code
    never = when in ("just before it opens", "while it can't be opened")
    assert len(screen.opened()) == (not never) and screen.on_it() == []


# ------------------------------------------------------------------------- each way to ask

WAYS = {
    "a use": lambda: confirm.os_confirm("k", "call_api", "x"),
    "a change, with Details": lambda: confirm.os_confirm("t", "change", "x", "short"),
    "a command's value": lambda: confirm.os_command_prompt("TOKEN", "text", "brief"),
    "a key": lambda: confirm.os_secret_prompt("text"),
    "an env file's key": lambda: confirm.os_envfile_prompt("TOKEN", "/x/.env", "why"),
}


@posix
@pytest.mark.parametrize("way", WAYS)
def test_every_dialog_takes_its_turn(screen, locks, way):
    locks.mkdir()
    got, held = [], filelock.acquire(locks / "question.lock")
    asking = threading.Thread(target=lambda: got.append(WAYS[way]()))
    asking.start()
    until(lambda: in_line(locks))
    time.sleep(0.4)
    assert screen.opened() == []
    filelock.release(held, locks / "question.lock")
    pid, _ = screen.wait(1)
    assert (locks / "question.lock").exists()
    screen.answer(pid)
    asking.join(20)
    assert got in ([True], ["Allow"]) and not list(locks.glob("*"))


def test_no_other_part_of_mi_opens_one():
    """A new one would have to go through confirm._run, where the turn is taken."""
    programs = re.compile(r"[\"'](osascript|zenity|kdialog|powershell|notify-send|xmessage|yad)")
    sources = (ROOT / "src" / "mi_bot").rglob("*.py")
    assert [p.name for p in sources if programs.search(p.read_text(encoding="utf-8"))] == ["confirm.py"]  # fmt: skip


@posix
def test_a_command_at_a_terminal_waits_too(screen, locks, tmp_path):
    """It has no Service, which makes the others wait."""
    locks.mkdir()
    held = filelock.acquire(locks / "question.lock")
    mi = subprocess.Popen([sys.executable, "-m", "mi_bot", "envfile", "set", str(tmp_path / "x.env#TOKEN")],
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True)  # fmt: skip
    try:
        until(lambda: in_line(locks))
        assert screen.opened() == []
        filelock.release(held, locks / "question.lock")
        screen.answer(screen.wait(1)[0], "a-value-of-mine")
        assert json.loads(mi.communicate(timeout=20)[0])["status"] == "ok"
    finally:
        mi.kill()
        mi.communicate()


# --------------------------------------------------------------- where no lock can be had


def no_folder(locks, monkeypatch):
    locks.write_text("a file, where the folder should be")


def no_locks_there(locks, monkeypatch):
    def refuses(fd, wait):
        raise OSError(errno.ENOTSUP, "Operation not supported")

    monkeypatch.setattr(filelock, "_lock", refuses)


@posix
@pytest.mark.parametrize("trouble", [no_folder, no_locks_there])
@pytest.mark.parametrize("said, comes", [("Allow", True), ("no", False)])
def test_the_user_is_asked_all_the_same_and_only_their_yes_counts(
    screen, locks, monkeypatch, trouble, said, comes
):
    trouble(locks, monkeypatch)
    got = []
    asking = threading.Thread(target=lambda: got.append(confirm.os_confirm("k", "call_api", "x")))
    asking.start()
    screen.answer(screen.wait(1)[0], said)
    asking.join(20)
    assert got == [comes] and not (locks.is_dir() and list(locks.iterdir()))


# ---------------------------------------------------------------------------- the line itself


def test_one_turn_is_enough_for_what_asks_twice(locks):
    with waiting.Turn(time.monotonic() + 1) as outer:
        with waiting.turn(lambda: False) as turn:
            turn.take()
            assert turn is outer
        assert filelock.is_held(locks / "question.lock")  # until the whole of it is over
        with waiting.turn(lambda: False) as turn:
            turn.take()
    assert list(locks.glob("*")) == []


def test_who_came_before_goes_first_though_the_screen_is_free(locks):
    """Who waits looks only now and then, so a newcomer could be quicker."""
    locks.mkdir()
    earlier = locks / "waits-00000000000000000001-00000000.lock"
    held = filelock.acquire(earlier)
    with pytest.raises(DialogBusy), waiting.Turn(time.monotonic() + 0.5) as turn:
        turn.take()
    filelock.release(held, earlier)
    with waiting.Turn(time.monotonic() + 0.5) as turn:
        turn.take()


def test_an_agent_that_uses_up_mis_files_gets_no_dialog_over_another(locks, monkeypatch):
    """Hundreds of calls at once do that. There are locks here, so the question waits for one."""
    locks.mkdir()
    held, real, tries = filelock.acquire(locks / "question.lock"), filelock.acquire, []

    def none_left(path, **kw):
        tries.append(path)
        if len(tries) % 2:
            raise OSError(errno.EMFILE, "Too many open files")
        return real(path, **kw)

    monkeypatch.setattr(filelock, "acquire", none_left)
    with pytest.raises(DialogBusy), waiting.Turn(time.monotonic() + 1) as turn:
        turn.take()
    assert len(tries) > 2
    filelock.release(held, locks / "question.lock")
    with waiting.Turn(time.monotonic() + 5) as turn:
        turn.take()
        assert turn.held


@posix
@pytest.mark.parametrize("waited, word", [(1, b"open"), (0, None)], ids=["in time", "answered"])
def test_a_question_whose_time_is_over_leaves_word(screen, locks, waited, word):
    """The program closes it by itself then, and says no. So does a user, who has nothing to wait for."""
    asking = threading.Thread(target=lambda: confirm.os_confirm("k", "call_api", "x", seconds=1 + 20 * (not waited)))  # fmt: skip
    asking.start()
    pid, _ = screen.wait(1)
    time.sleep(waited)
    screen.answer(pid, "")
    asking.join(20)
    left = locks / "question.lock"
    assert (left.read_bytes() if left.exists() else None) == word


@posix
def test_a_question_that_mi_ended_leaves_word_also_if_its_process_goes_on(screen, locks):
    """Which depends on how fast a process ends: then its worker lets go of the turn itself."""
    gone = threading.Event()

    def ask():
        confirm.gone.set(gone)
        confirm.os_confirm("k", "call_api", "x")

    asking = threading.Thread(target=ask)
    asking.start()
    screen.wait(1)
    gone.set()
    confirm.close_all()
    asking.join(20)
    assert (locks / "question.lock").read_bytes() == b"open"
    asking = threading.Thread(target=lambda: confirm.os_confirm("k", "call_api", "x"))
    asking.start()
    pid, _ = screen.wait(2)
    screen.answer(pid)
    asking.join(20)
    assert not (locks / "question.lock").exists()  # and an answer takes it away


def test_an_agent_cant_cancel_the_pause_away(locks):
    """A call that is given up in the middle of it: the pause isn't over for the next."""
    locks.mkdir()
    (locks / "question.lock").write_bytes(b"open")
    began = time.monotonic()
    gives_up = lambda: time.monotonic() > began + 0.3  # noqa: E731
    with pytest.raises(GivenUp), waiting.Turn(began + 20, gives_up) as turn:
        turn.take()
    with waiting.Turn(time.monotonic() + 20) as turn:
        turn.take()
        assert time.monotonic() - began > waiting.PAUSE
    assert list(locks.iterdir()) == []


def test_what_a_dead_mi_left_in_the_line_is_taken_away(locks):
    locks.mkdir()
    old = locks / "waits-00000000000000000001-dead.lock"
    old.touch()
    with waiting.Turn(time.monotonic() + 5) as turn:
        turn.take()
        assert not old.exists()


def test_the_line_says_why_it_ends(locks):
    locks.mkdir()
    held = filelock.acquire(locks / "question.lock")
    for given_up, error in ((lambda: False, DialogBusy), (lambda: True, GivenUp)):
        with pytest.raises(DialogBusy) as told, waiting.Turn(time.monotonic(), given_up) as turn:
            turn.take()
        assert type(told.value) is error and in_line(locks) == []
    filelock.release(held, locks / "question.lock")


COUNTS = """
import sys
from pathlib import Path
from mi_bot import filelock
lock, count = Path(sys.argv[1]), Path(sys.argv[2])
for _ in range(60):
    while (fd := filelock.acquire(lock, wait=True)) is None:
        pass
    count.write_text(str(int(count.read_text()) + 1))
    filelock.release(fd, lock)
"""


def test_a_lock_whose_file_goes_away_still_lets_one_in_at_a_time(tmp_path):
    """Each takes the file away as it lets go, while others wait for that very file."""
    lock, count = tmp_path / "x.lock", tmp_path / "count"
    count.write_text("0")
    args = [sys.executable, "-c", COUNTS, str(lock), str(count)]
    for one in [subprocess.Popen(args) for _ in range(6)]:
        assert one.wait(60) == 0
    assert count.read_text() == "360" and not lock.exists()


@pytest.mark.skipif(os.name != "posix", reason="a signal that can't be caught")
def test_a_lock_ends_with_its_process(tmp_path):
    lock = tmp_path / "x.lock"
    code = f"from mi_bot import filelock; from pathlib import Path; import time; filelock.acquire(Path({str(lock)!r})); print(flush=True); time.sleep(60)"
    one = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE)
    one.stdout.readline()
    assert filelock.is_held(lock) and filelock.acquire(lock) is None
    one.send_signal(signal.SIGKILL)
    one.wait(20)
    assert not filelock.is_held(lock) and not lock.exists()
    one.stdout.close()
