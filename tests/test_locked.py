"""A key that can be used for a while, and everything off at once (docs/sdlc/timed-access/spec.md): the rule, `mi allow` and `mi lock`,
and what an agent is told. That each way to use a key asks the rule is in test_locked_paths.py."""

import json
import os
import subprocess
import sys
import threading
import time

import pytest
from test_call_api import call, key, recorded, web  # noqa: F401 - web is a fixture
from test_changes import User

from fakes.site import VALUE, service
from mi_bot import caps, cli, config, confirm, faults, keyring, locking
from mi_bot.config import ConfigError, parse
from mi_bot.locking import Locks, Thing
from mi_bot.mcp.protocol import Dispatcher, Session
from mi_bot.paths import get_paths

HOUR, DAY = 3600, 86400
TOK = Thing("secrets", "tok")
posix = pytest.mark.skipif(os.name != "posix", reason="file modes")


def state():
    return get_paths().state_dir


def open_file():
    return state() / "open.json"


def allow(*things, seconds=HOUR):
    """What `mi allow` does once the user said yes."""
    Locks(state(), None).open(things, seconds)


class Clock:
    """The clock on the wall, and the one that counts from when the computer started."""

    def __init__(self, monkeypatch):
        self.wall, self.up = 1_800_000_000.0, 5000.0
        monkeypatch.setattr(locking.time, "time", lambda: self.wall)
        monkeypatch.setattr(locking, "_started", lambda: self.wall - self.up)

    def goes(self, seconds):
        self.wall, self.up = self.wall + seconds, self.up + seconds


@pytest.fixture
def clock(monkeypatch):
    return Clock(monkeypatch)


@pytest.fixture
def user(monkeypatch):
    """Who answers `mi allow`'s dialog. Nobody may open a real one."""
    answers = User()
    monkeypatch.setattr(
        confirm, "os_confirm", lambda a, b, c, brief="", *, seconds: answers(a, b, c, brief)
    )
    return answers


def write(**sections):
    """A config on disk, and what `config.load` makes of it."""
    file = get_paths().config_file
    file.parent.mkdir(parents=True, exist_ok=True)
    lines = []
    for section, entries in sections.items():
        for name, own in entries.items():
            lines += [f"[{section}.{name}]", *(f"{k} = {keyring.toml(v)}" for k, v in own.items())]
    file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return config.load()


SIX = {
    "secrets": {"router": {"ref": "keychain://mi/router", "locked": True}, "plain": {"ref": "keychain://mi/plain"}},
    "envfiles": {"app": {"path": "~/srv/app/.env", "locked": True}},
    "databases": {"shop": {"ref": "keychain://mi/shop", "locked": True}},
    "mail": {"work": {"host": "imap.x.example", "user": "a@x.example", "password": "plain", "locked": True}},
    "commands": {"deploy": {"path": sys.executable, "locked": True}},
    "mcp_servers": {"router": {"path": sys.executable, "locked": True}, "far": {"url": "https://x.example/mcp", "secret": "plain", "locked": True}},
}  # fmt: skip


# ------------------------------------------------------------------ T1, T10: what is locked


def test_a_locked_key_is_neither_read_nor_asked_about_nor_sent(web):  # noqa: F811
    user = User()
    svc = service(tok=key(web, locked=True, confirm="changes"), confirm=user)
    fetched = []
    svc.stores["keychain"].fetch = fetched.append
    result = call(svc, "POST", f"{web.base}/x", json={})
    assert result["status"] == "needs_user" and result["data"]["error"] == "locked"
    assert "tok is locked" in result["summary"] and "allow tok` in a terminal" in result["summary"]
    assert (web.seen, user.shown, fetched, recorded()) == ([], [], [], [])


def test_once_it_is_open_every_mi_can_use_it_until_its_time_is_over(web, clock):  # noqa: F811
    one, two = (service(tok=key(web, locked=True)) for _ in range(2))
    assert call(one, url=f"{web.base}/x")["data"]["error"] == "locked"
    allow(TOK, seconds=4 * HOUR)
    clock.goes(4 * HOUR - 1)
    assert [call(svc, url=f"{web.base}/x")["status"] for svc in (one, two)] == ["ok", "ok"]
    clock.goes(1)
    assert [call(svc, url=f"{web.base}/x")["data"]["error"] for svc in (one, two)] == ["locked"] * 2
    assert len(web.seen) == 2


@pytest.mark.parametrize("section, name", [(s, n) for s, each in SIX.items() for n, own in each.items() if own.get("locked")])  # fmt: skip
def test_each_kind_of_entry_can_be_locked_and_opened(section, name):
    from mi_bot.uses import Uses

    uses, thing = Uses(state(), "agent", config=parse(SIX)), Thing(section, name)
    with pytest.raises(locking.Locked, match=f"^{name} is locked"):
        uses.may(of=thing)
    allow(thing)
    uses.may(of=thing)
    others = [t for t in locking.lockable(parse(SIX)) if t != thing]
    assert len(others) == 6 and all(uses.locks.why_not(of=t) for t in others)


def test_what_needs_a_locked_key_is_locked_too():
    how = {"type": "refresh_token", "token_url": "https://x.example/t", "client_id": "me", "client_secret": "k"}  # fmt: skip
    cfg = parse({
        "secrets": {"k": {"ref": "keychain://mi/k", "locked": True}, "sign": {"ref": "keychain://mi/sign", "exchange": how}},
        "commands": {"c": {"path": sys.executable, "env": {"K": "k"}}},
        "mail": {"m": {"host": "imap.x.example", "user": "a", "sign_in": "sign"}},
    })  # fmt: skip
    locks = Locks(state(), cfg)
    for thing in (Thing("commands", "c"), Thing("mail", "m"), Thing("secrets", "sign")):
        assert locks.why_not(of=thing).startswith("k is locked")
    allow(Thing("secrets", "k"))
    assert not locks.why_not(["sign", "m"], of=Thing("commands", "c"))


def test_a_key_without_it_needs_nothing(web):  # noqa: F811
    state().mkdir(parents=True)
    open_file().write_text("not json")
    assert call(service(tok=key(web)), url=f"{web.base}/x")["status"] == "ok"


@pytest.mark.parametrize("value", ['"yes"', "1", '"4h"'])
def test_what_the_setting_may_say(value):
    import tomllib

    text = f'[secrets.k]\nref = "keychain://mi/k"\nlocked = {value}'
    with pytest.raises(ConfigError, match="secrets.k.locked: must be true or false"):
        parse(tomllib.loads(text))


# ------------------------------------------------------------------ T2: it ends by itself


@pytest.mark.parametrize("wall, up, still", [
    (HOUR - 1, HOUR - 1, True), (HOUR, HOUR, False), (30 * DAY, 30 * DAY, False),
    (-DAY, 60, False),  # the clock was turned back
    (60 - DAY, 30 * DAY, False),  # and is at the same time as then, a month later
    (DAY, 60, False),  # or it was wrong before, and was put right
    (HOUR - 30, HOUR + 20, True),  # clocks are put right a little all the time
    (600, -4900, False),  # the computer started again
    (-600, -4900, False),
    (600 - 5000, -4900, False),  # and its clock is behind, as one without a battery is
    (-30, 0, True),
])  # fmt: skip
def test_no_clock_and_no_restart_makes_it_longer(clock, wall, up, still):
    locks = Locks(state(), parse({"secrets": {"tok": {"ref": "keychain://mi/tok", "locked": True}}}))  # fmt: skip
    allow(TOK)
    clock.wall, clock.up = clock.wall + wall, clock.up + up
    assert (not locks.why_not(["tok"])) is still


@pytest.mark.parametrize("first, second", [("a", "b"), ("", ""), ("a", ""), ("", "b")])
def test_a_restart_right_after_a_start_ends_it_too(clock, monkeypatch, first, second):
    """Two starts within a minute: by the time alone that is a clock which was put right. "": the system has no name for it."""
    locks = Locks(state(), parse({"secrets": {"tok": {"ref": "keychain://mi/tok", "locked": True}}}))  # fmt: skip
    clock.up = 5.0
    monkeypatch.setattr(locking, "_start", lambda: first)
    allow(TOK)
    clock.goes(15)
    assert not locks.why_not(["tok"])
    monkeypatch.setattr(locking, "_start", lambda: second)
    clock.wall, clock.up = clock.wall + 10, 8.0
    assert locks.why_not(["tok"])


def test_with_no_name_for_the_start_it_stays_open_while_the_clock_does(clock, monkeypatch):
    locks = Locks(state(), parse({"secrets": {"tok": {"ref": "keychain://mi/tok", "locked": True}}}))  # fmt: skip
    monkeypatch.setattr(locking, "_start", lambda: "")
    allow(TOK)
    clock.goes(HOUR - 10)
    clock.wall += 1
    assert not locks.why_not(["tok"])
    clock.wall += 2  # more than that could have been a restart
    assert locks.why_not(["tok"])


def test_the_system_has_a_name_for_this_start():
    """`_start` itself. It is the same for every process, and isn't the time."""
    name = locking._start()
    code = "from mi_bot import locking; print(locking._start())"
    other = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert name and other.stdout.strip() == name
    assert len(name) == 36 or sys.platform == "win32"


def test_a_second_yes_sets_a_new_end(clock):
    locks = Locks(state(), None)
    allow(TOK, seconds=4 * HOUR)
    clock.goes(HOUR)
    allow(TOK, Thing("commands", "c"), seconds=60)
    assert locks.opened() == {"secrets.tok": clock.wall + 60, "commands.c": clock.wall + 60}
    clock.goes(60)
    allow(Thing("mail", "m"))  # what is over is taken out of the file
    assert set(json.loads(open_file().read_text())) == {"mail.m"}


def test_the_time_since_the_start_goes_on_whatever_the_clock_says():
    """`_started` itself, which the tests above stand in for."""
    began = locking._started()
    assert began < time.time() and abs(locking._started() - began) < 1
    code = "from mi_bot import locking; print(locking._started())"
    other = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert abs(float(other.stdout) - began) < 1  # every process works out the same


# --------------------------------------------------------------- T3, T4: locking, and all of it


def test_lock_ends_it_early_and_asks_nothing(user, capsys):
    cfg = write(**SIX)
    allow(*locking.lockable(cfg))
    assert cli.main(["lock", "router", "app.KEY"]) == 0  # the key and the server of that name
    left = {str(t) for t in locking.lockable(cfg)} - {
        "secrets.router",
        "mcp_servers.router",
        "envfiles.app",
    }
    assert set(Locks(state(), cfg).opened()) == left and user.shown == []
    assert "the key router, the MCP server router, the env file app" in capsys.readouterr().out


def test_lock_locks_what_it_knows_and_says_what_it_doesnt(capsys):
    cfg = write(**SIX)
    allow(*locking.lockable(cfg, "router"), Thing("mail", "work"))
    assert cli.main(["lock", "routr", "router"]) == 2
    said = capsys.readouterr()
    assert "called 'routr'" in said.err and "locked: the key router" in said.out
    assert set(Locks(state(), cfg).opened()) == {"mail.work"}


def test_allow_opens_nothing_if_a_name_is_wrong(user):
    write(**SIX)
    assert cli.main(["allow", "router", "routr"]) == 2
    assert user.shown == [] and not open_file().exists()


@pytest.mark.parametrize("name, said", [("plain", "until it has `locked = true`"), ("nothing", "nothing in mi's config is called")])  # fmt: skip
@pytest.mark.parametrize("command", ["lock", "allow"])
def test_what_cant_be_locked_is_said_to_be_so(user, capsys, command, name, said):
    write(**SIX)
    assert cli.main([command, name]) == 2
    assert said in capsys.readouterr().err and user.shown == [] and not open_file().exists()


def test_everything_goes_off_at_once_in_every_mi(web, user, capsys):  # noqa: F811
    running = [service(tok=key(web)), service(tok=key(web, locked=True))]
    allow(TOK)
    assert cli.main(["lock", "--all"]) == 0 and user.shown == []
    assert "allow --all ends this" in capsys.readouterr().out
    for svc in running:
        result = call(svc, url=f"{web.base}/x")
        assert result["status"] == "needs_user" and result["data"]["error"] == "locked"
        assert "everything in mi is locked" in result["summary"] and "allow --all`" in result["summary"]  # fmt: skip
    assert web.seen == []
    assert cli.main(["allow", "--all"]) == 0 and len(user.shown) == 1
    assert call(running[0], url=f"{web.base}/x")["status"] == "ok"
    # what was open before isn't any more
    assert call(running[1], url=f"{web.base}/x")["data"]["error"] == "locked"


def test_everything_can_be_locked_when_nothing_else_works():
    """With a config that can't be read, a file of open keys that isn't one, and its lock held by a mi that hangs."""
    get_paths().config_file.parent.mkdir(parents=True)
    get_paths().config_file.write_text("[[[")
    state().mkdir(parents=True)
    open_file().write_text("not json")
    done = []
    with keyring.count_lock(open_file()):
        args = cli.build_parser().parse_args(["lock", "--all"])
        thread = threading.Thread(target=lambda: done.append(args.func(args)), daemon=True)
        thread.start()
        thread.join(20)
    assert done == [0] and Locks(state(), None).everything() == ""


def test_if_that_fails_it_is_said_loudly(monkeypatch, capsys):
    def full(*args, **kw):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(locking.os, "open", full)
    assert cli.main(["lock", "--all"]) == 1
    assert "NOTHING WAS LOCKED" in capsys.readouterr().err


def test_nothing_can_be_opened_while_everything_is_locked(user, capsys):
    write(**SIX)
    user.during = lambda: Locks(state(), None).lock_everything()  # while the question is open
    assert cli.main(["allow", "router"]) == 1 and len(user.shown) == 1
    assert not open_file().exists() and "everything in mi is locked" in capsys.readouterr().err
    assert cli.main(["allow", "router"]) == 1 and len(user.shown) == 1  # nor is anybody asked


# --------------------------------------------------------------------- T5, T6: mi allow


def test_it_asks_with_what_will_be_open_and_for_how_long(user, capsys):
    write(**SIX)
    assert cli.main(["allow", "router", "deploy", "--for", "90m"]) == 0
    ((tool, shown, _),) = user.shown
    assert (
        "for 1 hour and 30 minutes?" in shown
        and "If it wasn't you who typed this" in shown
        and "ends by itself" in shown
    )
    assert "- the key router\n- the MCP server router\n- the command deploy" in shown and confirm.fits(shown)  # fmt: skip
    now = Locks(state(), None).opened()
    assert set(now) == {"secrets.router", "mcp_servers.router", "commands.deploy"}
    assert all(abs(until - time.time() - 5400) < 60 for until in now.values())
    assert "open until" in capsys.readouterr().out


def test_it_says_which_key_is_still_locked_that_it_needs(user, capsys):
    write(secrets={"router": SIX["secrets"]["router"]})
    with get_paths().config_file.open("a") as fh:
        fh.write(
            f'[commands.deploy]\npath = {json.dumps(sys.executable)}\nlocked = true\nenv = {{ K = "router" }}\n'
        )
    assert cli.main(["allow", "deploy"]) == 0
    assert "But router is locked: `" in capsys.readouterr().out
    assert cli.main(["allow", "deploy", "router"]) == 0
    assert "But" not in capsys.readouterr().out


def test_an_hour_is_what_you_get_when_you_say_nothing(user):
    write(**SIX)
    assert cli.main(["allow", "app"]) == 0
    assert abs(Locks(state(), None).opened()["envfiles.app"] - time.time() - HOUR) < 60


def test_a_no_opens_nothing(user, capsys):
    write(**SIX)
    user.answers = [False, False]
    assert cli.main(["allow", "router"]) == 1 and not open_file().exists()
    Locks(state(), None).lock_everything()
    assert cli.main(["allow", "--all"]) == 1 and Locks(state(), None).everything() == ""


@pytest.mark.parametrize("tty, typed, code", [(False, "y\n", 3), (True, "y\n", 0), (True, "\n", 1), (True, "", 1)])  # fmt: skip
def test_with_no_dialog_a_terminal_is_asked_and_nothing_else(monkeypatch, user, capsys, tty, typed, code):  # fmt: skip
    import io

    write(**SIX)
    user.answers = [None]
    stdin = io.StringIO(typed)
    stdin.isatty = lambda: tty
    monkeypatch.setattr(sys, "stdin", stdin)
    assert cli.main(["allow", "router"]) == code
    assert open_file().exists() is (code == 0)
    assert ("the key router" in capsys.readouterr().err) is tty


@pytest.mark.parametrize("given", [["--for", "25h"], ["--for", "0m"], ["--for", "1441m"], ["--for", "2"], ["--for", "-1h"], ["--for", "1d"]])  # fmt: skip
def test_how_long_it_may_be(user, given):
    write(**SIX)
    with pytest.raises(SystemExit):
        cli.main(["allow", "router", *given])
    assert user.shown == []


@pytest.mark.parametrize("given", [["allow", "--all", "router"], ["allow", "--all", "--for", "1h"], ["allow", "--for", "1h"], ["lock"], ["lock", "--all", "router"]])  # fmt: skip
def test_a_command_that_says_two_things_or_none_does_nothing(user, given):
    write(**SIX)
    assert cli.main(given) == 2 and user.shown == [] and Locks(state(), None).everything() is None


def test_the_list_says_what_is_open_until_when(capsys):
    write(**SIX)
    allow(Thing("commands", "deploy"))
    assert cli.main(["allow"]) == 0
    lines = {line[:33].strip(): line[33:] for line in capsys.readouterr().out.splitlines()}
    assert lines["deploy               command"].startswith(" open until") or lines["deploy               command"].startswith("open until")  # fmt: skip
    assert sum("locked" in line for line in lines.values()) == 6
    Locks(state(), None).lock_everything()
    assert cli.main(["allow"]) == 0
    said = capsys.readouterr().out
    assert said.startswith("everything is locked since") and "open until" not in said


def test_no_agent_has_a_way_to_open_anything():
    tools = Dispatcher(service()).handle(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, Session()
    )
    names = [tool["name"] for tool in tools["result"]["tools"]]
    assert "call_api" in names and not [n for n in names if "allow" in n or "lock" in n]
    # and nothing that an agent's operations run through opens or ends anything
    import mi_bot

    found = [
        path.name
        for path in __import__("pathlib").Path(mi_bot.__file__).parent.rglob("*.py")
        if any(w in path.read_text(encoding="utf-8") for w in ("end_the_lock", "locks.open("))
    ]
    assert sorted(found) == ["lockcli.py", "locking.py"]


# --------------------------------------------------------------- T9: an error is a lock


NOW = [1.0, 60, 1.0]


@pytest.mark.parametrize("left", ["not json", "[]", "5", "null", '{"secrets.tok": 5}', '{"secrets.tok": [1, 2]}', '{"secrets.tok": [1, 2, 3, 4]}',
    '{"secrets.tok": ["1", 60, 1]}', '{"secrets.tok": [NaN, 60, 1]}', '{"secrets.tok": [1, Infinity, 1]}', '{"secrets.tok": [1, true, 1]}',
    '{"secrets.tok": [1, 0, 1]}', "[" * 9000, "\udcff"])  # fmt: skip
def test_a_file_that_isnt_what_mi_wrote_opens_nothing(web, left):  # noqa: F811
    svc = service(tok=key(web, locked=True))
    allow(TOK)
    assert call(svc, url=f"{web.base}/x")["status"] == "ok"
    open_file().write_bytes(left.encode("utf-8", "surrogateescape"))
    result = call(svc, url=f"{web.base}/x")
    assert result["data"]["error"] == "locked" and "open.json" in result["summary"]
    assert str(state()) not in result["summary"] and len(web.seen) == 1  # a client may read it
    allow(TOK)  # the next one begins it anew
    assert call(svc, url=f"{web.base}/x")["status"] == "ok"


@pytest.mark.parametrize("later, lasts", [(0, DAY + 1), (2 * DAY, HOUR)])
def test_nobody_gets_more_than_a_day_by_writing_the_file(web, later, lasts):  # noqa: F811
    svc = service(tok=key(web, locked=True))
    allow(TOK)
    at, _, *start = json.loads(open_file().read_text())["secrets.tok"]
    open_file().write_text(json.dumps({"secrets.tok": [at + later, lasts, *start]}))
    assert call(svc, url=f"{web.base}/x")["data"]["error"] == "locked"


@posix
def test_a_file_that_others_can_read_or_change_opens_nothing(web):  # noqa: F811
    svc = service(tok=key(web, locked=True))
    allow(TOK)
    assert open_file().stat().st_mode & 0o777 == 0o600
    for mode in (0o620, 0o604):
        open_file().chmod(mode)
        assert call(svc, url=f"{web.base}/x")["data"]["error"] == "locked"


def test_if_mi_cant_tell_whether_everything_is_locked_it_is(web, monkeypatch):  # noqa: F811
    svc, real = service(tok=key(web)), os.lstat

    def no(path, *args, **kw):
        if str(path).endswith("locked"):
            raise PermissionError(13, "no")
        return real(path, *args, **kw)

    monkeypatch.setattr(locking.os, "lstat", no)
    result = call(svc, url=f"{web.base}/x")
    assert result["data"]["error"] == "locked" and "can't tell for sure: permission denied" in result["summary"]  # fmt: skip
    assert web.seen == [] and str(state()) not in result["summary"]


@pytest.mark.parametrize("breaks", ["lock", "disk"])
def test_an_error_while_it_is_written_opens_nothing_and_is_said(user, monkeypatch, capsys, breaks):
    write(**SIX)

    def fails(*args):
        raise faults.Told("can't write there") if breaks == "lock" else OSError(28, "full")

    monkeypatch.setattr(*((keyring, "count_lock") if breaks == "lock" else (caps, "_write")), fails)
    assert cli.main(["allow", "router"]) == 1
    assert "nothing was opened" in capsys.readouterr().err and Locks(state(), None).opened() == {}


# ------------------------------------------------------------ T10, T11: what is said of it


def test_list_secrets_says_what_is_locked_and_what_is_open(web):  # noqa: F811
    svc = service(tok=key(web, locked=True), other=key(web), third=key(web, locked=True))
    allow(Thing("secrets", "third"))

    def said():
        return {s["name"]: {k: s[k] for k in ("locked", "open_until") if k in s} for s in svc.list_secrets()["data"]["secrets"]}  # fmt: skip

    now = said()
    assert now["tok"] == {"locked": True} and now["other"] == {}
    until = time.strptime(now["third"]["open_until"], "%Y-%m-%dT%H:%M:%S%z")
    assert list(now["third"]) == ["open_until"] and until.tm_year >= 2026
    Locks(state(), None).lock_everything()
    assert set(map(str, said().values())) == {"{'locked': True}"}
    assert "everything in mi is locked" in svc.list_secrets()["summary"]


def test_it_says_the_end_that_comes_first_and_none_for_what_needs_no_opening(clock):
    cfg = parse({
        "secrets": {"k": {"ref": "keychain://mi/k", "locked": True}, "free": {"ref": "keychain://mi/free"}},
        "commands": {"c": {"path": sys.executable, "env": {"K": "k"}, "locked": True}, "d": {"path": sys.executable, "env": {"K": "k"}}},
    })  # fmt: skip
    allow(Thing("secrets", "k"), Thing("secrets", "free"), seconds=HOUR)
    allow(Thing("commands", "c"), seconds=4 * HOUR)
    said = Locks(state(), cfg).said
    first = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(clock.wall + HOUR))
    for thing in (Thing("commands", "c"), Thing("commands", "d"), Thing("secrets", "k")):
        assert said(thing) == {"open_until": first}
    assert said(Thing("secrets", "free")) == {}  # its `locked = true` was taken away since


def test_and_of_every_other_kind(monkeypatch):
    from mi_bot.service import Service

    svc = Service(parse(SIX))
    data = svc.list_secrets()["data"]
    for kind in ("commands", "databases", "mailboxes"):
        assert [each["locked"] for each in data[kind]] == [True]
    assert [s.get("locked") for s in data["secrets"]] == [None, True, True]


def test_health_and_doctor_say_when_everything_is_locked(web, capsys):  # noqa: F811
    svc = service(tok=key(web))
    assert svc.health()["status"] == "ok" and "locked" not in json.dumps(svc.health())
    write(**SIX)
    allow(Thing("databases", "shop"))
    cli.main(["doctor"])
    lines = [line for line in capsys.readouterr().out.splitlines() if line.startswith("locked ")]
    assert "the key router" in lines[0] and "shop" not in lines[0] and "not the database shop, until" in lines[1]  # fmt: skip
    Locks(state(), None).lock_everything()
    assert svc.health()["data"]["error"] == "locked"
    cli.main(["doctor"])
    assert "locked       everything, so no key can be used" in capsys.readouterr().out


def test_a_person_is_told_what_to_type(web):  # noqa: F811
    from mi_bot.uses import Uses

    uses = Uses(state(), "you", config=parse({"secrets": {"a": {"ref": "keychain://mi/a", "locked": True}, "b": {"ref": "keychain://mi/b", "locked": True}}}))  # fmt: skip
    with pytest.raises(locking.Locked) as caught:
        uses.may(["b", "a"])
    said = str(caught.value)
    assert said.startswith("b and a are locked: `") and said.endswith(" allow b a` opens them for an hour")  # fmt: skip


def test_the_files_hold_no_value(web):  # noqa: F811
    svc = service(tok=key(web, locked=True))
    allow(TOK)
    call(svc, url=f"{web.base}/x")
    Locks(state(), None).lock_everything()
    for name in ("open.json", "locked"):
        assert VALUE not in (state() / name).read_text()
    assert [p.name for p in state().glob(".open-*")] == []
