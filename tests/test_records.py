"""Finding things again in the history and the record of uses (docs/sdlc/next-asks/spec.md W2 to
W4), through the CLI."""

import json
import os
import time
from datetime import datetime, timedelta, timezone

import pytest

from mi_bot import cli, who
from mi_bot.history import History
from mi_bot.paths import get_paths
from mi_bot.scrub import Scrubber
from mi_bot.uses import Uses

CONFIG = """
[secrets.github]
ref = "keychain://mi/github"

[secrets.openai]
ref = "op://Personal/OpenAI/key"
"""


@pytest.fixture
def at(monkeypatch):
    """Write lines as mi would have some time ago: the clock it reads is this one."""
    real = time.strftime

    def _at(moment, client=""):
        moment = moment if isinstance(moment, datetime) else datetime.now().astimezone() - moment
        monkeypatch.setattr(
            time, "strftime", lambda f, *a: real(f, *a) if a else moment.strftime(f)
        )
        who.client.set(client)

    yield _at
    who.client.set("")


def used(*keys, by="agent", where="https://api.example/x", **kw):
    Uses(get_paths().state_dir, by).start("t", keys, Scrubber(), method="GET", url=where, **kw).end(
        "200"
    )


def put(what, key, where, **kw):
    History(get_paths().state_dir, "agent").add(what, key, where, known=Scrubber(), **kw)


def configure(text=CONFIG):
    get_paths().config_file.parent.mkdir(parents=True, exist_ok=True)
    get_paths().config_file.write_text(text)


@pytest.fixture
def mi(capsys):
    def _mi(*argv, code=0):
        capsys.readouterr()
        assert cli.main(list(argv)) == code
        return capsys.readouterr()

    return _mi


def ago(**kw):
    return timedelta(**kw)


# ------------------------------------------------------------------------ --since (W2)


@pytest.mark.parametrize("since, shown", [
    ("20m", ["c"]), ("90m", ["b", "c"]), ("4h", ["a", "b", "c"]), ("1d", ["a", "b", "c"]),
    ("0m", []),
])  # fmt: skip
@pytest.mark.parametrize("which", ["history", "uses"])
def test_since_so_long_ago(at, mi, which, since, shown):
    for key, moment in (("a", ago(hours=3)), ("b", ago(hours=1)), ("c", ago(minutes=5))):
        at(moment)
        used(key)
        put("saved", key, "x")
    argv = ["history", "--jsonl", "--since", since, *(["--uses"] if which == "uses" else [])]
    lines = [json.loads(line) for line in mi(*argv).out.splitlines()]
    assert [e["key"] if which == "history" else e["keys"][0] for e in lines] == shown


def test_since_a_date_begins_at_midnight_here(at, mi):
    midnight = datetime(2026, 11, 3).astimezone()
    for key, moment in (("before", midnight - ago(seconds=1)), ("at", midnight)):
        at(moment)
        used(key)
    out = mi("history", "--uses", "--since", "2026-11-03").out
    assert "  at: GET" in out and "before" not in out


def test_moments_are_compared_not_their_text(at, mi):
    """A laptop that travelled: the same clock time elsewhere is another moment."""
    now = datetime.now().astimezone()
    for key, moment, zone in (
        ("old-but-reads-late", now - ago(hours=3), timezone(ago(hours=14))),
        ("new-but-reads-early", now - ago(hours=1), timezone(-ago(hours=12))),
    ):
        at(moment.astimezone(zone))
        used(key)
    out = mi("history", "--uses", "--since", "2h").out
    assert "new-but-reads-early" in out and "old-but-reads-late" not in out


@pytest.mark.parametrize("text", [
    "", "2", "2w", "2H", "-2h", "1.5h", " 2h", "2h ", "yesterday", "2026-13-01", "2026-02-30", "20261201",
    "2026-12-1", "2026-12-01T10:00", "0000-01-01", "9" * 30 + "d", "9" * 5000 + "d", "٣d",
])  # fmt: skip
def test_any_other_time_is_refused_with_the_forms(capsys, text):
    with pytest.raises(SystemExit) as stopped:
        cli.main(["history", f"--since={text}"])
    assert stopped.value.code == 2
    assert "give 90m, 2h, 7d or a date such as 2026-12-01" in capsys.readouterr().err


def test_since_shows_all_of_them_and_no_filter_the_last_fifty(at, mi):
    at(ago(minutes=5))
    for n in range(60):
        used(f"k{n}")
    all_of_them = mi("history", "--uses", "--since", "1h", "--jsonl")
    assert len(all_of_them.out.splitlines()) == 60 and all_of_them.err == ""
    last = mi("history", "--uses", "--jsonl")
    assert len(last.out.splitlines()) == 50 and "10 older" in last.err
    assert len(mi("history", "--uses", "--since", "1h", "-n", "3").out.splitlines()) == 3


# ------------------------------------------------------------ --client and --json (W2)


@pytest.mark.parametrize("which", [[], ["--uses"]])
def test_client_finds_a_program_in_any_case(at, mi, which):
    for key, client in (("a", "Claude-Code 2.1.0"), ("b", "cursor 9"), ("c", "")):
        at(ago(minutes=5), client)
        used(key)
        put("saved", key, "x")
    found = mi("history", *which, "--client", "claude-code").out.splitlines()
    assert len(found) == 1 and found[0].endswith("  (Claude-Code 2.1.0)")
    everything = mi("history", *which).out.splitlines()
    assert len(everything) == 3 and not everything[2].endswith(")")
    nothing = mi("history", *which, "--client", "codex").out
    assert "matches" in nothing and "nothing yet" not in nothing


def without_a_client():
    """The records as an mi from before wrote them."""
    for file in get_paths().state_dir.glob("*.jsonl"):
        lines = [json.loads(line) for line in file.read_text().splitlines()]
        file.write_text("".join(
            json.dumps({k: v for k, v in e.items() if k != "client"}) + "\n" for e in lines))  # fmt: skip


@pytest.mark.parametrize("which", [[], ["--uses"], ["--keys"]])
def test_a_line_from_before_is_still_shown(mi, which):
    configure()
    used("github")
    put("saved", "github", "keychain://mi/github")
    without_a_client()
    out = mi("history", *which).out
    assert "github" in out and "None" not in out and "()" not in out
    if which != ["--keys"]:
        assert "matches" in mi("history", *which, "--client", "x").out


def test_json_is_one_object_a_line_as_stored(at, mi):
    at(ago(minutes=5), "claude-code 2.1.0")
    used("a", in_play=["b"])
    used("b")
    put("copied", "K", "/x/.env", **{"from": "/y/.env"})
    lines = [json.loads(line) for line in mi("history", "--uses", "--jsonl").out.splitlines()]
    assert lines == Uses(get_paths().state_dir, "you").read() and len(lines) == 2
    assert lines[0]["client"] == "claude-code 2.1.0" and lines[0]["in_play"] == ["b"]
    (line,) = mi("history", "--jsonl").out.splitlines()
    assert json.loads(line) == History(get_paths().state_dir, "you").read()[0]
    assert mi("history", "--jsonl", "--client", "nobody").out == ""


def test_a_name_someone_wrote_into_the_file_is_plain_in_the_terminal(mi):
    used("a")
    (file,) = get_paths().state_dir.glob("uses-*.jsonl")
    file.write_text(file.read_text().replace('"client": ""', '"client": "\\u001b[2J\\nx"'))
    out = mi("history", "--uses").out
    assert "(?[2J?x)" in out and "\x1b" not in out


# ------------------------------------------------------------------------- --keys (W3)


def rows(mi, *argv):
    out = mi("history", "--keys", *argv)
    return {row["key"]: row for row in map(json.loads, mi("history", "--keys", "--jsonl").out.splitlines())}, out  # fmt: skip


def line_of(out, key):
    return next(line for line in out.splitlines() if line.startswith(f"{key} "))


def test_a_key_shows_when_it_was_stored_and_used_and_by_whom(at, mi):
    configure()
    at(ago(days=50))
    put("saved", "github", "keychain://mi/github")
    for days, client in ((40, "cursor 9"), (5, "claude-code 2.1.0"), (1, "claude-code 2.1.1")):
        at(ago(days=days), client)
        used("github")
    at(ago(hours=1))
    used("github", by="you")
    used("other", in_play=["openai"])
    table, out = rows(mi)
    github = table["github"]
    assert github["uses_30_days"] == 3 and github["clients"] == ["you", "claude-code", "cursor"]
    assert github["stored"][:10] == (datetime.now() - ago(days=50)).strftime("%Y-%m-%d")
    assert github["last_used"][:13] == (datetime.now() - ago(hours=1)).strftime("%Y-%m-%dT%H")
    line = line_of(out.out, "github")
    assert "3 in 30 days, by you, claude-code, cursor" in line and "stored 20" in line
    # a request sent later in the same task, without the key, is no use of it
    assert table["openai"] == {"key": "openai", "stored": None, "last_used": None,
                               "uses_30_days": 0, "clients": []}  # fmt: skip
    assert "stored not known" in line_of(out.out, "openai")
    assert line_of(out.out, "openai").endswith("never used")
    assert "one to remove, or to narrow" in out.out and "other" not in table
    assert f"goes back to {(datetime.now() - ago(days=40)):%Y-%m-%d}" in out.out


@pytest.mark.parametrize("outcome", ["not_started", "not_sent"])
def test_what_was_recorded_and_then_didnt_happen_is_no_use(mi, outcome):
    configure()
    Uses(get_paths().state_dir, "agent").start("t", ["github"], Scrubber()).end(outcome)
    table, out = rows(mi)
    assert table["github"]["last_used"] is None and table["github"]["uses_30_days"] == 0
    assert line_of(out.out, "github").endswith("never used")


@pytest.mark.parametrize("after", [
    lambda: put("removed", "github", "keychain://mi/github"),
    lambda: put("replaced", "github", "keychain://mi/github", outcome="verify_failed"),
    lambda: configure('[secrets.github]\nref = "op://Personal/GitHub/token"\n'),
])  # fmt: skip
def test_what_is_there_now_may_not_be_what_mi_stored(mi, after):
    configure()
    put("saved", "github", "keychain://mi/github")
    assert rows(mi)[0]["github"]["stored"]
    after()
    assert rows(mi)[0]["github"]["stored"] is None


def test_a_new_value_under_another_name_is_the_same_keys(at, mi):
    configure(CONFIG + '[secrets.twin]\nref = "keychain://mi/github"\n')
    at(ago(days=9))
    put("saved", "github", "keychain://mi/github")
    at(ago(days=2))
    put("replaced", "twin", "keychain://mi/github")
    table, _ = rows(mi)
    assert table["github"]["stored"] == table["twin"]["stored"]
    assert table["twin"]["stored"][:10] == (datetime.now() - ago(days=2)).strftime("%Y-%m-%d")


@pytest.fixture
def env(tmp_path):
    folder = tmp_path / "app"
    folder.mkdir()
    file = folder / ".env"
    file.write_text("A=1\n")
    # the config may write the path another way than the records, which have the real one
    other_way = f"{folder.as_posix()}/../app"
    configure(f'[envfiles.app]\npath = "{other_way}/.env"\npublic_keys = ["LEVEL"]\n'
              f'[envfiles.app.keys]\nQUIET = ["https://q.example/"]\n'
              f'[secrets.one]\nref = "dotenv://{other_way}/b.env#ONE"\n')  # fmt: skip
    return os.path.realpath(file)


def test_an_env_files_row_joins_its_keys_and_each_one_used_has_its_own(at, mi, env):
    at(ago(days=3))
    put("set", "BUSY", env)
    at(ago(days=2), "cursor 9")
    used("app.BUSY", "app.TOO")  # one request with two of its keys is one use of the file
    at(ago(days=1), "claude-code 2")
    used("app.BUSY")
    used("app")  # the whole file, given to a command
    at(ago(hours=1))
    put("set", "BUSY", env.replace(".env", "another.env"))
    table, out = rows(mi)
    assert list(table) == ["one", "app", "app.BUSY", "app.QUIET", "app.TOO"]
    assert [table[k]["uses_30_days"] for k in table] == [0, 3, 2, 0, 1]
    assert table["app"]["clients"] == ["claude-code", "cursor"]
    stored = (datetime.now() - ago(days=3)).strftime("%Y-%m-%d")
    assert table["app"]["stored"][:10] == table["app.BUSY"]["stored"][:10] == stored
    assert line_of(out.out, "app.QUIET").endswith("never used on its own")


def test_a_key_mi_wrote_into_a_file_is_stored_until_it_is_moved(mi, env):
    b = env.replace(".env", "b.env")
    put("set", "ONE", b)
    put("set", "TWO", b)
    assert rows(mi)[0]["one"]["stored"]
    put("moved", "TWO", env, **{"from": b})
    assert rows(mi)[0]["one"]["stored"]  # another key of that file
    put("moved", "ONE", env, **{"from": b})
    table, _ = rows(mi)
    assert table["one"]["stored"] is None and table["app"]["stored"]


@pytest.mark.parametrize("detail, says, row", [
    ("off", "a use since then isn't counted", "no use recorded"),
    ("site", "leaves out paths and arguments", "never used"), ("path", None, "never used"),
])  # fmt: skip
def test_it_says_what_the_record_leaves_out(mi, detail, says, row):
    configure(f'[security]\nrecord_uses = "{detail}"\n{CONFIG}')
    used("github")
    out = mi("history", "--keys").out
    assert "goes back to" in out and line_of(out, "openai").endswith(row)
    assert says is None or says in out
    assert ("one to remove" in out) is (detail != "off") and ("record_uses" in out) is bool(says)
    as_json = mi("history", "--keys", "--jsonl")
    assert len(as_json.out.splitlines()) == 2 and "goes back to" in as_json.err


def test_an_empty_record_blames_no_key(mi):
    configure()
    out = mi("history", "--keys").out
    assert "No use of a key is recorded yet" in out and "one to remove" not in out
    configure("")
    assert "no key is configured" in mi("history", "--keys").out


def test_a_name_the_record_hides_is_said(mi):
    configure()
    scrubber = Scrubber()
    scrubber.add("x", "github")
    Uses(get_paths().state_dir, "agent").start("t", ["github"], scrubber, url="https://a.example/")
    out = mi("history", "--keys").out
    assert line_of(out, "github").endswith("never used") and "Some uses can't be counted" in out


def test_many_names_are_cut_short(at, mi):
    configure()
    for n in range(8):
        at(ago(minutes=9 - n), f"program-{'abcdefgh'[n]}")
        used("github")
    line = line_of(mi("history", "--keys").out, "github")
    assert "program-h, " in line and line.endswith("program-d, 3 more")


@pytest.mark.parametrize("more", [["--since", "2h"], ["--client", "x"], ["-n", "3"]])
def test_keys_refuses_what_it_wouldnt_use(mi, more):
    configure()
    assert "leave out" in mi("history", "--keys", *more, code=2).err


def test_records_that_cant_be_read_are_said(mi, monkeypatch):
    configure()

    def denied(self, *a):
        raise PermissionError("history.jsonl")

    monkeypatch.setattr(History, "read", denied)
    assert "can't be read (permission denied)" in mi("history", "--keys", code=1).err


# ------------------------------------------------------------------------ mi doctor (W4)


def note(capsys):
    """(its exit code, its note on old keys)"""
    capsys.readouterr()
    code = cli.main(["doctor"])
    notes = [line for line in capsys.readouterr().out.splitlines() if line.startswith("note")]
    return code, "".join(notes)


def test_doctor_names_a_key_stored_long_ago_and_fails_for_nothing(at, capsys):
    configure()
    clean = note(capsys)
    assert clean[1] == ""
    at(ago(days=179))
    put("saved", "github", "keychain://mi/github")
    assert note(capsys) == clean
    at(ago(days=181))
    put("saved", "github", "keychain://mi/github")
    code, said = note(capsys)
    day = (datetime.now() - ago(days=181)).strftime("%Y-%m-%d")
    assert code == clean[0] and f"github ({day})" in said and "openai" not in said
    at(ago(days=1))
    put("replaced", "github", "keychain://mi/github")
    assert note(capsys) == clean


def test_doctor_names_an_old_key_of_an_env_file_but_no_public_one(at, capsys, env):
    at(ago(days=200))
    put("set", "STRIPE", env)
    put("set", "LEVEL", env)
    put("set", "ONE", env.replace(".env", "b.env"))
    put("set", "ELSE", env.replace(".env", "c.env"))
    _, said = note(capsys)
    assert "app.STRIPE (" in said and "one (" in said and "LEVEL" not in said and "ELSE" not in said


def test_doctor_goes_on_when_the_history_cant_be_read(capsys, monkeypatch):
    configure()
    clean, _ = note(capsys)

    def denied(self):
        raise PermissionError("history.jsonl")

    monkeypatch.setattr(History, "read", denied)
    code, said = note(capsys)
    assert code == clean and "can't be read (permission denied)" in said
