"""How often a key may be used (docs/sdlc/key-caps/spec.md), over MCP."""

import json
import subprocess
import sys
import time

import pytest
import test_call_command as commands
from test_call_api import call, key, web  # noqa: F401 - web is a fixture
from test_changes import User
from test_exchange import Curious, api, auth, cert, mi  # noqa: F401 - fixtures
from test_exchange import ask as ask_with_a_token

from fakes.model import act, http
from fakes.site import service
from mi_bot import caps
from mi_bot.config import ConfigError, parse
from mi_bot.paths import get_paths

HOUR, DAY = 3600, 86400


def file():
    return get_paths().state_dir / "caps.json"


def at(monkeypatch, seconds):
    monkeypatch.setattr(caps.time, "time", lambda: seconds)


def post(svc, web, **args):  # noqa: F811
    return call(svc, "POST", f"{web.base}/x", json={}, **args)


def test_at_the_limit_nothing_is_sent_until_the_oldest_is_a_day_old(web, monkeypatch):  # noqa: F811
    svc = service(tok=key(web, max_changes="2/day", confirm=False))
    for now in (1000, 5000):
        at(monkeypatch, now)
        assert post(svc, web)["status"] == "ok"
    at(monkeypatch, 1000 + DAY - 60 * 90)
    result = post(svc, web)
    assert result["status"] == "needs_user" and result["data"]["error"] == "cap_reached"
    assert (
        "2 changes in a day" in result["summary"]
        and "1 h 30 min" in result["summary"]
        and len(web.seen) == 2
    )
    at(monkeypatch, 1000 + DAY)  # one that was refused didn't count
    assert post(svc, web)["status"] == "ok" and post(svc, web)["data"]["error"] == "cap_reached"


def test_reads_dont_count_as_changes_and_do_as_uses(web):  # noqa: F811
    svc = service(tok=key(web, max_changes="1/day", max_uses="4/day", confirm=False))
    for _ in range(3):
        assert call(svc, url=f"{web.base}/x")["status"] == "ok"
    assert post(svc, web)["status"] == "ok"
    result = call(svc, url=f"{web.base}/x")
    assert result["data"]["error"] == "cap_reached" and "max_uses" in result["summary"]
    assert "max_changes" in post(svc, web)["summary"] and len(web.seen) == 4


def test_a_graphql_query_is_a_read(web):  # noqa: F811
    svc = service(
        tok=key(web, "GRAPHQL-READ {}/g", "POST {}/x", max_changes="1/day", confirm=False)
    )
    for _ in range(3):
        result = call(svc, "POST", f"{web.base}/g", json={"query": "{ me }"})
        assert result["status"] == "ok"
    assert post(svc, web)["status"] == "ok" and post(svc, web)["data"]["error"] == "cap_reached"


def test_the_strictest_of_two_holds(web, monkeypatch):  # noqa: F811
    svc = service(tok=key(web, max_changes=["1/hour", "2/day"], confirm=False))
    at(monkeypatch, 1000)
    assert post(svc, web)["status"] == "ok" and "1 change in an hour" in post(svc, web)["summary"]
    at(monkeypatch, 1000 + HOUR)
    assert post(svc, web)["status"] == "ok"
    at(monkeypatch, 1000 + 2 * HOUR)
    assert "2 changes in a day" in post(svc, web)["summary"]


def test_a_new_mi_goes_on_counting_and_the_record_being_off_changes_nothing(web):  # noqa: F811
    for n in range(3):
        svc = service(
            tok=key(web, max_changes="2/day", confirm=False), security={"record_uses": "off"}
        )
        assert (post(svc, web)["status"] == "ok") is (n < 2)
    assert set(json.loads(file().read_text())) == {"tok"}


def test_each_key_has_its_own(web):  # noqa: F811
    svc = service(
        tok=key(web, max_changes="1/day", confirm=False),
        other=key(web, confirm=False, auth="header:X-Key"),
    )
    assert post(svc, web)["status"] == "ok"
    assert post(svc, web, secret="other")["status"] == "ok"
    both = post(svc, web, secret=["other", "tok"])
    assert both["data"]["error"] == "cap_reached" and len(web.seen) == 2


def test_nobody_is_asked_about_what_the_limit_refuses(web):  # noqa: F811
    user = User()
    svc = service(tok=key(web, max_changes="1/day", confirm="changes"), confirm=user)
    assert post(svc, web)["status"] == "ok" and len(user.shown) == 1
    assert post(svc, web)["data"]["error"] == "cap_reached" and len(user.shown) == 1


def test_a_no_uses_nothing_up(web):  # noqa: F811
    svc = service(tok=key(web, max_changes="1/day", confirm="changes"), confirm=lambda *a: False)
    assert post(svc, web)["data"]["error"] == "confirmation_denied"
    assert not file().exists() and web.seen == []


def test_in_a_task_a_later_change_counts_without_the_key(web):  # noqa: F811
    """What the key brought back can carry its power, as for `confirm = "changes"`. The key may not go to
    /n, so mi doesn't add it there."""
    steps = [
        http("GET", f"{web.base}/me", auth="tok"),
        *(http("POST", f"{web.base}/n/{n}", json={}) for n in range(3)),
    ]
    svc = service(steps, tok=key(web, "{}/me", max_changes="2/day", confirm=False))
    result = svc.run_task({"task": f"post three things to {web.base}/n", "secrets": ["tok"]})
    assert result["status"] == "needs_user" and web.did() == ["GET /me", "POST /n/0", "POST /n/1"]
    assert "authorization" not in web.seen[1].headers


def test_a_redirect_that_sends_a_change_again_counts_again(web):  # noqa: F811
    web.pages["/x"] = (307, {"Location": "/y"}, {})
    svc = service(tok=key(web, max_changes="2/day", confirm=False))
    assert post(svc, web)["status"] == "ok" and web.did() == ["POST /x", "POST /y"]
    assert post(svc, web)["data"]["error"] == "cap_reached" and len(web.seen) == 2


def test_and_isnt_followed_past_the_limit(web):  # noqa: F811
    web.pages["/x"] = (307, {"Location": "/y"}, {})
    result = post(service(tok=key(web, max_changes="1/day", confirm=False)), web)
    assert (
        web.did() == ["POST /x"]
        and result["data"]["error"] == "cap_reached"
        and "307" in result["summary"]
    )


def test_a_command_counts_each_run_as_a_change():
    svc = commands.service(secrets={"tok": {"ref": "keychain://mi/tok", "max_changes": "2/day"}})
    for n in range(3):
        result = commands.call(svc)
        assert (result["status"] == "ok") is (n < 2)
    assert result["data"]["error"] == "cap_reached"


@pytest.mark.parametrize(
    "left",
    [
        "not json",
        "[]",
        '{"tok": {"changes": "12"}}',
        '{"tok": {"changes": [NaN]}}',
        '{"tok": {"changes": [1' + "0" * 400 + "]}}",
        '{"tok": 5}',
        '{"tok": {"changes": ["x"]}}',
    ],
)
def test_a_count_that_cant_be_read_stops_the_key(web, left):  # noqa: F811
    svc = service(tok=key(web, max_changes="2/day", confirm=False), other=key(web, confirm=False))
    file().parent.mkdir(parents=True, exist_ok=True)
    file().write_text(left)
    result = post(svc, web)
    assert (
        result["status"] == "needs_user"
        and result["data"]["error"] == "cap_unknown"
        and web.seen == []
    )
    assert file().name in result["summary"]
    assert post(svc, web, secret="other")["status"] == "ok"  # a key without a limit needs no count


def test_a_count_that_cant_be_written_stops_the_key(web, monkeypatch):  # noqa: F811
    def full(*args):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(caps, "_write", full)
    result = post(service(tok=key(web, max_changes="2/day", confirm=False)), web)
    assert result["data"]["error"] == "cap_unknown" and web.seen == []


def test_a_clock_that_was_ahead_doesnt_lock_a_key_for_years(web, monkeypatch):  # noqa: F811
    svc = service(tok=key(web, max_changes="1/day", confirm=False))
    at(monkeypatch, 10**10)
    assert post(svc, web)["status"] == "ok"
    at(monkeypatch, 10**9)
    assert (
        post(svc, web)["data"]["error"] == "cap_reached"
    )  # it was used a moment ago, as far as anyone knows
    at(monkeypatch, 10**9 + DAY)
    assert post(svc, web)["status"] == "ok"


RACE = """
import sys, time
from pathlib import Path
from mi_bot import caps, keyring
keyring.lock_dir = lambda: Path(sys.argv[2])
from mi_bot.config import parse
spec = parse({"secrets": {"k": {"ref": "keychain://mi/k", "max_changes": "20/day"}}}).secrets["k"]
book, got = caps.Caps(Path(sys.argv[1])), 0
time.sleep(max(0, float(sys.argv[3]) - time.time()))
for _ in range(15):
    try:
        book.take([(spec, "changes")]); got += 1
    except caps.CapReached:
        pass
print(got)
"""


def test_several_mi_at_once_never_take_more_than_there_are(tmp_path):
    start = str(time.time() + 1.5)
    runs = [subprocess.Popen([sys.executable, "-c", RACE, str(tmp_path / "s"), str(tmp_path / "locks"), start],
                             stdout=subprocess.PIPE, text=True) for _ in range(4)]  # fmt: skip
    assert sum(int(run.communicate(timeout=60)[0]) for run in runs) == 20


def test_an_agent_sees_the_limits_and_what_is_left(web):  # noqa: F811
    svc = service(
        tok=key(web, max_changes=["5/hour", "9/day"], max_uses="50/day", confirm=False),
        other=key(web),
    )
    post(svc, web)
    other, tok = sorted(svc.list_secrets()["data"]["secrets"], key=lambda one: one["name"])
    assert tok["max_changes"] == ["5/hour", "9/day"] and tok["max_uses"] == ["50/day"]
    assert tok["changes_left"] == 4 and tok["uses_left"] == 49
    assert not {"max_changes", "changes_left"} & other.keys()


@pytest.mark.parametrize("text", ["20", "20/week", "0/day", "-1/day", "10001/day", "x/day", "2.5/day", "", 20, True, [], ["1/day", "2/day"],
                                  ["1/day", 5], {}])  # fmt: skip
@pytest.mark.parametrize("name", ["max_changes", "max_uses"])
def test_what_a_limit_may_say(name, text):
    with pytest.raises(ConfigError, match=f"secrets.k.{name}"):
        parse({"secrets": {"k": {"ref": "keychain://mi/k", name: text}}})


@pytest.mark.parametrize("more", [
    {"mcp_servers": {"s": {"path": sys.executable, "env": {"KEY": "k"}}}},
    {"mcp_servers": {"s": {"url": "https://x.example/mcp", "secret": "k"}}},
    {"mail": {"m": {"host": "imap.x.example", "user": "a@x.example", "password": "k", "folders": ["INBOX"]}}},
])  # fmt: skip
def test_a_limit_that_mi_couldnt_keep_is_refused(more):
    def config(**limit):
        return parse(
            {
                "secrets": {
                    "k": {"ref": "keychain://mi/k", "allow_urls": ["https://x.example/"], **limit}
                },
                **more,
            }
        )

    config()
    with pytest.raises(ConfigError, match="max_changes"):
        config(max_changes="2/day")


def test_nobody_is_asked_about_a_run_that_the_limit_refuses():
    user = User()
    svc = commands.service(commands.command(confirm=True), confirm=user,
                           secrets={"tok": {"ref": "keychain://mi/tok", "max_uses": "1/day"}})  # fmt: skip
    assert commands.call(svc)["status"] == "ok"
    asked = len(user.shown)
    assert commands.call(svc)["data"]["error"] == "cap_reached" and len(user.shown) == asked == 1


def test_a_key_given_to_a_plugin_counts_as_a_change():
    """mi can't see what a tool that isn't its own does with it."""
    from mi_bot.scrub import Scrubber
    from mi_bot.secrets.broker import SecretBroker
    from mi_bot.uses import Uses

    cfg = parse({"secrets": {"tok": {"ref": "keychain://mi/tok", "max_changes": "1/day"}}})
    record = Uses(get_paths().state_dir, "agent")

    def broker():
        return SecretBroker(
            cfg,
            {"keychain": commands.Store()},
            {"tok"},
            Scrubber(),
            lambda *a: True,
            None,
            "t",
            record=record,
        )

    broker().get("tok", "a_plugin", "x.example")
    with pytest.raises(caps.CapReached):
        broker().get("tok", "a_plugin", "x.example")


def test_the_count_is_for_this_user_only_and_holds_no_value(web):  # noqa: F811
    from fakes.site import VALUE

    post(service(tok=key(web, max_changes="2/day", confirm=False)), web)
    assert VALUE not in file().read_text() and list(json.loads(file().read_text())) == ["tok"]
    if sys.platform != "win32":
        assert file().stat().st_mode & 0o077 == 0
    assert [p.name for p in file().parent.glob(".caps-*")] == []


def test_mi_secrets_add_writes_the_limits(capsys):
    from mi_bot import cli, config

    assert cli.main(["secrets", "add", "k", "--keychain", "keychain://mi/k", "--url", "https://x.example/", "--max-changes", "5/hour",
                     "--max-changes", "20/day", "--max-uses", "99/day"]) == 0  # fmt: skip
    spec = config.load(get_paths().config_file).secrets["k"]
    assert [str(c) for c in spec.max_changes] == ["5/hour", "20/day"] and [
        str(c) for c in spec.max_uses
    ] == ["99/day"]


def test_the_file_doesnt_grow_without_end(web, monkeypatch):  # noqa: F811
    svc = service(tok=key(web, max_uses="10000/day"))
    for day in range(5):
        at(monkeypatch, 10**9 + day * 2 * DAY)
        call(svc, url=f"{web.base}/x")
    assert len(json.loads(file().read_text())["tok"]["uses"]) == 1


def test_a_plugin_that_may_not_have_a_key_any_more_costs_no_question_and_no_token(mi, auth):  # noqa: F811
    user = User()
    svc = mi(
        [act("plugin", args={})],
        user=user,
        confirm=True,
        max_changes="1/day",
        runner={"tools": {"plugin": Curious()}},
    )
    svc.uses.caps.take([(svc.config.secrets["tok"], "changes")])
    result = svc.run_task({"task": "look"})
    assert result["status"] == "needs_user" and "1 change in a day" in result["summary"]
    assert user.shown == [] and auth.seen == [] and svc.store.fetched == []


def test_a_plugin_is_still_given_an_env_file(tmp_path):
    """It has no limit, and isn't a secret whose limit could be looked up."""
    from mi_bot.scrub import Scrubber
    from mi_bot.secrets.broker import SecretBroker
    from mi_bot.uses import Uses

    (tmp_path / ".env").write_text("API=an-env-files-own-key-1\n")
    cfg = parse({"envfiles": {"app": {"path": str(tmp_path / ".env")}}})
    record = Uses(get_paths().state_dir, "agent")
    broker = SecretBroker(
        cfg, {}, set(), Scrubber(), lambda *a: True, None, "t", record=record, entries={"app"}
    )
    assert broker.env_file("app", "a_plugin", "x").keys() == ["API"]


def test_asking_for_a_token_is_a_use_too(mi, auth, api):  # noqa: F811
    """Its key goes to the token server. An agent that asks again and again of one that refuses sends it each time."""
    auth.page = (400, {}, {"error": "invalid_client"})
    svc = mi(max_uses="2/day")
    said = [ask_with_a_token(svc, url=f"{api.base}/x")["data"]["error"] for _ in range(4)]
    assert said[2:] == ["cap_reached"] * 2 and len(auth.seen) == 2 and api.seen == []


def test_a_key_with_a_token_can_make_its_changes(mi, auth, api):  # noqa: F811
    svc = mi(max_changes="2/day", confirm=False)
    said = [
        ask_with_a_token(svc, method="POST", url=f"{api.base}/x", json={})["status"]
        for _ in range(3)
    ]
    assert said == ["ok", "ok", "needs_user"] and len(auth.seen) == 1 and len(api.seen) == 2


def test_looking_whether_a_site_takes_a_key_is_a_use(web):  # noqa: F811
    """It also asks once without the key, to compare, and that is none."""
    svc = service(tok=key(web, max_uses="1/day"))
    said = [svc.check_secret({"name": "tok", "url": f"{web.base}/me"}) for _ in range(2)]
    assert said[0]["status"] == "ok" and said[1]["data"]["error"] == "cap_reached"
    assert sum("authorization" in request.headers for request in web.seen) == 1


@pytest.mark.skipif(sys.platform == "win32", reason="links need a right of their own there")
def test_two_ways_to_the_same_folder_have_one_lock(tmp_path):
    from mi_bot import filelock, keyring

    (tmp_path / "real").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "real")
    (tmp_path / "real" / "caps.json").symlink_to(
        tmp_path / "elsewhere.json"
    )  # `take` puts a file in its place
    taken = tmp_path / "real" / ".caps.json.lock"
    for folder in ("real", "link"):
        with keyring.count_lock(tmp_path / folder / "caps.json"):
            assert filelock.is_held(taken)
    (tmp_path / "real" / "caps.json").unlink()
    (tmp_path / "real" / "caps.json").write_text("{}")  # as `take` puts a file in the link's place
    with keyring.count_lock(tmp_path / "real" / "caps.json"):
        assert filelock.is_held(taken)


def test_a_lock_that_cant_be_had_names_no_folder_either(web, monkeypatch):  # noqa: F811
    from mi_bot import faults, keyring

    def no_lock(path):
        raise faults.Told("can't write in /Users/ann/.local/state/mi/locks")

    monkeypatch.setattr(keyring, "count_lock", no_lock)
    result = post(service(tok=key(web, max_changes="2/day", confirm=False)), web)
    assert (
        result["data"]["error"] == "cap_unknown"
        and "ann" not in result["summary"]
        and web.seen == []
    )


def test_a_count_that_is_damaged_names_no_folder_of_yours(web):  # noqa: F811
    """A client in a container may read it."""
    svc = service(tok=key(web, max_changes="2/day", confirm=False))
    file().parent.mkdir(parents=True, exist_ok=True)
    file().write_text("not json")
    said = post(svc, web)["summary"]
    assert (
        "caps.json" in said
        and str(file().parent) not in said
        and file().parent.name + "/caps" not in said
    )
