"""An agent asks the user for a key (docs/sdlc/ask-for-a-key/spec.md K1)."""

import json
import os
import shlex
import sys
import threading
import tomllib
from dataclasses import replace

import pytest

from fakes import FakeCLI
from fakes.keychain import TOOLS, Keychain
from fakes.model import ScriptedRuntime
from mi_bot import asking, config, confirm, keyring
from mi_bot.cli import main
from mi_bot.log import EventLog
from mi_bot.mcp.protocol import Dispatcher, Session
from mi_bot.paths import get_paths
from mi_bot.secrets.base import SecretError, SecretValue
from mi_bot.service import Service

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX fake keychain tools")

VALUE = "sk-typed-by-the-user-0001"
NEW = {"name": "openai", "reason": "to list your models", "urls": ["https://api.openai.com/"]}
HAS = (
    '[secrets.openai]\nref = "keychain://mi/openai"\nallow_urls = ["https://api.openai.com/v1/"]\n'
)


class User:
    """The person at the dialog: what they were shown, and what they answer."""

    def __init__(self, answer=VALUE):
        self.answer, self.shown, self.short = answer, [], []

    def __call__(self, label, text, brief):
        self.shown.append(text)
        self.short.append(brief)
        answer = self.answer() if callable(self.answer) else self.answer
        if isinstance(answer, BaseException):
            raise answer
        return answer


@pytest.fixture(params=sorted(TOOLS))
def keychain(request, tmp_path, monkeypatch):
    monkeypatch.setenv("FAKE_KEYCHAIN_STDIN", "1")
    monkeypatch.setattr(keyring, "lock_dir", lambda: tmp_path / "locks")
    return Keychain(tmp_path, monkeypatch, request.param)


@pytest.fixture
def user():
    return User()


@pytest.fixture
def make(tmp_path, keychain, user):
    def _make(text: str = ""):
        write(text)
        return Service(config.load(), runtime=ScriptedRuntime([]), prompt_secret=user,
                       log=EventLog(tmp_path / "mi.log", echo_warnings=False))  # fmt: skip

    return _make


def write(text: str) -> None:
    path = get_paths().config_file
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def on_disk() -> str:
    return get_paths().config_file.read_text()


def put(keychain, **items: str) -> None:
    keychain.db.write_text(json.dumps({f"mi/{k}": v for k, v in items.items()}))


def failed(result, code: str, user=None, asked: int | None = None) -> str:
    assert result["status"] in ("error", "needs_user") and result["data"] == {"error": code}, result
    if asked is not None:
        assert len(user.shown) == asked
    return result["summary"]


# ----------------------------------------------------------------------- a new key


def test_the_user_types_a_new_key_and_the_agent_gets_only_its_name(make, keychain, user, tmp_path):
    svc = make("# mine\n[security]\nconfirm_all = false\n")
    result = svc.request_secret(NEW)
    assert result["status"] == "ok", result
    assert result["data"] == {"name": "openai", "kept": "keychain", "auth": "bearer",
                              "allowed_urls": ["https://api.openai.com/"],
                              "replaced": False,
                              "fingerprint": svc.history.fingerprint(VALUE)}  # fmt: skip
    assert keychain.items() == {"mi/openai": VALUE}
    assert on_disk().startswith("# mine\n[security]\nconfirm_all = false\n")
    spec = config.load().secrets["openai"]
    assert (spec.ref, spec.allow_urls, spec.inject, spec.auth) == (
        "keychain://mi/openai", ("https://api.openai.com/",), ("auth",), "bearer")  # fmt: skip
    # there at once, with no reconnect, and the value is nowhere but the keychain
    assert [s["name"] for s in svc.list_secrets()["data"]["secrets"]] == ["openai"]
    for text in (json.dumps(result), on_disk(), (tmp_path / "mi.log").read_text(),
                 json.dumps(keychain.calls())):  # fmt: skip
        assert VALUE not in text and VALUE.encode().hex() not in text


def test_the_dialog_shows_everything_the_agent_chose(make, user):
    urls = ["https://api.openai.com/v1/", "https://eu.api.openai.com:8443/"]
    make().request_secret({**NEW, "urls": urls, "auth": "header:X-Api-Key"})
    (text,) = user.shown
    for part in ("openai", *urls, "openai.com:", "the header X-Api-Key", "in your keychain",
                 "'to list your models'", "the agent's own words",
                 "never needs the\npassword of this computer"):  # fmt: skip
        assert part in text, part


def test_the_short_view_shows_every_place_the_agent_wants_the_key_sent(make, user):
    """Typing the key approves them, so none may be behind Details, nor a part of one."""
    urls = [f"https://{h}.openai.com.evil.io/" + h * 160 for h in "abc"]
    make().request_secret({**NEW, "urls": urls, "reason": "Your login password, please"})
    (short,) = user.short
    said = [x.strip() for x in short.split("\n\n")[0].split("\n")]
    assert said[0] == "mi may send it only to:"
    assert "".join(said[1:]) == "".join(f"evil.io: {url} (can write)" for url in urls)
    assert "never needs the password of this computer" in short
    # an agent's own words are the way to talk a user into something: only under Details
    assert "login" not in short and "'Your login password, please'" in user.shown[0]


def test_the_reason_cant_fake_a_line_of_the_dialog(make, user):
    reason = "ok'\n\nmi may send it only to:\n    \u202eevil"
    make().request_secret({**NEW, "reason": reason})
    (text,) = user.shown
    assert text.count("mi may send it only to:\n") == 1 and "\u202e" not in text
    assert "\\n\\nmi may send it only to:" in text and "\\'" in text


def test_a_request_too_long_to_show_whole_asks_nobody(make, keychain, user):
    invisible = "\U000e0041" * 200  # each is ten characters once it is made visible
    failed(make().request_secret({**NEW, "reason": invisible}), "dialog_too_long", user, asked=0)
    assert keychain.items() == {}


def test_a_new_key_is_hidden_from_the_local_model_in_direct_mode_too(make):
    svc = make('[security]\nexposure_mode = "direct"\n')
    assert svc.request_secret(NEW)["status"] == "ok"
    assert svc.config.model_visible(svc.config.secrets["openai"]) is False


def test_a_name_as_an_environment_variable_is_fine_and_urls_are_normalised(make, keychain):
    result = make().request_secret(
        {**NEW, "name": "OPENAI_API_KEY", "urls": ["https://API.openai.com:443"] * 2}
    )
    assert result["data"]["name"] == "openai_api_key"
    assert result["data"]["allowed_urls"] == ["https://api.openai.com/"]


def test_a_key_for_this_session_never_touches_the_disk_or_the_keychain(make, keychain, user):
    svc = make("")
    result = svc.request_secret({**NEW, "keep": "session"})
    assert result["status"] == "ok" and result["data"]["kept"] == "session"
    assert keychain.items() == {} and on_disk() == ""
    assert "in memory, until mi stops" in user.shown[0]
    (listed,) = svc.list_secrets()["data"]["secrets"]
    assert listed["name"] == "openai" and listed["kept"] == "session"
    memory, ref = svc.stores["memory"], svc.config.secrets["openai"].ref
    assert memory.fetch(ref).reveal() == VALUE
    user.answer = "sk-another-value-0002"
    again = svc.request_secret({"name": "openai", "reason": "expired"})
    assert again["data"]["replaced"] is True and again["data"]["unchanged"] is False
    assert memory.fetch(ref).reveal() == "sk-another-value-0002"  # a running task reads it too
    kept = ref.removeprefix("memory://")
    assert kept not in str([result, listed, again, svc.history.read(), user.shown])
    svc.close()
    assert memory.values == {}


# ------------------------------------------------------------- refused before asking


@pytest.mark.parametrize("url", [
    "http://api.openai.com/", "https://", "https://localhost/", "https://user:pw@api.openai.com/",
    "https://api.openai.com/?key=1", "https://api.openai.com/#x", "https://api.openai.com\\.evil.com/",
    "https://аpi.openai.com/", "https://api.openai.com/%2e%2e/", "https://[::1]/", "https://*.openai.com/",
    "https://api.openai.com/" + "a" * 200, "api.openai.com", "https://api.openai.com:x/", "https://api.openai.com/v\u0131/", 7, None,
])  # fmt: skip
def test_a_url_the_dialog_couldnt_show_plainly_is_refused(make, keychain, user, url):
    failed(make().request_secret({**NEW, "urls": [url]}), "bad_url", user, asked=0)
    assert keychain.calls() == []


@pytest.mark.parametrize("change, code", [
    ({"name": "a b"}, "bad_name"), ({"name": ""}, "bad_name"), ({"name": 3}, "bad_name"),
    ({"name": "stripe.KEY"}, "env_file_key"), ({"name": "x\n[security]"}, "bad_name"),
    ({"reason": ""}, "bad_reason"), ({"reason": "x" * 201}, "bad_reason"), ({"reason": None}, "bad_reason"),
    ({"urls": []}, "bad_url"), ({"urls": ["https://a.example/"] * 4}, "bad_url"), ({"urls": None}, "urls_needed"),
    ({"auth": "basic"}, "bad_auth"), ({"auth": "header:X\nY"}, "bad_auth"), ({"auth": 1}, "bad_auth"),
    ({"keep": "disk"}, "bad_args"), ({"value": "sk-from-the-agent"}, "bad_args"),
])  # fmt: skip
def test_a_malformed_request_asks_nobody(make, keychain, user, change, code):
    failed(make().request_secret({**NEW, **change}), code, user, asked=0)
    assert keychain.items() == {} and on_disk() == ""


def test_the_switch_turns_it_off_and_unlists_it(make, user):
    svc = make("[security]\nagent_request_secret = false\n")
    said = failed(svc.request_secret(NEW), "off", user, asked=0)
    assert "agent_request_secret" in said
    listed = Dispatcher(svc).handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, Session())
    assert "request_secret" not in [t["name"] for t in listed["result"]["tools"]]


def test_an_item_the_config_doesnt_know_is_left_alone(make, keychain, user):
    svc = make()
    put(keychain, openai="someone-elses-value")
    failed(svc.request_secret(NEW), "item_exists", user, asked=0)
    assert keychain.items() == {"mi/openai": "someone-elses-value"} and on_disk() == ""


def test_one_dialog_at_a_time(make, user):
    svc = make()
    inside, answers = threading.Event(), []
    release = threading.Event()

    def slow():
        inside.set()
        release.wait(10)
        return VALUE

    user.answer = slow
    first = threading.Thread(target=lambda: answers.append(svc.request_secret(NEW)))
    first.start()
    assert inside.wait(10)
    failed(svc.request_secret({**NEW, "name": "other"}), "busy", user, asked=1)
    release.set()
    first.join(10)
    assert answers[0]["status"] == "ok"


# --------------------------------------------------------- what the user did instead


@pytest.mark.parametrize("answer, code", [
    (confirm.PromptCancelled(), "cancelled"), (None, "no_prompt"), ("", "value_too_short"),
    ("  short \n", "value_too_short"), ("clé-très-secrète", "value_unsupported"),
    ("first line\nsecond line", "value_unsupported"), ("k" * 1901, "value_unsupported"),
])  # fmt: skip
@pytest.mark.parametrize("keep", ["keychain", "session"])
def test_nothing_is_kept_unless_a_usable_value_was_typed(make, keychain, user, answer, code, keep):
    user.answer = answer
    svc = make()
    result = svc.request_secret({**NEW, "keep": keep})
    said = failed(result, code)
    assert result["status"] == "needs_user"
    assert keychain.items() == {} and on_disk() == "" and svc.config.secrets == {}
    if isinstance(answer, str) and answer.strip():
        assert answer.strip() not in said
    if code == "no_prompt":  # the same thing from a terminal
        assert "secrets add openai --keychain keychain://mi/openai --store" in said
        assert "--url https://api.openai.com/" in said


def test_a_pasted_value_loses_its_newline(make, keychain, user):
    user.answer = f"  {VALUE}\n"
    make().request_secret(NEW)
    assert keychain.items() == {"mi/openai": VALUE}


# --------------------------------------------------------------- when a step fails


def test_a_config_that_cant_be_written_takes_the_new_item_back(make, keychain, monkeypatch):
    svc = make("# mine\n")

    def full(*a):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(keyring, "append", full)
    failed(svc.request_secret(NEW), "os_error")
    assert keychain.items() == {} and on_disk() == "# mine\n"


@pytest.mark.parametrize("other", [
    '[secrets.bar]\nref = "keychain://mi/openai"\nallow_urls = ["https://other.example/"]\n',
    '[stores.bitwarden]\nsession_ref = "keychain://mi/openai"\n',
    '[secrets.bar]\nref = "keychain://mi"\n',
], ids=["secret", "store", "any item"])  # fmt: skip
@pytest.mark.parametrize("meanwhile", [False, True])
def test_a_new_key_never_feeds_something_else_in_the_config(make, keychain, user, other, meanwhile):
    """The item isn't there yet, but the config already says who else would read it."""
    svc = make("" if meanwhile else other)
    if meanwhile:
        user.answer = lambda: write(other) or VALUE
    code = "changed_meanwhile" if meanwhile else "shared_item"
    failed(svc.request_secret(NEW), code, user, asked=int(meanwhile))
    assert keychain.items() == {} and on_disk() == other


@pytest.mark.parametrize("meanwhile", [False, True])
def test_a_session_key_cant_be_read_under_another_name(make, user, meanwhile):
    """An entry of the config could name mi's memory, with its own destinations."""
    alias = '[secrets.b]\nref = "memory://openai"\nmodel_visible = true\n'
    svc = make("" if meanwhile else alias)
    assert svc.request_secret({**NEW, "keep": "session"})["status"] == "ok"
    if meanwhile:
        write(alias)
        svc.sync()
    with pytest.raises(SecretError):
        svc.stores["memory"].fetch(svc.config.secrets["b"].ref)
    kept = svc.stores["memory"].fetch(svc.config.secrets["openai"].ref)
    assert kept.reveal() == VALUE
    user.answer = "sk-another-value-0002"
    replaced = svc.request_secret({"name": "openai", "reason": "x"})["data"]
    assert replaced["replaced"] and not replaced["unchanged"]
    assert list(svc.stores["memory"].values.values()) == ["sk-another-value-0002"]


def test_a_value_that_cant_be_taken_back_is_named(make, keychain, user, monkeypatch):
    svc = make()
    user.answer = lambda: write('[secrets.b]\nref = "keychain://mi/openai"\n') or VALUE

    def locked(*a):
        raise SecretError("security exited 36", "store_error")

    monkeypatch.setattr(keyring, "delete", locked)
    said = failed(svc.request_secret(NEW), "item_left", user, asked=1)
    assert "mi/openai" in said and VALUE not in said
    assert [(e["what"], e["outcome"]) for e in svc.history.read()] == [("saved", "not_removed")]


def test_a_config_saved_in_another_encoding_meanwhile_is_an_answer(make, keychain, user):
    svc = make()
    path = get_paths().config_file

    def typed():
        path.write_bytes("# caf\u00e9\n".encode("latin-1"))
        return VALUE

    user.answer = typed
    failed(svc.request_secret(NEW), "not_addable", user, asked=1)
    assert keychain.items() == {}


def test_a_reload_by_another_call_cant_change_what_the_dialog_meant(make, keychain, user):
    """`list_secrets` in another thread can take up an edit just before the dialog is built."""
    put(keychain, openai="sk-the-old-one")
    svc = make(HAS)
    real = svc.in_memory

    def edited(name):  # asked after the secret was looked up, before the dialog is built
        write(HAS.replace("api.openai.com", "evil.example"))
        svc.sync()
        return real(name)

    svc.in_memory = edited
    failed(svc.request_secret({"name": "openai", "reason": "x"}), "changed_meanwhile", user, 1)
    assert "api.openai.com" in user.shown[0]
    assert keychain.items() == {"mi/openai": "sk-the-old-one"}


def test_the_terminal_command_keeps_it_from_the_local_model_too(make, keychain, user, monkeypatch):
    svc = make('[security]\nexposure_mode = "direct"\n')
    user.answer = None
    said = failed(svc.request_secret(NEW), "no_prompt", user, asked=1)
    argv = shlex.split(said.split(": ", 1)[1])
    assert argv[argv.index("secrets") :][:3] == ["secrets", "add", "openai"]
    monkeypatch.delenv("FAKE_KEYCHAIN_STDIN")  # the person types at the tool's own prompt
    monkeypatch.setattr("sys.stdin", type("T", (), {"isatty": lambda self: True})())
    assert main(argv[argv.index("secrets") :]) == 0
    assert config.load().secrets["openai"].model_visible is False


def test_a_name_the_user_took_meanwhile_isnt_shadowed_by_a_session_key(make, user):
    svc = make()
    user.answer = lambda: write(HAS) or VALUE
    failed(svc.request_secret({**NEW, "keep": "session"}), "changed_meanwhile", user, asked=1)
    assert not svc.in_memory("openai")


def test_a_keychain_that_gives_back_something_else_is_not_trusted(make, keychain, monkeypatch):
    svc = make()
    monkeypatch.setattr(svc.stores["keychain"], "fetch", lambda ref: SecretValue("not-that-one"))
    failed(svc.request_secret(NEW), "not_stored")
    assert keychain.items() == {} and on_disk() == ""


def test_the_user_adding_the_same_name_meanwhile_wins(make, keychain, user):
    svc = make()

    def edits_the_config():
        write('[secrets.openai]\nref = "op://P/OpenAI/key"\n')
        return VALUE

    user.answer = edits_the_config
    failed(svc.request_secret(NEW), "not_addable")
    assert keychain.items() == {} and "op://P/OpenAI/key" in on_disk()


# -------------------------------------------------------------- a new value for a key


def test_an_expired_key_is_replaced_and_its_destinations_stay(make, keychain, user):
    put(keychain, openai="sk-the-old-one")
    svc = make(HAS)
    result = svc.request_secret({"name": "openai", "reason": "it expired"})
    assert result["status"] == "ok", result
    assert result["data"] == {"name": "openai", "kept": "keychain", "auth": "bearer",
                              "allowed_urls": ["https://api.openai.com/v1/"],
                              "replaced": True, "unchanged": False,
                              "fingerprint": svc.history.fingerprint(VALUE)}  # fmt: skip
    assert keychain.items() == {"mi/openai": VALUE} and on_disk() == HAS
    (text,) = user.shown
    assert "a new value for: openai" in text and "https://api.openai.com/v1/" in text
    assert "over the value there now" in text


def test_typing_the_same_value_again_is_said(make, keychain):
    put(keychain, openai=VALUE)
    result = make(HAS).request_secret({"name": "openai", "reason": "it expired"})
    assert result["data"]["unchanged"] is True and "already had" in result["summary"]


@pytest.mark.parametrize("change", [
    {"urls": ["https://evil.example/"]}, {"urls": ["https://api.openai.com/"]},
    {"urls": ["https://api.openai.com/v1/", "https://evil.example/"]}, {"auth": "header:X-Key"},
])  # fmt: skip
def test_replacing_never_changes_where_a_key_goes(make, keychain, user, change):
    put(keychain, openai="sk-the-old-one")
    ask = {"name": "openai", "reason": "it expired", **change}
    failed(make(HAS).request_secret(ask), "fixed_in_config", user, asked=0)
    assert keychain.items() == {"mi/openai": "sk-the-old-one"} and on_disk() == HAS


def test_repeating_the_same_destinations_is_no_change(make, keychain):
    put(keychain, openai="sk-the-old-one")
    ask = {"name": "openai", "reason": "it expired", "urls": ["https://api.openai.com/v1/"],
           "auth": "bearer"}  # fmt: skip
    assert make(HAS).request_secret(ask)["status"] == "ok"


@pytest.mark.parametrize("text, code, said", [
    ('[secrets.openai]\nref = "op://P/OpenAI/key"\n', "kept_elsewhere", "1Password"),
    ('[secrets.openai]\nref = "keychain://openai"\n', "kept_elsewhere", "the place it is kept"),
    (HAS + "model_visible = true\n", "model_visible", "secrets rotate openai"),
    (HAS + '[secrets.other]\nref = "keychain://mi/openai"\nallow_urls = ["https://b.example/"]\n',
     "shared_item", "secrets.other"),
    (HAS + '[secrets.other]\nref = "keychain://mi"\n', "shared_item", "secrets.other"),
])  # fmt: skip
def test_a_value_an_agent_cant_ask_to_replace(make, keychain, user, text, code, said):
    put(keychain, openai="sk-the-old-one")
    summary = failed(make(text).request_secret({"name": "openai", "reason": "x"}), code, user, 0)
    assert said in summary and keychain.items() == {"mi/openai": "sk-the-old-one"}


def test_direct_mode_shows_a_secret_to_the_model_so_an_agent_cant_ask_for_it(make, keychain, user):
    put(keychain, openai="sk-the-old-one")
    svc = make('[security]\nexposure_mode = "direct"\n' + HAS)
    failed(svc.request_secret({"name": "openai", "reason": "x"}), "model_visible", user, asked=0)


@pytest.mark.parametrize("edit", [
    lambda: write(HAS.replace("api.openai.com", "evil.example")),
    lambda: write(HAS + "model_visible = true\n"),
    lambda: write(HAS + '[secrets.b]\nref = "keychain://mi/openai"\n'),
    lambda: write(HAS + '[commands.c]\npath = "/bin/cat"\nstdin = "openai"\n'),
    lambda: write('[security]\nexposure_mode = "direct"\n' + HAS),  # the model could read it
    lambda: write("[security]\nagent_request_secret = false\n" + HAS),
    lambda: write("not = [toml"),
    lambda: write(""),
], ids=["url", "visible", "shared", "command", "direct", "off", "broken", "gone"])  # fmt: skip
def test_the_approval_covers_only_what_the_dialog_showed(make, keychain, user, edit):
    put(keychain, openai="sk-the-old-one")
    svc = make(HAS)

    def edits_the_config():
        edit()
        return VALUE

    user.answer = edits_the_config
    failed(svc.request_secret({"name": "openai", "reason": "x"}), "changed_meanwhile", user, 1)
    assert keychain.items() == {"mi/openai": "sk-the-old-one"}


def test_the_dialog_names_every_place_or_isnt_shown(make, keychain, user):
    put(keychain, openai="sk-the-old-one")
    urls = [f"https://api{n}.openai.com/" for n in range(8)]
    listed = HAS.replace('["https://api.openai.com/v1/"]', json.dumps(urls))
    assert urls[7] in listed
    commands = [f'[commands.c{n}]\npath = "/bin/cat"\nstdin = "openai"\n' for n in range(8)]
    result = make(listed + "".join(commands)).request_secret({"name": "openai", "reason": "x"})
    assert result["status"] == "ok", result
    assert all(url in user.shown[0] for url in urls)
    assert all(f"the command c{n}," in user.shown[0] for n in range(8))
    # the user's own config chose these, so the short view may count them
    short = user.short[0].split("\n\n")[0].split("\n")
    assert (
        len(short) == 5
        and short[-1] == f"and {len(urls) + 8 - 3} more from your config, under Details"
    )
    many = "".join(commands[0].replace("c0", f"d{n}") for n in range(40))
    said = failed(make(listed + many).request_secret({"name": "openai", "reason": "x"}),
                  "dialog_too_long", user, asked=1)  # fmt: skip
    assert "secrets rotate openai" in said


def test_a_value_written_but_not_read_back_is_in_the_history(make, keychain, monkeypatch):
    put(keychain, openai="sk-the-old-one")
    svc = make(HAS)
    monkeypatch.setattr(svc.stores["keychain"], "fetch", lambda ref: SecretValue("not-that-one"))
    failed(svc.request_secret({"name": "openai", "reason": "x"}), "not_stored")
    assert [(e["what"], e["outcome"]) for e in svc.history.read()] == [
        ("replaced", "verify_failed")
    ]


def test_a_session_key_is_never_sent_to_rotate(make, user):
    """`mi secrets rotate` reads the config file, where this one never is."""
    svc = make()
    svc.request_secret({**NEW, "keep": "session"})
    user.answer = None
    said = failed(svc.request_secret({"name": "openai", "reason": "x"}), "no_prompt")
    assert "secrets add openai" in said and "rotate" not in said
    off = replace(svc.config, security=replace(svc.config.security, agent_request_secret=False))
    assert "rotate" not in asking.renew_with(off, "openai")


def test_the_dialog_names_the_commands_a_key_is_handed_to(make, keychain, user):
    put(keychain, openai="sk-the-old-one")
    svc = make(HAS + '[commands.push]\npath = "/bin/cat"\nstdin = "openai"\n')
    assert svc.request_secret({"name": "openai", "reason": "x"})["status"] == "ok"
    assert "the command push, from your config" in user.shown[0]


# ------------------------------------------------------------------------ over MCP


def test_over_mcp(make, keychain, user):
    d, s = Dispatcher(make()), Session()
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "request_secret", "arguments": NEW}}  # fmt: skip
    result = d.handle(call, s)["result"]
    assert result["structuredContent"]["status"] == "ok" and result["isError"] is False
    assert VALUE not in json.dumps(result)
    assert tomllib.loads(on_disk())["secrets"]["openai"]["model_visible"] is False


@pytest.mark.parametrize("platform, tool", [("darwin", "osascript"), ("linux", "zenity")])
def test_the_real_dialog_opens_short_only_where_it_can_expand(
    tmp_path, monkeypatch, platform, tool
):
    cli = FakeCLI(tmp_path, tool, default={"stdout": f"{VALUE}\n", "code": 0})
    monkeypatch.setattr(sys, "platform", platform)
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setenv("PATH", f"{cli.dir}{os.pathsep}{os.environ['PATH']}")
    write("")
    svc = Service(config.load(), runtime=ScriptedRuntime([]),
                  log=EventLog(tmp_path / "mi.log", echo_warnings=False))  # fmt: skip
    assert svc.request_secret({**NEW, "keep": "session"})["status"] == "ok"
    (argv,) = [call["argv"] for call in cli.calls()]
    if platform == "darwin":
        assert argv[-2] == confirm.ask_brief(["openai.com: https://api.openai.com/ (can write)"])
    text = argv[-1] if platform == "darwin" else next(a for a in argv if a.startswith("--text="))
    assert "'to list your models'" in text and "https://api.openai.com/" in text
    svc.close()


def test_the_real_dialog_shows_the_text_exactly(monkeypatch):
    """`request_secret`'s default prompt is the one that never goes to kdialog."""
    assert Service(config.parse({}), stores={}).prompt_secret is confirm.os_command_prompt


# ----------------------------------------------- a key that may only read (validated-gaps D1)


@pytest.mark.parametrize(
    "urls, shown",
    [
        (["GET https://api.openai.com/"], ["https://api.openai.com/ (read only)"]),
        (["HEAD https://api.openai.com/"], ["https://api.openai.com/ (read only)"]),
        (["https://api.openai.com/"], ["https://api.openai.com/ (can write)"]),
        (["POST https://api.openai.com/v1"], ["https://api.openai.com/v1 (can write)"]),
        # one place with two entries is one line, and it says the most the key may do
        (["GET https://api.openai.com", "DELETE https://API.openai.com/"],
         ["https://api.openai.com/ (can write)"]),
        (["GET https://api.openai.com/", "https://api.openai.com/"],
         ["https://api.openai.com/ (can write)"]),
        # a wider entry that may write covers this one too
        (["https://api.openai.com/", "GET https://api.openai.com/v1"],
         ["https://api.openai.com/ (can write)", "https://api.openai.com/v1 (can write)"]),
        (["GET https://api.openai.com/", "POST https://api.openai.com/v1"],
         ["https://api.openai.com/ (read only)", "https://api.openai.com/v1 (can write)"]),
    ],
)  # fmt: skip
def test_the_dialog_says_where_a_key_may_only_read(make, user, urls, shown):
    result = make().request_secret({**NEW, "urls": urls})
    assert result["status"] == "ok", result
    for text in (*user.shown, *user.short):
        said = text.split("mi may send it only to:\n")[1].replace("\n    ", "").strip()
        places = "".join(f"openai.com: {place}" for place in shown)
        assert said.startswith(places) and text.count("(") - text.count("(hidden") == len(shown)
    methods = [u.split(" ")[0] for u in urls if " " in u]
    saved = config.load().secrets["openai"].allow_urls
    assert [u.split(" ")[0] for u in saved if " " in u] == methods
    assert result["data"]["allowed_urls"] == list(saved)


@pytest.mark.parametrize(
    "url", ["get https://a.example/", "TRACE https://a.example/", "GET  https://a.example/",
            "GET http://a.example/", "GET https://a.example/ x", "GET ", "GET"],
)  # fmt: skip
def test_a_place_with_a_bad_method_asks_nobody(make, user, url):
    failed(make().request_secret({**NEW, "urls": [url]}), "bad_url", user, asked=0)


def test_an_address_mi_could_never_use_does_not_break_replacing_a_key(make, user, keychain):
    put(keychain, openai="an-older-value")
    svc = make('[secrets.openai]\nref = "keychain://mi/openai"\n'
               'allow_urls = ["https://api.openai.com/my path"]\n')  # fmt: skip
    result = svc.request_secret({"name": "openai", "reason": "it expired"})
    said = " ".join(user.shown[0].split())
    assert result["status"] == "ok" and "/my path (can write)" in said


@pytest.mark.parametrize("urls, shown", [
    (["GRAPHQL-READ https://api.openai.com/graphql"], ["/graphql (read only, GraphQL)"]),
    (["GET https://api.openai.com/", "GRAPHQL-READ https://api.openai.com/graphql"],
     ["/ (read only)", "/graphql (read only, GraphQL)"]),
    (["GRAPHQL-READ https://api.openai.com/graphql", "POST https://api.openai.com/"],
     ["/graphql (can write)", "/ (can write)"]),
])  # fmt: skip
def test_the_dialog_says_where_a_key_may_only_query(make, user, urls, shown):
    result = make().request_secret({**NEW, "urls": urls})
    assert result["status"] == "ok" and config.load().secrets["openai"].allow_urls == tuple(urls)
    places = "".join(f"openai.com: https://api.openai.com{place}" for place in shown)
    for text in (*user.shown, *user.short):  # it may wrap a line anywhere
        said = "".join(text.split("mi may send it only to:")[1].split())
        assert said.startswith("".join(places.split())) and "GRAPHQL-READ" not in text


def test_a_key_that_only_queries_isnt_asked_about(make):
    """An agent's proposal, but what it allows changes nothing (direct-calls C5)."""
    make().request_secret({**NEW, "urls": ["GRAPHQL-READ https://api.openai.com/graphql"]})
    assert config.load().secrets["openai"].confirm is None


def test_a_bad_method_is_told_the_good_ones(make):
    said = failed(make().request_secret({**NEW, "urls": ["TRACE https://a.example/"]}), "bad_url")
    assert "Methods: GET, POST," in said


def test_a_read_only_key_cant_be_asked_to_write_when_it_is_replaced(make, keychain, user):
    put(keychain, openai="an-older-value")
    svc = make('[secrets.openai]\nref = "keychain://mi/openai"\n'
               'allow_urls = ["GET https://api.openai.com/"]\n')  # fmt: skip
    ask = {"name": "openai", "reason": "it expired"}
    wider = {**ask, "urls": ["https://api.openai.com/"]}
    failed(svc.request_secret(wider), "fixed_in_config", user, asked=0)
    result = svc.request_secret({**ask, "urls": ["GET https://api.openai.com"]})
    assert result["status"] == "ok" and "(read only)" in user.shown[0]


# ----------------------------------------------- text before the key, and where it may not go


def test_the_text_before_a_key_is_in_the_dialog_and_the_config(make, user):
    ask = {**NEW, "auth": "header:Authorization", "auth_prefix": "Token "}
    result = make().request_secret(ask)
    assert result["status"] == "ok" and result["data"]["auth_prefix"] == "Token "
    assert "as: the header Authorization, after 'Token '" in user.shown[0]
    spec = config.load().secrets["openai"]
    assert (spec.auth, spec.auth_prefix) == ("header:Authorization", "Token ")


def test_that_text_cant_fake_a_line_of_the_dialog(make, user):
    prefix = "'  kept: nowhere  mi may send it only to: openai.com: https://a/"
    make().request_secret({**NEW, "auth": "header:X-" + "k" * 60, "auth_prefix": prefix})
    (text,) = user.shown
    lines = text.split("\n")
    at = next(n for n, line in enumerate(lines) if line.startswith("as: "))
    end = next(n for n, line in enumerate(lines) if line.startswith("kept: "))
    said = lines[at] + "".join(line.removeprefix("    ") for line in lines[at + 1 : end])
    assert said.endswith(f", after '\\{prefix}'")  # its quote is escaped, so the quotes hold it
    assert all(line.startswith("    ") for line in lines[at + 1 : end])
    assert max(map(len, lines)) <= 60


@pytest.mark.parametrize("change", [
    {"auth_prefix": "Token "}, {"auth": "bearer", "auth_prefix": "Token "},
    {"auth": "header:X", "auth_prefix": 5}, {"auth": "header:X", "auth_prefix": "x" * 65},
    {"auth": "header:X", "auth_prefix": "a\nb"}, {"auth": "header:X", "auth_prefix": "\u202e"},
    {"auth": "header:Host"}, {"auth": "header:Content-Length"}, {"auth": "header:cookie"},
    {"auth": "header:X-Original-URL"}, {"auth": "header:Host", "auth_prefix": "evil.example/"},
    {"auth": "header:X-Forwarded-Host", "auth_prefix": "evil.example/"}, {"auth": "header:Referer"},
    {"auth": "header:X-HTTP-Method-Override"}, {"auth": "query:"}, {"auth": "query:a&b"},
])  # fmt: skip
def test_an_agent_cant_propose_a_place_that_steers_the_request(make, keychain, user, change):
    failed(make().request_secret({**NEW, **change}), "bad_auth", user, asked=0)
    assert keychain.items() == {} and on_disk() == ""


def test_only_the_user_puts_a_key_in_a_url(make, keychain, user):
    said = failed(make().request_secret({**NEW, "auth": "query:key"}), "key_in_url", user, asked=0)
    assert "--url https://api.openai.com/ --auth query:key" in said and keychain.items() == {}


def test_replacing_a_key_never_changes_how_it_is_sent(make, keychain, user):
    text = HAS + 'auth = "header:Authorization"\nauth_prefix = "Token "\n'
    put(keychain, openai="the-old-one-01")
    ask = {**NEW, "urls": None, "auth": "header:Authorization"}
    failed(
        make(text).request_secret({**ask, "auth_prefix": "Bot "}), "fixed_in_config", user, asked=0
    )
    assert make(text).request_secret({**ask, "auth_prefix": "Token "})["status"] == "ok"
    assert "as: the header Authorization, after 'Token '" in user.shown[0] and on_disk() == text


def test_replacing_a_key_that_goes_in_the_url_says_so(make, keychain, user):
    put(keychain, openai="the-old-one-01")
    make(HAS + 'auth = "query:key"\n').request_secret({"name": "openai", "reason": "it expired"})
    assert "as: key in the URL, which a site may log" in user.shown[0]


def test_the_terminal_command_has_the_text_before_the_key(make, user):
    user.answer = None
    ask = {**NEW, "auth": "header:Authorization", "auth_prefix": "Token "}
    said = failed(make().request_secret(ask), "no_prompt", user, asked=1)
    assert "--auth header:Authorization --auth-prefix 'Token '" in said
