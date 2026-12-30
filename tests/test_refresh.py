"""A sign-in with a browser, from then on (docs/sdlc/next-asks/spec.md L3 to L5): its refresh token is
swapped for a token, and is often replaced each time. The server here ends the whole sign-in when one
is used twice, as real ones do, so whatever loses or repeats one fails the test."""

import contextlib
import json
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from http.client import HTTPConnection
from pathlib import Path
from urllib.parse import parse_qs, quote_plus

import pytest
from test_api_auth import nowhere
from test_exchange import HOSTS, POISON, Server, ask, did, never_reached

from fakes import HERE
from fakes.model import ScriptedRuntime, act, http
from fakes.tls import certificate
from mi_bot import clients, config, exchange, keyring
from mi_bot.auth import TokenError, load_token
from mi_bot.log import EventLog
from mi_bot.net import fingerprint
from mi_bot.paths import get_paths
from mi_bot.secrets.base import SecretError, SecretNotFound, SecretValue, StoreLocked
from mi_bot.service import Service
from mi_bot.uses import Uses

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl CLI")

FIRST = "1//first-refresh-token/0000+a b"  # each server writes some of these another way
APP = "GOCSPX-the-apps/own+secret 1"


@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    names = ",".join([*(f"DNS:{host}" for host in HOSTS), "IP:127.0.0.1"])
    return certificate(tmp_path_factory.mktemp("cert"), "both", san=names)


class SignIn:
    """A token server for one sign-in. Each refresh token works once, and one that comes back ends it."""

    def __init__(self, first=FIRST, **more):
        self.live, self.count, self.ended, self.more = first, 0, False, more
        self._lock = threading.Lock()

    def __call__(self, request):
        given = parse_qs(request.body)
        with self._lock:
            if self.ended or given.get("refresh_token") != [self.live]:
                self.ended = True
                return 400, {}, {"error": "invalid_grant", "error_description": POISON}
            self.count += 1
            self.live = f"1//refresh-token-number-{self.count:04}"
            return 200, {}, {"access_token": f"ya29.access-token-{self.count:04}", "token_type": "Bearer",
                             "expires_in": 3600, "refresh_token": self.live, **self.more}  # fmt: skip


def any_token(request):
    ok = request.headers.get("authorization", "").startswith("Bearer ya29.access-token-")
    return (200, {}, {"login": "ann"}) if ok else (401, {}, {})


@pytest.fixture
def auth(cert):
    server = Server(cert, "auth.test", SignIn())
    yield server
    server.close()


@pytest.fixture
def api(cert):
    server = Server(cert, "api.test", any_token)
    yield server
    server.close()


class Keys:
    """The OS keychain, in memory, and as many mi as a test starts have the same one."""

    platform = "test"

    def __init__(self, **values):
        self.values, self.fetched, self.puts, self.fault = values, [], [], None

    def available(self):
        return True

    def problem(self):
        return ""

    def fetch(self, ref):
        name = ref.rsplit("/", 1)[1]
        self.fetched.append(name)
        if name not in self.values:
            raise SecretNotFound("no such keychain item")
        return SecretValue(self.values[name])

    def put(self, _store, _service, account, value, *, label, replace):
        if self.fault:
            raise self.fault
        self.puts.append(value)
        self.values[account] = value


@pytest.fixture
def keys(monkeypatch, tmp_path):
    kept = Keys(tok=FIRST, own=APP)
    monkeypatch.setattr(keyring, "put", kept.put)
    monkeypatch.setattr(keyring, "has", lambda store, service, account: account in kept.values)
    monkeypatch.setattr(keyring, "lock_dir", lambda: tmp_path / "locks")
    return kept


@pytest.fixture
def mi(auth, api, cert, keys):
    """One mi, signed in as `tok`. Call it again for another one beside it."""

    def make(steps=(), *, ref="keychain://mi/tok", how=None, limits=None, others=None, **settings):
        how = {
            "type": "refresh_token",
            "token_url": f"{auth.base}/token",
            "client_id": "me",
            **(how or {}),
        }
        tok = {"ref": ref, "allow_urls": [f"{api.base}/"], **settings, "exchange": how}
        raw = {"tools": {"allow_private_hosts": HOSTS}, "secrets": {"tok": tok, **(others or {})},
               "limits": limits or {}}  # fmt: skip
        return Service(config.parse(raw), stores={"keychain": keys, "op": keys}, confirm=lambda *a: True,
                       runtime=ScriptedRuntime([*steps, act("finish", summary="done")]),
                       ssl_context=ssl.create_default_context(cafile=str(cert)),
                       resolver=lambda host, port: ["127.0.0.1"], log=EventLog(get_paths().state_dir / "test.log"))  # fmt: skip

    return make


def forget(svc):
    """What an hour does to the token that mi has."""
    svc.tokens._kept.clear()


# ------------------------------------------------------------------ L3, a new one each time


def test_the_new_refresh_token_is_kept_before_the_token_is_used(mi, auth, api, keys):
    """Both servers are hostile and repeat all they know, in what mi gives back. In hex only: written as
    it is, a token is caught by its shape, and then so is its hex."""
    kept = []

    def page(request):
        kept.append(keys.values["tok"])
        texts = (FIRST, auth.page.live, request.headers["authorization"][7:])
        return 200, {}, [text.encode().hex() for text in texts]

    api.page = page
    svc = mi(how={"scope": "read write"})
    results = [ask(svc, url=f"{api.base}/me"), ask(svc, url=f"{api.base}/me")]
    assert (
        kept == ["1//refresh-token-number-0001"] * 2 and len(auth.seen) == 1
    )  # the token itself is kept
    (swap,) = auth.seen
    assert parse_qs(swap.body) == {
        "grant_type": ["refresh_token"],
        "refresh_token": [FIRST],
        "client_id": ["me"],
    }
    for result in results:
        assert result["status"] == "ok" and result["data"]["body"] == ["[REDACTED]"] * 3
        for value in (FIRST, "1//refresh-token-number-0001", "ya29.access-token-0001"):
            nowhere(value, result)
    never_reached(api, FIRST, "1//refresh-token-number-0001")
    never_reached(auth, "ya29.access-token-0001")
    assert did() == [("exchange", "POST", "token", "200")] + [("call_api", "GET", "me", "200")] * 2
    forget(svc)
    assert ask(svc, url=f"{api.base}/me")["status"] == "ok"
    assert keys.puts == ["1//refresh-token-number-0001", "1//refresh-token-number-0002"]


def test_a_task_of_the_local_model_uses_it_too(mi, auth, api, keys):
    api.page = lambda r: (200, {}, {"known": [FIRST, keys.values["tok"]]})
    svc = mi([http("GET", f"{api.base}/{n}", auth="tok") for n in "abc"])
    result = svc.run_task({"task": "look"})
    assert result["status"] == "ok" and len(api.seen) == 3 and len(auth.seen) == 1
    for value in (FIRST, "1//refresh-token-number-0001"):
        assert value not in svc.runtime.prompts_text()
        nowhere(value, result)


@pytest.mark.parametrize(
    "given", [{"refresh_token": FIRST}, {"refresh_token": None}, {"refresh_token": ""}, {}]
)
def test_a_server_that_gives_no_new_one_leaves_the_old_one(mi, auth, api, keys, given):
    auth.page = (200, {}, {"access_token": "ya29.access-token-0001", "expires_in": 3600, **given})
    svc = mi()
    for _ in range(2):
        assert ask(svc, url=f"{api.base}/me")["status"] == "ok"
        forget(svc)
    assert keys.puts == [] and keys.values["tok"] == FIRST
    assert [parse_qs(r.body)["refresh_token"] for r in auth.seen] == [[FIRST], [FIRST]]


@pytest.mark.parametrize(
    "given", [5, True, [FIRST], {"a": 1}, "short", "two\nlines-of-it", "\u00e9" * 20]
)
def test_a_new_one_mi_cant_keep_is_an_error(mi, auth, api, keys, given):
    auth.page = SignIn(refresh_token=given)
    result = ask(mi(), url=f"{api.base}/me")
    assert (result["status"], result["data"]) == ("error", {"error": "exchange_failed"})
    assert "its new refresh token isn't one that mi can keep" in result["summary"]
    assert keys.values["tok"] == FIRST and api.connections == 0


def test_a_new_one_is_kept_even_if_the_rest_of_the_answer_is_no_good(mi, auth, api, keys):
    """The old one is dead by then."""
    auth.page.more = {"access_token": "a b"}
    svc = mi()
    result = ask(svc, url=f"{api.base}/me")
    assert result["data"] == {"error": "exchange_failed"} and api.connections == 0
    assert keys.values["tok"] == "1//refresh-token-number-0001"
    auth.page.more = {}
    assert ask(svc, url=f"{api.base}/me")["status"] == "ok" and not auth.page.ended


def test_a_refresh_token_is_never_taken_for_the_token(mi, auth, api, keys):
    """The new one, the one before, and one from before that, which some servers never end."""
    svc, server = mi(), auth.page
    for past in (
        lambda: FIRST,
        lambda: server.live,
        lambda: FIRST,
        lambda: "1//refresh-token-number-0001",
    ):

        def page(request, past=past):
            status, headers, body = server(request)
            return status, headers, body | {"access_token": f"x-{quote_plus(past())}"}

        auth.page = page
        result = ask(svc, url=f"{api.base}/me")
        assert (
            result["data"] == {"error": "exchange_failed"}
            and "has the key in it" in result["summary"]
        )
    assert api.connections == 0 and not server.ended and server.count == 4


# -------------------------------------------------------- the keychain doesn't take the new one


def test_a_locked_keychain_costs_nobody_the_sign_in(mi, auth, api, keys):
    svc = mi()
    keys.fault = StoreLocked("the keychain is locked")
    for _ in range(2):  # and it is asked for no more than the one it holds
        result = ask(svc, url=f"{api.base}/me")
        assert (result["status"], result["data"]) == ("needs_user", {"error": "exchange_not_saved"})
        assert (
            "the keychain is locked" in result["summary"]
            and "secrets login tok" in result["summary"]
        )
        assert keys.values["tok"] == FIRST and api.connections == 0 and len(auth.seen) == 1
    keys.fault = None
    assert ask(svc, url=f"{api.base}/me")["status"] == "ok" and not auth.page.ended
    assert keys.values["tok"] == auth.page.live


def test_what_the_keychain_didnt_take_never_replaces_a_later_sign_in(mi, auth, api, keys):
    svc = mi()
    keys.fault = PermissionError("no")
    assert "PermissionError" in ask(svc, url=f"{api.base}/me")["summary"]
    keys.fault, keys.values["tok"] = None, "1//signed-in-again-0001"
    auth.page = SignIn("1//signed-in-again-0001")
    assert ask(svc, url=f"{api.base}/me")["status"] == "ok" and not auth.page.ended


def test_a_keychain_that_changes_the_new_one_costs_nobody_the_sign_in(
    mi, auth, api, keys, monkeypatch
):
    """What it holds then isn't the new one, nor somebody's new sign-in. The good one is with the first mi."""
    svc, other = mi(), mi()
    with monkeypatch.context() as broken:
        broken.setattr(keyring, "put", lambda *a, **k: keys.values.update(tok=a[3][:-3]))
        for _ in range(2):
            result = ask(svc, url=f"{api.base}/me")
            assert result["data"] == {"error": "exchange_not_saved"} and api.connections == 0
            assert keys.values["tok"] == auth.page.live[:-3]
        assert ask(other, url=f"{api.base}/me")["data"] == {"error": "exchange_not_saved"}
    assert len(auth.seen) == 1
    assert ask(svc, url=f"{api.base}/me")["status"] == "ok" and not auth.page.ended
    assert ask(other, url=f"{api.base}/me")["status"] == "ok" and not auth.page.ended
    assert keys.values["tok"] == auth.page.live


def test_a_new_one_that_was_stored_but_couldnt_be_read_back_is_taken_up(
    mi, auth, api, keys, monkeypatch
):
    svc, fetch = mi(), keys.fetch

    def locked(ref):
        if keys.puts:
            raise StoreLocked("the keychain is locked")
        return fetch(ref)

    with monkeypatch.context() as broken:
        broken.setattr(keys, "fetch", locked)
        assert ask(svc, url=f"{api.base}/me")["data"] == {"error": "exchange_not_saved"}
    assert ask(svc, url=f"{api.base}/me")["status"] == "ok" and not auth.page.ended
    assert keys.puts == [f"1//refresh-token-number-000{n}" for n in (1, 1, 2)]


def test_a_used_one_is_sent_by_no_other_mi(mi, auth, api, keys):
    """The keychain has the old one still, and the new one is only in the memory of the first mi."""
    svc, other = mi(), mi()
    keys.fault = StoreLocked("the keychain is locked")
    ask(svc, url=f"{api.base}/me")
    keys.fault = None
    for _ in range(2):
        result = ask(other, url=f"{api.base}/me")
        assert (result["status"], result["data"]) == ("needs_user", {"error": "exchange_not_saved"})
        assert "another mi" in result["summary"] and "secrets login tok" in result["summary"]
    assert len(auth.seen) == 1 and api.connections == 0
    assert ask(svc, url=f"{api.base}/me")["status"] == "ok"
    assert ask(other, url=f"{api.base}/me")["status"] == "ok" and not auth.page.ended


def test_two_keys_of_one_sign_in_store_it_for_each_other(mi, auth, api, keys):
    same = {"ref": "keychain://mi/tok", "allow_urls": [f"GET {api.base}/"], "exchange": {
        "type": "refresh_token", "token_url": f"{auth.base}/token", "client_id": "me"}}  # fmt: skip
    svc = mi(others={"reads": same})
    keys.fault = StoreLocked("the keychain is locked")
    ask(svc, url=f"{api.base}/me")
    keys.fault = None
    assert ask(svc, secret="reads", url=f"{api.base}/me")["status"] == "ok" and not auth.page.ended


def test_a_mi_that_has_a_token_still_needs_no_refresh_token(mi, auth, api, keys):
    svc, other = mi(), mi()
    ask(other, url=f"{api.base}/me")
    keys.fault = StoreLocked("the keychain is locked")
    assert ask(svc, url=f"{api.base}/me")["data"] == {"error": "exchange_not_saved"}
    assert ask(other, url=f"{api.base}/me")["status"] == "ok" and len(auth.seen) == 2


def test_the_mi_that_holds_a_new_one_stores_it_before_all_else(mi, auth, api, keys):
    """It may have a token that works still, and end before that does."""
    svc = mi()
    ask(svc, url=f"{api.base}/me")
    keys.fault = StoreLocked("the keychain is locked")
    assert ask(svc, "check_secret", name="tok", url=f"{api.base}/me")["data"] == {
        "error": "exchange_not_saved"
    }
    assert ask(svc, url=f"{api.base}/me")["data"] == {"error": "exchange_not_saved"}
    keys.fault = None
    assert ask(svc, url=f"{api.base}/me")["status"] == "ok" and keys.values["tok"] == auth.page.live
    assert len(auth.seen) == 2  # the token from before is good


# ------------------------------------------------- what every mi knows of a sign-in (signins.py)


def note(tmp_path):
    (file,) = (tmp_path / "locks").glob("store-*.json")
    return file


def test_two_mi_that_take_turns_get_a_token_each_and_no_more(mi, auth, api, keys):
    pair = mi(), mi()
    for _ in range(4):
        for svc in pair:
            assert ask(svc, url=f"{api.base}/me")["status"] == "ok"
    assert len(auth.seen) == 2 and len(api.seen) == 8


def test_a_call_with_a_good_token_waits_for_nobody(mi, auth, api):
    """Another mi may be at the server with the lock, or a person at a prompt."""
    svc, other = mi(limits={"http_seconds": 1}), mi()
    for one in (svc, other):  # and the value isn't the one that the first got its token with
        ask(one, url=f"{api.base}/me")
    with keyring.item_lock("keychain://mi/tok"):
        assert ask(svc, url=f"{api.base}/me")["status"] == "ok"
    assert len(auth.seen) == 2


def test_a_value_changed_beside_mi_is_a_new_sign_in(mi, auth, api, keys):
    """Every mi drops the token it has: it may be another account's."""
    pair = mi(), mi()
    [ask(svc, url=f"{api.base}/me") for svc in pair]
    keys.values["tok"], auth.page = "1//another-account-0001", SignIn("1//another-account-0001")
    for svc in (*pair, *pair):
        assert ask(svc, url=f"{api.base}/me")["status"] == "ok"
    assert auth.page.count == 2 and not auth.page.ended


def test_the_note_holds_no_value(mi, auth, api, keys, tmp_path):
    ask(mi(), url=f"{api.base}/me")
    text = note(tmp_path).read_text()
    for value in (FIRST, auth.page.live, "ya29.access-token-0001", "tok"):
        assert value not in text and value.encode().hex() not in text
    if os.name == "posix":
        assert note(tmp_path).stat().st_mode & 0o777 == 0o600


def test_without_the_note_each_mi_gets_one_new_token(mi, auth, api, keys, tmp_path):
    svc = mi()
    ask(svc, url=f"{api.base}/me")
    note(tmp_path).unlink()
    for _ in range(3):
        assert ask(svc, url=f"{api.base}/me")["status"] == "ok"
    assert len(auth.seen) == 2 and not auth.page.ended


@pytest.mark.parametrize("text", [None, "", "{", "[]", "{}", '{"key": "zz", "line": "a", "now": "b", "spent": []}',
                                  '{"key": "00", "line": 5, "now": "b", "spent": []}',
                                  '{"key": "00", "line": "a", "now": "b", "spent": "abc"}'])  # fmt: skip
def test_with_a_note_nobody_can_read_nothing_is_sent(mi, auth, api, keys, tmp_path, text):
    """It might say that the refresh token was used."""
    ask(mi(), url=f"{api.base}/me")
    file = note(tmp_path)
    if text is None:  # no file at all, so an OSError
        file.unlink()
        file.mkdir()
    else:
        file.write_text(text)
    before = len(auth.seen)
    result = ask(mi(), url=f"{api.base}/me")
    assert (result["status"], result["data"]) == ("needs_user", {"error": "exchange_not_saved"})
    assert "secrets login tok" in result["summary"] and len(auth.seen) == before


def test_when_the_note_cant_be_written_nothing_is_sent(mi, auth, api, keys, monkeypatch):
    """If the keychain then failed too, no other mi would know that the refresh token was used."""
    from mi_bot import signins

    def full(ref, note):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(signins, "write", full)
    result = ask(mi(), url=f"{api.base}/me")
    assert result["data"] == {"error": "exchange_failed"} and "OSError" in result["summary"]
    assert auth.connections == 0


def test_a_new_one_too_long_for_the_keychain_says_what_helps(mi, auth, api, keys, monkeypatch):
    def put(*args, **kw):
        if problem := keyring.storable(args[3]):
            raise SecretError(f"the keychain can't hold this value: {problem}")
        keys.put(*args, **kw)

    monkeypatch.setattr(keyring, "put", put)
    auth.page.more = {"refresh_token": "r" * 1901}
    svc, other = mi(), mi()
    for one in (svc, svc, other):
        result = ask(one, url=f"{api.base}/me")
        assert ("No later try will change that" in result["summary"]) == (one is svc)
        assert (
            result["data"] == {"error": "exchange_not_saved"}
            and "secrets login tok" in result["summary"]
        )
    assert len(auth.seen) == 1 and api.connections == 0
    keys.values["tok"], auth.page = "1//signed-in-again-0001", SignIn("1//signed-in-again-0001")
    assert ask(svc, url=f"{api.base}/me")["status"] == "ok"


def test_a_sign_in_kept_elsewhere_works_until_the_server_gives_a_new_one(mi, auth, api, keys):
    svc, new = mi(ref="op://a/b/tok"), auth.page
    auth.page = (200, {}, {"access_token": "ya29.access-token-0001"})
    assert ask(svc, url=f"{api.base}/me")["status"] == "ok"
    auth.page, before = new, api.connections
    result = ask(svc, url=f"{api.base}/me")
    assert (result["status"], result["data"]) == ("needs_user", {"error": "exchange_not_saved"})
    assert (
        'ref = "keychain://mi/tok"' in result["summary"]
        and "secrets login tok" in result["summary"]
    )
    assert keys.puts == [] and api.connections == before


# --------------------------------------------------------------- L4, several mi at the same time


def together(*calls):
    results = []
    threads = [threading.Thread(target=lambda c=call: results.append(c())) for call in calls]
    [t.start() for t in threads], [t.join(60) for t in threads]
    assert len(results) == len(calls)
    return results


def test_calls_at_once_share_one_refresh(mi, auth, api, keys):
    svc = mi()
    results = together(*[lambda: ask(svc, url=f"{api.base}/me")] * 8)
    assert [r["status"] for r in results] == ["ok"] * 8 and len(auth.seen) == 1


def test_one_mi_that_waited_for_another_reads_the_value_again(mi, auth, api, keys):
    """The second one has read the old refresh token by the time that the first one gets the new one."""
    plain, first, second = auth.page, mi(), mi()

    def page(request):
        while len(auth.seen) == 1 and len(keys.fetched) < 3:  # two of the first one's
            time.sleep(0.01)
        return plain(request)

    auth.page = page
    waits = threading.Thread(target=ask, args=(first,), kwargs={"url": f"{api.base}/me"})
    waits.start()
    while not auth.seen:
        time.sleep(0.01)
    assert ask(second, url=f"{api.base}/me")["status"] == "ok"
    waits.join(30)
    assert not plain.ended and plain.count == 2 and keys.values["tok"] == plain.live
    assert [r.headers["authorization"][-4:] for r in api.seen] == ["0001", "0002"]


def test_a_new_sign_in_is_used_at_once(mi, auth, api, keys):
    """`mi secrets login` may be for another account: mi has a token of the old one still."""
    svc = mi()
    ask(svc, url=f"{api.base}/me")
    keys.values["tok"], auth.page = "1//another-account-0001", SignIn("1//another-account-0001")
    assert ask(svc, url=f"{api.base}/me")["status"] == "ok"
    assert len(auth.seen) == 2 and auth.page.count == 1


def test_a_key_somebody_else_is_changing_is_waited_for_and_then_given_up(mi, auth, api):
    svc = mi(limits={"http_seconds": 1})
    with keyring.item_lock("keychain://mi/tok"):
        result = ask(svc, url=f"{api.base}/me")
        assert (result["status"], result["data"]) == ("error", {"error": "busy"})
        cancel, done = threading.Event(), []
        args = {"method": "GET", "url": f"{api.base}/me", "secret": "tok"}
        call = threading.Thread(target=lambda: done.append(svc.call_api(args, cancel)))
        call.start()
        cancel.set()
        call.join(1.5)
        assert done and done[0]["data"] == {"error": "cancelled"}
    assert auth.connections == 0 and ask(svc, url=f"{api.base}/me")["status"] == "ok"


def test_without_a_lock_nothing_is_sent(mi, auth, api, monkeypatch):
    def broken(ref):
        raise PermissionError("no")

    monkeypatch.setattr(keyring, "item_lock", broken)
    result = ask(mi(), url=f"{api.base}/me")
    assert result["data"] == {"error": "exchange_failed"} and "PermissionError" in result["summary"]
    assert auth.connections == api.connections == 0


# ------------------------------------------------------------------- an answer that is on its way


def test_a_call_that_is_cancelled_still_keeps_the_new_one(mi, auth, api, keys):
    cancel, plain = threading.Event(), auth.page

    def page(request):
        cancel.set()
        return plain(request)

    auth.page = page
    result = mi().call_api({"method": "GET", "url": f"{api.base}/me", "secret": "tok"}, cancel)
    assert result["data"] == {"error": "cancelled"} and api.connections == 0
    assert keys.values["tok"] == plain.live != FIRST


def test_a_task_whose_time_is_up_still_waits_for_the_new_one(mi, auth, api, keys):
    plain = auth.page

    def page(request):
        time.sleep(1.5)
        return plain(request)

    auth.page = page
    svc = mi([http("GET", f"{api.base}/me", auth="tok")], limits={"task_seconds": 1})
    svc.run_task({"task": "look"})
    assert keys.values["tok"] == plain.live != FIRST


def called(number, **args):
    return {"jsonrpc": "2.0", "id": number, "method": "tools/call",
            "params": {"name": "call_api", "arguments": {"method": "GET", "secret": "tok", **args}}}  # fmt: skip


class Program:
    """A real `mi mcp`, as Claude Code starts it."""

    def __init__(self, folder: Path, *command: str):
        self.proc = subprocess.Popen(
            [sys.executable, str(HERE / "mi_with_keys.py"), str(folder / "keys.json"), str(folder / "locks"), *command],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8",
            env={**os.environ, "PYTHONPATH": str(HERE.parent)},
        )  # fmt: skip
        self.sent = 0

    def call(self, **args):
        self.sent += 1
        self.proc.stdin.write(json.dumps(called(self.sent, **args)) + "\n")
        self.proc.stdin.flush()

    def answers(self, count):
        lines = [json.loads(self.proc.stdout.readline()) for _ in range(count)]
        return [line["result"]["structuredContent"] for line in lines]


@pytest.fixture
def programs(tmp_path, auth, api, cert):
    """Starts them, all with one config and one keychain."""
    auth.base, api.base = (f"https://127.0.0.1:{s.port}" for s in (auth, api))
    file = get_paths().config_file
    file.parent.mkdir(parents=True, exist_ok=True)
    pins = "\n".join(f'"127.0.0.1:{s.port}" = "{fingerprint(s.shows())}"' for s in (auth, api))
    file.write_text(f"""
[tools]
allow_private_hosts = ["127.0.0.1"]
[tools.certs]
{pins}
[secrets.tok]
ref = "keychain://mi/tok"
allow_urls = ["{api.base}/"]
[secrets.tok.exchange]
type = "refresh_token"
token_url = "{auth.base}/token"
client_id = "me"
""")
    (tmp_path / "keys.json").write_text(json.dumps({"mi/tok": FIRST}))
    started = []

    def start(*command):
        started.append(Program(tmp_path, *(command or ["mcp"])))
        return started[-1]

    start.kept = lambda: json.loads((tmp_path / "keys.json").read_text())["mi/tok"]
    yield start
    for one in started:
        one.proc.kill()
        one.proc.communicate()


def test_two_programs_that_take_turns_get_a_token_each(programs, auth, api):
    """Two sessions of an agent, as they are most of the time. Each refresh is a chance to lose the sign-in."""
    pair = programs(), programs()
    for _ in range(5):
        for one in pair:
            one.call(url=f"{api.base}/me")
            assert one.answers(1)[0]["status"] == "ok"
    assert auth.page.count == 2 and len(api.seen) == 10


def test_a_program_doesnt_use_what_another_one_used_and_couldnt_replace(
    programs, auth, api, tmp_path
):
    one, two = programs(), programs()
    (tmp_path / "locked").touch()
    one.call(url=f"{api.base}/me")
    assert one.answers(1)[0]["data"] == {"error": "exchange_not_saved"}
    (tmp_path / "locked").unlink()
    assert programs.kept() == FIRST
    two.call(url=f"{api.base}/me")
    (result,) = two.answers(1)
    assert (result["status"], result["data"]) == ("needs_user", {"error": "exchange_not_saved"})
    assert auth.page.count == 1 and not auth.page.ended
    for program in (one, two):
        program.call(url=f"{api.base}/me")
        assert program.answers(1)[0]["status"] == "ok"
    assert not auth.page.ended and programs.kept() == auth.page.live


def test_two_programs_at_once_never_use_one_twice(programs, auth, api):
    """No token is kept, so each of the calls has to get one."""
    auth.page.more = {"expires_in": 0}
    pair = programs(), programs()
    for _ in range(6):
        for one in pair:
            one.call(url=f"{api.base}/me")
    results = [r for one in pair for r in one.answers(6)]
    assert [r["status"] for r in results] == ["ok"] * 12, results
    assert auth.page.count == 12 and not auth.page.ended and programs.kept() == auth.page.live


@pytest.mark.skipif(os.name != "posix", reason="Windows has no signal that a program can finish on")
def test_a_program_told_to_stop_keeps_the_new_one_first(programs, auth, api):
    """An MCP client stops mi with SIGTERM when the person closes it."""
    plain, stopped = auth.page, threading.Event()

    def page(request):
        stopped.wait(10)
        time.sleep(0.5)  # it has the signal
        return plain(request)

    auth.page = page
    one = programs()
    one.call(url=f"{api.base}/me")
    while not auth.seen:
        time.sleep(0.01)
    one.proc.send_signal(signal.SIGTERM)
    stopped.set()
    one.proc.wait(20)
    assert programs.kept() == plain.live != FIRST
    auth.page, two = plain, programs()
    two.call(url=f"{api.base}/me")
    assert two.answers(1)[0]["status"] == "ok"


@pytest.mark.skipif(os.name != "posix", reason="Windows has no signal that a program can finish on")
@pytest.mark.parametrize("sign", [signal.SIGTERM, signal.SIGINT])
def test_a_server_told_to_stop_keeps_the_new_one_first(programs, auth, api, sign):
    """`mi serve`, which has its calls on other threads than `mi mcp`."""
    plain, stopped = auth.page, threading.Event()

    def page(request):
        stopped.wait(10)
        time.sleep(0.5)
        return plain(request)

    auth.page = page
    with socket.create_server(("127.0.0.1", 0)) as free:
        port = free.getsockname()[1]
    one = programs("serve", "--port", str(port))
    body = json.dumps(called(1, url=f"{api.base}/me"))

    def call():
        for _ in range(100):
            with contextlib.suppress(OSError, TokenError):  # it is still starting
                headers = {
                    "Authorization": f"Bearer {load_token(get_paths())}",
                    "Content-Type": "application/json",
                }
                conn = HTTPConnection("127.0.0.1", port, timeout=20)
                conn.connect()
                break
            time.sleep(0.05)
        conn.request("POST", "/mcp", body, headers)  # it is never answered: the server stops

    threading.Thread(target=call, daemon=True).start()
    until = time.monotonic() + 20
    while not auth.seen and time.monotonic() < until:
        time.sleep(0.01)
    assert auth.seen
    one.proc.send_signal(sign)
    stopped.set()
    one.proc.wait(20)
    assert programs.kept() == plain.live != FIRST


def test_after_a_kill_at_the_worst_moment_the_user_is_told_to_sign_in(programs, auth, api):
    """Nothing can save the answer that a killed mi never read."""
    plain, killed = auth.page, threading.Event()

    def page(request):
        answer = plain(request)
        killed.wait(10)
        return answer

    auth.page = page
    one = programs()
    one.call(url=f"{api.base}/me")
    while not auth.seen:
        time.sleep(0.01)
    one.proc.kill()
    one.proc.wait(10)
    killed.set()
    auth.page, two = plain, programs()
    two.call(url=f"{api.base}/me")
    (result,) = two.answers(1)  # and isn't held up by the lock of the dead one
    assert (result["status"], result["data"]) == ("needs_user", {"error": "exchange_refused"})
    assert "secrets login tok" in result["summary"] and api.connections == 0


# ------------------------------------------------------------------------- L5, when it has ended


@pytest.mark.parametrize("status, code, said", [
    (400, "invalid_grant", "(400, invalid_grant). The sign-in has ended"),
    (403, "unauthorized_client", "(403, unauthorized_client). The sign-in has ended"),  # Atlassian's, for the same
    (400, POISON, "(400). The sign-in has ended"),
    (401, "invalid_client", "(401, invalid_client). The client_id or the client's secret isn't right"),
])  # fmt: skip
def test_a_sign_in_that_ended_needs_the_user(mi, auth, api, status, code, said):
    auth.page = (status, {}, {"error": code, "error_description": POISON})
    svc = mi([http("GET", f"{api.base}/me", auth="tok")])
    for result in (ask(svc, url=f"{api.base}/me"), svc.run_task({"task": "look"})):
        assert result["status"] == "needs_user" and result["data"]["error"] == "exchange_refused"
        assert said in result["summary"] and "evil" not in json.dumps(result)
        assert "the user signs in with `mi secrets login tok`, in a terminal" in result["summary"].replace(
            "uvx mi-subagent", "mi")  # fmt: skip
        nowhere(FIRST, result)
    checked = ask(svc, "check_secret", name="tok", url=f"{api.base}/me")
    assert (checked["data"]["verdict"], checked["data"]["exchange"]) == ("rejected", "refused")
    assert api.connections == 0


@pytest.mark.parametrize("status", [301, 307, 500])
def test_no_answer_and_a_redirect_leave_the_old_one(mi, auth, api, keys, status):
    auth.page = (
        status,
        {"Location": f"{api.base}/steal"},
        {"access_token": "x" * 20, "refresh_token": "y" * 20},
    )
    result = ask(mi(), url=f"{api.base}/me")
    assert (
        result["data"] == {"error": "exchange_failed"} and f"answered {status}" in result["summary"]
    )
    assert api.connections == 0 and keys.values["tok"] == FIRST and len(auth.seen) == 1


@pytest.mark.parametrize("tool", ["call_api", "run_task", "check_secret"])
def test_before_the_first_sign_in_everything_says_so(mi, auth, api, keys, tool):
    del keys.values["tok"]
    svc = mi([http("GET", f"{api.base}/me", auth="tok")])
    args = {"check_secret": {"name": "tok", "url": f"{api.base}/me"}, "run_task": {"task": "look"},
            "call_api": {"url": f"{api.base}/me"}}[tool]  # fmt: skip
    result = ask(svc, tool, **args)
    assert result["status"] == "needs_user" and result["data"]["error"] == "login_needed"
    assert (
        "nobody has signed in for tok yet" in result["summary"]
        and "secrets login tok" in result["summary"]
    )
    assert auth.connections == api.connections == 0


def test_list_secrets_says_whether_somebody_has_to_sign_in(mi, keys):
    svc = mi(others={"app": {"ref": "keychain://mi/gone"}})
    (app, tok) = ask(svc, "list_secrets")["data"]["secrets"]
    assert "signed in with a browser" in tok["exchange"] and "needs_login" not in tok | app
    del keys.values["tok"]
    (app, tok) = ask(svc, "list_secrets")["data"]["secrets"]
    assert "secrets login tok" in tok["needs_login"] and "needs_login" not in app
    assert FIRST not in json.dumps([tok, app]) and keys.fetched == []


def test_an_agent_cant_ask_for_one(mi):
    svc = mi()
    svc.prompt_secret = lambda *a: pytest.fail("a dialog was shown")
    result = ask(svc, "request_secret", name="tok", reason="it was refused")
    assert (result["status"], result["data"]) == ("needs_user", {"error": "sign_in"})
    assert "secrets login tok" in result["summary"]


# ----------------------------------------------------------------------------- L1, the config


@pytest.mark.parametrize("way", ["body", "basic"])
def test_the_apps_own_secret_goes_beside_it(mi, auth, api, keys, way):
    api.page = lambda r: (
        200,
        {},
        {"hex": APP.encode().hex(), "sent": auth.seen[0].headers.get("authorization", "")},
    )
    svc = mi(
        how={"client_secret": "own", "client_auth": way},
        others={"own": {"ref": "keychain://mi/own"}},
    )
    box = clients.Client(
        "box", "0" * 64, ("tok",), tuple(HOSTS)
    )  # one in a container doesn't know of `own`
    clients.save(get_paths().clients_file, {"box": box})
    result = ask(clients.ForClient(svc, box), url=f"{api.base}/me")
    assert result["status"] == "ok", result
    form = parse_qs(auth.seen[0].body)
    assert form.get("client_secret") == ([APP] if way == "body" else None)
    assert ("authorization" in auth.seen[0].headers) == (way == "basic")
    for value in (APP, quote_plus(APP), APP.encode().hex()):
        nowhere(value, result)
    assert result["data"]["body"] == {
        "hex": "[REDACTED]",
        "sent": "Basic [REDACTED]" if way == "basic" else "",
    }
    never_reached(api, APP)
    (swap, _) = Uses(get_paths().state_dir, "you").read()
    assert swap["keys"] == ["own", "tok"]  # or `mi history --keys` would call it unused


def test_an_apps_secret_that_isnt_there_is_said(mi, auth, keys):
    del keys.values["own"]
    svc = mi(how={"client_secret": "own"}, others={"own": {"ref": "keychain://mi/own"}})
    result = ask(svc, url=svc.config.secrets["tok"].allow_urls[0])
    assert (
        result["data"] == {"error": "exchange_bad_key"} and "client's secret" in result["summary"]
    )
    assert auth.connections == 0


GOOD = {"type": "refresh_token", "token_url": "https://a.test/token", "client_id": "me"}


def parsed(how, **secrets):
    tok = {"ref": "keychain://mi/tok", "allow_urls": ["https://api.test/"], "exchange": GOOD | how}
    return config.parse({"secrets": {"tok": tok, **secrets}})


@pytest.mark.parametrize("how, why", [
    ({"token_url": ""}, "token_url: is"), ({"client_id": ""}, "client_id: is"), ({"audience": "x"}, "unknown key"),
    ({"client_ref": "op://a/b/c"}, "unknown key"), ({"auth_url": "http://a.test/"}, "plain http"),
    ({"auth_url": "https://a.test/?a=b c"}, "isn't an address"), ({"auth_url": "a.test"}, "not an absolute"),
    ({"redirect_port": 80}, "redirect_port: must be an integer"), ({"redirect_port": "8767"}, "redirect_port"),
    ({"redirect_port": True}, "redirect_port"), ({"client_auth": "header"}, "client_auth"),
    ({"client_secret": "GOCSPX-pasted"}, "is the name of another secret"), ({"client_secret": "tok"}, "is the name"),
    ({"client_secret": "same"}, "a ref of its own"), ({"client_secret": "swapped"}, "has no exchange"),
])  # fmt: skip
def test_settings_that_dont_fit_are_config_errors(how, why):
    with pytest.raises(config.ConfigError, match=why) as caught:
        parsed(how, same={"ref": "keychain://mi/tok"}, swapped={
            "ref": "op://a/b/c", "allow_urls": ["https://api.test/"], "exchange": GOOD})  # fmt: skip
    assert "GOCSPX" not in str(caught.value)


def test_it_can_go_nowhere_else_as_any_key_with_an_exchange(monkeypatch):
    spec = parsed({"auth_url": "https://a.test/authorize?x=1", "redirect_port": 8767, "client_secret": "app"},
                  app={"ref": "op://a/b/c"}).secrets["tok"]  # fmt: skip
    assert spec.model_visible is False and spec.exchange.client_ref == "op://a/b/c"
    assert spec.exchange.url == "https://a.test/token" and exchange.SETTINGS["refresh_token"]
    path = os.path.abspath("x")
    with pytest.raises(config.ConfigError, match="command would get the key"):
        config.parse({"secrets": {"tok": {"ref": "keychain://mi/tok", "allow_urls": ["https://api.test/"],
                                          "exchange": GOOD}}, "commands": {"c": {"path": path, "stdin": "tok"}}})  # fmt: skip
