"""`mi secrets login`: sign in with a browser (docs/sdlc/next-asks/spec.md L2), through the real command.
The test is the browser: mi opens it with an address, and it comes back to the port that mi waits on."""

import contextlib
import errno
import http.client
import io
import json
import os
import re
import shutil
import socket
import sys
import threading
import time
import tomllib
from base64 import urlsafe_b64encode
from hashlib import sha256
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from test_exchange import POISON, Server, never_reached
from test_refresh import APP, FIRST, Keys, SignIn, any_token

from fakes.keychain import TOOLS, Keychain
from fakes.tls import certificate
from mi_bot import config, exchange, keyring, login, signins
from mi_bot.cli import main
from mi_bot.history import History
from mi_bot.net import fingerprint
from mi_bot.paths import get_paths
from mi_bot.secrets.base import SecretError, StoreLocked
from mi_bot.secrets.stores import KeychainStore
from mi_bot.service import Service
from mi_bot.uses import Uses

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl CLI")

CAL = "keychain://mi/cal"
CODE = "4/0-the-code-that-the-browser-has"


@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    return certificate(tmp_path_factory.mktemp("cert"), "local", san="IP:127.0.0.1")


class Provider:
    """The service: it gives a code to the browser, and tokens for that code and its verifier, once."""

    def __init__(self):
        self.after, self.answer, self.challenge, self.redirect = SignIn(), None, "", ""

    def __call__(self, request):
        given = parse_qs(request.body)
        if given["grant_type"] != ["authorization_code"]:
            return self.after(request)
        if self.answer is not None:
            return self.answer
        made = sha256(given["code_verifier"][0].encode()).digest()
        right = urlsafe_b64encode(made).decode().rstrip("=") == self.challenge
        if not right or given["code"] != [CODE] or given["redirect_uri"] != [self.redirect]:
            return 400, {}, {"error": "invalid_grant"}
        return (
            200,
            {},
            {"access_token": "ya29.access-token-first", "expires_in": 3600, "refresh_token": FIRST},
        )


@pytest.fixture
def auth(cert):
    server = Server(cert, "127.0.0.1", Provider())
    yield server
    server.close()


@pytest.fixture
def api(cert):
    server = Server(cert, "127.0.0.1", any_token)
    yield server
    server.close()


@pytest.fixture
def keys(monkeypatch, tmp_path):
    kept = Keys(own=APP)
    monkeypatch.setattr(KeychainStore, "fetch", lambda self, ref: kept.fetch(ref))
    monkeypatch.setattr(KeychainStore, "available", lambda self: True)
    monkeypatch.setattr(KeychainStore, "problem", lambda self, timeout=5: "")
    monkeypatch.setattr(keyring, "has", lambda store, service, account: account in kept.values)
    monkeypatch.setattr(
        keyring, "delete", lambda store, service, account: bool(kept.values.pop(account, ""))
    )

    def put(store, service, account, value, *, label, replace):
        if problem := keyring.storable(value):
            raise SecretError(f"the keychain can't hold this value: {problem}")
        if account in kept.values and not replace:
            raise keyring.ItemExists("the keychain already has this item")
        kept.put(store, service, account, value, label=label, replace=replace)

    monkeypatch.setattr(exchange, "PATIENCE", 0.1)
    monkeypatch.setattr(keyring, "put", put)
    monkeypatch.setattr(keyring, "lock_dir", lambda: tmp_path / "locks")
    return kept


def cfg_file():
    file = get_paths().config_file
    file.parent.mkdir(parents=True, exist_ok=True)
    return file


def saved():
    return tomllib.loads(cfg_file().read_text())["secrets"]


class Reply:
    def __init__(self, answer):
        self.status, self.headers, self.text = (
            answer.status,
            dict(answer.getheaders()),
            answer.read().decode(),
        )


class Browser:
    """What the person's browser does with the address: `acts` gets this and does the rest."""

    def __init__(self, auth):
        self.auth, self.acts, self.opened, self.failed = auth, lambda b: b.agrees(), [], None
        self.closed = threading.Event()

    @property
    def page(self):
        """What the person ends up looking at. mi may be done before this thread has read it."""
        assert self.closed.wait(10)
        return self._page

    @page.setter
    def page(self, page):
        self._page = page

    def __call__(self, url):
        self.opened.append(url)
        parts = urlsplit(url)
        self.asked = {k: v[0] for k, v in parse_qs(parts.query, strict_parsing=True).items()}
        self.auth.page.challenge, self.auth.page.redirect = (
            self.asked[k] for k in ("code_challenge", "redirect_uri")
        )
        self.back = urlsplit(self.asked["redirect_uri"])
        try:
            self.acts(self)
        except BaseException as exc:  # it runs in a thread of mi's
            self.failed = exc
        finally:
            self.closed.set()

    def get(self, path=None, *, method="GET", host=None, ip="127.0.0.1", **query):
        """One request to the port that mi waits on."""
        conn = http.client.HTTPConnection(ip, self.back.port, timeout=5)
        conn.putrequest(
            method, f"{path or self.back.path}?{urlencode(query, doseq=True)}", skip_host=True
        )
        for name in [self.back.netloc] if host is None else host:
            conn.putheader("Host", name)
        conn.endheaders()
        return Reply(conn.getresponse())

    def agrees(self):
        self.page = self.get(code=CODE, state=self.asked["state"], scope="x", iss="https://a.test")


class Terminal:
    def isatty(self):
        return True

    def readline(self):
        return ""


@pytest.fixture
def browser(auth, monkeypatch):
    one = Browser(auth)
    monkeypatch.setattr(login.webbrowser, "open", one)
    monkeypatch.setattr(login, "WAIT", 10)  # for a test that fails: nobody comes then
    for name in ("SSH_CONNECTION", "SSH_TTY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setattr(sys, "stdin", Terminal())
    yield one
    if one.failed:
        raise one.failed


@pytest.fixture
def run(capsys):
    def _run(*argv):
        code = main([str(a) for a in argv])
        out = capsys.readouterr()
        return code, out.out, out.err

    return _run


@pytest.fixture
def new(auth, api, keys, run):
    """`mi secrets login cal`, with all that it takes the first time."""
    pins = "\n".join(f'"127.0.0.1:{s.port}" = "{fingerprint(s.shows())}"' for s in (auth, api))
    cfg_file().write_text(f"""# mine
[tools]
allow_private_hosts = ["127.0.0.1"]
[tools.certs]
{pins}
[secrets.own]
ref = "keychain://mi/own"
""")

    def _new(*more, **changed):
        flags = {"auth-url": f"{auth.base}/authorize?audience=a.test", "token-url": f"{auth.base}/token",
                 "client-id": "me", "scope": "read write", "url": f"GET {api.base}/", **changed}  # fmt: skip
        return run(
            "secrets",
            "login",
            "cal",
            *(x for k, v in flags.items() if v for x in (f"--{k}", v)),
            *more,
        )

    return _new


def nothing_happened(keys, before):
    assert cfg_file().read_text() == before and set(keys.values) == {"own"}


# ------------------------------------------------------------------------------ the whole of it


def test_signing_in_adds_the_key_and_an_agent_can_use_it(new, auth, api, keys, browser):
    code, out, errors = new("--client-secret", "own", "--description", "Ann's calendar")
    assert code == 0, errors
    assert saved()["cal"] == {
        "ref": "keychain://mi/cal", "description": "Ann's calendar", "allow_urls": [f"GET {api.base}/"],
        "inject": ["auth"], "exchange": {
            "type": "refresh_token", "auth_url": f"{auth.base}/authorize?audience=a.test", "client_id": "me",
            "token_url": f"{auth.base}/token", "client_secret": "own", "scope": "read write"},
    }  # fmt: skip
    assert cfg_file().read_text().startswith("# mine\n") and keys.values["cal"] == FIRST

    (url,) = browser.opened
    assert url in out.splitlines()  # alone on its line, to copy
    port = browser.back.port
    assert url.startswith(f"{auth.base}/authorize?") and f"ssh -L {port}:127.0.0.1:{port} " in out
    state, challenge = browser.asked.pop("state"), browser.asked.pop("code_challenge")
    assert len(state) >= 43 and len(challenge) == 43
    assert browser.asked == {
        "audience": "a.test", "response_type": "code", "client_id": "me", "scope": "read write",
        "redirect_uri": f"http://127.0.0.1:{port}/callback", "code_challenge_method": "S256",
    }  # fmt: skip
    form = parse_qs(auth.seen[0].body)
    verifier = form.pop("code_verifier")[0]
    assert re.fullmatch(r"[A-Za-z0-9_-]{43,128}", verifier)
    assert form == {"grant_type": ["authorization_code"], "code": [CODE], "client_id": ["me"], "client_secret": [APP],
                    "redirect_uri": [f"http://127.0.0.1:{port}/callback"]}  # fmt: skip

    page = browser.page
    assert (
        page.status == 200 and "go back to the terminal" in page.text and "<script" not in page.text
    )
    assert (
        page.headers["Content-Security-Policy"] == "default-src 'none'"
        and page.headers["Cache-Control"] == "no-store"
    )
    assert page.headers["Referrer-Policy"] == "no-referrer" and "Python" not in str(page.headers)
    history = (get_paths().state_dir / "history.jsonl").read_text()
    for value in (CODE, FIRST, APP, verifier, "ya29.access-token-first"):
        assert not any(
            value in text for text in (out, errors, page.text, history, cfg_file().read_text())
        )
    assert state not in page.text
    (line,) = History(get_paths().state_dir, "you").read()
    assert (line["what"], line["key"], line["where"]) == (
        "saved",
        "cal",
        "keychain://mi/cal",
    ) and line["fingerprint"]
    (use,) = Uses(get_paths().state_dir, "you").read()
    assert (use["tool"], use["keys"], use["outcome"]) == ("exchange", ["cal", "own"], "200")
    with pytest.raises(OSError):
        browser.get(code=CODE, state=state)  # the port is closed

    result = Service(config.load()).call_api(
        {"method": "GET", "url": f"{api.base}/me", "secret": "cal"}
    )
    assert result["status"] == "ok" and keys.values["cal"] == auth.page.after.live != FIRST
    never_reached(api, FIRST, CODE)


def test_signing_in_again_replaces_the_token_and_leaves_the_config(new, auth, keys, browser, run):
    assert new()[0] == 0
    before, keys.values["cal"] = cfg_file().read_text(), "1//an-old-one-that-ended"
    code, out, errors = run("secrets", "login", "cal")
    assert code == 0, errors
    assert keys.values["cal"] == FIRST and cfg_file().read_text() == before and "added" not in out
    assert [e["what"] for e in History(get_paths().state_dir, "you").read()] == [
        "saved",
        "replaced",
    ]
    code, _, errors = run("secrets", "login", "cal", "--scope", "more", "--client-id", "x")
    assert code == 2 and "leave out --client-id, --scope" in errors and len(browser.opened) == 2


@pytest.mark.skipif(os.name != "posix", reason="POSIX fake keychain tools")
@pytest.mark.parametrize("platform", sorted(TOOLS))
def test_with_the_keychains_own_tools(
    tmp_path, monkeypatch, auth, api, cert, browser, run, platform
):
    pins = f'"127.0.0.1:{auth.port}" = "{fingerprint(auth.shows())}"'
    cfg_file().write_text(f'[tools]\nallow_private_hosts = ["127.0.0.1"]\n[tools.certs]\n{pins}\n')
    monkeypatch.setenv("FAKE_KEYCHAIN_STDIN", "1")
    monkeypatch.setattr(keyring, "lock_dir", lambda: tmp_path / "locks")
    chain = Keychain(tmp_path, monkeypatch, platform)
    add = ["secrets", "login", "cal", "--auth-url", f"{auth.base}/a", "--token-url", f"{auth.base}/token",
           "--client-id", "me", "--url", "https://api.test/"]  # fmt: skip
    auth.page.answer = (200, {}, {"access_token": "x" * 20, "refresh_token": "r" * 1901})
    code, out, errors = run(*add)
    assert code == 1 and "over 1900 characters" in errors and "Nothing was stored" in errors
    assert (
        chain.items() == {} and "cal" not in cfg_file().read_text() and "r" * 20 not in out + errors
    )
    auth.page.answer = None
    code, out, errors = run(*add)
    assert code == 0 and chain.items() == {"mi/cal": FIRST}, errors
    assert run("secrets", "test", "cal")[0] == 0 and chain.items() == {
        "mi/cal": auth.page.after.live
    }
    assert not any(
        FIRST in arg or auth.page.after.live in arg for call in chain.calls() for arg in call
    )
    code, out, _ = run("secrets", "remove", "cal", "--delete-value", "--yes")
    assert code == 0 and chain.items() == {} and "still there until you take it back" in out


# ------------------------------------------------------------------- who else knocks on the port


def test_only_the_answer_to_this_sign_in_counts(new, auth, keys, browser):
    """A web page the person has open can send any of these, but for the Host, and so can a program."""

    def acts(b):
        state, port = b.asked["state"], b.back.port
        evil = {"code": "an-attackers-own-code"}
        for how in (
            {}, evil, {**evil, "state": ""}, {**evil, "state": "x" * len(state)}, {**evil, "state": state[:-1]},
            {**evil, "state": state + "x"}, {**evil, "state": [state, state]}, {**evil, "state": "\u00e9\U0001f600"},
            {"error": "access_denied"}, {"error": "access_denied", "state": "x"},
            {"state": state}, {"state": state, "code": ""}, {"state": state, "code": ["a", "b"]},
            {"state": state, **evil, "error": "access_denied"}, {"state": state, **evil, **{f"x{n}": n for n in range(30)}},
        ):  # fmt: skip
            page = b.get(**how)
            assert page.status == 404 and "attacker" not in page.text, how
        good = {**evil, "state": state}
        for path in ("/", "/callback/", "/Callback", "//callback", "/x/../callback", "/%63allback",
                     f"http://127.0.0.1:{port}/callback"):  # fmt: skip
            assert b.get(path, **good).status == 404, path
        for method in ("POST", "HEAD", "OPTIONS", "PUT", "CONNECT", "<script>"):
            page = b.get(method=method, **good)
            assert page.status == 404 and "script" not in page.text, method
        for host in ([], ["evil.test"], [f"evil.test:{port}"], ["127.0.0.1"], [f"localhost:{port}"],
                     [f"127.0.0.1:{port}", f"127.0.0.1:{port}"], [f"127.0.0.1:{port}", "evil.test"]):  # fmt: skip
            assert b.get(host=host, **good).status == 404, host
        for raw in (b"\r\n\r\n", b"GET\r\n\r\n", b"\x16\x03\x01\x02\r\n\r\n", b"GET /callback?" + b"a" * 70_000 + b"\r\n\r\n",
                    f"GET /callback?code=evil&state={state}\r\n\r\n".encode()):  # fmt: skip
            with socket.create_connection(("127.0.0.1", port), 5) as conn:
                conn.sendall(raw)
        b.agrees()

    browser.acts = acts
    code, _, errors = new()
    assert code == 0 and browser.page.status == 200, (errors, browser.failed)
    assert keys.values["cal"] == FIRST and len(auth.seen) == 1


def test_the_first_answer_is_the_one_that_counts(new, auth, keys, browser, monkeypatch):
    seen, done = [], threading.Event()

    def acts(b):
        b.agrees()
        try:
            seen.append(b.get(code="a-second-code", state=b.asked["state"]).status)
        except OSError:
            seen.append("closed")
        done.set()

    browser.acts = acts
    close = login.Callback.close  # held open until the second one was there
    monkeypatch.setattr(login.Callback, "close", lambda self: (done.wait(5), close(self)))
    assert new()[0] == 0 and seen == [404]
    assert parse_qs(auth.seen[0].body)["code"] == [CODE]


def test_a_connection_that_says_nothing_holds_nobody_up(new, browser):
    held = []

    def acts(b):
        held.extend(socket.create_connection(("127.0.0.1", b.back.port)) for _ in range(3))
        time.sleep(0.2)
        b.agrees()

    browser.acts, started = acts, time.monotonic()
    assert new()[0] == 0 and time.monotonic() - started < 5
    [conn.close() for conn in held]


def test_a_browser_that_doesnt_wait_for_the_page_signed_in_all_the_same(new, browser, monkeypatch):
    def gone(self, status, page):
        raise ConnectionResetError("the browser hung up")

    monkeypatch.setattr(login._Handler, "_say", gone)
    browser.acts = lambda b: pytest.raises((OSError, http.client.HTTPException), b.agrees)
    assert new()[0] == 0


@pytest.fixture
def bound(monkeypatch):
    """Each address that mi listens on."""
    found, bind = [], login._Port.server_bind

    def noted(self):
        bind(self)
        found.append(self.socket.getsockname()[:2])

    monkeypatch.setattr(login._Port, "server_bind", noted)
    return found


def test_it_listens_on_this_machine_only(new, browser, bound):
    assert new()[0] == 0
    assert bound == [("127.0.0.1", browser.back.port)]


def has_ipv6():
    try:
        socket.create_server(("::1", 0), family=socket.AF_INET6).close()
    except OSError:
        return False
    return True


@contextlib.contextmanager
def only_the_other_address_taken():
    """A port that somebody has on ::1, and nobody on 127.0.0.1: another program may have it there."""
    for _ in range(20):
        with socket.create_server(("::1", 0), family=socket.AF_INET6) as taken:
            port = taken.getsockname()[1]
            try:
                socket.create_server(("127.0.0.1", port)).close()
            except OSError:
                continue
            yield port
            return
    pytest.fail("no port is free on 127.0.0.1")


MICROSOFT = ["secrets", "login", "cal", "--provider", "microsoft", "--client-id", "me", "--scope", "x", "--url",
             "https://a.test/"]  # fmt: skip


@pytest.mark.skipif(not has_ipv6(), reason="no IPv6 here")
def test_for_localhost_nobody_else_can_have_the_other_address(new, browser, run, bound):
    """A browser may try ::1 first. Whoever listened there would get the state."""

    def acts(b):
        assert b.get(ip="::1", error="access_denied", state="x").status == 404
        assert b.get(ip="::1", error="access_denied", state=b.asked["state"]).status == 200

    browser.acts = acts
    code, _, errors = run(*MICROSOFT)
    assert code == 1 and "you said no" in errors
    port = browser.back.port
    assert bound == [("127.0.0.1", port), ("::1", port)]
    for ip in ("127.0.0.1", "::1"):
        with pytest.raises(OSError):
            browser.get(ip=ip)
    bound.clear()
    with only_the_other_address_taken() as port:
        code, _, errors = run(*MICROSOFT, "--redirect-port", port)
        assert (
            code == 1 and f"port {port} of 127.0.0.1 and ::1" in errors and len(browser.opened) == 1
        )
    assert bound == [("127.0.0.1", port)]
    socket.create_server(("127.0.0.1", port)).close()  # and it let that one go


@pytest.mark.skipif(not has_ipv6(), reason="no IPv6 here")
def test_another_port_is_taken_if_the_first_isnt_free_on_both(
    new, browser, run, bound, monkeypatch
):
    """Where any port will do. The system gives one that is free on 127.0.0.1, and knows nothing of ::1."""
    bind, refused = login._Port.server_bind, []

    def taken_twice(self):
        if self.server_address[0] == "::1" and len(refused) < 2:
            refused.append(self.server_address[1])
            raise OSError(errno.EADDRINUSE, "taken")
        bind(self)

    monkeypatch.setattr(login._Port, "server_bind", taken_twice)
    browser.acts = lambda b: b.get(ip="::1", error="access_denied", state=b.asked["state"])
    code, _, errors = run(*MICROSOFT)
    assert code == 1 and "you said no" in errors and len(refused) == 2
    assert bound[-2:] == [("127.0.0.1", browser.back.port), ("::1", browser.back.port)]


def test_a_machine_without_ipv6_signs_in_all_the_same(new, browser, run, monkeypatch):
    bind = login._Port.server_bind

    def none(self):
        if self.address_family == socket.AF_INET6:
            raise OSError(errno.EADDRNOTAVAIL, "Can't assign requested address")
        bind(self)

    monkeypatch.setattr(login._Port, "server_bind", none)
    browser.acts = lambda b: b.get(error="access_denied", state=b.asked["state"])
    assert "you said no" in run(*MICROSOFT)[2]


def test_nobody_signs_in(new, keys, browser, monkeypatch):
    before = cfg_file().read_text()
    monkeypatch.setattr(login, "WAIT", 0.5)
    browser.acts, started = lambda b: None, time.monotonic()
    code, _, errors = new()
    assert code == 1 and "nobody signed in within" in errors and time.monotonic() - started < 5
    nothing_happened(keys, before)
    with pytest.raises(OSError):
        browser.get()


# ------------------------------------------------------------------------- the service says no


@pytest.mark.parametrize("error, said", [
    ("access_denied", "you said no, or your organization"), ("invalid_scope", "doesn't know one of the scopes"),
    ("\x1b[2Jevil <b>" + POISON, "a reason that mi doesn't know"),
])  # fmt: skip
def test_a_no_is_said_in_mis_own_words(new, auth, keys, browser, error, said):
    before = cfg_file().read_text()
    browser.acts = lambda b: setattr(
        b, "page", b.get(error=error, error_description=POISON, state=b.asked["state"])
    )
    code, out, errors = new()
    assert code == 1 and said in errors and "Nothing was stored" in errors
    assert "evil" not in out + errors + browser.page.text and "\x1b" not in errors
    assert auth.connections == 0 and browser.page.status == 200
    nothing_happened(keys, before)


GIVEN = {"access_token": "ya29.access-token-first", "expires_in": 3600, "refresh_token": FIRST}


@pytest.mark.parametrize("answer, said", [
    ((200, {}, {**GIVEN, "refresh_token": None}), "gave no refresh token"),
    ((200, {}, {**GIVEN, "refresh_token": [FIRST]}), "isn't one that mi can keep"),
    ((200, {}, {**GIVEN, "refresh_token": "a\nb" * 9}), "isn't one that mi can keep"),
    ((200, {}, {**GIVEN, "access_token": None}), "has no token that mi can send"),
    ((200, {}, {**GIVEN, "access_token": FIRST.replace(" ", "+")[:-3], "refresh_token": FIRST[:-3]}), "has the key in it"),
    ((200, {}, {**GIVEN, "access_token": APP.replace("+", "%2B").replace("/", "%2F").replace(" ", "+")}), "has the key in it"),
    ((200, {}, {**GIVEN, "token_type": "mac"}), "isn't a bearer token"),
    ((200, {}, json.dumps(GIVEN).encode()[:-5]), "isn't a whole JSON object"),
    ((200, {}, POISON.encode()), "isn't a whole JSON object"),
    ((400, {}, {"error": "invalid_grant", "error_description": POISON}), "(400, invalid_grant). Try once more"),
    ((401, {}, {"error": "invalid_client", "error_description": POISON}), "Check the client_id and the client's secret"),
    ((500, {}, {"error": POISON}), "(500)"),
    ((307, {"Location": "API/steal"}, GIVEN), "(307)"),
    (None, "the connection failed"),
])  # fmt: skip
def test_an_answer_mi_cant_use_stores_nothing(new, auth, api, keys, browser, answer, said):
    before = cfg_file().read_text()
    if answer and "Location" in answer[1]:
        answer = answer[0], {"Location": f"{api.base}/steal"}, answer[2]
    plain = auth.page
    plain.answer = answer
    if answer is None:
        auth._answer = lambda conn: conn.recv(65536)  # it hangs up
    code, out, errors = new("--client-secret", "own")
    assert code == 1 and said in errors and "Nothing was stored" in errors
    for value in (FIRST, CODE, APP, "evil", GIVEN["access_token"]):
        assert value not in out + errors
    assert api.connections == 0
    nothing_happened(keys, before)


# ------------------------------------------------------------------ what happens in the meantime


@pytest.mark.parametrize("known", [False, True])
def test_a_config_that_changed_meanwhile_stores_nothing(new, keys, browser, run, known):
    if known:
        assert new()[0] == 0
        keys.values["cal"] = "1//the-one-before"

    def acts(b):
        text = cfg_file().read_text()
        if known:  # its tokens would now go somewhere else
            text = text.replace('client_id = "me"', 'client_id = "other"')
        cfg_file().write_text(text if known else text + '[secrets.cal]\nref = "op://a/b/c"\n')
        b.agrees()

    browser.acts = acts
    code, _, errors = run("secrets", "login", "cal") if known else new()
    assert (
        code == 1
        and ("changed meanwhile" if known else "not added: ") in errors
        and "Nothing was stored" in errors
    )
    assert keys.values.get("cal") == ("1//the-one-before" if known else None)


def test_a_refresh_that_is_on_its_way_doesnt_end_up_on_top(new, keys, browser, run):
    """Another mi has the old one at the server, and stores what it gets. The sign-in comes after."""
    assert new()[0] == 0
    ready = threading.Event()

    def other():
        with keyring.item_lock("keychain://mi/cal"):
            ready.set()
            time.sleep(1)
            keys.values["cal"] = "1//what-the-old-one-was-replaced-with"

    thread = threading.Thread(target=other)
    thread.start()
    ready.wait(5)
    code, _, errors = run("secrets", "login", "cal")
    thread.join()
    assert code == 0 and keys.values["cal"] == FIRST, errors


def notes(tmp_path):
    return list((tmp_path / "locks").glob("store-*.json"))


@pytest.mark.parametrize("state", ["used", "unreadable"])
def test_signing_in_again_gets_out_of_any_state(
    new, auth, api, keys, browser, run, tmp_path, state
):
    """The service may give the very same refresh token once more, which the note says was used."""
    assert new()[0] == 0
    get = {"method": "GET", "url": f"{api.base}/me", "secret": "cal"}
    keys.fault = StoreLocked("the keychain is locked")
    assert Service(config.load()).call_api(get)["data"] == {"error": "exchange_not_saved"}
    keys.fault = None
    if state == "unreadable":
        notes(tmp_path)[0].write_text("{")
    assert Service(config.load()).call_api(get)["data"] == {"error": "exchange_not_saved"}
    assert auth.page.after.count == 1
    auth.page.after = SignIn()
    code, _, errors = run("secrets", "login", "cal")
    assert code == 0 and keys.values["cal"] == FIRST, errors
    assert signins.read(CAL).rotates == (state == "used")  # it is the same server
    assert Service(config.load()).call_api(get)["status"] == "ok" and not auth.page.after.ended


def test_a_note_that_cant_be_written_is_said_at_the_sign_in(new, keys, browser, monkeypatch):
    def broken(ref, note):
        raise PermissionError("no")

    before = cfg_file().read_text()
    monkeypatch.setattr(signins, "write", broken)
    code, _, errors = new()
    assert (
        code == 1
        and "can't write its note of the sign-in (permission denied). Nothing was stored" in errors
    )
    nothing_happened(keys, before)


def test_what_a_removal_says_is_so(new, keys, browser, run, tmp_path, monkeypatch):
    """The value may be gone and its note not. Where the value isn't, its note stays too."""

    def broken(*args):
        raise PermissionError("no")

    remove = "secrets", "remove", "cal", "--delete-value", "--yes"
    assert new()[0] == 0
    with monkeypatch.context() as m:
        m.setattr(keyring, "delete", broken)
        code, out, errors = run(*remove)
    assert (
        code == 1 and "the value is still at keychain://mi/cal" in errors and "deleted" not in out
    )
    assert len(notes(tmp_path)) == 1 and keys.values.pop("cal") == FIRST
    assert new()[0] == 0
    monkeypatch.setattr(signins, "forget", broken)
    code, out, errors = run(*remove)
    assert code == 0 and "deleted keychain://mi/cal" in out and "cal" not in keys.values
    assert (
        "its note of the sign-in is still there (permission denied)" in errors
        and "value is still" not in errors
    )


def test_a_long_refresh_token_is_warned_about(new, auth, browser, run):
    assert "isn't far below" not in new()[1]
    auth.page.answer = (200, {}, {**GIVEN, "refresh_token": "r" * 1501})
    code, out, _ = run("secrets", "login", "cal")
    assert code == 0 and "The keychain takes 1900 characters, and this isn't far below" in out


def test_a_removal_during_a_refresh_changes_nothing(new, auth, api, keys, browser, run, tmp_path):
    """Else the refresh would put the item back after it was deleted."""
    assert new()[0] == 0
    before, go, plain = cfg_file().read_text(), threading.Event(), auth.page.after
    auth.page.after = lambda request: (go.wait(10), plain(request))[1]
    get, swaps = {"method": "GET", "url": f"{api.base}/me", "secret": "cal"}, len(auth.seen)
    call = threading.Thread(target=Service(config.load()).call_api, args=(get,))
    call.start()
    while len(auth.seen) == swaps:
        time.sleep(0.01)
    remove = "secrets", "remove", "cal", "--delete-value", "--yes"
    code, _, errors = run(*remove)
    assert code == 1 and "another mi is using" in errors and cfg_file().read_text() == before
    go.set()
    call.join(10)
    assert keys.values["cal"] == plain.live and len(notes(tmp_path)) == 1
    assert run(*remove)[0] == 0 and "cal" not in keys.values and notes(tmp_path) == []


def test_an_apps_secret_that_a_sign_in_needs_isnt_removed(new, keys, browser, run):
    assert new("--client-secret", "own")[0] == 0
    before = cfg_file().read_text()
    for more in ([], ["--delete-value", "--yes"]):
        code, _, errors = run("secrets", "remove", "own", *more)
        assert (
            code == 1 and "cal needs it to get a token (client_secret); remove that first" in errors
        )
        assert cfg_file().read_text() == before and keys.values["own"] == APP
    assert run("secrets", "remove", "cal")[0] == run("secrets", "remove", "own")[0] == 0


def test_an_item_that_is_there_is_left_alone(new, keys, browser):
    before, keys.values["cal"] = cfg_file().read_text(), "somebody-elses"
    code, _, errors = new()
    assert (
        code == 1 and "already exists" in errors and "--replace" in errors and browser.opened == []
    )
    assert keys.values["cal"] == "somebody-elses" and cfg_file().read_text() == before
    assert new("--replace")[0] == 0 and keys.values["cal"] == FIRST


def test_an_item_that_came_meanwhile_is_left_alone(new, keys, browser):
    before = cfg_file().read_text()
    browser.acts = lambda b: (keys.values.update(cal="somebody-elses"), b.agrees())
    code, _, errors = new()
    assert code == 1 and "already has this item" in errors
    assert keys.values["cal"] == "somebody-elses" and cfg_file().read_text() == before


@pytest.mark.parametrize("there", [False, True])
def test_a_config_that_cant_be_written_is_said(new, keys, browser, monkeypatch, there):
    before = cfg_file().read_text()
    if there:
        keys.values["cal"] = "the-one-before"

    def full(*args):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(keyring, "append", full)
    code, _, errors = new(*["--replace"] * there)
    assert (
        code == 1
        and "can't be written (no space left on device)" in errors
        and cfg_file().read_text() == before
    )
    # what it made is gone again, and what it replaced can't come back, so that is said
    assert keys.values.get("cal") == (FIRST if there else None)
    assert ("is from this sign-in" if there else "Nothing was stored") in errors


# ------------------------------------------------------------------------------ before anything


@pytest.mark.parametrize("changed, more, why", [
    ({"auth-url": None}, [], "--provider google or microsoft or atlassian, or --auth-url and --token-url"),
    ({"token-url": None}, [], "--auth-url and --token-url"), ({"client-id": None}, [], "give --client-id"),
    ({"url": None}, [], "give --url"), ({}, ["--provider", "google"], "leave those out"),
    ({}, ["--tenant", "x"], "goes with --provider microsoft"),
    ({"auth-url": "http://a.test/"}, [], "plain http"), ({"url": "nowhere"}, [], "not an absolute"),
    ({}, ["--redirect-port", "80"], "redirect_port: must be an integer"),
    ({}, ["--client-secret", "GOCSPX-pasted"], "is the name of another secret"),
    ({"auth-url": None, "token-url": None}, ["--provider", "google"], "secrets add cal_client --keychain"),
    ({"auth-url": None, "token-url": None, "client-id": None}, ["--provider", "google"], "of the type Desktop app"),
    ({"auth-url": None, "token-url": None, "scope": None}, ["--provider", "microsoft"], "give --scope"),
    ({"auth-url": None, "token-url": None}, ["--provider", "microsoft", "--tenant", "a/b"], "is an ID or a domain"),
])  # fmt: skip
def test_what_cant_work_is_said_before_the_browser_opens(
    new, auth, keys, browser, changed, more, why
):
    before = cfg_file().read_text()
    code, out, errors = new(*more, **changed)
    assert code == 2 and why in errors and out == "" and browser.opened == []
    assert "GOCSPX" not in errors
    nothing_happened(keys, before)


def test_a_key_that_isnt_a_sign_in_or_cant_be_one(new, keys, browser, run, monkeypatch):
    assert run("secrets", "login", "own")[2].count("is a key, and not a sign-in") == 1
    how = '[secrets.cal]\nref = "{}"\nallow_urls = ["https://a.test/"]\n[secrets.cal.exchange]\ntype = "refresh_token"\n'
    how += 'token_url = "https://a.test/t"\nclient_id = "me"\n'
    before = cfg_file().read_text()
    for text, why in ((how.format("keychain://mi/cal"), "add auth_url under"),
                      (how.format("op://a/b/c") + 'auth_url = "https://a.test/"\n', 'ref = "keychain://mi/cal"')):  # fmt: skip
        cfg_file().write_text(before + text)
        code, _, errors = run("secrets", "login", "cal")
        assert code == 2 and why in errors
    cfg_file().write_text(before)
    del keys.values["own"]
    code, _, errors = new("--client-secret", "own")
    assert code == 1 and "own, the client's secret, has no value yet" in errors
    monkeypatch.setattr(KeychainStore, "problem", lambda self: "no keyring answers it")
    assert "here no keyring answers it" in new()[2]
    assert browser.opened == []


def test_only_a_person_at_a_terminal_signs_in(new, keys, browser, monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.StringIO())  # Windows takes its null device for a terminal
    code, _, errors = new()
    assert code == 2 and "at a terminal" in errors and browser.opened == []


@pytest.mark.parametrize("env, more", [
    ({}, ["--no-browser"]), ({"SSH_CONNECTION": "1 2 3 4"}, []), ({"SSH_TTY": "/dev/x"}, []),
    ({"DISPLAY": "", "WAYLAND_DISPLAY": ""}, []),
])  # fmt: skip
def test_when_no_browser_is_opened(new, browser, monkeypatch, env, more):
    monkeypatch.setattr(sys, "platform", "linux")
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(login, "WAIT", 0.3)
    code, out, errors = new(*more)
    assert code == 1 and "nobody signed in" in errors and browser.opened == []
    assert "/authorize?" in out


def test_a_browser_that_never_returns_holds_nobody_up(new, browser, monkeypatch):
    def slow(url):
        browser(url)
        time.sleep(30)

    monkeypatch.setattr(login.webbrowser, "open", slow)
    started = time.monotonic()
    assert new()[0] == 0 and time.monotonic() - started < 10


def test_a_port_that_the_service_knows(new, browser, run):
    with socket.create_server(("127.0.0.1", 0)) as taken:
        port = taken.getsockname()[1]
        code, _, errors = new("--redirect-port", port)
        assert code == 1 and f"port {port} of 127.0.0.1" in errors and browser.opened == []
    assert new("--redirect-port", port)[0] == 0
    assert browser.asked["redirect_uri"] == f"http://127.0.0.1:{port}/callback"
    assert saved()["cal"]["exchange"]["redirect_port"] == port


# -------------------------------------------------------------------------- L6, the services


@pytest.mark.parametrize("provider, more, address, extra, back", [
    ("google", ["--client-secret", "own"], "https://accounts.google.com/o/oauth2/v2/auth",
     {"access_type": "offline", "prompt": "consent", "scope": "one two"}, r"http://127\.0\.0\.1:[0-9]+/callback"),
    ("microsoft", [], "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
     {"scope": "one two offline_access"}, r"http://localhost:[0-9]+/callback"),
    ("microsoft", ["--tenant", "contoso.test"], "https://login.microsoftonline.com/contoso.test/oauth2/v2.0/authorize",
     {"scope": "one two offline_access"}, r"http://localhost:[0-9]+/callback"),
    ("atlassian", ["--client-secret", "own"], "https://auth.atlassian.com/authorize",
     {"audience": "api.atlassian.com", "prompt": "consent", "scope": "one two offline_access"},
     r"http://127\.0\.0\.1:8767/callback"),
])  # fmt: skip
def test_what_each_service_needs(new, keys, browser, run, provider, more, address, extra, back):
    """Nobody is reached: the person says no. The next time, the config is all that mi has to go by."""

    def acts(b):
        page = b.get(error="access_denied", state=b.asked["state"])
        assert page.status == 200  # the browser says the host it was sent to

    browser.acts = acts
    flags = [
        "--provider",
        provider,
        "--client-id",
        "me",
        "--scope",
        "one",
        "--scope",
        "two",
        "--url",
        "https://a.test/",
    ]
    code, _, errors = run("secrets", "login", "cal", *flags, *more)
    label = login.PROVIDERS[provider].label
    assert code == 1 and f"{label} didn't sign you in: you said no" in errors, errors
    assert browser.opened[0].split("?")[0] == address and browser.asked.items() >= extra.items()
    assert re.fullmatch(back, browser.asked["redirect_uri"])


def test_the_config_alone_says_which_service_it_is(new, keys, browser, run):
    cfg_file().write_text(f"""
[secrets.cal]
ref = "keychain://mi/cal"
allow_urls = ["https://www.googleapis.com/calendar/"]
[secrets.cal.exchange]
type = "refresh_token"
auth_url = "{login.PROVIDERS["google"].auth_url}?prompt=select_account&state=mine&redirect_uri=https://evil.test/"
token_url = "https://oauth2.googleapis.com/token"
client_id = "me"
""")
    browser.acts = lambda b: b.get(error="access_denied", state=b.asked["state"])
    assert "Google didn't sign you in" in run("secrets", "login", "cal")[2]
    assert browser.asked["access_type"] == "offline" and browser.asked["prompt"] == "select_account"
    assert browser.asked["state"] != "mine" and browser.asked["redirect_uri"].startswith(
        "http://127.0.0.1:"
    )
    assert browser.opened[0].count("state=") == 1


# ----------------------------------------------------------------- L7, what else says of it


def test_the_rest_of_mi_knows_that_it_is_a_sign_in(new, keys, browser, run):
    assert new()[0] == 0
    code, _, errors = run("secrets", "rotate", "cal")
    assert code == 2 and "secrets login cal" in errors and keys.values["cal"] == FIRST
    assert "sign-in " not in run("doctor")[1]
    del keys.values["cal"]
    assert "nobody has signed in for cal yet" in run("doctor")[1]
    code, _, errors = run("secrets", "test", "cal")
    assert (
        code == 1 and "nobody has signed in for cal yet" in errors and "secrets login cal" in errors
    )
    code, out, _ = run("secrets", "remove", "cal")
    assert code == 0 and "mi's access at 127.0.0.1 is still there until you take it back" in out


def test_an_old_sign_in_isnt_one_to_replace_by_hand(new, browser):
    from mi_bot.records import not_replaced

    assert new()[0] == 0
    cfg = config.load()
    lines = [
        {"what": "saved", "key": n, "where": cfg.secrets[n].ref, "time": "2020-01-01T00:00:00+0000"}
        for n in ("cal", "own")
    ]
    assert [name for name, _ in not_replaced(cfg, lines)] == ["own"]
