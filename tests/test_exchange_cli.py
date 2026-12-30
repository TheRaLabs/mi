"""A key that is swapped for a token, from the terminal (docs/sdlc/next-asks/spec.md X): adding it from
its file, testing it, replacing it and taking it out, with the OS keychain's tools faked. And
request_secret, which can replace one."""

import json
import os
import shutil
import subprocess
import tomllib

import pytest
from test_exchange import KEY, TOKEN, Server, account, gives

from fakes.keychain import TOOLS, Keychain
from fakes.tls import certificate
from mi_bot import config, keyring
from mi_bot.cli import main
from mi_bot.history import History
from mi_bot.net import fingerprint
from mi_bot.paths import get_paths
from mi_bot.rs256 import load
from mi_bot.secrets.base import SecretValue, StoreLocked
from mi_bot.secrets.stores import KeychainStore
from mi_bot.service import Service
from mi_bot.uses import Uses

pytestmark = [
    pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl CLI"),
    pytest.mark.skipif(os.name != "posix", reason="POSIX fake keychain tools"),
]


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    """Two keys, and one of 4096 bits, made before the fake keychain is alone on PATH."""
    folder = tmp_path_factory.mktemp("keys")
    for name, bits in (("one", 2048), ("two", 2048), ("big", 4096)):
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", f"rsa_keygen_bits:{bits}",
                        "-out", str(folder / f"{name}.pem")], check=True, capture_output=True)  # fmt: skip
    return folder


@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    return certificate(tmp_path_factory.mktemp("cert"), "local", san="IP:127.0.0.1")


@pytest.fixture
def auth(cert):
    server = Server(cert, "127.0.0.1", gives(TOKEN))
    yield server
    server.close()


@pytest.fixture(params=sorted(TOOLS))
def keychain(request, tmp_path, monkeypatch, keys, cert):
    monkeypatch.setenv("FAKE_KEYCHAIN_STDIN", "1")
    monkeypatch.setattr(keyring, "lock_dir", lambda: tmp_path / "locks")
    return Keychain(tmp_path, monkeypatch, request.param)


def cfg_file():
    file = get_paths().config_file
    file.parent.mkdir(parents=True, exist_ok=True)
    return file


@pytest.fixture
def run(capsys):
    def _run(*argv):
        code = main([str(a) for a in argv])
        out = capsys.readouterr()
        return code, out.out, out.err

    return _run


def saved(name):
    return tomllib.loads(cfg_file().read_text())["secrets"][name]


def nothing_of(key_file, *texts):
    """No line of the key's own in any of these."""
    lines = [x for x in key_file.read_text().split("\n") if x and "-----" not in x]
    der = load(key_file.read_text()).one_line.split("-----")[2]
    for text in texts:
        assert not any(line in text for line in lines) and der[:60] not in text


def test_a_github_app_is_added_from_its_file(keychain, keys, run):
    code, out, errors = run("secrets", "add", "gh_app", "--github-app", "Iv23liAbc", "--installation", "99",
                            "--from-file", keys / "one.pem")  # fmt: skip
    assert code == 0, errors
    assert saved("gh_app") == {
        "ref": "keychain://mi/gh_app", "allow_urls": ["https://api.github.com/"], "inject": ["auth"],
        "exchange": {"type": "github_app", "app_id": "Iv23liAbc", "installation_id": "99"},
    }  # fmt: skip
    kept = keychain.items()["mi/gh_app"]
    assert load(kept) == load((keys / "one.pem").read_text()) and keyring.storable(kept) == ""
    assert f"Now delete {keys / 'one.pem'}" in out and (keys / "one.pem").exists()
    assert "secrets test gh_app" in out
    history = (get_paths().state_dir / "history.jsonl").read_text()
    nothing_of(
        keys / "one.pem", out, errors, keychain.log.read_text(), history, cfg_file().read_text()
    )
    assert (
        "token at https://api.github.com/app/installations/99/access_tokens"
        in run("secrets", "list")[1]
    )


def test_a_google_key_keeps_only_what_mi_uses(keychain, keys, run, tmp_path):
    file = tmp_path / "key.json"
    email = f"{'n' * 30}@{'p' * 30}.iam.gserviceaccount.com"  # as long as one can be
    file.write_text(account(keys / "one.pem", client_email=email, private_key_id="f" * 40))
    code, _, errors = run("secrets", "add", "cal", "--google-scope", "https://a.test/x", "--google-scope",
                          "https://a.test/y", "--from-file", file, "--url", "https://www.googleapis.com/calendar/")  # fmt: skip
    assert code == 0, errors
    kept = json.loads(keychain.items()["mi/cal"])
    assert (
        kept.keys() == {"client_email", "private_key", "private_key_id"}
        and kept["client_email"] == email
    )
    assert load(kept["private_key"]) == load((keys / "one.pem").read_text())
    assert saved("cal")["exchange"] == {"type": "google_service_account",
                                        "scopes": ["https://a.test/x", "https://a.test/y"]}  # fmt: skip


@pytest.mark.parametrize("args, why", [
    (["--github-app", "1", "--from-file", "{one}"], "needs --installation"),
    (["--github-app", "1", "--installation", "2"], "--from-file FILE"),
    (["--github-app", "1", "--installation", "2", "--store", "--keychain", "keychain://mi/x"], "can't be typed"),
    (["--github-app", "1", "--installation", "x", "--from-file", "{one}"], "is a number"),
    (["--github-app", "1", "--installation", "2", "--from-file", "{one}", "--op", "op://a/b/c"], "in the keychain"),
    (["--github-app", "1", "--installation", "2", "--from-file", "{one}", "--keychain", "keychain://x"], "ACCOUNT"),
    (["--github-app", "1", "--installation", "2", "--from-file", "{missing}"], "can't be read (FileNotFoundError)"),
    (["--github-app", "1", "--installation", "2", "--from-file", "{big}"], "over 1900 characters"),
    (["--google-scope", "s", "--from-file", "{one}", "--url", "https://a.test/"], "JSON file of a service account"),
    (["--google-scope", "s", "--from-file", "{one}"], "give --url"),
    (["--token-url", "https://a.test/t", "--url", "https://a.test/api/", "--op", "op://a/b/c"], "--client-id"),
    (["--token-url", "https://a.test/t", "--client-id", "me", "--op", "op://a/b/c"], "give --url"),
    (["--token-url", "https://a.test/t", "--client-id", "me", "--url", "https://a.test/", "--from-file", "{one}"],
     "is for the key file"),
    (["--token-url", "https://a.test/t", "--github-app", "1"], "give one of --github-app, --token-url"),
    (["--installation", "2", "--op", "op://a/b/c"], "goes with --github-app"),
    (["--scope", "all", "--op", "op://a/b/c"], "goes with --token-url"),
    (["--from-file", "{one}"], "is for the key file"),
])  # fmt: skip
def test_what_cant_be_added_changes_nothing(keychain, keys, run, args, why):
    names = {n: str(keys / f"{n}.pem") for n in ("one", "big", "missing")}
    code, out, errors = run("secrets", "add", "x", *(a.format(**names) for a in args))
    assert code != 0 and why in errors and out == ""
    assert not cfg_file().exists() and keychain.items() == {}
    nothing_of(keys / "one.pem", errors)


def test_an_item_that_is_there_is_left_alone(keychain, keys, run):
    keychain.db.write_text(json.dumps({"mi/gh_app": "another"}))
    args = [
        "secrets",
        "add",
        "gh_app",
        "--github-app",
        "1",
        "--installation",
        "2",
        "--from-file",
        keys / "one.pem",
    ]
    code, _, errors = run(*args)
    assert code == 1 and "already exists" in errors and keychain.items() == {"mi/gh_app": "another"}
    assert run(*args, "--replace")[0] == 0 and "RSA" in keychain.items()["mi/gh_app"]


def test_a_keychain_that_changes_the_key_is_noticed(keychain, keys, run, monkeypatch):
    fetch = KeychainStore.fetch
    monkeypatch.setattr(KeychainStore, "fetch", lambda *a: SecretValue(fetch(*a).reveal()[:-9]))
    code, _, errors = run("secrets", "add", "gh_app", "--github-app", "1", "--installation", "2", "--from-file",
                          keys / "one.pem")  # fmt: skip
    assert code == 1 and "gave back something other" in errors and not cfg_file().exists()
    nothing_of(keys / "one.pem", errors)


@pytest.mark.parametrize("action", ["add", "rotate"])
@pytest.mark.parametrize("fault", ["another value", "locked"])
def test_a_key_that_was_stored_and_not_read_back_isnt_called_unstored(
    keychain, keys, run, monkeypatch, action, fault
):
    """What it replaced is gone, so the user has to know, and the history too."""
    add = ["secrets", "add", "gh_app", "--github-app", "1", "--installation", "2", "--from-file"]
    if action == "rotate":
        assert run(*add, keys / "one.pem")[0] == 0
    fetch, put = KeychainStore.fetch, keyring.put

    def broken(self, ref):
        if fault == "locked":
            raise StoreLocked("the keychain is locked")
        return SecretValue(fetch(self, ref).reveal()[:-9])

    def then_breaks(*args, **kw):
        put(*args, **kw)
        monkeypatch.setattr(KeychainStore, "fetch", broken)

    monkeypatch.setattr(keyring, "put", then_breaks)
    argv = add if action == "add" else ["secrets", "rotate", "gh_app", "--from-file"]
    code, _, errors = run(*argv, keys / "two.pem")
    assert code == 1 and "wasn't stored" not in errors and "read back" in errors
    assert load(keychain.items()["mi/gh_app"]) == load((keys / "two.pem").read_text())
    last = History(get_paths().state_dir, "you").read()[-1]
    what = "saved" if action == "add" else "replaced"
    assert (last["what"], last["outcome"]) == (what, "verify_failed")
    nothing_of(keys / "two.pem", errors)


def test_a_new_key_file_replaces_the_old_one(keychain, keys, run, monkeypatch):
    run(
        "secrets",
        "add",
        "gh_app",
        "--github-app",
        "1",
        "--installation",
        "2",
        "--from-file",
        keys / "one.pem",
    )
    before = keychain.items()
    code, _, errors = run("secrets", "rotate", "gh_app")
    assert code == 2 and "--from-file FILE" in errors and keychain.items() == before
    code, _, errors = run("secrets", "rotate", "gh_app", "--from-file", cfg_file())
    assert code == 2 and "isn't a whole private key" in errors and keychain.items() == before
    code, out, errors = run("secrets", "rotate", "gh_app", "--from-file", keys / "two.pem")
    assert code == 0, errors
    assert load(keychain.items()["mi/gh_app"]) == load((keys / "two.pem").read_text())
    assert f"now delete {keys / 'two.pem'}" in out
    nothing_of(keys / "two.pem", out, errors, keychain.log.read_text())


def test_removing_it_takes_both_tables(keychain, keys, run):
    cfg_file().write_text('[secrets.a]\nref = "op://a/b/c"\n')
    run(
        "secrets",
        "add",
        "gh_app",
        "--github-app",
        "1",
        "--installation",
        "2",
        "--from-file",
        keys / "one.pem",
    )
    run("secrets", "add", "z", "--op", "op://a/b/d")
    code, _, errors = run("secrets", "remove", "gh_app", "--delete-value", "--yes")
    assert code == 0, errors
    assert (
        tomllib.loads(cfg_file().read_text())["secrets"].keys() == {"a", "z"}
        and keychain.items() == {}
    )


def halo(auth, **more):
    """A config for the real CLI, which finds the server by its address and knows it by its pin."""
    cfg_file().write_text(f"""
[tools]
allow_private_hosts = ["127.0.0.1"]
[tools.certs]
"127.0.0.1:{auth.port}" = "{fingerprint(auth.shows())}"
[secrets.halo]
ref = "keychain://mi/halo"
allow_urls = ["{auth.base}/api/"]
[secrets.halo.exchange]
type = "client_credentials"
token_url = "{auth.base}/token"
client_id = "me"
""")


def test_testing_a_key_does_the_exchange(keychain, auth, run):
    halo(auth)
    keychain.db.write_text(json.dumps({"mi/halo": KEY}))
    code, out, errors = run("secrets", "test", "halo")
    assert code == 0 and f"swapped it for a token at {auth.base}/token" in out
    assert len(auth.seen) == 1 and KEY not in out + errors and TOKEN not in out + errors
    auth.page = (401, {}, {"error": "invalid_client", "error_description": f"not {KEY}"})
    code, out, errors = run("secrets", "test", "halo")
    assert code == 1 and "(401, invalid_client)" in errors and "secrets rotate halo" in errors
    assert KEY not in out + errors
    code, _, errors = run("secrets", "test", "halo", "--url", f"{auth.base}/api/me")
    assert code == 1 and len(auth.seen) == 3
    assert [e["tool"] for e in Uses(get_paths().state_dir, "you").read()] == ["exchange"] * 3


# ---------------------------------------------------------------------- request_secret, X9


class Types:
    """The person at the dialog."""

    def __init__(self, value):
        self.value, self.shown = value, []

    def __call__(self, label, text, brief):
        self.shown += [text, brief]
        return self.value


def test_a_new_value_through_request_secret_drops_the_token(keychain, auth):
    halo(auth)
    keychain.db.write_text(json.dumps({"mi/halo": KEY}))
    user = Types("a-new-client-secret-0009")
    svc = Service(config.load(), prompt_secret=user, confirm=lambda *a: True)
    auth.page = lambda r: gives(TOKEN)(r) if r.path == "/token" else (200, {}, {})
    get = {"method": "GET", "url": f"{auth.base}/api/me", "secret": "halo"}
    assert svc.call_api(get)["status"] == "ok" and svc.tokens._kept
    result = svc.request_secret({"name": "halo", "reason": "it was refused"})
    assert result["status"] == "ok" and svc.tokens._kept == {}
    for text in user.shown:  # what is typed goes to one place, and the token to the other
        whole = "".join(text.split())  # a line ends in the middle of an address
        assert f"onlyto:127.0.0.1:{auth.base}/token(givesmiatokenforit)" in whole
        assert f"(thetokenonly)127.0.0.1:{auth.base}/api/" in whole
    assert "Authorization" not in user.shown[0]
    assert svc.call_api(get)["status"] == "ok"
    assert "a-new-client-secret-0009" in auth.seen[-2].body


def test_nobody_is_asked_to_type_a_key_file(keychain, keys, run):
    run(
        "secrets",
        "add",
        "gh_app",
        "--github-app",
        "1",
        "--installation",
        "2",
        "--from-file",
        keys / "one.pem",
    )
    user = Types("something-typed-0001")
    result = Service(config.load(), prompt_secret=user).request_secret(
        {"name": "gh_app", "reason": "x"}
    )
    assert result["data"] == {"error": "key_file"} and user.shown == []
    assert "secrets rotate gh_app --from-file FILE" in result["summary"]
