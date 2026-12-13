import json
import os
import subprocess
import sys
import uuid

import pytest

from fakes import FakeCLI
from mi_bot.secrets import SecretError, SecretNotFound, StoreLocked, StoreUnavailable
from mi_bot.secrets.stores import (
    BitwardenStore,
    KeePassXCStore,
    KeychainStore,
    MemoryStore,
    OnePasswordStore,
    PassStore,
    build_stores,
)


@pytest.fixture
def env_guard(monkeypatch):
    for var in ("FAKE_CLI_SCENARIO", "FAKE_CLI_LOG"):
        monkeypatch.delenv(var, raising=False)


def assert_value_not_in_argv(cli: FakeCLI, value: str):
    for call in cli.calls():
        assert all(value not in arg for arg in call["argv"]), "secret value leaked into argv"


def test_onepassword_contract(tmp_path, canary, env_guard):
    cli = FakeCLI(
        tmp_path, "op", [{"when": ["read", "op://Personal/GitHub/token"], "stdout": canary}]
    )
    store = OnePasswordStore(str(cli.path))
    assert store.fetch("op://Personal/GitHub/token").reveal() == canary
    assert cli.calls()[0]["argv"] == ["read", "--no-newline", "op://Personal/GitHub/token"]
    assert_value_not_in_argv(cli, canary)


def test_onepassword_signed_out_is_locked(tmp_path, env_guard):
    cli = FakeCLI(
        tmp_path, "op", default={"code": 1, "stderr": "[ERROR] You are not currently signed in."}
    )
    with pytest.raises(StoreLocked) as e:
        OnePasswordStore(str(cli.path)).fetch("op://a/b/c")
    assert e.value.needs_user and "signed in." not in str(e.value).lower()


def test_bitwarden_builtin_and_custom_fields(tmp_path, canary, env_guard):
    item = {"fields": [{"name": "api_key", "value": canary}]}
    cli = FakeCLI(
        tmp_path,
        "bw",
        [
            {"when": ["get", "password", "GitHub"], "stdout": canary},
            {"when": ["get", "item", "GitHub"], "stdout": json.dumps(item)},
        ],
    )
    store = BitwardenStore(str(cli.path))
    assert store.fetch("bw://GitHub/password").reveal() == canary
    assert store.fetch("bw://GitHub/api_key").reveal() == canary
    assert cli.calls()[0]["argv"] == ["get", "password", "GitHub", "--nointeraction"]
    with pytest.raises(SecretNotFound):
        store.fetch("bw://GitHub/missing")
    assert_value_not_in_argv(cli, canary)


def test_bitwarden_locked(tmp_path, env_guard):
    cli = FakeCLI(tmp_path, "bw", default={"code": 1, "stderr": "Vault is locked."})
    with pytest.raises(StoreLocked):
        BitwardenStore(str(cli.path)).fetch("bw://x/password")


def test_keepassxc_password_goes_through_stdin(tmp_path, canary, env_guard):
    unlock = "db-unlock-" + uuid.uuid4().hex
    cli = FakeCLI(
        tmp_path, "keepassxc-cli", [{"when": ["show", "Web/GitHub"], "stdout": canary + "\n"}]
    )
    store = KeePassXCStore(
        {"database": "/vault.kdbx", "password_ref": "memory://unlock"},
        resolve=lambda ref: MemoryStore({"unlock": unlock}).fetch(ref),
        binary=str(cli.path),
    )
    assert store.fetch("kpxc://Web/GitHub#Password").reveal() == canary
    call = cli.calls()[0]
    assert call["argv"] == ["show", "-q", "-s", "-a", "Password", "/vault.kdbx", "Web/GitHub"]
    assert call["stdin"] == unlock + "\n"
    assert_value_not_in_argv(cli, unlock)
    assert_value_not_in_argv(cli, canary)


def test_keepassxc_keyfile_only(tmp_path, env_guard):
    cli = FakeCLI(tmp_path, "keepassxc-cli", [{"when": ["show"], "stdout": "v\n"}])
    store = KeePassXCStore({"database": "/v.kdbx", "key_file": "/k.key"}, binary=str(cli.path))
    store.fetch("kpxc://Entry#UserName")
    assert cli.calls()[0]["argv"] == [
        "show", "-q", "-s", "-a", "UserName", "--key-file", "/k.key", "--no-password", "/v.kdbx", "Entry",
    ]  # fmt: skip


def test_pass_first_line_and_fields(tmp_path, canary, env_guard):
    cli = FakeCLI(
        tmp_path,
        "pass",
        [{"when": ["show", "web/github"], "stdout": f"{canary}\nuser: alice\nurl: x\n"}],
    )
    store = PassStore(str(cli.path))
    assert store.fetch("pass://web/github").reveal() == canary
    assert store.fetch("pass://web/github#User").reveal() == "alice"
    with pytest.raises(SecretNotFound):
        store.fetch("pass://web/github#otp")


def test_keychain_macos_contract(tmp_path, canary, env_guard):
    cli = FakeCLI(
        tmp_path, "security", [{"when": ["find-generic-password"], "stdout": canary + "\n"}]
    )
    store = KeychainStore(str(cli.path), platform="darwin")
    assert store.fetch("keychain://mi-test/alice").reveal() == canary
    assert cli.calls()[0]["argv"] == ["find-generic-password", "-s", "mi-test", "-a", "alice", "-w"]
    cli.set([], default={"code": 44, "stderr": "The specified item could not be found"})
    with pytest.raises(SecretNotFound):
        store.fetch("keychain://nope/x")


def test_keychain_libsecret_contract(tmp_path, canary, env_guard):
    cli = FakeCLI(tmp_path, "secret-tool", [{"when": ["lookup"], "stdout": canary}])
    store = KeychainStore(str(cli.path), platform="linux")
    assert store.fetch("keychain://svc/acct").reveal() == canary
    assert cli.calls()[0]["argv"] == ["lookup", "service", "svc", "account", "acct"]


def test_missing_cli_is_unavailable(env_guard):
    store = OnePasswordStore("/nonexistent/op")
    assert not store.available()
    with pytest.raises(StoreUnavailable):
        store.fetch("op://a/b/c")


def test_unknown_failure_hides_stderr(tmp_path, env_guard):
    cli = FakeCLI(tmp_path, "op", default={"code": 3, "stderr": "boom secretish-detail"})
    with pytest.raises(SecretError) as e:
        OnePasswordStore(str(cli.path)).fetch("op://a/b/c")
    assert "secretish-detail" not in str(e.value)


def test_wrong_scheme_rejected():
    with pytest.raises(SecretNotFound):
        MemoryStore({"a": "b"}).fetch("op://a")


def test_build_stores_has_every_scheme():
    assert set(build_stores({})) == {"op", "bw", "pass", "keychain", "kpxc"}


@pytest.mark.skipif(
    sys.platform != "darwin" or not (os.environ.get("MI_TEST_KEYCHAIN") or os.environ.get("CI")),
    reason="real macOS keychain round-trip: set MI_TEST_KEYCHAIN=1 (touches the login keychain)",
)
def test_real_macos_keychain_round_trip():
    service, account, value = f"mi-test-{uuid.uuid4().hex[:8]}", "alice", uuid.uuid4().hex
    subprocess.run(
        ["security", "add-generic-password", "-s", service, "-a", account, "-w", value], check=True
    )
    try:
        assert KeychainStore().fetch(f"keychain://{service}/{account}").reveal() == value
    finally:
        subprocess.run(
            ["security", "delete-generic-password", "-s", service, "-a", account],
            check=False,
            capture_output=True,
        )
    with pytest.raises(SecretNotFound):
        KeychainStore().fetch(f"keychain://{service}/{account}")
