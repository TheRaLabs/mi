"""Writing keychain items and editing the config file (mi_bot/keyring.py)."""

import os
import tomllib

import pytest

from fakes.keychain import TOOLS, Keychain
from mi_bot import keyring
from mi_bot.secrets.base import SecretError
from mi_bot.secrets.stores import KeychainStore

posix = pytest.mark.skipif(os.name != "posix", reason="POSIX fake keychain tools")


@pytest.fixture(params=sorted(TOOLS))
def keychain(request, tmp_path, monkeypatch):
    if os.name != "posix":
        pytest.skip("POSIX fake keychain tools")
    monkeypatch.setenv("FAKE_KEYCHAIN_STDIN", "1")
    return Keychain(tmp_path, monkeypatch, request.param)


def test_put_stores_the_exact_value_and_never_in_argv(keychain):
    store, value = KeychainStore(), "sk \"q\\u'o $HOME `x`"
    keyring.put(store, "mi", 'we ird"\\', value, label="mi: x", replace=False)
    assert keychain.items() == {'mi/we ird"\\': value}
    assert store.fetch('keychain://mi/we ird"\\').reveal() == value
    for call in keychain.calls():
        assert not any(value in arg or value.encode().hex() in arg for arg in call)


def test_put_leaves_an_existing_item_unless_told_to_replace_it(keychain):
    store = KeychainStore()
    keyring.put(store, "mi", "a", "first-value", label="mi: a", replace=False)
    with pytest.raises(keyring.ItemExists):
        keyring.put(store, "mi", "a", "second-value", label="mi: a", replace=False)
    assert keychain.items() == {"mi/a": "first-value"}
    keyring.put(store, "mi", "a", "second-value", label="mi: a", replace=True)
    assert keychain.items() == {"mi/a": "second-value"}


@pytest.mark.parametrize("value", ["clé-sécrète", "two\nlines", "A" * (keyring.MAX_VALUE + 1)])
def test_put_refuses_a_value_the_tools_would_mangle(keychain, value):
    with pytest.raises(SecretError) as caught:
        keyring.put(KeychainStore(), "mi", "a", value, label="mi: a", replace=False)
    assert keychain.items() == {} and value not in str(caught.value)


def test_put_refuses_when_it_cant_tell_whether_the_item_exists(keychain, monkeypatch):
    if keychain.platform == "darwin":
        pytest.skip("security refuses a duplicate itself")
    monkeypatch.setenv("FAKE_KEYCHAIN_FAIL", "check")
    with pytest.raises(SecretError):
        keyring.put(KeychainStore(), "mi", "a", "some-value", label="mi: a", replace=False)
    assert keychain.items() == {}


def test_delete_removes_one_item_and_says_when_there_was_none(keychain):
    store = KeychainStore()
    for account in ("a", "b"):
        keyring.put(store, "mi", account, "some-value", label="x", replace=False)
    assert keyring.delete(store, "mi", "a") is True
    assert keychain.items() == {"mi/b": "some-value"}
    assert keyring.delete(store, "mi", "a") is False


CONFIG = """\
# my config
[security]
confirm_all = false

# the one for GitHub
[secrets.github]
ref = "keychain://mi/github"
allow_urls = [
  "https://api.github.com/",
]

# the next one's comment
[secrets.gitlab]
ref = "keychain://mi/gitlab"

[envfiles.app]
path = "/srv/app/.env"
"""


@pytest.mark.parametrize("name", ["github", "gitlab"])
def test_a_block_is_cut_out_whole_and_nothing_else_changes(name):
    out = keyring.without_block(CONFIG, "secrets", name)
    want = tomllib.loads(CONFIG)
    del want["secrets"][name]
    assert tomllib.loads(out) == want
    assert "# my config" in out and "# the next one's comment" in out
    assert out.endswith('path = "/srv/app/.env"\n')


def test_a_line_that_only_looks_like_a_header_does_not_end_a_block():
    text = '[secrets.a]\nref = "keychain://mi/a"\ndescription = """\n[secrets.b]\n"""\n\n[server]\nport = 9000\n'
    assert tomllib.loads(keyring.without_block(text, "secrets", "a")) == {"server": {"port": 9000}}


@pytest.mark.parametrize(
    "text",
    [
        'secrets.a.ref = "keychain://mi/a"\n',
        '[secrets]\na = { ref = "keychain://mi/a" }\n',
    ],
)
def test_a_block_written_another_way_is_refused_not_half_cut(text):
    with pytest.raises(keyring.CantRemove):
        keyring.without_block(text, "secrets", "a")


def test_a_blocks_sub_tables_go_with_it():
    text = '[envfiles.a]\npath = "/x/.env"\n[envfiles.a.keys]\nK = ["https://x.example/"]\n[server]\nport = 9000\n'
    assert tomllib.loads(keyring.without_block(text, "envfiles", "a")) == {"server": {"port": 9000}}


def test_removing_a_name_that_is_not_there_is_refused():
    with pytest.raises(keyring.CantRemove, match="no .secrets.nope"):
        keyring.without_block(CONFIG, "secrets", "nope")


@posix
def test_replacing_the_config_keeps_its_mode_and_a_symlink(tmp_path):
    real = tmp_path / "dotfiles.toml"
    real.write_text("old = 1\n")
    real.chmod(0o640)  # not the mode a new temporary file gets
    link = tmp_path / "config.toml"
    link.symlink_to(real)
    keyring.replace_text(link, "new = 1\n")
    assert link.is_symlink() and real.read_text() == "new = 1\n"
    assert real.stat().st_mode & 0o777 == 0o640
    assert sorted(p.name for p in tmp_path.iterdir()) == ["config.toml", "dotfiles.toml"]


def test_a_config_with_windows_line_endings_keeps_them(tmp_path):
    file = tmp_path / "config.toml"
    file.write_bytes(b"# mine\r\nold = 1\r\n")
    keyring.append(file, "\n[limits]\nmax_steps = 5\n")
    assert file.read_bytes() == b"# mine\r\nold = 1\r\n\r\n[limits]\r\nmax_steps = 5\r\n"


def test_a_config_write_that_fails_leaves_the_old_one_whole(tmp_path, monkeypatch):
    file = tmp_path / "config.toml"
    file.write_text("old = 1\n")

    def full(*a):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "replace", full)
    with pytest.raises(OSError):
        keyring.replace_text(file, "new = 1\n")
    assert file.read_text() == "old = 1\n"
    assert [p.name for p in tmp_path.iterdir()] == ["config.toml"]


def test_only_a_reference_to_one_item_splits():
    assert keyring.split_item("keychain://mi/a/b") == ("mi", "a/b")
    assert keyring.split_item("keychain://mi") is None
    assert keyring.split_item("op://V/I/f") is None
