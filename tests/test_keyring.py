"""Writing keychain items and editing the config file (mi_bot/keyring.py)."""

import os
import subprocess
import sys
import threading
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


# ------------------------------------------------------------------------------ the locks


def test_the_configs_lock_is_beside_it_and_goes_with_it(tmp_path):
    config = tmp_path / "config" / "config.toml"  # a folder that isn't there yet
    with keyring.config_lock(config):
        assert [f.name for f in config.parent.iterdir()] == [".config.toml.lock"]
        with pytest.raises(keyring.Busy), keyring.config_lock(config, wait=False):
            pass
    assert list(config.parent.iterdir()) == [] and not keyring.lock_dir().exists()


@pytest.mark.skipif(sys.platform == "win32", reason="links need a right of their own there")
def test_a_config_that_is_a_link_has_one_lock_and_its_folder_keeps_its_mode(tmp_path):
    """As in a dotfiles repo, which others may read."""
    repo, link = tmp_path / "dotfiles", tmp_path / "link.toml"
    repo.mkdir(mode=0o755)
    (repo / "mi.toml").write_text("")
    link.symlink_to(repo / "mi.toml")
    with keyring.config_lock(link):
        with pytest.raises(keyring.Busy), keyring.config_lock(repo / "mi.toml", wait=False):
            pass
    assert repo.stat().st_mode & 0o777 == 0o755 and len(list(repo.iterdir())) == 1


@pytest.mark.skipif(
    os.name != "posix" or getattr(os, "getuid", int)() == 0, reason="a folder nobody can write in"
)
def test_a_config_mi_cant_change_is_locked_elsewhere(tmp_path):
    """A new value for a key goes by what the config says, and writes only to the keychain."""
    config = tmp_path / "made-by-the-system" / "config.toml"
    config.parent.mkdir()
    config.write_text("")
    config.parent.chmod(0o500)
    try:
        with keyring.config_lock(config):
            with pytest.raises(keyring.Busy), keyring.config_lock(config, wait=False):
                pass
    finally:
        config.parent.chmod(0o700)
    assert list(keyring.lock_dir().iterdir()) == []


def test_an_items_lock_stays_for_the_older_mi_that_dont_look(tmp_path):
    with keyring.item_lock("keychain://mi/a"), pytest.raises(keyring.Busy):
        with keyring.item_lock("keychain://mi/a"):
            pass
    (kept,) = keyring.lock_dir().iterdir()
    before = kept.stat().st_ino
    with keyring.item_lock("keychain://mi/a"):
        assert kept.stat().st_ino == before


ADDS = """
import sys
from mi_bot import cli
for n in range(4):
    assert cli.main(["secrets", "add", f"{sys.argv[1]}{n}", "--op", "op://a/b/c"]) == 0
"""


def test_several_mi_lose_no_change_of_the_config_and_leave_no_file(isolated_home, tmp_path):
    runs = [subprocess.Popen([sys.executable, "-c", ADDS, name], stdout=subprocess.DEVNULL) for name in "abcde"]  # fmt: skip
    assert [run.wait(120) for run in runs] == [0] * 5
    config = isolated_home / "config"
    assert (config / "config.toml").read_text().count("[secrets.") == 20
    assert [f.name for f in config.iterdir()] == ["config.toml"]


@pytest.mark.skipif(sys.platform != "win32", reason="others replace a file that is open")
def test_a_config_that_an_open_session_reads_is_still_changed(tmp_path):
    """`can't be written (permission denied)`, for a file that was open for a moment."""
    config = tmp_path / "config.toml"
    config.write_text("")
    reading = open(config)
    threading.Timer(0.3, reading.close).start()
    keyring.replace_text(config, "[limits]\n")
    assert config.read_text() == "[limits]\n"


def test_a_mi_that_a_test_starts_leaves_the_real_locks_alone():
    code = "from mi_bot import keyring; print(keyring.lock_dir())"
    said = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True).stdout
    assert said.strip() == str(keyring.lock_dir()) == os.environ["MI_LOCK_DIR"]
