import json
import os
import subprocess
import sys
import threading
import uuid

import pytest

from fakes import FakeCLI
from mi_bot.secrets import SecretError, SecretNotFound, StoreLocked, StoreUnavailable
from mi_bot.secrets.base import SecretValue
from mi_bot.secrets.stores import (
    BitwardenStore,
    DotenvStore,
    KeePassXCStore,
    KeychainStore,
    MemoryStore,
    OnePasswordStore,
    PassStore,
    build_stores,
)


@pytest.fixture
def env_guard(monkeypatch):
    for var in ("FAKE_CLI_SCENARIO", "FAKE_CLI_LOG", "BW_SESSION"):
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


def test_bitwarden_locked_names_the_fix(tmp_path, env_guard):
    cli = FakeCLI(tmp_path, "bw", default={"code": 1, "stderr": "Vault is locked."})
    with pytest.raises(StoreLocked) as e:
        BitwardenStore(str(cli.path)).fetch("bw://x/password")
    assert "session_ref" in str(e.value)


def test_bitwarden_session_ref_goes_through_env_never_argv(
    tmp_path, canary, env_guard, monkeypatch
):
    session = "bw-session-" + uuid.uuid4().hex
    monkeypatch.setenv("BW_SESSION", "stale-session-in-mi-env")  # the fetched one wins
    item = {"fields": [{"name": "api_key", "value": canary}]}
    cli = FakeCLI(
        tmp_path,
        "bw",
        [
            {"when": ["get", "password", "GitHub"], "stdout": canary},
            {"when": ["get", "item", "GitHub"], "stdout": json.dumps(item)},
        ],
        record_env=["BW_SESSION"],
    )
    handed_out: list[SecretValue] = []

    def resolve(ref):
        assert ref == "keychain://mi/bw-session"
        handed_out.append(SecretValue(session))
        return handed_out[-1]

    store = BitwardenStore(str(cli.path), session_ref="keychain://mi/bw-session", resolve=resolve)
    assert store.fetch("bw://GitHub/password").reveal() == canary
    assert store.fetch("bw://GitHub/api_key").reveal() == canary
    calls = cli.calls()
    assert [call["env"]["BW_SESSION"] for call in calls] == [session, session]
    assert_value_not_in_argv(cli, session)
    assert all(session not in call["stdin"] for call in calls)
    assert handed_out and all(len(v) == 0 for v in handed_out), "session key not wiped"


def test_bitwarden_without_session_ref_inherits_bw_session(tmp_path, env_guard, monkeypatch):
    """The fallback the README documents: BW_SESSION in the MCP server's own env."""
    monkeypatch.setenv("BW_SESSION", "session-from-the-mcp-env")
    cli = FakeCLI(tmp_path, "bw", [{"when": ["get"], "stdout": "v"}], record_env=["BW_SESSION"])
    assert BitwardenStore(str(cli.path)).fetch("bw://GitHub/password").reveal() == "v"
    assert cli.calls()[0]["env"]["BW_SESSION"] == "session-from-the-mcp-env"


def _no_such_session(ref):
    raise SecretNotFound("no such keychain item")


@pytest.mark.parametrize("resolve", [_no_such_session, None], ids=["missing", "no-resolver"])
def test_bitwarden_missing_session_is_locked_and_bw_never_runs(tmp_path, env_guard, resolve):
    # bw would answer if it ran: failing closed means mi must not fall back to its own env.
    cli = FakeCLI(tmp_path, "bw", [{"when": ["get"], "stdout": "v"}])
    store = BitwardenStore(str(cli.path), session_ref="keychain://mi/bw-session", resolve=resolve)
    with pytest.raises(StoreLocked) as e:
        store.fetch("bw://GitHub/password")
    assert e.value.code == "store_locked" and "session_ref" in str(e.value)
    assert cli.calls() == []


def test_bitwarden_empty_session_is_locked_not_the_inherited_one(tmp_path, env_guard, monkeypatch):
    # A keychain item stored empty (e.g. `security ... -w` fed one line instead of two)
    # must not let mi's own BW_SESSION authorize the fetch instead.
    monkeypatch.setenv("BW_SESSION", "session-mi-inherited")
    cli = FakeCLI(tmp_path, "bw", [{"when": ["get"], "stdout": "v"}])
    store = BitwardenStore(
        str(cli.path), session_ref="keychain://mi/bw-session", resolve=lambda ref: SecretValue("")
    )
    with pytest.raises(StoreLocked) as e:
        store.fetch("bw://GitHub/password")
    assert "session_ref" in str(e.value)
    assert cli.calls() == []


def test_bitwarden_rejected_session_is_locked_and_wiped(tmp_path, env_guard):
    cli = FakeCLI(
        tmp_path, "bw", default={"code": 1, "stderr": "Vault is locked."}, record_env=["BW_SESSION"]
    )
    session = SecretValue("session-bw-no-longer-accepts")
    store = BitwardenStore(
        str(cli.path), session_ref="keychain://mi/bw-session", resolve=lambda ref: session
    )
    with pytest.raises(StoreLocked) as e:
        store.fetch("bw://GitHub/password")
    assert e.value.code == "store_locked" and "session_ref" in str(e.value)
    assert cli.calls()[0]["env"]["BW_SESSION"] == "session-bw-no-longer-accepts"
    assert len(session) == 0, "session key not wiped after a failed fetch"


def test_build_stores_fetches_the_bw_session_from_another_store(tmp_path, canary, env_guard):
    session = "bw-session-" + uuid.uuid4().hex
    cli = FakeCLI(
        tmp_path, "bw", [{"when": ["get", "password"], "stdout": canary}], record_env=["BW_SESSION"]
    )
    stores = build_stores(
        {"bitwarden": {"binary": str(cli.path), "session_ref": "keychain://mi/bw-session"}}
    )
    asked: list[str] = []

    class Keychain:  # stands in for the real keychain store, which the resolver looks up
        scheme = "keychain"

        def available(self):
            return True

        def fetch(self, ref):
            asked.append(ref)
            return SecretValue(session)

    stores["keychain"] = Keychain()
    assert stores["bw"].fetch("bw://GitHub/password").reveal() == canary
    assert asked == ["keychain://mi/bw-session"]
    assert cli.calls()[0]["env"]["BW_SESSION"] == session


def test_build_stores_accepts_a_dotenv_session_ref(tmp_path, canary, env_guard):
    session = "bw-session-" + uuid.uuid4().hex
    vars_file = tmp_path / "bw-session.vars"
    vars_file.write_text(f"BW_SESSION={session}\n")
    cli = FakeCLI(
        tmp_path, "bw", [{"when": ["get", "password"], "stdout": canary}], record_env=["BW_SESSION"]
    )
    ref = f"dotenv://{vars_file}#BW_SESSION"
    stores = build_stores({"bitwarden": {"binary": str(cli.path), "session_ref": ref}})
    assert stores["bw"].fetch("bw://GitHub/password").reveal() == canary
    assert cli.calls()[0]["env"]["BW_SESSION"] == session


@pytest.mark.parametrize(
    "session_ref", ["bw://Unlock/password", "kpxc://Unlock#Password"], ids=["self", "cycle"]
)
def test_unlock_refs_cannot_point_at_a_store_with_its_own(tmp_path, env_guard, session_ref):
    # bw -> bw, or bw -> kpxc -> bw, would recurse until Python gives up.
    cli = FakeCLI(tmp_path, "bw", [{"when": ["get"], "stdout": "v"}])
    stores = build_stores(
        {
            "bitwarden": {"binary": str(cli.path), "session_ref": session_ref},
            "keepassxc": {
                "binary": str(cli.path),  # any existing file: kpxc must get as far as unlocking
                "database": "/v.kdbx",
                "password_ref": "bw://KeePass/password",
            },
        }
    )
    with pytest.raises(StoreUnavailable):
        stores["bw"].fetch("bw://GitHub/password")
    assert cli.calls() == []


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
    assert set(build_stores({})) == {"op", "bw", "pass", "keychain", "kpxc", "dotenv"}


@pytest.mark.skipif(
    sys.platform != "darwin" or not os.environ.get("MI_TEST_KEYCHAIN"),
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


def _dotenv_ref(path, key="TOKEN"):
    return f"dotenv://{path.as_posix()}#{key}"


def _write_env(tmp_path, text, name=".env"):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8") if isinstance(text, str) else text)
    return path


@pytest.mark.parametrize(
    ("text", "want"),
    [
        ("TOKEN=abc123\n", "abc123"),
        ("export TOKEN=abc123\n", "abc123"),
        ("  TOKEN =  abc123  \n", "abc123"),
        ("TOKEN=abc123 # rotated in May\n", "abc123"),
        ("TOKEN=abc#123\n", "abc#123"),  # a # with no space before it is part of the value
        ("TOKEN='a$b'\n", "a$b"),  # single quotes: no loader expands $ there
        ("TOKEN='a#b \\n $x $' # note\n", "a#b \\n $x $"),  # single quotes: literal
        ("TOKEN='C:\\path'\n", "C:\\path"),
        ('TOKEN="a#b \\"q\\" \\\\ \\n end" # note\n', 'a#b "q" \\ \n end'),
        ('TOKEN="l\\fr\\ab\\bc\\vd\\te"\n', "l\fr\ab\bc\vd\te"),
        # an escaped quote does not end another key's value, so its lines are not assignments
        ("TOKEN=outside\nOTHER='let\\'s\nTOKEN=inside\n'\n", "outside"),
        ('TOKEN=outside\nOTHER="say \\"hi\nTOKEN=inside\n"\n', "outside"),
        # nor do another key's lines, whatever that key is called
        ('TOKEN=outer\n1OTHER="text\nTOKEN=inner\nend"\n', "outer"),
        ("TOKEN=outer\nmy-key.x='a\nTOKEN=inner\n'\n", "outer"),
        # the loaders take any whitespace but a newline before a quote, a no-break space too
        ('TOKEN=outer\nOTHER=\u00a0"x\nTOKEN=inner\n"\n', "outer"),
        (
            'TOKEN="-----BEGIN KEY-----\nline2\n-----END KEY-----"\n',
            "-----BEGIN KEY-----\nline2\n-----END KEY-----",
        ),
        ("TOKEN=old\nTOKEN=new\n", "new"),  # the last assignment wins, as in a shell
        ("# TOKEN=commented\n\nOTHER=x\nTOKEN=abc\n", "abc"),
        ("TOKEN=abc\r\nOTHER=x\r\n", "abc"),
        ("\ufeffTOKEN=abc\n", "abc"),  # a byte-order mark
        ("TOKEN=abc", "abc"),  # no final newline
        ("TOKENX=no\nXTOKEN=no\nTOKEN=yes\nTOKEN_2=no\n", "yes"),
        # a line inside a quoted value is not an assignment
        ('TOKEN=outside\nPEM="x\nTOKEN=inside\n"\n', "outside"),
    ],
)
def test_dotenv_reads_the_value_a_shell_would(tmp_path, text, want):
    path = _write_env(tmp_path, text)
    store = DotenvStore()
    assert store.available()
    assert store.fetch(_dotenv_ref(path)).reveal() == want


@pytest.mark.parametrize(
    "template",
    [
        'TOKEN="{c}\nOTHER=x\n',  # never closed
        "TOKEN='{c}' trailing\n",  # text after the closing quote
        'TOKEN="{c}${{HOME}}"\n',  # ${...}: loaders disagree on expanding it
        "TOKEN={c}${{HOME}}\n",
        "TOKEN={c}$b\n",  # $NAME: docker compose expands it, python-dotenv doesn't
        'TOKEN="{c}$HOME"\n',
        "TOKEN={c}$$\n",  # compose reads $$ as $
        "TOKEN='{c}\\'s'\n",  # python-dotenv decodes \' in single quotes, compose doesn't
        "TOKEN='{c}\\\\'\n",
        'TOKEN="{c}\\\'b"\n',  # python-dotenv decodes \' in double quotes, compose doesn't
        "BASE=abc\nTOKEN='{c}${{BASE}}'\n",  # python-dotenv expands ${...} even in single quotes
        # \\ before the closing quote: compose ends the value there, python-dotenv reads \"
        'TOKEN="{c}\\\\"\nOTHER="def"\n',
        "TOKEN='{c}\\\\'\nOTHER='def'\n",
    ],
)
def test_dotenv_refuses_a_value_it_cannot_read_exactly(tmp_path, canary, template):
    path = _write_env(tmp_path, template.format(c=canary))
    with pytest.raises(SecretError) as e:
        DotenvStore().fetch(_dotenv_ref(path))
    assert not isinstance(e.value, SecretNotFound)
    assert canary not in str(e.value)


@pytest.mark.parametrize(
    "text",
    [
        # another key's value rules are not this key's problem
        "OTHER=$HOME\nTOKEN=abc\n",
        "OTHER=${X}\nTOKEN=abc\n",
        "OTHER='a\\'b'\nTOKEN=abc\n",
        'OTHER="x" trailing\nTOKEN=abc\n',
        "OTHER=x#y\nTOKEN=abc\n",
        "OTHER=`tick`\nTOKEN=abc\n",
        "a line that assigns nothing\nTOKEN=abc\n",
    ],
)
def test_dotenv_key_reads_whatever_other_keys_hold(tmp_path, text):
    """Pinned before the reader was shared with whole-file reading (env-file part 1)."""
    path = _write_env(tmp_path, text)
    assert DotenvStore().fetch(_dotenv_ref(path)).reveal() == "abc"


@pytest.mark.parametrize(
    "text",
    [
        "TOKEN=$HOME\nTOKEN=abc\n",  # every assignment of the key is checked, not just the last
        'OTHER="abc\nTOKEN=abc\n',  # a quote never closed: nothing after it reads reliably
        'OTHER="a\\\\"\nTOKEN=abc\n',  # an escaped backslash before the closing quote
    ],
)
def test_dotenv_key_is_refused_by_its_own_or_a_file_level_problem(tmp_path, text):
    path = _write_env(tmp_path, text)
    with pytest.raises(SecretError) as e:
        DotenvStore().fetch(_dotenv_ref(path))
    assert not isinstance(e.value, SecretNotFound)


def test_dotenv_missing_key_names_no_value(tmp_path, canary):
    path = _write_env(tmp_path, f"OTHER={canary}\nEMPTY=\n")
    with pytest.raises(SecretNotFound) as e:
        DotenvStore().fetch(_dotenv_ref(path))
    assert canary not in str(e.value)
    with pytest.raises(SecretNotFound):
        DotenvStore().fetch(_dotenv_ref(path, "EMPTY"))


@pytest.mark.parametrize(
    "ref",
    [
        "dotenv://relative/.env#TOKEN",
        "dotenv://{dir}/.env",  # no key
        "dotenv://{dir}/.env#",
        "dotenv://{dir}/.env#BAD-KEY",
        "dotenv://{dir}/missing.env#TOKEN",
        "op://{dir}/.env#TOKEN",
    ],
)
def test_dotenv_bad_reference_is_not_found(tmp_path, ref):
    _write_env(tmp_path, "TOKEN=abc\n")
    with pytest.raises(SecretNotFound):
        DotenvStore().fetch(ref.format(dir=tmp_path.as_posix()))


def test_dotenv_path_may_hold_a_hash_and_start_with_home(tmp_path, monkeypatch):
    path = _write_env(tmp_path, "TOKEN=abc\n", name="a#b/.env")
    assert DotenvStore().fetch(_dotenv_ref(path)).reveal() == "abc"
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    assert DotenvStore().fetch("dotenv://~/a#b/.env#TOKEN").reveal() == "abc"


def test_dotenv_refuses_what_is_not_a_small_text_file(tmp_path):
    big = _write_env(tmp_path, "TOKEN=abc\n" + "#" * (1 << 20), name="big.env")
    binary = _write_env(tmp_path, b"TOKEN=\xff\xfe\n", name="bin.env")
    for target in (big, binary, tmp_path):
        with pytest.raises(SecretError) as e:
            DotenvStore().fetch(_dotenv_ref(target))
        assert not isinstance(e.value, SecretNotFound)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFOs are POSIX-only")
def test_dotenv_refuses_a_fifo_without_waiting_for_a_writer(tmp_path):
    fifo = tmp_path / "fifo.env"
    os.mkfifo(fifo)
    link = tmp_path / "link.env"
    link.symlink_to(fifo)
    for target in (fifo, link):
        errors = []

        def fetch(target=target, errors=errors):
            try:
                DotenvStore().fetch(_dotenv_ref(target))
            except SecretError as exc:
                errors.append(exc)

        # a fetch that blocks would hold mi's task lock; run it where a hang can't hang pytest
        t = threading.Thread(target=fetch, daemon=True)
        t.start()
        t.join(timeout=5)
        assert not t.is_alive(), f"fetching {target.name} waited for a writer"
        assert errors and not isinstance(errors[0], SecretNotFound)
