"""Env-file operations (docs/sdlc/env-file-commands/part1-spec.md).

Every test makes its own files under tmp_path. No value may appear in any result: each
fixture holds canaries, and results are checked for them.
"""

import json
import os
import shutil
import subprocess
import threading

import pytest

from mi_bot import envfiles
from mi_bot.config import parse
from mi_bot.envfiles import EnvFileError, read_env_file, run_op


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8") if isinstance(text, str) else text)
    return path


# ----------------------------------------------------------------------------- reading (P1-P5)


@pytest.mark.parametrize(
    ("text", "line"),
    [
        ("A=1\n!!!garbage line without equals\n", 2),  # what godotenv quotes in its error
        ("A=1\n1KEY=x\n", 2),  # a name no env var can have
        ("A=1\nmy-key=x\n", 2),
        ("A=1\nB=2\rC=3\n", 2),  # a lone CR: Node reads it as a line break
    ],
)
def test_a_file_with_a_bad_line_is_refused_with_its_line_and_no_text(tmp_path, text, line):
    path = write(tmp_path / ".env", text)
    with pytest.raises(EnvFileError) as e:
        read_env_file(path)
    assert f"line {line}" in str(e.value)
    for fragment in ("garbage", "1KEY", "my-key", "C=3"):
        assert fragment not in str(e.value)


@pytest.mark.parametrize("text", ['A="abc\nB=1\n', 'A="a\\\\"\nB=1\n'])
def test_a_quote_that_never_closes_cleanly_refuses_the_file(tmp_path, text):
    with pytest.raises(EnvFileError):
        read_env_file(write(tmp_path / ".env", text))


def test_what_is_not_a_small_utf8_file_is_refused(tmp_path):
    for path in (
        write(tmp_path / "big.env", "A=1\n" + "#" * (1 << 20)),
        write(tmp_path / "bin.env", b"A=\xff\xfe\n"),
        tmp_path,
        tmp_path / "missing.env",
    ):
        with pytest.raises(EnvFileError):
            read_env_file(path)


LARAVEL = """APP_NAME=Laravel
APP_KEY=base64:{canary}
VITE_APP_NAME="${{APP_NAME}}"
MAIL_FROM_NAME="${{APP_NAME}}"
STRIPE_KEY=sk_test_{canary}
"""


def test_another_keys_value_rule_does_not_refuse_the_file(tmp_path, canary):
    env = read_env_file(write(tmp_path / ".env", LARAVEL.format(canary=canary)))
    assert env.keys() == ["APP_NAME", "APP_KEY", "VITE_APP_NAME", "MAIL_FROM_NAME", "STRIPE_KEY"]
    assert env.value("STRIPE_KEY") == f"sk_test_{canary}"
    with pytest.raises(EnvFileError) as e:
        env.value("VITE_APP_NAME")
    assert "$" in str(e.value) and "line 3" in str(e.value)


@pytest.mark.parametrize("text", ["A=`tick`\n", "A=x#y\n", "A=$HOME\n", "A='x${y}'\n"])
def test_a_value_parsers_read_differently_is_refused_for_that_key(tmp_path, text):
    env = read_env_file(write(tmp_path / ".env", text))
    assert env.keys() == ["A"]
    with pytest.raises(EnvFileError):
        env.value("A")


def test_every_assignment_of_a_key_is_judged(tmp_path):
    env = read_env_file(write(tmp_path / ".env", "A=$HOME\nA=fine\n"))
    with pytest.raises(EnvFileError):
        env.value("A")


def test_readings_follow_each_parser(tmp_path):
    env = read_env_file(
        write(tmp_path / ".env", 'A="l\\tx\\\\y\\"z"\nB="a\\\\nb"\nC=\'s\\q\'\nD=plain\n')
    )
    assert env.readings("A") == {
        "mi": 'l\tx\\y"z',  # python-dotenv and compose decode \t, \\ and \"
        "raw": 'l\\tx\\\\y\\"z',
        "node": 'l\\tx\\\\y\\"z',  # Node decodes only \n and \r
        "go": 'ltx\\y"z',  # godotenv drops the backslash before anything but $
    }
    b = env.readings("B")
    assert b["node"] == "a\\\nb"  # Node's /\\n/ matches inside \\n
    assert b["go"] == b["mi"] == "a\\nb"
    assert set(env.readings("C").values()) == {"s\\q"}
    assert set(env.readings("D").values()) == {"plain"}


def test_line_endings_and_bom_are_recorded(tmp_path):
    crlf = read_env_file(write(tmp_path / "a.env", b"\xef\xbb\xbfA=1\r\nB=2\r\n"))
    assert crlf.newline == "\r\n" and crlf.bom and crlf.keys() == ["A", "B"]
    lf = read_env_file(write(tmp_path / "b.env", "A=1\nB=2\n"))
    assert lf.newline == "\n" and not lf.bom
    mixed = read_env_file(write(tmp_path / "c.env", "A=1\r\nB=2\n"))
    assert mixed.newline == ""  # readable, never written


def test_keys_are_in_file_order_with_the_last_value(tmp_path):
    env = read_env_file(write(tmp_path / ".env", "export B=1\n# A=commented\nA=x\nB=2\n"))
    assert env.keys() == ["B", "A"]
    assert env.value("B") == "2"
    assert env.value("MISSING") is None


# ----------------------------------------------------------------------------- operations (P6-P16)


def op(name, cwd, config=None, **kw):
    args = {k.rstrip("_"): v for k, v in kw.items() if k in ("from_", "to", "key", "overwrite")}
    extra = {k: v for k, v in kw.items() if k not in ("from_", "to", "key", "overwrite")}
    return run_op(name, args, cwd=str(cwd) if cwd else None, config=config, **extra)


def assert_no_values(result, *values):
    text = json.dumps(result)
    for value in values:
        assert value not in text, "a value reached a result"


def code(result):
    return result["data"].get("error")


def test_keys_lists_names_and_never_values(tmp_path, canary):
    write(tmp_path / ".env", f"A={canary}\n# B=commented-{canary}\nC='{canary}x'\n")
    result = op("keys", tmp_path, from_=".env")
    assert result["status"] == "ok"
    assert result["data"]["keys"] == ["A", "C"]
    assert result["data"]["file"] == str((tmp_path / ".env").resolve())
    assert_no_values(result, canary)


def test_a_relative_path_needs_a_cwd(tmp_path):
    result = op("keys", None, from_=".env")
    assert (result["status"], code(result)) == ("error", "relative_path_needs_cwd")


@pytest.mark.parametrize("name", [".env", ".env.production", "prod.env", ".env.local"])
def test_env_shaped_names_are_accepted(tmp_path, name):
    write(tmp_path / name, "A=1\n")
    assert op("keys", tmp_path, from_=name)["status"] == "ok"


@pytest.mark.parametrize("name", ["config.json", "env", "notes.txt", ".envrc"])
def test_other_files_are_not_env_files(tmp_path, name):
    write(tmp_path / name, "A=1\n")
    assert code(op("keys", tmp_path, from_=name)) == "not_an_env_file"


def test_a_file_a_dotenv_secret_names_is_accepted(tmp_path):
    path = write(tmp_path / "secrets.txt", "A=1\n")
    cfg = parse({"secrets": {"a": {"ref": f"dotenv://{path.as_posix()}#A"}}})
    assert op("keys", tmp_path, config=cfg, from_="secrets.txt")["status"] == "ok"


def test_compare_gives_verdicts_never_values(tmp_path, canary):
    write(tmp_path / "a.env", f"SAME={canary}\nDIFF=one-{canary}\nONLY_A=x\nODD=$HOME\n")
    write(tmp_path / "b.env", f"SAME='{canary}'\nDIFF=two-{canary}\nONLY_B=y\nODD=z\n")
    result = op("compare", tmp_path, from_="a.env", to="b.env")
    assert result["status"] == "ok"
    assert result["data"]["keys"] == {
        "SAME": "same", "DIFF": "differs", "ONLY_A": "only_in_a", "ODD": "unreadable",
        "ONLY_B": "only_in_b",
    }  # fmt: skip
    assert_no_values(result, canary)


QUOTING = (
    "S='single $kept {c}'\n"
    'D="dq \\"q\\" tab\\t nl\\n {c}"\n'
    "P=plain-{c} # comment\n"
    "export E=exported-{c}\n"
    "M='multi\nline {c}'\n"
)


@pytest.mark.parametrize("key", ["S", "D", "P", "E", "M"])
def test_copy_writes_the_value_so_every_parser_reads_the_same(tmp_path, canary, key):
    src = write(tmp_path / ".env", QUOTING.format(c=canary))
    (tmp_path / "api").mkdir()
    result = op("copy", tmp_path, from_=".env", key=key, to="api")
    assert result["status"] == "ok", result
    dst = tmp_path / "api" / ".env"
    assert result["data"]["to"] == str(dst.resolve())
    assert read_env_file(dst).readings(key) == read_env_file(src).readings(key)
    assert read_env_file(src).keys() == ["S", "D", "P", "E", "M"]  # copy keeps the source
    if os.name == "posix":
        assert dst.stat().st_mode & 0o777 == 0o600
    assert_no_values(result, canary)


def test_copy_refuses_an_existing_key_unless_asked_to_overwrite(tmp_path, canary):
    write(tmp_path / "a.env", f"K=new-{canary}\n")
    dst = write(tmp_path / "b.env", "# keep me\nK=old\nX=1\nK=older # c\nY=2\n")
    result = op("copy", tmp_path, from_="a.env", key="K", to="b.env")
    assert code(result) == "key_exists"
    assert dst.read_text() == "# keep me\nK=old\nX=1\nK=older # c\nY=2\n"
    result = op("copy", tmp_path, from_="a.env", key="K", to="b.env", overwrite=True)
    assert result["status"] == "ok" and result["data"]["overwrote"] is True
    assert dst.read_text() == f"# keep me\nX=1\nK=new-{canary}\nY=2\n"


def test_move_removes_every_assignment_and_keeps_every_other_byte(tmp_path, canary):
    src = write(tmp_path / ".env", f"# top\nA=1\nB='x\ny'\nB=b-{canary} # c\nC=3")
    (tmp_path / "api").mkdir()
    result = op("move", tmp_path, from_=".env", key="B", to="api")
    assert result["status"] == "ok", result
    assert src.read_text() == "# top\nA=1\nC=3"
    assert read_env_file(tmp_path / "api" / ".env").value("B") == f"b-{canary}"
    assert_no_values(result, canary)


def test_move_keeps_the_source_when_the_copy_does_not_verify(tmp_path, canary, monkeypatch):
    src = write(tmp_path / ".env", f"A=a-{canary}\n")
    (tmp_path / "api").mkdir()
    real = envfiles._write_atomic

    def tampering(path, data, mode=None):
        if path.parent.name == "api":
            data = data.replace(canary.encode(), b"tampered")
        real(path, data, mode)

    monkeypatch.setattr(envfiles, "_write_atomic", tampering)
    result = op("move", tmp_path, from_=".env", key="A", to="api")
    assert code(result) == "verify_failed"
    assert result["data"]["source_kept"] is True
    assert src.read_text() == f"A=a-{canary}\n"


def test_moving_a_key_onto_its_own_file_is_refused_even_with_overwrite(tmp_path):
    src = write(tmp_path / ".env", "A=1\n")
    result = op("move", tmp_path, from_=".env", key="A", to=".", overwrite=True)
    assert code(result) == "same_file"
    assert src.read_text() == "A=1\n"


def test_a_missing_key_or_directory_writes_nothing(tmp_path):
    write(tmp_path / ".env", "A=1\n")
    assert code(op("move", tmp_path, from_=".env", key="NOPE", to="x.env")) == "no_such_key"
    assert (
        code(op("copy", tmp_path, from_=".env", key="A", to="no/dir/.env")) == "no_such_directory"
    )
    assert not (tmp_path / "x.env").exists()


def test_an_unreadable_value_is_not_copied(tmp_path):
    write(tmp_path / ".env", "A=$HOME\n")
    assert code(op("copy", tmp_path, from_=".env", key="A", to="b.env")) == "value_unreadable"


@pytest.mark.skipif(os.name != "posix", reason="symlinks")
def test_a_symlinked_file_is_edited_where_it_lives(tmp_path, canary):
    real = write(tmp_path / "repo" / ".env", f"A=a-{canary}\nB=2\n")
    web = tmp_path / "repo" / "apps" / "web"
    web.mkdir(parents=True)
    (web / ".env").symlink_to("../../.env")
    (tmp_path / "repo" / "api").mkdir()
    result = op("move", web, from_=".env", key="A", to="../../api")
    assert result["status"] == "ok", result
    assert (web / ".env").is_symlink()
    assert real.read_text() == "B=2\n"
    assert result["data"]["from"] == str(real.resolve())


def test_crlf_and_a_bom_survive_a_write_and_a_mix_is_not_written(tmp_path, canary):
    write(tmp_path / "a.env", f"K=k-{canary}\n")
    crlf = write(tmp_path / "b.env", b"\xef\xbb\xbfX=1\r\nY=2\r\n")
    assert op("copy", tmp_path, from_="a.env", key="K", to="b.env")["status"] == "ok"
    assert crlf.read_bytes() == b"\xef\xbb\xbfX=1\r\nY=2\r\nK=k-" + canary.encode() + b"\r\n"
    mixed = write(tmp_path / "c.env", b"X=1\r\nY=2\n")
    assert code(op("copy", tmp_path, from_="a.env", key="K", to="c.env")) == "mixed_line_endings"
    assert mixed.read_bytes() == b"X=1\r\nY=2\n"


# ----------------------------------------------------------------------------- set (P11)


@pytest.mark.parametrize(
    "value",
    ["plain-{c}", "it's-{c}", "multi\nline-{c}", "back\\slash-{c}", "$ingle-{c}"],
)
def test_set_writes_a_form_every_parser_reads_as_the_value(tmp_path, canary, value):
    value = value.format(c=canary)
    result = op("set", tmp_path, from_=".env", key="K", prompt_value=lambda *a: value)
    assert result["status"] == "ok", result
    readings = read_env_file(tmp_path / ".env").readings("K")
    assert (readings["mi"], readings["node"], readings["go"]) == (value, value, value)
    assert_no_values(result, canary)


@pytest.mark.parametrize("value", ["trailing\\", "two\\\\b", "${X}", "pa'ss\"word", "a'b$c"])
def test_set_refuses_a_value_no_form_reads_the_same_everywhere(tmp_path, value):
    result = op("set", tmp_path, from_=".env", key="K", prompt_value=lambda *a: value)
    assert code(result) == "no_safe_form"
    assert not (tmp_path / ".env").exists()
    assert value not in json.dumps(result)


@pytest.mark.parametrize("value", ["trailing\\", "two\\\\b", "${X}", "pa'ss\"word", "a'b$c"])
def test_no_form_is_offered_for_a_value_parsers_read_differently(value):
    assert envfiles._safe_form("K", value) is None


def test_text_that_would_not_read_back_is_never_written(tmp_path):
    # the last check before a write, behind _safe_form: the text must read back as the value
    with pytest.raises(envfiles.OpError) as e:
        envfiles._check_written("K='trailing\\'\n", tmp_path / ".env", "K", None, "trailing\\")
    assert e.value.code == "no_safe_form"
    with pytest.raises(envfiles.OpError):
        envfiles._check_written('K="a\\\\b"\n', tmp_path / ".env", "K", None, "a\\b")


def test_set_asks_for_nothing_until_the_write_can_happen(tmp_path):
    write(tmp_path / ".env", "K=old\n")
    asked = []
    result = op("set", tmp_path, from_=".env", key="K", prompt_value=lambda *a: asked.append(1))
    assert code(result) == "key_exists" and not asked


@pytest.mark.parametrize("name", ["set", "copy", "move"])
def test_a_key_ending_in_a_newline_is_refused_before_anything_is_asked(tmp_path, name):
    src, dst = write(tmp_path / ".env", "K=1\n"), write(tmp_path / "b.env", "")
    asked = []
    to = {} if name == "set" else {"to": "b.env"}
    result = op(name, tmp_path, from_=".env", key="K\n", overwrite=True, **to,
                prompt_value=lambda *a: asked.append("value") or "long-value",
                confirm_write=lambda *a: asked.append("confirm") or True)  # fmt: skip
    assert code(result) == "bad_key"
    assert asked == []
    assert (src.read_text(), dst.read_text()) == ("K=1\n", "")


def test_set_without_a_way_to_ask_needs_the_user(tmp_path):
    result = op("set", tmp_path, from_=".env", key="K", prompt_value=lambda *a: None)
    assert result["status"] == "needs_user"
    assert not (tmp_path / ".env").exists()


# ----------------------------------------------------------------------------- git guard (P13)

GIT = shutil.which("git")
needs_git = pytest.mark.skipif(GIT is None, reason="git is not installed")


def git(cwd, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t",
               GIT_COMMITTER_EMAIL="t@t")  # fmt: skip
    subprocess.run([GIT, "-C", str(cwd), *args], check=True, capture_output=True, env=env)


def repo(path, ignore=""):
    path.mkdir(parents=True, exist_ok=True)
    git(path, "init", "-q")
    if ignore:
        write(path / ".gitignore", ignore)
        git(path, "add", ".gitignore")
    git(path, "commit", "-q", "--allow-empty", "-m", "init")
    return path


@needs_git
def test_a_destination_git_would_commit_is_refused(tmp_path, canary):
    write(tmp_path / "src.env", f"K=k-{canary}\n")
    r = repo(tmp_path / "r")
    assert code(op("copy", tmp_path, from_="src.env", key="K", to="r/.env")) == "would_commit"
    assert not (r / ".env").exists()
    write(r / ".env", "X=1\n")
    git(r, "add", "-f", ".env")
    git(r, "commit", "-q", "-m", "tracked")
    write(r / ".gitignore", ".env\n")
    assert code(op("copy", tmp_path, from_="src.env", key="K", to="r/.env")) == "would_commit"


@needs_git
def test_a_tracked_name_in_another_case_is_refused(tmp_path, canary):
    # B0 (docs/sdlc/release-blockers/spec.md R1): on a case-insensitive disk (macOS,
    # Windows) .env.EXAMPLE opens the tracked .env.example, which git's case-sensitive
    # ls-files missed while check-ignore said "ignored", so the next commit held the key.
    # Refused on every OS: on a case-sensitive one it would be a twin of a tracked name.
    write(tmp_path / "src.env", f"K=k-{canary}\n")
    r = repo(tmp_path / "r", ignore=".env*\n")
    write(r / ".env.example", "X=1\n")
    git(r, "add", "-f", ".env.example")
    git(r, "commit", "-q", "-m", "tracked example")
    asked = []
    copied = op("copy", tmp_path, from_="src.env", key="K", to="r/.env.EXAMPLE")
    set_ = op("set", r, from_=".env.EXAMPLE", key="NEW",
              prompt_value=lambda *a: asked.append(a) or f"new-{canary}")  # fmt: skip
    assert (code(copied), code(set_)) == ("would_commit", "would_commit")
    assert (r / ".env.example").read_bytes() == b"X=1\n" and not asked
    assert ".env.EXAMPLE" not in os.listdir(r)


@needs_git
def test_an_ignored_destination_or_no_repo_is_written(tmp_path, canary):
    write(tmp_path / "src.env", f"K=k-{canary}\n")
    repo(tmp_path / "r", ignore=".env\n")
    assert op("copy", tmp_path, from_="src.env", key="K", to="r/.env")["status"] == "ok"
    (tmp_path / "plain").mkdir()
    assert op("copy", tmp_path, from_="src.env", key="K", to="plain/.env")["status"] == "ok"


@needs_git
def test_a_linked_worktree_is_guarded_too(tmp_path, canary):
    write(tmp_path / "src.env", f"K=k-{canary}\n")
    main = repo(tmp_path / "main")
    git(main, "worktree", "add", "-q", str(tmp_path / "wt"))
    assert (tmp_path / "wt" / ".git").is_file()
    assert code(op("copy", tmp_path, from_="src.env", key="K", to="wt/.env")) == "would_commit"


@needs_git
def test_an_inherited_git_dir_does_not_answer_for_the_destination(tmp_path, canary, monkeypatch):
    write(tmp_path / "src.env", f"K=k-{canary}\n")
    repo(tmp_path / "r")
    other = repo(tmp_path / "other")
    # GIT_DIR changes where git reads its own files: an ignore rule in the other repo's
    # info/exclude would make r/.env look ignored, if mi let GIT_DIR through
    write(other / ".git" / "info" / "exclude", ".env\n")
    monkeypatch.setenv("GIT_DIR", str(other / ".git"))
    assert code(op("copy", tmp_path, from_="src.env", key="K", to="r/.env")) == "would_commit"


@needs_git
def test_a_repo_git_cannot_read_is_not_written(tmp_path, canary):
    write(tmp_path / "src.env", f"K=k-{canary}\n")
    broken = tmp_path / "broken"
    write(broken / ".git", "gitdir: /nonexistent/mi-test/worktrees/x\n")
    assert (
        code(op("copy", tmp_path, from_="src.env", key="K", to="broken/.env")) == "git_unavailable"
    )
    assert not (broken / ".env").exists()


def test_no_git_beside_a_dot_git_is_not_written(tmp_path, canary, monkeypatch):
    write(tmp_path / "src.env", f"K=k-{canary}\n")
    (tmp_path / "r" / ".git").mkdir(parents=True)
    monkeypatch.setattr(envfiles, "_git_binary", lambda: None)
    assert code(op("copy", tmp_path, from_="src.env", key="K", to="r/.env")) == "git_unavailable"


# ----------------------------------------------------------------------------- lock, confirm (P14, P15)


def test_two_parallel_copies_into_one_file_both_land(tmp_path, monkeypatch):
    write(tmp_path / "a.env", "A=aaaa\nB=bbbb\n")
    dst = write(tmp_path / "b.env", "X=1\n")
    real, gate = envfiles.read_env_file, threading.Barrier(2, timeout=0.5)

    def waiting(path):
        env = real(path)
        if path.name == "b.env":
            try:
                gate.wait()  # without the lock, both threads read b.env before either writes
            except threading.BrokenBarrierError:
                pass  # with the lock, the other thread can't arrive: go on
        return env

    monkeypatch.setattr(envfiles, "read_env_file", waiting)
    results = []
    threads = [
        threading.Thread(target=lambda k=k: results.append(
            op("copy", tmp_path, from_="a.env", key=k, to="b.env")))
        for k in ("A", "B")
    ]  # fmt: skip
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert [r["status"] for r in results] == ["ok", "ok"]
    assert read_env_file(dst).keys() == ["X", "A", "B"] or read_env_file(dst).keys() == [
        "X",
        "B",
        "A",
    ]


def test_confirm_all_asks_before_a_write_and_a_no_writes_nothing(tmp_path):
    write(tmp_path / "a.env", "A=aaaa\n")
    cfg = parse({"security": {"confirm_all": True}})
    asked = []

    def deny(secret, tool, destination):
        asked.append((secret, tool, destination))
        return False

    result = op("copy", tmp_path, config=cfg, from_="a.env", key="A", to="b.env", os_confirm=deny)
    assert code(result) == "confirmation_denied"
    assert asked and asked[0][0] == "A"
    assert not (tmp_path / "b.env").exists()


def test_a_dotenv_secret_with_confirm_asks_when_its_key_is_touched(tmp_path):
    src = write(tmp_path / "a.env", "A=aaaa\nB=bbbb\n")
    cfg = parse({"secrets": {"a": {"ref": f"dotenv://{src.as_posix()}#A", "confirm": True}}})
    asked = []

    def allow(*args):
        asked.append(args)
        return True

    assert (
        op("copy", tmp_path, config=cfg, from_="a.env", key="B", to="b.env", os_confirm=allow)[
            "status"
        ]
        == "ok"
    )
    assert not asked
    assert (
        op("copy", tmp_path, config=cfg, from_="a.env", key="A", to="b.env", os_confirm=allow)[
            "status"
        ]
        == "ok"
    )
    assert asked


def test_the_write_callback_can_refuse_or_need_the_user(tmp_path):
    write(tmp_path / "a.env", "A=aaaa\n")
    seen = []

    def no(plan):
        seen.append(plan)
        return False

    assert (
        code(op("copy", tmp_path, from_="a.env", key="A", to="b.env", confirm_write=no)) == "denied"
    )
    assert seen[0]["op"] == "copy" and seen[0]["key"] == "A" and seen[0]["to"].endswith("b.env")
    result = op("copy", tmp_path, from_="a.env", key="A", to="b.env", confirm_write=lambda p: None)
    assert result["status"] == "needs_user"
    assert not (tmp_path / "b.env").exists()


def test_a_written_value_is_handed_to_on_value_and_nowhere_else(tmp_path, canary):
    write(tmp_path / "a.env", f"A=a-{canary}\n")
    got = []
    result = op("move", tmp_path, from_="a.env", key="A", to="b.env",
                on_value=lambda key, value: got.append((key, value)))  # fmt: skip
    assert got == [("A", f"a-{canary}")]
    assert_no_values(result, canary)


def test_an_internal_error_becomes_a_code_with_no_message(tmp_path, monkeypatch, canary):
    write(tmp_path / "a.env", "A=1\n")

    def boom(path):
        raise RuntimeError(f"boom {canary}")

    monkeypatch.setattr(envfiles, "read_env_file", boom)
    result = op("keys", tmp_path, from_="a.env")
    assert (result["status"], code(result)) == ("error", "internal")
    assert_no_values(result, canary)


# ----------------------------------------------------------------------------- review fixes


@pytest.mark.skipif(not hasattr(os, "link"), reason="hard links")
def test_two_names_for_one_file_are_the_same_file(tmp_path):
    # a hard link (or another case on a case-insensitive disk) is one file under two paths
    src = write(tmp_path / ".env", "K=1\nX=2\n")
    os.link(src, tmp_path / "other.env")
    result = op("move", tmp_path, from_=".env", key="K", to="other.env", overwrite=True)
    assert code(result) == "same_file"
    assert src.read_text() == "K=1\nX=2\n"


def test_a_relative_cwd_is_refused(tmp_path):
    write(tmp_path / ".env", "K=1\n")
    assert code(run_op("keys", {"from": ".env"}, cwd="relative/dir")) == "cwd_not_absolute"


def test_a_move_whose_source_cannot_be_rewritten_says_the_copy_landed(tmp_path, monkeypatch):
    src = write(tmp_path / ".env", "K=kkkk\n")
    (tmp_path / "api").mkdir()
    real = envfiles._write_atomic

    def failing(path, data, mode=None):
        if path == src.resolve():
            raise PermissionError("read-only")
        real(path, data, mode)

    monkeypatch.setattr(envfiles, "_write_atomic", failing)
    result = op("move", tmp_path, from_=".env", key="K", to="api")
    assert code(result) == "source_not_removed" and result["data"]["copied"] is True
    assert read_env_file(tmp_path / "api" / ".env").value("K") == "kkkk"
    assert "read-only" not in json.dumps(result)


def test_a_file_edited_while_mi_waited_is_not_overwritten(tmp_path):
    write(tmp_path / ".env", "K=kkkk\n")
    dst = write(tmp_path / "b.env", "X=1\n")

    def edit_then_yes(plan):
        dst.write_text("X=1\nADDED_MEANWHILE=1\n")  # the user saves the file while asked
        return True

    result = op("copy", tmp_path, from_=".env", key="K", to="b.env", confirm_write=edit_then_yes)
    assert code(result) == "changed_meanwhile"
    assert dst.read_text() == "X=1\nADDED_MEANWHILE=1\n"


def test_a_cancelled_value_dialog_writes_nothing_and_says_so(tmp_path):
    from mi_bot.confirm import PromptCancelled

    def cancel(key, file):
        raise PromptCancelled()

    result = op("set", tmp_path, from_=".env", key="K", prompt_value=cancel)
    assert code(result) == "cancelled" and not (tmp_path / ".env").exists()


def test_a_value_pasted_without_a_name_refuses_the_file(tmp_path):
    # base64 padding makes a bare value read as NAME= ; `keys` would return the value
    token = "Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MGFiY2RlZmdo"
    path = write(tmp_path / ".env", f"A=1\n{token}=\n")
    with pytest.raises(EnvFileError) as e:
        read_env_file(path)
    assert "line 2" in str(e.value) and token not in str(e.value)
    assert token not in json.dumps(op("keys", tmp_path, from_=".env"))
    ok = write(tmp_path / "b.env", "AWS_S3_BUCKET_2024_PROD_REGION_9=x\nnext_public_url=y\n")
    assert read_env_file(ok).keys() == ["AWS_S3_BUCKET_2024_PROD_REGION_9", "next_public_url"]


def test_a_missing_source_is_unreadable_not_internal(tmp_path):
    write(tmp_path / "b.env", "X=1\n")
    result = op("copy", tmp_path, from_="missing.env", key="K", to="b.env")
    assert code(result) == "env_file_unreadable"


def test_set_does_not_overwrite_a_file_edited_while_the_value_was_typed(tmp_path):
    dst = write(tmp_path / ".env", "X=1\n")

    def typed_while_edited(key, file):
        dst.write_text("X=1\nADDED=1\n")
        return "vvvv"

    result = op("set", tmp_path, from_=".env", key="K", prompt_value=typed_while_edited)
    assert code(result) == "changed_meanwhile" and dst.read_text() == "X=1\nADDED=1\n"


def test_a_move_does_not_rewrite_a_source_edited_while_mi_waited(tmp_path):
    src = write(tmp_path / ".env", "K=kkkk\nX=1\n")

    def edit_source_then_yes(plan):
        src.write_text("K=kkkk\nX=1\nADDED=1\n")
        return True

    result = op("move", tmp_path, from_=".env", key="K", to="b.env",
                confirm_write=edit_source_then_yes)  # fmt: skip
    assert code(result) == "changed_meanwhile"
    assert src.read_text() == "K=kkkk\nX=1\nADDED=1\n" and not (tmp_path / "b.env").exists()


# The names of real env files, from the projects mi is used on and their frameworks' docs:
# none may read as a pasted value.
COMMON_NAMES = [
    "STRIPE_SECRET_KEY", "NEXT_PUBLIC_SUPABASE_ANON_KEY", "DATABASE_URL", "AWS_SECRET_ACCESS_KEY",
    "SUPABASE_SERVICE_ROLE_KEY", "VITE_APP_NAME", "R2_ACCESS_KEY_ID", "PORT", "K8SCLUSTERID2",
    "GOOGLE_APPLICATION_CREDENTIALS", "OPENAI_API_KEY", "SENTRY_DSN", "NEXTAUTH_SECRET",
    "TWILIO_AUTH_TOKEN", "AWS_S3_BUCKET_2024_PROD_REGION_9", "next_public_url", "APP_KEY",
    "MAIL_FROM_ADDRESS", "PUSHER_APP_CLUSTER", "LOG_LEVEL", "NODE_ENV", "HTTP2_ENABLED",
    # long, one word, no digit: what a letters-only rule must still read as a name
    "DATABASEPASSWORD", "GOOGLECLIENTSECRET", "CLOUDFLAREACCOUNTID", "POSTGRESPASSWORD",
    "ELASTICSEARCHURL", "SUPABASESERVICEROLEKEY", "nextpublicsupabaseurl",
]  # fmt: skip


@pytest.mark.parametrize(
    "line",
    [
        "JBSWY3DPEHPK3PXPJBSWY3DPEH======",  # a base32 2FA seed with its padding (all caps)
        "ade531ab2de6e4deaa5c234f8d99e2be=",  # a hex key (one case), starting with a letter
        "kQzPmWnRtYxVbLcDfGhJsA==",  # base64 with no digit (about 1% of 128-bit keys)
        "MFRGGZDFMZTWQYLCMNSGKZTHNA======",  # base32 with no digit
    ],
)
def test_a_one_case_value_pasted_without_a_name_refuses_the_file(tmp_path, line):
    # part 2 puts every key name in the model's prompt and in list_secrets (K1)
    path = write(tmp_path / ".env", f"A=1\n{line}\n")
    with pytest.raises(EnvFileError) as e:
        read_env_file(path)
    assert "line 2" in str(e.value) and line.rstrip("=") not in str(e.value)


def test_common_env_names_are_names(tmp_path):
    path = write(tmp_path / ".env", "".join(f"{n}=x\n" for n in COMMON_NAMES))
    assert read_env_file(path).keys() == COMMON_NAMES


# ---------------------------------------------- part 2: [envfiles] entries (Q14, Q15)


def entry_config(path, **fields):
    return parse({"envfiles": {"app": {"path": str(path), **fields}}})


def test_an_entrys_file_is_an_env_file_whatever_its_name(tmp_path):
    path = write(tmp_path / "secrets.txt", "A=1\n")
    assert code(run_op("keys", {"from": str(path)})) == "not_an_env_file"
    result = run_op("keys", {"from": str(path)}, config=entry_config(path))
    assert result["status"] == "ok" and result["data"]["keys"] == ["A"]


@pytest.mark.parametrize("how", ["direct", "symlink"])
@pytest.mark.parametrize("operation", ["keys", "compare", "move"])
def test_a_confirmed_entry_asks_before_any_operation_naming_the_entry(tmp_path, how, operation):
    real = write(tmp_path / "real" / ".env", "K=value-1234\n")
    other = write(tmp_path / ".env.other", "J=1\n")
    given = real
    if how == "symlink":  # reached by a path that resolves to the entry's file
        given = tmp_path / "linked.env"
        given.symlink_to(real)
    asked: list[tuple] = []

    def deny(*a):
        asked.append(a)
        return False

    args = {"keys": {"from": str(given)}, "compare": {"from": str(given), "to": str(other)},
            "move": {"from": str(given), "to": str(other), "key": "K"}}[operation]  # fmt: skip
    result = run_op(operation, args, config=entry_config(real, confirm=True), os_confirm=deny)
    assert code(result) == "confirmation_denied"
    assert [a[0] for a in asked] == ["app"]
    assert real.read_text() == "K=value-1234\n" and other.read_text() == "J=1\n"


def _case_insensitive(directory) -> bool:
    probe = directory / "CaseProbe"
    probe.write_text("")
    try:
        return (directory / "caseprobe").exists()
    finally:
        probe.unlink()


def test_an_entry_reached_by_another_case_is_the_entry(tmp_path):
    # APFS and NTFS ignore case by default, and realpath keeps the case it was given
    if not _case_insensitive(tmp_path):
        pytest.skip("this volume is case-sensitive")
    repos = tmp_path / "repos"
    real = write(repos / "app" / ".env", "K=value-1234\n")
    other = write(repos / "billing" / ".env", "STRIPE_KEY=sk-value-1234\n")
    shouted = tmp_path / "Repos"  # the same directory, as a user may type it
    asked: list[tuple] = []
    cfg = parse(
        {
            "secrets": {"stripe": {"ref": f"dotenv://{other}#STRIPE_KEY",
                                   "allow_urls": ["https://api.stripe.com/"]}},
            "envfiles": {"app": {"path": str(real), "confirm": True}},
        }
    )  # fmt: skip
    result = run_op("keys", {"from": str(shouted / "app" / ".env")}, config=cfg,
                    os_confirm=lambda *a: asked.append(a) or False)  # fmt: skip
    assert code(result) == "confirmation_denied" and [a[0] for a in asked] == ["app"]
    result = run_op("copy", {"from": str(shouted / "billing" / ".env"), "key": "STRIPE_KEY",
                             "to": str(real)}, config=cfg, os_confirm=lambda *a: True)  # fmt: skip
    assert code(result) == "widens_secret"
    from mi_bot.config import ConfigError

    with pytest.raises(ConfigError, match="already"):
        parse({"secrets": {"stripe": {"ref": f"dotenv://{shouted}/app/.env#K"}},
               "envfiles": {"app": {"path": str(real)}}})  # fmt: skip


def test_an_entry_without_confirm_asks_nothing_on_a_read(tmp_path):
    real = write(tmp_path / ".env", "K=1\n")
    asked = []
    result = run_op("keys", {"from": str(real)}, config=entry_config(real),
                    os_confirm=lambda *a: asked.append(a) or True)  # fmt: skip
    assert result["status"] == "ok" and asked == []


@pytest.mark.parametrize("operation", ["copy", "move", "set"])
def test_a_denied_entry_reads_nothing_before_a_write(tmp_path, monkeypatch, operation):
    real = write(tmp_path / ".env", "K=value-1234\n")
    other = write(tmp_path / ".env.other", "J=1\n")
    reads = []
    original = envfiles.read_env_file
    monkeypatch.setattr(envfiles, "read_env_file", lambda p: reads.append(p) or original(p))
    args = {"from": str(real), "to": str(other), "key": "K"} if operation != "set" else {
        "from": str(real), "key": "K", "overwrite": True}  # fmt: skip
    result = run_op(operation, args, config=entry_config(real, confirm=True),
                    os_confirm=lambda *a: False, prompt_value=lambda k, f: "v-5678")  # fmt: skip
    assert code(result) == "confirmation_denied"
    assert reads == []


def test_a_dotenv_secrets_key_cannot_be_copied_into_an_entrys_file(tmp_path):
    # app's URLs would then reach it as app.STRIPE_KEY, past [secrets.stripe]'s own
    src = write(tmp_path / "x" / ".env", "STRIPE_KEY=sk-value-1234\nOTHER=o-1234\n")
    dst = write(tmp_path / "y" / ".env", "A=1\n")
    plain = write(tmp_path / "z" / ".env", "B=1\n")
    cfg = parse(
        {
            "secrets": {"stripe": {"ref": f"dotenv://{src}#STRIPE_KEY",
                                   "allow_urls": ["https://api.stripe.com/"]}},
            "envfiles": {"app": {"path": str(dst), "allow_urls": ["https://api.supabase.com/"]}},
        }
    )  # fmt: skip
    for operation in ("copy", "move"):
        result = run_op(operation, {"from": str(src), "to": str(dst), "key": "STRIPE_KEY"},
                        config=cfg)  # fmt: skip
        assert code(result) == "widens_secret", result
        assert "stripe" in result["summary"] and "app" in result["summary"]
    assert dst.read_text() == "A=1\n" and "STRIPE_KEY" in src.read_text()
    assert run_op("copy", {"from": str(src), "to": str(dst), "key": "OTHER"}, config=cfg)[
        "status"] == "ok"  # fmt: skip
    assert run_op("copy", {"from": str(src), "to": str(plain), "key": "STRIPE_KEY"}, config=cfg)[
        "status"] == "ok"  # fmt: skip


@pytest.mark.parametrize("operation", ["keys", "copy", "set"])
def test_an_operation_on_a_file_two_entries_share_since_load_is_refused(tmp_path, operation):
    # a link made after the config loaded: the first match has no confirm, the second does
    mono = tmp_path / "mono"
    root = write(mono / ".env", "ROOT_KEY=value-1234\n")
    other = write(tmp_path / ".env.other", "J=1\n")
    api = mono / "packages" / "api" / ".env"
    api.parent.mkdir(parents=True)
    cfg = parse(
        {"envfiles": {"app": {"path": str(api)}, "root": {"path": str(root), "confirm": True}}}
    )
    api.symlink_to("../../.env")
    asked = []
    args = {"keys": {"from": str(root)},
            "copy": {"from": str(other), "to": str(root), "key": "J"},
            "set": {"from": str(root), "key": "NEW"}}[operation]  # fmt: skip
    result = run_op(operation, args, config=cfg, os_confirm=lambda *a: asked.append(a) or True,
                    prompt_value=lambda k, f: "v-5678")  # fmt: skip
    assert code(result) == "env_file_overlap" and asked == []
    assert root.read_text() == "ROOT_KEY=value-1234\n"


# ---------------------------------------------- an entry's name names its file (spec.md D2)


def named_entry(tmp_path, **fields):
    real = write(tmp_path / "app" / ".env.production", "STRIPE_KEY=sk-value-1234\nB=2\n")
    return real, parse({"envfiles": {"myapp": {"path": str(real), **fields}}})


def test_an_entry_name_names_its_file_in_every_operation(tmp_path):
    real, cfg = named_entry(tmp_path)
    (tmp_path / "api").mkdir()
    cwd = str(tmp_path / "work")
    os.makedirs(cwd)
    listed = run_op("keys", {"from": "myapp"}, cwd=cwd, config=cfg)
    assert listed["status"] == "ok" and listed["data"]["keys"] == ["STRIPE_KEY", "B"]
    assert listed["data"]["file"] == str(real.resolve())
    # a folder destination takes the entry file's own name, not the entry's
    copied = run_op("copy", {"from": "myapp", "to": str(tmp_path / "api"), "key": "B"},
                    cwd=cwd, config=cfg)  # fmt: skip
    assert copied["status"] == "ok", copied
    assert copied["data"]["to"] == str((tmp_path / "api" / ".env.production").resolve())
    other = write(tmp_path / "x" / ".env", "C=3\n")
    moved = run_op("move", {"from": str(other), "to": "myapp", "key": "C"}, config=cfg)
    assert moved["status"] == "ok" and "C=3" in real.read_text()
    compared = run_op("compare", {"from": "myapp", "to": str(other)}, config=cfg)
    assert compared["status"] == "ok"


def test_an_entry_name_with_no_cwd_needs_none(tmp_path):
    _real, cfg = named_entry(tmp_path)
    assert run_op("keys", {"from": "myapp"}, config=cfg)["status"] == "ok"


@pytest.mark.parametrize("given", ["./myapp", "myapp/", "~myapp", "my.app", "Myapp"])
def test_only_the_bare_name_names_an_entry(tmp_path, given):
    _real, cfg = named_entry(tmp_path)
    result = run_op("keys", {"from": given}, cwd=str(tmp_path), config=cfg)
    assert result["status"] != "ok"  # a path (or no such file), never the entry


def test_a_name_that_is_also_a_path_here_is_ambiguous(tmp_path):
    _real, cfg = named_entry(tmp_path)
    write(tmp_path / "myapp", "A=1\n")  # a file of the entry's name in the cwd
    result = run_op("keys", {"from": "myapp"}, cwd=str(tmp_path), config=cfg)
    assert code(result) == "ambiguous_file" and result["status"] == "needs_user"
    assert str(tmp_path / "myapp") in result["summary"]  # both readings are named


def test_an_entry_by_name_keeps_its_dialog_and_guards(tmp_path):
    real, cfg = named_entry(tmp_path, confirm=True)
    asked = []
    result = run_op("keys", {"from": "myapp"}, config=cfg,
                    os_confirm=lambda *a: asked.append(a) or False)  # fmt: skip
    assert code(result) == "confirmation_denied" and [a[0] for a in asked] == ["myapp"]
    secret_file = write(tmp_path / "s" / ".env", "STRIPE_KEY=sk-other-5678\n")
    cfg = parse({
        "secrets": {"stripe": {"ref": f"dotenv://{secret_file}#STRIPE_KEY"}},
        "envfiles": {"myapp": {"path": str(real)}},
    })  # fmt: skip
    widened = run_op("copy", {"from": str(secret_file), "to": "myapp", "key": "STRIPE_KEY",
                              "overwrite": True}, config=cfg)  # fmt: skip
    assert code(widened) == "widens_secret"


@pytest.mark.parametrize("local", ["myapp", ".env.myapp", "myapp.env"])
def test_a_local_file_the_name_could_mean_is_ambiguous_too(tmp_path, local):
    # "to staging" beside a .env.staging may mean that file, not [envfiles.staging]
    _real, cfg = named_entry(tmp_path)
    cwd = tmp_path / "web"
    write(cwd / local, "A=1\n")
    result = run_op("keys", {"from": "myapp"}, cwd=str(cwd), config=cfg)
    assert code(result) == "ambiguous_file" and result["status"] == "needs_user"
    assert local in result["summary"] and str(_real) in result["summary"]


@pytest.mark.skipif(os.name != "posix", reason="symlinks")
def test_a_link_to_the_entrys_own_file_is_not_ambiguous(tmp_path):
    real, cfg = named_entry(tmp_path)
    cwd = tmp_path / "web"
    cwd.mkdir()
    (cwd / "myapp").symlink_to(real)
    assert run_op("keys", {"from": "myapp"}, cwd=str(cwd), config=cfg)["status"] == "ok"


def test_results_name_the_entry_beside_its_path(tmp_path):
    real, cfg = named_entry(tmp_path)
    other = write(tmp_path / "x" / ".env", "C=3\n")
    listed = run_op("keys", {"from": "myapp"}, config=cfg)
    assert listed["data"]["file"] == str(real.resolve()) and listed["data"]["file_entry"] == "myapp"
    copied = run_op("copy", {"from": str(other), "to": "myapp", "key": "C"}, config=cfg)
    assert copied["data"]["to_entry"] == "myapp" and "from_entry" not in copied["data"]
    # reached by path, it is still the entry (D2)
    by_path = run_op("keys", {"from": str(real)}, config=cfg)
    assert by_path["data"]["file_entry"] == "myapp"
