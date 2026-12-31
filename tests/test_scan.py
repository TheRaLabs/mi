"""`mi scan` (docs/sdlc/leaks/spec.md, part 1), through the command line, in a made-up home with
made-up keys (fakes/keys.py). It never looks at the home of whoever runs the tests."""

import gzip
import json
import os
import random
import socket
import subprocess
import sys
import tracemalloc
import zipfile
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from fakes import keys
from mi_bot import agentfiles, cli, keyshapes, scanning, scrub
from mi_bot.mcp import protocol
from mi_bot.paths import get_paths

ROOT = Path(__file__).resolve().parent.parent
POSIX = pytest.mark.skipif(os.name != "posix", reason="needs POSIX links and permissions")


@pytest.fixture
def rng():
    return random.Random(41)


@pytest.fixture
def home(tmp_path, monkeypatch):
    home, here = tmp_path / "home", tmp_path / "work"
    home.mkdir()
    here.mkdir()
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("APPDATA", str(home / "AppData" / "Roaming"))
    monkeypatch.setenv("LOCALAPPDATA", str(home / "AppData" / "Local"))
    for name in ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "COPILOT_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME"):  # fmt: skip
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(here)
    return home


@pytest.fixture
def scan(home, capsys):
    """Runs `mi scan`, and fails if a key that was put in a file is in what it says."""

    def run(*argv, code=None):
        got = cli.main(["scan", *map(str, argv)])
        out = capsys.readouterr()
        for key in run.keys:
            for text in {key, key.strip().splitlines()[-2 if "\n" in key else 0]}:
                # no part of it either: every eight letters of it that aren't its prefix
                text = text.removeprefix("https://hooks.slack" + ".com/services/")
                parts = {text[i : i + 8] for i in range(12, max(13, len(text) - 8))}
                assert not any(part in out.out + out.err for part in parts)
        if code is not None:
            assert got == code, out.out + out.err
        return out.out, out.err

    run.keys = []
    return run


def put(path: Path, text: str | bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode() if isinstance(text, str) else text)
    return path


def report(out: str) -> dict[str, dict[str, int]]:
    """file name -> {kind: times}, from --json."""
    said = json.loads(out)
    kinds = {key["key"]: key["kind"] for key in said["keys"]}
    return {
        Path(file["path"]).name: {kinds[k["key"]]: k["times"] for k in file["keys"]}
        for file in said["files"]
    }


# --------------------------------------------------------------------------- L3: what a key is

WRAPPED = {
    "as it is": lambda key: f"the key is\n{key}\nand works",
    "escaped once": lambda key: json.dumps({"text": f"it is\n{key}\nok"}),
    "escaped twice": lambda key: json.dumps({"c": json.dumps({"stdout": f"\t{key}\r\n"})}),
    "in quotes, escaped": lambda key: json.dumps({"cmd": f'export KEY="{key}"; run'}),
    "in color": lambda key: json.dumps(f"\x1b[32m{key}\x1b[0m"),
}


@pytest.mark.parametrize("wrapped", WRAPPED.values(), ids=WRAPPED)
def test_every_format_is_found_however_it_is_escaped(scan, tmp_path, rng, wrapped):
    want = {}
    for kind, made in keys.one_of_each(rng).items():
        for i, key in enumerate(made):
            name = f"{kind} {i}.jsonl"
            put(tmp_path / "logs" / name, wrapped(key))
            want[name] = {kind: 1}
            scan.keys.append(key)
    out, _ = scan(tmp_path / "logs", "--json", code=1)
    assert report(out) == want
    out, _ = scan(tmp_path / "logs", code=1)
    assert f"{len(want)} different keys in {len(want)} files:" in out


def test_every_format_has_a_made_up_key_here_and_a_kind():
    made = set(keys.one_of_each(random.Random(1)))
    by_name = {kind for kind in keyshapes.KINDS if "by its name" in kind or "header" in kind}
    assert made | {keyshapes.AWS} | by_name == set(keyshapes.KINDS)
    assert {shape.kind for shape in keyshapes._SHAPES} <= made


def test_a_token_whose_checksum_is_wrong_is_an_example(scan, tmp_path, rng):
    right = [keys.github(rng), keys.checksummed("npm_", keys.some(rng, 30))]
    wrong = [key[:-1] + ("a" if key[-1] != "a" else "b") for key in right]
    put(tmp_path / "a" / "wrong.jsonl", "\n".join(wrong))
    put(
        tmp_path / "a" / "mcp.json",
        json.dumps({"env": {"GITHUB_TOKEN": wrong[0], "NPM_TOKEN": wrong[1]}}),
    )
    out, _ = scan(tmp_path / "a", code=0)
    assert "No key found" in out
    put(tmp_path / "a" / "right.jsonl", "\n".join(right))
    scan.keys += right
    out, _ = scan(tmp_path / "a", "--json", code=1)
    assert report(out) == {"right.jsonl": {"GitHub token": 1, "npm token": 1}}


def test_the_checksum_is_the_one_others_check():
    # the samples in CredSweeper's test of the same check, so that it isn't only compared to itself
    for body in ("00000000000000000000000000000004WZ4EQ", "00000000000000000000000000000D0axXuh"):
        assert keyshapes._checksum(b"ghp_" + body.encode())
        assert not keyshapes._checksum(b"ghp_" + body[:-1].encode() + b"i")


def test_one_letter_more_or_less_is_another_thing(scan, tmp_path, rng):
    # those with an exact length: with a letter more it isn't that format, and may be anything
    exact = ("Google API key", "Hugging Face token", "Shopify token", "Groq API key", "Linear API key",
             "DigitalOcean token", "SendGrid API key", "Anthropic API key", "Replicate token")  # fmt: skip
    made = keys.one_of_each(rng)
    for kind in exact:
        for i, key in enumerate(made[kind]):
            put(tmp_path / "a" / f"{kind} {i} more.log", f"x {key}a y")
            put(tmp_path / "a" / f"{kind} {i} less.log", f"x {key[:-1]} y")
            put(tmp_path / "a" / f"{kind} {i} inside.log", f"x abc{key} y")
    scan(tmp_path / "a", code=0)


@pytest.mark.parametrize("rest", ["x" * 34, "your_token_here_your_token_here_ab", "abcdefghijklmnopqrstuvwxyz01234567",
                                  "EXAMPLE" + "aB3xK9mPq2" * 2 + "aB3xK9m", "a1a1" * 8 + "a1"])  # fmt: skip
def test_an_example_is_no_key(scan, tmp_path, rest):
    assert len(rest) == 34
    put(tmp_path / "guide.md", "hf_" + rest)
    put(tmp_path / "mcp.json", json.dumps({"env": {"HF_TOKEN": "hf_" + rest}}))
    scan(tmp_path / "guide.md", tmp_path / "mcp.json", code=0)


def test_ids_hashes_and_pictures_in_base64_are_no_keys(scan, tmp_path, rng):
    noise = [keys.some(rng, 40, keys.HEX) for _ in range(300)]
    noise += [keys.some(rng, 64, keys.HEX) for _ in range(300)]
    noise += [
        f"toolu_01{keys.some(rng, 22)} msg_{keys.some(rng, 24)} req_{keys.some(rng, 24)}"
        for _ in range(300)
    ]
    noise += [keys.some(rng, 4000, keys.LETTERS + "+/") + "==" for _ in range(100)]
    noise += [keys.some(rng, 80, keys.URL) for _ in range(500)]
    noise += [f"eyJ{keys.some(rng, 40)}.eyJ{keys.some(rng, 90)}.{keys.some(rng, 43, keys.URL)}"]
    noise += ["disk-usage risk-free task-runner sk-learn npm_config_registry hf_hub_download AKIA"]
    put(tmp_path / "t.jsonl", "\n".join(json.dumps({"x": line}) for line in noise))
    scan(tmp_path / "t.jsonl", code=0)


def test_an_aws_secret_counts_and_its_id_alone_does_not(scan, tmp_path, rng):
    ident, secret = (
        "AKIA" + keys.some(rng, 16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"),
        keys.aws_secret(rng),
    )
    scan.keys.append(secret)
    folder = tmp_path / "a"
    put(folder / "id.log", f"the user {ident} exists, commit {keys.some(rng, 40, keys.HEX)}")
    put(folder / "far.log", f"{ident} {'word ' * 200} {secret}")
    scan(folder, code=0)
    put(folder / "beside.jsonl", json.dumps({"x": f"{ident}\n{secret}\n"}))
    put(folder / "named.log", f"AWS_SECRET_ACCESS_KEY={secret}")
    put(folder / "both.log", f"aws_access_key_id = {ident}\naws_secret_access_key = {secret}\n")
    put(folder / "answer.jsonl", json.dumps({"x": json.dumps({"SecretAccessKey": secret})}))
    out, _ = scan(folder, "--json", code=1)
    names = ("beside.jsonl", "named.log", "both.log", "answer.jsonl")
    assert report(out) == {name: {keyshapes.AWS: 1} for name in names}
    assert len(json.loads(out)["keys"]) == 1  # one secret in all four
    guide = "AKIAIOSFODNN7" + "EXAMPLE wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "EXAMPLEKEY"
    put(tmp_path / "guide.log", guide)
    scan(tmp_path / "guide.log", code=0)


def test_a_private_key_is_one_key_however_it_was_read(scan, tmp_path, rng):
    pem = keys.pem(rng, "RSA")
    scan.keys.append(pem)
    numbered = "".join(f"{i:6}\t{line}\n" for i, line in enumerate(pem.splitlines(), 1))
    folder = tmp_path / "a"
    put(folder / "key.pem", pem)
    put(folder / "windows.pem", pem.replace("\n", "\r\n"))
    put(folder / "once.jsonl", json.dumps(pem))
    put(folder / "twice.jsonl", json.dumps(json.dumps({"private_key": pem})))
    put(folder / "numbered.jsonl", json.dumps(numbered))
    out, _ = scan(folder, "--json", code=1)
    assert [(k["kind"], k["files"], k["times"]) for k in json.loads(out)["keys"]] == [("private key", 5, 5)]  # fmt: skip
    put(
        tmp_path / "guide.md",
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg...\n-----END PRIVATE KEY-----",
    )
    put(tmp_path / "public.pem", pem.replace("PRIVATE", "PUBLIC"))
    scan(tmp_path / "guide.md", tmp_path / "public.pem", code=0)


DIFFS = {  # as `git show` prints it: each line with a sign before it
    "deleted": lambda pem: "".join(f"-{line}\n" for line in pem.splitlines()),
    "added": lambda pem: "".join(f"+{line}\n" for line in pem.splitlines()),
    "around a change": lambda pem: "".join(f" {line}\n" for line in pem.splitlines()),
    "deleted from yaml": lambda pem: "".join(f"-    {line}\n" for line in pem.splitlines()),
    "deleted in a merge": lambda pem: "".join(f"--{line}\n" for line in pem.splitlines()),
    "deleted, with numbers": lambda pem: "".join(f"{i:6}\t-{line}\n" for i, line in enumerate(pem.splitlines(), 1)),
}  # fmt: skip


@pytest.mark.parametrize("kind", ["", "RSA", "OPENSSH"])
def test_a_private_key_in_a_diff_is_the_same_key(scan, tmp_path, rng, kind):
    pem = keys.pem(rng, kind)
    if kind == "":  # one of its lines begins with a + of its own, as one in 64 does
        lines = pem.splitlines()
        pem = "\n".join([*lines[:3], "+" + lines[3][1:], *lines[4:]]) + "\n"
    scan.keys.append(pem)
    put(tmp_path / "a" / "clean.pem", pem)
    for name, diff in DIFFS.items():
        put(tmp_path / "a" / f"{name}.log", f"@@ -1,9 +0,0 @@\n{diff(pem)}end\n")
        put(tmp_path / "a" / f"{name}.jsonl", json.dumps(json.dumps({"stdout": diff(pem)})))
    out, _ = scan(tmp_path / "a", "--json", code=1)
    want = 1 + 2 * len(DIFFS)
    assert [(k["kind"], k["files"], k["times"]) for k in json.loads(out)["keys"]] == [("private key", want, want)]  # fmt: skip


def test_a_diff_that_replaces_a_private_key_has_both(scan, tmp_path, rng):
    old, new = (keys.pem(rng, "RSA") for _ in range(2))
    scan.keys += [old, new]
    first, *olds, last = old.splitlines()
    news = new.splitlines()[1:-1]
    diff = "\n".join([f" {first}", *(f"-{line}" for line in olds), *(f"+{line}" for line in news), f" {last}", ""])  # fmt: skip
    for name, text in {"old.pem": old, "new.pem": new, "diff.log": diff}.items():
        put(tmp_path / "a" / name, text)
    out, _ = scan(tmp_path / "a", "--json", code=1)
    assert sorted((k["files"], k["times"]) for k in json.loads(out)["keys"]) == [(2, 2), (2, 2)]


def test_a_private_key_with_its_password_header(scan, tmp_path, rng):
    first, rest = keys.pem(rng, "RSA").split("\n", 1)
    head = "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n\n"
    put(tmp_path / "id.jsonl", json.dumps({"x": f"{first}\n{head}{rest}"}))
    scan(tmp_path / "id.jsonl", code=1)


NAMED = {
    '{"env": {"GITHUB_TOKEN": "%s"}}': "token, by its name",
    '{"env": {"dbPassword": "%s"}}': "password, by its name",
    '{"env": {"OPENAI_KEY": "%s"}}': "API key, by its name",
    '{"env": {"CLIENT_SECRET": "%s"}}': "secret, by its name",
    '{"headers": {"Authorization": "Bearer %s"}}': "Authorization header",
    '{"headers": {"X-Api-Key": "%s"}}': "API key, by its name",
    '{"args": ["--header", "Authorization: Bearer %s"]}': "Authorization header",
    '{"args": ["--api-key", "%s"]}': "API key, by its name",
    '{"args": ["--token=%s"]}': "token, by its name",
    '{"allow": ["Bash(curl -H \\"Authorization: Bearer %s\\" x)"]}': "Authorization header",
}


@pytest.mark.parametrize(("text", "kind"), NAMED.items())
def test_a_name_says_what_a_value_is_in_a_config_file_only(scan, tmp_path, rng, text, kind):
    value = keys.some(rng, 24)  # of no known format
    scan.keys.append(value)
    put(tmp_path / "mcp.json", text % value)
    put(tmp_path / "talk.jsonl", text % value)
    out, _ = scan(tmp_path / "mcp.json", tmp_path / "talk.jsonl", "--json", code=1)
    assert report(out) == {"mcp.json": {kind: 1}}


@pytest.mark.parametrize(
    "value",
    ["${GITHUB_TOKEN}", "$GITHUB_TOKEN", "${input:github-key1}", "{env:GITHUB_TOKEN2}", "%GITHUB_TOKEN2%",
     "op://Personal/GitHub/token1", "keychain://mi/github2", "GITHUB_TOKEN_2", "/run/secrets/token1", "~/keys/github1",
     "your-key-here-123", "<your-token-123>", "EXAMPLE-token-1", "xxxxxxxxxxxx1", "********1a", "aaaaaaaaaaaaaaaa1",
     "required", "", "true", "1234567890", "example2.com:8080", "process.env.TOKEN"],
)  # fmt: skip
def test_a_reference_or_an_example_is_no_value(scan, tmp_path, value):
    put(tmp_path / "mcp.json", json.dumps({"env": {"GITHUB_TOKEN": value, "NEXT": "ab12cd34ef56"}}))
    put(tmp_path / "config.toml", f'http_headers = {{ "Authorization" = "Bearer {value}" }}\n')
    put(tmp_path / ".env", f"API_TOKEN={value}\nNEXT_PUBLIC_API_KEY=ab12cd34ef56\nX=ab12cd34ef56\n")
    scan(tmp_path / "mcp.json", tmp_path / "config.toml", tmp_path / ".env", code=0)


def test_a_known_format_goes_before_a_name(scan, tmp_path, rng):
    token = keys.github(rng)
    scan.keys.append(token)
    put(tmp_path / "mcp.json", json.dumps({"env": {"GITHUB_TOKEN": token}}))
    out, _ = scan(tmp_path / "mcp.json", "--json", code=1)
    assert report(out) == {"mcp.json": {"GitHub token": 1}}


# --------------------------------------------------------------------- L1: what it says of one


def test_the_same_key_has_the_same_number(scan, tmp_path, rng):
    one, two = keys.github(rng), keys.github(rng)
    scan.keys += [one, two]
    put(tmp_path / "a" / "1.jsonl", f"{two} {two}")
    put(tmp_path / "a" / "2.jsonl", json.dumps(json.dumps(f"\n{one}\n{two}")))
    out, _ = scan(tmp_path / "a", "--json", code=1)
    said = json.loads(out)
    assert [(k["key"], k["files"], k["times"]) for k in said["keys"]] == [(1, 2, 3), (2, 1, 1)]
    assert [f["keys"] for f in said["files"]] == [
        [{"key": 1, "times": 2}],
        [{"key": 1, "times": 1}, {"key": 2, "times": 1}],
    ]
    out, _ = scan(tmp_path / "a", code=1)
    assert (
        "key 1: GitHub token, in 2 files, 3 times. Replace it: https://github.com/settings/tokens"
        in out
    )
    assert f"(last changed {datetime.now():%Y-%m-%d})" in out


def test_a_key_in_a_files_name_is_not_shown(scan, tmp_path, rng):
    token, groq = keys.github(rng), "gsk_" + keys.some(rng, 52)
    scan.keys += [token, groq]
    put(tmp_path / "a" / f"{token}.log", token)
    put(tmp_path / "a" / f"{groq[:30]}7_old.log", token)  # the start of one
    if os.name == "posix":
        put(tmp_path / "a" / "x\x1b[31m\n.log", token)
    for form in ([], ["--json"]):
        out, _ = scan(tmp_path / "a", *form, code=1)
        assert out.count("[REDACTED]") == 2 and "\x1b" not in out


@pytest.mark.parametrize("form", [[], ["--json"]], ids=["text", "json"])
def test_a_key_known_by_its_name_is_not_shown_in_any_path(scan, tmp_path, form):
    """Its value looks like nothing known, so only the file that names it says that it is a key."""
    value = "kx.Tulip/9-Harbor"
    dashed = "kx-Tulip-9-Harbor"  # what Claude Code makes of a folder's path
    put(
        tmp_path / "a" / f"-Users-ann-{dashed}" / "settings.json",
        '{"apiKey": "kx.Tulip\\/9-Harbor"}',
    )
    put(tmp_path / "a" / "a-settings.json", '{"apiKey": "Vq7.mZ2p-Lw8x"}')
    put(tmp_path / "a" / dashed.lower() / "damaged.log.gz", b"\x1f\x8b\x08cut off")
    put(tmp_path / "a" / value / "settings.json", '{"token": "Vq7.mZ2p-Lw8x"}')
    out, _ = scan(tmp_path / "a", *form, code=1)
    assert "tulip" not in out.lower() and "harbor" not in out.lower()
    assert "-Users-ann-[REDACTED]" in out and "damaged.log.gz" in out and "a-settings.json" in out


def test_a_key_within_another_leaves_no_rest_of_it_in_a_path(scan, tmp_path, rng):
    token = keys.github(rng)
    scan.keys.append(token)
    put(tmp_path / "a" / f"{token}.toml", f'password = "{token[12:-8]}"')
    out, _ = scan(tmp_path / "a", code=1)
    assert "/[REDACTED].toml" in out.replace(os.sep, "/") and token[4:12] not in out


def test_the_list_shows_no_key_in_a_path(scan, tmp_path, rng, monkeypatch):
    token = keys.github(rng)
    scan.keys.append(token)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / token))
    for form in ([], ["--json"]):
        assert "[REDACTED]" in scan("--list", *form, code=0)[0]


def test_a_path_that_the_output_cant_take_is_said_all_the_same(home, tmp_path, rng):
    put(tmp_path / "a" / "日本.log", keys.github(rng))
    env = {**os.environ, "PYTHONIOENCODING": "ascii"}
    done = subprocess.run([sys.executable, "-m", "mi_bot", "scan", str(tmp_path / "a")], env=env,
                          capture_output=True, text=True, check=False)  # fmt: skip
    assert done.returncode == 1 and "??.log" in done.stdout, done.stderr


def test_it_changes_nothing_logs_nothing_and_sends_nothing(scan, tmp_path, rng, monkeypatch):
    monkeypatch.setattr(socket, "socket", None)
    put(tmp_path / "a" / "t.jsonl", keys.github(rng))
    before = {path: path.stat() for path in sorted(tmp_path.rglob("*"))}
    scan(tmp_path / "a", code=1)
    after = {path: path.stat() for path in sorted(tmp_path.rglob("*"))}
    assert {p: (s.st_mtime_ns, s.st_size) for p, s in before.items()} == {
        p: (s.st_mtime_ns, s.st_size) for p, s in after.items()
    }
    assert not get_paths().state_dir.exists()


def test_it_is_no_tool_of_an_agent():
    source = Path(protocol.__file__).read_text(encoding="utf-8")
    assert '"name": "call_api"' in source and "scan" not in source.replace("scanned", "")


# --------------------------------------------------------------------------------- L2: where


def test_it_looks_where_agents_keep_things(scan, home, rng):
    want = {}
    for place in agentfiles.places():
        path = str(place).replace("workspaceStorage/*", "workspaceStorage/5f1c").replace("*", "x")
        path = Path(
            path.replace("[cC]hat", "Chat").replace(os.sep + "x" + os.sep, os.sep + "p1" + os.sep)
        )
        if not path.suffix and path.name not in ("mcp.json",):
            path = path / "deep" / "er.jsonl"
        key = "hf_" + keys.some(rng, 34)
        if str(path) in want:
            continue
        put(path, key)
        want[str(path)] = key
        scan.keys.append(key)
    out, _ = scan("--json", code=1)
    assert {file["path"] for file in json.loads(out)["files"]} == {
        os.path.realpath(p) for p in want
    }
    out, _ = scan(code=1)
    assert ("~" + os.sep) in out and str(home) not in out


def test_an_agents_own_sign_in_is_left_alone(scan, home, rng):
    put(home / ".codex" / "auth.json", json.dumps({"OPENAI_API_KEY": keys.some(rng, 40)}))
    put(home / ".claude" / ".credentials.json", keys.one_of_each(rng)["Claude sign-in token"][0])
    put(home / ".zsh_history", keys.github(rng))
    scan(code=0)
    scan(home / ".zsh_history", code=1)


def test_a_moved_config_folder_is_followed(scan, home, rng, monkeypatch):
    for name in ("CLAUDE_CONFIG_DIR", "CODEX_HOME"):
        monkeypatch.setenv(name, str(home / name))
    put(home / "CLAUDE_CONFIG_DIR" / "projects" / "p" / "1.jsonl", keys.github(rng))
    put(home / "CLAUDE_CONFIG_DIR" / ".claude.json", keys.github(rng))
    put(home / "CODEX_HOME" / "sessions" / "2026" / "2.jsonl", keys.github(rng))
    out, _ = scan("--json", code=1)
    assert set(report(out)) == {"1.jsonl", ".claude.json", "2.jsonl"}


def test_list_says_where_and_reads_nothing(scan, home, rng, monkeypatch):
    put(home / ".codex" / "history.jsonl", keys.github(rng))
    monkeypatch.setattr(scanning, "scan", None)
    monkeypatch.setattr(scanning, "_open", None)
    out, _ = scan("--list", code=0)
    lines = {" ".join(line.split()) for line in out.splitlines()}
    assert f"Codex prompt history {Path('~/.codex/history.jsonl')}" in lines
    assert f"Codex transcripts {Path('~/.codex/sessions')} (not there)" in lines
    rows = json.loads(scan("--list", "--json", code=0)[0])
    assert {row["known_from"] for row in rows} == {"docs", "code", "seen"}
    scan("--list", home, code=2)


def test_the_guide_lists_every_place(monkeypatch):
    guide = (ROOT / "docs" / "find-leaked-keys.md").read_text(encoding="utf-8")
    monkeypatch.setattr(sys, "platform", "darwin")
    here = Path("/HERE")
    for place in agentfiles.places({}, here):
        shown = str(place).replace(str(Path.home()), "~").replace(os.sep, "/")
        shown = shown.replace("/HERE/", "").replace("[cC]hat", "Chat")
        row = next((r for r in guide.splitlines() if f"`{shown}`" in r), "")
        assert place.program in row and place.source in row, shown


# ---------------------------------------------------------------- L5: sizes, dates, links, errors


def test_a_key_across_two_pieces_is_found_once(scan, tmp_path, rng, monkeypatch):
    monkeypatch.setattr(scanning, "PIECE", 100_000)
    pem = keys.pem(rng, "RSA", 2400)
    ident, secret = (
        "AKIA" + keys.some(rng, 16, "ABCDEFGHJKLMNPQRSTUVWXYZ234567"),
        keys.aws_secret(rng),
    )
    token = keys.github(rng)
    scan.keys += [pem, secret, token]
    # where the first piece's own part ends, and where the piece itself does
    edges = (100_000 - keyshapes.AFTER, 100_000)
    for name, key in (("pem", pem), ("aws", f"{ident} and {secret}"), ("token", token)):
        step = max(1, len(key) // 9)
        for i, at in enumerate(at for edge in edges for at in range(edge - len(key) - 3, edge + 4, step)):  # fmt: skip
            text = ("word " * (at // 5 + 1))[: at - 1] + " " + key + " " + "more " * 60_000
            put(tmp_path / name / f"{i}.log", text)
    for name in ("pem", "aws", "token"):
        said = json.loads(scan(tmp_path / name, "--json", code=1)[0])
        files = len(list((tmp_path / name).iterdir()))
        assert [(k["files"], k["times"]) for k in said["keys"]] == [(files, files)], name


def test_a_big_file_takes_little_memory(scan, tmp_path, rng):
    token = keys.github(rng)
    line = json.dumps({"x": "some words of a transcript " * 40}) + "\n"
    with open(tmp_path / "big.jsonl", "w") as fh:
        for _ in range(60):
            fh.write(line * 1000)
        fh.write(token)
    assert (tmp_path / "big.jsonl").stat().st_size > 60_000_000
    tracemalloc.start()
    scan(tmp_path / "big.jsonl", code=1)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert peak < 25_000_000


def test_since_leaves_out_older_files(scan, tmp_path, rng):
    old = put(tmp_path / "a" / "old.jsonl", keys.github(rng))
    put(tmp_path / "a" / "new.jsonl", keys.github(rng))
    then = (datetime.now() - timedelta(days=40)).timestamp()
    os.utime(old, (then, then))
    out, _ = scan(tmp_path / "a", "--since", "30d", "--json", code=1)
    assert set(report(out)) == {"new.jsonl"} and json.loads(out)["skipped"]["older"] == 1
    out, _ = scan(tmp_path / "a", "--since", "50d", "--json", code=1)
    assert set(report(out)) == {"new.jsonl", "old.jsonl"}
    assert "1 older file" in scan(tmp_path / "a", "--since", "30d")[0]


@POSIX
def test_no_link_leads_out_of_the_places_it_was_given(scan, tmp_path, rng):
    secret = put(tmp_path / "outside" / "s.jsonl", keys.github(rng))
    inside = tmp_path / "a"
    put(inside / "real.jsonl", "nothing")
    (inside / "file.jsonl").symlink_to(secret)
    (inside / "folder").symlink_to(secret.parent)
    (inside / "loop").symlink_to(inside)
    out, _ = scan(inside, "--json", code=0)
    said = json.loads(out)
    assert said["read"]["files"] == 1 and said["skipped"]["links"] == 3
    # the place itself may be one: that is what was asked for
    (tmp_path / "way").symlink_to(secret.parent)
    scan(tmp_path / "way", code=1)


@POSIX
@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root reads anything")
def test_what_cant_be_read_is_named_and_not_called_clean(scan, tmp_path, rng):
    put(tmp_path / "a" / "fine.jsonl", "nothing")
    shut = put(tmp_path / "a" / "shut.jsonl", keys.github(rng))
    folder = put(tmp_path / "a" / "sub" / "x.jsonl", "nothing").parent
    shut.chmod(0)
    folder.chmod(0)
    try:
        out, _ = scan(tmp_path / "a", "--json", code=2)
        said = json.loads(out)
        assert said["read"]["files"] == 1
        assert {(Path(u["path"]).name, u["why"]) for u in said["not_checked"]} == {
            ("shut.jsonl", "permission denied"), ("sub", "permission denied")}  # fmt: skip
        out, _ = scan(tmp_path / "a", code=2)
        assert "shut.jsonl: permission denied" in out and "Not checked" in out
        put(tmp_path / "a" / "key.jsonl", keys.github(rng))
        assert "shut.jsonl: permission denied" in scan(tmp_path / "a", code=1)[0]
    finally:
        folder.chmod(0o700)
    scan(tmp_path / "nowhere", code=2)


@POSIX
@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root reads anything")
def test_a_place_that_cant_be_read_is_not_one_that_isnt_there(scan, home):
    """As after one `sudo codex`, or in a sandbox: nobody may look into the folder at all."""
    for folder in (".codex", ".claude", ".config/opencode"):
        put(home / folder / "x", "nothing")
    try:
        for folder in (".codex", ".claude", ".config/opencode"):
            (home / folder).chmod(0)
        said = json.loads(scan("--json", code=2)[0])
        named = {u["path"].removeprefix(os.path.realpath(home) + "/") for u in said["not_checked"]}
        assert {
            ".codex/sessions",
            ".codex",
            ".claude/projects",
            ".claude",
            ".config/opencode",
        } <= named
        assert len(named) == len(said["not_checked"])  # each once
        assert {u["why"] for u in said["not_checked"]} == {"permission denied"}
        lines = {" ".join(line.split()) for line in scan("--list", code=0)[0].splitlines()}
        assert "Codex transcripts ~/.codex/sessions (permission denied)" in lines
        assert "Cursor MCP config ~/.cursor/mcp.json (not there)" in lines
        rows = json.loads(scan("--list", "--json", code=0)[0])
        assert {row["there"] for row in rows if row["program"] == "Codex"} == {None, False}
    finally:
        for folder in (".codex", ".claude", ".config/opencode"):
            (home / folder).chmod(0o700)


def test_a_config_too_big_to_go_by_name_is_said(scan, tmp_path, rng, monkeypatch):
    monkeypatch.setattr(scanning, "MAX_CONFIG", 1000)
    value, token = keys.some(rng, 24), keys.github(rng)
    scan.keys += [value, token]
    config = {"pad": "x" * 2000, "env": {"API_KEY": value}}
    put(tmp_path / "mcp.json", json.dumps(config))
    out, _ = scan(tmp_path / "mcp.json", "--json", code=2)
    (said,) = json.loads(out)["not_checked"]
    assert "too big" in said["why"] and said["path"].endswith("mcp.json")
    put(tmp_path / "mcp.json", json.dumps(config | {"t": token}))  # by its format it is found
    out, _ = scan(tmp_path / "mcp.json", code=1)
    assert "GitHub token" in out and "too big" in out and "In a settings file" in out


@POSIX
def test_a_pipe_does_not_hold_it_up(scan, tmp_path):
    put(tmp_path / "a" / "fine.jsonl", "nothing")
    os.mkfifo(tmp_path / "a" / "pipe")
    scan(tmp_path / "a", code=0)
    assert "not a file or a folder" in scan(tmp_path / "a" / "pipe", code=2)[0]


@POSIX
def test_a_file_swapped_after_it_was_listed_is_not_followed(scan, tmp_path, rng, monkeypatch):
    outside = put(tmp_path / "outside.jsonl", keys.github(rng))
    put(tmp_path / "a" / "link.jsonl", "nothing")
    put(tmp_path / "a" / "pipe.jsonl", "nothing")
    real = scanning._open

    def swapped(path):
        os.unlink(path)
        os.symlink(outside, path) if "link" in path else os.mkfifo(path)
        return real(path)

    monkeypatch.setattr(scanning, "_open", swapped)
    out, _ = scan(tmp_path / "a", "--json", code=2)
    whys = [u["why"] for u in json.loads(out)["not_checked"]]
    assert json.loads(out)["read"]["files"] == 0 and len(whys) == 2 and "no longer a file" in whys


def test_a_file_that_goes_meanwhile_is_no_error(scan, tmp_path, monkeypatch):
    put(tmp_path / "a" / "gone.jsonl", "nothing")
    put(tmp_path / "a" / "stays.jsonl", "nothing")
    real = scanning._open
    monkeypatch.setattr(scanning, "_open", lambda path: (os.unlink(path), real(path))[1] if "gone" in path else real(path))  # fmt: skip
    assert json.loads(scan(tmp_path / "a", "--json", code=0)[0])["read"]["files"] == 1


def test_packed_files_are_read_or_named(scan, tmp_path, rng):
    token = keys.github(rng)
    scan.keys.append(token)
    folder = tmp_path / "a"
    put(folder / "t.jsonl.gz", gzip.compress(token.encode()))
    put(folder / "powershell.txt", token.encode("utf-16"))
    put(folder / "cut.gz", gzip.compress(os.urandom(5000))[:3000])
    with zipfile.ZipFile(folder / "z.zip", "w") as z:
        z.writestr("t.jsonl", token)
    put(folder / "doc.pdf", "%PDF-1.7 ...")
    put(folder / "shot.png", b"\x89PNG\r\n\x1a\n" + token.encode())
    out, _ = scan(folder, "--json", code=1)
    said = json.loads(out)
    assert set(report(out)) == {"t.jsonl.gz", "powershell.txt"}
    assert said["read"]["files"] == 2 and said["skipped"]["pictures"] == 1
    assert {(Path(u["path"]).name, u["why"]) for u in said["not_checked"]} == {
        ("z.zip", "an archive"), ("doc.pdf", "a PDF"), ("cut.gz", "it is damaged, or cut off")}  # fmt: skip


def test_codexs_packed_transcripts_are_read_or_named(scan, tmp_path, rng):
    token = keys.github(rng)
    try:
        from compression import zstd
    except ImportError:  # before Python 3.14: said, with what reads them
        put(tmp_path / "r.jsonl.zst", b"\x28\xb5\x2f\xfd" + b"\0" * 20)
        out, _ = scan(tmp_path / "r.jsonl.zst", code=2)
        assert scanning.ZSTD in out and "uvx --python 3.14 mi-subagent scan" in out
        return
    put(tmp_path / "r.jsonl.zst", zstd.compress(token.encode()))
    scan(tmp_path / "r.jsonl.zst", code=1)
    put(tmp_path / "bad.zst", zstd.compress(os.urandom(5000))[:3000] + b"\0" * 9)
    scan(tmp_path / "bad.zst", code=2)


def test_how_far_it_is_shows_on_a_terminal_only(scan, tmp_path, monkeypatch):
    put(tmp_path / "t.jsonl", "word " * 1000)
    assert scan(tmp_path / "t.jsonl", code=0)[1] == ""
    monkeypatch.setattr(sys.stderr, "isatty", lambda: True)
    assert "100%" in scan(tmp_path / "t.jsonl", code=0)[1]


# --------------------------------------------------------------------------------- L4: one key


@pytest.fixture
def mine(home, tmp_path, monkeypatch):
    """A secret of mi's in a private file, and a person at a terminal."""

    def make(value: str) -> str:
        line = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
        path = put(tmp_path / "store" / ".env", f'TOKEN="{line}"\n')
        path.chmod(0o600)
        ref = f"dotenv://{path.as_posix()}#TOKEN"
        put(get_paths().config_file, f'[secrets.mine]\nref = {json.dumps(ref)}\n'
            'allow_urls = ["https://api.example.com/"]\n')  # fmt: skip
        return value

    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    return make


WRITERS = {  # that may write any letter as an escape, and each does
    "JSON": lambda c: f"\\u{ord(c):04x}",
    "JSON in JSON": lambda c: f"\\\\u{ord(c):04x}",
    "a page": lambda c: f"&#x{ord(c):x};",
    "a page in JSON": lambda c: f"\\u0026#{ord(c)};",
    "a program": lambda c: "".join(f"\\x{b:02x}" for b in c.encode()),
    "an e-mail": lambda c: "".join(f"={b:02X}" for b in c.encode()),
}


@pytest.mark.parametrize(
    "value", ["s3cr3t/with+signs=and&more%41", 'p"q\\r-7f3a9c1e', "Zx9 kLm2 Qw7r", "pässwört-ß7"]
)
def test_one_key_is_found_in_every_form_the_scrubber_knows(scan, tmp_path, mine, value):
    mine(value)
    folder = tmp_path / "a"
    texts = {form for form, _ in scrub.variants(value)}
    texts |= {json.dumps(json.dumps(value)), "".join(f"%{b:02x}" for b in value.encode())}
    texts.add("".join(f"%25{b:02X}" for b in value.encode()))  # a URL in a URL
    texts |= {"".join(way(c) for c in value) for way in WRITERS.values()}
    for i, text in enumerate(sorted(texts)):
        put(folder / f"{i}.log", f"before {text} after")
    put(folder / "none.log", "nothing of it")
    out, err = scan(folder, "--key", "mine", "--json", code=1)
    assert value not in out + err
    assert {Path(f["path"]).name for f in json.loads(out)["files"]} == {
        f"{i}.log" for i in range(len(texts))
    }
    out, _ = scan(folder, "--key", "mine", code=1)
    assert f"mine is in {len(texts)} files." in out and "secrets rotate mine" in out
    assert "mine is in none of them." in scan(folder / "none.log", "--key", "mine", code=0)[0]


def test_one_key_is_not_shown_in_a_path_either(scan, tmp_path, mine):
    value = mine("kx.Tulip/9-Harbor")
    for folder in ("-Users-ann-kx-Tulip-9-Harbor", "kx.Tulip%2F9-Harbor", value):
        put(tmp_path / "a" / folder / "t.jsonl", value)
    for form in ([], ["--json"]):
        out, _ = scan(tmp_path / "a", "--key", "mine", *form, code=1)
        assert out.count("[REDACTED]") == 3 and "tulip" not in out.lower()


def test_a_key_file_of_mis_is_found_in_a_transcript(scan, tmp_path, mine, rng):
    pem = mine(keys.pem(rng, "RSA").strip())
    scan.keys.append(pem)
    put(tmp_path / "t.jsonl", json.dumps({"x": json.dumps({"stdout": pem})}))
    scan(tmp_path / "t.jsonl", "--key", "mine", code=1)


@pytest.mark.parametrize("name", ["PIECE", "WINDOW"])
def test_one_key_across_two_pieces(scan, tmp_path, mine, monkeypatch, name):
    """Wherever the edge falls in it, in an escape or in a letter of two bytes too, it is found once."""
    monkeypatch.setattr(scanning, name, 100_000)
    value = mine("s3cr3t/wïth+signs=and7")
    edge = 100_000 - (keyshapes.AFTER if name == "PIECE" else 0)
    texts = [
        value,
        "".join(f"%{b:02X}" for b in value.encode()),
        "".join(map(WRITERS["JSON in JSON"], value)),
    ]
    files = 0
    for text in texts:
        size = len(text.encode())
        for at in range(edge - size - 2, edge + 3, max(1, size // 25)):
            files += 1
            before = "é " * (at // 3) + "w" * (at % 3)
            put(tmp_path / "a" / f"{files}.log", f"{before}{text}{' more' * 30_000}")
    said = json.loads(scan(tmp_path / "a", "--key", "mine", "--json", code=1)[0])
    assert (said["keys"][0]["files"], said["keys"][0]["times"]) == (files, files)


def test_a_key_too_long_for_a_window_is_refused(scan, tmp_path, mine):
    put(tmp_path / "t.jsonl", mine("k7" * 20_000))
    assert "too long to look for" in scan(tmp_path / "t.jsonl", "--key", "mine", code=2)[1]


def test_one_key_is_asked_for_at_a_terminal_only(scan, tmp_path, mine, monkeypatch):
    put(tmp_path / "t.jsonl", mine("s3cr3t-7f3a9c1e"))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    _, err = scan(tmp_path / "t.jsonl", "--key", "mine", code=2)
    assert "at a terminal" in err


def test_one_key_that_cant_be_had(scan, tmp_path, mine):
    put(tmp_path / "t.jsonl", "x")
    mine("short7")
    assert "by chance" in scan(tmp_path / "t.jsonl", "--key", "mine", code=2)[1]
    assert "no secret named" in scan(tmp_path / "t.jsonl", "--key", "other", code=2)[1]
    (tmp_path / "store" / ".env").unlink()
    assert "mine:" in scan(tmp_path / "t.jsonl", "--key", "mine", code=2)[1]


# ------------------------------------------------------------------------------ L7: what to do


def test_it_says_once_what_to_do(scan, home, rng):
    put(home / ".claude" / "projects" / "p" / "t.jsonl", keys.github(rng))
    out, _ = scan(code=1)
    assert out.count("What to do:") == 1 and "Deleting a file doesn't take" in out
    assert "secrets rotate NAME" in out and "settings file" not in out
    put(home / ".cursor" / "mcp.json", json.dumps({"env": {"GITHUB_TOKEN": keys.github(rng), "A_TOKEN": keys.some(rng, 24)}}))  # fmt: skip
    out, _ = scan(code=1)
    assert "secrets add github --api github --store --keychain keychain://mi/github" in out
    assert "secrets add NAME --url https://ITS-API/ --store --keychain keychain://mi/NAME" in out
    assert scan(home / ".claude", code=1)[0].count("What to do:") == 1


def test_the_command_it_gives_works(home, capsys, monkeypatch, rng):
    """Up to the keychain, which is where the key would be asked for."""
    from mi_bot import api_presets

    for kind in keyshapes.KINDS.values():
        assert not kind.api or kind.api in api_presets.APIS
        assert not kind.page or kind.page.startswith("https://")
    seen = []
    monkeypatch.setattr(cli, "_add_stored", lambda args, ref, block, cfg, text: seen.append((ref, block)) or 1)  # fmt: skip
    cli.main("secrets add github --api github --store --keychain keychain://mi/github".split())
    assert seen and seen[0][0] == "keychain://mi/github" and "https://api.github.com/" in seen[0][1]
