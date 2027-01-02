import io
import json
import os
import shlex
import sys
import tomllib
from pathlib import Path

import pytest

from fakes.keychain import TOOLS, Keychain
from mi_bot import cli, config, installer, keyring, registry, service
from mi_bot.paths import get_paths


def run(capsys, *argv):
    code = cli.main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def test_version_and_help(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--version"])
    assert "mi 0.4.0" in capsys.readouterr().out


def test_project_url_is_the_real_repo_everywhere():
    # Dogfood: every request carried a User-Agent naming a repo that does not exist.
    import tomllib
    from pathlib import Path

    from mi_bot import PROJECT_URL, __version__
    from mi_bot.net import USER_AGENT

    root = Path(__file__).resolve().parent.parent
    assert PROJECT_URL == "https://github.com/TheRaLabs/mi"
    assert USER_AGENT == f"mi/{__version__} (+{PROJECT_URL})"
    urls = tomllib.loads((root / "pyproject.toml").read_text())["project"]["urls"]
    site = "https://theralabs.github.io/mi/"  # docs/, as GitHub Pages serves it
    assert urls["Source"] == PROJECT_URL and urls["Homepage"] == site
    assert all(u == PROJECT_URL or u.startswith((PROJECT_URL + "/", site)) for u in urls.values())
    assert f'homepage "{PROJECT_URL}"' in (root / "packaging/homebrew/mi-subagent.rb").read_text()


def test_every_install_line_names_the_published_distribution(capsys, monkeypatch):
    # PyPI refused the first name as too similar to an existing project, so the name was
    # changed once already. Every line that tells someone what to install must follow it.
    import re
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    project = tomllib.loads((root / "pyproject.toml").read_text())["project"]
    name = project["name"]
    assert project["scripts"][name] == "mi_bot.start:main"  # so that `uvx NAME` runs mi

    monkeypatch.setattr(cli.shutil, "which", lambda _: None)  # no installed `mi`
    assert cli.mi_command() == ("uvx", [name, "mcp"])
    code, out, _ = run(capsys, "uninstall")
    assert code == 0
    assert f"pipx uninstall {name}`" in out and f"uv tool uninstall {name}`" in out

    word = r"([a-z][\w.-]*?)(?=[\s`)]|\.?$)"
    install = re.compile(
        rf"uvx {word} (?:init|mcp)|(?:pipx|uv tool) install {word}|brew install \S+/{word}", re.M
    )
    for doc in ("README.md", "packaging/README.md"):
        named = {n for match in install.findall((root / doc).read_text()) for n in match if n}
        assert named == {name}, doc
    formula = (root / "packaging/homebrew" / f"{name}.rb").read_text()
    sdist = f"{name}/{name.replace('-', '_')}-{project['version']}.tar.gz"
    assert f'url "https://files.pythonhosted.org/packages/source/{name[0]}/{sdist}"' in formula


@pytest.mark.parametrize(
    ("exe", "runs"),
    [
        (None, "uvx mi-subagent"),
        ("/home/me/.cache/uv/archive-v0/x1/bin/mi", "uvx mi-subagent"),  # uvx's own PATH entry
        ("/home/me/.local/bin/mi", "mi"),
    ],
)
def test_init_prints_commands_that_run_the_way_mi_was_started(capsys, monkeypatch, exe, runs):
    # 0.2.0's clean install check: `uvx mi-subagent init` said to run `mi secrets add` next,
    # and uvx puts no `mi` on PATH.
    monkeypatch.setattr(cli.shutil, "which", lambda name, **_: exe if name == "mi" else None)
    code, out, _ = run(capsys, "init", "--yes", "--backend", "ollama", "--model", "qwen3:4b")
    assert code == 0
    assert f"\n  {runs} secrets add github" in out
    assert f"(run `{runs} serve`," in out and f"$({runs} token)" in out
    assert ("uv tool install mi-subagent" in out) == (runs != "mi")


def test_models_list_marks_trust_and_conditions(capsys):
    code, out, _ = run(capsys, "models", "list")
    assert code == 0
    assert "qwen3.5-2b" in out and "community" in out
    assert "functiongemma-270m" in out and "license-conditions" in out
    assert "tier 1:" in out


def test_secrets_add_validates_and_appends(capsys):
    code, _, _ = run(capsys, "secrets", "add", "github", "--op", "op://P/GitHub/token",
                     "--url", "https://api.github.com/", "--description", "GitHub token")  # fmt: skip
    assert code == 0
    data = tomllib.loads(get_paths().config_file.read_text())
    assert data["secrets"]["github"]["allow_urls"] == ["https://api.github.com/"]
    code, _, err = run(
        capsys, "secrets", "add", "bad", "--op", "op://x", "--url", "http://plain.example/"
    )
    assert code == 2 and "https" in err
    assert "bad" not in tomllib.loads(get_paths().config_file.read_text())["secrets"]
    code, out, _ = run(capsys, "secrets", "list")
    assert "github" in out and "op://" in out


def test_mcp_config_tells_codex_to_wait_for_mi(capsys):
    """Without `required`, Codex can send its first request before mi has started, with no mi tools."""
    assert cli.main(["mcp-config"]) == 0
    out = capsys.readouterr().out
    codex = out[out.index("codex mcp add mi -- ") : out.index("Claude Desktop")]
    assert "[mcp_servers.mi]" in codex and "~/.codex/config.toml" in codex
    assert "required = true" in [line.strip() for line in codex.splitlines()]


def test_init_yes_writes_config_token_and_snippets(capsys, monkeypatch, tmp_path):
    reg = registry.load()
    calls = {}

    def fake_llama(paths, asset, build, **kw):
        calls["asset"] = asset.key
        server = paths.bin_dir / "llama-server"
        server.parent.mkdir(parents=True, exist_ok=True)
        server.write_text("")
        manifest = installer.read_manifest(paths)
        manifest["llama"] = {
            "build": build,
            "asset": asset.key,
            "sha256": asset.sha256,
            "server": str(server),
        }
        installer.write_manifest(paths, manifest)
        return server

    def fake_model(paths, model, **kw):
        calls["model"] = model.id
        manifest = installer.read_manifest(paths)
        manifest.setdefault("models", {})[model.id] = {"path": "/x.gguf", "sha256": model.sha256}
        installer.write_manifest(paths, manifest)
        return paths.models_dir / model.file

    monkeypatch.setattr(installer, "install_llama", fake_llama)
    monkeypatch.setattr(installer, "install_model", fake_model)
    code, out, _ = run(capsys, "init", "--yes", "--tier", "1")
    assert code == 0
    official = reg.default_model(1, "official")
    assert calls["model"] == official.id  # --yes never opts into community sources
    cfg = tomllib.loads(get_paths().config_file.read_text())
    assert cfg["runtime"]["model"] == official.id and cfg["runtime"]["model_sources"] == "official"
    assert "claude mcp add --scope user mi" in out and "codex mcp add mi" in out
    assert installer.read_manifest(get_paths())["default_model"] == official.id
    code, out, _ = run(capsys, "token")
    assert code == 0 and len(out.strip()) > 30


@pytest.mark.skipif(os.name == "nt", reason="POSIX shell scripts")
def test_init_warns_when_the_server_it_installed_cannot_load_a_library(capsys, monkeypatch):
    def broken_llama(paths, asset, build, **kw):
        server = paths.bin_dir / "llama-server"
        server.parent.mkdir(parents=True, exist_ok=True)
        server.write_text(
            '#!/bin/sh\necho "$0: error while loading shared libraries: libgomp.so.1: '
            'cannot open shared object file: No such file or directory" >&2\nexit 127\n'
        )
        server.chmod(0o755)
        return server

    monkeypatch.setattr(installer, "install_llama", broken_llama)
    monkeypatch.setattr(installer, "install_model", lambda paths, m, **k: paths.models_dir)
    code, out, _ = run(capsys, "init", "--yes", "--tier", "1")
    assert "llama-server cannot start: missing shared library libgomp.so.1" in out
    assert "apt install libgomp1" in out
    assert code == 0  # the rest is set up; `mi doctor` passes once the library is there


def test_init_ollama_takes_an_ollama_tag(capsys, monkeypatch):
    # Codex review: --backend ollama --model qwen3.5:2b raised LookupError (a tag is not a
    # registry id), and without --model init wrote an empty model that mi then refused.
    def no_download(*a, **kw):
        raise AssertionError("the Ollama backend downloads nothing")

    monkeypatch.setattr(installer, "install_llama", no_download)
    monkeypatch.setattr(installer, "install_model", no_download)
    cfg_file = get_paths().config_file
    code, _, err = run(capsys, "init", "--yes", "--backend", "ollama")
    assert code == 2 and "--model" in err and not cfg_file.exists()
    code, _, err = run(
        capsys, "init", "--yes", "--backend", "ollama", "--model", "gpt-oss:120b-cloud"
    )
    assert code == 2 and "cloud" in err and not cfg_file.exists()
    code, out, _ = run(capsys, "init", "--yes", "--backend", "ollama", "--model", "qwen3.5:2b")
    assert code == 0, out
    cfg = tomllib.loads(cfg_file.read_text())
    assert cfg["runtime"]["backend"] == "ollama" and cfg["runtime"]["model"] == "qwen3.5:2b"
    assert "codex mcp add mi" in out


def test_init_by_name_community_model_records_policy(capsys, monkeypatch):
    monkeypatch.setattr(installer, "install_llama", lambda paths, *a, **k: paths.bin_dir)
    monkeypatch.setattr(installer, "install_model", lambda paths, m, **k: paths.models_dir)
    code, _, _ = run(capsys, "init", "--yes", "--model", "qwen3.5-2b")
    assert code == 0
    cfg = tomllib.loads(get_paths().config_file.read_text())
    assert cfg["runtime"]["model_sources"] == "official+community"
    code, _, err = run(
        capsys, "init", "--yes", "--force", "--model", "qwen3.5-2b", "--sources", "official"
    )
    assert code == 2 and "community" in err


def test_run_without_setup_says_what_to_do(capsys, monkeypatch):
    monkeypatch.setattr(cli.shutil, "which", lambda name: "/usr/local/bin/mi")
    code, out, _ = run(capsys, "run", "say hi")
    result = json.loads(out)
    assert code == 3 and result["status"] == "needs_user" and "mi init" in result["summary"]


@pytest.mark.parametrize(
    ("on_path", "command"), [("/usr/local/bin/mi", "`mi init`"), (None, "`uvx mi-subagent init`")]
)
def test_the_setup_message_names_a_command_that_exists_here(monkeypatch, on_path, command):
    # A client that found mi in the MCP registry starts it with uvx, which installs no `mi`.
    monkeypatch.setattr(cli.shutil, "which", lambda name: on_path)
    for missing in (service.build_runtime, lambda c, p, log: service.resolve_model(c, p)):
        with pytest.raises(service.SetupError, match=command):
            missing(config.Config(), get_paths(), None)


def test_doctor_runs(capsys):
    code, out, _ = run(capsys, "doctor")
    assert "hardware" in out and "containment" in out and code == 0


@pytest.mark.skipif(os.name == "nt", reason="POSIX shell scripts")
def test_doctor_names_a_library_the_installed_server_cannot_load(capsys, tmp_path):
    server = tmp_path / "llama-server"
    server.write_text(
        '#!/bin/sh\necho "$0: error while loading shared libraries: libgomp.so.1: '
        'cannot open shared object file: No such file or directory" >&2\nexit 127\n'
    )
    server.chmod(0o755)
    paths = get_paths()
    installer.write_manifest(paths, {"llama": {"build": "b1", "asset": "x", "server": str(server)}})
    code, out, _ = run(capsys, "doctor")
    assert "llama-server cannot start: missing shared library libgomp.so.1" in out
    assert code == 1
    server.write_text('#!/bin/sh\necho "version: 1 (fake)"\n')
    code, out, _ = run(capsys, "doctor")
    assert "llama-server starts" in out and code == 0


@pytest.mark.skipif(os.name == "nt", reason="POSIX shell scripts")
def test_doctor_checks_the_configured_server_before_the_installed_one(capsys, tmp_path):
    # Codex review: runtime.llama_server is what the runtime starts, so doctor checks it
    broken, working = tmp_path / "broken", tmp_path / "working"
    broken.write_text(
        '#!/bin/sh\necho "$0: error while loading shared libraries: libgomp.so.1: '
        'cannot open shared object file: No such file or directory" >&2\nexit 127\n'
    )
    working.write_text('#!/bin/sh\necho "version: 1 (fake)"\n')
    broken.chmod(0o755)
    working.chmod(0o755)
    installer.write_manifest(get_paths(), {"llama": {"build": "b1", "server": str(working)}})
    cfg = tmp_path / "config.toml"
    cfg.write_text(f'[runtime]\nllama_server = "{broken}"\n')
    code, out, _ = run(capsys, "--config", str(cfg), "doctor")
    assert "llama-server cannot start: missing shared library libgomp.so.1" in out and code == 1
    installer.write_manifest(get_paths(), {"llama": {"build": "b1", "server": str(broken)}})
    cfg.write_text(f'[runtime]\nllama_server = "{working}"\n')
    code, out, _ = run(capsys, "--config", str(cfg), "doctor")
    assert "llama-server starts" in out and code == 0


def test_config_error_is_reported(capsys, tmp_path, monkeypatch):
    bad = tmp_path / "bad.toml"
    bad.write_text('[server]\nhost = "0.0.0.0"\n')
    with pytest.raises(SystemExit):
        cli.main(["--config", str(bad), "secrets", "list"])
    assert "loopback" in capsys.readouterr().err


def test_secrets_add_and_test_a_dotenv_secret(capsys, tmp_path, canary):
    env = tmp_path / "proj" / ".env"
    env.parent.mkdir()
    env.write_text(f"# app settings\nexport API_TOKEN='{canary}'\n")
    ref = f"dotenv://{env.as_posix()}#API_TOKEN"
    code, _, err = run(capsys, "secrets", "add", "apitok", "--dotenv", ref,
                       "--url", "https://api.example.com/")  # fmt: skip
    assert code == 0, err
    assert tomllib.loads(get_paths().config_file.read_text())["secrets"]["apitok"]["ref"] == ref
    code, out, err = run(capsys, "secrets", "test", "apitok")
    assert code == 0, err
    assert f"fetched {len(canary)} characters from dotenv://" in out
    assert canary not in out + err


def test_secrets_list_shows_env_file_entries(capsys, tmp_path, canary):
    env = tmp_path / ".env"
    env.write_text(f"STRIPE_KEY={canary}\nSITE=https://app.example/\n")
    cfg = get_paths().config_file
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(
        # a TOML literal string: a Windows path's backslashes aren't escapes
        f"[envfiles.app]\npath = '{env}'\ndescription = \"the app's keys\"\n"
        'allow_urls = ["https://api.stripe.com/"]\npublic_keys = ["SITE"]\nconfirm = true\n'
        'keys = { BUNNY = ["https://video.bunnycdn.com/"] }\n',
        encoding="utf-8",
    )
    code, out, _ = run(capsys, "secrets", "list")
    assert code == 0
    line = next(line for line in out.splitlines() if line.startswith("app"))
    assert "env file" in line and "STRIPE_KEY, SITE" in line and "https://api.stripe.com/" in line
    for detail in ("the app's keys", "BUNNY: allow_urls=https://video.bunnycdn.com/",
                   "public: SITE", "confirm: yes"):  # fmt: skip
        assert detail in out, detail
    assert canary not in out
    env.write_text(f"STRIPE_KEY={canary}\nzebra kumquat\n")
    code, out, _ = run(capsys, "secrets", "list")
    assert "env_file_refused" in out and "line 2" in out
    assert "zebra" not in out and canary not in out


# ------------------------------------------------ mi config show / template (push-one-secret P14)


def test_config_show_says_what_each_command_is_handed(capsys, tmp_path):
    env = tmp_path / ".env"
    env.write_text("ANTHROPIC_API_KEY=abcd1234\n")
    text = (
        '[secrets.railway]\nref = "memory://railway"\n\n'
        f'[envfiles.app]\npath = "{env.as_posix()}"\n\n'
        f'[commands.push]\npath = "{Path(sys.executable).as_posix()}"\n'
        'env = { RAILWAY_TOKEN = "railway" }\nstdin = "app.ANTHROPIC_API_KEY"\n\n'
        f'[commands.plain]\npath = "{Path(sys.executable).as_posix()}"\n\n'
        f'[commands.login]\npath = "{Path(sys.executable).as_posix()}"\nreal_home = true\n\n'
        f'[commands.typed]\npath = "{Path(sys.executable).as_posix()}"\n'
        'stdin = { prompt = "API_KEY" }\n'
    )
    get_paths().config_file.parent.mkdir(parents=True, exist_ok=True)
    get_paths().config_file.write_text(text)
    code, out, err = run(capsys, "config", "show")
    assert code == 0, err
    assert text in out  # the file, as before
    lines = out.splitlines()
    assert (
        "# push gets: env RAILWAY_TOKEN=railway; stdin app.ANTHROPIC_API_KEY; confirm yes" in lines
    )
    assert "# login gets: your HOME; confirm yes" in lines  # every login under it
    assert "# typed gets: stdin typed for API_KEY; confirm yes" in lines  # P2
    assert not any(line.startswith("# plain gets") for line in lines)  # handed nothing


def test_config_template_prints_the_commented_examples(capsys):
    code, out, _ = run(capsys, "config", "template")
    assert code == 0 and out == config.render_template()


# ------------------------------------------------ mi run: a typed value at the terminal (P6)


class _Terminal:
    def __init__(self, tty: bool = True):
        self.tty = tty

    def isatty(self) -> bool:
        return self.tty


def _typed_command(tmp_path, monkeypatch, typed: list[str]):
    """`mi run` on a command that takes a typed value, the model scripted to call it, the
    terminal faked: getpass answers with `typed`, in order. The fake railway records the
    SHA-256 of what it read in `out`."""
    from fakes import HERE
    from fakes.model import ScriptedRuntime, act
    from mi_bot import service as service_mod

    out = tmp_path / "railway.json"
    fake = (HERE / "fake_railway.py").as_posix()
    get_paths().config_file.parent.mkdir(parents=True, exist_ok=True)
    get_paths().config_file.write_text(
        f'[commands.push]\npath = "{Path(sys.executable).as_posix()}"\n'
        f'args_prefix = ["{fake}", "--out", "{out.as_posix()}", "variable", "set", "K", '
        '"--stdin", "--service"]\n'
        'allow_args = ["^web$"]\nstdin = { prompt = "ANTHROPIC_API_KEY" }\n'
    )
    script = [{"action": "run_command", "args": {"command": "push", "args": ["web"]}},
              act("finish", summary="done")]  # fmt: skip
    monkeypatch.setattr(service_mod, "build_runtime", lambda *a: ScriptedRuntime(script))
    monkeypatch.setattr(cli.sys, "stdin", _Terminal())
    answers = iter(typed)
    asked: list[str] = []

    def getpass(prompt=""):
        asked.append(prompt)
        return next(answers)

    monkeypatch.setattr("getpass.getpass", getpass)
    return out, asked


def test_mi_run_asks_for_a_typed_value_twice_at_the_terminal(capsys, tmp_path, monkeypatch):
    import hashlib

    value = "typed-at-the-terminal-1234"
    out, asked = _typed_command(tmp_path, monkeypatch, [value, value])
    code, stdout, stderr = run(capsys, "run", "set K on the web service")
    assert code == 0, stdout
    assert json.loads(out.read_text())["stdin_sha256"] == hashlib.sha256(value.encode()).hexdigest()
    assert len(asked) == 2 and "ANTHROPIC_API_KEY" in asked[0]  # hidden, twice
    # the value dialog's text, on stderr: what the value is for and the whole command
    assert "Type the value for ANTHROPIC_API_KEY" in stderr and " 9  'web'" in stderr
    assert value not in stdout + stderr


def test_mi_run_starts_nothing_when_the_two_values_differ(capsys, tmp_path, monkeypatch):
    out, _ = _typed_command(tmp_path, monkeypatch, ["typed-value-1234", "typed-value-12345"])
    code, stdout, _ = run(capsys, "run", "set K on the web service")
    assert code == 3  # needs_user
    assert json.loads(stdout)["data"]["error"] == "prompts_differ"
    assert not out.exists()


def test_without_a_terminal_mi_run_uses_the_value_dialog(monkeypatch):
    from mi_bot import confirm

    monkeypatch.setattr(cli.sys, "stdin", _Terminal(tty=False))  # an agent's subprocess
    seen = []
    monkeypatch.setattr(confirm, "os_command_prompt", lambda *shown: seen.append(shown) or "v")
    assert cli._prompt_command("KEY", "the text", "short") == "v"
    assert seen == [("KEY", "the text", "short")]


def test_an_agents_service_asks_for_a_typed_value_in_the_os_dialog(monkeypatch):
    from fakes.model import ScriptedRuntime
    from mi_bot import confirm
    from mi_bot.service import Service

    svc = Service(config.parse({}), runtime=ScriptedRuntime([]), stores={})
    shown = []
    monkeypatch.setattr(confirm, "os_secret_prompt", lambda *a, **kw: shown.append((a, kw)) or "v")
    assert svc.runner.prompt_command("LABEL", "the text", "short") == "v"  # MCP and HTTP
    assert shown == [(("the text",), {"verbatim": True, "brief": "short"})]


# ------------------------------------------------ mi secrets add --store (push-one-secret P12)

_REAL_LOCK_DIR = keyring.lock_dir  # the one every mi install shares: tests get their own


@pytest.fixture(autouse=True)
def _private_locks(tmp_path, monkeypatch):
    """Item locks under the test's own folder, so two test runs at once never contend."""
    monkeypatch.setattr(keyring, "lock_dir", lambda: tmp_path / "item-locks")


@pytest.fixture(params=sorted(TOOLS))
def keychain(request, tmp_path, monkeypatch):
    if os.name != "posix":
        pytest.skip("POSIX fake keychain tools")
    monkeypatch.setattr(cli.sys, "stdin", _Terminal())
    return Keychain(tmp_path, monkeypatch, request.param)


STORE = ["secrets", "add", "railway", "--keychain", "keychain://mi/railway", "--store",
         "--description", "Railway project token (production)"]  # fmt: skip


def _config() -> str:
    file = get_paths().config_file
    return file.read_text() if file.exists() else ""


def _write_config(text: str) -> None:
    get_paths().config_file.parent.mkdir(parents=True, exist_ok=True)
    get_paths().config_file.write_text(text)


def test_store_takes_the_value_at_a_prompt_and_registers_it(capsys, keychain):
    code, out, err = run(capsys, *STORE)
    assert code == 0, err
    assert keychain.items() == {"mi/railway": keychain.typed}
    (stored,) = keychain.stores()
    if keychain.platform == "darwin":
        assert stored == ["security", "-i"]  # the rest is on stdin
    else:
        assert stored[:2] == ["secret-tool", "store"] and stored[-4:] == [
            "service", "mi", "account", "railway"]  # fmt: skip
    assert all(keychain.typed not in arg for call in keychain.calls() for arg in call)
    secrets = tomllib.loads(_config())["secrets"]
    assert secrets["railway"]["ref"] == "keychain://mi/railway"
    assert f"{len(keychain.typed)} characters" in out  # the length only, as `secrets test`
    assert keychain.typed not in out + err


@pytest.mark.parametrize(
    ("argv", "says"),
    [
        (["--op", "op://P/I/f"], "keychain://"),
        (["--keychain", "keychain://mi"], "SERVICE/ACCOUNT"),  # one item, never a service's first
        (["--keychain", "keychain://mi/railway", "--url", "http://plain.example/"], "https"),
    ],
)
def test_store_checks_everything_before_storing(capsys, keychain, argv, says):
    before = '[secrets.github]\nref = "op://P/GitHub/token"\n'
    _write_config(before)
    code, _, err = run(capsys, "secrets", "add", "railway", *argv, "--store")
    assert code == 2 and says in err, err
    assert keychain.calls() == [] and _config() == before  # nothing stored, nothing written


def test_store_refuses_a_name_in_use_before_storing(capsys, keychain):
    before = '[secrets.railway]\nref = "op://P/Railway/token"\n'
    _write_config(before)
    code, _, err = run(capsys, *STORE)
    assert code == 2 and "railway" in err
    assert keychain.calls() == [] and _config() == before


def test_a_servers_password_comes_with_the_command_that_uses_it(capsys, keychain, monkeypatch):
    """Otherwise the next step named is a site for it, which a password for SSH has none of."""
    add = ["secrets", "add", "nas_password", "--keychain", "keychain://mi/nas_password", "--store"]
    code, out, err = run(capsys, *add)
    assert code == 0, err
    line = next(x for x in out.splitlines() if "commands add-ssh" in x).split("mi-subagent ")[-1]
    words = shlex.split(line.strip().removeprefix("mi "))
    parsed = cli.build_parser().parse_args(words)
    assert parsed.password == "nas_password" and parsed.reads and parsed.ask_other
    add[2:5] = ["tok", "--keychain", "keychain://mi/tok"]
    code, out, err = run(capsys, *add, "--url", "https://api.example.com/")
    assert code == 0 and "add-ssh" not in out, err


def test_store_needs_a_terminal(capsys, keychain, monkeypatch):
    monkeypatch.setattr(cli.sys, "stdin", _Terminal(tty=False))
    code, _, err = run(capsys, *STORE)
    assert code == 2 and "terminal" in err
    assert keychain.calls() == [] and _config() == ""


def test_store_leaves_an_existing_item_unless_told_to_replace_it(capsys, keychain):
    keychain.db.write_text(json.dumps({"mi/railway": "the-working-token"}))
    code, _, err = run(capsys, *STORE)
    assert code == 1 and "--replace" in err
    assert keychain.items() == {"mi/railway": "the-working-token"}
    assert keychain.stores() == [] and _config() == ""  # its store is never called
    code, _, err = run(capsys, *STORE, "--replace")
    assert code == 0, err
    assert keychain.items() == {"mi/railway": keychain.typed}
    assert tomllib.loads(_config())["secrets"]["railway"]["ref"] == "keychain://mi/railway"


def test_replace_goes_with_store(capsys, keychain):
    code, _, err = run(capsys, "secrets", "add", "railway", "--keychain", "keychain://mi/railway",
                       "--replace")  # fmt: skip
    assert code == 2 and "--store" in err and keychain.calls() == []


@pytest.mark.parametrize("fail", ["store", "read"])
def test_a_failed_store_or_read_back_writes_no_config(capsys, keychain, monkeypatch, fail):
    monkeypatch.setenv("FAKE_KEYCHAIN_FAIL", fail)
    code, out, err = run(capsys, *STORE)
    assert code == 1 and _config() == ""
    assert keychain.typed not in out + err
    if fail == "read":  # stored, so say where
        assert "keychain://mi/railway" in err
    assert _outcomes() == ([("saved", "verify_failed")] if fail == "read" else [])


def _outcomes():
    return [(e["what"], e["outcome"]) for e in cli._history().read()]


def test_a_config_edit_made_during_the_prompt_is_kept(capsys, keychain, monkeypatch):
    _write_config('[secrets.github]\nref = "op://P/GitHub/token"\n')
    edit = '\n[secrets.npm]\nref = "op://P/npm/token"\n'
    monkeypatch.setenv("FAKE_KEYCHAIN_EDIT", str(get_paths().config_file))
    monkeypatch.setenv("FAKE_KEYCHAIN_EDIT_TEXT", edit)
    code, _, err = run(capsys, *STORE)
    assert code == 0, err
    text = _config()
    assert set(tomllib.loads(text)["secrets"]) == {"github", "npm", "railway"}
    assert text.index("[secrets.npm]") < text.index("[secrets.railway]")  # the block after it


def test_a_failed_replace_writes_no_config(capsys, keychain, monkeypatch):
    # the old item still reads back, so only the tool's exit code can stop the register
    keychain.db.write_text(json.dumps({"mi/railway": "the-working-token"}))
    monkeypatch.setenv("FAKE_KEYCHAIN_FAIL", "store")
    code, _, err = run(capsys, *STORE, "--replace")
    assert code == 1 and "exited 1" in err
    assert _config() == "" and keychain.items() == {"mi/railway": "the-working-token"}


def test_a_name_added_during_the_prompt_is_refused_with_the_block(capsys, keychain, monkeypatch):
    edit = '\n[secrets.railway]\nref = "op://P/Railway/token"\n'
    monkeypatch.setenv("FAKE_KEYCHAIN_EDIT", str(get_paths().config_file))
    monkeypatch.setenv("FAKE_KEYCHAIN_EDIT_TEXT", edit)
    get_paths().config_file.parent.mkdir(parents=True, exist_ok=True)
    code, _, err = run(capsys, *STORE)
    assert code == 1
    assert _config() == edit  # as the editor left it
    assert keychain.items() == {"mi/railway": keychain.typed}  # the value stays stored
    assert "keychain://mi/railway" in err and "[secrets.railway]" in err  # where, and the block
    assert 'ref = "keychain://mi/railway"' in err


def test_store_on_windows_prompts_twice_and_writes_the_credential(capsys, monkeypatch):
    from mi_bot.secrets import wincred

    creds: dict[str, str] = {}
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(cli.sys, "stdin", _Terminal())
    monkeypatch.setattr(wincred, "read", creds.get)
    monkeypatch.setattr(wincred, "write", lambda target, value: creds.__setitem__(target, value))
    typed = iter(["win-token-1234", "win-token-1234"])
    monkeypatch.setattr("getpass.getpass", lambda prompt="": next(typed))
    code, out, err = run(capsys, *STORE)
    assert code == 0, err
    assert creds == {"mi/railway": "win-token-1234"} and "win-token-1234" not in out + err
    assert tomllib.loads(_config())["secrets"]["railway"]["ref"] == "keychain://mi/railway"
    creds.clear()
    typed = iter(["win-token-1234", "win-token-12345"])
    get_paths().config_file.unlink()
    code, _, err = run(capsys, *STORE)
    assert code == 1 and "differ" in err and creds == {} and _config() == ""


def test_ctrl_d_at_the_terminal_prompt_cancels(monkeypatch):
    # EOFError from getpass is the person leaving, not a tool failure the model may retry
    from mi_bot import confirm

    monkeypatch.setattr(cli.sys, "stdin", _Terminal())

    def eof(prompt=""):
        raise EOFError

    monkeypatch.setattr("getpass.getpass", eof)
    with pytest.raises(confirm.PromptCancelled):
        cli._prompt_command("KEY", "the text")


def test_ctrl_d_at_the_windows_store_prompt_stores_nothing(capsys, monkeypatch):
    from mi_bot.secrets import wincred

    creds: dict[str, str] = {}
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(cli.sys, "stdin", _Terminal())
    monkeypatch.setattr(wincred, "read", creds.get)
    monkeypatch.setattr(wincred, "write", lambda target, value: creds.__setitem__(target, value))

    def eof(prompt=""):
        raise EOFError

    monkeypatch.setattr("getpass.getpass", eof)
    code, _, err = run(capsys, *STORE)
    assert code == 1 and "cancelled" in err and creds == {} and _config() == ""


# ------------------------------------------------ --store: review round 1 (Codex)


def test_store_refuses_when_the_keychain_cant_say_whether_the_item_exists(
    capsys, keychain, monkeypatch
):
    # an error (no D-Bus session, a locked keychain) is not "no such item": storing
    # anyway could replace one without --replace
    keychain.db.write_text(json.dumps({"mi/railway": "the-working-token"}))
    monkeypatch.setenv("FAKE_KEYCHAIN_FAIL", "check")
    code, _, err = run(capsys, *STORE)
    assert code == 1 and "couldn't check" in err, err
    assert keychain.stores() == [] and _config() == ""
    assert keychain.items() == {"mi/railway": "the-working-token"}


def test_an_existing_item_with_an_empty_value_still_exists(capsys, keychain):
    keychain.db.write_text(json.dumps({"mi/railway": ""}))
    code, _, err = run(capsys, *STORE)
    assert code == 1 and "--replace" in err, err
    assert keychain.stores() == [] and keychain.items() == {"mi/railway": ""}


def test_store_on_windows_refuses_when_the_credential_cant_be_read(capsys, monkeypatch):
    from mi_bot.secrets import wincred

    written = []

    def broken(target):
        raise OSError("CredReadW failed")

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(cli.sys, "stdin", _Terminal())
    monkeypatch.setattr(wincred, "read", broken)
    monkeypatch.setattr(wincred, "write", lambda *a: written.append(a))
    code, _, err = run(capsys, *STORE)
    assert code == 1 and "couldn't check" in err and written == [] and _config() == ""


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="a read-only file")
def test_a_config_that_cant_be_written_after_storing_prints_the_block(capsys, keychain):
    _write_config('[secrets.github]\nref = "op://P/GitHub/token"\n')
    get_paths().config_file.chmod(0o444)  # readable, so every check passes; not writable
    try:
        code, _, err = run(capsys, *STORE)
    finally:
        get_paths().config_file.chmod(0o600)
    assert code == 1
    assert keychain.items() == {"mi/railway": keychain.typed}  # the value stays stored
    assert "keychain://mi/railway" in err and 'ref = "keychain://mi/railway"' in err
    assert "railway" not in tomllib.loads(_config())["secrets"]


# ------------------------------------------------ --store: review round 4 (Codex)


def test_a_second_store_of_the_same_item_is_refused_while_one_runs(capsys, keychain):
    # one lock per item, from the existence check to the read-back: two setups at once
    # can't both find it absent and both store
    with keyring.item_lock("keychain://mi/railway"):
        code, _, err = run(capsys, *STORE)
    assert code == 1 and "already storing" in err, err
    assert keychain.calls() == [] and _config() == ""
    code, _, err = run(capsys, *STORE)  # released: the next one runs
    assert code == 0, err


def test_an_item_created_during_the_macos_prompt_is_left_as_it_is(capsys, keychain, monkeypatch):
    if keychain.platform != "darwin":
        pytest.skip("secret-tool store replaces an item with the same attributes")
    monkeypatch.setenv("FAKE_KEYCHAIN_RACE", "the-other-setups-token")
    code, _, err = run(capsys, *STORE)
    assert code == 1 and "meanwhile" in err, err
    assert keychain.items() == {"mi/railway": "the-other-setups-token"} and _config() == ""


def test_a_credential_created_during_the_windows_prompt_is_left_as_it_is(capsys, monkeypatch):
    from mi_bot.secrets import wincred

    creds: dict[str, str] = {}
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(cli.sys, "stdin", _Terminal())
    monkeypatch.setattr(wincred, "read", creds.get)
    monkeypatch.setattr(wincred, "write", lambda target, value: creds.__setitem__(target, value))

    def getpass(prompt=""):  # another setup stores the item while this one is typed
        creds.setdefault("mi/railway", "the-other-setups-token")
        return "win-token-1234"

    monkeypatch.setattr("getpass.getpass", getpass)
    code, _, err = run(capsys, *STORE)
    assert code == 1 and "meanwhile" in err, err
    assert creds == {"mi/railway": "the-other-setups-token"} and _config() == ""


# ------------------------------------------------ --store: review round 5 (Codex)


def test_every_mi_install_shares_one_lock_folder(monkeypatch, tmp_path):
    # the keychain is the user's, so the lock can't follow MI_HOME or XDG_STATE_HOME:
    # two installs storing one item at once would each take a different lock
    seen = set()
    monkeypatch.delenv(
        "MI_LOCK_DIR"
    )  # conftest's. `lock_dir` only names the folder, and writes nothing
    for home, state in (("a", "s1"), ("b", "s2"), (None, None)):
        for var, value in (("MI_HOME", home), ("XDG_STATE_HOME", state)):
            if value is None:
                monkeypatch.delenv(var, raising=False)
            else:
                monkeypatch.setenv(var, str(tmp_path / value))
        seen.add(_REAL_LOCK_DIR())
    (folder,) = seen
    assert tmp_path not in folder.parents


def test_a_store_under_another_mi_home_is_refused_while_one_runs(capsys, keychain, monkeypatch,
                                                                 tmp_path):  # fmt: skip
    monkeypatch.setenv("MI_HOME", str(tmp_path / "first-install"))
    with keyring.item_lock("keychain://mi/railway"):
        monkeypatch.setenv("MI_HOME", str(tmp_path / "second-install"))
        code, _, err = run(capsys, *STORE)
    assert code == 1 and "already storing" in err, err
    assert keychain.calls() == []


# ------------------------------------------------ --store: review round 9 (Codex)


def test_the_last_config_check_and_the_append_hold_the_config_lock(capsys, keychain,
                                                                    monkeypatch):  # fmt: skip
    # two setups of one name for different items hold different item locks: without a
    # lock on the config, both could pass its last check and both append, leaving two
    # [secrets.NAME] tables and a config that won't load
    real, seen = keyring.not_addable, []

    def spy(cfg_file, block):
        try:
            with keyring.config_lock(cfg_file, wait=False):
                seen.append("free")
        except keyring.Busy:
            seen.append("held")
        return real(cfg_file, block)

    monkeypatch.setattr(keyring, "not_addable", spy)
    code, _, err = run(capsys, *STORE)
    assert code == 0, err
    assert seen == ["free", "held"]  # the check before storing needs none; the last holds it


def test_a_plain_secrets_add_holds_the_config_lock_too(capsys, monkeypatch):
    # a lock works only if every writer takes it: a plain add between --store's last
    # check and its append would write the name twice, or drop that registration
    real, seen = keyring.not_addable, []

    def spy(cfg_file, block):
        try:
            with keyring.config_lock(cfg_file, wait=False):
                seen.append("free")
        except keyring.Busy:
            seen.append("held")
        return real(cfg_file, block)

    monkeypatch.setattr(keyring, "not_addable", spy)
    _write_config('[secrets.github]\nref = "op://P/GitHub/token"\n')
    code, _, err = run(capsys, "secrets", "add", "npm", "--op", "op://P/npm/token")
    assert code == 0, err
    assert seen == ["held"]
    assert set(tomllib.loads(_config())["secrets"]) == {"github", "npm"}


def test_init_writes_the_config_under_its_lock(capsys, monkeypatch):
    # every config writer takes the lock: init writes only a missing file (or with
    # --force), and an add that created it meanwhile would otherwise be overwritten
    real, seen = config.render_template, []

    def spy(**kw):
        try:
            with keyring.config_lock(get_paths().config_file, wait=False):
                seen.append("free")
        except keyring.Busy:
            seen.append("held")
        return real(**kw)

    monkeypatch.setattr(config, "render_template", spy)
    code, out, _ = run(capsys, "init", "--yes", "--backend", "ollama", "--model", "qwen3.5:2b")
    assert code == 0, out
    assert seen == ["held"]


def test_init_force_that_cant_write_keeps_the_old_config(capsys, monkeypatch):
    _write_config("# mine\n")

    def full(*a):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "replace", full)
    code, _, err = run(
        capsys, "init", "--yes", "--force", "--backend", "ollama", "--model", "qwen3.5:2b"
    )
    assert code == 1 and err.splitlines()[-1].startswith("mi: no space left on device")
    assert _config() == "# mine\n"


# ------------------------------------------------ secrets rotate (ask-for-a-key K2.3)

ROTATE = ("secrets", "rotate", "railway")
KEPT = '[secrets.railway]\nref = "keychain://mi/railway"\nallow_urls = ["https://a.example/"]\n'


def test_rotate_replaces_the_value_and_leaves_the_config(capsys, keychain):
    _write_config(KEPT)
    keychain.db.write_text(json.dumps({"mi/railway": "the-old-value"}))
    code, out, err = run(capsys, *ROTATE)
    assert code == 0, err
    assert keychain.items() == {"mi/railway": keychain.typed} and _config() == KEPT
    assert keychain.typed not in out + err and "secrets test railway --url" in out


def test_a_rotation_that_cant_be_read_back_is_in_the_history(capsys, keychain, monkeypatch):
    _write_config(KEPT)
    monkeypatch.setenv("FAKE_KEYCHAIN_FAIL", "read")
    code, _, err = run(capsys, *ROTATE)
    assert code == 1 and "read back" in err
    assert _outcomes() == [("replaced", "verify_failed")]


def test_rotate_names_what_else_reads_the_item(capsys, keychain):
    _write_config(KEPT + '[secrets.twin]\nref = "keychain://mi/railway"\n')
    code, out, _ = run(capsys, *ROTATE)
    assert code == 0 and "secrets.twin" in out


@pytest.mark.parametrize("text, says", [
    ("", "no secret named"), ('[secrets.railway]\nref = "op://P/R/token"\n', "1Password"),
    ('[secrets.railway]\nref = "keychain://railway"\n', "isn't one keychain item"),
])  # fmt: skip
def test_rotate_changes_only_one_keychain_item(capsys, keychain, text, says):
    _write_config(text)
    code, _, err = run(capsys, *ROTATE)
    assert code == 2 and says in err and keychain.calls() == []


def test_rotate_needs_a_terminal(capsys, keychain, monkeypatch):
    _write_config(KEPT)
    monkeypatch.setattr("sys.stdin", io.StringIO("piped"))
    code, _, err = run(capsys, *ROTATE)
    assert code == 2 and "terminal" in err and keychain.calls() == []
