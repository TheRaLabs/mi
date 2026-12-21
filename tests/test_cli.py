import json
import os
import sys
import tomllib
from pathlib import Path

import pytest

from mi_bot import cli, config, installer, registry
from mi_bot.paths import get_paths


def run(capsys, *argv):
    code = cli.main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def test_version_and_help(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--version"])
    assert "mi 0.1.0" in capsys.readouterr().out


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
    assert all(u.startswith(PROJECT_URL + "/") or u == PROJECT_URL for u in urls.values())
    assert f'homepage "{PROJECT_URL}"' in (root / "packaging/homebrew/mi-subagent.rb").read_text()


def test_every_install_line_names_the_published_distribution(capsys, monkeypatch):
    # PyPI refused the first name as too similar to an existing project, so the name was
    # changed once already. Every line that tells someone what to install must follow it.
    import re
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    project = tomllib.loads((root / "pyproject.toml").read_text())["project"]
    name = project["name"]
    assert project["scripts"][name] == "mi_bot.cli:main"  # so that `uvx NAME` runs mi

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


def test_run_without_setup_says_what_to_do(capsys):
    code, out, _ = run(capsys, "run", "say hi")
    result = json.loads(out)
    assert code == 3 and result["status"] == "needs_user" and "mi init" in result["summary"]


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

    monkeypatch.setattr(cli.getpass, "getpass", getpass)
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
    monkeypatch.setattr(confirm, "os_command_prompt", lambda label, text: seen.append(text) or "v")
    assert cli._prompt_command("KEY", "the text") == "v" and seen == ["the text"]


def test_an_agents_service_asks_for_a_typed_value_in_the_os_dialog():
    from fakes.model import ScriptedRuntime
    from mi_bot import confirm
    from mi_bot.service import Service

    svc = Service(config.parse({}), runtime=ScriptedRuntime([]), stores={})
    assert svc.runner.prompt_command is confirm.os_command_prompt  # MCP and HTTP
