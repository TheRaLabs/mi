import json
import tomllib

import pytest

from mi_bot import cli, installer, registry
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
    assert f'homepage "{PROJECT_URL}"' in (root / "packaging/homebrew/mi-bot.rb").read_text()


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


def test_config_error_is_reported(capsys, tmp_path, monkeypatch):
    bad = tmp_path / "bad.toml"
    bad.write_text('[server]\nhost = "0.0.0.0"\n')
    with pytest.raises(SystemExit):
        cli.main(["--config", str(bad), "secrets", "list"])
    assert "loopback" in capsys.readouterr().err
