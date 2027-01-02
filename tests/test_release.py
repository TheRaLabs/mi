"""The release workflow's own checks (.github/workflows/release.yml), run as it runs them."""

import importlib.util
import io
import json
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
CHECK = ROOT / "scripts" / "check_release.py"
VERSION = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]


def check(*argv):
    proc = subprocess.run(
        [sys.executable, str(CHECK), *argv], capture_output=True, text=True, check=False
    )
    return proc.returncode, proc.stdout + proc.stderr


def project(root, pyproject_version, module_version, name="mi-subagent"):
    (root / "src/mi_bot").mkdir(parents=True)
    (root / "pyproject.toml").write_text(
        f'[project]\nname = "{name}"\nversion = "{pyproject_version}"\n'
    )
    (root / "src/mi_bot/__init__.py").write_text(f'"""mi."""\n\n__version__ = "{module_version}"\n')
    listing = json.loads((ROOT / "server.json").read_text())
    listing["version"] = listing["packages"][0]["version"] = pyproject_version
    (root / "server.json").write_text(json.dumps(listing))
    readme = (ROOT / "README.md").read_text()  # whose note is about the version of this checkout
    (root / "README.md").write_text(
        readme.replace(f"PyPI, {VERSION},", f"PyPI, {pyproject_version},")
    )
    return root


def test_the_tag_for_this_checkout_passes():
    assert check(f"v{VERSION}") == (0, f"ok  v{VERSION}\n")


@pytest.mark.parametrize("tag", ["v9.9.9", VERSION, f"v{VERSION}.post1", f"release-{VERSION}"])
def test_a_tag_that_names_another_version_is_refused(tag):
    code, out = check(tag)
    assert code == 1 and f"tag {tag} " in out and VERSION in out


def test_a_module_version_left_behind_is_refused(tmp_path):
    root = project(tmp_path, "0.2.0", "0.1.0")
    code, out = check("v0.2.0", "--root", str(root))
    assert code == 1 and "mi_bot.__version__ is 0.1.0" in out


@pytest.mark.parametrize(
    ("change", "complaint"),
    [
        (lambda s: s.update(version="0.1.0"), "server.json is 0.1.0"),
        (lambda s: s["packages"][0].update(version="0.1.0"), "lists mi-subagent 0.1.0"),
        (lambda s: s["packages"][0].update(identifier="mi-bot"), "lists mi-bot 0.2.0"),
        (lambda s: s.update(name="io.github.theralabs/mi"), "README.md has no `mcp-name:"),
    ],
)
def test_a_registry_listing_that_disagrees_is_refused(tmp_path, change, complaint):
    root = project(tmp_path, "0.2.0", "0.2.0")
    assert check("v0.2.0", "--root", str(root))[0] == 0
    listing = json.loads((root / "server.json").read_text())
    change(listing)
    (root / "server.json").write_text(json.dumps(listing))
    code, out = check("v0.2.0", "--root", str(root))
    assert code == 1 and complaint in out


def test_the_ownership_marker_must_end_where_the_name_does(tmp_path):
    root = project(tmp_path, "0.2.0", "0.2.0")
    readme = (root / "README.md").read_text()
    marker = "mcp-name: io.github.TheRaLabs/mi"
    (root / "README.md").write_text(readme.replace(marker, marker + "-old"))
    code, out = check("v0.2.0", "--root", str(root))
    assert code == 1 and "README.md has no" in out


def test_a_readme_that_says_what_the_last_version_lacks_is_refused(tmp_path):
    root = project(tmp_path, "0.2.0", "0.2.0")
    note = "The version on PyPI, {}, doesn't have these yet"
    for version, code in (("0.2.0", 0), ("0.1.0", 1)):
        text = (ROOT / "README.md").read_text().split("**The version on PyPI")[0]
        (root / "README.md").write_text(f"{text}\n{note.format(version)}\n")
        got, out = check("v0.2.0", "--root", str(root))
        assert got == code and ("take that out" in out) == bool(code)


def plugin(root, says, wants, locks):
    (root / "plugins/mi/.claude-plugin").mkdir(parents=True, exist_ok=True)
    (root / "plugins/mi/.claude-plugin/plugin.json").write_text(json.dumps({"version": says}))
    (root / "plugins/mi/pyproject.toml").write_text(
        f'[project]\nname = "mi-plugin"\ndependencies = ["mi-subagent{wants}"]\n'
    )
    (root / "plugins/mi/uv.lock").write_text(
        f'[[package]]\nname = "mi-subagent"\nversion = "{locks}"\n'
    )


@pytest.mark.parametrize(
    ("says", "wants", "locks", "complaint"),
    [
        ("0.1.0", "==0.1.0", "0.1.0", ""),  # the release before: PyPI has no 0.2.0 yet
        ("0.2.0", "==0.2.0", "0.2.0", ""),
        ("0.0.9", "==0.0.9", "0.0.9", "plugins/mi runs 0.0.9, not 0.1.0"),
        ("0.1.0", "==0.1.0", "0.0.9", "make them one"),
        ("0.1.0", "==0.0.9", "0.1.0", "make them one"),
        ("0.0.9", "==0.1.0", "0.1.0", "make them one"),
        ("0.1.0", ">=0.1.0", "0.1.0", "make them one"),
    ],
)
def test_a_plugin_left_behind_is_refused(tmp_path, says, wants, locks, complaint):
    root = project(tmp_path, "0.2.0", "0.2.0")
    (root / "CHANGELOG.md").write_text(
        "## Unreleased\n\n## 0.2.0 (x)\n\n## 0.1.0 (x)\n\n## 0.0.9 (x)\n"
    )
    plugin(root, says, wants, locks)
    code, out = check("v0.2.0", "--root", str(root))
    assert code == bool(complaint) and complaint in out


def test_a_plugin_stays_on_the_release_before_a_yanked_one(tmp_path):
    root = project(tmp_path, "0.2.0", "0.2.0")
    plugin(root, "0.0.9", "==0.0.9", "0.0.9")
    for note, code in (("", 1), (", yanked", 0)):
        (root / "CHANGELOG.md").write_text(f"## 0.2.0 (x)\n\n## 0.1.0 (x{note})\n\n## 0.0.9 (x)\n")
        assert check("v0.2.0", "--root", str(root))[0] == code


def test_dist_must_hold_exactly_this_versions_sdist_and_wheel(tmp_path):
    root = project(tmp_path / "repo", "0.2.0", "0.2.0")
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / ".gitignore").write_text("*\n")  # uv build writes this; dotfiles are not dist files
    (dist / "mi_subagent-0.2.0.tar.gz").write_bytes(b"")
    args = ("v0.2.0", "--root", str(root), "--dist", str(dist))
    code, out = check(*args)
    assert code == 1 and "mi_subagent-0.2.0-py3-none-any.whl" in out  # the wheel is missing

    (dist / "mi_subagent-0.2.0-py3-none-any.whl").write_bytes(b"")
    assert check(*args)[0] == 0

    (dist / "mi_subagent-0.1.0-py3-none-any.whl").write_bytes(b"")  # a stale build
    code, out = check(*args)
    assert code == 1 and "mi_subagent-0.1.0-py3-none-any.whl" in out


# scripts/pin_registry.py: unauthenticated, api.github.com rate-limits the shared runner IP
# (the weekly check failed that way on 2026-12-14), so a release gate on it would flake.


@pytest.fixture
def pin_registry(monkeypatch):
    spec = importlib.util.spec_from_file_location("pin_registry", ROOT / "scripts/pin_registry.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    sent = []

    class Response(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def urlopen(req, timeout):
        sent.append(req)
        return Response(b"{}")

    monkeypatch.setattr(module.urllib.request, "urlopen", urlopen)
    return module, sent


def test_the_pin_check_sends_the_actions_token_to_the_github_api_only(pin_registry, monkeypatch):
    module, sent = pin_registry
    monkeypatch.setenv("GITHUB_TOKEN", "ghs_test-token")
    module.get("https://api.github.com/repos/ggml-org/llama.cpp/releases/tags/b1")
    module.get("https://huggingface.co/api/models/org/model")
    github, hugging_face = sent
    assert github.get_header("Authorization") == "Bearer ghs_test-token"
    assert "Authorization" not in github.headers  # unredirected: never carried to a redirect
    assert not hugging_face.has_header("Authorization")


def test_the_pin_check_sends_no_token_when_none_is_set(pin_registry, monkeypatch):
    module, sent = pin_registry
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    module.get("https://api.github.com/repos/ggml-org/llama.cpp/releases/tags/b1")
    assert not sent[0].has_header("Authorization")
