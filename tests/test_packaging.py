"""What the published sdist and wheel contain, computed by hatchling's own builders.

Hatchling's default sdist ships every file that isn't gitignored, tracked or not, so a
local build would sweep in a stray .env, another worktree or eval output. These tests plant
that junk next to a minimal project that uses the real pyproject.toml, and check that only
the allowlisted files would ship.
"""

import shutil
from pathlib import Path, PurePath

import pytest

hatchling = pytest.importorskip("hatchling.builders.sdist")
from hatchling.builders.sdist import SdistBuilder  # noqa: E402
from hatchling.builders.wheel import WheelBuilder  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent

SHIPPED = {
    "pyproject.toml",
    "README.md",
    "server.json",
    "LICENSE",
    "SECURITY.md",
    "THREAT_MODEL.md",
    "CONTRIBUTING.md",
    "src/mi_bot/__init__.py",
    "src/mi_bot/registry.toml",
    "src/mi_bot/evals/tasks.jsonl",
    "tests/conftest.py",
    "tests/fakes/model.py",
    "scripts/aggregate_results.py",
    "packaging/README.md",
    "packaging/homebrew/formula.rb",
}
JUNK = {
    ".env",
    ".env.local",
    "tests/.env",
    "src/mi_bot/.env",
    "src/mi_bot/__pycache__/agent.cpython-313.pyc",
    "tests/__pycache__/conftest.cpython-313.pyc",
    ".claude/worktrees/other/src/mi_bot/agent.py",
    ".venv/lib/site.py",
    "evals/results/model__host.json",
    "evals/RESULTS.md",
    "docs/sdlc/v0.1/spec.md",
    ".github/workflows/release.yml",
    "AGENTS.md",
    "CLAUDE.md",
    "REVIEW.md",
    "Makefile",
    "uv.lock",
    "notes.txt",
    "dist/old.tar.gz",
}


def shipped(builder) -> set[str]:
    # distribution_path uses the OS separator; archive members (and these sets) use "/"
    return {PurePath(f.distribution_path).as_posix() for f in builder.recurse_included_files()}


@pytest.fixture
def project(tmp_path):
    shutil.copy(ROOT / "pyproject.toml", tmp_path / "pyproject.toml")
    for rel in (SHIPPED | JUNK) - {"pyproject.toml"}:
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("x\n")
    return tmp_path


def test_the_sdist_ships_the_allowlist_and_no_local_junk(project):
    assert shipped(SdistBuilder(str(project))) == SHIPPED


def test_the_wheel_ships_the_package_alone(project):
    assert shipped(WheelBuilder(str(project))) == {
        "mi_bot/__init__.py",
        "mi_bot/registry.toml",
        "mi_bot/evals/tasks.jsonl",
    }


def test_every_readme_link_works_on_the_pypi_page():
    # The README is the PyPI project page, where `./THREAT_MODEL.md` resolves under
    # pypi.org and 404s. In-page anchors are fine: PyPI's renderer gives headings ids.
    import re

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    links = re.findall(r"\]\(([^)\s]+)", readme) + re.findall(r'(?:src|href)="([^"]+)"', readme)
    assert links
    assert [link for link in links if not link.startswith(("https://", "#"))] == []


def test_every_link_between_the_docs_has_its_place():
    import re

    def anchors(page) -> set[str]:
        text = re.sub(r"^```.*?^```", "", page.read_text(encoding="utf-8"), flags=re.S | re.M)
        heads = re.findall(r"^#+ (.*)$", text, re.M)
        return {re.sub(r"[^\w\- ]", "", head.lower()).replace(" ", "-") for head in heads}

    here = "https://github.com/TheRaLabs/mi/blob/main/"
    pages = [*ROOT.glob("*.md"), *(ROOT / "docs").glob("*.md")]
    if not (ROOT / "docs").exists():
        pytest.skip("an sdist has no docs")
    broken = []
    for page in pages:
        for link in re.findall(r"\]\(([^)\s]+)\)", page.read_text(encoding="utf-8")):
            path, _, anchor = link.removeprefix(here).partition("#")
            if path.startswith(("http://", "https://")):
                continue
            to = page if not path else (ROOT if link.startswith(here) else page.parent) / path
            if not to.exists() or (anchor and to.suffix == ".md" and anchor not in anchors(to)):
                broken.append(f"{page.name}: {link}")
    assert broken == []


def test_the_real_sdist_holds_what_its_own_tests_read():
    # test_cli reads pyproject, the README and the formula; test_eval_runner runs a script.
    name = __import__("tomllib").loads((ROOT / "pyproject.toml").read_text())["project"]["name"]
    files = shipped(SdistBuilder(str(ROOT)))
    needed = {
        "pyproject.toml",
        "README.md",
        f"packaging/homebrew/{name}.rb",
        "scripts/aggregate_results.py",
        "tests/conftest.py",
        "src/mi_bot/registry.toml",
    }
    assert needed <= files
    assert not any(f.startswith(("evals/", "docs/", ".github/", ".claude/")) for f in files)
