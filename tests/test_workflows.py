"""A workflow that names a test that isn't there any more fails once a week, or at a release. This says so at once."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"


@pytest.mark.skipif(not (ROOT / ".github").exists(), reason="a source package has no workflows")
def test_the_real_servers_run_before_a_release_and_have_each_of_their_tests():
    text = (WORKFLOWS / "real-servers.yml").read_text(encoding="utf-8")
    run = re.findall(r"uv run pytest -q (tests/\S+)", text)
    assert len(run) == 3 and [name for name in run if not (ROOT / name).exists()] == []
    # and the matrix starts each of them
    (servers,) = re.findall(r"^        server: \[(.*)\]$", text, re.M)
    assert servers.split(", ") == re.findall(r"if: matrix.server == '(\w+)'", text)
    release = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
    assert "uses: ./.github/workflows/real-servers.yml" in release
    (needs,) = re.findall(r"^  build:\n    needs: \[(.*)\]$", release, re.M)
    assert "real-servers" in needs.split(", ")
