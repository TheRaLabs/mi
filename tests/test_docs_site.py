"""The guides are also a website: GitHub Pages builds docs/ with Jekyll (docs/_config.yml). What reads well on
GitHub can break there without an error, so each rule here is one that did, or would."""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
DOCS = ROOT / "docs"
CONFIG = (DOCS / "_config.yml").read_text(encoding="utf-8")
LEFT_OUT = re.search(r"^exclude: \[(.*?)\]", CONFIG, re.M).group(1).split(", ")
PAGES = [p for p in sorted(DOCS.rglob("*.md")) if p.relative_to(DOCS).parts[0] not in LEFT_OUT]
UNRELEASED = re.search(
    r"^## Unreleased\n(.*?)^## ", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), re.M | re.S
).group(1)


@pytest.mark.parametrize("page", PAGES, ids=lambda p: p.name)
def test_a_guide_works_as_a_web_page(page):
    text, name = page.read_text(encoding="utf-8"), page.relative_to(DOCS).as_posix()
    values = re.search(rf"path: {re.escape(name)}}}\n +values: (.*)", CONFIG)
    assert values and re.match(r'{title: "[^"]+", description: "[^"]+"', values[1]), (
        "give it a title and a description in docs/_config.yml"
    )
    # Jekyll takes {{ and {% for its own code, and leaves out what is between them.
    body = text.replace("{% raw %}", "", 1).replace("{% endraw %}", "", 1)
    if "{{" in body or "{%" in body:
        kept = re.search(r"{% raw %}(.*){% endraw %}", text, re.S)
        assert kept and not re.search(r"{{|{%", text.replace(kept[0], "")), "see docs/env-files.md"
    for link in re.findall(r"\]\(([^)#\s]+)", text):
        if not link.startswith(("http", "mailto:")):
            assert not link.startswith("../") and link.split("/")[0] not in LEFT_OUT, (
                f"not on the website: {link}"
            )
            assert (page.parent / link).exists(), f"no such file: {link}"


def test_every_guide_is_listed_on_the_front_page():
    front = (DOCS / "index.md").read_text(encoding="utf-8")
    assert [p.name for p in PAGES if p.name != "index.md" and f"]({p.name})" not in front] == []


def test_a_guide_says_when_it_needs_what_is_not_released():
    """Whoever installs mi gets the last release, and the website shows the guides on main. So a guide that the
    changelog names under Unreleased has `unreleased` in docs/_config.yml, and a release takes those out."""
    said = re.findall(r"path: (\S+)}\n.*unreleased:", CONFIG)
    assert sorted(said) == sorted(set(re.findall(r"docs/([a-z-]+\.md)", UNRELEASED)))
