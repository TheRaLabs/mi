"""The guides are also a website: GitHub Pages builds docs/ with Jekyll (docs/_config.yml). What reads well on
GitHub can break there without an error, so each rule here is one that did, or would."""

import re
from pathlib import Path

import pytest

DOCS = Path(__file__).parent.parent / "docs"
CONFIG = (DOCS / "_config.yml").read_text(encoding="utf-8")
LEFT_OUT = re.search(r"^exclude: \[(.*?)\]", CONFIG, re.M).group(1).split(", ")
PAGES = [p for p in sorted(DOCS.glob("*.md")) if p.name not in LEFT_OUT]


@pytest.mark.parametrize("page", PAGES, ids=lambda p: p.name)
def test_a_guide_works_as_a_web_page(page):
    text = page.read_text(encoding="utf-8")
    assert f"path: {page.name}}}" in CONFIG, "give it a title and a description in docs/_config.yml"
    # Jekyll takes double braces for its own code, and leaves out what is between them.
    if "{{" in text:
        assert text.index("{% raw %}") < text.index("{{") and text.rindex("}}") < text.index(
            "{% endraw %}"
        )
    for link in re.findall(r"\]\(([^)#\s]+)", text):
        if not link.startswith(("http", "mailto:")):
            assert not link.startswith("../") and link.split("/")[0] not in LEFT_OUT, (
                f"not on the website: {link}"
            )


def test_every_guide_is_listed_on_the_front_page():
    front = (DOCS / "index.md").read_text(encoding="utf-8")
    assert [p.name for p in PAGES if p.name != "index.md" and f"]({p.name})" not in front] == []
