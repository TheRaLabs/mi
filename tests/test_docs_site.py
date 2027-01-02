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


def test_a_guide_says_what_is_not_released_yet():
    """The layout puts a notice on each page that has one of these words, so what matters is that the list is right.
    After a release it has to be empty, and a guide that the changelog names as new has something on it."""
    listed = re.findall(r'- {name: (.+), find: "?(.+?)"?}', CONFIG)
    guides = {p.name: p.read_text(encoding="utf-8") for p in PAGES}
    for name, find in listed:
        assert all(w in UNRELEASED for w in name.split(" --")), f"released? {name}"
        assert any(find in text for text in guides.values()), f"in no guide: {find}"
        # "mi without" has "mi with" in it, and the page would say that something isn't released
        other = [n for n, text in guides.items() if re.search(re.escape(find) + r"[a-z]", text)]
        assert other == [], f"{find} is the start of another word there, so say it differently"
    for name in set(re.findall(r"docs/([a-z-]+\.md)", UNRELEASED)):
        assert any(find in guides[name] for _, find in listed), (
            f"new in {name}, and not on the list"
        )
