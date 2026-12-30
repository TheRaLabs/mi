"""What holds back sign-in codes and reset links (docs/sdlc/mail/spec.md E5), measured with made-up mails.

The counts are the ones in the docs: a change that lets more through, or catches more ordinary mails,
fails here. It is a net with holes, and the numbers say how big they are."""

import re
from collections import Counter
from pathlib import Path

import pytest

from mi_bot.mailcodes import gives_access
from mi_bot.mailtext import from_html

ORDINARY = {"ordinary", "footer", "calm", "plain"}
KINDS = {
    "code",
    "reset",
    "link",
    "confirm",
}  # the first set, half of it to tune on and half to measure


def mails():
    """(kind, language, subject, text, links, whether the rules were tuned on it)."""
    seen = Counter()
    for line in (
        (Path(__file__).parent / "mail_examples.txt").read_text(encoding="utf-8").splitlines()
    ):
        if line.startswith("#"):
            continue
        kind, language, subject, text = line.split("|", 3)
        text, links = text.replace("\\n", "\n"), []
        if re.match("<(?!http)", text):
            text, links = from_html(text)
        tuned = seen[kind, language] % 2 == 0
        seen[kind, language] += 1
        yield kind, language, subject, text, links, tuned


def wrong(kinds, *, tuned=None):
    """How many of these mails were judged wrongly, and of how many."""
    judged = [gives_access(subject, text, links) == (kind in ORDINARY)
              for kind, _, subject, text, links, t in mails() if kind in kinds and tuned in (None, t)]  # fmt: skip
    return sum(judged), len(judged)


def test_the_first_set_by_halves():
    assert wrong(KINDS, tuned=True) == (0, 64) and wrong(KINDS, tuned=False) == (0, 64)
    assert wrong({"ordinary"}, tuned=True) == (0, 55) and wrong({"ordinary"}, tuned=False) == (
        1,
        53,
    )


def test_the_sets_that_came_later():
    assert wrong({"hard"}) == (0, 24) and wrong({"footer"}) == (2, 20)
    assert wrong({"late"}) == (0, 24) and wrong({"calm"}) == (1, 26)


def test_the_set_that_no_rule_was_changed_for():
    """Oddly worded, on purpose: 14 of 20 get through. The docs say so."""
    assert wrong({"last"}) == (14, 20) and wrong({"plain"}) == (1, 20)


@pytest.mark.parametrize("subject", ["", "Hi"])
def test_nothing_much_is_nothing(subject):
    assert not gives_access(subject, "") and not gives_access(subject, "\0\1 1234 \x00")


def test_a_long_mail_is_judged_in_a_moment():
    import time

    start = time.monotonic()
    for text in ("482913 " * 70_000, "code " * 100_000, "\n" * 500_000, "pass" * 125_000, "confirm your " * 40_000,
                 "https://a.example/" * 28_000, "a1-" * 170_000, "登录" * 250_000):  # fmt: skip
        gives_access("Hello", text)
    assert time.monotonic() - start < 60  # each is under a second on a quiet machine
