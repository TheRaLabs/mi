"""Nothing in a file or in an answer may hold up the scan or the hook: the time of each search grows with
the text and no faster. Past its 10 seconds Claude Code goes on without the hook, so a text made to
be slow would get the key beside it through."""

import re
import time
from collections import Counter
from re import _parser

import pytest

from mi_bot import hooking, keyshapes, scrub

BEGIN = b"-----BEGIN PRIVATE KEY-----"
# (what it starts with, what is repeated, what it ends with): long runs of what a pattern repeats, alone
# and mixed, after what gets the pattern going
TEXTS = [
    (start, unit, end)
    for start in (b"", BEGIN, BEGIN + b"AAAA", BEGIN + b"\\nAAAA", b'token: "', b"api_key: ")
    for unit in (b"\\", b"\\n", b"\n", b" ", b"\\u0030", b"/", b"\\/", b"A", b"-", b"+", b"\n-", b"\n+A",
                 b"\\\\\\n", b"\n1\t", b"\\a", b"\t", b".", b"a.", b"<")
    for end in (b"", b"u0030", b"!")
] + [
    (b"", unit, b"")
    for unit in (
        BEGIN, BEGIN + b"\n", BEGIN + b"\\", b"PRIVATE KEY-----a: ", b"a: ", b"token", b"token:", b"token=", b"<token>",
        b"<token> ", b"token>", b"<a>", b"token><a>", b"bearer ", b"bearer <b>", b"Authorization: Bearer ", b"api_key,", b"--token ",
        b"ghs_", b"ghs_aaaaaaaaaaaaaaaaaaaa.", b"glpat-", b"pypi-AgEIcHlwaS5vcmc", b"ops_eyJ", b"xoxb-1", b"sk-", b"SG.",
        b"AKIA" + b"B" * 16 + b" ", b"secret_access_key ", b"secret_access_key=\\", b":AA", b"dapi", b"hooks.slack.com/services/",
        b"%41", b"token%", b"token:%a", b"token: a.", b"token: A_", b"password is ", b"secret\\\\",
    )
]  # fmt: skip
SEARCHES = {
    "find": keyshapes.find,
    "find_named": keyshapes.find_named,
    "hide": lambda data: hooking.hide(data.decode(), Counter()),
}


def seconds(search, data: bytes) -> float:
    started = time.process_time()
    search(data)
    return time.process_time() - started


def slow(search, start: bytes, unit: bytes, end: bytes) -> bool:
    """Whether four times the text takes far more than four times as long."""
    small, big = (start + unit * (size // len(unit)) + end for size in (6_000, 24_000))
    if (took := seconds(search, big)) < 0.1:  # a quadratic one takes far more
        return False
    return min(took, seconds(search, big)) > 8 * min(seconds(search, small) for _ in range(3))


@pytest.mark.parametrize("name", SEARCHES)
def test_no_text_is_slow(name):
    assert [text for text in TEXTS if slow(SEARCHES[name], *text)] == []


def unlimited(tree) -> bool:
    """Whether a parsed pattern has a `*`, a `+` or a `{3,}` anywhere."""
    for what, how in tree:
        if what in (_parser.MAX_REPEAT, _parser.MIN_REPEAT, _parser.POSSESSIVE_REPEAT):
            if how[1] == _parser.MAXREPEAT or unlimited(how[2]):
                return True
        elif what is _parser.BRANCH:
            if any(unlimited(one) for one in how[1]):
                return True
        elif isinstance(how, tuple) and any(
            isinstance(one, _parser.SubPattern) and unlimited(one) for one in how
        ):
            return True
    return False


def test_every_repeat_in_a_pattern_has_a_limit():
    """The rule that keeps a search from taking the square of a text's length, for patterns that are
    added later too. _REFERENCE looks at one value, of 4,096 letters at most."""
    patterns = {name: p for name, p in vars(keyshapes).items() if isinstance(p, re.Pattern)}
    patterns |= {f"{s.prefixes}": s.rest for s in keyshapes._SHAPES}
    patterns |= {f"mark {i}": mark for i, mark in enumerate(keyshapes._MARKS)}
    patterns["the hook's labels"] = hooking._LABEL
    assert unlimited(_parser.parse("a(b|c(?=d*))")) and not unlimited(_parser.parse("a{1,3}(b|c?)"))
    found = {name for name, p in patterns.items() if unlimited(_parser.parse(p.pattern, p.flags))}
    # (in a label's pattern: spaces after a word that is a label, and the value itself, which the
    # next search begins after)
    assert found == {"_REFERENCE", "the hook's labels"}


def test_the_hooks_labels_are_the_scrubbers():
    """hooking.py uses scrub.py's pattern with a limit on the tags after a label, so that one changed there is
    noticed here."""
    assert hooking.TAGS in scrub._LABELLED.pattern
    for text in ("API key: <code>k3j9x0abq7ze</code>", "token=k3j9x0abq7ze", "<SecretKey>k3j9x0abq7ze",
                 "Client secret: <td> <b>k3j9x0abq7ze", "Bearer k3j9x0abq7ze"):  # fmt: skip
        assert hooking.hide(text, Counter()) == text.replace("k3j9x0abq7ze", "[REDACTED]")
