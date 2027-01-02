"""What a site, a program, a server or an agent writes may not hold mi up: the time of each search grows
with the text and no faster. A pattern of Python's `re` can't be stopped once it runs, and everyone
else's tasks wait for it, so neither the deadline nor a cancel helps (test_answers.py has the values)."""

import dataclasses
import html.parser
import importlib
import json
import random
import re
import time
from collections import Counter
from pathlib import Path
from re import _parser
from urllib.parse import unquote_plus

import pytest
from test_call_api import call, key

from fakes.model import act
from fakes.site import Site, service
from mi_bot import (
    attaching,
    attaching_site,
    confirm,
    graphql,
    hooking,
    keyshapes,
    mail,
    mailcodes,
    mailing,
    mailtext,
    scrub,
)
from mi_bot.scrub import REDACTED, Scrubber
from mi_bot.tools import forms, web

SOURCE = Path(scrub.__file__).parent

# what the patterns repeat, alone and mixed. Each was slow, or is what a pattern goes on over
UNITS = [
    "<token>", "<token> ", "<b><token>", "token>", "token:", "token   ", "token is ", "token: API ", "token:a:", "Bearer token ", "Bearer ", "Bearer <b>", "api key<b> ", "secret='",
    " ", "\n", "<", "<a>", "<a ", '"', '\\"', "\\", "\\u0061", "%25", "%3", "&", "&amp;", "&#", "a=b&", "=", "a/", "/", "a.", "a-", "A", "aB",
    "eyJa.", "a.b.c.", "1", "{{secret:", "{{ secret : a", "=3D", "\u200b", "\u00e9", "<!--", "<![CDATA[", "<title>a<b>", "<label for=x>a", "query Q @a ", "@a(b:1) ", "{a} ", '"""', "web-", "a1b-", "12-", "bcdfg-",
    "password ", "your code ", "Passwort", "\u767b\u5f55", "a\u0300\u0316", "\ufdfa", "<b><p>", "<style>.a{", "<a@b.c>,", "(", "=?utf-8?q?=C3?= ",
]  # fmt: skip
SEARCHES = {
    "scrub_text": lambda text: Scrubber().scrub_text(text),
    "whole_tail": lambda text: Scrubber().whole_tail(text),
    "is_credential": scrub.is_credential,
    "is_label": scrub.is_label,
    "html_text": web.html_text,
    "parse_forms": lambda text: forms.parse_forms("<form>" + text, "https://a.test/"),
    "a page's fields": lambda text: forms.parse_forms(
        f"<form>{text}" + "<input id=x name=a>" * (len(text) // 20), "https://a.test/"),
    "broken_placeholder": web.broken_placeholder,
    "a name in a URL": lambda text: web._alike("api_key", text + "%35"),
    "a name in a body": lambda text: web.overrides_method("https://a.test/", {}, text.encode()),
    "JSON that isn't": web._usual_escapes,
    "a form or not": web._URLENCODED.match,
    "a GraphQL query": lambda text: graphql.not_a_read(
        "https://a.test/", {"Content-Type": "application/json"}, json.dumps({"query": text}).encode()),
    "a dialog's lines": lambda text: confirm._lines(confirm._escaped(text), "", words=True),
    "a server's message": lambda text: attaching._TOKEN.sub("", text + "\\"),
    "and one that is JSON": lambda text: attaching._TOKEN.sub("", json.dumps([text, text])),
    "a mail's text": mailtext.tidy,
    "a mail's page": mailtext.words_of,
    "a mail's header": lambda text: mailtext.header_text(text.encode()),
    "a mail's addresses": lambda text: mailtext.people(text.encode()),
    "a mail with a code, or not": lambda text: mailcodes.gives_access("Hi", text, []),
    "and in its subject": lambda text: mailcodes.gives_access(text, "", []),
    "and in its link": lambda text: mailcodes.gives_access("", "", [f"https://a.example/{text}"]),
    "the words of a mail": mailing._folded,
    "a mail server's answer": lambda text: mail._fetched(
        mail.Answer([b"* 1 FETCH (UID 1 " + text.encode() + b")"])),
    "a stream of events": lambda text: attaching_site.Events(bool)(f"data: {text}\ndata:".encode()),
    "an argument in a header": lambda text: attaching_site._encoded(f"a{text}\n"),
}  # fmt: skip


PAGES = ("html_text", "parse_forms", "a page's fields")


def pythons_own(text: str) -> None:
    """Older Pythons' own parser takes the square of some pages, `<a <a <a` for one. mi can't change that,
    but it looks at the clock between two steps of it (`test_a_page_that_python_is_slow_over...`)."""
    parser = html.parser.HTMLParser()
    parser.feed(text)
    parser.close()


def seconds(search, text: str) -> float:
    started = time.process_time()
    search(text)
    return time.process_time() - started


def on_average(search, text: str) -> float:
    """Over a tenth of a second at least: Windows' clock goes on 64 times a second, so once says little."""
    times, started = 0, time.process_time()
    while (took := time.process_time() - started) < 0.1:
        search(text)
        times += 1
    return took / times


def grows_too_fast(search, small: str, big: str) -> bool:
    """Whether four times the text takes over eight times as long. A machine that others use too makes a run
    slower and never faster, so the best of five counts."""
    took = min(seconds(search, big) for _ in range(5))
    return took > 0.1 and took > 8 * on_average(search, small)


@pytest.mark.parametrize("name", SEARCHES)
def test_no_text_is_slow(name):
    """Four times the text takes about four times as long. What takes the square of it takes 16."""
    found, search = [], SEARCHES[name]
    for unit in UNITS:
        small, big = (unit * (size // len(unit)) for size in (6_000, 24_000))
        if (took := seconds(search, big)) > 0.1:
            grows = grows_too_fast(search, small, big)
            if grows and not (name in PAGES and seconds(pythons_own, big) > took / 4):
                found.append((unit, round(took, 2)))
    assert found == []


# What `mi scan` reads and the hook of Claude Code gets, in keyshapes.py. Past its 10 seconds Claude Code goes
# on without the hook, so a text made to be slow would get the key beside it through.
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
HIDERS = {  # the two that go by labels, which have one rule
    "the scrubber": lambda text: Scrubber().scrub_text(text),
    "the hook": lambda text: hooking.hide(text, Counter()),
}
FINDERS = {
    "find": keyshapes.find,
    "find_named": keyshapes.find_named,
    "hide": lambda text: hooking.hide(text.decode(), Counter()),
}


@pytest.mark.parametrize("name", FINDERS)
def test_nor_is_one_for_the_scan_or_the_hook(name):
    found, search = [], FINDERS[name]
    for start, unit, end in TEXTS:
        small, big = (start + unit * (size // len(unit)) + end for size in (6_000, 24_000))
        if (took := seconds(search, big)) > 0.1:
            if grows_too_fast(search, small, big):
                found.append((start, unit, end, round(took, 2)))
    assert found == []


# ----------------------------------------------------------------------- through the front door


@pytest.fixture
def site():
    server = Site()
    yield server
    server.close()


@pytest.mark.parametrize("kind", ["text/plain", "application/json", "text/html"])
def test_a_page_of_labels_is_soon_read(site, kind):
    """300 KB of `<token>` took some four minutes, and is less than a page may have."""
    text = "<token>" * 45_000
    site.pages["/x"] = (200, {"Content-Type": kind}, {"a": text} if "json" in kind else text)
    svc = service(tok=key(site))
    started = time.process_time()
    result = call(svc, url=f"{site.base}/x")
    assert result["data"]["status"] == 200 and time.process_time() - started < 20


def test_a_redirect_to_a_name_escaped_over_and_over_is_soon_judged(site):
    """Its address may have 64 KB, and each round of reading the name took one escape off it."""
    site.pages["/x"] = (302, {"Location": f"/y?{'%3' * 25_000}%35=1"}, "")
    svc = service(tok=key(site, auth="query:api_key"))
    started = time.process_time()
    result = call(svc, url=f"{site.base}/x")
    assert result["data"]["status"] == 200 and time.process_time() - started < 20


def test_a_page_that_python_is_slow_over_ends_with_the_tasks_time(site):
    """This one takes minutes in Python 3.12.8. In a newer one it is read at once."""
    site.pages["/f"] = (200, {}, "<form>" + "<a " * 60_000)
    svc = service([act("inspect_form", args={"url": f"{site.base}/f"})], tok=key(site))
    limits = dataclasses.replace(svc.config.limits, task_seconds=5)
    svc.config = dataclasses.replace(svc.config, limits=limits)
    started = time.monotonic()
    svc.run_task({"task": "look"})
    assert time.monotonic() - started < 30


def test_a_page_whose_fields_all_have_one_long_label_is_soon_read(site):
    page = "<form>" + "<label for=x>ab" * 20_000 + "<input id=x name=a>" * 20_000 + "</form>"
    site.pages["/f"] = (200, {}, page)
    look = act("inspect_form", args={"url": f"{site.base}/f"})
    started = time.process_time()
    result = service([look], tok=key(site)).run_task({"task": "look"})
    assert result["status"] == "ok" and time.process_time() - started < 20
    form = forms.parse_forms(page, site.base)[0]
    assert sum(len(field["label"]) for field in form.fields) < 2 * len(page)


# ------------------------------------------------------------------------- and it is still right


def test_a_name_is_still_read_as_often_as_it_is_escaped():
    """As it was before, one round after another, and now in one pass."""

    def rounds(text: str) -> str:
        while (read := unquote_plus(text)) != text:
            text = read
        return text

    def alike(name: str, other: str) -> bool:
        plain = [re.sub(r"[^a-z0-9]+", "", text.casefold())
                 for text in (name, rounds(other), rounds(other).partition("[")[0])]  # fmt: skip
        return plain[0] in plain[1:]

    rng, parts = random.Random(7), ["%", "%", "2", "5", "25", "3", "%25", "%35", "%6B", "%6b", "+", "%5B", "[", "k", "K",
                                    "%C3%A9", "%E2%84%AA", "%80", "%zz", "e", "y", "%4b", "_"]  # fmt: skip
    same = 0
    for _ in range(30_000):
        other = "".join(rng.choices(parts, k=rng.randint(1, 9)))
        name = rng.choice(["k", "key", "ke", "5", rounds(other) or "k"])
        assert web._alike(name, other) == alike(name, other), other
        same += alike(name, other)
    assert same > 5_000


@pytest.mark.parametrize("hide", HIDERS.values(), ids=HIDERS)
def test_a_key_after_a_label_and_tags_is_still_hidden(hide):
    for tags in (
        "",
        "<b>",
        "</b></td> <td class='x'><code>",
        "<i>" * 32,
        "<i>" * 33,
        "<i> <b>\n" * 5_000,
        '<p class="x">' * 40,
    ):
        assert hide(f"API key: {tags}k3j9x0abq7ze") == f"API key: {tags}{REDACTED}"


@pytest.mark.parametrize("hide", HIDERS.values(), ids=HIDERS)
def test_a_label_right_after_another_still_counts(hide):
    """What the first one labels is no key, and may be the start of the next label."""
    for text in (
        "token: API key: {}", "Bearer token: {}", "password is secret: {}", "secret: token: password: {}",
        "token: <b>API key:</b> {}", "token: " + "a" * 200 + "\nAPI key: {}",
        "token: " + "a" * 5_000 + "\nAPI key: {}", "token = tokens[0], password: {}", "token: token(secret={})",
        "<i>" * 40 + "token: API key: {}",
    ):  # fmt: skip
        assert hide(text.format("k3j9x0abq7ze")) == text.format(REDACTED), text[:60]
    # with no space between them, the second label goes along with its key
    assert hide("auth_token = client_secret=k3j9x0abq7ze") == f"auth_token = {REDACTED}"
    for text in ("the token is valid", "token: token: token", "password: required, token: none"):
        assert hide(text) == text


@pytest.mark.parametrize("hide", HIDERS.values(), ids=HIDERS)
def test_nor_does_a_key_hide_the_label_that_is_stuck_to_it(hide):
    for first in (
        "k3j9x0abq7ze",
        "k3j9x0abq7ze" * 40,
        "a" * 5_000,
    ):  # a key, and what is too long for one
        for label in ("Bearer ", "API key: ", "Token="):
            text = hide(f"token: {first}{label}9f86d081884c7d65 and on")
            assert "9f86d081884c7d65" not in text and text.endswith(f"{REDACTED} and on"), label


@pytest.mark.parametrize("hide", HIDERS.values(), ids=HIDERS)
def test_the_label_may_stand_far_before_many_tags(hide):
    for label in ("API key:", "API key: ", "password is ", "Bearer ", "token =>"):
        for gap in (" ", " " * 53, "\n" + "\t" * 500):
            text = f"{label}{gap}{'<i>' * 40}"
            assert hide(f"{text}k3j9x0abq7ze") == f"{text}{REDACTED}"
    for words in (
        "No token is needed. ",
        "a tokenizer ",
        "{{secret:tok}} ",
    ):  # no label of what follows
        text = f"{words}{'<i>' * 40}k3j9x0abq7ze"
        assert hide(text) == text


@pytest.mark.parametrize("hide", HIDERS.values(), ids=HIDERS)
def test_a_key_after_many_tags_that_have_the_label_is_hidden_and_others_are_not(hide):
    for tags in (
        "<SecretKey>" + "<i>" * 40,
        "<i>" * 20 + "<SecretKey>" + "<i>" * 20,
        "<token>" * 5_000,
        '<SecretKey class="x">' + "<i>" * 40,
        "<i>" * 40 + '<b id="api-key">',
    ):
        assert hide(f"{tags}k3j9x0abq7ze") == f"{tags}{REDACTED}"
    plain = "the build " + "<i>" * 40 + "k3j9x0abq7ze"  # no label anywhere near
    assert hide(plain) == plain


def test_fields_that_share_an_id_still_share_a_label():
    page = "<form><label for=x>Street</label><input id=x name=a><input id=x name=b></form>"
    assert [f["label"] for f in forms.parse_forms(page, "")[0].fields] == ["Street", "Street"]
    # a long one whole once, and then its start
    page = page.replace("Street", "I agree " * 40)
    first, second = (f["label"] for f in forms.parse_forms(page, "")[0].fields)
    assert len(first) > 300 and second == first[: forms.SHARED_START]


# ---------------------------------------------------------------- a rule for the patterns to come

# Those that repeat without end what repeats without end itself, looked at on 2026-12-30. In each a letter
# ends the one repeat that the other can't have, so there is one way to read a text, and each is held to
# the start of the text, or begins where the last one ended.
LOOKED_AT = {
    "scrub._DOTTED_NAME", "scrub._PATH_SEGMENT", "scrub._MANY_TAGS", "scrub._KUBE_NAME", "tools.web._URLENCODED", "attaching._TOKEN",
    "agent._HOST_IN_TEXT", "asking._HOST", "graphql._READS", "mail._TOKEN", "mailing.ADDRESS", "mailtext._PIECES",
    "keyshapes._REFERENCE", "scanning._IN_A_PATH",  # on one value of 4,096 letters, and on a path
    "ids._PIECE",  # on 2026-12-31, with 400,000 characters (test_readable_ids.py). It gives nothing back
    "mailtext._ONE", "mailtext._QUOTED",  # on 2027-01-02, with 400,000 characters in 16 and 9 shapes. They give nothing back either
    "heads._LINK",  # on 2027-01-02, with 400,000 characters in 13 shapes. It gives nothing back either
}  # fmt: skip


def nested(tree, inside: bool = False) -> bool:
    """Whether a parsed pattern has a repeat without end inside another."""
    for what, how in tree:
        if what in (_parser.MAX_REPEAT, _parser.MIN_REPEAT, _parser.POSSESSIVE_REPEAT):
            endless = how[1] == _parser.MAXREPEAT
            if (endless and inside) or nested(how[2], inside or endless):
                return True
        elif what is _parser.BRANCH:
            if any(nested(one, inside) for one in how[1]):
                return True
        elif isinstance(how, tuple) and any(
            isinstance(one, _parser.SubPattern) and nested(one, inside) for one in how
        ):
            return True
    return False


def test_a_repeat_inside_a_repeat_was_looked_at():
    """Of all patterns in mi's modules: `(?:<a>\\s*)*` after a word that is in the tag too took the
    square of a page's length. One that is new here has to be tried with long texts first."""
    assert nested(_parser.parse("(?:<a>\\s*)*")) and not nested(_parser.parse("(?:<a>\\s{0,9})*b+"))
    found, patterns = set(), 0
    for file in sorted(SOURCE.rglob("*.py")):
        name = ".".join(file.relative_to(SOURCE).with_suffix("").parts)
        if name in ("__main__", "runtime.landlock", "secrets.wincred") or name.startswith("evals"):
            continue
        for what, one in vars(importlib.import_module(f"mi_bot.{name}")).items():
            for pattern in one if isinstance(one, list | tuple) else (one,):
                if isinstance(pattern, re.Pattern):
                    patterns += 1
                    if nested(_parser.parse(pattern.pattern, pattern.flags)):
                        found.add(f"{name}.{what}")
    assert patterns > 80 and found == LOOKED_AT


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


def test_every_repeat_of_keyshapes_has_a_limit():
    """The rule that keeps a search from taking the square of a text's length, for patterns that are
    added later too. _REFERENCE looks at one value, of 4,096 letters at most."""
    patterns = {name: p for name, p in vars(keyshapes).items() if isinstance(p, re.Pattern)}
    patterns |= {f"{s.prefixes}": s.rest for s in keyshapes._SHAPES}
    patterns |= {f"mark {i}": mark for i, mark in enumerate(keyshapes._MARKS)}
    assert unlimited(_parser.parse("a(b|c(?=d*))")) and not unlimited(_parser.parse("a{1,3}(b|c?)"))
    found = {name for name, p in patterns.items() if unlimited(_parser.parse(p.pattern, p.flags))}
    assert found == {"_REFERENCE"}
