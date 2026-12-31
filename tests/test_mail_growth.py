"""One mail costs no more than a mail (docs/sdlc/mail/spec.md): anybody can send one, and Python's `re` lets
nothing else run while it works. Each case is a piece that is repeated, and is measured at two sizes, in
CPU time, since a busy machine makes every other clock lie. Linear is 4 times as long for 4 times as much,
quadratic is 16."""

import time
import tracemalloc

import pytest

from mi_bot import mail, mailing, mailtext
from mi_bot.mail import Answer
from mi_bot.mailcodes import gives_access
from mi_bot.scrub import Scrubber, ScrubResult

SMALL, LARGE = 20_000, 80_000


def page(raw):
    return mailtext.from_html(raw)


def cut(raw):
    """As a mail is read: each text that a box cuts off is looked at for the start of a value."""
    known = Scrubber()
    for n in range(20):
        known.add(f"value{n}", f"made-up value {n} abcd-efgh")
    return mailtext.from_html(raw, mailing._View(known, ScrubResult()).tail)


def judge(text):
    return gives_access("Hello", text, ["https://a.example/"])


def people(text):
    return mailtext.people(text.encode())


def header(text):
    return mailtext.header_text(text.encode())


def fetched(text):
    return mail._fetched(Answer([b"* 1 FETCH (UID 1 " + text.encode() + b")"]))


def settings(text):
    return mailtext._settings([[word.encode() for word in text.split(",")]], 0)


def numbered(count, *each, joint=","):
    return joint.join(each[0].format(n) for n in range(count))


CASES = {
    # what the review of 30 December found, and what looking for more of it did
    "digits in a font": (page, lambda n: f'<p style="font:{"1" * n}">x</p>'),
    "selectors times settings": (page, lambda n: f"<style>{numbered(n // 12, '.a{}')}{{{numbered(n // 12, 'p{}:x', joint=';')}}}</style>"),
    "selectors times known settings": (page, lambda n: f"<style>{numbered(n // 12, '.a{}')}{{{'color:red;' * (n // 20)}}}</style>"),
    "one long rule for many elements": (page, lambda n: f"<style>.a{{{numbered(n // 12, 'p{}:x', joint=';')}}}</style>{'<b class=a></b>' * (n // 30)}"),
    "one long value for many elements": (page, lambda n: f"<style>.a{{background:{'x ' * (n // 4)}}}</style>{'<b class=a></b>' * (n // 30)}"),
    "many rules for many elements": (page, lambda n: f"<style>{'.a{color:red}' * (n // 26)}</style>{'<b class=a></b>' * (n // 30)}"),
    "many like rules for many elements": (page, lambda n: f"<style>{numbered(min(n // 26, 4000), '.a.b{}{{color:red}}', joint='')}</style>{'<b class=a></b>' * (n // 30)}"),
    "rules that look far up": (page, lambda n: f"<style>{'x y z .a{color:red}' * 3}</style>{'<i>' * 200}{'<b class=a></b>' * (n // 15)}"),
    "tests of attributes": (page, lambda n: f"<style>{numbered(200, '[title*=z{}]{{color:red}}', joint='')}</style>{'<b title=aaaaaaaaaa></b>' * (n // 24)}"),
    "a number without end": (page, lambda n: f"<p>&#{'9' * n};</p>"), "a class without end": (page, lambda n: f"<b class='{'a ' * (n // 2)}'>x</b>"),
    "what goes on after each block": (page, lambda n: f"<p><font class='{'a ' * (n // 8)}'>" + "<p>" * (n // 4)), "many that go on": (page, lambda n: "<p><b><i><u><s>" * (n // 15)),
    "boxes that cut": (cut, lambda n: '<p style="overflow:hidden;white-space:nowrap;width:30px">made-up value</p>' * (n // 80)), "texts that are cut in one box": (cut, lambda n: "<style>p{overflow:hidden;width:30px}</style><p><nobr>" + "<b>made-up</b>" * (n // 14)),
    "lines": (page, lambda n: "<pre>" + "\n" * n), "spaces of its own": (page, lambda n: "<pre>" + " " * n), "lines and spaces": (page, lambda n: "<p style='white-space:pre-line'>" + " \n  " * (n // 4)), "lines in boxes": (page, lambda n: "<div style='overflow:hidden;height:900px'>" * 100 + "<pre>" + "x\n" * (n // 2)),
    "comments": (page, lambda n: "<!--a-->" * (n // 8)), "half comments": (page, lambda n: "<!--a--!" * (n // 8)), "tags": (page, lambda n: "<i>" * (n // 3)), "half tags": (page, lambda n: "<i a='" * (n // 6)),
    "blocks": (page, lambda n: "<div>" * (n // 5)), "paragraphs": (page, lambda n: "<b>" * 200 + "<p>" * (n // 3)), "spaces in a tag": (page, lambda n: f"<b {' ' * n}=>x"), "escapes": (page, lambda n: f"<b style='{chr(92) * n}'>x"),
    "braces": (page, lambda n: f"<style>{'@media x{' * (n // 9)}</style>x"), "css comments": (page, lambda n: f"<style>{'/*' * (n // 2)}</style>x"), "a selector without end": (page, lambda n: f"<style>{'a ' * (n // 2)}{{color:red}}</style>x"),
    "a word without end": (judge, lambda n: "a" * n), "konto": (judge, lambda n: "konto" * (n // 5)), "passwort": (judge, lambda n: "passwort" * (n // 8)), "passwords": (judge, lambda n: "password " * (n // 9)), "confirm": (judge, lambda n: "confirm " * (n // 8)),
    "klick": (judge, lambda n: "klicken " * (n // 8)), "never": (judge, lambda n: "never " * (n // 6)), "digits": (judge, lambda n: "1" * n), "digits apart": (judge, lambda n: "1 " * (n // 2)), "capitals": (judge, lambda n: "A1-" * (n // 3)), "links": (judge, lambda n: "https://" * (n // 8)),
    "japanese": (judge, lambda n: "ログイン" * (n // 4)), "chinese": (judge, lambda n: "登录密码" * (n // 4)), "accents": (judge, lambda n: "a" + "\u0316\u0300" * (n // 2)), "accents that are one letter": (judge, lambda n: "a" + "\u0f73\u0f71\u0f80" * (n // 3)),
    "accents that look like letters": (judge, lambda n: "a" + "\uff9e\u0327" * (n // 2)), "a letter that is eighteen": (judge, lambda n: "\ufdfa" * (n // 4)), "accents in a search": (mailing._folded, lambda n: "a" + "\u0316\u0300" * (n // 2)),
    "remarks": (people, lambda n: "(" * n), "commas": (people, lambda n: "," * n), "quotes": (people, lambda n: '"a" ' * (n // 4)), "brackets": (people, lambda n: "<" * n), "addresses": (people, lambda n: "a@b," * (n // 4)), "square brackets": (people, lambda n: "a@[" * (n // 3)),
    "half encoded words": (header, lambda n: "=?a*" * (n // 4)), "encoded words": (header, lambda n: "=?utf-8?q?a?= " * (n // 14)), "names in pieces": (settings, lambda n: numbered(n // 16, "filename*{}*,a")),
    # a server's, in place of a mail's
    "a section without end": (fetched, lambda n: f'BODY[{"1" * n}]x "a"'), "a quote without end": (fetched, lambda n: '"' + "a" * n), "brackets without end": (fetched, lambda n: "(" * n), "words with brackets": (fetched, lambda n: "B[ " * (n // 3)),
    "a folder's name": (lambda text: mail.decoded(text.encode()), lambda n: "&A" * (n // 2)), "literals": (lambda text: mail._LITERAL.search(text.encode()), lambda n: "{1" * (n // 2)),
}  # fmt: skip


# Windows counts CPU time in steps of 1/64 s, and says 0 for less. Under a step nobody can tell what it was
STEP = max(1 / 64, time.get_clock_info("process_time").resolution)


def spent(work, text):
    start = time.process_time()
    work(text)
    return max(STEP, time.process_time() - start)


@pytest.mark.parametrize("name", CASES)
def test_four_times_the_text_takes_no_more_than_four_times_the_work(name):
    work, make = CASES[name]
    small, text = min(spent(work, make(SMALL)) for _ in range(3)), make(LARGE)
    large = min(spent(work, text) for _ in range(2))
    assert large < 9 * small + 0.1, f"{small:.3f} s and then {large:.3f} s"
    assert large < 4, "it is linear, and still too slow"


@pytest.mark.parametrize("name", CASES)
def test_no_structure_grows_faster_than_the_mail(name):
    work, make = CASES[name]
    peaks = []
    for size in (SMALL, LARGE):
        text = make(size)
        tracemalloc.start()
        work(text)
        peaks.append(tracemalloc.get_traced_memory()[1] / 1e6)
        tracemalloc.stop()
    assert peaks[1] < 6 * peaks[0] + 2 and peaks[1] < 12, (
        f"{peaks[0]:.1f} MB and then {peaks[1]:.1f} MB"
    )
