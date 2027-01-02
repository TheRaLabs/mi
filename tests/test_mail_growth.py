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

SMALL, LARGE = 20_000, 80_000


def page(raw):
    return mailtext.words_of(raw)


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
    "a number without end": (page, lambda n: f"<p>&#{'9' * n};</p>"), "numbers": (page, lambda n: "&#99999999" * (n // 10)), "lines": (page, lambda n: "<pre>" + "\n" * n), "links in a page": (page, lambda n: "href=http://a" * (n // 13)),
    "comments": (page, lambda n: "<!--a-->" * (n // 8)), "half comments": (page, lambda n: "<!--a--!" * (n // 8)), "tags": (page, lambda n: "<i>" * (n // 3)), "half tags": (page, lambda n: "<i a='" * (n // 6)), "ends": (page, lambda n: "<" * n),
    "blocks": (page, lambda n: "<div>" * (n // 5)), "spaces in a tag": (page, lambda n: f"<b {' ' * n}=>x"), "spaces after href": (page, lambda n: f"href{' ' * n}=x"), "styles": (page, lambda n: "<style>" * (n // 7)), "half styles": (page, lambda n: "<style></styl" * (n // 13)),
    "a word without end": (judge, lambda n: "a" * n), "konto": (judge, lambda n: "konto" * (n // 5)), "passwort": (judge, lambda n: "passwort" * (n // 8)), "passwords": (judge, lambda n: "password " * (n // 9)), "confirm": (judge, lambda n: "confirm " * (n // 8)),
    "klick": (judge, lambda n: "klicken " * (n // 8)), "never": (judge, lambda n: "never " * (n // 6)), "digits": (judge, lambda n: "1" * n), "digits apart": (judge, lambda n: "1 " * (n // 2)), "capitals": (judge, lambda n: "A1-" * (n // 3)), "links": (judge, lambda n: "https://" * (n // 8)),
    "japanese": (judge, lambda n: "ログイン" * (n // 4)), "chinese": (judge, lambda n: "登录密码" * (n // 4)), "accents": (judge, lambda n: "a" + "\u0316\u0300" * (n // 2)), "accents that are one letter": (judge, lambda n: "a" + "\u0f73\u0f71\u0f80" * (n // 3)),
    "accents that look like letters": (judge, lambda n: "a" + "\uff9e\u0327" * (n // 2)), "a letter that is eighteen": (judge, lambda n: "\ufdfa" * (n // 4)), "accents in a search": (mailing._folded, lambda n: "a" + "\u0316\u0300" * (n // 2)),
    "remarks": (people, lambda n: "(" * n), "commas": (people, lambda n: "," * n), "quotes": (people, lambda n: '"a" ' * (n // 4)), "brackets": (people, lambda n: "<" * n), "addresses": (people, lambda n: "a@b," * (n // 4)), "square brackets": (people, lambda n: "a@[" * (n // 3)),
    "a link without end": (mailtext.without_links, lambda n: "https://a.example/" + "x" * n), "links in a text": (mailtext.without_links, lambda n: "https://" * (n // 8)), "domains": (mailtext.without_links, lambda n: "a." * (n // 2)), "domains apart": (mailtext.without_links, lambda n: "a.b/ " * (n // 5)), "a scheme without end": (mailtext.without_links, lambda n: "a" * n), "brackets after a link": (mailtext.without_links, lambda n: "https://a.example/" + ")" * n), "many brackets": (mailtext.without_links, lambda n: "a.example/()]} " * (n // 15)),
    "a sender's remarks": (lambda text: mailtext.wrote(b"From: " + text.encode()), lambda n: "(" * n), "a sender's quotes": (lambda text: mailtext.wrote(b"From: " + text.encode()), lambda n: '"\\' * (n // 2)), "a sender's spaces": (lambda text: mailtext.wrote(b"From: x" + text.encode() + b"x"), lambda n: " " * n), "a sender's tabs": (lambda text: mailtext.wrote(b'From: "x"' + text.encode() + b"x"), lambda n: "\t" * n), "a sender's short remarks": (lambda text: mailtext.wrote(b"From: " + text.encode()), lambda n: "(a) " * (n // 4)), "a sender's name": (lambda text: mailtext.wrote(b"From: " + text.encode()), lambda n: "a@b " * (n // 4)),
    "senders": (lambda text: mailtext.wrote(text.encode()), lambda n: "From: a@b\r\n" * (n // 11)),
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
