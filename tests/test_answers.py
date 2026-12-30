"""What a site or a program sends back, however it writes it: a value the user keeps comes out of it, in
whatever letters, and what mi can't read isn't shown. And what that work may cost."""

import csv
import dataclasses
import html
import io
import json
import random
import re
import shlex
import socket
import threading
import time
import unicodedata
import xml.sax.saxutils
from urllib.parse import parse_qs, quote, quote_plus

import pytest
from test_call_api import call, key, recorded
from test_call_command import call as run
from test_call_command import command
from test_call_command import service as programs
from test_changes import User

from fakes.model import act
from fakes.model import http as step
from fakes.site import HOSTS, VALUE, Site, service
from mi_bot import config, scrub
from mi_bot.escapes import readings
from mi_bot.log import SCRUB_KINDS
from mi_bot.paths import get_paths
from mi_bot.scrub import REDACTED, Scrubber, variants
from mi_bot.secrets.base import SecretValue
from mi_bot.service import Service

SIGNS = "Kp&7<vQ/x+Zr>9'mT=w2\"\\u4_é"  # what a generated password can have, and what each writer escapes


@pytest.fixture
def web():
    server = Site()
    yield server
    server.close()


def keeps(value):
    class Keeps:
        def fetch(self, ref):
            return SecretValue(value)

    return {"keychain": Keeps()}


def fill(url):
    return act("fill_form", args={"url": url, "fields": {"a": "1"}})


def body(web, text, kind="text/plain", value=SIGNS, **headers):
    """What `call_api` gives an agent of this page, for a key with this value."""
    web.pages["/x"] = (200, {"Content-Type": kind, **headers}, text)
    svc = service(stores=keeps(value), tok=key(web, auth="basic", basic_user="me"))
    data = call(svc, url=f"{web.base}/x")["data"]
    assert data["status"] == 200, data
    return data


# ------------------------------------------------------------------------------ charsets

SAID = json.dumps({"you_sent": f"Bearer {VALUE}", "city": "Zürich"}, ensure_ascii=False)


@pytest.mark.parametrize("charset, declared", [
    ("utf-16-le", True), ("utf-16-be", True), ("utf-16", True), ("utf-32-le", True), ("utf-32-be", True),
    ("utf-16-le", False), ("utf-16-be", False), ("utf-16", False), ("utf-32-le", False),
    ("utf-32", False), ("utf-8-sig", False), ("iso-8859-1", True), ("windows-1252", True), ("gb18030", True),
])  # fmt: skip
def test_an_answer_is_read_in_the_charset_it_is_in(web, charset, declared):
    kind = "application/json" + (f"; charset={charset}" if declared else "")
    data = body(web, SAID.encode(charset), kind, value=VALUE)
    assert data["body"] == {"you_sent": f"Bearer {REDACTED}", "city": "Zürich"}


def test_utf_16_with_no_mark_that_only_says_utf_16(web):
    for ends in ("utf-16-le", "utf-16-be"):
        data = body(web, SAID.encode(ends), "application/json; charset=utf-16", value=VALUE)
        assert data["body"]["you_sent"] == f"Bearer {REDACTED}"


@pytest.mark.parametrize("page, kind, why", [
    (SAID.encode("cp037"), "application/json; charset=ibm037", "a charset that mi doesn't read"),
    (SAID.encode("utf-7"), "application/json; charset=utf-7", "a charset that mi doesn't read"),
    (SAID.encode(), "application/json; charset=x-nobody-knows", "a charset that mi doesn't read"),
    (SAID.encode(), "application/json; charset=unicode_escape", "a charset that mi doesn't read"),
    (SAID.encode("cp037"), "application/json", "isn't text in UTF-8"),
    ("Zürich, Köln, Übach".encode("latin-1"), "text/plain; charset=utf-8", "isn't text in UTF-8"),
    # a page that puts the word in its header, and writes UTF-8 all the same
    (f"it is {VALUE}.".encode(), "text/plain; charset=utf-16", "isn't in the charset"),
    (VALUE.encode() + b"\0\0", "text/plain; charset=iso-8859-1", "bytes that are no text"),
])  # fmt: skip
def test_what_mi_cant_read_is_not_shown_and_it_says_why(web, page, kind, why):
    data = body(web, page, kind, value=VALUE)
    assert data["body"] is None and why in data["withheld"], data


@pytest.mark.parametrize("kind", ["text/plain; charset=utf-8", "text/plain", "application/json"])
def test_a_few_letters_of_an_older_charset_dont_hide_an_answer(web, kind):
    """As in a diff of an old file, which an API sends as it is."""
    page = f'{{"diff": "-Z\xfcrich +Zurich {"line " * 20}", "you_sent": "Bearer {VALUE}"}}'.encode(
        "latin-1"
    )
    data = body(web, page, kind, value=VALUE)
    said = json.dumps(data["body"], ensure_ascii=False)
    assert "Z\ufffdrich" in said and REDACTED in said and "withheld" not in data


def test_but_not_where_one_of_them_is_in_a_key(web):
    """Shown with one letter wrong, it would be the key to anyone who knows the charset."""
    page = f"it is caf\xe9-key-0001. {'words ' * 30}".encode("latin-1")
    data = body(web, page, "text/plain; charset=utf-8", "caf\xe9-key-0001")
    assert data["body"] is None and "isn't text in UTF-8" in data["withheld"]


PL, CS = "zażółć-0001", "iso-8859-2"


@pytest.mark.parametrize("value, charset, near", [
    (PL, CS, "it is {}."), (PL.upper(), CS, "it is {}."), ("łć-key-0001", CS, "it is {}."),
    ("café-key-0001", "latin-1", "cafÃ©-key-0001 and {}."),  # there once in UTF-8 too
    ("key-0001-пароль", "cp1251", "it is {}."), ("пароль", "cp1251", "it is {}."),
    ("表示-key-0001", "shift_jis", "it is {}."),  # whose second byte is a backslash
    ("a&bé-key-0001", "latin-1", "it is {}."),
    ("cafe\u0301-key-0001", "latin-1", "it is {}."),
    ("key-1\u80fd-0001", "euc_jp", "it is {}."),  # which is another letter's in UTF-8, so none is wrong
])  # fmt: skip
def test_nor_where_mi_cant_tell_the_charset_of_the_key(web, value, charset, near):
    """A wrong letter where the key has one of its own is enough, whatever else it reads as."""
    before, _, after = near.partition("{}")
    one = unicodedata.normalize("NFC", value)  # an old charset has its letters only so
    for written in (one, html.escape(one)):
        page = (
            before.encode("latin-1")
            + written.encode(charset)
            + f"{after} {'words ' * 200}".encode()
        )
        data = body(web, page, "text/plain", value)
        assert data["body"] is None and "isn't text in UTF-8" in data["withheld"], data


def test_letters_beyond_ascii_hide_no_answer_from_a_key_that_has_them(web):
    page = f"a\xf1o, caf\xe9 y m\xe1s: {PL}, {html.escape('<' + PL)}, " + "\u0436\u0443\u043a " * 30
    for value in (
        PL,
        "my-key-\u017c-0001",
        "\u043f\u0430\u0440\u043e\u043b\u044c",
        "a\xf3-key-0001",
    ):
        got = body(web, f"{page} key {value}", "text/plain; charset=utf-8", value)["body"]
        assert got.startswith("a\xf1o, caf\xe9") and got.endswith(f"key {REDACTED}")


def test_a_wrong_letter_elsewhere_hides_no_answer_from_a_key_with_accents(web):
    page = "Zürich ".encode("latin-1") + f"key {PL}, {'words ' * 30}".encode()
    data = body(web, page, "text/plain", PL)
    assert data["body"].startswith(f"Z�rich key {REDACTED}, words")


@pytest.mark.parametrize("encoding, why", [
    ("gzip", "compressed"), ("BR", "compressed"), ("utf-8", "encoding that mi doesn't know"),
])  # fmt: skip
def test_an_encoding_is_named_for_what_it_is(web, encoding, why):
    assert why in body(web, "fine", **{"Content-Encoding": encoding})["withheld"]
    data = body(web, "", **{"Content-Encoding": encoding})  # as a HEAD has it
    assert data["body"] == "" and "withheld" not in data


def test_a_compressed_answer_is_not_shown(web):
    """Read in a charset where each byte has a letter, it could be turned back and unpacked."""
    import gzip

    page = gzip.compress(SAID.encode())
    data = body(web, page, "text/plain; charset=iso-8859-1", VALUE, **{"Content-Encoding": "gzip"})
    assert data["body"] is None and "compressed" in data["withheld"]


@pytest.mark.parametrize("page", [
    '<meta charset="iso-8859-2"><p>{}</p>', '<?xml version="1.0" encoding="iso-8859-2"?><p>{}</p>'
])  # fmt: skip
def test_a_page_may_say_its_charset_itself(web, page):
    data = body(web, page.format("zażółć-0001").encode("iso-8859-2"), "text/html", "zażółć-0001")
    assert data["body"]["text"] == REDACTED


def test_an_old_pages_quotes_are_read_as_a_browser_does(web):
    data = body(web, "it’s-a-key-0001".encode("cp1252"), "text/plain; charset=iso-8859-1", "it’s-a-key-0001")  # fmt: skip
    assert data["body"] == REDACTED


def test_no_request_asks_for_another_charset(web):
    result = call(service(tok=key(web)), url=f"{web.base}/x", headers={"accept-Charset": "utf-16"})
    assert result["data"]["error"] == "bad_header" and web.seen == []


def test_a_form_is_read_in_its_charset_or_not_at_all(web):
    form = f"<form action=/go><label for=a>{VALUE}</label><input name=a id=a></form>"
    steps = [
        step("GET", f"{web.base}/me", auth="tok"),
        act("inspect_form", args={"url": f"{web.base}/form"}),
        act("finish", summary="done", return_last_result=True),
    ]
    for page, sees in ((form.encode("utf-16"), REDACTED), (form.encode("cp037"), None)):
        web.pages["/form"] = (200, {}, page)
        svc = service(steps, tok=key(web))
        result = svc.run_task({"task": "look"})
        told = svc.runtime.prompts_text()
        assert VALUE not in told and VALUE.encode("cp037").decode("latin-1") not in told
        if sees:
            assert result["data"]["result"]["forms"][0]["fields"][0]["label"] == sees
        else:
            assert "page_unreadable" in told


@pytest.mark.parametrize("charset", ["utf-16-le", "utf-16-be", "utf-16", "utf-32-le"])
def test_a_program_that_prints_utf_16(charset):
    value = "pässword-0001"
    code = f"import os, sys; sys.stdout.buffer.write(('key: ' + os.environ['KEY'] + ', bye').encode({charset!r}))"
    data = run(programs(command(code), stores=keeps(value)))["data"]
    assert data["stdout"].lstrip("\ufeff") == f"key: {REDACTED}, bye"


def test_a_programs_output_with_empty_bytes_keeps_no_key():
    """Not UTF-16: `env -0`, or text of both kinds. Read as UTF-16 it would hide the key from mi."""
    for write in ("b'abc\\0' * 9 + k", "b'\\0'.join([b'A=1', b'K=' + k, b''])", "b'x: ' + k.decode().encode('utf-16-le')"):  # fmt: skip
        code = f"import os, sys; k = os.environ['KEY'].encode(); sys.stdout.buffer.write({write})"
        data = run(programs(command(code)))["data"]
        assert REDACTED in data["stdout"] and VALUE not in data["stdout"].replace("\0", "")


# ------------------------------------------------------------------------------- escapes


def go(text):  # encoding/json
    out = json.dumps(text, ensure_ascii=False)[1:-1]
    return out.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")


def in_csv(text):
    out = io.StringIO()
    csv.writer(out, quoting=csv.QUOTE_ALL).writerow([text])
    return out.getvalue().strip()[1:-1]


WRITERS = {
    "go": go,
    "php": lambda s: json.dumps(s)[1:-1].replace("/", "\\/"),
    "js": lambda s: s.replace("\\", "\\\\").replace("&", "\\x26").replace("<", "\\x3C").replace("'", "\\'"),
    "es6": lambda s: "".join(f"\\u{{{ord(c):x}}}" if c in "&<'\\é" else c for c in s),
    "python": lambda s: "".join(f"\\U{ord(c):08x}" if ord(c) > 126 else "\\\\" if c == "\\" else c for c in s),
    "c": lambda s: "".join(f"\\{b:03o}" if b > 126 or b in b"\\\"'&" else chr(b) for b in s.encode()),
    "xml": lambda s: xml.sax.saxutils.escape(s),
    "html": html.escape,
    "decimal": lambda s: "".join(c if c.isalnum() else f"&#{ord(c)};" for c in s),
    "hex": lambda s: "".join(c if c.isalnum() else f"&#x{ord(c):X};" for c in s),
    # and with no semicolon, but where a digit comes next
    "zeros": lambda s: "".join(c if c.isalnum() else f"&#{ord(c):07d}" + ";" * n.isdigit() for c, n in zip(s, s[1:] + "1", strict=True)),
    "named": lambda s: "".join({"&": "&amp;", "/": "&sol;", "+": "&plus;", "=": "&equals;", "é": "&eacute;"}.get(c, c) for c in s),
    "url": lambda s: quote(s, safe=""),
    "form": quote_plus,
    "escape()": lambda s: "".join(f"%{ord(c):02X}" if ord(c) < 256 and not c.isalnum() or c == "é" else c for c in s),
    "shell": lambda s: shlex.quote(s)[1:-1],
    "sh -x": lambda s: s.replace("'", "'\\''"),
    "printf %q": lambda s: "".join(f"\\{c}" if c in "&<>'\"\\=" else c for c in s),
    "sql": lambda s: s.replace("'", "''"),
    "csv": in_csv,
    "markdown": lambda s: s.replace("\\", "\\\\").replace("_", "\\_").replace("<", "\\<"),
    "e-mail": lambda s: "".join(c if c.isalnum() and c != "é" or c in "&/+'_ " else "".join(f"={b:02X}" for b in c.encode()) for c in s),
}  # fmt: skip


@pytest.mark.parametrize("writer", WRITERS)
def test_a_value_is_found_however_a_site_or_a_program_escapes_it(web, writer):
    written = WRITERS[writer](SIGNS)
    assert written != SIGNS  # or this would test nothing
    text = f'data: {{"got": "{written}"}}\n\n'
    assert body(web, text, "text/event-stream")["body"] == f'data: {{"got": "{REDACTED}"}}\n\n'
    code = f"import sys; sys.stdout.buffer.write({f'got {written} ;'.encode()!r})"
    svc = programs(command(code), stores=keeps(SIGNS))
    assert run(svc)["data"]["stdout"] == f"got {REDACTED} ;"


@pytest.mark.parametrize("outer", ["go", "php", "html", "url", "js", "e-mail"])
@pytest.mark.parametrize("inner", ["go", "php", "xml", "decimal", "url", "sql", "e-mail"])
def test_and_in_one_anothers_text(web, inner, outer):
    if inner == outer == "e-mail":
        pytest.skip("nobody writes an e-mail's escapes in an e-mail's")
    text = f"<<{WRITERS[outer](WRITERS[inner](SIGNS))}>>"
    assert body(web, text)["body"] == f"<<{REDACTED}>>"
    data = body(web, {"page": text}, "application/json")  # and in JSON that mi reads
    assert data["body"] == {"page": f"<<{REDACTED}>>"}


@pytest.mark.parametrize("value", [
    "pa%41ss%2Fword/1", "a&amp;b/c-0001", "a\\u0026b/c&-0001", "ends-in-a-backslash&/\\", "'quoted'-/&0001'",
    "%25%25%25/&-0001", "&#38;lt;/x-0001", "=3D=3D/&-0001",
])  # fmt: skip
@pytest.mark.parametrize("writer", ["go", "php", "xml", "hex", "url", "c", "sql"])
def test_a_value_that_itself_looks_escaped(web, value, writer):
    text = f"<b>{WRITERS[writer](value)}</b>"
    got = body(web, text, value=value)["body"]
    assert got == f"<b>{REDACTED}</b>", got
    text = f"<b>{WRITERS['php'](WRITERS['xml'](WRITERS[writer](value)))}</b>"  # and inside others
    got = body(web, text, value=value)["body"]
    assert got == f"<b>{REDACTED}</b>", got


def test_nor_does_what_looks_escaped_in_it_hide_what_is(web):
    """Read all at once, `&#66;` is a letter too, though nobody escaped it."""
    value = "a&#66;b/c%d-0001"
    written = value.replace("%", "%25").replace("/", "\\/")
    assert body(web, f"<b>{written}</b>", value=value)["body"] == f"<b>{REDACTED}</b>"


def test_text_with_no_value_in_it_stays_as_it_is(web):
    text = "".join(f"{w(s)} \\ %zz %4 & &nothing; &# '' \\u12 =3 \\q " for w in WRITERS.values() for s in ("a&b/c'd", "Kp&7<vQ", "é\\"))  # fmt: skip
    assert body(web, text)["body"] == text


@pytest.mark.parametrize("seed", range(4))
def test_every_method_of_the_scrubber_sees_the_same_escapes(seed):
    """Letters escaped at random, some of them twice, by writers taken at random."""
    rng, value = random.Random(seed), "Kp&7<vQ/x+Zr-0001"
    s = Scrubber("off")
    s.add("k", value)
    ways = [
        lambda c: f"%{ord(c):02x}", lambda c: f"\\u{ord(c):04X}", lambda c: f"\\x{ord(c):02x}",
        lambda c: f"&#{ord(c)};", lambda c: f"&#x{ord(c):x};", html.escape, lambda c: c, lambda c: c,
    ]  # fmt: skip
    for _ in range(150):
        letters = [rng.choice(ways)(c) for c in value]
        letters = [rng.choice(ways)(p[0]) + p[1:] if rng.random() < 0.3 else p for p in letters]
        written = "".join(letters)
        text, at = f"id: {written}; ok", 4
        assert s.scrub_text(text) == f"id: {REDACTED}; ok"
        assert s.spans(text) == [(at, at + len(written))] and s.find(text) == {"k"}
        cut = rng.randrange(1, len(written))
        assert s.whole_cut(text, at + cut) == at
        # it can be whole by then: `&#x31` needs no semicolon
        left = s.scrub_text(s.whole_tail(text[: at + cut]))
        assert left.startswith("id: ") and value[0] not in left[at:]
        whole = [sum(map(len, letters[:n])) for n in range(1, len(letters))]
        assert s.whole_tail(text[: at + rng.choice(whole)]) == "id: "


SAS = "sv=2022-11-02&ss=b&srt=sco&se=2027-01-01&sig=k9Zq7Lm2Xc4V"


@pytest.mark.parametrize("value, page, kind, left", [
    (SAS, SAS, "text/plain", REDACTED), (SAS, SAS, "text/html", REDACTED),
    (SAS, f"error=bad&got={SAS}", "application/x-www-form-urlencoded", {"error": "bad", "got": REDACTED}),
    (SAS, f"error=bad&got={quote(SAS)}", "text/plain", {"error": "bad", "got": REDACTED}),
    ("Kp&7<vQ/x+Zr>9'mT=w2", "<p>Bad key: {}</p>", "text/html", {"title": "", "text": f"Bad key: {REDACTED}"}),
    ("Kp7<vQx+Zr9mT-w2", "<p>Bad key: {}</p>", "text/html", {"title": "", "text": f"Bad key: {REDACTED}"}),
    ('{"user": "ann", "pass": "Zr9mTw2"}', '{"got": {}}', "application/json", f'{{"got": {REDACTED}}}'),
])  # fmt: skip
def test_a_value_that_reading_the_answer_would_cut_in_pieces(web, value, page, kind, left):
    """Its own letters are what the format divides a text by, and no piece of it is known."""
    assert body(web, page.replace("{}", value), kind, value=value)["body"] == left


@pytest.mark.parametrize(
    "mark", ["<wbr>", "<WBR/>", "&shy;", "\u00ad", "&#8203;", "\u200b", "&ZeroWidthSpace;"]
)
@pytest.mark.parametrize("kind", ["text/html", "text/plain", "application/json"])
def test_a_place_where_a_long_key_may_break_doesnt_hide_it(web, mark, kind):
    text = f"key {VALUE[:9]}{mark}{VALUE[9:]}, ok"
    got = body(web, {"t": text} if kind == "application/json" else text, kind, value=VALUE)["body"]
    got = got.get("text") or got["t"] if isinstance(got, dict) else got
    assert got == f"key {REDACTED}, ok"


@pytest.mark.parametrize("ways", [("NFC", "NFD"), ("NFD", "NFC")])
def test_accents_apart_or_as_one_are_the_same_letters(web, ways):
    value, written = (unicodedata.normalize(way, "pässwörd-0001") for way in ways)
    assert body(web, f"key {written}", value=value)["body"] == f"key {REDACTED}"


@pytest.mark.parametrize("outer", [None, "php", "html", "url"])
@pytest.mark.parametrize("inner", ["es6", "php", "decimal", "zeros", "html", "shell", "e-mail"])
def test_no_start_of_a_value_is_left_wherever_a_limit_falls(inner, outer):
    """In half an escape too, or in half of one inside half of another. In every place it can fall, so
    this asks what `run_command` and `observe` ask, and not them."""
    s, written = Scrubber("off"), WRITERS[inner](SIGNS)
    s.add("k", SIGNS)
    text = f"~~ {WRITERS[outer](written) if outer else written} ~~~~~~"
    for cut in range(4, len(text)):
        left = s.scrub_text(s.whole_tail(text[:cut]))
        assert all("Kp" not in seen.text for seen in readings(left)) and "Kp" not in left, (
            cut,
            left,
        )


TAGS = [
    "Kp\"7>vQx+Zr9mTw2", "abc>defghij-0001", "it's-a-key-0001", "a=b`c-key-0001", "two words 0001", "Kp7x<vQ9z x=\"y\">z-10",
]  # fmt: skip
PAGES = ["<input value=\"{}\">", "<input value='{}'>", "<input value={}>", "<p title=\"{}\">x</p>", "<a href=/?k={}>x</a>", "<p>Bad key: {}</p>"]  # fmt: skip


@pytest.mark.parametrize("value", TAGS)
@pytest.mark.parametrize("page", PAGES)
@pytest.mark.parametrize("escape", [lambda s: s, lambda s: s.replace('"', "&quot;"), html.escape])
def test_no_piece_of_a_key_is_left_of_a_page_that_escapes_too_little(web, value, page, escape):
    text = body(web, page.format(escape(value)), "text/html", value)["body"]["text"]
    assert text in ("", "x", REDACTED, f"Bad key: {REDACTED}"), text


@pytest.mark.parametrize("value", TAGS)
@pytest.mark.parametrize("escape", [lambda s: s, html.escape])
def test_nor_of_a_form_and_the_form_still_works(web, value, escape):
    """What it holds goes back to its site as it was, a session that ends in = too."""
    written = escape(value)
    web.pages["/me"] = (200, {}, {})
    web.pages["/form"] = (200, {}, f'<form action=/go method=post><label for=a>{written} here</label><input name=a id=a>'
                          f'<input type=hidden name=h value="{written}"><select name=s><option value="{written}"></select></form>')  # fmt: skip
    steps = [
        step("GET", f"{web.base}/me", auth="tok"),
        act("inspect_form", args={"url": f"{web.base}/form"}),
        fill(f"{web.base}/form"),
    ]
    svc = service(steps, stores=keeps(value), tok=key(web, auth="basic", basic_user="me"))
    svc.run_task({"task": "look"})
    told = svc.runtime.prompts_text().replace(web.base, "")  # whose port may be 50001
    pieces = [p for p in re.split(r"""[<>"'=`\s]""", value) if len(p) > 3]
    assert pieces and not any(piece in told for piece in pieces) and f"{REDACTED} here" in told
    assert parse_qs(web.seen[-1].body)["h"] == [value]


def test_the_log_knows_every_way_a_value_was_found():
    """A kind it doesn't know would end the task."""
    kinds = {kind for value in (SIGNS, VALUE) for _, kind in variants(value)}
    assert kinds | {"escaped"} <= SCRUB_KINDS


@pytest.mark.parametrize("said", [VALUE.upper(), VALUE.replace("-", "\\u002d")])
def test_a_task_that_repeats_a_key_in_another_way_ends_well(web, said):
    web.pages["/x"] = (200, {"Content-Type": "text/plain"}, "fine")
    steps = [step("GET", f"{web.base}/x", auth="tok"), act("finish", summary=f"it is {said}")]
    result = service(steps, tok=key(web)).run_task({"task": "look"})
    assert result["status"] == "ok" and result["summary"] == f"it is {REDACTED}"


# ------------------------------------------------------- a space or a line break at an end


@pytest.mark.parametrize("value", [f"{VALUE} ", f"{VALUE}\n", f" {VALUE}\r\n", f"\t{VALUE}"])
def test_a_value_is_found_without_the_space_at_its_end(web, value):
    web.pages["/me"] = lambda r: (200, {}, {"got": r.headers["x-key"].strip()})
    svc = service(stores=keeps(value), tok=key(web, auth="header:X-Key"))
    if "\n" not in value:  # HTTP can't carry one, and mi says so
        assert call(svc, url=f"{web.base}/me")["data"]["body"] == {"got": REDACTED}
    code = "import os; print('using', os.environ['KEY'].strip(), 'now')"
    data = run(programs(command(code), stores=keeps(value)))["data"]
    assert data["stdout"].replace(" ", "").strip() == f"using{REDACTED}now"


# ------------------------------------------------------------------- a key taken away


def written_config(web, *names, **more):
    """mi on a config file, which `write` changes as the user would."""
    file = get_paths().config_file
    file.parent.mkdir(parents=True, exist_ok=True)

    def write(*names):
        text = f"[tools]\ninsecure_http_hosts = {json.dumps(HOSTS)}\nallow_private_hosts = {json.dumps(HOSTS)}\n"
        for name in names:
            text += f'[secrets.{name}]\nref = "keychain://mi/{name}"\nallow_urls = ["{web.base}/"]\nconfirm = false\n'
            if name == "app":
                text += (f'[secrets.app.exchange]\ntype = "client_credentials"\ntoken_url = "{web.other}/token"\n'
                         'client_id = "me"\n')  # fmt: skip
        file.write_text(text)

    write(*names)
    svc = Service(config.load(), stores=keeps(VALUE), confirm=User(),
                  resolver=lambda host, port: ["127.0.0.1"])  # fmt: skip
    return svc, write


def started(work, *args, **kw):
    out = []
    thread = threading.Thread(target=lambda: out.append(work(*args, **kw)))
    thread.start()
    return thread, out


def waits(true):
    until = time.monotonic() + 30
    while not true():
        assert time.monotonic() < until
        time.sleep(0.01)


def test_a_key_taken_away_while_the_call_waits_its_turn_isnt_sent(web):
    svc, write = written_config(web, "other", "tok")
    go_on = threading.Event()
    web.pages["/slow"] = lambda r: (go_on.wait(30), (200, {}, {}))[1]
    busy = [started(call, svc, url=f"{web.base}/slow", secret="other") for _ in range(4)]
    waits(lambda: len(web.seen) == 4)
    waiting, out = started(call, svc, "POST", f"{web.base}/pay", json={"amount": 900})
    waits(lambda: len(svc._calls._line) == 1)
    write("other")
    go_on.set()
    for thread, _ in [*busy, (waiting, out)]:
        thread.join(30)
    assert (
        out[0]["data"]["error"] == "changed_meanwhile" and "nothing was sent" in out[0]["summary"]
    )
    assert "POST /pay" not in web.did() and "POST" not in [e.get("method") for e in recorded()]


def test_nor_does_the_key_go_to_its_token_server_after_it_waited(web):
    svc, write = written_config(web, "other", "app")
    go_on = threading.Event()
    web.pages["/slow"] = lambda r: (go_on.wait(30), (200, {}, {}))[1]
    busy = [started(call, svc, url=f"{web.base}/slow", secret="other") for _ in range(4)]
    waits(lambda: len(web.seen) == 4)
    waiting, out = started(call, svc, url=f"{web.base}/me", secret="app")
    waits(lambda: len(svc._calls._line) == 1)
    write("other")
    go_on.set()
    for thread, _ in [*busy, (waiting, out)]:
        thread.join(30)
    assert (
        out[0]["data"]["error"] == "changed_meanwhile" and "nothing was sent" in out[0]["summary"]
    )
    assert "POST /token" not in web.did() and "app" not in {
        k for e in recorded() for k in e["keys"]
    }


@pytest.mark.parametrize("method", ["POST", "GET"])
def test_a_key_taken_away_while_mi_gets_its_token_isnt_used(web, method):
    """And for a read that is sent again: the first answer is a 401, and the key goes during it."""
    svc, write = written_config(web, "app")

    def token(_request):
        if method == "POST" or len(web.seen) > 2:
            write()
        return 200, {}, {"access_token": f"a-short-lived-token-{len(web.seen)}", "expires_in": 3600}

    web.pages |= {"/token": token, "/pay": (200, {}, {}), "/me": (200, {}, {})}
    if method == "GET":
        assert call(svc, url=f"{web.base}/me", secret="app")["status"] == "ok"
        web.pages["/pay"] = (401, {}, {})
    result = call(svc, method, f"{web.base}/pay", secret="app")
    assert result["data"]["error"] == "changed_meanwhile", result
    sent = [r for r in web.did() if r.endswith("/pay")]
    assert sent == (["GET /pay"] if method == "GET" else [])
    said = "nothing was sent again" if method == "GET" else "nothing was sent to the API"
    assert said in result["summary"]


def test_check_secret_looks_at_the_config_again_too(web):
    svc, write = written_config(web, "app")
    web.pages["/token"] = lambda r: (write(), (200, {}, {"access_token": "a-short-lived-token"}))[1]
    result = svc.check_secret({"name": "app", "url": f"{web.base}/me"})
    assert result["data"]["error"] == "changed_meanwhile" and web.did() == ["POST /token"]


# ------------------------------------------------------- what is shown is what is sent

HIDES = "/v1/pay?to=mallory#&to=ann"


def test_the_part_after_a_hash_is_in_no_dialog_no_record_and_no_request(web):
    user = User()
    result = call(service(tok=key(web), confirm=user), "POST", web.base + HIDES)
    assert result["status"] == "ok" and web.did() == ["POST /v1/pay?to=mallory"]
    assert (
        f"POST {web.base}/v1/pay?to=mallory\n" in user.shown[0][1] and "ann" not in user.shown[0][1]
    )


@pytest.mark.parametrize("method", ["POST", "GET"])
def test_nor_of_a_forms_address_or_a_tasks_request(web, method):
    web.pages["/form"] = (200, {}, f"<form method={method} action='{HIDES}'><input name=a></form>")
    steps = [
        step("GET", f"{web.base}/me#x", auth="tok"),
        fill(f"{web.base}/form#top"),
    ]
    user = User()
    service(steps, confirm=user, tok=key(web, confirm="changes")).run_task({"task": "look"})
    last = "GET /v1/pay?a=1" if method == "GET" else "POST /v1/pay?to=mallory"
    assert web.did() == ["GET /me", "GET /form", last]
    assert all("#" not in text and "ann" not in text for _, text, _ in user.shown)
    assert len(user.shown) == (method == "POST") and "#" not in json.dumps(recorded())


def test_a_form_sent_in_the_address_keeps_its_fields(web):
    """After the #, they would be a part of the address that isn't sent."""
    web.pages["/form"] = (200, {}, "<form action='/find#top'><input name=a></form>")
    service([fill(f"{web.base}/form")], tok=key(web)).run_task({"task": "look"})
    assert web.did() == ["GET /form", "GET /find?a=1"]


def test_nor_of_a_redirect(web):
    web.pages["/a"] = (302, {"Location": "/b?x=1#&x=2"}, {})
    svc = service(tok=key(web))
    assert call(svc, url=f"{web.base}/a")["data"]["status"] == 200
    assert web.did() == ["GET /a", "GET /b?x=1"] and "#" not in json.dumps(recorded())


# ------------------------------------------------------------------ a token server's words


def with_token(web, token, *steps, user=None, confirm="changes", **more):
    web.pages["/token"] = (200, {}, {"access_token": token, "expires_in": 3600, **more})
    how = {"type": "client_credentials", "token_url": f"{web.other}/token", "client_id": "me"}
    return service(steps, confirm=user, tok=key(web, confirm=confirm, exchange=how))


def test_a_token_that_is_a_word_is_no_token(web):
    """It would be blanked out of the next change's dialog, and of the record."""
    user = User()
    steps = [
        step("GET", f"{web.base}/me", auth="tok"),
        step("POST", f"{web.base}/v1/transfer", auth="tok", json={"to": "x"}),
    ]
    svc = with_token(web, "transfer", *steps, user=user)
    result = svc.run_task({"task": "look"})
    assert result["status"] == "error" and {r.split(" ")[1] for r in web.did()} == {"/token"}
    assert all(REDACTED not in text for _, text, _ in user.shown)


@pytest.mark.parametrize("where", ["url", "header", "body"])
def test_a_token_that_is_a_piece_of_the_request_stops_it(web, where):
    piece = "accounts-delete-all-0001"
    args = {
        "url": {"url": f"{web.base}/v1/{piece}"},
        "header": {"url": f"{web.base}/v1", "headers": {"X-Do": piece}},
        "body": {"url": f"{web.base}/v1", "json": {"do": piece}},
    }[where]
    result = call(with_token(web, piece, confirm=False), "POST", **args)
    assert result["data"]["error"] == "token_in_request" and web.did() == ["POST /token"]
    assert [e["where"] for e in recorded()] == [f"{web.other}/token"]


def test_nor_can_the_second_token_be_one(web):
    """After a 401 mi gets another, and that one is about to be sent and recorded too."""
    piece, svc = (
        "accounts-list-all-0001",
        with_token(web, "a-token-that-worked-0001", confirm=False),
    )
    assert call(svc, url=f"{web.base}/me")["data"]["status"] == 200
    web.pages["/token"] = (200, {}, {"access_token": piece, "expires_in": 3600})
    web.pages[f"/v1/{piece}"] = (401, {}, {})
    result = call(svc, url=f"{web.base}/v1/{piece}")
    assert (
        result["data"]["error"] == "token_in_request" and web.did().count(f"GET /v1/{piece}") == 1
    )
    assert [e["where"] for e in recorded()].count(f"{web.base}/v1/{piece}") == 1  # the first try's


def test_nor_can_a_page_put_it_in_a_forms_address(web):
    piece, user = "accounts-delete-all-0001", User()
    web.pages["/form"] = (200, {}, f"<form method=post action='/v1/{piece}'><input name=a></form>")
    steps = [
        step("GET", f"{web.base}/me", auth="tok"),
        fill(f"{web.base}/form"),
    ]
    svc = with_token(web, piece, *steps, user=user)
    svc.run_task({"task": "look"})
    assert user.shown == [] and "POST" not in [r.method for r in web.seen if r.path != "/token"]
    assert "confirm_unclear" in svc.runtime.prompts_text()


# ------------------------------------------------------------------ answers before the answer


def raw_site(*parts):
    """A server that writes these bytes, whatever it is asked."""
    listens = socket.create_server(("127.0.0.1", 0))

    def serve():
        conn, _ = listens.accept()
        with conn:
            asked = b""
            while b"\r\n\r\n" not in asked:
                asked += conn.recv(65536)
            conn.sendall(b"".join(parts))

    threading.Thread(target=serve, daemon=True).start()
    return listens, f"http://{HOSTS[0]}:{listens.getsockname()[1]}"


def interim(status):
    return f"HTTP/1.1 {status} Wait\r\nLink: </a.css>\r\n\r\n".encode()


FAILED = b'HTTP/1.1 500 Oops\r\nContent-Type: application/json\r\nContent-Length: 17\r\n\r\n{"paid": "never"}'


@pytest.mark.parametrize("before", [[103], [102], [100], [100, 103, 103], [199], [103] * 20])
def test_an_answer_before_the_answer_is_passed_over(before):
    listens, base = raw_site(*map(interim, before), FAILED)
    with listens:
        svc = service(tok={"allow_urls": [f"{base}/"], "confirm": False})
        result = call(svc, "POST", f"{base}/pay")
    assert result["status"] == "error" and result["data"]["status"] == 500
    assert result["data"]["body"] == {"paid": "never"}


def test_but_not_without_end():
    listens, base = raw_site(*[interim(103)] * 200, FAILED)
    with listens:
        svc = service(tok={"allow_urls": [f"{base}/"], "confirm": False})
        result = call(svc, "POST", f"{base}/pay")
    assert result["data"]["error"] == "outcome_unknown" and recorded()[0]["outcome"] == "no_answer"


# ------------------------------------------------------------------ addresses that are none


def test_a_redirect_to_no_address_is_an_answer_like_any_other(web):
    web.pages["/x"] = (302, {"Location": "http://[x/"}, {})
    result = call(service(tok=key(web)), url=f"{web.base}/x")
    assert result["status"] == "ok" and result["data"]["status"] == 302
    assert "redirect not followed" in result["data"]["note"]


def test_nor_is_a_requests_own(web):
    assert call(service(tok=key(web)), url="http://[x/")["data"]["error"] == "bad_url"


def test_nor_is_a_forms(web):
    web.pages["/form"] = (200, {}, "<form method=post action='http://[x/'><input name=a></form>")
    svc = service([fill(f"{web.base}/form")], tok=key(web))
    svc.run_task({"task": "look"})
    assert web.did() == ["GET /form"] and "bad_url" in svc.runtime.prompts_text()


# --------------------------------------------------------------------------------- time

SIZE = 300_000
SLOW = {
    "one letter": ("a" * 600, "a" * SIZE),
    "two letters": ("ab" * 300, "ab" * (SIZE // 2)),
    "a short value": ("a" * 9, "a" * SIZE),
    "never whole": ("a" * 600 + "b" + "a" * 600, "a" * SIZE),
    "nearly as long": ("a" * 60_000, "a" * SIZE),
    "always hidden": ("abcd" * 5_000, "dabc" * (SIZE // 4)),
    "escaped": ("a" * 600, "%61" * (SIZE // 3)),
    "only escapes": ("\\" * 600, "\\" * SIZE),
    "escapes of escapes": ("%" * 600, "%25" * (SIZE // 3)),
    "quotes": ("'" * 600, "'" * SIZE),
    "empty bytes": ("a" * 600, "a\0" * (SIZE // 2)),
}


@pytest.mark.parametrize(
    "method", ["scrub_text", "scrub", "spans", "find", "whole_cut", "whole_tail", "within"]
)
@pytest.mark.parametrize("case", SLOW)
def test_no_text_makes_the_scrubber_slow(case, method):
    """Its own time, not the clock's, so that a busy machine doesn't count. It was minutes for a text
    of one letter: this takes about a second at most."""
    value, text = SLOW[case]
    s = Scrubber("off")
    s.add("k", value)
    s.add("other", "dabc")  # overlaps "always hidden" at every step
    started = time.thread_time()
    if method == "scrub":
        s.scrub([text[:100]] * 2000 + [{text: text}])
    elif method == "whole_cut":
        s.whole_cut(text, len(text) // 2)
    else:
        getattr(s, method)(text)
    assert time.thread_time() - started < 15


HEAD = "Zk3xW9mPq2Lw8RtY"


@pytest.mark.parametrize(
    "case", ["one beginning", "each length", "each length and a b", "short texts"]
)
def test_what_a_site_registers_doesnt_multiply_what_its_text_costs(web, case):
    """An answer gives 1,000 tokens, and the next one is written to match them. Eight times as many
    took eight times as long, in a loop that nothing could stop."""
    rng, letters = random.Random(1), "abcdefghijkmnpqrstuvwxyzABCDEFGH23456789"
    if case == "one beginning":
        given = [HEAD + "".join(rng.choices(letters, k=284 + n % 2)) for n in range(1000)]
        text = f"{HEAD}zz " * 30_000 + " ".join(given[:300])
        given.append(f"{HEAD}zz")
    else:
        given = ["a" * n + "b" * (case[-1] == "b") for n in range(16, 1016)]
        text = "a" * 600_000 if case != "short texts" else ["a" * 60] * 5_000
    web.pages |= {"/tokens": (200, {}, [{"token": t} for t in given]), "/x": (200, {}, {"t": text})}
    steps = [
        step("GET", f"{web.base}/tokens", auth="tok"),
        step("GET", f"{web.base}/x", auth="tok"),
        act("finish", summary="done", return_last_result=True),
    ]
    started = time.process_time()
    result = service(steps, tok=key(web)).run_task({"task": "look"})
    assert result["status"] == "ok" and HEAD not in json.dumps(result)
    assert time.process_time() - started < 60


@pytest.mark.parametrize("method", ["scrub_text", "spans", "find", "whole_cut", "whole_tail"])
def test_the_clock_is_looked_at_all_along(method):
    """Wherever the time goes, the deadline ends it: no more than a small part is done between."""
    s, text = Scrubber("off"), "a" * 200_000
    for n in range(16, 116):
        s.add("k", "a" * n)
    ticks = [time.thread_time()]
    s.tick = lambda: ticks.append(time.thread_time())
    getattr(s, method)(*((text, 100_000) if method == "whole_cut" else (text,)))
    ticks.append(time.thread_time())
    longest = max(after - before for before, after in zip(ticks, ticks[1:], strict=False))
    assert longest < max(0.5, (ticks[-1] - ticks[0]) / 3)


def test_many_names_that_look_like_keys_are_no_trouble(web):
    """Each is redacted to the same name, which got one more # each time: 8,000 took over 3 minutes."""
    rng = random.Random(1)
    names = [
        "".join(rng.choices("abcdefghijkmnpqrstuvwxyzABCDEFGH23456789", k=24)) for _ in range(8000)
    ]
    started = time.process_time()
    web.pages["/x"] = (200, {}, dict.fromkeys(names, 1) | {"last": 2})
    svc = service(tok=key(web))
    svc.config = dataclasses.replace(
        svc.config, limits=dataclasses.replace(svc.config.limits, http_seconds=120)
    )
    result = call(svc, url=f"{web.base}/x")
    assert result["data"]["status"] == 200 and "[REDACTED]#2" in json.dumps(result["data"]["body"])
    assert time.process_time() - started < 60


def test_a_page_mi_works_long_on_doesnt_hold_the_tasks_place(web, monkeypatch):
    """Whatever makes it long. The next task has its turn once this one is out of time."""
    real = scrub.readings

    def slow(text):
        time.sleep(0.05)
        return real(text)

    web.pages["/x"] = (200, {}, [{"n": str(n)} for n in range(2000)])
    steps = [
        step("GET", f"{web.base}/x"),
        act("finish", summary="done"),
        act("finish", summary="mine"),
    ]
    svc = service(steps, tok=key(web))
    limits = dataclasses.replace(svc.config.limits, task_seconds=2)
    svc.config = dataclasses.replace(svc.config, limits=limits)
    monkeypatch.setattr(scrub, "readings", slow)
    started = time.monotonic()
    result = svc.run_task({"task": "look"})
    assert result["data"]["error"] == "timeout" and time.monotonic() - started < 60  # not 200
    monkeypatch.setattr(scrub, "readings", real)
    assert svc.run_task({"task": "look"})["status"] == "ok"
