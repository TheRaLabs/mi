"""What narrows a mailbox further (docs/sdlc/mail/spec.md E11 and E12): the senders whose mails an agent gets,
and links without where they go."""

import contextlib
import email
import email.policy
import json
import random
import re
import tracemalloc
from email.utils import getaddresses
from types import SimpleNamespace

import pytest
from test_mail import (  # noqa: F401
    _cert_of,
    call,
    cert,
    code,
    id_of,
    letter,
    server,
    service,
    subjects,
)

from mi_bot import mailing
from mi_bot.config import ConfigError, parse
from mi_bot.mailtext import people, without_links, wrote
from mi_bot.mcp.protocol import Dispatcher, Session

ANN, SHOP = "ann@example.test", "@supplier.example"
EVE = "eve@bad.example"


def only(server, *senders, **more):  # noqa: F811
    server.config |= {sender.removeprefix("@") for sender in senders}
    return service(server, senders=list(senders), **more)


# ------------------------------------------------------------------------------- senders


def test_an_agent_gets_the_mails_of_the_listed_senders_and_hears_of_no_other(server):  # noqa: F811
    server.add(letter("Rent is due.", "Rent", "Landlord <rent@home.example>"))
    other = server.add(letter("Hello.", "Holiday", "Lee <lee@example.test>"))
    bill = server.add(letter("Pay 24.00.", "Invoice 7", "Basalt <billing@Supplier.Example>"))
    server.add(letter("Hi.", "Lunch", "Ann <Ann@example.test>"))
    svc = only(server, SHOP, ANN, drafts="Drafts")
    result = call(svc)
    assert subjects(result) == ["Lunch", "Invoice 7"] and result["data"]["more"] is False
    assert mailing.SOME in result["summary"]
    assert call(svc, id=id_of(server, bill))["data"]["message"]["text"] == "Pay 24.00."
    assert subjects(call(svc, text="rent")) == subjects(call(svc, **{"from": "lee"})) == []
    assert subjects(call(svc, **{"from": "supplier"})) == ["Invoice 7"]
    # the same words as for a mail that isn't there, and no draft that answers one
    assert call(svc, id=id_of(server, other)) == call(svc, id=id_of(server, 999))
    server.folders["Drafts"] = []
    draft = {"to": [EVE], "subject": "Re: Holiday", "text": "Hi"}
    assert code(call(svc, "draft_mail", reply_to=id_of(server, other), **draft)) == "no_such_message"  # fmt: skip
    assert (
        call(svc, "draft_mail", reply_to=id_of(server, bill), **draft)["status"] == "ok"
        and len(server.appended) == 1
    )


TRICKS = {
    "a name that is an address": f'"{ANN}" <{EVE}>',
    "a name without quotes": f"{ANN} <{EVE}>",
    "two addresses, hers last": f"<{EVE}> <{ANN}>",
    "two people": f"{ANN}, {EVE}",
    "a remark": f"{EVE} ({ANN})",
    "a domain below it": "x@mail.supplier.example",
    "a longer domain": "x@supplier.example.bad.example",
    "a domain that ends like it": "x@notsupplier.example",
    "a domain in the name": "billing@supplier.example.test",
    "the domain as a person": "supplier.example@bad.example",
    "nobody": "@supplier.example",
    "a name alone": "supplier.example",
    "an encoded address": "=?utf-8?q?ann=40example=2Etest?= <eve@bad.example>",
    "a letter that looks like one": "\u0430nn@example.test",
    "a letter nobody sees": "ann@exam\u200bple.test",
}


def raw(*lines, subject="zebra"):
    return "\r\n".join([*lines, "To: me@example.test", f"Subject: {subject}", "", "zebra"]).encode()


@pytest.mark.parametrize("trick", TRICKS)
def test_a_mail_that_only_looks_like_a_listed_senders_changes_no_answer(server, trick):  # noqa: F811
    """An agent gets the same answers as if it weren't there, also where the server takes it for one."""
    svc = only(server, ANN, SHOP)
    server.add(letter("Hi.", "Lunch", ANN))
    asks = ({}, {"text": "zebra"}, {"from": "ann"}, {"from": "supplier"}, {"limit": 1}, {"subject": "zebra"})  # fmt: skip
    before = [call(svc, **args) for args in asks]
    uid = server.add(raw(f"From: {TRICKS[trick]}"))
    assert [call(svc, **args) for args in asks] == before
    assert code(call(svc, id=id_of(server, uid))) == "no_such_message"


@pytest.mark.parametrize(
    "lines",
    [
        (f"From: {ANN}", f"From: {EVE}"),
        (f"From: {EVE}", f"From: {ANN}"),
        (f"From: {ANN}", f"FROM: {ANN}"),
        ("Sender: " + ANN,),
        ("Reply-To: " + ANN, "From: " + EVE),
        # the second one stands behind more headers than mi reads
        (f"From: {ANN}", "To: " + "a@b.example, " * 1400 + "a@b.example", f"From: {EVE}"),
        # cut off after 2 KB: what is left of the address is a listed one
        *(
            (f"From: {' ' * (mailing.FROM - len(ANN) - 6 + more)}{ANN}.bad.example",)
            for more in range(-2, 3)
        ),
    ],
)
def test_who_wrote_a_mail_is_one_line_that_came_whole(server, lines):  # noqa: F811
    svc = only(server, ANN)
    uid = server.add(raw(*lines))
    assert subjects(call(svc)) == subjects(call(svc, text="zebra")) == []
    assert code(call(svc, id=id_of(server, uid))) == "no_such_message"


def test_a_long_header_before_the_sender_hides_nothing(server):  # noqa: F811
    """Its From comes after 16 KB of other headers, and is asked for alone."""
    uid = server.add(raw("Cc: " + "a@b.example, " * 1400 + "a@b.example", f"From: {ANN}"))
    result = call(only(server, ANN))
    assert [m["id"] for m in result["data"]["messages"]] == [id_of(server, uid)]


def test_others_mails_push_none_of_the_listed_out_of_a_search(server, monkeypatch):  # noqa: F811
    """A search looks through so many mails at most, and the server takes all of these for Ann's."""
    monkeypatch.setattr(mailing, "WINDOW", 4)
    svc = only(server, ANN)
    for _ in range(6):
        server.add(letter("zebra", "eve", f"{EVE} ({ANN})"), days=1)
    for args in ({}, {"text": "zebra"}):
        result = call(svc, **args)
        assert subjects(result) == [] and result["data"]["more"] is False
    for n in range(6):  # the numbers go up, and the dates go down
        server.add(letter("zebra", f"ann {n}", ANN), days=2 + n)
    for args in ({}, {"text": "zebra"}):
        result = call(svc, **args)
        assert subjects(result) == ["ann 0", "ann 1", "ann 2", "ann 3"]
        assert result["data"]["more"] is True


def test_nothing_is_kept_of_the_mails_that_others_wrote(monkeypatch):
    """A server can name half a million, with 2 KB of a header each."""
    asked = []

    class Fake:
        def fetch(self, uids, item, *, room):
            asked.append(len(uids))
            assert tracemalloc.get_traced_memory()[0] < 8e6
            line = f'From: "{ANN}{"x" * 1900}" <{EVE}>\r\n'
            return {uid: SimpleNamespace(header=line.encode() + b"%d" % uid) for uid in uids}

    tracemalloc.start()
    try:
        assert mailing._listed_ones(Fake(), list(range(1, 20_001)), mailbox(senders=[ANN])) == []
    finally:
        tracemalloc.stop()
    assert asked == [500] * 40


def test_a_server_that_gives_no_dates_gives_no_mails(server, monkeypatch):  # noqa: F811
    """They can be deleted between two commands. A mail without a date can't be held to `since_days`."""
    monkeypatch.setattr(mailing, "WINDOW", 2)
    for _ in range(3):
        server.add(letter("Hi.", "Hi", ANN))

    def without(client, tag, words):
        if "INTERNALDATE)" not in " ".join(map(str, words)):
            return True
        client.send(tag, b" OK done\r\n")

    server.on["UID FETCH"] = without
    result = call(only(server, ANN))
    assert subjects(result) == [] and result["data"]["more"] is True


@pytest.mark.parametrize("tool", ["read_mail", "draft_mail"])
def test_a_mail_of_somebody_else_takes_as_many_steps_as_none(server, tool):  # noqa: F811
    svc, server.folders["Drafts"] = only(server, ANN, drafts="Drafts"), []
    uid = server.add(letter("Hi.", "Hi", EVE))
    steps = []
    for which in (id_of(server, uid), id_of(server, 999)):
        before = len(server.commands)
        asks = {"id": which} if tool == "read_mail" else {"reply_to": which, "to": [EVE], "subject": "x", "text": "x"}  # fmt: skip
        assert code(call(svc, tool, **asks)) == "no_such_message"
        server.wait()
        steps.append([name for name, _ in server.commands[before:]])
    assert steps[0] == steps[1] and steps[0].count("UID FETCH") == 1


def test_what_the_server_finds_is_checked_again(server):  # noqa: F811
    for n in range(3):
        server.add(letter("Hi.", f"from eve {n}", EVE))
    server.add(letter("Hi.", "from ann", ANN))
    svc = only(server, ANN)
    server.on["UID SEARCH"] = lambda client, tag, words: client.send(b"* SEARCH 100 101 102 103\r\n", tag, b" OK\r\n")  # fmt: skip
    for args in ({}, {"text": "hi"}, {"limit": 1}):
        result = call(svc, **args)
        assert subjects(result) == ["from ann"] and result["data"]["more"] is False


def test_the_latest_are_found_among_many_of_others(server):  # noqa: F811
    """A list asks for the last days first. Others' mails there, which the server takes for hers, don't count
    as enough of them, nor as mails that were shown: one of hers is left out here, and the answer says so."""
    for n in range(41):
        server.add(letter("Hi.", f"old {n}", ANN), days=40)
    for _ in range(50):
        server.add(letter("Hi.", "eve", f'"{ANN}" <{EVE}>'), days=1)
    for n in range(60):
        server.add(letter("Hi.", f"new {n}", ANN), days=1)
    result = call(only(server, ANN, max_messages=100), limit=100)
    assert len(subjects(result)) == 100 and "eve" not in subjects(result)
    assert subjects(result)[0] == "new 59" and "old 0" not in subjects(result)
    assert result["data"]["more"] is True


def test_the_server_is_asked_for_these_senders_and_no_mail_becomes_read(server):  # noqa: F811
    server.add(letter("Hi.", "Lunch", ANN))
    call(only(server, ANN, SHOP, "@third.example"), text="hi")
    searches = [words for name, words in server.commands if name == "UID SEARCH"]
    asked = ["OR", "OR", "FROM", ANN, "FROM", "supplier.example", "FROM", "third.example"]
    assert searches and all(words[3 : 3 + len(asked)] == asked for words in searches)
    assert not any("BODY[" in str(words) for _, words in server.commands)


def test_list_secrets_says_whose_mails_there_are(server):  # noqa: F811
    said = Dispatcher(only(server, SHOP)).handle(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "list_secrets", "arguments": {}},
        },
        Session(),
    )
    (mailbox,) = said["result"]["structuredContent"]["data"]["mailboxes"]
    assert mailbox["only_from"] == [SHOP]


@pytest.mark.parametrize(
    "senders",
    [
        [],
        ["ann"],
        ["*@supplier.example"],
        ["@"],
        ["@localhost"],
        ["Ann <ann@example.test>"],
        ["ann@exam ple.test"],
        ["ann@exämple.test"],
        ["a@b.example,c@d.example"],
        ['"@b.example'],
        ["a@b.example\r\nx"],
        ["@b.example\n"],
        ["@x.example"] * 51,
    ],
)
def test_a_list_of_senders_that_isnt_one_is_refused(senders):
    with pytest.raises(ConfigError, match="senders"):
        mailbox(senders=senders)


def mailbox(**more):
    return parse({
        "secrets": {"pw": {"ref": "keychain://mi/pw"}},
        "mail": {"work": {"host": "imap.example", "user": "me", "password": "pw", **more}},
    }).mail["work"]  # fmt: skip


def test_senders_are_kept_in_small_letters_and_once():
    assert mailbox(senders=["Ann@Example.Test", "ann@example.test", "@Shop.Example"]).senders == (ANN, "@shop.example")  # fmt: skip
    assert mailbox().senders == () and mailbox().links is False


@pytest.mark.parametrize(
    ("line", "who"),
    [
        (b"From: ann@example.test", b"ann@example.test"),
        (b"From: Doe, Jane <jane@x.example>", b"jane@x.example"),  # as many programs write
        (b'FROM:\r\n\t"A (b), \\"c@d.example\\" "\r\n <e@f.example>', b"e@f.example"),
        (b'From: "<c@d.example>" <e@f.example>', None),
        (b"From: =?utf-8?q?J=C3=B6rg?= <j@x.example>", b"j@x.example"),
        ("From: Jörg Müller <j@x.example>".encode(), b"j@x.example"),
        (b"From: a@b.example (Ann Lee)", b"a@b.example"),
        (b"From: a@b.example <A@b.example>", b"A@b.example"),
        (b"From: a@b.example\r\nfrom : c@d.example", None),
        (b"From: ((x) a@b.example) <c@d.example>", None),
        (b'From: "a@b.example <c@d.example>', None),
        (b'From: "A name that is\r\n long" \r\n <c@d.example>', b"c@d.example"),
        (b'From: "a@b.example by way of"\r\n <c@d.example>', b"c@d.example"),
        (b'From: "a@b.example\r\n by way of" <c@d.example>', None),  # newer Pythons read the first
        (b"From: Ann c@d.example <c@d.example>", None),
        (b'From: "Ann\rLee" <c@d.example>', None),
        (b"From: c@d.exam\r\n ple", None),
        (b'From: c@d.example"<a@b.example>', None),  # a search at random found this one
        (b'From: "<a@b.example>"c@d.example', None),
        (b'From: c@d.example"<a@b.example>"', None),
        (b'From: "a@"b.example,<c@d.example>', None),
        (b'From: "Lee, Ann" (Basalt) <c@d.example>', b"c@d.example"),
        (b"From: Ann Lee (Basalt) <c@d.example> (away)", b"c@d.example"),
        (b"From: c@d.example(<a@b.example>", None),
        (b"From: c@d.example\\<a@b.example>", None),
        (b"From: a@b.example, c@d.example", None),
        (b"From: Friends: c@d.example;", None),
        (b"From: a c@d.example", None),
        (b"From: <c@d.example", None),
        (b"From: Ann <c@[10.0.0.1]>", None),
        (b"Subject: x", None),
        (b"", None),
    ],
)
def test_who_wrote_a_mail_is_read_in_the_two_ways_that_programs_write(line, who):
    assert wrote(line) == who


def test_no_line_that_mi_takes_for_anns_is_somebody_elses_to_another_reader():
    """At random, out of what such lines are made of. The others: two of Python's readers, the one that mi
    shows people with, and the first address between brackets, which is how a hurried program looks for it."""
    pieces = [ANN, EVE, f"<{ANN}>", f"<{EVE}>", *"Ann eve bad.example example.test =?utf-8?q? ?= =40 \r\n\t".split(" "),
              *' ,;:""\\()<>@[]%.\'']  # fmt: skip
    rnd, anns = random.Random(7), 0
    for _ in range(60_000):
        line = "".join(rnd.choice(pieces) for _ in range(rnd.randint(1, 7)))
        if (wrote(f"From: {line}\r\n".encode()) or b"").decode() != ANN:
            continue
        anns += 1
        read = [address for _, address in getaddresses([line])]
        read += [address for _, address in people(line.encode())] + re.findall(r"<([^<>]*)>", line)[:1]  # fmt: skip
        with contextlib.suppress(Exception):  # it can't read some of them at all
            read += [a.addr_spec for a in email.message_from_string(f"From: {line}\n\n", policy=email.policy.default)["from"].addresses]  # fmt: skip
        # somebody at another domain, or somebody else at Ann's. (Of a line that it can't read, one of them gives
        # all of it, such as `"@eve<ann@example.test>"`, which is nobody.)
        others = [a for a in read if "@" in a and re.search("eve|bad", a.rpartition("@")[2])]
        others += [a for a in read if a.endswith("@example.test") and a.strip().lower() != ANN]
        assert not others, repr(line)
    assert anns > 500


# --------------------------------------------------------------------------------- links

LINK = "https://shop.example/orders/771?key=Zk3aaQ"


def test_a_link_shows_its_domain_and_not_where_it_goes(server):  # noqa: F811
    uid = server.add(letter(f"Your order: {LINK}. Or shop.example/o/771.", f"Order {LINK}", f'"See {LINK}" <a@shop.example>',
                            files=["shop.example/x-771.pdf"]))  # fmt: skip
    svc = service(server)
    listed, read = call(svc), call(svc, id=id_of(server, uid))
    said = json.dumps([listed, read])
    assert "771" not in said and "Zk3" not in said and "orders" not in said
    one = read["data"]["message"]
    assert one["text"] == "Your order: [link to shop.example]. Or [link to shop.example]."
    assert one["subject"] == "Order [link to shop.example]"
    # and no word finds what isn't shown, also once the mail is known
    for word in ("Zk3aaQ", "orders", LINK, "771"):
        assert subjects(call(svc, text=word)) == subjects(call(svc, subject=word)) == [], word
    assert subjects(call(svc, text="your order")) == ["Order [link to shop.example]"]
    shows = service(server, links=True)
    assert LINK in call(shows, id=id_of(server, uid))["data"]["message"]["text"]
    assert len(subjects(call(shows, text="Zk3aaQ"))) == 1


def test_a_value_taken_out_of_a_domain_hides_no_link(server):  # noqa: F811
    server.password = "safemailpass"
    uid = server.add(letter("Go to safemailpass.example/r/abracadabra now.", "Hi"))
    svc = service(server, password="safemailpass")
    text = call(svc, id=id_of(server, uid))["data"]["message"]["text"]
    assert text == "Go to [link to [REDACTED].example] now."
    assert subjects(call(svc, text="abracadabra")) == []


def test_links_can_be_switched_while_mi_runs(server):  # noqa: F811
    """What mi remembers of a mail was worked out with the setting as it was."""
    server.add(letter(f"Go to {LINK}", "Order"))
    shows, hides = service(server, links=True), service(server)
    hides.known_mails = shows.known_mails
    assert subjects(call(shows, text="Zk3aaQ")) == ["Order"]
    assert subjects(call(hides, text="Zk3aaQ")) == []
    assert subjects(call(shows, text="Zk3aaQ")) == ["Order"]


def test_a_reset_mail_that_the_net_misses_has_no_link_to_open(server):  # noqa: F811
    text = "You wanted back in. Here you go: https://shop.example/r/9f8a7b6c5d\nThe shop"
    uid = server.add(letter(text, "Back in", "Shop <hi@shop.example>"))
    one = call(service(server), id=id_of(server, uid))["data"]["message"]
    assert "held_back" not in one  # if the net learns this one, take another
    assert one["text"] == "You wanted back in. Here you go: [link to shop.example]\nThe shop"


def test_a_mail_is_still_judged_by_where_its_links_go(server):  # noqa: F811
    server.add(letter("Hello, go on here: https://shop.example/reset-password?t=Zk3", "Hello"))
    assert subjects(call(service(server))) == ["HELD"]


@pytest.mark.parametrize(
    ("text", "shown"),
    [
        ("Reset: https://a.example/reset?t=Zk3.", "Reset: [link to a.example]."),
        ("(see https://a.example/wiki/A_(b)).", "(see [link to a.example])."),
        ("[Go](https://a.example/y?z=1)", "[Go]([link to a.example])"),
        ("<https://a.example/a>", "<[link to a.example]>"),
        ("https://bank.example@bad.example:8443/x#y", "[link to bad.example]"),
        ("https://bad.example\\@bank.example/x", "[link to bad.example]"),
        ("HTTPS://A.EXAMPLE/Q!", "[link to A.EXAMPLE]!"),
        ("http://10.0.0.1/reset?x", "[link to 10.0.0.1]"),
        ("myapp://reset?token=abc", "[link to reset]"),
        ("a.example/verify?c=9 ok", "[link to a.example] ok"),
        ("a.example:8443/v", "[link to a.example]"),
        ("a.example?c=9", "[link to a.example]"),
        ("a.example/?u=https://b.example/z", "[link to a.example]"),
        ("https://a.example/?t=[REDACTED]", "[link to a.example]"),
        ("https:///x https://", "[link] [link]"),
        (f"https://{'a' * 101}/x", "[link]"),
        # where no space follows, nobody can say where the link ends
        (
            "请访问https://a.example/x，然后输入2048。 谢谢",
            "请访问[link to a.example, and the words right behind it]。 谢谢",
        ),
        ("请访问https://a.example/x 然后输入", "请访问[link to a.example] 然后输入"),
        ("（https://a.example/x）。", "（[link to a.example]）。"),
        (
            "https://a.example/（注文）/9f8a7b6c5d",
            "[link to a.example, and the words right behind it]",
        ),
        (
            "https://a.example（注文9f8a7b6c5d）",
            "[link to a.example, and the words right behind it]）",
        ),
        ("https://a.example/r/订单?c=汉字", "[link to a.example, and the words right behind it]"),
        ("例え.テスト/r/9f8a7b6c5d", "[link to 例え.テスト]"),
        ("shop.xn--p1ai/r/9f8a7b6c5d", "[link to shop.xn--p1ai]"),
        ("SHOP.XN--P1AI/r/9f8a7b6c5d", "[link to SHOP.XN--P1AI]"),
        ("https://bank.example。bad.example/r/9f8a", "[link to bank.example。bad.example]"),
        ("a.example:/r/9f8a b.example:000443/r/9f8a", "[link to a.example] [link to b.example]"),
        ("a." * 30 + "example/r/9f8a", f"[link to {'a.' * 30}example]"),
        ("उदाहरण.भारत/r/9f8a7b6c5d", "[link to उदाहरण.भारत]"),
        (
            "**my_shop.example/r/9f8a**, url=a.example?c=9",
            "**[link to my_shop.example], url=[link to a.example]",
        ),
        ("www.a.example./r/abra", "[link to www.a.example.]"),
        ("[REDACTED].example/r/abra", "[link to [REDACTED].example]"),
        (
            "shop.[REDACTED]/r/abra and x[REDACTED]y.example/r",
            "[link to shop.[REDACTED]] and [link to x[REDACTED]y.example]",
        ),
        # no links, or nothing behind the domain
        ("We use Node.js/React, and notes.txt/old.", "We use Node.js/React, and notes.txt/old."),
        ("km/h, 1.5/2, and/or, e.g./i.e.", "km/h, 1.5/2, and/or, e.g./i.e."),
        ("a.example, or ann@a.example", "a.example, or ann@a.example"),
    ],
)
def test_what_a_link_is(text, shown):
    assert without_links(text) == shown


def test_nothing_behind_a_domain_comes_through_whatever_it_is_made_of():
    pieces = "/ ? = & # % . , ; : ! ( ) [ ] { } ' - _ ~ @ \\ a 7 é 订 ド ， 。 （ ） 「 」 、 \u0301".split()
    rnd = random.Random(7)
    for start in (
        "https://a.example/",
        "a.example/",
        "https://a.example（",
        "https://例え.テスト?",
    ):
        for _ in range(5_000):
            before, behind = ("".join(rnd.choices(pieces, k=rnd.randint(0, 6))) for _ in range(2))
            text = f"See {start}{before}Zk9aQ{behind} now."
            shown = without_links(text)
            assert "Zk9aQ" not in shown and shown.startswith("See [link") and shown.endswith(" now."), text  # fmt: skip
