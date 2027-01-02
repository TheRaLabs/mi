"""What `read_mail` and `draft_mail` do on a real IMAP server (docs/sdlc/mail/spec.md), which a fake can't show:
that no mail becomes read, and that a search is read as the words it is. Start one, with a certificate
of its own that these tests take from it, and any user name:

    docker run -d --rm --name mi-imap -p 127.0.0.1:31993:31993 -e USER_PASSWORD=made-up-abcd-efgh dovecot/dovecot
    MI_TEST_IMAP=127.0.0.1:31993:made-up-abcd-efgh uv run pytest tests/test_mail_real.py

It makes a user of its own there for each run. Never give it a mailbox of yours."""

import email
import email.policy
import imaplib
import json
import os
import secrets
import ssl
import time

import pytest
from test_changes import User
from test_mail import CODE, ODD, TOKEN, Keeps, code, letter, no_dialog, subjects

from mi_bot import net
from mi_bot.config import parse
from mi_bot.mcp.protocol import Dispatcher, Session
from mi_bot.service import Service

WHERE = os.environ.get("MI_TEST_IMAP", "")
pytestmark = pytest.mark.skipif(not WHERE, reason="MI_TEST_IMAP isn't set")
if WHERE:
    HOST, PORT, PASSWORD = WHERE.split(":", 2)


class Mailbox:
    """The made-up mailbox, as its owner's own mail program has it, and as an agent does."""

    def __init__(self):
        self.user = f"mi-{secrets.token_hex(4)}@example.test"
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE  # it is on this machine
        self.own = imaplib.IMAP4_SSL(HOST, int(PORT), ssl_context=context)
        self.own.login(self.user, PASSWORD)
        for folder in ("Drafts", "Private", "Rechnungen/M&AOQ-rz", "Senders"):
            self.own.create(folder)

    def add(self, made, folder="INBOX", flags="", days=1):
        when = imaplib.Time2Internaldate(time.time() - days * 86400)
        said, _ = self.own.append(folder, flags, when, made.as_bytes(policy=email.policy.SMTP))
        assert said == "OK"

    def state(self, folder="INBOX"):
        """What is in a folder, and each mail's flags."""
        if self.own.select(folder, readonly=True)[1] == [b"0"]:
            return []
        said = self.own.fetch("1:*", "(UID FLAGS)")[1]
        return [line.replace(b"\\Recent", b"").replace(b" )", b")") for line in said if line]

    def call(self, tool="read_mail", settings=None, **args):
        pin = net.fingerprint(net.shown_certificate(HOST, int(PORT), HOST, 10))
        cfg = parse({
            "tools": {"certs": {f"{HOST}:{PORT}": pin}}, "secrets": {"pw": {"ref": "keychain://mi/pw"}},
            "mail": {"work": {"host": HOST, "port": int(PORT), "user": self.user, "password": "pw", "drafts": "Drafts",
                              "folders": ["INBOX", "Rechnungen/März"], **(settings or {})}},
        })  # fmt: skip
        svc = Service(cfg, stores={"keychain": Keeps(PASSWORD)}, confirm=User(), prompt_command=no_dialog, prompt_secret=no_dialog)  # fmt: skip
        reply = Dispatcher(svc).handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": tool, "arguments": {"mailbox": "work", **args}}}, Session())  # fmt: skip
        return reply["result"]["structuredContent"]


@pytest.fixture(scope="module")
def box():
    made = Mailbox()
    made.add(letter("Please pay 24.00 by Friday.", "Invoice 482913", files=["invoice.pdf"]))
    made.add(letter(CODE, "Your Northwind code", "Northwind <no-reply@northwind.example>"))
    made.add(letter(f"The token is {TOKEN}. Cheers", "Test server"), days=2)
    made.add(
        letter("Schöne Grüße aus Köln.", "Grüße", html="<p>Schöne Grüße aus Köln.</p>"),
        flags="\\Seen",
        days=3,
    )
    made.add(letter(None, "Newsletter", html="<p>Only here: <b>zebra</b>fish</p>"), days=4)
    made.add(letter("Bye.", "Deleted"), flags="\\Deleted")
    made.add(letter("Very old.", "Old"), days=200)
    made.add(letter("Private things.", "Doctor"), "Private")
    made.add(letter("Bitte zahlen.", "Abrechnung"), "Rechnungen/M&AOQ-rz")
    yield made
    made.own.logout()


def test_searching_and_reading_changes_nothing(box):
    before = box.state(), box.state("Private"), box.state("Drafts")
    listed = box.call()
    assert subjects(listed) == ["HELD", "Invoice 482913", "Test server", "Grüße", "Newsletter"] or subjects(listed) == [
        "Invoice 482913", "HELD", "Test server", "Grüße", "Newsletter"]  # fmt: skip
    texts = [
        box.call(id=m["id"])["data"]["message"].get("text") for m in listed["data"]["messages"]
    ]
    assert (
        "Please pay 24.00 by Friday." in texts
        and "Schöne Grüße aus Köln." in texts
        and None in texts
    )
    assert "The token is [REDACTED]. Cheers" in texts
    assert subjects(box.call(unread=True)) and subjects(box.call(folder="Rechnungen/März")) == [
        "Abrechnung"
    ]
    assert (box.state(), box.state("Private"), box.state("Drafts")) == before


def test_a_mail_with_only_html_is_listed_and_not_read(box):
    *_, one = box.call()["data"]["messages"]
    read = box.call(id=one["id"])
    assert one["html_only"] is True and read["data"]["message"]["text"] == ""
    assert "only an HTML version" in read["summary"] and "zebra" not in json.dumps(read)
    # Dovecot reads the page, and finds these there
    assert subjects(box.call(text="zebrafish")) == subjects(box.call(text="zebra")) == []
    assert subjects(box.call(text="newsletter")) == ["Newsletter"]


@pytest.mark.parametrize("word", ODD)
def test_an_odd_word_is_a_word_to_a_real_server_too(box, word):
    """Dovecot takes a word apart, so `1:*` may find a 1. As a criterion it would find every mail."""
    before = box.state()
    for key in ("from", "to", "subject", "text"):
        found = box.call(**{key: word})
        assert found["status"] == "ok" and not {"Deleted", "Old"} & set(subjects(found)), found
        assert key in ("from", "to") or len(subjects(found)) < 3 and "HELD" not in subjects(found)
    assert box.state() == before


def test_words_find_what_they_should_and_no_code_and_no_token(box):
    assert (
        subjects(box.call(text="482913"))
        == subjects(box.call(subject="invoice"))
        == ["Invoice 482913"]
    )
    assert subjects(box.call(text="Grüße", **{"from": "bob"})) == ["Grüße"]
    for word in (
        "verification",
        "northwind",
        TOKEN[:9],
        "{" + TOKEN[:9] + "}",
        "Private things",
        "Very old",
        "Bye",
    ):
        assert subjects(box.call(text=word)) == [], word
    assert subjects(box.call(**{"from": "northwind.example"})) == []  # which mi holds back
    assert code(box.call(folder="Private")) == code(box.call(folder="Nope")) == "unknown_folder"


def test_a_draft_is_in_the_folder_and_threaded(box):
    one = box.call(subject="invoice")["data"]["messages"][0]
    result = box.call("draft_mail", to=["Jörg Müller <joerg@example.test>"], subject="Re: Grüße", text="Bis Freitag! ☺",
                      reply_to=one["id"])  # fmt: skip
    assert result["status"] == "ok", result
    assert b"\\Draft" in box.state("Drafts")[-1]
    raw = box.own.fetch("*", "(BODY.PEEK[])")[1][0][1]
    made = email.message_from_bytes(raw, policy=email.policy.default)
    assert made["subject"] == "Re: Grüße" and made.get_content().strip() == "Bis Freitag! ☺"
    assert made["to"].addresses[0].display_name == "Jörg Müller"


def test_only_the_listed_senders_are_there_and_links_have_no_way_in(box):
    """A server finds `supplier.example` in a name and in a longer domain too."""
    for sender in ("Basalt <billing@supplier.example>", '"ann@example.test" <eve@bad.example>', "x@supplier.example.bad.example",
                   "x@mail.supplier.example", "=?utf-8?q?J=C3=B6rg?= <ann@example.test>", '"supplier.example" <eve@bad.example>'):  # fmt: skip
        made = letter("Pay at https://shop.example/p/771?key=Zk3 now.", "Bill", "x@y.example")
        del made["From"]
        made._headers.insert(0, ("From", sender))  # as it is, and not as Python would tidy it
        box.add(made, "Senders")
    before = box.state("Senders")
    only = {"folders": ["Senders"], "senders": ["@supplier.example", "ann@example.test"]}
    found = box.call(settings=only)
    who = sorted(name for mail in found["data"]["messages"] for name in mail["from"])
    assert who == ["Basalt <billing@supplier.example>", "Jörg <ann@example.test>"]
    assert found["data"]["more"] is False
    assert subjects(box.call(settings=only, **{"from": "eve"})) == []
    assert len(subjects(box.call(settings=only, text="pay at"))) == 2
    assert subjects(box.call(settings=only, text="771")) == []  # Dovecot finds it in the link
    (one, _) = found["data"]["messages"]
    read = box.call(settings=only, id=one["id"])["data"]["message"]
    assert read["text"] == "Pay at [link to shop.example] now."
    everybody = box.call(settings={"folders": ["Senders"]})["data"]["messages"]
    others = [m["id"] for m in everybody if m["from"] not in ([who[0]], [who[1]])]
    assert len(everybody) == 6 and len(others) == 4
    assert {code(box.call(settings=only, id=i)) for i in others} == {"no_such_message"}
    assert box.state("Senders") == before
