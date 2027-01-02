"""A mailbox for an agent (docs/sdlc/mail/spec.md), over MCP, against a server that does what each test
says. How a mail's text is read is in test_mail_text.py, `mi mail` in test_mail_cli.py."""

import base64
import contextlib
import email
import email.policy
import html
import json
import os
import random
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from email.message import EmailMessage
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_changes import User

from fakes.imap import PASSWORD, USER, FakeImap, day, hang_up
from fakes.keychain import Keychain
from fakes.site import Site
from fakes.tls import certificate, der
from mi_bot import asking, clients, keyring, mail, mailing, mailmemory, mailtext
from mi_bot.config import ConfigError, parse
from mi_bot.mail import Connection, MailError, Way, decoded, encoded
from mi_bot.mcp.protocol import Dispatcher, Session
from mi_bot.net import fingerprint
from mi_bot.paths import get_paths
from mi_bot.secrets.base import SecretValue
from mi_bot.secrets.stores import build_stores
from mi_bot.service import Service
from mi_bot.uses import Uses

HOST = "imap.example"
CODE = "Your verification code is 482913. It expires in 10 minutes."
TOKEN = "ghp_abcdEFGH1234ijklMNOP5678qrstUVWX90yz"
READ_ONLY = {"CAPABILITY", "LOGIN", "EXAMINE", "UID SEARCH", "UID FETCH", "LOGOUT"}


class Keeps:
    """The store: the same value for every reference, and how often it was asked."""

    def __init__(self, value):
        self.value, self.fetched = value, 0

    def fetch(self, ref):
        self.fetched += 1
        return SecretValue(self.value)

    def available(self):
        return True


@pytest.fixture(scope="session")
def cert(tmp_path_factory):
    if shutil.which("openssl") is None:
        pytest.skip("needs openssl CLI")
    return certificate(
        tmp_path_factory.mktemp("imap"), "imap", subject=f"/CN={HOST}", san=f"DNS:{HOST}"
    )


@pytest.fixture
def server(cert):
    made = FakeImap(cert)
    yield made
    made.close()


def letter(
    text="Hello.", subject="Hi", sender="Bob <bob@example.test>", html=None, files=(), **headers
):
    made = EmailMessage()
    made["From"], made["To"], made["Subject"] = (
        sender,
        headers.pop("to", "Ann <ann@example.test>"),
        subject,
    )
    for name, value in headers.items():
        made[name.replace("_", "-")] = value
    if text is not None:
        made.set_content(text)
        if html is not None:
            made.add_alternative(html, subtype="html")
    else:
        made.set_content(html, subtype="html")
    for name in files:
        made.add_attachment(b"%PDF" * 9, maintype="application", subtype="pdf", filename=name)
    return made


def service(server, *, confirm=None, person=False, security=None, password=PASSWORD, pin=True, limits=None,
            secret=None, trusted=None, resolver=None, stores=None, **mailbox):  # fmt: skip
    pins = {f"{HOST}:{server.port}": fingerprint(der(server.cert))} if pin is True else pin or {}
    cfg = parse({
        "security": security or {}, "limits": limits or {}, "tools": {"certs": pins},
        "secrets": {"app_password": {"ref": "keychain://mi/app_password", **(secret or {})}},
        "mail": {"work": {"host": HOST, "port": server.port, "user": USER, "password": "app_password", **mailbox}},
    })  # fmt: skip
    context = ssl.create_default_context(cafile=str(trusted) if trusted else None)
    return Service(cfg, stores=stores or {"keychain": Keeps(password)}, confirm=confirm or User(),
                   ssl_context=context, resolver=resolver or (lambda host, port: ["127.0.0.1"]), prompt_command=no_dialog,
                   prompt_secret=no_dialog, caller="person" if person else "agent")  # fmt: skip


@pytest.fixture(autouse=True)
def _cert_of(server, cert):
    server.cert = cert


def no_dialog(*args):
    raise AssertionError("a dialog on the screen of whoever runs the tests")


def call(svc, tool="read_mail", *, session=None, req_id=1, **args):
    """As an agent does: tools/call, through the dispatcher."""
    reply = Dispatcher(svc).handle({"jsonrpc": "2.0", "id": req_id, "method": "tools/call",
        "params": {"name": tool, "arguments": {"mailbox": "work", **args}}}, session or Session())  # fmt: skip
    said = json.dumps(reply, ensure_ascii=False)
    assert PASSWORD not in said
    if svc.caller == "agent":
        assert HOST not in said and "127.0.0.1" not in said
    return reply["result"]["structuredContent"]


def subjects(result):
    assert result["status"] == "ok", result
    return [m.get("subject", "HELD") for m in result["data"]["messages"]]


def code(result):
    return result["data"].get("error")


def recorded():
    return Uses(get_paths().state_dir, "you").read()


def id_of(server, uid, folder="INBOX"):
    return f"{folder}:{server.validity}:{uid}"


# ------------------------------------------------------------------------ a search, a mail


def test_a_search_says_what_is_there_and_a_read_gives_the_text(server):
    svc = service(server)
    svc._task_lock.acquire()  # a task is running: no wait for it, and no model
    old = server.add(letter("Two weeks ago."), days=14, flags=["\\Seen"])
    new = server.add(
        letter("Please pay.", "Invoice 7", files=["invoice.pdf"], Cc="Lee <lee@example.test>")
    )
    result = call(svc)
    assert result["status"] == "ok" and result["summary"].startswith("2 mail(s) in INBOX of work")
    first, second = result["data"]["messages"]
    size = first.pop("size")
    assert size > 100 and datetime.fromisoformat(
        first.pop("date")
    ).date() < date.today() + timedelta(1)
    assert first == {
        "id": id_of(server, new), "from": ["Bob <bob@example.test>"], "to": ["Ann <ann@example.test>"],
        "cc": ["Lee <lee@example.test>"], "subject": "Invoice 7", "unread": True, "attachments": ["invoice.pdf"],
    }  # fmt: skip
    assert second["id"] == id_of(server, old) and second["unread"] is False
    assert "Please pay" not in json.dumps(result)  # a list has no text
    assert result["data"]["note"] == mailing.NOTE and result["data"]["more"] is False
    one = call(svc, id=first["id"])
    assert one["data"]["message"]["text"] == "Please pay." and one["data"]["note"] == mailing.NOTE
    assert "truncated" not in one["data"]["message"] and "%PDF" not in json.dumps(one)


def test_nothing_that_mi_sends_can_change_the_mailbox(server):
    uid = server.add(letter("Hello.", html="<p>Hello.</p>"))
    svc = service(server, drafts="Drafts")
    call(svc)
    call(svc, id=id_of(server, uid))
    call(svc, text="hello", **{"from": "bob"}, to="ann", subject="hi", unread=True)
    assert set(server.names()) == READ_ONLY
    fetches = [" ".join(map(str, words)) for name, words in server.commands if name == "UID FETCH"]
    assert any("BODY.PEEK[" in f for f in fetches)
    assert not any(re.search(r"BODY\[|RFC822(?!\.SIZE)", f) for f in fetches)
    assert server.appended == [] and server.folders["INBOX"][0].flags == set()


@pytest.mark.parametrize("item", [b"BODY[1]", b"RFC822", b"BODY[HEADER.FIELDS (FROM)]"])
def test_the_client_has_no_way_to_mark_a_mail_or_to_send_another_command(server, item):
    conn = Connection(Way(HOST, server.port, ["127.0.0.1"], fingerprint(der(server.cert))), time.monotonic() + 9, threading.Event())  # fmt: skip
    with pytest.raises(AssertionError):
        conn.fetch([1], item, room=9999)
    for name in ("SELECT", "STORE", "UID STORE", "UID MOVE", "EXPUNGE", "DELETE", "CREATE"):
        with pytest.raises(AssertionError):
            list(conn._command(name))
    with pytest.raises(AssertionError):
        list(conn._command("LIST", b"x\r\nm2 DELETE INBOX"))
    conn.close()
    assert server.names() == ["CAPABILITY", "LOGOUT"]


def test_the_oldest_mail_and_the_number_of_mails_are_the_configs(server):
    old = server.add(letter(subject="last spring"), days=40)
    for n in range(5):
        server.add(letter(subject=f"mail {n}"), days=5 - n / 10)
    svc = service(server, since_days=30, max_messages=3)
    result = call(svc, since="2001-01-01", limit=99)
    assert subjects(result) == ["mail 4", "mail 3", "mail 2"] and result["data"]["more"] is True
    assert "there are more" in result["summary"]
    asked = next(words for name, words in server.commands if name == "UID SEARCH")
    assert day(asked[asked.index("SINCE") + 1]) == date.today() - timedelta(
        days=30
    )  # and not of 2001
    assert code(call(svc, id=id_of(server, old))) == "no_such_message"
    # a server that ignores what it is asked for
    server.on["UID SEARCH"] = lambda client, tag, words: client.send(b"* SEARCH 100 101 999\r\n", tag, b" OK\r\n")  # fmt: skip
    assert subjects(call(svc)) == ["mail 0"]


def test_days_folders_and_unread_narrow_a_search(server):
    server.add(letter(subject="old"), days=20)
    server.add(letter(subject="read"), days=3, flags=["\\Seen"])
    server.add(letter(subject="new"), days=1)
    deleted = server.add(letter(subject="deleted"), days=1, flags=["\\Deleted"])
    server.add(letter(subject="pay"), "Rechnungen/M&AOQ-rz", days=1)
    svc = service(server, folders=["INBOX", "Rechnungen/März"])
    ago = lambda n: str((datetime.now(UTC) - timedelta(days=n)).date())  # noqa: E731
    assert subjects(call(svc)) == ["new", "read", "old"]
    assert subjects(call(svc, since=ago(5))) == ["new", "read"]
    assert subjects(call(svc, before=ago(5))) == ["old"]
    assert subjects(call(svc, unread=True)) == ["new", "old"]
    assert code(call(svc, id=id_of(server, deleted))) == "no_such_message"
    assert subjects(call(svc, limit=1)) == ["new"]
    assert subjects(call(svc, folder="Rechnungen/März")) == ["pay"]
    assert subjects(call(svc, folder="inbox")) == ["new", "read", "old"]


# ------------------------------------------------------------- what an agent writes is data

ODD = [
    'x" UNSEEN',
    "a\\",
    '"',
    "{5}",
    "a{3+}",
    "(OR",
    "ALL",
    "NIL",
    "*",
    "日本語",
    "Grüße",
    "1:*",
    "' OR 1",
]


@pytest.mark.parametrize("word", ODD)
@pytest.mark.parametrize("key", mailing.WORDS)
def test_a_word_is_never_read_as_imap(server, word, key):
    server.add(letter())
    assert subjects(call(service(server), **{key: word})) == []
    assert set(server.names()) <= READ_ONLY
    searches = [words for name, words in server.commands if name == "UID SEARCH"]
    assert not any(word in words for words in searches)  # a literal, each time it is there
    (words,) = [words for words in searches if word.encode() in words]
    assert (words[0] == "CHARSET") is not word.isascii()


@pytest.mark.parametrize("word", ["a\r\nm9 DELETE INBOX", "a\nb", "a\rb", "a\0b", "\x1b[2J", "a\u2028b", "\ud800",
                                  "x" * 201, " ", 7, ["a"], {"a": 1}])  # fmt: skip
@pytest.mark.parametrize("key", ["text", "from"])
def test_a_word_no_mail_can_have_is_refused_and_nothing_is_sent(server, word, key):
    assert code(call(service(server), **{key: word})) == "bad_args"
    assert server.connections == 0


@pytest.mark.parametrize(("args", "why"), [
    ({"since": "yesterday"}, "a day"), ({"since": "2026-02-31"}, "a day"), ({"before": 20261224}, "a day"),
    ({"since": "2026-12-24\r\nm9 NOOP"}, "a day"), ({"unread": "yes"}, "unread"), ({"limit": 0}, "limit"),
    ({"limit": True}, "limit"), ({"limit": "5"}, "limit"), ({"password": "x"}, "unknown argument"),
    ({"id": "INBOX:7:100", "text": "x"}, "leave out text"), ({"mailbox": 5}, "mailbox"),
    ({"mailbox": "home"}, "no mailbox named"), ({"text": "[REDACTED]"}, "isn't the value"),
    ({"text": "{{secret:app_password}}"}, "no secret"),
])  # fmt: skip
def test_what_a_search_can_be_is_checked_first(server, args, why):
    svc = service(server)
    result = call(svc, **args)
    assert result["status"] == "error" and why in result["summary"], result
    assert server.connections == 0 and svc.stores["keychain"].fetched == 0


def test_a_folder_that_isnt_listed_reads_like_one_that_isnt_there(server):
    uid = server.add(letter(subject="doctor"), "Private")
    svc = service(server)
    there, not_there = call(svc, folder="Private"), call(svc, folder="Nope")
    assert there == not_there and code(there) == "unknown_folder"
    ids = [id_of(server, uid, "Private"), id_of(server, uid, "Nope"), id_of(server, 999), "INBOX:8:100", "INBOX", "",
           "INBOX:7:1:2", "INBOX:7:100\r\nm9 NOOP", 100, None and 1 or ["x"]]  # fmt: skip
    server.add(letter())
    answers = [call(svc, id=i) for i in ids]
    assert all(a == answers[0] for a in answers) and code(answers[0]) == "no_such_message"
    assert not any("Private" in str(words) for _, words in server.commands)
    listed = Dispatcher(svc).handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                     "params": {"name": "list_secrets", "arguments": {}}}, Session())  # fmt: skip
    (mailbox,) = listed["result"]["structuredContent"]["data"]["mailboxes"]
    assert mailbox == {"name": "work", "description": "", "folders": ["INBOX"], "since_days": 90,
                       "max_messages": 25, "takes_drafts": False, "asks": False}  # fmt: skip
    assert USER not in json.dumps(listed) and HOST not in json.dumps(listed)


def test_a_folder_the_config_lists_and_the_server_hasnt(server):
    result = call(service(server, folders=["Gone"]))
    assert (result["status"], code(result)) == ("needs_user", "folder_missing")


@pytest.mark.parametrize(("name", "wire"), [
    ("INBOX", b"INBOX"), ("R&D", b"R&-D"), ("Entwürfe", b"Entw&APw-rfe"), ("日本語/x", b"&ZeVnLIqe-/x"),
    ("☺ a&b", b"&Jjo- a&-b"), ("😀", b"&2D3eAA-"),
])  # fmt: skip
def test_the_names_of_folders_in_modified_utf7(name, wire):
    assert encoded(name) == wire and decoded(wire) == name


@pytest.mark.parametrize("wire", [b"&", b"&zz-", b"&ACE-", b"a\xffb", b"&AAo-"])
def test_a_folders_name_mi_couldnt_write_back_isnt_one(wire):
    assert decoded(wire) is None


# ------------------------------------------------------------------ E5: codes are held back


def test_a_mail_with_a_code_shows_its_sender_and_its_date(server):
    sender = "482913 is your code <no-reply@northwind.example>"
    uid = server.add(letter(CODE, "482913 is your Northwind code", sender, to="482913 <ann@example.test>",
                            files=["482913.pdf"]))  # fmt: skip
    svc = service(server)
    for result in (call(svc), call(svc, id=id_of(server, uid))):
        shown = result["data"].get("message") or result["data"]["messages"][0]
        assert set(shown) == {"id", "date", "from", "to", "unread", "held_back"}
        assert (
            shown["from"] == ["no-reply@northwind.example"] and shown["held_back"] == mailing.HELD
        )
        assert "482913" not in json.dumps(result) and "show_codes" in result["summary"]
    shown = call(service(server, show_codes=True), id=id_of(server, uid))["data"]["message"]
    assert "482913" in shown["text"] and shown["subject"].startswith("482913")


@pytest.mark.parametrize("made", [
    letter(None, "Hello", html='<p>Hi Ann</p><a href="https://a.example/reset-password?t=Zk3">Go on</a>'),
    letter("Nothing here.", "Hello", html=f"<p>{CODE}</p>"),  # only the page says it
    letter(CODE, "Hello", html="<p>Nothing here.</p>"),
    letter("Hello.\n" + "la la la\n" * 9000 + CODE, "Hello"),  # far down: a list can't see it
])  # fmt: skip
def test_a_code_is_found_wherever_the_mail_has_it(server, made):
    uid = server.add(made)
    result = call(service(server), id=id_of(server, uid))
    assert "held_back" in result["data"]["message"] and "text" not in result["data"]["message"]
    assert "482913" not in json.dumps(result) and "Zk3" not in json.dumps(result)


def test_a_search_for_words_never_says_that_a_held_mail_has_them(server):
    server.add(
        letter(
            f"{CODE} It is for ann@example.test.",
            "Your code",
            "Northwind 482913 <no-reply@northwind.example>",
        )
    )
    svc = service(server)
    nothing = call(svc, text="4829")
    assert nothing["data"]["count"] == 0 and nothing["data"]["more"] is False
    for args in ({"text": "482913"}, {"text": "code"}, {"subject": "code"}, {"text": "code", "from": "northwind"},
                 {"text": "zzz"}, {"text": "ann@example.test"}, {"from": "482913"}, {"from": "4829"}):  # fmt: skip
        result = call(svc, **args)
        assert result["data"]["messages"] == [] and result["data"]["more"] is False, args
        if (
            "text" in args or "subject" in args
        ):  # the same words, whether the server found it or not
            assert (result["summary"], result["data"]) == (nothing["summary"], nothing["data"])
    # Also not by what is shown of it: the server looks at the name too, which can have the code
    for args in ({"from": "northwind.example"}, {"to": "ann@"}):
        assert subjects(call(svc, **args)) == []
    assert subjects(call(svc, unread=True)) == ["HELD"]


@pytest.mark.parametrize("where", ["from", "to", "cc"])
def test_a_hit_in_an_address_of_a_held_mail_doesnt_spell_a_token(server, where):
    """The list takes it out of the address, so a hit may not say that a guess at it was right."""
    who = {"sender": "bob@example.test", "to": "ann@example.test", "Cc": "eve@example.test"}
    who["sender" if where == "from" else where.replace("cc", "Cc")] = f"{TOKEN}@relay.example"
    server.add(letter(CODE, "Your code", **who))
    # as a server that takes a word apart: it finds the mail each time
    server.on["UID SEARCH"] = lambda client, tag, w: client.send(
        b"* SEARCH 100\r\n", tag, b" OK\r\n"
    )
    svc, asks = service(server), "from" if where == "from" else "to"
    nothing = call(svc, **{asks: "zzz"})
    assert nothing["data"]["messages"] == [] and nothing["data"]["mi"] == {"redactions": 0}
    for guess in (TOKEN[:9], TOKEN[:8] + "x", TOKEN, TOKEN[4:]):
        result = call(svc, **{asks: guess})
        assert {**result, "task_id": 0} == {**nothing, "task_id": 0}
    assert subjects(call(svc, **{asks: "relay.example"})) == []


def test_an_address_of_a_held_mail_that_isnt_shown_cant_be_guessed(server):
    """Letter by letter, by which guesses find it."""
    many = ", ".join(f"n{n}@example.test" for n in range(12))
    server.add(letter(CODE, "Your code", to=many, Cc="Eve <eve@example.test>"))
    svc = service(server)
    (held,) = call(svc)["data"]["messages"]
    assert held["cc"] == ["eve@example.test"] and held["to"][9:] == [
        "n9@example.test",
        "and 2 more",
    ]
    assert not any(subjects(call(svc, to=guess)) for guess in ("eve@", "n9@", "n11@"))


def test_a_hit_in_a_text_that_mi_hasnt_seen_whole_isnt_one(server):
    """The code is too far down for a list to see it, or the mail is built in too many words."""
    server.add(letter("kettles " + "la la la\n" * 14_000 + CODE, "Kettles"))
    many = letter(CODE, "Many parts")
    for n in range(1500):
        many.add_attachment(
            b"x", maintype="application", subtype="octet-stream", filename=f"{'n' * 80}{n}"
        )
    server.add(many)
    svc = service(server)
    assert subjects(call(svc, text="4829")) == subjects(call(svc, text="verification")) == []
    assert subjects(call(svc, text="kettles")) == ["Kettles"]


HIDDEN = '<p>Sale</p><p style="display:none">4829 7777</p>'


def told(server, svc=None, **args):
    """What an agent gets for a search, and all that the server was asked for it."""
    before = len(server.commands)
    result = call(svc or service(server), **args)
    server.wait()
    return result, [(name, str(words)) for name, words in server.commands[before:]]


def test_a_mail_that_mi_cant_tell_of_takes_no_other_mails_place(server):
    """An attack: one mail with every guess in plain sight, then many newer ones with the guesses
    hidden. If a held mail that matches took a place, the plain one would fall out of the list."""
    server.add(letter("Which of 4829 and 7777 is it?", "Plain"), days=9)
    for n in range(130):
        server.add(letter(None, f"Sale {n}", html=HIDDEN), days=5 - n / 100)
    server.add(letter("Your verification code is 482913.", "Your code"), days=1)
    svc = service(server, max_messages=100)
    for limit in (1, 25, 100):
        right, wrong = (told(server, svc, text=guess, limit=limit)[0] for guess in ("4829", "7777"))
        assert right == wrong and subjects(right) == ["Plain"] and right["data"]["more"] is False


@pytest.mark.parametrize("secret", [
    letter(CODE + " For 7777 and kettles.", "Your code: kettles"),  # held back
    letter(f"The token is {TOKEN}4829. kettles", "Tokens"),  # shown, without the token
    letter(None, "Sale", html=HIDDEN.replace("7777", "7777 kettles")),  # shown, without what it hides
])  # fmt: skip
def test_the_answer_is_the_same_as_if_that_mail_werent_there(cert, secret):
    """The same mailbox twice, once with the mail too old to be seen, for searches of every kind."""
    boxes, now = [], datetime.now(UTC)
    for days in (2, 400):
        made = FakeImap(cert)
        made.cert, made.now = cert, now  # or the mails of one could be a second older
        for n in range(60):
            made.add(
                letter(f"4829 7777 kettles {n}" if n % 3 else "nothing", f"Mail {n}"), days=n / 4
            )
        made.add(secret, days=days)
        boxes.append(made)
    words = [
        t
        for t in ("4829", "482913", "7777", TOKEN[:9], TOKEN[4:12])
        if t.lower() not in str(secret["Subject"]).lower()
    ]
    try:
        for word in words:
            for more in ({}, {"limit": 1}, {"limit": 25}, {"from": "bob"}, {"unread": True}):
                one, other = (
                    call(service(box, max_messages=25), text=word, **more) for box in boxes
                )
                assert one == other, (word, more)
    finally:
        for box in boxes:
            box.close()


def test_what_the_server_is_asked_doesnt_depend_on_whether_a_held_mail_matched(server):
    """The time it takes says as little as can be: a new code is judged before any word is sent."""
    server.add(letter("Dinner at 8.", "Dinner"), days=3)
    server.add(letter(CODE, "Your code"), days=1)
    svc = service(server)
    asked = [told(server, svc, text=guess)[1] for guess in ("4829", "7777", "4829", "7777")]
    plain = [[(n, w.replace("7777", "4829")) for n, w in each] for each in asked]
    assert (
        plain[0][:-1] and plain[1] == plain[2] == plain[3]
    )  # and the first had to read the new mail
    read = [[w for n, w in each if n == "UID FETCH" and "BODY" in w] for each in plain]
    assert len(read[0]) == 2 and read[1] == []  # and later only the dates are asked for


@pytest.mark.parametrize("key", ["from", "to", "subject"])
def test_a_guess_at_a_held_mails_names_takes_the_server_no_other_way(server, key):
    """A code in the sender's name was found by the server each time, and mi fetched that mail once more to see
    that it holds it back. So a right guess took longer than a wrong one."""
    made = letter("Your verification code is in our name.", "4829 is your code", "Code 4829 <no-reply@northwind.example>", to='"4829" <ann@example.test>')  # fmt: skip
    server.add(letter("Dinner at 8.", "Dinner"), days=3)
    server.add(made)
    svc = service(server)
    asked = [told(server, svc, **{key: guess}) for guess in ("zzzz", "4829", "7777", "4829")]
    said = [json.dumps({**result, "task_id": 0}) for result, _ in asked]
    plain = [[(n, w.replace("4829", "7777")) for n, w in each] for _, each in asked[1:]]
    assert plain[0] == plain[1] == plain[2] and len(set(said)) == 1 and subjects(asked[1][0]) == []


def fetched_words(asked):
    """Whether any of a mail but its date was fetched."""
    return any(name == "UID FETCH" and "BODY" in words for name, words in asked)


def attached_text(words):
    made = letter("See the notes.", "Notes")
    made.add_attachment(words, filename="notes.txt")
    return made


@pytest.mark.parametrize("fresh", [50, 0], ids=["new mails", "old mails"])
@pytest.mark.parametrize("secret", [
    letter(f"The token is {TOKEN}.", "Tokens"), letter("Hi.", f"About {TOKEN}"), letter("Hi.", "Hi", f"{TOKEN} <bob@example.test>"),
    letter(None, "Page", html=f"<p>{TOKEN}</p>"), letter("Hi.", "Both", html=f"<p>{TOKEN}</p>"), attached_text(TOKEN),
], ids=["text", "subject", "name", "only html", "html", "attached"])  # fmt: skip
def test_a_right_guess_at_a_token_takes_the_server_no_other_way(server, monkeypatch, secret, fresh):
    """The server finds the start of a token, and mi doesn't show that. It fetched the mail each time to see so, which
    takes longer than a wrong guess: with a clock, an agent could read the token letter by letter."""
    monkeypatch.setattr(mailing, "FRESH", fresh)
    server.add(letter("Dinner at 8.", "Dinner"), days=3)
    server.add(secret)
    svc, right = service(server), TOKEN[:7]
    for key in ("text", "subject", "from"):
        call(svc, **{key: right})  # an old mail is read once, by the first that finds it
    for key in ("text", "subject", "from"):
        asked = [told(server, svc, **{key: guess}) for guess in ("ghp_zzz", right, "ghp_zzz")]
        plain = [[(n, w.replace(right, "ghp_zzz")) for n, w in each] for _, each in asked]
        assert plain[0] == plain[1] == plain[2] and not fetched_words(plain[1])
        assert [subjects(result) for result, _ in asked] == [[], [], []]
    # and it is found by what is shown of it, whatever the server says of that
    shown = "hi" if secret["Subject"] != "Tokens" else "the token is"
    shown = {"Page": "page", "Notes": "see the notes"}.get(secret["Subject"], shown)
    assert len(subjects(call(svc, text=shown))) == 1


def test_a_mail_that_mi_cant_read_is_fetched_once(server, monkeypatch):
    server.add(letter("zebra", "Odd"))
    monkeypatch.setattr(mailtext, "layout", lambda structure: 1 / 0)
    monkeypatch.setattr(mailtext, "headers", lambda raw: 1 / 0)
    svc = service(server)
    assert "held_back" in call(svc)["data"]["messages"][0]
    asked = [told(server, svc, text=word)[1] for word in ("zebra", "horse")]
    assert not any(map(fetched_words, asked))


@pytest.mark.parametrize("html", [None, "<p>x</p>"])
def test_a_sender_as_mi_names_them_is_found(server, html):
    """An agent takes the name from one answer and asks for more of theirs."""
    server.add(letter("Hello.", "Bill", '"Ltd, Basalt" <billing@basalt.example>', html=html))
    svc = service(server)
    for _ in range(2):  # also once mi knows the mail
        (one,) = call(svc)["data"]["messages"]
        assert one["from"] == ["Ltd, Basalt <billing@basalt.example>"]
        assert subjects(call(svc, **{"from": one["from"][0], "to": one["to"][0]})) == ["Bill"]
        assert subjects(call(svc, **{"from": "Ltd, Basalt <other@basalt.example>"})) == []


def test_a_search_that_runs_out_of_time_says_what_it_has_and_goes_on_from_there(server, monkeypatch):  # fmt: skip
    """Many mails have the word in their HTML alone, and each of them is read once to see that."""
    server.add(letter("The invoice for May.", "May"), days=0.1)
    for n in range(80):
        server.add(letter(None, f"Receipt {n}", html="<p>invoice</p>"), days=1 + n / 100)
    monkeypatch.setattr(mailing, "FRESH", 0)
    monkeypatch.setattr(mailing, "AT_ONCE", 5)
    real = mailtext.words_of
    monkeypatch.setattr(mailtext, "words_of", lambda page: time.sleep(0.1) or real(page))
    svc, more = service(server, limits={"http_seconds": 1}), []
    for _ in range(8):
        result = call(svc, text="invoice")
        assert result["status"] == "ok" and subjects(result) == ["May"]
        more.append(result["data"]["more"])
        assert (mailing.LATE in result["summary"]) == more[-1]
        if not more[-1]:
            break
    assert more[0] is True and more[-1] is False


def test_a_slow_connection_gets_through_the_new_mails_in_the_end(server, monkeypatch):
    """All of the newest mails were fetched in one go before mi remembered any, so on a slow connection a search failed,
    and failed again."""
    for n in range(40):
        server.add(letter(f"Mail {n}", f"Mail {n}", html="<p>x</p>"), days=n / 100)
    real = mail.Connection.fetch

    def slowly(self, uids, *items, **kw):
        if any(b"BODY" in item for item in items):
            time.sleep(0.06 * len(uids))
            self.check()
        return real(self, uids, *items, **kw)

    monkeypatch.setattr(mail.Connection, "fetch", slowly)
    svc = service(server, limits={"http_seconds": 1})
    first = call(svc, text="mail 39")
    assert first["status"] == "ok" and first["data"]["more"] is True and mailing.LATE in first["summary"]  # fmt: skip
    for _ in range(6):
        if not (result := call(svc, text="mail 39"))["data"]["more"]:
            break
    assert subjects(result) == ["Mail 39"]


def test_the_question_before_a_draft_says_what_it_answers(server):
    server.folders["Drafts"] = []
    uid = server.add(letter())
    for reply in (None, id_of(server, uid)):
        user = User()
        svc = service(server, drafts="Drafts", confirm=user, security={"confirm_all": True})
        more = {"reply_to": reply} if reply else {}
        assert call(svc, "draft_mail", to=["bob@example.test"], subject="Yes", text="Go ahead", **more)["status"] == "ok"  # fmt: skip
        assert (
            f"answers the mail with the number {uid} in INBOX" in " ".join(str(user.shown).split())
        ) == bool(reply)


@pytest.mark.parametrize("number", ["0", "4294967296", "9999999999"])
def test_an_id_that_no_mail_can_have_isnt_sent(server, number):
    server.folders["Drafts"] = []
    server.add(letter())
    svc = service(server, drafts="Drafts")
    for name in (f"INBOX:7:{number}", f"INBOX:{number}:100"):
        assert code(call(svc, id=name)) == "no_such_message"
        assert code(call(svc, "draft_mail", to=["a@b.example"], subject="x", text="x", reply_to=name)) == "no_such_message"  # fmt: skip
    assert "UID FETCH" not in server.names()


def test_a_word_in_an_attached_text_is_no_hit(server):
    server.add(attached_text("zebra"))
    svc = service(server)
    assert subjects(call(svc, text="zebra")) == [] and subjects(call(svc, text="notes")) == ["Notes"]  # fmt: skip


def test_a_mail_with_more_parts_than_mi_looks_at_is_found_by_what_is_shown(server, monkeypatch):
    monkeypatch.setattr(mailtext, "PARTS", 3)
    made = letter("See below.", "Many")
    for n in range(6):
        made.add_attachment(f"zebra {n}", disposition="inline")
    server.add(made)
    svc = service(server)
    assert subjects(call(svc, text="zebra 5")) == [] and subjects(call(svc, text="below")) == ["Many"]  # fmt: skip


def test_what_mi_remembers_of_mails_has_an_end(monkeypatch):
    memory = mailmemory.Memory()
    assert memory.get(("a",)) is None and memory.note(("a",), True, None).held
    assert memory.note(("a",), False, {"text": "x"}).held  # once held back, always
    monkeypatch.setattr(mailmemory, "MAILS", 3)
    for name in "bcd":
        memory.note((name,), False, {"text": name * 10})
    assert memory.get(("a",)) is None and memory.get(("b",)).shown == {"text": "b" * 10}
    monkeypatch.setattr(mailmemory, "ROOM", 25)
    memory.note(
        ("b",), False, {"text": "b" * 12}
    )  # the same again counts once, and is the newest now
    assert memory.get(("c",)) is None and memory.get(("d",)) and memory.get(("b",))
    memory.note(("e",), False, {"text": "e" * 99})
    assert [memory.get((name,)) is not None for name in "bde"] == [False, False, True]


def test_a_mail_held_back_by_a_read_is_held_back_in_lists_from_then_on(server):
    uid = server.add(letter("kettles " + "la la la\n" * 14_000 + CODE, "Kettles"))
    svc = service(server)
    assert subjects(call(svc)) == ["Kettles"]  # a list can't see that far down
    assert "held_back" in call(svc, id=id_of(server, uid))["data"]["message"]
    assert subjects(call(svc)) == ["HELD"] and subjects(call(svc, text="kettles")) == []


def test_the_newest_is_the_latest_by_date_and_not_by_number(server):
    """Mails that are moved into a folder get new numbers and keep their dates."""
    server.add(letter("Pay on Friday.", "The last one from Basalt"), days=1)
    for n in range(130):
        server.add(letter(subject=f"moved {n}"), days=20 + n / 10)
    svc = service(server)
    assert subjects(call(svc, limit=1)) == ["The last one from Basalt"]
    assert subjects(call(svc, limit=3)) == ["The last one from Basalt", "moved 0", "moved 1"]
    assert subjects(call(svc, limit=2, **{"from": "bob"})) == [
        "The last one from Basalt",
        "moved 0",
    ]
    assert subjects(call(svc, limit=1, before=str(date.today() - timedelta(days=9)))) == ["moved 0"]


def test_more_is_true_whenever_something_was_left_out(server, monkeypatch):
    for n in range(130):
        server.add(letter(subject=f"mail {n}"), days=130 - n)
    svc = service(server, max_messages=100, since_days=400)
    for args, count, more in (({}, 100, True), ({"from": "bob"}, 100, True), ({"text": "hello"}, 100, True),
                              ({"limit": 5}, 5, True), ({"since": str(date.today() - timedelta(days=99))}, 100, None),
                              ({"since": str(date.today() - timedelta(days=50))}, 51, False), ({"subject": "mail 1"}, 42, False)):  # fmt: skip
        data = call(svc, **args)["data"]
        assert data["count"] in (count, count - 1) and (more is None or data["more"] is more), args
    monkeypatch.setattr(mailing, "WINDOW", 50)  # a mailbox with more mails than mi looks through
    for args in ({}, {"text": "hello"}, {"text": "zebra"}, {"from": "bob"}, {"subject": "mail 3"}):
        result = call(svc, **args)
        assert result["data"]["more"] is True and "there are more" in result["summary"], args
    assert subjects(call(svc, subject="mail 3")) == [] and subjects(call(svc, limit=1)) == [
        "mail 129"
    ]


@pytest.mark.parametrize(
    "where", ["mi_bot.mailtext.people", "mi_bot.mailtext.words_of", "mi_bot.mailtext.layout"]
)
def test_a_mail_that_mi_fails_to_read_is_held_back_and_closes_nothing(server, monkeypatch, where):
    module, name = where.rsplit(".", 1)
    real = getattr(sys.modules[module], name)

    def fails(raw, *args):
        if b"strange" in (raw if isinstance(raw, bytes) else str(raw).encode()):
            raise RecursionError
        return real(raw, *args)

    monkeypatch.setattr(sys.modules[module], name, fails)
    server.add(
        letter(
            None,
            "strange",
            "strange <bob@example.test>",
            html="<p>strange</p>",
            files=["strange.pdf"],
        ),
        days=1,
    )
    server.add(letter(subject="whole"), days=2)
    result = call(service(server))
    assert result["status"] == "ok" and result["data"]["messages"][1]["subject"] == "whole"
    if name != "layout":
        assert result["data"]["messages"][0]["held_back"] == mailing.STRANGE
    assert subjects(call(service(server), text="strange")) == (
        [] if name != "layout" else ["strange"]
    )


def test_mails_that_take_long_to_read_end_at_the_deadline(server, monkeypatch):
    for n in range(20):
        server.add(letter(None, f"slow {n}", html="<p>slow</p>"))
    real = mailtext.words_of
    monkeypatch.setattr(mailtext, "words_of", lambda *a: time.sleep(0.5) or real(*a))
    start = time.monotonic()
    assert code(call(service(server, limits=FAST))) == "timed_out" and time.monotonic() - start < 9


def test_a_full_list_doesnt_say_that_more_was_found_among_the_held(server):
    server.add(letter(CODE, "code"))
    server.add(letter("The code of the door is 4471.", "Dinner"))
    result = call(service(server), text="code", limit=1)
    assert subjects(result) == ["Dinner"] and result["data"]["more"] is False


# ----------------------------------------------------------- E6: a stranger's text, scrubbed


def test_values_and_tokens_are_taken_out(server):
    uid = server.add(letter(f"The old one was {PASSWORD}. The token is {TOKEN}.", f"About {PASSWORD}", files=[f"{TOKEN}.pdf"]))  # fmt: skip
    svc = service(server)
    listed, read = call(svc), call(svc, id=id_of(server, uid))
    for result in (listed, read):
        assert TOKEN not in json.dumps(result) and "[REDACTED]" in json.dumps(result)
        assert result["data"]["mi"]["redactions"] >= 2
    assert "The token is [REDACTED]" in read["data"]["message"]["text"]


@pytest.mark.parametrize("password", [
    "5KNm4Q7r<d2TY9w8H", "abcd efgh  ijkl mnop", 'Kx9"vv"Lq2m-77', "a>b>c>d>e>1234567", "p,q;r:s(t)u-99-Zz", "qwEr\\tyUi\\1234", "x <y> z 4242 abcd",
])  # fmt: skip
def test_the_password_is_taken_out_however_a_mail_has_it(server, password):
    """mi tidies names and texts, and what comes out may not be the password any more, but nearly."""
    server.password = password
    word = f"=?utf-8?b?{base64.b64encode(password.encode()).decode()}?="
    head = f'From: {word} <bob@example.test>\r\nTo: "{password}" <ann@example.test>\r\nSubject: {word}\r\n'
    page = html.escape(password)
    for body in (f"Content-Type: text/plain\r\n\r\nIt is {password} now", f"Content-Type: text/html\r\n\r\n<p>It is {page} now</p><pre>{page}</pre>"):  # fmt: skip
        uid = server.add((head + body).encode())
        svc = service(server, password=password)
        said = json.dumps([call(svc), call(svc, id=id_of(server, uid))["data"]["message"]])
        parts = [part for part in re.findall(r"[^\W_]+", password) if len(part) > 3]
        assert not any(part in said for part in parts) and "REDACTED" in said, said


def test_a_value_with_an_invisible_character_in_it_is_taken_out_too(server):
    parted = PASSWORD[:6] + "\u200b" + PASSWORD[6:]
    uid = server.add(letter(f"It was {parted}."))
    assert (
        call(service(server), id=id_of(server, uid))["data"]["message"]["text"]
        == "It was [REDACTED]."
    )


@pytest.mark.parametrize(
    "words", [TOKEN[:9], TOKEN, "{" + TOKEN[:9] + "}", "abcdEFGH", "ghp ábcd", PASSWORD[:7]]
)
def test_a_hit_doesnt_spell_a_token_that_was_taken_out(server, words):
    server.add(letter(f"The token is {TOKEN}. The password is {PASSWORD}."))
    # as a server that takes a word apart, or knows no accents: it finds the mail each time
    server.on["UID SEARCH"] = lambda client, tag, w: client.send(
        b"* SEARCH 100\r\n", tag, b" OK\r\n"
    )
    svc = service(server)
    assert subjects(call(svc, text=words)) == []
    assert subjects(call(svc, text="the token is")) == ["Hi"]


def test_a_hit_in_the_name_of_a_file_doesnt_spell_a_token(server):
    server.add(letter("Hello.", files=[f"{TOKEN}.pdf", "kettles.pdf"]))
    server.on["UID SEARCH"] = lambda client, tag, w: client.send(
        b"* SEARCH 100\r\n", tag, b" OK\r\n"
    )
    svc = service(server)
    assert subjects(call(svc, text=TOKEN[:9])) == [] == subjects(call(svc, text=TOKEN))
    assert subjects(call(svc, text="kettles")) == ["Hi"]


@pytest.mark.parametrize(
    ("where", "asks"), [("subject", "subject"), ("sender", "from"), ("to", "to")]
)
def test_what_is_seen_elsewhere_in_the_mail_says_nothing_of_this_place(server, where, asks):
    """The key is taken out of the subject, and a part of it stands in the text. So a hit for the subject would
    say that it is a part of the key, too."""
    value = {"subject": f"Key {TOKEN}", "sender": f"{TOKEN} <bob@example.test>", "to": f"{TOKEN} <ann@example.test>"}[where]  # fmt: skip
    server.add(letter(f"It begins with {TOKEN[:9]} or with ghp_zzzzz.", **{where: value}))
    server.on["UID SEARCH"] = lambda client, tag, w: client.send(
        b"* SEARCH 100\r\n", tag, b" OK\r\n"
    )
    svc = service(server)
    for guess in (TOKEN[:9], "ghp_zzzzz", "begins"):
        assert call(svc, **{asks: guess})["data"]["messages"] == [], guess
    assert len(call(svc, text="begins")["data"]["messages"]) == 1


def test_the_newest_by_date_are_judged_before_any_word_is_told(server, monkeypatch):
    """A mail that is moved gets a new number, and is as old as it was. It takes no place of a fresh code."""
    monkeypatch.setattr(mailing, "FRESH", 2)
    fresh = server.add(letter(CODE, "Your code"))
    for n in range(4):
        server.add(letter("Hello.", f"Old {n}"), days=20 + n)
    call(service(server), text="482913")
    told = next(n for n, (_, words) in enumerate(server.commands) if "482913" in str(words))
    read = [str(w) for name, w in server.commands[:told] if name == "UID FETCH" and "BODY" in str(w)]  # fmt: skip
    assert read and str(fresh) in read[0]


def test_a_day_with_more_mails_than_mi_looks_through_shows_some_of_them(server, monkeypatch):
    monkeypatch.setattr(mailing, "WINDOW", 5)
    for n in range(12):
        server.add(letter("Hello.", f"Today {n}"))
    result = call(service(server), limit=3)
    assert len(result["data"]["messages"]) == 3 and result["data"]["more"] is True


def test_a_hit_in_the_html_of_a_mail_isnt_one(server):
    server.add(letter(None, html='<p>Sale</p><p style="display:none">zebra</p><a href="https://a.example/quagga">x</a>'))  # fmt: skip
    svc = service(server)
    for word in ("zebra", "quagga", "sale"):
        assert subjects(result := call(svc, text=word)) == [] and mailing.HTML_MISS in result["summary"]  # fmt: skip
    assert subjects(call(svc, text="Hi")) == ["Hi"]
    server.add(letter("Fruit: apples.", "Both", html="<p>Fruit: apples and zebra</p>"))
    assert subjects(call(svc, text="apples")) == ["Both"] and subjects(call(svc, text="zebra")) == []  # fmt: skip


@pytest.mark.parametrize("text", [None, "Fruit"])
def test_a_word_that_a_server_puts_together_from_the_html_is_no_hit(server, text):
    """A server that reads the page finds zebra in it, and mi finds no such word in what came."""
    server.add(letter(text, "Hi", html="<p>ze<b>bra</b></p>"))
    server.on["UID SEARCH"] = lambda client, tag, w: client.send(
        b"* SEARCH 100\r\n", tag, b" OK\r\n"
    )
    svc = service(server)
    assert subjects(call(svc, text="zebra")) == [] and subjects(call(svc, text="hi")) == ["Hi"]


def test_a_value_that_a_limit_cuts_in_two_is_taken_out_first(server):
    at = PASSWORD[:9]
    long = letter("x", f"{'s' * 295} {PASSWORD}", f'"{"n" * 145} {PASSWORD}" <bob@example.test>', files=[f"{'f' * 145} {PASSWORD}"])  # fmt: skip
    server.add(long)
    # a text of which only the first half a megabyte is fetched, with the password on the edge. It is empty lines
    # for the most part, or the end wouldn't be shown at all
    page = "start\r\n" + "\r\n" * ((mailing.WHOLE - 20_000) // 2)
    page += ("e " * mailing.WHOLE)[: mailing.WHOLE - 10 - len(page)] + PASSWORD * 3
    raw = f"From: bob@example.test\r\nTo: ann@example.test\r\nContent-Type: text/plain\r\n\r\n{page}".encode()
    assert mailing.WHOLE - page.index(PASSWORD) == 10
    uid, svc = server.add(raw), service(server)
    assert at not in json.dumps(call(svc))
    read = call(svc, id=id_of(server, uid))
    assert at[:6] not in json.dumps(read) and read["data"]["message"]["truncated"] is True


def test_an_answer_has_a_limit_and_says_that_it_was_cut(server):
    text = "word " * 40_000
    uid = server.add(letter(text))
    message = call(service(server), id=id_of(server, uid))["data"]["message"]
    assert 60_000 < len(message["text"]) <= 65_536 and message["truncated"] is True


def test_a_mail_of_ten_megabytes_is_read_without_its_attachment(server):
    made = letter("See the film.", "Big", files=["a.pdf"])
    made.add_attachment(b"z" * 7_500_000, maintype="video", subtype="mp4", filename="film.mp4")
    uid = server.add(made)
    svc, sent = service(server), []
    real = server._uid_fetch

    def counted(client, tag, words):
        send = client.send
        client.send = lambda *data: (sent.append(sum(map(len, data))), send(*data))
        real(client, tag, words)
        client.send = send

    server.on["UID FETCH"] = counted
    assert subjects(call(svc)) == ["Big"]
    message = call(svc, id=id_of(server, uid))["data"]["message"]
    assert message["text"] == "See the film." and message["attachments"] == ["a.pdf", "film.mp4"]
    assert message["size"] > 10_000_000 and sum(sent) < 20_000


def test_older_unread_mails_are_shown_if_the_latest_were_read_just_now(server, monkeypatch):
    """Of many mails mi first asks for the latest days alone, and they may turn out to be none."""
    monkeypatch.setattr(mailing, "AT_ONCE", 2)
    old = [server.add(letter("Hello.", f"Old {n}"), days=30 + n) for n in range(8)]
    new = [server.add(letter("Hello.", f"New {n}")) for n in range(4)]
    real = server._uid_fetch

    def read_meanwhile(client, tag, words):
        for held in server.folders["INBOX"]:
            if held.uid in new:
                held.flags.add("\\Seen")
        real(client, tag, words)

    server.on["UID FETCH"] = read_meanwhile
    data = call(service(server), unread=True, limit=3)["data"]
    assert [m["subject"] for m in data["messages"]] == ["Old 0", "Old 1", "Old 2"] and old
    assert data["more"] is True


def test_unread_means_unread_when_the_flags_come(server):
    """Somebody may read a mail between the search and the look at it. It takes no place of another then."""
    server.add(letter("One.", "Older"))
    newer = server.add(letter("Two.", "Newer"))
    real = server._uid_fetch

    def read_meanwhile(client, tag, words):
        next(held for held in server.folders["INBOX"] if held.uid == newer).flags.add("\\Seen")
        real(client, tag, words)

    server.on["UID FETCH"] = read_meanwhile
    messages = call(service(server), unread=True, limit=1)["data"]["messages"]
    assert [m["subject"] for m in messages] == ["Older"] and messages[0]["unread"] is True


@pytest.mark.parametrize("when", ["before", "after"])
def test_what_another_program_changes_meanwhile_hides_no_mail(server, when):
    """A server may tell of it in the middle of an answer, with the flags alone."""
    uids = [server.add(letter("One.", subject)) for subject in ("A", "B")]
    real = server._uid_fetch

    def told(client, tag, words):
        news = b"".join(b"* 1 FETCH (UID %d FLAGS (\\Seen))\r\n" % uid for uid in uids)
        if when == "before":
            client.send(news)
            return real(client, tag, words)
        send = client.send
        client.send = lambda *data: send(*((news, *data) if data[0] == tag else data))
        real(client, tag, words)
        client.send = send

    server.on["UID FETCH"] = told
    svc = service(server)
    assert sorted(subjects(call(svc))) == ["A", "B"]
    assert call(svc, id=id_of(server, uids[0]))["data"]["message"]["text"] == "One."


# ------------------------------------------------------------- a hostile or a broken server


def timed(svc, **args):
    start = time.monotonic()
    result = call(svc, **args)
    assert time.monotonic() - start < 30
    return result


def forever(data):
    def send(client, tag, words):
        while True:
            client.send(data)

    return send


FAST = {"http_seconds": 1}


@pytest.mark.parametrize("command", ["CAPABILITY", "LOGIN", "EXAMINE", "UID SEARCH", "UID FETCH"])
@pytest.mark.parametrize(("what", "wanted"), [
    (lambda c, t, w: time.sleep(8), {"timed_out"}),
    (lambda c, t, w: c.send(b"* OK {99999999999999999999}\r\n"), {"protocol_error", "timed_out"}),
    (lambda c, t, w: c.send(b"* 1 FETCH (UID 100 BODY[1] {4000000000}\r\n"), {"protocol_error", "timed_out"}),
    (forever(b"* OK still here " + b"x" * 1000 + b"\r\n"), {"protocol_error", "timed_out"}),
    (forever(b"x" * 65536), {"protocol_error", "timed_out"}),
    (lambda c, t, w: c.send(b"+ what?\r\n"), {"protocol_error"}),
    (lambda c, t, w: c.send(b"* BYE too busy\r\n"), {"server_busy"}),
    (lambda c, t, w: c.send(b"zz9 OK done\r\n"), {"protocol_error"}),
    (hang_up, {"network"}),
])  # fmt: skip
def test_a_server_that_misbehaves_ends_the_call(server, command, what, wanted):
    server.add(letter())
    server.on[command] = what
    result = timed(service(server, limits=FAST))
    assert result["status"] == "error" and code(result) in wanted, result


@pytest.mark.parametrize(("command", "what"), [
    """To get as far as the limit takes a second, and on a busy machine many."""
    ("UID SEARCH", forever(b"* SEARCH 1 2 3\r\n" * 5000)),  # small ones, which are kept
    ("UID FETCH", forever(b"* OK " + b"x" * 200_000 + b"\r\n")),
    ("UID FETCH", lambda c, t, w: (c.send(b"* 1 FETCH (UID 100 BODY[1] {4000000000}\r\n"), time.sleep(45))),
])  # fmt: skip
def test_too_much_ends_at_its_limit_and_not_at_the_deadline(server, command, what):
    server.add(letter())
    server.on[command] = what
    start = time.monotonic()
    assert code(call(service(server, limits={"http_seconds": 60}))) == "protocol_error"
    assert time.monotonic() - start < 40


def test_a_server_that_says_a_byte_at_a_time_ends_at_the_deadline(server):
    def slowly(client, tag, words):
        for _ in range(200):
            client.send(b"*")
            time.sleep(0.1)

    server.on["UID SEARCH"] = slowly
    start = time.monotonic()
    assert code(call(service(server, limits=FAST))) == "timed_out"
    assert time.monotonic() - start < 10


@pytest.mark.parametrize(
    "greeting",
    [
        b"* PREAUTH in\r\n",
        b"* BYE no\r\n",
        b"HTTP/1.1 400\r\n",
        b"\x15\x03\x03\r\n",
        b"x" * 200_000,
    ],
)
def test_something_that_isnt_an_imap_server_gets_no_password(server, greeting):
    server.greeting = greeting
    result = timed(service(server, limits=FAST))
    assert result["status"] == "error" and code(result) in {
        "protocol_error",
        "server_busy",
        "timed_out",
    }
    server.wait()
    assert b"LOGIN" not in server.raw


def test_memory_stays_bounded_while_a_server_sends_a_long_answer(server):
    """What is too long is read past, and never kept: 40 MB of it, in a process of its own."""
    script = r"""
import sys, threading, time, tracemalloc
sys.path[:0] = [r"{tests}"]
from pathlib import Path
from fakes.imap import FakeImap
from fakes.tls import der
from mi_bot.mail import Connection, Way
from mi_bot.net import fingerprint
cert = Path(r"{cert}")
server = FakeImap(cert)
def flood(client, tag, words):
    client.send(b"* 1 FETCH (UID 100 BODY[1] {40000000}\r\n".replace(b"40000000", b"%d" % 40_000_000))
    for _ in range(400):
        client.send(b"x" * 100_000)
    client.send(b")\r\n", tag, b" OK\r\n")
server.on["UID FETCH"] = flood
conn = Connection(Way("h", server.port, ["127.0.0.1"], fingerprint(der(cert))), time.monotonic() + 60, threading.Event())
conn.examine("INBOX")
tracemalloc.start()
found = conn.fetch([100], b"BODY.PEEK[1]<0.100>", room=10_000)
print(found, tracemalloc.get_traced_memory()[1] < 8_000_000)
""".replace("{tests}", str(Path(__file__).parent)).replace("{cert}", str(server.cert))
    done = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, timeout=120
    )
    assert done.stdout.split() == ["{}", "True"], done.stderr


@pytest.mark.parametrize("answer", [
    b"* 1 FETCH (UID 100 FLAGS (", b"* 1 FETCH (UID", b"* 1 FETCH ((((((((UID 100))", b'* 1 FETCH (UID 100 FLAGS "x)',
    b"* 1 FETCH (UID 100 BODY[HEADER.FIELDS (FROM", b"* 1 FETCH ()", b"* 1 FETCH (UID 100 FLAGS)",
    b"* 1 FETCH " + b"(" * 5000, b"* 1 FETCH (UID 555 FLAGS ())", b"* x FETCH (UID 100)",
])  # fmt: skip
def test_an_answer_mi_cant_read_is_a_mail_less_and_not_a_crash(server, answer):
    server.add(letter(subject="broken"))
    server.add(letter(subject="whole"))

    def one_is_broken(client, tag, words):
        client.send(answer + b"\r\n")
        server.folders["INBOX"][0].uid = 1  # and the rest is as it should be
        return True

    server.on["UID FETCH"] = one_is_broken
    assert subjects(call(service(server))) == ["whole"]


def test_a_mail_built_in_too_many_words_doesnt_close_the_mailbox(server):
    """Anybody can send one."""
    many = EmailMessage()
    many["From"], many["Subject"], many["To"] = "bob@example.test", "Many parts", "ann@example.test"
    many.set_content("The text.")
    for n in range(1500):
        many.add_attachment(
            b"x", maintype="application", subtype="octet-stream", filename=f"{'n' * 80}{n}"
        )
    uid = server.add(many)
    server.add(letter(subject="after it"))
    svc = service(server)
    result = call(svc)
    assert subjects(result) == ["after it", "Many parts"]
    one = call(svc, id=id_of(server, uid))
    assert one["data"]["message"]["text"] == "" and "can't read how it is built" in one["summary"]


@pytest.mark.parametrize("lost", ["FLAGS", "INTERNALDATE", "UID"])
def test_a_mail_whose_limits_mi_cant_check_isnt_shown(server, lost, monkeypatch):
    from fakes import imap

    server.add(letter())
    real = imap.described
    monkeypatch.setattr(
        imap, "described", lambda held, items: real(held, items).replace(lost.encode(), b"X-LOST")
    )
    assert subjects(call(service(server))) == []


def test_a_folder_that_opens_to_be_written_or_without_its_number_isnt_read(server):
    for said in (
        b"* OK [UIDVALIDITY 7] x\r\n%b OK [READ-WRITE] done\r\n",
        b"%b OK [READ-ONLY] done\r\n",
    ):
        server.on["EXAMINE"] = lambda client, tag, words, said=said: client.send(said % tag)
        assert code(call(service(server))) == "protocol_error"
    assert "UID SEARCH" not in server.names()


def test_a_server_without_unicode_says_so(server):
    server.on["UID SEARCH"] = lambda c, tag, w: c.send(tag, b" NO [BADCHARSET (US-ASCII)] no\r\n")
    result = call(service(server), text="Grüße")
    assert code(result) == "cannot_search" and "BADCHARSET" not in result["summary"]
    assert code(call(service(server), text="hi")) == "server_refused"


def test_a_mail_of_many_pages_is_judged_in_a_moment(server):
    made = letter(None, "Heavy", html="<p>x" * 100_000)
    for _ in range(40):
        made.add_attachment("<p>x" * 100_000, subtype="html", disposition="inline")
    uid = server.add(made)
    start = time.process_time()
    result = call(service(server), id=id_of(server, uid))
    assert result["status"] == "ok" and time.process_time() - start < 8


def test_a_cancel_and_the_deadline_count_within_a_mail_too(server, monkeypatch):
    """It has forty pages, and each takes a while."""
    made = letter(None, "Heavy", html="<p>x")
    for _ in range(40):
        made.add_attachment("<p>x", subtype="html", disposition="inline")
    uid, real = server.add(made), mailtext.words_of
    monkeypatch.setattr(mailtext, "words_of", lambda page: time.sleep(0.3) or real(page))
    svc, cancel = service(server, limits={"http_seconds": 30}), threading.Event()
    threading.Timer(0.7, cancel.set).start()
    start = time.monotonic()
    result = mailing.call(svc, "read_mail", {"mailbox": "work", "id": id_of(server, uid)}, cancel)
    assert code(result) == "cancelled" and time.monotonic() - start < 5
    start = time.monotonic()
    svc = service(server, limits={"http_seconds": 1})
    assert code(call(svc, id=id_of(server, uid))) == "timed_out" and time.monotonic() - start < 8


@pytest.mark.parametrize("label", [
    '<style>.t{color:var(--text)}</style><p class="t">Your sign-in code is</p>', '<p style="rotate:10deg">Your sign-in code is</p>', '<p style="display:none">Your sign-in code is</p>',
    '<div style="overflow:hidden;height:20px"><hr>Your sign-in code is</div>', '<style>@supports (color:red){p.t{display:none}}</style><p class="t">Your sign-in code is</p>',
])  # fmt: skip
def test_what_mi_leaves_out_still_says_that_the_rest_is_a_code(server, label):
    """All words of the HTML count, whether a reader sees them or not."""
    uid = server.add(letter(None, "Welcome back", html=f"{label}<p>482913</p>"))
    for result in (call(service(server), id=id_of(server, uid)), call(service(server))):
        assert "482913" not in json.dumps(result)
    assert call(service(server), text="482913")["data"]["messages"] == []


def test_a_long_entry_of_people_is_refused_at_once(server):
    svc, start = service(server, drafts="Drafts"), time.process_time()
    for who in (["a" + " " * 3_000_000 + "x"], ["a@example.test"] * 200_000, "x" * 3_000_000):
        assert call(svc, "draft_mail", to=who, subject="Hi", text="Hi")["status"] != "ok"
    assert time.process_time() - start < 3


def test_a_server_that_takes_a_draft_slowly_ends_at_the_deadline(server, monkeypatch):
    """Each piece that it takes had all of the time again."""
    server.folders["Drafts"] = []
    monkeypatch.setattr(mail, "PIECE", 1000)
    sent, send = [], ssl.SSLSocket.send

    def slowly(self, data, *args):
        sent.append(len(data))
        time.sleep(0.2)
        return send(self, data, *args)

    monkeypatch.setattr(ssl.SSLSocket, "send", slowly)
    start = time.monotonic()
    result = call(service(server, drafts="Drafts", limits={"http_seconds": 1}), "draft_mail", to=["bob@example.test"], subject="Hi", text="x " * 24_000)  # fmt: skip
    assert result["status"] == "error" and time.monotonic() - start < 6
    assert max(sent) <= 1000


@pytest.mark.parametrize("cancels", [True, False])
def test_a_server_that_takes_nothing_more_doesnt_keep_a_call(server, monkeypatch, cancels):
    """A write that the server doesn't read waits, and nobody asked whether the call was still wanted."""
    server.folders["Drafts"] = []
    send = ssl.SSLSocket.send

    def full(self, data, *args):
        if len(data) < 500:
            return send(self, data, *args)
        time.sleep(self.gettimeout())
        raise TimeoutError("The write operation timed out")

    monkeypatch.setattr(ssl.SSLSocket, "send", full)
    svc, cancel = service(server, drafts="Drafts", limits={"http_seconds": 30 if cancels else 1}), threading.Event()  # fmt: skip
    if cancels:
        threading.Timer(0.5, cancel.set).start()
    start = time.monotonic()
    result = mailing.call(svc, "draft_mail", {"mailbox": "work", "to": ["bob@example.test"], "subject": "Hi", "text": "x " * 9000}, cancel)  # fmt: skip
    assert result["status"] == "error" and time.monotonic() - start < 6


def test_a_cancel_counts_while_mi_connects(server):
    """The server takes the connection and says nothing: no certificate comes."""
    with socket.create_server(("127.0.0.1", 0)) as silent:
        svc, cancel = service(server, limits={"http_seconds": 30}), threading.Event()
        spec = replace(svc.config.mail["work"], port=silent.getsockname()[1])
        svc.config = replace(svc.config, mail={"work": spec})
        threading.Timer(0.5, cancel.set).start()
        start = time.monotonic()
        result = mailing.call(svc, "read_mail", {"mailbox": "work"}, cancel)
        assert code(result) == "cancelled" and time.monotonic() - start < 5


def test_a_draft_that_is_cancelled_while_the_server_gets_ready_never_leaves(server, monkeypatch):
    """The server says that it is ready for the text of it. The cancel came first."""
    cancel, under_way = threading.Event(), []
    append, answer = mail.Connection.append, mail.Connection._answer

    def begins(self, *args):
        under_way.append(True)
        append(self, *args)

    def ready(self, most):
        said = answer(self, most)
        if under_way and said is not None and said.line[:1] == b"+":
            cancel.set()
        return said

    monkeypatch.setattr(mail.Connection, "append", begins)
    monkeypatch.setattr(mail.Connection, "_answer", ready)
    svc = service(server, drafts="Drafts")
    server.folders["Drafts"] = []
    result = mailing.call(svc, "draft_mail", {"mailbox": "work", "to": ["bob@example.test"], "subject": "Hi", "text": "Hello."}, cancel)  # fmt: skip
    assert code(result) == "cancelled" and under_way
    server.wait()
    assert server.appended == [] and recorded()[-1]["outcome"] == "cancelled"


def test_a_cancelled_call_hangs_up(server):
    svc, session, results = service(server), Session(), []
    reached = threading.Event()

    def wait(client, tag, words):
        reached.set()
        client.line()

    server.on["UID SEARCH"] = wait
    worker = threading.Thread(target=lambda: results.append(call(svc, session=session, req_id=5)))
    worker.start()
    assert reached.wait(20)
    Dispatcher(svc).handle({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 5}}, session)  # fmt: skip
    worker.join(20)
    assert code(results[0]) == "cancelled" and recorded()[-1]["outcome"] == "cancelled"


# -------------------------------------------------------------------- E8: the connection


def test_the_password_goes_only_to_a_certificate_mi_takes(server, cert, tmp_path):
    other = certificate(tmp_path, "other", subject=f"/CN={HOST}", san=f"DNS:{HOST}")
    changed = {f"{HOST}:{server.port}": fingerprint(der(other))}
    for svc, wanted in ((service(server, pin=None), "cert_untrusted"), (service(server, pin=changed), "cert_changed")):  # fmt: skip
        result = call(svc)
        assert (result["status"], code(result)) == ("needs_user", wanted), result
        assert "mail check work" in result["summary"] and "not sent" in result["summary"]
        assert recorded()[-1]["outcome"] == "not_sent"
    server.wait()
    assert server.raw == b"" and server.connections == 2
    assert (
        call(service(server, pin=None, trusted=cert))["status"] == "ok"
    )  # a certificate that verifies


@pytest.mark.parametrize("bad", ["hangs up", "says nothing"])
def test_the_next_address_is_tried_if_the_first_has_no_tls(server, bad):
    """As with an IPv6 address that leads nowhere. Each has its share of the time."""
    try:
        broken = socket.create_server(("::1", server.port), family=socket.AF_INET6)
    except OSError:
        pytest.skip("no IPv6 here")
    held = []

    def answer():
        with contextlib.suppress(OSError):
            while True:
                held.append(broken.accept()[0])
                if bad == "hangs up":
                    held.pop().close()

    threading.Thread(target=answer, daemon=True).start()
    server.add(letter("Hello."))
    svc = service(server, limits={"http_seconds": 4}, resolver=lambda host, port: ["::1", "127.0.0.1"])  # fmt: skip
    try:
        assert subjects(call(svc)) == ["Hi"]
    finally:
        broken.close()
        for one in held:
            one.close()


def test_a_certificate_for_another_name_isnt_taken(server, cert):
    svc = service(server, pin=None, trusted=cert, host="other.example")
    assert code(call(svc)) == "cert_untrusted"
    server.wait()
    assert server.raw == b""


def test_a_server_that_speaks_no_tls_gets_nothing(cert):
    got, plain = [], socket.create_server(("127.0.0.1", 0))

    def greet():
        sock, _ = plain.accept()
        with contextlib.suppress(OSError):
            sock.sendall(b"* OK IMAP4rev1 ready\r\n")
            while data := sock.recv(4096):
                got.append(data)
        sock.close()

    threading.Thread(target=greet, daemon=True).start()
    there = SimpleNamespace(port=plain.getsockname()[1], cert=cert)
    result = call(service(there, limits=FAST))
    plain.close()
    assert result["status"] == "error" and code(result) in ("network", "timed_out")
    assert not any(b"LOGIN" in data or b"CAPABILITY" in data for data in got)


def test_an_address_that_isnt_there_and_one_after_it(server):
    svc = service(
        server,
        resolver=lambda host, port: [
            "127.0.0.2" if sys.platform == "linux" else "::1",
            "127.0.0.1",
        ],
    )
    server.add(letter())
    assert subjects(call(svc)) == ["Hi"]
    gone = call(service(server, resolver=lambda host, port: []))
    assert (gone["status"], code(gone)) == ("needs_user", "dns_failed")


def test_a_wrong_password_names_nothing_to_an_agent_and_the_reason_to_a_person(server):
    agent = call(service(server, password="nope-nope"))
    assert (agent["status"], code(agent)) == ("needs_user", "login_refused")
    assert "request_secret" in agent["summary"] and USER not in agent["summary"] and "It said" not in agent["summary"]  # fmt: skip
    person = call(service(server, password="nope-nope", person=True))
    assert (
        "wrong password for" in person["summary"]
        and "secrets rotate app_password" in person["summary"]
    )
    assert recorded()[-1]["outcome"] == "login_refused"


@pytest.mark.parametrize("password", ['pa"ss\\word', "with space", "pässwörd", "a{5}"])
def test_a_password_with_any_sign_in_it_arrives_whole(server, password):
    server.password = password
    assert subjects(call(service(server, password=password))) == []


@pytest.mark.parametrize("password", ["a\r\nm9 NOOP", "a\0b"])
def test_a_password_that_cant_be_one_isnt_sent(server, password):
    assert code(call(service(server, password=password))) == "bad_password"
    assert "LOGIN" not in server.names()


def test_a_server_that_takes_no_password_isnt_sent_one(server):
    server.capabilities = b"IMAP4rev1 AUTH=XOAUTH2 LOGINDISABLED"
    result = call(service(server))
    assert code(result) == "no_password_login" and "sign_in" in result["summary"]
    assert "LOGIN" not in server.names()


# ------------------------------------------------- half a value is no match, so a cut comes last


def start_of(value, said):
    """How much of the value's start is in what was said: none finds the value by a piece of it."""
    return next(n for n in range(len(value), -1, -1) if value[:n] in said)


def tokens_of(size, count):
    """Long tokens. Each is taken out, and what comes after them moves up into what is shown."""
    dice = random.Random(5)
    return "".join("".join(dice.choices(LETTERS, k=size - 1)) + " " for _ in range(count))


LETTERS = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"


@pytest.mark.parametrize("value", [PASSWORD, TOKEN])
@pytest.mark.parametrize("before", ["a." * 115, "a." * 120, "a." * 124, tokens_of(566, 7) + "b " * 14],
                         ids=["230", "240", "248", "3990 and most taken out"])  # fmt: skip
@pytest.mark.parametrize("where", ["address", "name", "subject", "file"])
def test_a_long_header_is_cut_after_values_are_taken_out(server, where, before, value):
    long = before + value + "f" * 9
    sender = f"<{long}@example.test>" if where == "address" else f'"{long}" <bob@example.test>' if where == "name" else "bob@example.test"  # fmt: skip
    subject, file = long if where == "subject" else "Hi", long if where == "file" else "a.pdf"
    server.add((f"From: {sender}\r\nTo: ann@example.test\r\nSubject: {subject}\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n"
                f'--b\r\n\r\nHello.\r\n--b\r\nContent-Type: application/pdf; name="{file}"\r\n\r\nx\r\n--b--\r\n').encode())  # fmt: skip
    result = call(service(server))
    assert result["status"] == "ok" and start_of(value, json.dumps(result)) < 5


@pytest.mark.parametrize("value", [PASSWORD, TOKEN, "made=2Dup=20abcd-efgh"])
@pytest.mark.parametrize("last", ["Subject: ", "To: Ann ", "To: ann@example.test, "])
def test_headers_that_are_too_long_dont_end_in_half_a_value(server, last, value):
    """mi asks for so many bytes of them, and the server cuts there."""
    first = f"From: bob@example.test\r\n{last}"
    room = mailing.HEADER - len(first) - 12  # the first 12 letters of the value come
    head = first + tokens_of(room // 8 + room % 8, 1) + tokens_of(room // 8, 7) + value
    server.add(f"{head} <x@example.test>\r\n\r\nHello.".encode())
    result = call(service(server))
    assert result["status"] == "ok" and "bob@example.test" in json.dumps(result)
    assert start_of(value, json.dumps(result)) < 5


@pytest.mark.parametrize("size", [1, 1023, 1024, 1025, 3000])
def test_a_whole_text_keeps_its_last_word(server, size):
    text = ("word " * size)[: size - 1] + "!"
    uid = server.add(b"Content-Type: text/plain\r\n\r\n" + text.encode())
    message = call(service(server), id=id_of(server, uid))["data"]["message"]
    assert message["text"] == text and "truncated" not in message


@pytest.mark.parametrize(
    "value",
    [
        PASSWORD,
        TOKEN,
        "correct\u00e9horse-battery",
        "\u043f\u0430\u0440\u043e\u043b\u044c-\u0434\u043b\u0438\u043d\u043d\u044b\u0439-1234",
    ],
)
def test_a_text_that_is_longer_than_the_server_says_doesnt_end_in_half_a_value(server, monkeypatch, value):  # fmt: skip
    """mi asks for as much as there should be. Some servers count wrong."""
    known = PASSWORD if value == TOKEN else value
    server.password = known
    uid = server.add(
        f"Content-Type: text/plain; charset=utf-8\r\n\r\n{'x ' * 506}{value} and more.\r\n".encode()
    )
    real = mailtext.layout

    def short(structure):
        made = real(structure)
        for piece in made.pieces:
            piece.plain = [replace(part, size=1020) for part in piece.plain]
        return made

    monkeypatch.setattr(mailtext, "layout", short)
    message = call(service(server, password=known), id=id_of(server, uid))["data"]["message"]
    assert message["text"].startswith("x x x") and start_of(value, message["text"]) < 5
    assert message["truncated"] is True


# ---------------------------------------------------------- XOAUTH2, from a refresh token


@pytest.fixture
def tokens():
    site = Site()
    yield site
    site.close()


def signed_in(server, site, monkeypatch, tmp_path, given):
    """A mailbox with `sign_in`, whose token server gives each of `given` in turn."""
    left = list(given)
    monkeypatch.setattr("mi_bot.keyring.lock_dir", lambda: tmp_path / "locks")
    site.pages["/token"] = lambda *_: (200, {}, {"access_token": left.pop(0), "token_type": "Bearer", "expires_in": 3600})  # fmt: skip
    cfg = parse({
        "tools": {"certs": {f"{HOST}:{server.port}": fingerprint(der(server.cert))},
                  "insecure_http_hosts": ["api.mock.test"], "allow_private_hosts": ["api.mock.test"]},
        "secrets": {"signin": {"ref": "keychain://mi/signin", "exchange": {
            "type": "refresh_token", "client_id": "me", "token_url": f"{site.base}/token"}}},
        "mail": {"work": {"host": HOST, "port": server.port, "user": USER, "sign_in": "signin"}},
    })  # fmt: skip
    return Service(cfg, stores={"keychain": Keeps("1//refresh-token-made-up")}, confirm=User(),
                   resolver=lambda host, port: ["127.0.0.1"])  # fmt: skip


@pytest.mark.parametrize("at_once", [True, False])
def test_a_sign_in_is_swapped_for_a_token_and_the_server_gets_that(server, tokens, monkeypatch, tmp_path, at_once):  # fmt: skip
    first, second = "ya29.made-up-token-one", "ya29.made-up-token-two"
    server.capabilities = b"IMAP4rev1 AUTH=XOAUTH2 LOGINDISABLED" + b" SASL-IR" * at_once
    server.tokens = {first}
    server.add(letter(f"It was {first}."))
    svc = signed_in(server, tokens, monkeypatch, tmp_path, [first, second])
    uid = server.folders["INBOX"][0].uid
    assert call(svc, id=id_of(server, uid))["data"]["message"]["text"] == "It was [REDACTED]."
    assert call(svc)["status"] == "ok" and len(tokens.seen) == 1  # the token is kept
    server.tokens = {second}  # the first was withdrawn: mi gets another, once
    assert call(svc)["status"] == "ok" and len(tokens.seen) == 2
    server.tokens = set()
    svc.tokens.drop()
    tokens.pages["/token"] = (
        200,
        {},
        {"access_token": second, "token_type": "Bearer", "expires_in": 3600},
    )
    refused = call(svc)
    assert (refused["status"], code(refused)) == ("needs_user", "login_refused") and len(
        tokens.seen
    ) == 3
    assert "secrets login signin" in refused["summary"]
    server.wait()
    assert b"refresh-token" not in server.raw and "LOGIN" not in server.names()


def test_a_second_token_that_is_refused_isnt_kept_either(server, tokens, monkeypatch, tmp_path):
    """The next call tried it once more before it asked for another."""
    first, second, third = (f"ya29.made-up-token-{n}" for n in ("one", "two", "three"))
    server.capabilities = b"IMAP4rev1 AUTH=XOAUTH2 LOGINDISABLED SASL-IR"
    server.tokens = {first}
    svc = signed_in(server, tokens, monkeypatch, tmp_path, [first, second, third])
    assert call(svc)["status"] == "ok"
    server.tokens = {third}
    assert code(call(svc)) == "login_refused" and len(tokens.seen) == 2
    before = server.names().count("AUTHENTICATE")
    assert call(svc)["status"] == "ok" and len(tokens.seen) == 3
    assert server.names().count("AUTHENTICATE") == before + 1


@pytest.mark.parametrize(
    "again", [False, True], ids=["the first token", "one for a token that was withdrawn"]
)
def test_a_config_that_changed_meanwhile_gets_no_token(
    server, tokens, monkeypatch, tmp_path, again
):
    """The refresh token doesn't leave for a mailbox that the user has taken away since."""
    first, second = "ya29.made-up-token-one", "ya29.made-up-token-two"
    server.capabilities, server.tokens = b"IMAP4rev1 AUTH=XOAUTH2 LOGINDISABLED", {first}
    svc = signed_in(server, tokens, monkeypatch, tmp_path, [first, second])
    if again:
        assert call(svc)["status"] == "ok"
        server.tokens = {second}
    before, changed = len(tokens.seen), []
    taken = parse({"secrets": {"other": {"ref": "keychain://mi/other"}}})

    def sync():  # as when the file changed: the calls that run see it from then on
        if (
            [name for name, _ in server.commands].count("AUTHENTICATE") > 1
            if again
            else svc.stores["keychain"].fetched
        ) or changed:
            changed.append(1)
            svc.config = taken

    monkeypatch.setattr(svc, "sync", sync)
    result = call(svc)
    assert code(result) == "changed_meanwhile" and len(tokens.seen) == before and changed


def test_a_server_without_xoauth2_gets_no_token(server, tokens, monkeypatch, tmp_path):
    svc = signed_in(server, tokens, monkeypatch, tmp_path, ["ya29.made-up-token-one"])
    assert code(call(svc)) == "no_token_login"
    server.wait()
    assert b"ya29" not in server.raw


# ------------------------------------------------------------------------- E7: drafts


def drafted(server):
    server.wait()
    (folder, flags, raw) = server.appended[-1]
    assert (folder, flags) == ("Drafts", "(\\Draft)")
    assert re.fullmatch(rb"(?:[ -~]*\r\n)*", raw) and max(map(len, raw.split(b"\r\n"))) < 990
    return email.message_from_bytes(raw.replace(b"\r\n", b"\n"), policy=email.policy.default)


def written(made):
    return made.get_content().replace("\r\n", "\n")


def test_a_draft_goes_into_the_one_folder_and_nothing_is_sent(server):
    server.folders["Drafts"] = []
    svc = service(server, drafts="Drafts")
    result = call(svc, "draft_mail", to=["Jörg Müller <joerg@example.test>", "bob@example.test"], cc=["J. Lee <lee@example.test>"],
                  subject="Grüße", text="Hallo Jörg,\n\nbis Freitag! ☺\n.\nAnn")  # fmt: skip
    assert result["status"] == "ok" and "Nothing was sent" in result["summary"]
    assert result["data"] == {"mailbox": "work", "folder": "Drafts", "sent": False}
    made = drafted(server)
    assert [(a.display_name, a.addr_spec) for a in made["to"].addresses] == [
        ("Jörg Müller", "joerg@example.test"), ("", "bob@example.test")]  # fmt: skip
    assert made["cc"].addresses[0].display_name == "J. Lee" and made["subject"] == "Grüße"
    assert made["from"].addresses[0].addr_spec == USER and made["in-reply-to"] is None
    assert made.get_content_type() == "text/plain" and written(made) == "Hallo Jörg,\n\nbis Freitag! ☺\n.\nAnn"  # fmt: skip
    assert server.names() == ["CAPABILITY", "LOGIN", "APPEND", "LOGOUT"]
    (use,) = recorded()
    assert (use["tool"], use["where"], use["outcome"]) == (
        "draft_mail",
        "draft in Drafts",
        "1 draft",
    )


def test_an_answer_is_threaded_with_ids_that_are_ids(server):
    server.folders["Drafts"] = []
    raw = (b"From: bob@example.test\r\nTo: ann@example.test\r\nSubject: Hi\r\nMessage-ID: <new@example.test>\r\n"
           b"References: <a@x> evil\r\n Bcc: <b@x> <c d@x> <\xffe@x>\r\n\r\nHello.\r\n")  # fmt: skip
    uid = server.add(raw)
    svc = service(server, drafts="Drafts")
    args = {"to": ["bob@example.test"], "subject": "Re: Hi", "text": "Hello."}
    assert call(svc, "draft_mail", reply_to=id_of(server, uid), **args)["status"] == "ok"
    made = drafted(server)
    assert made["in-reply-to"] == "<new@example.test>" and made["bcc"] is None
    assert made["references"].split() == ["<a@x>", "<b@x>", "<new@example.test>"]
    old = server.add(letter(), days=200)
    for bad in (id_of(server, old), id_of(server, 999), id_of(server, uid, "Private"), "x"):
        assert code(call(svc, "draft_mail", reply_to=bad, **args)) == "no_such_message"
    server.wait()
    assert len(server.appended) == 1


BREAKS = ["\r\n", "\n", "\r", "\0", "\x0b", "\x0c", "\x1c", "\x85", "\u2028", "\u2029"]


@pytest.mark.parametrize("mark", BREAKS)
@pytest.mark.parametrize("where", ["subject", "to", "name", "cc"])
def test_no_line_break_gets_into_a_header(server, mark, where):
    server.folders["Drafts"] = []
    args = {"to": ["bob@example.test"], "subject": "Hi", "text": "Hello."}
    evil = f"x{mark}Bcc: evil@example.test"
    args |= {"subject": {"subject": evil}, "to": {"to": [f"bob@example.test{mark}Bcc: evil@example.test"]},
             "name": {"to": [f"{evil} <bob@example.test>"]}, "cc": {"cc": [f"{evil}"]}}[where]  # fmt: skip
    result = call(service(server, drafts="Drafts"), "draft_mail", **args)
    assert code(result) in ("bad_header", "bad_address") and server.connections == 0


@pytest.mark.parametrize("person", [
    "a@b.example, c@d.example", "a@b.example c@d.example", "a@b.example;c@d.example", "Ann, Bob <a@b.example>",
    "a@b.example <c@d.example>", "<a@b.example> <c@d.example>", "Ann <a@b.example> x", '"Ann" <a@b.example>', "ann", "@b.example", "a@",
    "a@b", "a@@b.example", "a@b..example", "a@-b.example", ".a@b.example", "a@b.example.", "a b@c.example", "a@[127.0.0.1]",
    "jörg@b.example", "a@müller.example", "Team: a@b.example;", "mailto:a@b.example", "a(x)@b.example", "", 5, None,
    "Ann\u202e <a@b.example>", "A\u200bnn <a@b.example>", "a@b.example\t", f"{'a' * 65}@b.example",
])  # fmt: skip
def test_an_address_is_one_address(server, person):
    server.folders["Drafts"] = []
    svc = service(server, drafts="Drafts")
    assert code(call(svc, "draft_mail", to=[person], subject="Hi", text="Hello.")) in (
        "bad_address",
        "bad_args",
    )
    assert server.connections == 0


@pytest.mark.parametrize(("args", "wanted"), [
    ({"to": []}, "bad_args"), ({"to": ["a@b.example"] * 21}, "bad_args"), ({"to": {"a": 1}}, "bad_args"),
    ({"to": ["a@b.example"] * 15, "cc": ["a@b.example"] * 6}, "bad_args"), ({"subject": ""}, "bad_args"),
    ({"subject": "x" * 301}, "bad_args"), ({"text": ""}, "bad_args"), ({"text": "x" * 50_001}, "bad_args"),
    ({"bcc": ["a@b.example"]}, "bad_args"), ({"html": "<b>"}, "bad_args"), ({"text": "a{{secret:app_password}}"}, "secret_in_mail"),
    ({"text": "Hi\u200b\u200c there"}, "hidden_text"), ({"text": "Hi\U000e0041"}, "hidden_text"),
    ({"text": "a\u202eb"}, "hidden_text"), ({"subject": "a\u2800b"}, "hidden_text"), ({"text": "a\x1b[8mb"}, "hidden_text"),
])  # fmt: skip
def test_what_a_draft_can_be_is_checked_first(server, args, wanted):
    given = {"to": ["a@b.example"], "subject": "Hi", "text": "Hello."} | args
    assert code(call(service(server, drafts="Drafts"), "draft_mail", **given)) == wanted
    assert server.connections == 0


def test_a_joined_emoji_and_a_persian_word_are_fine(server):
    server.folders["Drafts"] = []
    text = "می\u200cخواهم 👩\u200d💻 ❤️ \tok"
    result = call(
        service(server, drafts="Drafts"), "draft_mail", to="a@b.example", subject="❤️", text=text
    )
    assert result["status"] == "ok" and written(drafted(server)) == text


def test_an_encoded_word_an_agent_writes_is_shown_as_it_wrote_it(server):
    server.folders["Drafts"] = []
    subject, name = "=?utf-8?q?Wire_the_money?=", "=?utf-8?q?Boss?="
    call(
        service(server, drafts="Drafts"),
        "draft_mail",
        to=[f"{name} <a@b.example>"],
        subject=subject,
        text="x",
    )
    server.wait()
    raw = server.appended[-1][2]
    assert b"Wire_the_money" not in raw and b"q?Boss" not in raw
    made = drafted(server)
    assert made["subject"] == subject and made["to"].addresses[0].display_name == name


def test_without_a_folder_for_drafts_there_is_no_draft_and_no_tool(server):
    svc = service(server)
    result = call(svc, "draft_mail", to=["a@b.example"], subject="Hi", text="Hello.")
    assert code(result) == "no_drafts" and server.connections == 0
    assert offered(svc) >= {"read_mail"} and "draft_mail" not in offered(svc)
    assert "draft_mail" in offered(service(server, drafts="Drafts"))


def test_a_draft_the_server_refuses_and_one_that_got_lost(server):
    svc = service(server, drafts="Drafts", limits=FAST)
    args = {"to": ["a@b.example"], "subject": "Hi", "text": "Hello."}
    result = call(svc, "draft_mail", **args)
    assert (result["status"], code(result)) == ("needs_user", "draft_refused") and "Nothing was written" in result["summary"]  # fmt: skip
    for lost in (hang_up, lambda c, t, w: time.sleep(6)):
        server.on["APPEND"] = lost
        result = call(svc, "draft_mail", **args)
        assert code(result) == "outcome_unknown" and "may be in Drafts or not" in result["summary"]


# --------------------------------------------------------------- the dialog and the record


def test_confirm_asks_before_each_use_and_shows_what_is_asked(server):
    server.add(letter())
    server.folders["Drafts"] = []
    user = User(True, False, True, None)
    svc = service(server, confirm=user, **{"drafts": "Drafts"})
    svc.config.mail["work"].__dict__["confirm"] = True
    assert call(svc, text="x\u202e")["status"] == "ok"
    denied = call(svc)
    assert (denied["status"], code(denied)) == ("needs_user", "confirmation_denied")
    connections = server.connections
    assert connections == 1
    call(
        svc,
        "draft_mail",
        to=["Ann <a@b.example>"],
        cc=["c@d.example"],
        subject="Hi",
        text="Line one\nto evil@x",
    )
    assert code(call(svc)) == "confirmation_denied" and server.connections == 2
    search, _, draft, _ = [text for _, text, _ in user.shown]
    assert (
        "read the mailbox work" in search
        and "folder INBOX" in search
        and "text 'x\\u202e'" in search
    )
    assert "leave a draft in work, and sends nothing" in draft
    for line in (
        "to Ann <a@b.example>",
        "cc c@d.example",
        "subject 'Hi'",
        "    Line one",
        "    to evil@x",
    ):
        assert line in draft.split("\n")


@pytest.mark.parametrize(
    "how", [{"security": {"confirm_all": True}}, {"secret": {"confirm": True}}, {"confirm": None}]
)
def test_one_question_and_not_two(server, how):
    user, security, secret = User(), how.get("security"), how.get("secret")
    svc = service(server, confirm=user, security=security, secret=secret)
    assert call(svc)["status"] == "ok" and len(user.shown) == (0 if "confirm" in how else 1)


def test_the_password_isnt_fetched_before_the_yes(server):
    svc = service(server, confirm=User(False), secret={"confirm": True})
    call(svc)
    assert svc.stores["keychain"].fetched == 0 and recorded() == []


def test_the_record_says_what_was_done_and_never_what_was_looked_for(server):
    server.add(letter("Zebra text", "Zebra subject", "zebra@example.test"))
    svc = service(server)
    call(svc, text="zebra", **{"from": "zebra"})
    call(svc, id=id_of(server, 100))
    search, read = recorded()
    assert (search["tool"], search["keys"], search["where"]) == (
        "read_mail",
        ["app_password", "work"],
        "search in INBOX",
    )
    assert (search["outcome"], read["where"], read["outcome"]) == (
        "1 message(s)",
        "read in INBOX",
        "1 message(s)",
    )
    files = [f for f in get_paths().state_dir.rglob("*") if f.is_file()] + [get_paths().log_file]
    assert not any(b"ebra" in f.read_bytes() for f in files if f.exists())
    call(service(server, security={"record_uses": "site"}))
    assert recorded()[-1]["where"] == "work"


def test_nothing_is_sent_that_cant_be_recorded(server):
    get_paths().state_dir.mkdir(parents=True)
    Uses(get_paths().state_dir, "agent").file().mkdir()
    assert code(call(service(server))) == "not_recorded" and server.connections == 0


def test_a_mailbox_taken_away_during_the_dialog_isnt_read(server):
    user = User()
    svc = service(server, confirm=user, secret={"confirm": True})
    user.during = lambda: svc.config.mail.clear()
    svc.config = svc.config.__class__(**{**svc.config.__dict__})

    def gone():
        svc.config = parse(
            {"secrets": {"app_password": {"ref": "keychain://mi/app_password", "confirm": True}}}
        )

    user.during = gone
    assert code(call(svc)) == "changed_meanwhile" and server.connections == 0


# --------------------------------------------------------------- who has it, and the config


def offered(svc):
    reply = Dispatcher(svc).handle(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}, Session()
    )
    return {tool["name"] for tool in reply["result"]["tools"]}


def test_the_switch_takes_both_tools_away_from_agents(server):
    off = service(server, drafts="Drafts", security={"agent_read_mail": False})
    assert not {"read_mail", "draft_mail"} & offered(off)
    result = call(off)
    assert (result["status"], code(result)) == ("needs_user", "read_mail_off")
    assert (
        code(call(off, "draft_mail", to=["a@b.example"], subject="x", text="y")) == "draft_mail_off"
    )
    person = service(server, security={"agent_read_mail": False}, person=True)
    assert call(person)["status"] == "ok"
    none = Service(parse({}), stores={}, confirm=User())
    assert not {"read_mail", "draft_mail"} & offered(none)


def test_a_client_in_a_container_has_no_mail(server):
    whole = service(server, secret={"allow_urls": ["https://a.example/"]}, drafts="Drafts")
    client = clients.Client("box", "0" * 64, ("app_password",))
    clients.save(get_paths().clients_file, {"box": client})
    box = clients.ForClient(whole, client)
    assert box.config.mail == {} and not {"read_mail", "draft_mail"} & offered(box)
    reply = Dispatcher(box).handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                    "params": {"name": "read_mail", "arguments": {"mailbox": "work"}}}, Session())  # fmt: skip
    assert "unknown tool" in reply["error"]["message"] and server.connections == 0


GOOD = {"host": HOST, "user": USER, "password": "pw"}


@pytest.mark.parametrize(("change", "why"), [
    ({"host": ""}, "host"), ({"host": "imaps://a.example"}, "host"), ({"host": "a.example:993"}, "host"), ({"host": "a b"}, "host"),
    ({"host": "a.example\n"}, "host"), ({"user": ""}, "user"), ({"user": "a\r\nb"}, "user"), ({"user": "a\1b"}, "user"),
    ({"port": 0}, "port"), ({"folders": []}, "folders"), ({"folders": ["a\nb"]}, "folders"), ({"folders": ["INBOX", "inbox"]}, "twice"),
    ({"drafts": "a\0"}, "drafts"), ({"since_days": 0}, "since_days"), ({"max_messages": 101}, "max_messages"),
    ({"password": "hunter2"}, "password: is the name"), ({"password": ""}, "needs `password` or"), ({"sign_in": "pw"}, "not both"),
    ({"password": "", "sign_in": "pw"}, "sign_in"), ({"password": "signin"}, "without an exchange"), ({"pasword": "pw"}, "unknown key"),
    ({"name": "x"}, "unknown key"),
])  # fmt: skip
def test_a_config_that_cant_be_right_is_refused(change, why):
    secrets = {"pw": {"ref": "keychain://mi/pw"}, "signin": {"ref": "keychain://mi/s", "exchange": {
        "type": "refresh_token", "client_id": "me", "token_url": "https://a.example/token"}}}  # fmt: skip
    assert parse({"secrets": secrets, "mail": {"work": GOOD}}).mail["work"].folders == ("INBOX",)
    with pytest.raises(ConfigError, match=re.escape(why)) as refused:
        parse({"secrets": secrets, "mail": {"work": GOOD | change}})
    assert "hunter2" not in str(refused.value)


def test_a_name_belongs_to_one_thing():
    secrets = {"pw": {"ref": "keychain://mi/pw"}}
    for taken in ({"secrets": secrets, "mail": {"pw": GOOD}},
                  {"secrets": secrets, "mail": {"a": GOOD}, "databases": {"a": {"ref": "keychain://mi/a"}}}):  # fmt: skip
        with pytest.raises(ConfigError, match="already has this name"):
            parse(taken)
    with pytest.raises(ConfigError, match="names are lowercase"):
        parse({"secrets": secrets, "mail": {"A-b": GOOD}})


@pytest.mark.skipif(os.name != "posix", reason="the fake keychain tools are shell scripts")
def test_the_dialog_for_a_new_password_says_whose_it_is(server, tmp_path, monkeypatch):
    monkeypatch.setattr(keyring, "lock_dir", lambda: tmp_path / "locks")
    monkeypatch.setenv("FAKE_KEYCHAIN_STDIN", "1")
    Keychain(tmp_path, monkeypatch, "linux")
    svc, shown = service(server, stores=build_stores({})), []
    svc.prompt_secret = lambda label, text, brief="": shown.append(text)
    asking.request(svc, {"name": "app_password", "reason": "it was refused"})
    assert f"the mail server {HOST}:{server.port}, for your mailbox work" in shown[0].replace(
        "\n        ", ""
    )
    taken = asking.request(svc, {"name": "work", "reason": "x", "urls": ["https://a.example/"]})
    assert code(taken) == "bad_name" and "mailbox" in taken["summary"]


def test_a_sign_in_is_no_value_to_type_into_a_dialog(server, tokens, monkeypatch, tmp_path):
    svc = signed_in(server, tokens, monkeypatch, tmp_path, [])
    svc.prompt_secret = lambda *a, **kw: pytest.fail("a dialog")
    assert code(asking.request(svc, {"name": "signin", "reason": "it was refused"})) == "sign_in"


def test_the_base64_of_an_agents_text_is_the_only_form_it_takes(server):
    """Nothing in a draft's text can end the message or the command: it is encoded."""
    server.folders["Drafts"] = []
    text = "\r\n.\r\nm9 DELETE INBOX\r\n"
    assert call(service(server, drafts="Drafts"), "draft_mail", to="a@b.example", subject="Hi", text=text)["status"] == "ok"  # fmt: skip
    server.wait()
    raw = server.appended[-1][2]
    assert b"DELETE" not in raw
    assert b"DELETE" in base64.b64decode(raw.partition(b"\r\n\r\n")[2])


def test_mail_errors_are_mis_own_words():
    assert "server sent x" in str(mail._odd("x")) and isinstance(mail._odd("x"), MailError)
