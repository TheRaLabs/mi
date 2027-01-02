"""`mi mail` and `mi certs add imaps://...` (docs/sdlc/mail/spec.md E8 and E10), as a person runs them."""

import getpass
import io
import json
import os
import sys
import threading
import time

import pytest
from test_mail import CODE, _cert_of, cert, letter, server  # noqa: F401

from fakes.imap import PASSWORD, USER
from fakes.keychain import Keychain
from fakes.tls import der
from mi_bot import cli, config, keyring, mailcli, mailing
from mi_bot import service as service_module
from mi_bot.history import History
from mi_bot.net import fingerprint
from mi_bot.paths import get_paths
from mi_bot.uses import Uses

HERE = "127.0.0.1"


class Terminal(io.StringIO):
    """What a person types, a line for each question."""

    def isatty(self):
        return True


def write(text):
    file = get_paths().config_file
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(text, encoding="utf-8")


def text():
    file = get_paths().config_file
    return file.read_text(encoding="utf-8") if file.exists() else ""


def mi(capsys, *argv):
    code = cli.main(list(argv))
    out = capsys.readouterr()
    assert PASSWORD not in out.out + out.err
    return code, out.out, out.err


def pins(server):  # noqa: F811
    return f'[tools.certs]\n"{HERE}:{server.port}" = "{fingerprint(der(server.cert))}"\n'


@pytest.fixture(params=["darwin", "linux"])
def keychain(request, tmp_path, monkeypatch):
    if os.name == "nt":
        pytest.skip("the fake keychain tools are shell scripts")
    monkeypatch.setenv("FAKE_KEYCHAIN_STDIN", "1")
    monkeypatch.setattr(keyring, "lock_dir", lambda: tmp_path / "locks")
    return Keychain(tmp_path, monkeypatch, request.param)


def typing(monkeypatch, *lines, password=PASSWORD):
    monkeypatch.setattr(sys, "stdin", Terminal("".join(f"{line}\n" for line in lines)))
    monkeypatch.setattr("getpass.getpass", lambda prompt="": password)


# ------------------------------------------------------------------------------- add


def test_add_asks_signs_in_and_lets_the_person_choose(capsys, server, keychain, monkeypatch):  # noqa: F811
    write("# mine\n" + pins(server))
    server.folders |= {"Drafts": [], "Entw&APw-rfe": [], "Private": [], "Archive": []}
    server.flags |= {
        "Archive": b"\\Noselect",
        "Drafts": b"\\HasNoChildren",
        "Entw&APw-rfe": b"\\Drafts",
    }
    typing(monkeypatch, "9", "1, 4", "y")
    code, out, err = mi(capsys, "mail", "add", "work", "--user", USER, "--host", HERE, "--port", str(server.port),
                        "--description", 'my "work" mail', "--since-days", "30")  # fmt: skip
    assert code == 0, err
    assert [line.split()[1] for line in err.splitlines() if line[:5].strip().isdigit()] == ["INBOX", "Drafts", "Entwürfe", "Private"]  # fmt: skip
    assert "Give numbers from 1 to 4" in err and "app password" in err
    spec = config.load().mail["work"]
    assert (spec.host, spec.port, spec.user, spec.password) == (
        HERE,
        server.port,
        USER,
        "work_password",
    )
    assert (spec.folders, spec.drafts, spec.since_days) == (("INBOX", "Private"), "Entwürfe", 30)
    assert text().startswith("# mine\n") and PASSWORD not in text()
    secret = config.load().secrets["work_password"]
    assert (
        secret.ref == "keychain://mi/work_password"
        and secret.allow_urls == ()
        and secret.model_visible is False
    )
    assert PASSWORD in json.dumps(keychain.items())
    assert not any(PASSWORD in arg for call in keychain.calls() for arg in call)
    (line,) = History(get_paths().state_dir, "you").read()
    assert (line["what"], line["key"]) == ("saved", "work_password")
    assert "never send" in out and set(server.names()) <= {"CAPABILITY", "LOGIN", "LIST", "EXAMINE", "UID SEARCH", "LOGOUT"}  # fmt: skip
    assert Uses(get_paths().state_dir, "you").read()[-1]["by"] == "you"


@pytest.mark.parametrize(
    "paste", [f"{PASSWORD}\nand-its-second-line\n", f"{PASSWORD}\nand-its-second-line"]
)
def test_a_password_pasted_in_two_lines_is_refused(capsys, server, keychain, monkeypatch, paste):  # noqa: F811
    """At a real terminal. Its first line alone would sign in here, and the rest would answer the next question."""
    import termios

    write(pins(server))
    before = text()
    ours, its = os.openpty()
    stdin = open(its, encoding="utf-8")  # noqa: SIM115
    monkeypatch.setattr(sys, "stdin", stdin)

    monkeypatch.setattr("getpass.getpass", getpass.unix_getpass)  # the fixture's is no terminal

    def person():  # pastes once nothing typed is shown, and leaves at any question after that
        until = time.monotonic() + 30
        for shown, keys in ((False, paste.encode()), (True, b"\x04")):
            while (
                bool(termios.tcgetattr(its)[3] & termios.ECHO) != shown and time.monotonic() < until
            ):
                time.sleep(0.01)
            os.write(ours, keys)

    one = threading.Thread(target=person, daemon=True)
    one.start()
    try:
        code, out, err = mi(capsys, "mail", "add", "work", "--user", USER, "--host", HERE,
                            "--port", str(server.port))  # fmt: skip
    finally:
        one.join(40)
        stdin.close()
        os.close(ours)
    assert code == 2 and "more than one line" in err and "second-line" not in out + err
    assert "LOGIN" not in server.names() and text() == before and keychain.items() == {}


@pytest.mark.parametrize("lines", [(), ("1",)])
def test_leaving_at_a_question_adds_nothing(capsys, server, keychain, monkeypatch, lines):  # noqa: F811
    """Ctrl-D is no Enter, which would choose the INBOX."""
    write(pins(server))
    before = text()
    server.folders |= {"Drafts": [], "Private": []}
    server.flags |= {"Drafts": b"\\Drafts"}
    typing(monkeypatch, *lines)
    code, _, err = mi(
        capsys, "mail", "add", "work", "--user", USER, "--host", HERE, "--port", str(server.port)
    )
    assert code == 1 and "cancelled; nothing stored" in err
    assert text() == before and keychain.items() == {}


@pytest.mark.parametrize(
    "action", [("list",), ("check", "work"), ("read", "work"), ("remove", "work")]
)
def test_a_config_that_isnt_there_is_said(capsys, monkeypatch, tmp_path, action):
    monkeypatch.setenv("MI_CONFIG", str(tmp_path / "typo.toml"))
    code, _, err = mi(capsys, "mail", *action)
    assert code == 2 and "typo.toml" in err


def test_add_with_a_wrong_password_stores_nothing(capsys, server, keychain, monkeypatch):  # noqa: F811
    write(pins(server))
    before = text()
    typing(monkeypatch, password="nope-nope")
    code, _, err = mi(
        capsys, "mail", "add", "work", "--user", USER, "--host", HERE, "--port", str(server.port)
    )
    assert code == 3 and "refused to let mi in" in err and "nope-nope" not in err
    assert (
        text() == before
        and keychain.items() == {}
        and not (get_paths().state_dir / "history.jsonl").exists()
    )


def test_the_certificate_comes_before_the_password(capsys, server, keychain, monkeypatch):  # noqa: F811
    typing(monkeypatch)
    monkeypatch.setattr("getpass.getpass", lambda prompt="": pytest.fail("asked"))
    code, _, err = mi(
        capsys, "mail", "add", "work", "--user", USER, "--host", HERE, "--port", str(server.port)
    )
    assert code == 3 and f"certs add imaps://{HERE}:{server.port}" in err and text() == ""


def test_add_leaves_an_item_and_a_config_that_are_there(capsys, server, keychain, monkeypatch):  # noqa: F811
    write(pins(server))
    add = [
        "mail",
        "add",
        "work",
        "--user",
        USER,
        "--host",
        HERE,
        "--port",
        str(server.port),
        "--folder",
        "INBOX",
    ]
    typing(monkeypatch, "n")
    assert mi(capsys, *add)[0] == 0 and config.load().mail["work"].drafts == ""
    typing(monkeypatch, "n")
    code, _, err = mi(capsys, *add)
    assert code == 2 and "already" in err
    assert mi(capsys, "mail", "remove", "work")[0] == 0
    code, _, err = mi(capsys, *add)
    assert code == 2 and "--password work_password" in err  # its secret is still in the config
    typing(monkeypatch, "n")
    assert mi(capsys, *add, "--password", "work_password")[0] == 0
    code, _, err = mi(capsys, "secrets", "remove", "work_password")
    assert code == 1 and "the mailbox work signs in with it" in err
    mi(capsys, "mail", "remove", "work")
    mi(capsys, "secrets", "remove", "work_password")
    code, _, err = mi(capsys, *add)
    assert code == 1 and "--replace" in err
    typing(monkeypatch, "n")
    assert mi(capsys, *add, "--replace")[0] == 0


def test_add_without_a_terminal_takes_flags_and_asks_nothing(capsys, server, monkeypatch, tmp_path):  # noqa: F811
    monkeypatch.setattr("getpass.getpass", lambda prompt="": pytest.fail("asked"))
    monkeypatch.setattr(sys, "stdin", io.StringIO("y\n1\n"))
    file = tmp_path / "mail.env"
    file.write_text(f'PASSWORD="{PASSWORD}"\n')
    file.chmod(0o600)
    write(f'[secrets.pw]\nref = "dotenv://{file.as_posix()}#PASSWORD"\n' + pins(server))
    server.folders |= {"Drafts": [], "Bills": []}
    add = ["mail", "add", "work", "--user", USER, "--host", HERE, "--port", str(server.port)]
    code, _, err = mi(capsys, *add)
    assert code == 2 and "terminal" in err and server.connections == 0
    code, _, err = mi(capsys, *add, "--password", "pw", "--folder", "Nope")
    assert code == 2 and "INBOX, Drafts, Bills" in err and "[mail" not in text()
    code, _, err = mi(capsys, *add, "--password", "pw", "--drafts", "Nope")
    assert code == 2 and "[mail" not in text()
    assert mi(capsys, *add, "--password", "pw")[0] == 0 and config.load().mail["work"].folders == (
        "INBOX",
    )
    assert (
        config.load().mail["work"].drafts == ""
    )  # nobody was asked, so an agent may write nothing
    mi(capsys, "mail", "remove", "work")
    assert (
        mi(
            capsys, *add, "--password", "pw", "--folder", "Bills", "--drafts", "Drafts", "--confirm"
        )[0]
        == 0
    )
    spec = config.load().mail["work"]
    assert (spec.folders, spec.drafts, spec.confirm) == (("Bills",), "Drafts", True)


@pytest.mark.parametrize(("argv", "why"), [
    (["--user", "ann@gmail.com"], "workspace.google.com/terms/ai-tools"), (["--user", "ann@outlook.com"], "secrets login w_signin --mail --provider microsoft"),
    (["--user", "ann@own.example"], "give --host"), ([], "--user"), (["--user", "a@fastmail.com", "--password", "a", "--sign-in", "b"], "not both"),
    (["--user", "a@fastmail.com", "--password", "nope"], "not added"), (["--user", "a@x.example", "--host", "imaps://x"], "terminal"),
])  # fmt: skip
def test_what_add_refuses_connects_to_nothing(capsys, monkeypatch, argv, why):
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    monkeypatch.setattr("socket.create_connection", lambda *a, **k: pytest.fail("connected"))
    code, _, err = mi(capsys, "mail", "add", "w", *argv)
    assert code == 2 and why in err and text() == ""


@pytest.mark.parametrize(("user", "host", "signs_in_as"), [
    ("ann@fastmail.com", "imap.fastmail.com", "ann@fastmail.com"), ("ann@icloud.com", "imap.mail.me.com", "ann"),
    ("ann@yahoo.com", "imap.mail.yahoo.com", "ann@yahoo.com"), ("ann@GMX.de", "imap.gmx.net", "ann@GMX.de"),
    ("ann@web.de", "imap.web.de", "ann@web.de"), ("ann@mailbox.org", "imap.mailbox.org", "ann@mailbox.org"),
])  # fmt: skip
def test_the_common_providers_are_known_by_the_address(user, host, signs_in_as):
    args = type("Args", (), {"provider": None, "host": None})
    provider, found, name = mailcli._server(args, user, False)
    assert (
        (found, name) == (host, signs_in_as)
        and provider.docs.startswith("https://")
        and provider.makes
    )


@pytest.mark.parametrize("domain", ["yahoo.co.jp", "yahoo.evil.example", "yahoo.com.evil.example", "fastmail.com.evil.example",
                                    "xgmx.de", "mail.web.de", "yahoo", "icloud.com.", ""])  # fmt: skip
def test_no_other_domain_gets_a_providers_server(domain):
    """yahoo.co.jp is another company: the password would go to a stranger."""
    args = type("Args", (), {"provider": None, "host": None})
    with pytest.raises(mailcli._Stop, match="doesn't know the server"):
        mailcli._server(args, f"ann@{domain}", False)


# ---------------------------------------------------------------- check, read, list, remove


@pytest.fixture
def configured(server, tmp_path):  # noqa: F811
    file = tmp_path / "mail.env"
    file.write_text(f'PASSWORD="{PASSWORD}"\n')
    file.chmod(0o600)

    def configure(more=""):
        write(f'{pins(server)}[secrets.pw]\nref = "dotenv://{file.as_posix()}#PASSWORD"\n[mail.work]\nhost = "{HERE}"\n'
              f'port = {server.port}\nuser = "{USER}"\npassword = "pw"\n{more}')  # fmt: skip

    configure()
    return configure


def test_check_says_what_an_agent_may_do(capsys, server, configured):  # noqa: F811
    server.folders |= {"Drafts": [], "Private": []}
    server.add(letter())
    code, out, err = mi(capsys, "mail", "check", "work")
    assert code == 0, err
    assert (
        f"signed in to work: {USER} at {HERE}:{server.port}" in out
        and "INBOX: 1 mail(s) of the last 90 days" in out
    )
    assert "may write    nothing" in out and "2 other folder(s)" in out and "holds back" in out
    configured(
        'folders = ["INBOX", "Gone"]\ndrafts = "Nope"\nshow_codes = true\n[security]\nagent_read_mail = false\n'
    )
    code, out, _ = mi(capsys, "mail", "check", "work")
    assert code == 1 and "NOT THERE    Gone" in out and "NOT THERE    Nope" in out
    assert "SHOWS CODES" in out and "agent_read_mail = false" in out
    assert not {"UID FETCH", "APPEND"} & set(server.names())


def test_check_says_when_the_password_is_weak(capsys, server, configured, tmp_path):  # noqa: F811
    server.password = "hunter2"
    (tmp_path / "mail.env").write_text("PASSWORD=hunter2\n")
    assert "weak " in mi(capsys, "mail", "check", "work")[1]


def test_check_without_the_right_certificate_names_the_command(capsys, server, configured):  # noqa: F811
    write(text().replace(fingerprint(der(server.cert)), "sha256:" + "0" * 64))
    code, _, err = mi(capsys, "mail", "check", "work")
    assert code == 3 and f"certs add imaps://{HERE}:{server.port}" in err
    server.wait()
    assert server.raw == b""


@pytest.mark.parametrize("verb", ["check", "add"])
def test_a_server_that_repeats_the_password_doesnt_get_it_printed(capsys, server, configured, verb):  # noqa: F811
    argv = ["mail", "check", "work"]
    if verb == "add":
        argv = [
            "mail",
            "add",
            "new",
            "--user",
            USER,
            "--host",
            HERE,
            "--port",
            str(server.port),
            "--password",
            "pw",
        ]
    server.on["LOGIN"] = lambda c, tag, w: c.send(
        tag, b" NO bad login ann ", PASSWORD.encode(), b"\r\n"
    )
    code, _, err = mi(capsys, *argv)  # which looks for the password in what is printed
    assert code == 3 and "bad login ann [REDACTED]" in err
    server.on = {"LIST": lambda c, tag, w: c.send(tag, b" NO ", PASSWORD.encode(), b"\r\n")}
    code, _, err = mi(capsys, *argv)
    assert code == 1 and "It said: NO [REDACTED]" in err
    server.on, server.folders = {}, {"INBOX": [], PASSWORD: [], f"x {PASSWORD}": []}
    code, out, err = mi(capsys, *argv, *(["--folder", "Nope"] if verb == "add" else []))
    assert "REDACTED" not in text() and (code == 0 or "It has: INBOX" in err)


def test_a_servers_words_are_cut_after_the_password_is_taken_out(capsys, server, configured):  # noqa: F811
    """Half of it is no match, and would be printed."""
    for before in range(mailing.SAID - 20, mailing.SAID, 3):
        server.on = {}
        for name in ("LOGIN", "LIST"):
            server.on = {name: lambda c, tag, w, n=before: c.send(tag, b" NO ", b"x" * n, b" ", PASSWORD.encode(), b"\r\n")}  # fmt: skip
            code, _, err = mi(capsys, "mail", "check", "work")
            assert code in (1, 3) and "It said: NO xxx" in err and PASSWORD[:4] not in err


def test_add_reads_a_config_that_an_editor_put_a_mark_before(capsys, server, configured):  # noqa: F811
    """Windows' editors write one, and Python's TOML parser takes it for a letter."""
    file = get_paths().config_file
    file.write_bytes(b"\xef\xbb\xbf" + file.read_bytes())
    code, _, err = mi(capsys, "mail", "add", "new", "--user", USER, "--host", HERE, "--port", str(server.port),
                      "--password", "pw", "--folder", "INBOX")  # fmt: skip
    assert code == 0, err
    assert set(config.load().mail) == {"work", "new"} and file.read_bytes().startswith(
        b"\xef\xbb\xbf"
    )


@pytest.mark.parametrize("what", ["secrets", "databases"])
def test_the_name_of_a_mailbox_is_taken(capsys, configured, what):  # noqa: F811
    ref = ["--op" if what == "secrets" else "--ref", "op://a/b/c"]
    code, _, err = mi(capsys, what, "add", "work", *ref)
    assert code == 2 and "the name work is taken by a mailbox" in err


@pytest.mark.parametrize("answer", [True, False, None])
def test_check_asks_where_the_password_wants_it(capsys, server, configured, monkeypatch, answer):  # noqa: F811
    write(text().replace("[mail.work]", "confirm = true\n[mail.work]"))
    shown = []
    real = service_module.Service.__init__

    def asks(self, config, **kw):
        real(self, config, **{**kw, "confirm": lambda *a: shown.append(a) or answer})

    monkeypatch.setattr(service_module.Service, "__init__", asks)
    code, _, err = mi(capsys, "mail", "check", "work")
    assert (
        len(shown) == 1
        and "read the mailbox work" in shown[0][0]
        and "names of its folders" in shown[0][2]
    )
    server.wait()
    assert (code, b"LOGIN" in server.raw) == ((0, True) if answer else (3, False)), err


def test_add_and_check_say_whose_mails_and_what_of_a_link(capsys, server, configured):  # noqa: F811
    server.config |= {"supplier.example", "ann@example.test"}
    for sender in ("Basalt <billing@supplier.example>", '"ann@example.test" <eve@bad.example>', "lee@example.test"):  # fmt: skip
        server.add(letter("Hi.", "Hi", sender))
    add = ("mail", "add", "bills", "--user", USER, "--host", HERE, "--port", str(server.port), "--password", "pw")  # fmt: skip
    code, out, err = mi(capsys, *add, "--sender", "@supplier.example", "--sender", "ann@example.test", "--links")  # fmt: skip
    assert code == 0, err
    assert "may read INBOX from @supplier.example, ann@example.test only" in out
    spec = config.load().mail["bills"]
    assert spec.senders == ("@supplier.example", "ann@example.test") and spec.links is True
    code, out, _ = mi(capsys, "mail", "check", "bills")
    assert code == 0 and "INBOX: 1 mail(s)" in out  # of three, and of the two that the server finds
    assert "only from    @supplier.example, ann@example.test." in out and "SHOWS LINKS" in out
    _, out, _ = mi(capsys, "mail", "check", "work")
    assert "from         anybody" in out and "takes out    where a link goes" in out
    assert "only from @supplier.example" in mi(capsys, "mail", "list")[1]
    code, _, err = mi(capsys, *(add[:2] + ("odd",) + add[3:]), "--sender", "*@supplier.example")
    assert code != 0 and "senders" in err and "odd" not in config.load().mail


def test_read_prints_what_an_agent_would_get(capsys, server, configured):  # noqa: F811
    server.add(letter("Pay me.", "Invoice"))
    server.add(letter(CODE, "Your code"))
    code, out, _ = mi(capsys, "mail", "read", "work")
    listed = json.loads(out)["data"]["messages"]
    assert (
        code == 0
        and [m.get("subject") for m in listed] == [None, "Invoice"]
        and "482913" not in out
    )
    code, out, _ = mi(capsys, "mail", "read", "work", "--id", listed[1]["id"])
    assert json.loads(out)["data"]["message"]["text"] == "Pay me."
    code, out, _ = mi(capsys, "mail", "read", "work", "--from", "bob", "--to", "ann", "--subject", "inv", "--text", "pay",
                      "--since", "2026-01-01", "--before", "2100-01-01", "--unread", "--limit", "1", "--folder", "INBOX")  # fmt: skip
    assert json.loads(out)["data"]["count"] == 1
    assert mi(capsys, "mail", "read", "work", "--folder", "Nope")[0] == 1
    assert mi(capsys, "mail", "read", "home")[0] == 2


def test_list_remove_doctor_and_the_record(capsys, server, configured, monkeypatch):  # noqa: F811
    configured('drafts = "Drafts"\nconfirm = true\n')
    out = mi(capsys, "mail", "list")[1]
    assert (
        f"{USER} at {HERE}:{server.port}  (INBOX; 90 days, drafts into Drafts, asks before each use)"
        in out
    )
    monkeypatch.setattr("socket.create_connection", lambda *a, **k: pytest.fail("connected"))
    out = mi(capsys, "doctor")[1]
    assert "mail         work (`" in out and "no key's allow_urls names it" not in out
    code, out, _ = mi(capsys, "mail", "remove", "work")
    assert code == 0 and "secrets remove pw" in out and "mail" not in config.load().__dict__["mail"]
    assert "[mail" not in text() and "[secrets.pw]" in text()


# ------------------------------------------------------------------------- mi certs add


@pytest.mark.parametrize("form", ["imaps://127.0.0.1:{port}", "imaps://127.0.0.1:{port}/INBOX?x"])
def test_a_mail_servers_certificate_is_shown_and_pinned(capsys, server, monkeypatch, form):  # noqa: F811
    monkeypatch.setattr(sys, "stdin", Terminal("y\n"))
    code, _, err = mi(capsys, "certs", "add", form.format(port=server.port))
    assert (
        code == 0
        and fingerprint(der(server.cert)) in err
        and "allow_private_hosts" not in err + text()
    )
    assert config.load().tools.certs == {f"{HERE}:{server.port}": fingerprint(der(server.cert))}
    server.wait()
    assert server.raw == b""  # nothing was asked of it


def test_a_mail_server_without_a_port_is_at_993(capsys, monkeypatch):
    asked = []
    monkeypatch.setattr(
        "mi_bot.certs.ask",
        lambda cfg, url, **k: asked.append((url, k)) or (_ for _ in ()).throw(OSError()),
    )
    assert mi(capsys, "certs", "add", "imaps://imap.example")[0] == 1
    assert asked == [("https://imap.example:993", {"postgres": False, "mail": True})]


# ------------------------------------------------------------------ a sign-in for a mailbox


def test_a_sign_in_for_a_mailbox_needs_no_url(capsys, monkeypatch):
    login = [
        "secrets",
        "login",
        "m",
        "--provider",
        "microsoft",
        "--client-id",
        "me",
        "--scope",
        mailcli.MICROSOFT_SCOPE,
    ]
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    assert "give --url" in mi(capsys, *login)[2]
    assert "leave out --url" in mi(capsys, *login, "--mail", "--url", "https://a.example/")[2]
    from mi_bot import login as module

    args = cli.build_parser().parse_args([*login, "--mail"])
    secret = module._with(module._block(args)).secrets["m"]
    assert (
        secret.allow_urls == ()
        and secret.exchange.scope == f"{mailcli.MICROSOFT_SCOPE} offline_access"
    )
