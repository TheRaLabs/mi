"""`mi databases` and `mi certs add postgres://...` (docs/sdlc/next-asks/spec.md Q9), as a person
runs them. What the printed SQL does on a real server is in test_postgres_real.py."""

import io
import json
import os
import sys

import pytest
from test_query_db import HOST, PASSWORD, WRITTEN, Keeps, certs, secure, server  # noqa: F401

from fakes.keychain import Keychain
from fakes.postgres import failed, row, table
from fakes.tls import der
from mi_bot import cli, config, keyring
from mi_bot import service as service_module
from mi_bot.net import fingerprint
from mi_bot.paths import get_paths
from mi_bot.uses import Uses

URL = f"postgres://reader:{WRITTEN}@{HOST}/app"


@pytest.fixture
def configured(server, monkeypatch):  # noqa: F811
    """A config with one database, which is the fake server."""
    write('[databases.app]\nref = "keychain://mi/app"\n')
    at = f"postgres://reader:{WRITTEN}@127.0.0.1:{server.port}/app"
    monkeypatch.setattr(service_module, "build_stores", lambda stores: {"keychain": Keeps(at)})
    server.own = lambda sql: table([("json_build_object", 114)], [json.dumps(FOUND)])
    return server


FOUND = {"role": "reader", "database": "app", "version": "17.0", "reads": 3, "writes": [],
         "personal": [], "as_owner": [], "others": 0, "emits": False, "every_row": False}  # fmt: skip


def write(text):
    file = get_paths().config_file
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(text, encoding="utf-8")


def mi(capsys, *argv):
    code = cli.main(list(argv))
    out = capsys.readouterr()
    assert PASSWORD not in out.out + out.err and WRITTEN not in out.out + out.err
    return code, out.out, out.err


class Terminal:
    def isatty(self):
        return True


# ------------------------------------------------------------------- add, list, remove


def test_add_list_and_remove(capsys):
    code, out, _ = mi(capsys, "databases", "add", "app", "--ref", "pass://db/app", "--description",
                      'the "shop"', "--max-rows", "50", "--timeout", "5", "--confirm")  # fmt: skip
    assert code == 0 and "databases check app" in out
    spec = config.load().databases["app"]
    assert (spec.ref, spec.description, spec.max_rows, spec.timeout_seconds, spec.confirm) == (
        "pass://db/app", 'the "shop"', 50, 5, True)  # fmt: skip
    _, out, _ = mi(capsys, "databases", "list")
    assert "pass://db/app  (50 rows, 5 s, asks before each query)" in out
    assert mi(capsys, "databases", "add", "app", "--ref", "pass://x")[0] == 2  # it is there
    assert mi(capsys, "databases", "remove", "nope")[0] == 2
    code, out, _ = mi(capsys, "databases", "remove", "app")
    assert code == 0 and "still at pass://db/app" in out and config.load().databases == {}


@pytest.mark.parametrize("argv", [
    [], ["--ref", "postgres://u:p@h/d"], ["--ref", "pass://x", "--max-rows", "0"], ["--ref", "pass://x", "--replace"],
])  # fmt: skip
def test_what_add_refuses_changes_nothing(capsys, argv):
    assert mi(capsys, "databases", "add", "app", *argv)[0] == 2
    assert not get_paths().config_file.exists()


@pytest.fixture(params=["darwin", "linux"])
def keychain(request, tmp_path, monkeypatch):
    if os.name == "nt":
        pytest.skip("the fake tools are shell scripts")
    monkeypatch.setenv("FAKE_KEYCHAIN_STDIN", "1")
    monkeypatch.setattr(keyring, "lock_dir", lambda: tmp_path / "locks")
    made = Keychain(tmp_path, monkeypatch, request.param)
    monkeypatch.setattr(sys, "stdin", Terminal())
    return made


def typing(monkeypatch, text):
    monkeypatch.setattr("getpass.getpass", lambda prompt="": text)


def test_the_url_is_typed_read_and_kept(capsys, keychain, monkeypatch):
    long = f"{URL}?sslmode=verify-full&application_name={'x' * 200}"  # `security` would cut its own
    typing(monkeypatch, f" {long} ")
    code, out, _ = mi(capsys, "databases", "add", "app", "--store")
    assert code == 0 and config.load().databases["app"].ref == "keychain://mi/app"
    assert long in keychain.items().values() or long in json.dumps(keychain.items())
    assert not any(PASSWORD in arg or WRITTEN in arg for call in keychain.calls() for arg in call)
    typing(monkeypatch, URL)
    mi(capsys, "databases", "remove", "app")
    code, _, err = mi(capsys, "databases", "add", "app", "--store")
    assert code == 1 and "--replace" in err and config.load().databases == {}
    assert mi(capsys, "databases", "add", "app", "--store", "--replace")[0] == 0


@pytest.mark.parametrize("typed", ["hunter2", f"postgres://u:{PASSWORD}@h/d", f"{URL}?options=x"])
def test_a_url_mi_cant_use_is_never_kept(capsys, keychain, monkeypatch, typed):
    typing(monkeypatch, typed)
    code, _, err = mi(capsys, "databases", "add", "app", "--store")
    assert code == 2 and "Nothing stored" in err and typed not in err
    assert keychain.items() == {} and not get_paths().config_file.exists()


def test_without_a_terminal_it_asks_nothing(capsys, monkeypatch):
    monkeypatch.setattr("getpass.getpass", lambda prompt="": pytest.fail("asked"))
    monkeypatch.setattr(sys, "stdin", io.StringIO())  # Windows takes its null device for a terminal
    assert mi(capsys, "databases", "add", "app", "--store")[0] == 2


# --------------------------------------------------------------------- query and check


def test_a_person_queries_as_an_agent_does(capsys, configured):
    configured.answer = lambda *a: table([("n", 25)], [PASSWORD])
    code, out, _ = mi(capsys, "databases", "query", "app", "SELECT $1, $2", "a b", "7")
    result = json.loads(out)
    assert code == 0 and result["data"]["rows"] == [["[REDACTED]"]]
    assert configured.reads == [("SELECT $1, $2", ["a b", "7"], 201)]
    assert Uses(get_paths().state_dir, "you").read()[0]["by"] == "you"
    assert mi(capsys, "databases", "query", "app", "DROP TABLE a")[0] == 1
    configured.powers["superuser"] = True
    assert mi(capsys, "databases", "query", "app", "SELECT 1")[0] == 3
    assert mi(capsys, "databases", "query", "nope", "SELECT 1")[0] == 2


def test_the_history_shows_the_sql_and_how_long_its_values_were(capsys, configured):
    mi(capsys, "databases", "query", "app", "SELECT *\nFROM a WHERE b = $1", "x" * 214)
    _, out, _ = mi(capsys, "history", "--uses", "app")
    assert (
        "app: SELECT *\\nFROM a WHERE b = $1  (1 value(s) for it, of 214 characters)  [1 row(s)]"
        in out
    )
    _, out, _ = mi(capsys, "history", "--keys")
    assert out.splitlines()[1].startswith("app ") and "1 in 30 days" in out


def test_check_with_nothing_to_say(capsys, configured):
    code, out, err = mi(capsys, "databases", "check", "app")
    assert code == 0 and err == ""
    assert out.splitlines() == [
        "signed in to app: role reader, database app, Postgres 17.0",
        "may read     3 table(s) and view(s)",
    ]
    configured.wait()
    assert (
        configured.reads == []
        and Uses(get_paths().state_dir, "you").read()[0]["outcome"] == "checked"
    )


def test_check_says_all_it_found(capsys, configured):
    configured.powers |= {
        "roles": ["pg_read_server_files"],
        "functions": [f"f{n}" for n in range(9)],
    }
    found = {**FOUND, "writes": ["public.a"], "personal": [f"public.t.email{n}" for n in range(51)],
             "as_owner": ["public.person"], "others": 2, "emits": True, "every_row": True}  # fmt: skip
    configured.own = lambda sql: table([("j", 114)], [json.dumps(found)])
    code, out, _ = mi(capsys, "databases", "check", "app")
    assert code == 1
    for said in ("NOT SAFE     it may read the server's files", "f0, f1, f2, f3, f4 and 4 more", "query_db refuses it",
                 "read as their owner", "public.person\n", "whatever row security says", "public.a\n", "public.t.email49\n", "and more", "2 other connection(s)",
                 "pg_logical_emit_message", "databases role app --hide TABLE.COLUMN"):  # fmt: skip
        assert said in out, said
    assert "public.t.email50" not in out


def test_a_password_that_can_be_guessed_is_said(capsys, server, monkeypatch):  # noqa: F811
    write('[databases.app]\nref = "keychain://mi/app"\n')
    server.password = "shop2026"
    at = f"postgres://reader:shop2026@127.0.0.1:{server.port}/app"
    monkeypatch.setattr(service_module, "build_stores", lambda stores: {"keychain": Keeps(at)})
    server.own = lambda sql: table([("j", 114)], [json.dumps(FOUND)])
    code, out, _ = mi(capsys, "databases", "check", "app")
    assert code == 0 and "can be guessed" in out and "shop2026" not in out


def test_check_when_it_cant(capsys, configured):
    assert mi(capsys, "databases", "check", "nope")[0] == 2
    configured.own = lambda sql: failed("42501", "no\x1b[2J")
    code, _, err = mi(capsys, "databases", "check", "app")
    assert code == 1 and "42501" in err and "\x1b" not in err
    configured.sign_in = lambda client: client.send(row("x"))
    assert mi(capsys, "databases", "check", "app")[0] == 3
    configured.close()
    assert mi(capsys, "databases", "check", "app")[0] == 1


def test_doctor_names_them(capsys, configured):
    assert "databases    app (`" in mi(capsys, "doctor")[1]


# -------------------------------------------------------------------------------- role


def test_the_sql_for_a_role_needs_no_database_yet(capsys):
    code, out, err = mi(
        capsys, "databases", "role", "app", "--hide", "users.email", "--hide", '"a.b"."c""d"'
    )
    assert code == 0
    assert "reader CONSTANT text := 'mi_app';" in out and "ARRAY['public']::text[]" in out
    assert "ARRAY['public', 'users', 'email', 'public', 'a.b', 'c\"d']::text[]" in out
    assert "PASSWORD '...'" in out and '\\password "mi_app"' in out  # none that mi made, or knows
    assert "postgres://mi_app:PASSWORD@HOST" in err and "mi has run none of this" in err


@pytest.mark.parametrize("argv", [
    ["--hide", "email"], ["--hide", "a.b.c.d"], ["--hide", "users."], ["--hide", 'a."b'], ["--hide", "other.t.c"],
    ["--role", "a\nDROP TABLE x; --"], ["--role", "a" * 64], ["--schema", "a\0"],
])  # fmt: skip
def test_names_it_cant_use(capsys, argv):
    code, out, _ = mi(capsys, "databases", "role", "app", *argv)
    assert code == 2 and out == ""


def test_a_schema_other_than_public(capsys):
    _, out, _ = mi(capsys, "databases", "role", "app", "--schema", "shop", "--hide", "shop.t.c")
    assert "ARRAY['shop']::text[]" in out and "ARRAY['shop', 't', 'c']::text[]" in out


# ----------------------------------------------------------------------------- mi certs


def answer(monkeypatch, line):
    class Asked(Terminal):
        def readline(self):
            return line

    monkeypatch.setattr(sys, "stdin", Asked())


def test_a_databases_certificate_can_be_pinned(capsys, secure, certs, monkeypatch):  # noqa: F811
    write("")
    answer(monkeypatch, "y\n")
    at = f"127.0.0.1:{secure.port}"
    code, out, err = mi(capsys, "certs", "add", f"postgres://{at}/app?sslmode=require")
    secure.wait()
    assert code == 0 and "allow_private_hosts" not in err  # a database needs no leave
    assert config.load().tools.certs == {at: fingerprint(der(certs["mine"]))}
    assert config.load().tools.allow_private_hosts == () and secure.startups == []
    assert mi(capsys, "certs", "remove", f"postgresql://{at}")[0] == 0


def test_each_address_is_tried_for_it_as_for_a_query(capsys, secure, monkeypatch):  # noqa: F811
    """`localhost` is ::1 first on many machines, and a database is often on 127.0.0.1 alone."""
    write("")
    answer(monkeypatch, "y\n")
    found = lambda host, port: ["::1", "127.0.0.1"]  # noqa: E731
    monkeypatch.setattr("mi_bot.certs.system_resolver", found)
    assert mi(capsys, "certs", "add", f"postgres://{HOST}:{secure.port}")[0] == 0
    assert list(config.load().tools.certs) == [f"{HOST}:{secure.port}"]


def test_and_not_one_of_a_server_without_tls(capsys, server, monkeypatch):  # noqa: F811
    write("")
    answer(monkeypatch, "y\n")
    code, _, err = mi(capsys, "certs", "add", f"postgres://127.0.0.1:{server.port}")
    assert code == 1 and "offers no TLS" in err and config.load().tools.certs == {}


@pytest.mark.parametrize("url", [URL, f"postgres://{HOST}:x", "postgres://"])
def test_a_whole_connection_url_isnt_wanted_here(capsys, url):
    code, _, err = mi(capsys, "certs", "remove", url)
    assert code == 2 and "without the user and the password" in err


def test_the_usual_port_can_be_left_out(capsys):
    assert f"for {HOST}:5432" in mi(capsys, "certs", "remove", f"postgres://{HOST}")[2]
