"""One read of a Postgres database (docs/sdlc/next-asks/spec.md Q), over MCP, against a server that
does what each test says. What only a real Postgres can show is in test_postgres_real.py."""

import hashlib
import json
import shutil
import socket
import ssl
import struct
import subprocess
import threading
import time
from urllib.parse import quote

import pytest
from test_changes import User

from fakes.postgres import (
    PASSWORD,
    SAFE,
    FakePostgres,
    Hangup,
    auth,
    columns,
    error,
    failed,
    msg,
    ready,
    row,
    table,
    text,
)  # fmt: skip
from fakes.tls import certificate, der
from mi_bot import clients, postgres, querying
from mi_bot.certs import signed_with
from mi_bot.config import ConfigError, parse
from mi_bot.mcp.protocol import Dispatcher, Session
from mi_bot.net import fingerprint
from mi_bot.paths import get_paths
from mi_bot.postgres import PgError, Scram, parse_url
from mi_bot.secrets.base import SecretValue
from mi_bot.service import Service
from mi_bot.uses import Uses

WRITTEN = quote(PASSWORD, safe="")
HOST = "db.example"  # a name that isn't this machine's, so it needs TLS


class Keeps:
    """The store: the same URL for every reference, and how often it was asked."""

    def __init__(self, url):
        self.url, self.fetched = url, 0

    def fetch(self, ref):
        self.fetched += 1
        return SecretValue(self.url)


@pytest.fixture
def server():
    made = FakePostgres()
    yield made
    made.close()


@pytest.fixture(scope="module")
def certs(tmp_path_factory):
    if shutil.which("openssl") is None:
        pytest.skip("needs openssl CLI")
    folder = tmp_path_factory.mktemp("certs")
    names = {"subject": f"/CN={HOST}", "san": f"DNS:{HOST}"}
    return {n: certificate(folder, n, **names) for n in ("mine", "renewed")}


@pytest.fixture
def secure(certs):
    made = FakePostgres(tls=certs["mine"])
    yield made
    made.close()


def service(server, *, host="127.0.0.1", query="", confirm=None, url=None, trusted=None,
            certs=None, security=None, person=False, limits=None, **database):  # fmt: skip
    url = url or f"postgres://reader:{WRITTEN}@{host}:{server.port}/app{query}"
    cfg = parse({
        "security": security or {}, "limits": limits or {}, "tools": {"certs": certs or {}},
        "databases": {"app": {"ref": "keychain://mi/app", **database}},
    })  # fmt: skip
    context = ssl.create_default_context(cafile=str(trusted) if trusted else None)
    return Service(cfg, stores={"keychain": Keeps(url)}, confirm=confirm or User(), ssl_context=context,
                   resolver=lambda host, port: ["127.0.0.1"], prompt_command=no_dialog,
                   prompt_secret=no_dialog, caller="person" if person else "agent")  # fmt: skip


def no_dialog(*args):
    raise AssertionError("a dialog on the screen of whoever runs the tests")


def ask(svc, sql="SELECT 1", *, session=None, req_id=1, **args):
    """As an agent does: tools/call, through the dispatcher."""
    arguments = {"database": "app", "sql": sql, **args}
    reply = Dispatcher(svc).handle({"jsonrpc": "2.0", "id": req_id, "method": "tools/call",
        "params": {"name": "query_db", "arguments": arguments}}, session or Session())  # fmt: skip
    said = json.dumps(reply, ensure_ascii=False)
    assert PASSWORD not in said and WRITTEN not in said
    if svc.caller == "agent":
        assert "reader" not in said and HOST not in said and "127.0.0.1" not in said
    return reply["result"]["structuredContent"]


def code(result):
    return result["data"].get("error")


def recorded():
    return Uses(get_paths().state_dir, "you").read()


def pin(server, file):
    return {f"{HOST}:{server.port}": fingerprint(der(file))}


# -------------------------------------------------------------------- Q3, what is sent


def test_a_query_is_one_statement_in_a_read_only_transaction_that_is_rolled_back(server):
    svc = service(server)
    svc._task_lock.acquire()  # a task is running: no wait for it, and no model
    server.answer = lambda *a: table([("id", 23), ("name", 25)], ["1", "ann"], ["2", None])
    result = ask(svc, "SELECT id, name FROM users WHERE plan = $1", params=["free"])
    server.wait()
    assert (result["status"], result["summary"]) == ("ok", "2 row(s) from app")
    assert result["data"] == {
        "columns": [{"name": "id", "type": "integer"}, {"name": "name", "type": "text"}],
        "rows": [[1, "ann"], [2, None]], "row_count": 2, "more": False, "mi": {"redactions": 0},
    }  # fmt: skip
    begin, end = server.queries
    assert begin.startswith("BEGIN READ ONLY;") and end.startswith("ROLLBACK;")
    assert "pg_advisory_unlock_all()" in end  # a pooler gives this connection to someone else next
    assert [kind for kind, _ in server.said] == ["Q", "P", "B", "D", "E", "S", "Q", "X"]
    assert server.reads == [("SELECT id, name FROM users WHERE plan = $1", ["free"], 201)]
    assert svc._runner is None and server.connections == 1


@pytest.mark.parametrize("sql", [
    "SELECT 1; DROP TABLE users", "SELECT 1; COMMIT; DROP TABLE users", "WITH x AS (SELECT 1) SELECT 1;;",
])  # fmt: skip
def test_an_agents_text_is_never_sent_where_a_server_runs_several(server, sql):
    """Only the extended protocol refuses a text with two statements: a real server says so."""
    ask(service(server), sql)
    server.wait()
    assert [r[0] for r in server.reads] == [sql]
    assert not any("DROP" in q or ";;" in q for q in server.queries)


@pytest.mark.parametrize("look", [
    {"read_only": "off"}, {"limits": 2}, {"limits": None}, {"read_only": None},
])  # fmt: skip
def test_without_a_read_only_transaction_and_its_limits_nothing_is_asked(server, look):
    server.powers |= look
    assert code(ask(service(server))) == "not_read_only"
    server.wait()
    assert server.reads == []


@pytest.mark.parametrize("status", ["I", "E"])
def test_nor_when_the_server_isnt_in_a_transaction(server, status):
    server.status = status
    assert code(ask(service(server))) == "not_read_only"
    server.wait()
    assert server.reads == []


def test_an_answer_that_ended_the_transaction_isnt_given(server):
    server.answer = lambda *a: table([("n", 23)], ["1"], status="I")
    result = ask(service(server))
    assert code(result) == "transaction_ended" and "rows" not in result["data"]


# mi's reader has to begin where Postgres's does, or COPY could stand where mi saw SELECT
REFUSED = [
    "COPY users TO PROGRAM 'x'", "copy users to stdout", "INSERT INTO a VALUES (1)", "DO $$ $$",
    "CALL p()", "COMMIT", "ROLLBACK", "BEGIN", "SET a = 1", "RESET ALL", "LOCK a", "NOTIFY a",
    "LISTEN a", "PREPARE a AS SELECT 1", "EXECUTE a", "DECLARE c CURSOR FOR SELECT 1", "FETCH c",
    "CHECKPOINT", "VACUUM", "ANALYZE", "DISCARD ALL", "GRANT a TO b", "CREATE TABLE a()",
    "-- SELECT\rCOPY a TO PROGRAM 'x' --\n", "-- \r COPY a TO STDOUT\nSELECT 1",
    "/* /* */ SELECT */ COPY a TO STDOUT", "/* SELECT", "/*/ SELECT 1", "/**/COPY a TO STDOUT",
    "--SELECT 1", "SELECTED", "SELECT_1", "SELECT$1", "SELECT1", "SELECTé", "\u00a0SELECT 1",
    "\ufeffSELECT 1", ";SELECT 1", '"SELECT" 1', "'SELECT'", "1", "(((", "()COPY a TO STDOUT",
]  # fmt: skip


@pytest.mark.parametrize("sql", REFUSED)
def test_a_statement_that_doesnt_begin_like_a_read_isnt_sent(server, sql):
    svc = service(server)
    result = ask(svc, sql)
    assert (result["status"], code(result)) == ("error", "not_a_read")
    assert server.connections == 0 and svc.stores["keychain"].fetched == 0 and recorded() == []


@pytest.mark.parametrize("sql", [
    "SELECT 1", "select 1", "\n\t\f\v SELECT 1", "((SELECT 1))", "(\n(SELECT 1) UNION SELECT 2)",
    "WITH a AS (SELECT 1) TABLE a", "TABLE users", "VALUES (1)", "EXPLAIN SELECT 1", "SHOW all",
    "-- a\nSELECT 1", "--\r\nSELECT 1", "-- a\rSELECT 1", "/* a */SELECT 1", "/* /* a */ b */ SELECT 1",
    "/**/ /***/ /* * / */ SELECT 1", "/* -- */ SELECT 1", "-- /*\nSELECT 1", "SELECT/**/1", "SELECT*FROM a",
    "/*/ */ SELECT 1", "/*//**/*/SELECT 1", "( /* a */ -- b\n SELECT 1)", 'SELECT"a"FROM b', "SELECT-1",
])  # fmt: skip
def test_a_read_is_sent_as_it_is(server, sql):
    assert ask(service(server), sql)["status"] == "ok"
    assert server.reads[0][0] == sql


# ------------------------------------------------------------------- Q2, the arguments


@pytest.mark.parametrize("args, error", [
    ({"database": ""}, "bad_args"), ({"database": None}, "bad_args"), ({"database": ["app"]}, "bad_args"),
    ({"database": "nope"}, "unknown_database"), ({"sql": ""}, "bad_args"), ({"sql": " \n"}, "bad_args"),
    ({"sql": None}, "bad_args"), ({"sql": ["SELECT 1"]}, "bad_args"), ({"sql": "SELECT '\0'"}, "bad_args"),
    ({"sql": "SELECT '\ud800'"}, "bad_args"), ({"sql": "SELECT " + "1" * 20_000}, "sql_too_long"),
    ({"params": "a"}, "bad_args"), ({"params": {"a": 1}}, "bad_args"), ({"params": [[1]]}, "bad_args"),
    ({"params": [{}]}, "bad_args"), ({"params": ["\0"]}, "bad_args"), ({"params": ["\udc80"]}, "bad_args"),
    ({"params": [1] * 51}, "bad_args"), ({"params": ["a" * 10_001] * 2}, "bad_args"),
    ({"reason": 1}, "bad_args"), ({"reason": "a" * 201}, "bad_args"), ({"timeout": 99}, "bad_args"),
    ({"max_rows": 10**6}, "bad_args"), ({"\ud800": 1}, "bad_args"),
    ({"sql": "SELECT '{{secret:app}}'"}, "secret_in_sql"), ({"params": ["{{secret:app}}"]}, "secret_in_sql"),
    ({"sql": "SELECT '[REDACTED]'"}, "redacted_marker"), ({"params": ["[REDACTED]"]}, "redacted_marker"),
])  # fmt: skip
def test_what_it_refuses_reaches_nothing(server, args, error):
    user = User()
    svc = service(server, confirm=user, security={"confirm_all": True})
    result = ask(svc, **args)
    assert (result["status"], result["data"]) == ("error", {"error": error})
    json.dumps(result, ensure_ascii=False).encode()  # as stdio writes it
    assert server.connections == 0 and user.shown == [] and svc.stores["keychain"].fetched == 0


def test_values_go_beside_the_sql_as_text(server):
    given = ["it's; DROP", 7, -1.5, True, False, None, "", "é", 2**70]
    ask(service(server), "SELECT $1", params=given)
    assert server.reads == [
        ("SELECT $1", ["it's; DROP", "7", "-1.5", "true", "false", None, "", "é", str(2**70)], 201)
    ]


# ----------------------------------------------------------------------- Q1, the config


@pytest.mark.parametrize("raw, says", [
    ({}, "ref: is needed"), ({"ref": "postgres://u:p@h/d"}, "must start with"), ({"ref": ""}, "must start"),
    ({"ref": "nope://x"}, "must start with"), ({"ref": "keychain://a", "max_rows": 0}, "max_rows"),
    ({"ref": "keychain://a", "max_rows": 10_001}, "max_rows"), ({"ref": "keychain://a", "confirm": "changes"}, "confirm"),
    ({"ref": "keychain://a", "timeout_seconds": 0}, "timeout_seconds"), ({"ref": "dotenv://x"}, "ref"),
    ({"ref": "keychain://a", "url": "x"}, "unknown key"), ({"ref": "keychain://a", "name": "x"}, "unknown key"),
    ({"ref": "keychain://a", "allow_powerful_role": 1}, "true or false"),
])  # fmt: skip
def test_the_config_says_what_is_wrong(raw, says):
    with pytest.raises(ConfigError, match=says) as said:
        parse({"databases": {"app": raw}})
    assert str(said.value).startswith("databases.app")


def test_a_database_has_a_name_of_its_own():
    """The record of uses, and what a changed config is compared by, go by the name."""
    one = {"ref": "keychain://a"}
    for other in ({"secrets": {"app": one}}, {"envfiles": {"app": {"path": "~/x/.env"}}}):
        with pytest.raises(ConfigError, match="already has this name"):
            parse({"databases": {"app": one}, **other})
    with pytest.raises(ConfigError, match="names are"):
        parse({"databases": {"App": one}})


@pytest.mark.parametrize("keep", ["session", "keychain"])
def test_an_agent_cant_ask_for_a_key_by_a_databases_name(server, keep):
    """One kept in memory never meets the config's own check of its name."""
    svc = service(server)
    asked = {"name": "app", "reason": "x", "urls": ["https://a.example/"], "keep": keep}
    result = svc.request_secret(asked)
    assert result["status"] == "error" and "is a database" in result["summary"]
    assert "app" not in svc.config.secrets


def tools(svc):
    reply = Dispatcher(svc).handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, Session())
    return {t["name"] for t in reply["result"]["tools"]}


def test_an_agent_sees_the_name_and_not_where_it_is(server):
    svc = service(server, description="users and orders", confirm=User())
    listed = svc.list_secrets()
    assert listed["data"]["databases"] == [{
        "name": "app", "description": "users and orders", "max_rows": 200, "timeout_seconds": 10,
        "query_db_asks": False,
    }]  # fmt: skip
    assert "1 database(s)" in listed["summary"] and "keychain://" not in json.dumps(listed)
    assert "query_db" in tools(svc)
    assert "query_db" not in tools(Service(parse({}), stores={}))  # nothing to read


def test_the_user_can_turn_it_off_for_agents(server):
    off = {"agent_query_db": False}
    svc = service(server, security=off)
    assert "query_db" not in tools(svc)
    result = ask(svc)
    assert (result["status"], code(result)) == ("needs_user", "query_db_off")
    assert server.connections == 0
    assert ask(service(server, security=off, person=True))["status"] == "ok"


def test_a_client_has_no_database(server):
    """An agent in a container has its own list of what it may do, and this isn't in it (Q10)."""
    svc = service(server)
    client = clients.Client("box", "0" * 64, ("app",))
    view = clients.ForClient(svc, client)
    assert view.config.databases == {} and not hasattr(view, "query_db")
    reply = Dispatcher(view).handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "query_db", "arguments": {"database": "app", "sql": "SELECT 1"}}}, Session())  # fmt: skip
    assert "unknown tool" in reply["error"]["message"] and server.connections == 0
    assert "query_db" not in tools(view)


# ------------------------------------------------------------------ Q1, asking the user


def test_the_user_is_asked_with_the_sql_when_the_config_says_so(server):
    user = User(True, False)
    svc = service(server, confirm=user, **{"description": ""})
    svc.config.databases["app"].__dict__["confirm"] = True
    sql = "SELECT *\nFROM users -- \u202egnp\x1b[2J\nWHERE a = $1"
    assert ask(svc, sql, params=["x'\ny", None], reason="to count them")["status"] == "ok"
    tool, shown, brief = user.shown[0]
    assert tool == "change" and "database app" in shown and "can change nothing" in shown
    assert "    'to count them'" in shown and "$1 = 'x\\'\\ny'" in shown and "$2 = NULL" in shown
    assert "    FROM users -- \\u202egnp\\x1b[2J" in shown and "\x1b" not in shown + brief
    result = ask(svc, sql, params=["a", 1])
    assert (result["status"], code(result)) == ("needs_user", "confirmation_denied")
    assert server.connections == 1 and svc.stores["keychain"].fetched == 1


@pytest.mark.parametrize("security", [{}, {"confirm_all": True}])
def test_when_it_asks(server, security):
    user = User()
    ask(service(server, confirm=user, security=security))
    assert len(user.shown) == bool(security)


def test_no_dialog_no_query(server):
    svc = service(server, security={"confirm_all": True}, confirm=User(None))
    assert ask(svc)["status"] == "needs_user" and server.connections == 0


def test_values_too_long_for_the_dialog_are_counted():
    title, whole, brief = querying.confirm.query_text("app", "SELECT $1", ["a" * 5000, "b"])
    assert "with 2 value(s) for it, too long" in whole and "SELECT $1" in whole


@pytest.mark.parametrize("change", [
    {"databases": {"app": {"ref": "keychain://mi/other"}}}, {"databases": {}},
    {"databases": {"app": {"ref": "keychain://mi/app", "max_rows": 5}}},
    {"tools": {"certs": {"h:5432": "sha256:" + "a" * 64}}},
])  # fmt: skip
def test_a_config_that_changed_while_the_dialog_was_open_ends_the_call(server, change):
    user = User()
    svc = service(server, confirm=user, security={"confirm_all": True})
    now = parse({"security": {"confirm_all": True}, "databases": {"app": {"ref": "keychain://mi/app"}},
                 **change})  # fmt: skip
    user.during = lambda: setattr(svc, "config", now)
    assert code(ask(svc)) == "changed_meanwhile" and server.connections == 0


# ------------------------------------------------------------------------ Q4, the role


@pytest.mark.parametrize("power, says", [
    ({"superuser": True}, "superuser"), ({"replication": True}, "replication slots"),
    ({"roles": ["pg_execute_server_program"]}, "run programs"),
    ({"roles": ["pg_write_server_files"]}, "write the server's files"),
    ({"roles": ["pg_read_server_files"]}, "read the server's files"),
    ({"roles": ["pg_signal_backend"]}, "end the queries of others"),
    ({"roles": ["rds_replication"]}, "replication slots"),
    ({"functions": ["dblink"]}, "it may run dblink"),
])  # fmt: skip
def test_a_role_that_could_do_harm_by_reading_isnt_used(server, power, says):
    server.powers |= power
    result = ask(service(server))
    server.wait()
    assert (result["status"], code(result)) == ("needs_user", "powerful_role")
    assert says in result["summary"] and "databases role app" in result["summary"]
    assert server.reads == [] and recorded()[0]["outcome"] == "powerful_role"
    assert ask(service(server, allow_powerful_role=True))["status"] == "ok"


def test_a_role_mi_cant_look_at_isnt_used(server):
    server._query = lambda client, sql: client.send(failed("42883", "function pg_has_role"))
    assert code(ask(service(server, allow_powerful_role=True))) == "not_checked"
    assert server.reads == []


@pytest.mark.parametrize("part", ["superuser", "replication", "roles", "functions"])
def test_nor_is_one_the_server_says_too_little_about(server, part):
    server.powers[part] = None
    assert code(ask(service(server, allow_powerful_role=True))) == "not_checked"
    assert server.reads == []


def test_databases_check_says_so_too(server):
    server.own = lambda sql: table([("json", 25)], [None])
    result = querying.check(service(server), "app")
    assert (result["status"], code(result)) == ("needs_user", "not_checked")


# ----------------------------------------------------------------------- Q5, the limits


def test_the_protocol_asks_for_one_row_more_than_an_answer_has(server):
    server.answer = lambda sql, values, most: table([("n", 23)], *([str(n)] for n in range(most)), more=True)  # fmt: skip
    result = ask(service(server, max_rows=3))
    assert server.reads[0][2] == 4
    assert result["data"]["rows"] == [[0], [1], [2]] and result["data"]["more"] is True
    assert "there are more" in result["summary"]
    server.answer = lambda *a: table([("n", 23)], ["1"], ["2"], ["3"])
    result = ask(service(server, max_rows=3))
    assert len(result["data"]["rows"]) == 3 and result["data"]["more"] is False


def test_a_server_that_sends_more_rows_than_it_was_asked_for_is_cut_off(server):
    server.answer = lambda *a: table([("n", 23)], *([str(n)] for n in range(9)))
    assert code(ask(service(server, max_rows=3))) == "protocol_error"


def test_the_rows_that_fit_are_given_when_an_answer_is_too_big(server):
    server.answer = lambda *a: table([("t", 25)], *(["a" * 300] for _ in range(50)))
    result = ask(service(server, limits={"http_max_bytes": 10_000}))
    server.wait()
    assert result["status"] == "ok" and 25 < result["data"]["row_count"] < 35
    assert result["data"]["more"] is True and result["data"]["truncated"] is True
    assert "more than one answer can hold" in result["summary"]
    assert [q.split(" ")[0] for q in server.queries] == [
        "BEGIN"
    ]  # it is in the middle of an answer


def test_one_row_that_is_too_big_isnt_read(server):
    read = []

    def huge(sql, values, most):
        return msg("1") + msg("2") + columns(("t", 25)) + b"D" + struct.pack("!I", 2**30) + b"\0\1"

    server.answer = huge
    result = ask(service(server))
    assert result["data"]["rows"] == [] and result["data"]["more"] is True and read == []


def test_long_answers_are_cut_by_row_and_then_by_text(server):
    server.answer = lambda *a: table([("t", 25)], *(["b c " * 5000] for _ in range(9)))
    data = ask(service(server))["data"]
    assert data["row_count"] == 3 and data["truncated"] and data["more"]
    server.answer = lambda *a: table([("t", 25), ("j", 3802)], ["b c " * 50_000, json.dumps(["d e"] * 50_000)])  # fmt: skip
    data = ask(service(server))["data"]
    assert all(len(cell) < 33_000 and "(cut: " in cell for cell in data["rows"][0])


def test_the_servers_own_limit_is_said(server):
    server.answer = lambda *a: failed("57014", "canceling statement due to statement timeout")
    result = ask(service(server, timeout_seconds=7))
    assert code(result) == "timed_out" and "7 s" in result["summary"]
    assert recorded()[0]["outcome"] == "error 57014"
    assert "('statement_timeout', 7000), ('lock_timeout', 7000 / 2)" in server.queries[0]


def silent(*a):
    time.sleep(0.5)
    return b""  # and nothing after it


def test_mis_own_clock_stops_a_query_that_the_server_doesnt(server, monkeypatch):
    monkeypatch.setattr(querying, "GRACE", 0.2)
    server.answer = silent
    began = time.monotonic()
    result = ask(service(server, timeout_seconds=1))
    assert code(result) == "timed_out" and time.monotonic() - began < 5
    assert server.cancelled.wait(5) and server.cancels == [b"pid!key!"]
    assert recorded()[0]["outcome"] == "timed_out"


def test_a_server_that_drips_doesnt_hold_mi_past_its_clock(server, monkeypatch):
    monkeypatch.setattr(querying, "GRACE", 0.2)

    def drips(client):
        while True:
            client.send(msg("N", b"\0"))
            time.sleep(0.02)

    server.sign_in = drips
    began = time.monotonic()
    result = ask(service(server, limits={"http_seconds": 1}))
    assert code(result) == "timed_out" and time.monotonic() - began < 4
    assert server.startups and server.reads == []


def test_a_cancelled_call_cancels_the_query(server):
    server.answer = silent
    svc, session, results = service(server), Session(), []
    asking = threading.Thread(target=lambda: results.append(ask(svc, session=session, req_id=7)))
    asking.start()
    assert server.waiting.wait(5)
    Dispatcher(svc).handle({"jsonrpc": "2.0", "method": "notifications/cancelled",
                            "params": {"requestId": 7}}, session)  # fmt: skip
    asking.join(5)
    assert code(results[0]) == "cancelled" and "changes nothing" in results[0]["summary"]
    assert server.cancelled.wait(5) and server.cancels == [b"pid!key!"]
    assert recorded()[0]["outcome"] == "cancelled"


def test_a_call_cancelled_in_the_dialog_sends_nothing(server):
    user, cancel = User(), threading.Event()
    user.during = cancel.set
    svc = service(server, confirm=user, security={"confirm_all": True})
    result = svc.query_db({"database": "app", "sql": "SELECT 1"}, cancel)
    assert code(result) == "cancelled" and server.connections == 0
    assert svc.stores["keychain"].fetched == 0


def test_only_a_few_queries_go_at_once(server):
    svc = service(server, limits={"queue_seconds": 0})
    for _ in range(4):
        svc._calls.acquire()
    assert code(ask(svc)) == "busy" and server.connections == 0


# ------------------------------------------------------------------- Q6, the password


def test_the_rfcs_own_example_of_scram():
    """RFC 7677, section 3."""
    scram = Scram("pencil", user="user", nonce="rOprNGfwEbeRWgbNEkqO")
    assert scram.first == b"n,,n=user,r=rOprNGfwEbeRWgbNEkqO"
    nonce = "rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0"
    answer = scram.answer(f"r={nonce},s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096".encode())
    proof = "dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
    assert answer == f"c=biws,r={nonce},p={proof}".encode()
    scram.check(b"v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")
    assert scram.verified


@pytest.mark.parametrize("password, prepared", [
    ("pencil", "pencil"), ("I\u00adX", "IX"), ("\u00aa", "a"), ("\u2168", "IX"), ("a\u00a0b", "a b"),
    ("\u0007é", "\u0007é"), ("\u0627\u0031é", "\u0627\u0031é"), ("é", "é"), ("e\u0301", "é"),
    ("\u00ad", "\u00ad"),
])  # fmt: skip
def test_a_password_is_prepared_as_postgres_does(password, prepared):
    """RFC 4013's examples: one it forbids is used as it is, since Postgres does that."""
    assert postgres._prepared(password) == prepared.encode()


def test_the_password_itself_never_goes_out_with_scram(server):
    ask(service(server))
    server.wait()
    assert server.mechanism == "SCRAM-SHA-256" and server.flag == "n,,"
    everything = server.raw + b"".join(body for _, body in server.said)
    assert PASSWORD.encode() not in everything and WRITTEN.encode() not in everything
    assert server.startups == [{"user": "reader", "database": "app", "client_encoding": "UTF8",
                                "application_name": "mi"}]  # fmt: skip  # all that a pooler takes


@pytest.mark.parametrize("change", [
    {"final": lambda last: b"v=" + b"A" * 43 + b"="}, {"final": lambda last: None},
    {"final": lambda last: b"e=other-error"}, {"final": lambda last: last + b",x=1"},
    {"first": lambda c: "r=other,s=YWJj,i=4096"}, {"first": lambda c: c.replace("server,", ",")},
    {"first": lambda c: c.replace("i=4096", "i=1")}, {"first": lambda c: c.replace("i=4096", "i=9999999")},
    {"first": lambda c: "m=x," + c}, {"first": lambda c: c.replace("i=", "")}, {"first": lambda c: ""},
])  # fmt: skip
def test_a_server_that_doesnt_know_the_password_is_told_nothing_more(server, change):
    server.sign_in = lambda client: server.scram(client, ("SCRAM-SHA-256",), **change)
    result = ask(service(server))
    server.wait()
    assert code(result) == "protocol_error" and server.said == []


def test_nor_is_one_that_leaves_the_exchange_for_another(server, secure, certs):
    """Not even inside TLS, where the same question is answered when it comes first."""
    for each in (server, secure):

        def weaker(client, each=each):
            client.send(auth(10, text("SCRAM-SHA-256") + b"\0"))
            client.message()
            client.send(auth(3))
            each.raw += client.message()[1]

        each.sign_in = weaker
    assert ask(service(server))["status"] == "needs_user"
    svc = service(secure, host=HOST, certs=pin(secure, certs["mine"]))
    assert ask(svc)["status"] == "needs_user"
    for each in (server, secure):
        each.wait()
        assert PASSWORD.encode() not in each.raw and each.said == []


@pytest.mark.parametrize("way", ["text", "md5"])
def test_a_password_that_can_be_read_or_replayed_goes_only_inside_tls(server, secure, certs, way):
    server.sign_in = secure.sign_in = way
    result = ask(service(server))
    server.wait()
    assert (result["status"], code(result)) == ("needs_user", "login_refused")
    assert "scram-sha-256" in result["summary"] and server.raw == b""
    svc = service(secure, host=HOST, certs=pin(secure, certs["mine"]))
    assert ask(svc)["status"] == "ok" and secure.raw


@pytest.mark.parametrize("what", [2, 7, 9, 10])
def test_a_way_to_sign_in_that_mi_doesnt_have(server, what):
    def other(client):
        client.send(auth(what, text("OAUTHBEARER") + b"\0"))
        client.read(1)

    server.sign_in = other
    assert code(ask(service(server))) == "login_refused"


@pytest.mark.parametrize("state, says", [
    ("28P01", "doesn't take the password"), ("28000", "no such user"), ("3D000", "no such database"),
    ("XX000", "SQLSTATE XX000"), ("nope!", "SQLSTATE unknown"),
])  # fmt: skip
def test_an_agent_hears_why_it_wasnt_let_in_and_not_as_whom(server, state, says):
    def no(client):
        client.send(error(state, 'no entry for host "10.0.0.7", user "reader", database "app"'))
        raise Hangup

    server.sign_in = no
    result = ask(service(server))
    assert code(result) == "login_refused" and says in result["summary"]
    assert "10.0.0.7" not in result["summary"]
    assert 'user "reader"' in ask(service(server, person=True))["summary"]


def test_a_busy_server_isnt_the_users_to_mend(server):
    def full(client):
        client.send(error("53300", "sorry, too many clients already"))
        raise Hangup

    server.sign_in = full
    result = ask(service(server))
    assert (result["status"], code(result)) == ("error", "server_busy")


# ------------------------------------------------------------------------- Q6, TLS


def test_any_other_host_gets_nothing_without_tls(server):
    result = ask(service(server, host=HOST))
    server.wait()
    assert (result["status"], code(result)) == ("needs_user", "no_tls")
    assert server.startups == [] and recorded()[0]["outcome"] == "not_sent"


@pytest.mark.parametrize("mode", ["?sslmode=require", "?sslmode=verify-full", "?sslmode=verify-ca"])
def test_nor_does_this_machine_when_the_url_asks_for_tls(server, mode):
    assert code(ask(service(server, query=mode))) == "no_tls"
    server.wait()
    assert server.startups == []


@pytest.mark.parametrize("mode", ["", "?sslmode=prefer", "?sslmode=allow", "?sslmode=require"])
def test_a_certificate_nobody_vouches_for_gets_nothing(secure, mode):
    """Whatever the URL's sslmode is content with."""
    result = ask(service(secure, host=HOST, query=mode))
    secure.wait()
    assert (result["status"], code(result)) == ("needs_user", "cert_untrusted")
    assert "databases check app" in result["summary"] and secure.startups == []
    assert recorded()[0]["outcome"] == "not_sent"
    assert ask(service(secure, host=HOST, query=mode, trusted=secure.tls))["status"] == "ok"


def test_a_pinned_certificate_and_no_other(secure, certs):
    pins = pin(secure, certs["mine"])
    assert ask(service(secure, host=HOST, certs=pins))["status"] == "ok"
    secure.wait()
    before, secure.tls = len(secure.startups), certs["renewed"]
    trusted = {"trusted": certs["renewed"]}  # a public authority may have signed the other one
    result = ask(service(secure, host=HOST, certs=pins, **trusted))
    secure.wait()
    assert code(result) == "cert_changed" and len(secure.startups) == before
    person = ask(service(secure, host=HOST, certs=pins, person=True))
    assert f"certs add postgres://{HOST}:{secure.port}" in person["summary"]


def test_a_pin_for_this_machine_turns_tls_on(secure, certs):
    pins = {f"127.0.0.1:{secure.port}": fingerprint(der(certs["mine"]))}
    assert ask(service(secure, certs=pins))["status"] == "ok" and secure.flag == "y,,"


@pytest.mark.parametrize("answer", [
    b"E" + error("08P01", "SECRET WORDS of a stranger")[1:], b"X", b"H", b"SS", b"S\x15\x03\x01\0\2\2\x28",
])  # fmt: skip
def test_a_strange_answer_to_the_request_for_tls_ends_it(secure, answer):
    """A stranger's words are shown to nobody (CVE-2024-10977), and bytes someone put after the
    answer aren't taken for the server's (CVE-2021-23222)."""
    if answer[:1] == b"S":
        extra = answer[1:]
        secure.tls_answer = b"S"
        plain = secure._begin

        def stuffed(client):
            send = client.send
            client.send = lambda *data: (send(*data, extra), setattr(client, "send", send))
            plain(client)

        secure._begin = stuffed
    else:
        secure.tls_answer = answer
    result = ask(service(secure, host=HOST, trusted=secure.tls))
    secure.wait()
    assert result["status"] != "ok" and "SECRET WORDS" not in json.dumps(result)
    assert secure.startups == []


def test_scram_is_bound_to_the_certificate_where_the_server_can(secure, certs):
    secure.sign_in = "scram-plus"
    pins = {"host": HOST, "certs": pin(secure, certs["mine"])}
    assert ask(service(secure, **pins))["status"] == "ok"
    assert secure.mechanism == "SCRAM-SHA-256-PLUS" and secure.flag == "p=tls-server-end-point,,"
    assert ask(service(secure, query="?channel_binding=require", **pins))["status"] == "ok"
    assert ask(service(secure, query="?channel_binding=disable", **pins))["status"] == "ok"
    assert secure.mechanism == "SCRAM-SHA-256" and secure.flag == "n,,"


@pytest.mark.parametrize("curve, digest, says", [
    ("", "sha256", "sha256"), ("", "sha384", "sha384"), ("", "sha512", "sha512"), ("", "sha1", "sha256"),
    ("prime256v1", "sha256", "sha256"), ("secp384r1", "sha384", "sha384"),
])  # fmt: skip
def test_the_hash_a_certificate_is_bound_by(certs, tmp_path, curve, digest, says):
    """RFC 5929, 4.1: the one it was signed with, and SHA-256 in place of SHA-1. The fake server
    goes by the same code, so what openssl made is what it is checked against here."""
    key, file = str(tmp_path / "k"), str(tmp_path / "c")
    make = ["ecparam", "-name", curve, "-genkey", "-noout"] if curve else ["genrsa"]
    subprocess.run(["openssl", *make, "-out", key, *([] if curve else ["2048"])], check=True, capture_output=True)  # fmt: skip
    subprocess.run(["openssl", "req", "-new", "-x509", "-key", key, f"-{digest}", "-days", "3", "-subj", "/CN=x",
                    "-out", file], check=True, capture_output=True)  # fmt: skip
    shown = ssl.PEM_cert_to_DER_cert((tmp_path / "c").read_text())
    assert signed_with(shown) == says
    assert postgres.certificate_mark(shown) == hashlib.new(says, shown).digest()
    assert signed_with(shown[:-40]) == signed_with(b"") == ""


@pytest.mark.parametrize("way", ["scram", "md5", "text", "trust"])
def test_a_url_that_requires_binding_takes_no_less(secure, certs, way):
    secure.sign_in = way
    pins = pin(secure, certs["mine"])
    result = ask(service(secure, host=HOST, certs=pins, query="?channel_binding=require"))
    secure.wait()
    assert code(result) == "login_refused" and secure.said == []
    assert PASSWORD.encode() not in secure.raw


def test_the_cancel_goes_to_the_server_that_runs_the_query(server, monkeypatch):
    """One name can be several servers, and another one that answers by then knows no such query."""
    monkeypatch.setattr(querying, "GRACE", 0.2)
    svc, others = service(server, timeout_seconds=1), []
    svc.runner_kw["resolver"] = lambda host, port: ["::1", "127.0.0.1"]

    def meanwhile(*args):
        others.append(socket.create_server(("::1", server.port), family=socket.AF_INET6))
        return silent()

    server.answer = meanwhile
    try:
        socket.create_server(("::1", 0), family=socket.AF_INET6).close()
    except OSError:
        pytest.skip("no IPv6 here")
    try:
        assert code(ask(svc)) == "timed_out" and server.cancelled.wait(5) and others
    finally:
        [other.close() for other in others]


def test_the_cancel_goes_the_same_way(secure, certs, monkeypatch):
    monkeypatch.setattr(querying, "GRACE", 0.2)
    secure.answer = silent
    svc = service(secure, host=HOST, certs=pin(secure, certs["mine"]), timeout_seconds=1)
    assert code(ask(svc)) == "timed_out"
    assert secure.cancelled.wait(5)  # `_begin` reads it inside TLS, once it has asked for that
    secure.wait()


def test_this_machine_is_known_by_its_name_and_its_address(server, secure):
    svc = service(server, host="localhost")
    assert ask(svc)["status"] == "ok"
    svc = service(server, host="localhost")
    svc.runner_kw["resolver"] = lambda host, port: ["192.0.2.1"]
    assert code(ask(svc)) == "dns_failed"  # it would have had no TLS there


# --------------------------------------------------------------------------- the URL


@pytest.mark.parametrize("url, parts", [
    ("postgres://u:p@h/d", ("h", 5432, "u", "p", "d")), ("postgresql://u:p@h:6543/d", ("h", 6543, "u", "p", "d")),
    ("postgres://u%40x:p%2F%40%3A%25@h/d%20b", ("h", 5432, "u@x", "p/@:%", "d b")),
    ("postgres://u:p@[::1]:5433/d", ("::1", 5433, "u", "p", "d")), ("postgres://u:p@[0:0::1]/", ("::1", 5432, "u", "p", "u")),
    ("postgres://u:p@H.Example./d", ("h.example", 5432, "u", "p", "d")), ("postgres://u:p@h", ("h", 5432, "u", "p", "u")),
    ("postgres://u:p:q@h/d", ("h", 5432, "u", "p:q", "d")), ("postgres://u:p@q@h/d", ("h", 5432, "u", "p@q", "d")),
    ("postgres://u:é@h/d", ("h", 5432, "u", "é", "d")), ("postgres://u.ref:p@h/a%2Fb", ("h", 5432, "u.ref", "p", "a/b")),
])  # fmt: skip
def test_what_a_url_may_say(url, parts):
    t = parse_url(url)
    assert (t.host, t.port, t.user, t.password, t.database) == parts
    assert "p" not in repr(t).replace("port", "").replace("prefer", "").replace("'h.example'", "")


@pytest.mark.parametrize("url", [
    "", "hunter2", "mysql://u:p@h/d", "http://u:p@h/d", "host=h user=u", "postgres://h/d", "postgres://u@h/d",
    "postgres://:p@h/d", "postgres://u:p@/d", "postgres://u:p@/d?host=/tmp", "postgres://u:p@%2Ftmp/d",
    "postgres://u:p@h1,h2/d", "postgres://u:p@h1:1,h2:2/d", "postgres://u:p@h:0/d", "postgres://u:p@h:99999/d",
    "postgres://u:p@h:x/d", "postgres://u:1/2@h/d", "postgres://u:1#2@h/d", "postgres://u:1?2@h/d",
    "postgres://u:p@h/d#x", "postgres://u:p@h/d#", "postgres://u:p[@h/d", "postgres://u:p@h/d\n",
    "postgres://u:p\n@h/d", " postgres://u:p@h/d", "postgres://u:p p@h/d", "postgres://u:%00@h/d",
    "postgres://u%00options%00x:p@h/d", "postgres://u:p@h/%00", "postgres://u:%ff@h/d",
    "postgres://u:p@h/d?options=-c%20x", "postgres://u:p@h/d?service=x", "postgres://u:p@h/d?sslrootcert=/x",
    "postgres://u:p@h/d?sslmode=verify_full", "postgres://u:p@h/d?sslmode=", "postgres://u:p@h/d?sslmode",
    "postgres://u:p@h/d?SSLMODE=require", "postgres://u:p@h/d?sslmode=disable&sslmode=require",
    "postgres://u:p@h/d?sslmode=disable", "postgres://u:p@h/d?channel_binding=maybe",
    "postgres://u:p@h/d?hostaddr=10.0.0.1", "postgres://u:p@h/d?target_session_attrs=any",
])  # fmt: skip
def test_what_mi_cant_honour_it_refuses_without_repeating_it(server, url):
    with pytest.raises(PgError) as said:
        parse_url(url)
    assert said.value.code == "database_url"
    assert not url or url not in str(said.value)
    result = ask(service(server, url=url)) if url else None
    assert result is None or (result["status"], code(result)) == ("needs_user", "database_url")
    assert server.connections == 0 and recorded() == []


def test_sslmode_disable_is_for_this_machine():
    assert parse_url("postgres://u:p@localhost/d?sslmode=disable").here
    assert parse_url("postgres://u:p@127.8.8.8/d?sslmode=disable").here
    for other in ("localhost.example", "127.0.0.1.example", "0.0.0.0", "10.0.0.1"):
        with pytest.raises(PgError):
            parse_url(f"postgres://u:p@{other}/d?sslmode=disable")


def test_settings_of_other_programs_are_passed_over():
    said = "pgbouncer=true&connection_limit=1&pool_timeout=0&connect_timeout=5&application_name=x"
    assert parse_url(f"postgres://u:p@h/d?{said}&sslmode=require").sslmode == "require"


# ------------------------------------------------------------- a server that misbehaves


@pytest.mark.parametrize("sent", [
    b"D" + struct.pack("!I", 3), b"D" + struct.pack("!I", 0), msg("Z"), msg("R", b"\0"), msg("K", b"abc"),
    msg("?", b"x"), msg("G", b"\0\0\0"), msg("H", b"\0\0\0"), msg("W", b""), msg("V", b""), msg("v", b"\0" * 8),
    ready("I"), auth(0), row("1"), msg("t", b"\0\0"),
])  # fmt: skip
def test_a_message_that_has_no_place_ends_the_sign_in(server, sent):
    server.sign_in = lambda client: client.send(auth(10, text("SCRAM-SHA-256") + b"\0"), sent)
    result = ask(service(server))
    server.wait()
    assert result["status"] != "ok" and code(result) in ("protocol_error", "login_refused")
    # the start of SCRAM, and no more. Windows may drop that too, when mi hangs up with bytes unread
    assert [kind for kind, _ in server.said] in (["p"], [])


@pytest.mark.parametrize("sent", [
    row("1"), msg("1") + msg("2") + columns(("a", 25)) + row("1", "2"), columns(("a", 25)) + msg("D", b"\0"),
    columns(("a", 25)) + msg("D", b"\0\1" + struct.pack("!i", 99) + b"a"),
    columns(("a", 25)) + msg("D", b"\0\1" + struct.pack("!i", -2)), columns(("a", 25)) + row("1")[:-1] + b"xx",
    columns(("a", 25)) + msg("D", b"\0\1" + struct.pack("!i", 1) + b"ab"), msg("T", b"\0\5abc"), msg("T", columns(("a", 25))[5:] + b"x"), msg("T", b""),
    msg("T", b"\0\1a\0" + b"\0" * 17 + b"\1"), columns(("a", 25)) * 2, msg("G", b"\0\0\0"), msg("H", b"\0\0\0"),
    msg("d", b"x"), msg("K", b"12345678"), auth(3), auth(0), msg("?"), b"C" + struct.pack("!I", 2),
])  # fmt: skip
def test_nor_does_one_in_an_answer_give_rows(server, sent):
    server.answer = lambda *a: sent + ready()
    result = ask(service(server))
    assert (result["status"], code(result)) == ("error", "protocol_error")
    server.wait()
    assert server.raw.count(b"p=") == 1  # and no password went out for it


def test_notices_are_passed_over_and_counted(server):
    noise = [msg("N", b"\0"), msg("S", text("a", "b")), msg("A", b"\0" * 6)]
    server.answer = lambda *a: b"".join(noise) + table([("n", 23)], ["1"])
    assert ask(service(server))["data"]["rows"] == [[1]]
    server.answer = lambda *a: msg("N", b"x" * 900) * 100 + table([("n", 23)], ["1"])
    result = ask(service(server, limits={"http_max_bytes": 10_000}))
    assert result["data"]["rows"] == [] and result["data"]["truncated"]


@pytest.mark.parametrize("where", ["sign_in", "answer"])
def test_a_server_that_hangs_up(server, where):
    def bye(*a):
        raise Hangup

    setattr(server, where, bye)
    result = ask(service(server))
    assert (result["status"], code(result)) == ("error", "network")
    assert recorded()[0]["outcome"] == "no_answer"


def test_a_server_that_isnt_there(server):
    server.close()
    svc = service(server)
    assert code(ask(svc)) == "network" and recorded()[0]["outcome"] == "not_sent"


def test_each_address_of_the_server_is_tried(server):
    svc = service(server)
    svc.runner_kw["resolver"] = lambda host, port: ["::1", "127.0.0.1"]
    tried = ask(svc)
    assert tried["status"] == "ok" and server.connections == 1


# --------------------------------------------------------------------- Q7, the answer


def test_cells_are_json_where_that_says_the_same(server):
    named = [("b", 16), ("i", 23), ("big", 20), ("f", 701), ("nan", 701), ("num", 1700), ("j", 3802),
             ("raw", 17), ("at", 1184), ("none", 25), ("i", 21), ("odd", 23)]  # fmt: skip
    cells = ["t", "-7", str(2**53 + 1), "0.1", "NaN", "1.50", '{"a": [1, 0.5, null]}', "\\x00ff",
             "2026-12-30 10:00:00+00", None, "3", "x"]  # fmt: skip
    server.answer = lambda *a: table(named, cells)
    data = ask(service(server))["data"]
    assert data["rows"] == [[True, -7, str(2**53 + 1), 0.1, "NaN", "1.50", {"a": [1, 0.5, None]},
                             "(binary, 2 bytes)", "2026-12-30 10:00:00+00", None, 3, "x"]]  # fmt: skip
    assert [c["name"] for c in data["columns"]].count("i") == 2  # both of two equal names


@pytest.mark.parametrize("text", [
    '{"a": 12345678901234567890}', '{"a": 0.12345678901234567890}', '{"a": 1, "a": 2}', '{"a": NaN}',
    "[" * 5000 + "]" * 5000, "{", '{"a": 1e9999999999999999999}', '["\\ud800"]', '{"\\udc00": 1}',
])  # fmt: skip
def test_json_that_would_change_stays_text(server, text):
    server.answer = lambda *a: table([("j", 114)], [text])
    assert ask(service(server))["data"]["rows"] == [[text]]


def test_json_nested_deeper_than_python_follows_is_text(server):
    server.answer = lambda *a: table([("j", 3802)], ["[" * 700 + "]" * 700])
    ((cell,),) = ask(service(server))["data"]["rows"]
    assert cell == "[" * 700 + "]" * 700


def test_a_type_mi_doesnt_know_is_asked_for(server):
    server.answer = lambda *a: table([("m", 16500), ("n", 16500), ("t", 25)], ["sad", "x", "y"])
    data = ask(service(server))["data"]
    assert [c["type"] for c in data["columns"]] == ["mood", "mood", "text"]
    assert "format_type(16500, NULL)" in server.queries[1]
    server.own = lambda sql: failed("42883", "no")
    assert ask(service(server))["data"]["columns"][0]["type"] == "type 16500"


def test_the_url_and_the_password_are_taken_out_in_any_form(server):
    url = f"postgres://reader:{WRITTEN}@127.0.0.1:{server.port}/app"
    forms = [PASSWORD, WRITTEN, WRITTEN.lower(), url, PASSWORD.encode().hex(), f"x{PASSWORD}y"]
    server.answer = lambda *a: table([("t", 25)], *([form] for form in forms))
    data = ask(service(server))["data"]
    assert all("[REDACTED]" in cell for (cell,) in data["rows"])
    assert data["mi"]["redactions"] >= len(forms)


def test_what_is_named_like_a_credential_or_looks_like_one_is_hidden(server):
    named = [("id", 23), ("api_token", 25), ("password", 25), ("otp", 23), ("note", 25), ("data", 3802),
             ("plan", 25)]  # fmt: skip
    cells = ["1", "abc", "hunter2", "482913", "use ghp_abcdefghij0123456789ABCD", '{"secret": "s1", "a": 1}', "free"]  # fmt: skip
    server.answer = lambda *a: table(named, cells)
    data = ask(service(server))["data"]
    assert data["rows"] == [[1, "[REDACTED]", "[REDACTED]", "[REDACTED]", "use [REDACTED]",
                             {"secret": "[REDACTED]", "a": 1}, "free"]]  # fmt: skip
    assert data["mi"]["redactions"] == 5


def test_what_looks_like_a_key_is_hidden_as_in_an_apis_answer(server):
    """Also when the last look at a result (`scrub_high_entropy`) is off."""
    server.answer = lambda *a: table([("note", 25)], ["use ghp_abcdefghij0123456789ABCD"])
    data = ask(service(server, security={"scrub_high_entropy": "off"}))["data"]
    assert data["rows"] == [["use [REDACTED]"]]


def test_a_table_full_of_tokens_doesnt_take_minutes(server):
    rows = [[str(n), f"tok_{n:04}_" + "aB3xK9mPq2" * 3] for n in range(1000)]
    server.answer = lambda *a: table([("id", 23), ("session_token", 25)], *rows)
    began = time.monotonic()
    data = ask(service(server, max_rows=2000))["data"]
    assert (
        data["rows"] == [[n, "[REDACTED]"] for n in range(1000)] and time.monotonic() - began < 20
    )


def test_an_error_says_what_to_mend_and_not_what_is_in_other_rows(server):
    said = {"D": "Key (email)=(ann@example.com) already exists.", "H": "Try $1.", "P": "8",
            "W": "a context", "q": "another query"}  # fmt: skip
    server.answer = lambda *a: failed("42P01", f'relation "x" of {PASSWORD} does not exist', **said)
    result = ask(service(server))
    assert result["status"] == "error" and result["data"] == {
        "error": "query_failed", "sqlstate": "42P01", "position": 8, "hint": "Try $1.",
        "message": 'relation "x" of [REDACTED] does not exist', "mi": {"redactions": 1},
    }  # fmt: skip
    assert "ann@example.com" not in json.dumps(result) and "context" not in json.dumps(result)
    assert server.queries[-1].startswith("ROLLBACK")
    server.answer = lambda *a: failed("25006", "cannot execute INSERT in a read-only transaction")
    assert ask(service(server))["summary"].endswith("query_db only reads")


def test_a_closed_column_reads_as_a_closed_table_so_mi_says_what_to_try(server):
    """`SELECT *` with one column hidden: Postgres's error names the table, as if all of it was shut."""
    server.answer = lambda *a: failed("42501", "permission denied for table users")
    result = ask(service(server), "SELECT * FROM users")
    assert (
        result["data"]["message"] == "permission denied for table users"
    )  # its words as they were
    assert "in place of *. information_schema.columns lists them" in result["summary"]
    server.answer = lambda *a: failed("42P01", 'relation "x" does not exist')
    assert "in place of *" not in ask(service(server))["summary"]


# --------------------------------------------------------------------- Q8, the record


def test_the_record_has_the_exact_sql_and_how_many_rows(server):
    sql = f"SELECT *\nFROM users -- {PASSWORD}\nWHERE id = $1 AND a = $2"
    ask(service(server), sql, params=["42", None])
    (entry,) = recorded()
    assert (entry["tool"], entry["keys"], entry["by"]) == ("query_db", ["app"], "agent")
    assert entry["where"] == sql.replace(PASSWORD, "[REDACTED]")
    assert entry["outcome"] == "1 row(s)"
    assert entry["values"] == [2, 0]  # how long they are, and not what they are
    assert "42" not in json.dumps({k: v for k, v in entry.items() if k not in ("id", "time")})


def test_no_end_of_a_password_that_overlaps_itself_stays_in_it(server):
    server.password = "xyz1-xyz1-xyz1-xyz"
    svc = service(server, url=f"postgres://reader:{server.password}@127.0.0.1:{server.port}/app")
    ask(svc, "SELECT 'xyz1-xyz1-xyz1-xyz1-xyz'")
    assert recorded()[0]["where"] == "SELECT '[REDACTED]'"


def test_it_is_written_before_the_server_hears_of_it(server):
    seen = []
    server.sign_in = lambda client: seen.append(recorded()[0]["outcome"])
    ask(service(server))
    assert seen == ["started"]


def test_the_site_alone_when_the_user_wants_no_more(server):
    ask(service(server, security={"record_uses": "site"}), "SELECT $1", params=["a"])
    assert recorded()[0]["where"] == "app" and "values" not in recorded()[0]


def test_health_says_that_it_works_with_no_model(server):
    said = service(server).health()
    assert said["summary"].startswith("call_api and query_db work, and so does")


def test_no_record_no_query(server):
    folder = get_paths().state_dir
    folder.mkdir(parents=True)
    (folder / time.strftime("uses-%Y-%m.jsonl")).mkdir()
    assert code(ask(service(server))) == "not_recorded" and server.connections == 0


def test_a_private_address_needs_no_leave(server):
    """Nobody but the user names a database's host. The TLS check is what tells it is the right one."""
    svc = service(server, host=HOST)
    svc.runner_kw["resolver"] = lambda host, port: ["127.0.0.1"]
    assert code(ask(svc)) == "no_tls" and svc.config.tools.allow_private_hosts == ()


def test_safe_is_what_the_fake_calls_a_plain_role():
    assert querying.dbroles.powers(SAFE) == []
