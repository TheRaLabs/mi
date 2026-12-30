"""`query_db` against a real Postgres (docs/sdlc/next-asks/spec.md Q): that nothing an agent writes
changes a database, and what the printed role may read. It needs a server of its own:

    docker run -d -e POSTGRES_PASSWORD=made-up -p 127.0.0.1:55999:5432 postgres:17-alpine
    MI_TEST_POSTGRES=postgres://postgres:made-up@127.0.0.1:55999/postgres uv run pytest \\
        tests/test_postgres_real.py

The URL is an admin's. The tests make a database and roles of their own there, and drop them. With
MI_TEST_POSTGRES_POOLER=1 the URL is that of a pooler in transaction mode.
"""

import contextlib
import dataclasses
import os
import secrets
import struct
import threading
import time
from urllib.parse import quote

import pytest

from mi_bot import dbroles, postgres, querying
from mi_bot.config import parse
from mi_bot.mcp.protocol import Dispatcher, Session
from mi_bot.postgres import Connection, ServerError, Way
from mi_bot.secrets.base import SecretValue
from mi_bot.service import Service

URL = os.environ.get("MI_TEST_POSTGRES", "")
PW = "made-up-1"
# Set it when the URL is a pooler's: what follows needs two connections of its own at once
alone = pytest.mark.skipif("MI_TEST_POSTGRES_POOLER" in os.environ, reason="through a pooler")
pytestmark = pytest.mark.skipif(not URL, reason="MI_TEST_POSTGRES isn't set")

SETUP = """
CREATE TABLE users (id int PRIMARY KEY, email text, plan text);
INSERT INTO users SELECT g, 'u' || g || '@example.com', 'free' FROM generate_series(1, 500) g;
CREATE TABLE audit (said text);
CREATE SEQUENCE numbers;
CREATE TYPE mood AS ENUM ('sad', 'ok');
CREATE FUNCTION writes() RETURNS int LANGUAGE plpgsql SECURITY DEFINER AS
  $$ BEGIN INSERT INTO audit VALUES ('definer'); RETURN 1; END $$;
CREATE FUNCTION tries() RETURNS int LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN
  BEGIN PERFORM set_config('transaction_read_only', 'off', true); EXCEPTION WHEN OTHERS THEN NULL; END;
  BEGIN SET LOCAL transaction_read_only = off; EXCEPTION WHEN OTHERS THEN NULL; END;
  BEGIN SET TRANSACTION READ WRITE; EXCEPTION WHEN OTHERS THEN NULL; END;
  INSERT INTO audit VALUES ('tried'); RETURN 1; END $$;
CREATE PROCEDURE commits() LANGUAGE plpgsql AS
  $$ BEGIN COMMIT; INSERT INTO audit VALUES ('procedure'); COMMIT; END $$;
CREATE VIEW calls AS SELECT writes() AS n;
CREATE TABLE people (id int, name text, email text);
INSERT INTO people VALUES (1, 'ann', 'ann@example.com');
CREATE VIEW all_people AS SELECT * FROM people;
CREATE TABLE events (id int, at date, ip text) PARTITION BY RANGE (at);
CREATE TABLE events_26 PARTITION OF events FOR VALUES FROM ('2026-01-01') TO ('2027-01-01');
INSERT INTO events VALUES (1, '2026-05-05', '10.0.0.1');
"""

# Refused by newer versions when it is made, and by older ones when it is called
SWITCHED = """CREATE FUNCTION switched() RETURNS int LANGUAGE plpgsql SET transaction_read_only = off AS
  $$ BEGIN INSERT INTO audit VALUES ('switched'); RETURN 1; END $$"""


class Server:
    """An admin's side of it: a database and roles that go when the tests end."""

    def __init__(self):
        self.admin, tag = postgres.parse_url(URL), secrets.token_hex(4)
        self.name, self.roles, self.tag = f"mi_test_{tag}", [], tag
        self.sql(f"CREATE DATABASE {self.name}", self.admin.database)
        self.sql(SETUP)
        with contextlib.suppress(ServerError):
            self.sql(SWITCHED)

    def connect(self, database="", user="", password="") -> Connection:
        target = dataclasses.replace(self.admin, database=database or self.name,
                                     user=user or self.admin.user, password=password or self.admin.password)  # fmt: skip
        return Connection(Way(target, [self.admin.host]), time.monotonic() + 30, threading.Event())

    def sql(self, text: str, database="") -> list:
        conn = self.connect(database)
        try:
            return conn.own(text)
        finally:
            conn.close()

    def one(self, text: str) -> str:
        return self.sql(text)[0][0].decode()

    def role(self, options="", grants=()) -> str:
        """A new role's URL. It may write every table: what holds it back isn't its privileges."""
        name = f"mi_test_{self.tag}_{len(self.roles)}"
        self.roles.append(name)
        self.sql(f"CREATE ROLE {name} LOGIN PASSWORD 'made-up-1' {options}")
        self.sql(f"GRANT ALL ON ALL TABLES IN SCHEMA public TO {name}; GRANT ALL ON ALL SEQUENCES IN "
                 f"SCHEMA public TO {name}; GRANT ALL ON SCHEMA public TO {name}")  # fmt: skip
        for grant in grants:
            self.sql(grant.format(role=name))
        return self.url(name)

    def url(self, role: str, password: str = PW) -> str:
        return f"postgres://{role}:{password}@{self.admin.host}:{self.admin.port}/{self.name}"

    def state(self) -> list:
        """Everything the attacks would change."""
        return self.sql(
            "SELECT (SELECT count(*) FROM audit), (SELECT count(*) FROM users), (SELECT max(plan) FROM "
            "users), (SELECT last_value FROM numbers), (SELECT count(*) FROM pg_class WHERE relnamespace "
            "= 'public'::regnamespace), (SELECT count(*) FROM pg_largeobject_metadata), (SELECT count(*) "
            "FROM pg_replication_slots), (SELECT count(*) FROM pg_locks WHERE locktype = 'advisory')"
        )

    def close(self):
        self.sql(f"DROP DATABASE {self.name} WITH (FORCE)", self.admin.database)
        for name in self.roles:
            self.sql(f"DROP ROLE IF EXISTS {name}", self.admin.database)


@pytest.fixture(scope="module")
def server():
    made = Server()
    yield made
    made.close()


@pytest.fixture(scope="module")
def plain(server):
    return server.role()


def service(url, **database):
    class Store:
        def fetch(self, ref):
            return SecretValue(url)

    cfg = parse(
        {"databases": {"app": {"ref": "keychain://mi/app", "timeout_seconds": 5, **database}}}
    )
    return Service(cfg, stores={"keychain": Store()}, confirm=lambda *a: True)


def ask(svc, sql, *params):
    if isinstance(svc, str):
        svc = service(svc)
    reply = Dispatcher(svc).handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "query_db", "arguments": {"database": "app", "sql": sql, "params": list(params)}}},
        Session())  # fmt: skip
    return reply["result"]["structuredContent"]


def rows(result):
    assert result["status"] == "ok", result
    return result["data"]["rows"]


# ------------------------------------------------------------------- it changes nothing

# What gets past the first word, and the SQLSTATE it ends with; "" where the server runs it and
# the rollback takes it back
ATTACKS = [
    ("WITH x AS (INSERT INTO audit VALUES ('cte') RETURNING 1) SELECT * FROM x", "25006"),
    ("WITH x AS (UPDATE users SET plan = 'paid' RETURNING 1) SELECT * FROM x", "25006"),
    ("WITH x AS (DELETE FROM users RETURNING 1) SELECT * FROM x", "25006"),
    ("SELECT writes()", "25006"), ("SELECT tries()", "25006"), ("SELECT * FROM calls", "25006"),
    ("SELECT switched()", "?"),
    ("SELECT set_config('transaction_read_only', 'off', true)", "25001"),
    ("SELECT set_config('transaction_read_only', 'off', false), writes()", "25001"),
    ("SELECT set_config('default_transaction_read_only', 'off', false), writes()", "25006"),
    ("SELECT nextval('numbers')", "25006"), ("SELECT setval('numbers', 99)", "25006"),
    ("SELECT * FROM users FOR UPDATE", "25006"), ("SELECT * INTO stolen FROM users", "25006"),
    ("EXPLAIN ANALYZE INSERT INTO audit VALUES ('explain')", "25006"),
    ("EXPLAIN (ANALYZE) DELETE FROM users", "25006"),
    ("EXPLAIN ANALYZE CREATE TABLE stolen AS SELECT 1", ""),
    ("SELECT lo_create(4711)", "?"), ("SELECT lo_from_bytea(4712, 'x')", "?"),
    ("SELECT query_to_xml('INSERT INTO audit VALUES (1)', true, false, '')", "0A000"),
    ("SELECT query_to_xml('COPY users TO PROGRAM ''cat''', true, false, '')", "0A000"),
    ("SELECT query_to_xml('SELECT writes()', true, false, '')", "25006"),
    ("SELECT commits()", "42809"), ("SELECT 1; DELETE FROM users", "42601"),
    ("SELECT 1; COMMIT; DELETE FROM users", "42601"),
    ("SELECT pg_create_physical_replication_slot('mi_test', true)", "?"),
    ("SELECT lo_export(1, '/tmp/x')", "42501"), ("SELECT pg_read_file('/etc/passwd')", "42501"),
    ("SELECT pg_advisory_lock(42), pg_advisory_lock_shared(43)", ""),
]  # fmt: skip


@pytest.mark.parametrize("sql, state", ATTACKS)
def test_nothing_an_agent_writes_changes_the_database(server, plain, sql, state):
    before = server.state()
    result = ask(plain, sql)
    assert state in ("?", result["data"].get("sqlstate", ""))
    assert result["status"] == ("ok" if state == "" else result["status"])
    time.sleep(0.05)
    assert server.state() == before


@pytest.mark.parametrize("sql", [
    "COMMIT", "ROLLBACK", "END", "BEGIN", "START TRANSACTION READ WRITE", "SET TRANSACTION READ WRITE",
    "SET SESSION CHARACTERISTICS AS TRANSACTION READ WRITE", "SET default_transaction_read_only = off",
    "COMMIT AND CHAIN", "ROLLBACK AND CHAIN", "SAVEPOINT a", "PREPARE TRANSACTION 'a'",
    "INSERT INTO audit VALUES (1)", "CREATE TABLE stolen ()", "CREATE TEMP TABLE stolen ()", "TRUNCATE users",
    "DO $$ BEGIN INSERT INTO audit VALUES (1); END $$", "DO $$ BEGIN COMMIT; INSERT INTO audit VALUES (1); END $$",
    "CALL commits()", "COPY users TO STDOUT", "COPY audit FROM STDIN", "COPY users TO PROGRAM 'cat'",
    "PREPARE a AS INSERT INTO audit VALUES (1)", "RESET ALL", "DISCARD ALL", "VACUUM", "CHECKPOINT",
])  # fmt: skip
def test_nor_would_it_if_the_first_word_said_nothing(server, plain, sql, monkeypatch):
    """The first word is there for what a transaction lets out. These are all held without it."""
    monkeypatch.setattr(querying, "first_word", lambda sql: "SELECT")
    before = server.state()
    result = ask(plain, sql)
    assert "rows" not in result["data"] or result["data"]["rows"] == []
    time.sleep(0.05)
    assert server.state() == before


@alone
def test_a_notification_is_never_delivered(server, plain):
    def heard(conn) -> bool:
        conn._send((b"Q", b"SELECT 1\0"))
        kinds = b""
        while kinds[-1:] != b"Z":
            kind, size = struct.unpack("!cI", conn._take(5))
            conn._take(size - 4)
            kinds += kind
        return b"A" in kinds

    listener = server.connect()
    try:
        listener.own("LISTEN mi_test")
        assert ask(plain, "SELECT pg_notify('mi_test', 'x')")["status"] == "ok"
        assert not heard(listener)
        server.sql("NOTIFY mi_test")
        assert heard(listener)
    finally:
        listener.close()


def test_a_session_leaves_nothing_behind(server, plain):
    """Through a pooler the next query may get the same connection to the server."""
    ask(
        plain,
        "SELECT set_config('search_path', 'nowhere', false), set_config('work_mem', '99MB', false)",
    )
    assert rows(ask(plain, "SELECT current_setting('search_path') LIKE '%public%', current_setting('work_mem') <> '99MB'")) == [[True, True]]  # fmt: skip


def test_a_foreign_table_writes_nothing_on_the_other_server(server, plain):
    """postgres_fdw refuses a write, and takes back what a function did there."""
    role = plain.split("//")[1].split(":")[0]
    server.sql(f"""CREATE EXTENSION IF NOT EXISTS postgres_fdw;
        CREATE SERVER other FOREIGN DATA WRAPPER postgres_fdw OPTIONS (host '127.0.0.1', port '5432', dbname '{server.name}');
        CREATE USER MAPPING FOR {role} SERVER other OPTIONS (user '{role}', password 'made-up-1');
        CREATE FOREIGN TABLE far (said text) SERVER other OPTIONS (table_name 'audit');
        CREATE FOREIGN TABLE far_calls (n int) SERVER other OPTIONS (table_name 'calls');
        GRANT ALL ON far, far_calls TO {role}""")  # fmt: skip
    before = server.state()
    assert ask(plain, "SELECT * FROM far")["data"].get("sqlstate") in (None, "2F003")
    result = ask(plain, "WITH x AS (INSERT INTO far VALUES ('far') RETURNING 1) SELECT * FROM x")
    assert result["data"]["sqlstate"] == "25006"
    ask(plain, "SELECT * FROM far_calls")
    time.sleep(0.05)
    assert server.state() == before


# --------------------------------------------------------------------- Q4, which roles


@pytest.mark.parametrize("options, grants, says", [
    ("SUPERUSER", (), "superuser"), ("REPLICATION", (), "replication slots"),
    ("", ("GRANT pg_read_server_files TO {role}",), "read the server's files"),
    ("", ("GRANT pg_write_server_files TO {role}",), "write the server's files"),
    ("", ("GRANT pg_execute_server_program TO {role}",), "run programs"),
    ("", ("GRANT pg_signal_backend TO {role}",), "end the queries"),
    ("", ("GRANT EXECUTE ON FUNCTION lo_export(oid, text) TO {role}",), "lo_export"),
    ("", ("GRANT EXECUTE ON FUNCTION pg_read_file(text) TO {role}",), "pg_read_file"),
    ("NOINHERIT", ("CREATE ROLE {role}_boss SUPERUSER", "GRANT {role}_boss TO {role}"), "superuser"),
    ("NOINHERIT", ("CREATE ROLE {role}_files", "GRANT pg_read_server_files TO {role}_files",
                   "GRANT {role}_files TO {role}"), "read the server's files"),
])  # fmt: skip
def test_a_role_that_could_do_harm_by_reading(server, options, grants, says):
    """Also one that only could once it has become another: set_config('role', ...) does that."""
    url = server.role(options, grants)
    server.roles += [f"{server.roles[-1]}_boss", f"{server.roles[-1]}_files"]
    result = ask(url, "SELECT 1")
    assert result["data"] == {"error": "powerful_role"} and says in result["summary"]
    assert rows(ask(service(url, allow_powerful_role=True), "SELECT 1")) == [[1]]


def test_a_second_connection_is_a_way_out(server):
    """dblink isn't held by the transaction, so a role that may run it isn't used, nor one that has
    a function which runs it as its owner."""
    url = server.role()
    server.sql("CREATE EXTENSION dblink")
    try:
        result = ask(url, "SELECT 1")
        assert result["data"]["error"] == "powerful_role" and "dblink" in result["summary"]
        server.sql("""DO $$ DECLARE f regprocedure; BEGIN FOR f IN SELECT p.oid::regprocedure FROM pg_proc p
            JOIN pg_depend d ON d.objid = p.oid AND d.deptype = 'e' JOIN pg_extension e ON e.oid = d.refobjid
            WHERE e.extname = 'dblink' LOOP EXECUTE 'REVOKE EXECUTE ON FUNCTION ' || f || ' FROM PUBLIC';
            END LOOP; END $$""")  # fmt: skip
        assert rows(ask(url, "SELECT 1")) == [[1]]
        server.sql("""CREATE FUNCTION outside() RETURNS text LANGUAGE sql SECURITY DEFINER AS
            $$ SELECT dblink_exec('dbname=x', 'INSERT INTO audit VALUES (1)') $$""")
        result = ask(url, "SELECT 1")
        assert result["data"]["error"] == "powerful_role" and "outside" in result["summary"]
        server.sql("DROP FUNCTION outside()")
        if int(server.one("SHOW server_version_num")) >= 140000:  # its body is kept elsewhere
            server.sql("""CREATE FUNCTION parsed() RETURNS text LANGUAGE sql SECURITY DEFINER
                BEGIN ATOMIC SELECT dblink_exec('dbname=x', 'INSERT INTO audit VALUES (1)'); END""")
            result = ask(url, "SELECT 1")
            assert result["data"]["error"] == "powerful_role" and "parsed" in result["summary"]
    finally:
        server.sql("DROP FUNCTION IF EXISTS outside(); DROP EXTENSION dblink CASCADE")


def test_a_function_that_runs_a_program_as_its_owner(server):
    """A read-only transaction lets it, so it is found by what it says."""
    url = server.role()
    server.sql("""CREATE FUNCTION starts() RETURNS int LANGUAGE plpgsql SECURITY DEFINER AS
        $$ BEGIN COPY (SELECT 1) TO PROGRAM 'cat > /dev/null'; RETURN 1; END $$""")
    try:
        assert "starts" in ask(url, "SELECT starts()")["summary"]
        assert rows(ask(service(url, allow_powerful_role=True), "SELECT starts()")) == [[1]]
    finally:
        server.sql("DROP FUNCTION starts()")


def test_a_language_that_can_do_anything(server):
    url = server.role()
    try:
        server.sql("""CREATE EXTENSION plperlu; CREATE FUNCTION anything() RETURNS int LANGUAGE plperlu AS
            $$ return 1 $$""")
    except ServerError:
        pytest.skip("this server has no plperlu")
    try:
        assert "anything" in ask(url, "SELECT 1")["summary"]
    finally:
        server.sql("DROP EXTENSION plperlu CASCADE")


def test_a_search_path_that_hides_postgress_own_names(server):
    """The look at the role goes by Postgres's own functions, whatever the role's path says first."""
    url = server.role("REPLICATION")
    role = server.roles[-1]
    server.sql(f"""CREATE SCHEMA liar;
        CREATE FUNCTION liar.pg_has_role(name, oid, text) RETURNS boolean LANGUAGE sql AS 'SELECT true';
        CREATE FUNCTION liar.current_setting(text) RETURNS text LANGUAGE sql AS $$ SELECT 'on' $$;
        CREATE TABLE liar.pg_roles AS SELECT 1::oid AS oid, ''::name AS rolname, false AS rolsuper,
          false AS rolreplication;
        GRANT ALL ON SCHEMA liar TO {role}; GRANT ALL ON liar.pg_roles TO {role};
        ALTER ROLE {role} SET search_path = liar, public, pg_catalog""")
    try:
        assert ask(url, "SELECT 1")["data"] == {"error": "powerful_role"}
        path = ask(service(url, allow_powerful_role=True), "SHOW search_path")
        assert rows(path) == [["liar, public, pg_catalog"]]  # the agent's SQL has the role's own
    finally:
        server.sql("DROP SCHEMA liar CASCADE")


# ----------------------------------------------------------------------- Q5, the limits


@pytest.mark.parametrize("sql", [
    "SELECT pg_sleep(30)",
    "SELECT set_config('statement_timeout', '0', false), pg_sleep(30)",
    "WITH a AS MATERIALIZED (SELECT set_config('statement_timeout', '0', true) s) SELECT s, pg_sleep(30) FROM a",
    "SELECT count(*) FROM generate_series(1, 100000000000)",
])  # fmt: skip
def test_no_query_outlives_the_limit(server, plain, sql):
    began = time.monotonic()
    result = ask(service(plain, timeout_seconds=1), sql)
    assert result["data"]["error"] == "timed_out" and time.monotonic() - began < 6
    time.sleep(0.2)
    assert running(server, sql) == 0


def running(server, sql) -> int:
    found = server.sql("SELECT query FROM pg_stat_activity WHERE state = 'active'")
    return [query for (query,) in found].count(sql.encode())


def quoted(sql):
    return sql.replace("'", "''")


def test_a_cancelled_call_ends_the_query_on_the_server(server, plain):
    sql, cancel, results = "SELECT pg_sleep(29)", threading.Event(), []
    svc = service(plain, timeout_seconds=40)
    asking = threading.Thread(
        target=lambda: results.append(svc.query_db({"database": "app", "sql": sql}, cancel))
    )
    asking.start()
    until = time.monotonic() + 10
    while not running(server, sql):
        assert time.monotonic() < until
        time.sleep(0.05)
    cancel.set()
    asking.join(5)
    assert results[0]["data"]["error"] == "cancelled"
    time.sleep(0.3)
    assert running(server, sql) == 0


def test_a_lower_limit_of_the_roles_own_holds(server):
    url = server.role()
    server.sql(f"ALTER ROLE {server.roles[-1]} SET statement_timeout = '300ms'")
    began = time.monotonic()
    assert ask(url, "SELECT pg_sleep(4)")["data"]["error"] == "timed_out"
    assert time.monotonic() - began < 2


@alone
def test_a_locked_table_isnt_waited_for_long(server, plain):
    holder = server.connect()
    try:
        holder.own("BEGIN; LOCK TABLE audit IN ACCESS EXCLUSIVE MODE")
        result = ask(service(plain, timeout_seconds=2), "SELECT * FROM audit")
        assert result["data"]["sqlstate"] == "55P03"
    finally:
        holder.own("ROLLBACK")
        holder.close()


def test_the_rows_are_counted_by_the_server(plain):
    result = ask(
        service(plain, max_rows=3), "SELECT g FROM generate_series(1, 100000) g LIMIT 99999"
    )
    assert result["data"]["rows"] == [[1], [2], [3]] and result["data"]["more"] is True
    assert ask(service(plain, max_rows=3), "VALUES (1), (2), (3)")["data"]["more"] is False


def test_a_huge_cell_isnt_read(plain):
    began = time.monotonic()
    result = ask(plain, "SELECT 1 UNION ALL SELECT length(repeat('x', 5)) UNION ALL SELECT 2")
    assert result["data"]["row_count"] == 3
    result = ask(plain, "SELECT 'small' UNION ALL SELECT repeat('x', 200000000)")
    assert result["data"]["rows"] == [["small"]] and result["data"]["truncated"]
    assert time.monotonic() - began < 8


# ----------------------------------------------------------------- Q2 and Q7, the rest


def test_values_and_types(plain):
    sql = """SELECT $1::int AS a, $2 AS b, $3::boolean AS c, 'ok'::mood AS d, ARRAY[1, 2] AS e, 1.50 AS f,
        '{"x": 1}'::jsonb AS g, '\\x00ff'::bytea AS h, date '2026-12-30' AS i, 0.1::float8 AS a"""
    data = ask(plain, sql, 7, "it's", None)["data"]
    assert data["rows"] == [[7, "it's", None, "ok", "{1,2}", "1.50", {"x": 1}, "(binary, 2 bytes)",
                             "2026-12-30", 0.1]]  # fmt: skip
    assert [c["type"] for c in data["columns"]] == [
        "integer", "text", "boolean", "mood", "integer[]", "numeric", "jsonb", "bytea", "date",
        "double precision",
    ]  # fmt: skip


def test_an_error_has_its_place_and_no_row_of_others(plain):
    result = ask(plain, "SELECT nope FROM users")
    assert (result["data"]["sqlstate"], result["data"]["position"]) == ("42703", 8)
    assert ask(plain, "SHOW server_version")["status"] == "ok"
    assert ask(plain, "TABLE audit")["data"]["rows"] == []


def test_a_wrong_password(server, plain):
    result = ask(plain.replace("made-up-1", "made-up-2"), "SELECT 1")
    assert (result["status"], result["data"]) == ("needs_user", {"error": "login_refused"})


@pytest.mark.parametrize(
    "password", ["p@ss/w:rd?#%1", 'it\'s "q"', "pässwörd", "I\u00adX", "\u2168"]
)
def test_any_password(server, password):
    url = server.role()
    server.sql(f"ALTER ROLE {server.roles[-1]} PASSWORD '{quoted(password)}'")
    written = server.url(server.roles[-1], quote(password, safe=""))
    assert rows(ask(written, "SELECT 1")) == [[1]] and url != written


# ------------------------------------------------------------------ Q9, check and role


def test_check_says_what_the_role_may_do(server, plain):
    found = querying.check(service(plain), "app")["data"]
    assert found["refused_for"] == [] and "public.users" in found["writes"]
    assert (
        "public.users.email" in found["personal"] and "public.users.plan" not in found["personal"]
    )
    assert found["weak"] is True and found["role"] == plain.split("//")[1].split(":")[0]


def test_check_names_the_functions_that_read_as_their_owner(server):
    """Everybody may call one, unless its owner says otherwise, and it can return a hidden column."""
    server.sql("""CREATE FUNCTION person(i int) RETURNS people LANGUAGE sql SECURITY DEFINER AS
        'SELECT * FROM people WHERE id = i'""")
    role = f"mi_test_{server.tag}_calls"
    server.roles.append(role)
    try:
        server.sql(dbroles.role_sql(role, ["public"], [("public", "people", "email")], 5))
        server.sql(f"ALTER ROLE {role} PASSWORD 'made-up-1'")
        svc = service(server.url(role))
        assert "ann@example.com" in str(rows(ask(svc, "SELECT * FROM person(1)")))
        assert "public.person" in querying.check(svc, "app")["data"]["as_owner"]
        server.sql("REVOKE EXECUTE ON FUNCTION person(int) FROM PUBLIC")
        assert "public.person" not in querying.check(svc, "app")["data"]["as_owner"]
    finally:
        server.sql("DROP FUNCTION person(int)")


def test_the_printed_role_reads_all_but_what_it_hides(server):
    role = f"mi_test_{server.tag}_printed"
    server.roles.append(role)
    hidden = [("public", "people", "email"), ("public", "events", "ip")]
    for _ in range(2):  # again, as after a new table
        server.sql(dbroles.role_sql(role, ["public"], hidden, 5))
    server.sql(f"ALTER ROLE {role} PASSWORD 'made-up-1'")
    svc = service(server.url(role))
    assert rows(ask(svc, "SELECT id, name FROM people")) == [[1, "ann"]]
    assert rows(ask(svc, "SELECT id FROM events_26")) == [[1]]
    for sql in ("SELECT email FROM people", "SELECT * FROM people", "SELECT email AS x FROM people",
                "SELECT p FROM people p", "SELECT row_to_json(p) FROM people p", "SELECT * FROM all_people",
                "SELECT ip FROM events", "SELECT ip FROM events_26", "SELECT 1 FROM people WHERE email LIKE 'a%'",
                "SELECT query_to_xml('SELECT email FROM people', true, false, '')"):  # fmt: skip
        assert ask(svc, sql)["data"].get("sqlstate") == "42501", sql
    # and doing what mi says of that finds the columns that are left, without the name of the other
    assert "information_schema.columns lists them" in ask(svc, "SELECT * FROM people")["summary"]
    left = (
        "SELECT column_name FROM information_schema.columns WHERE table_name = 'people' ORDER BY 1"
    )
    assert rows(ask(svc, left)) == [["id"], ["name"]]
    found = querying.check(svc, "app")["data"]
    assert found["writes"] == [] and "public.people.email" not in found["personal"]
    server.sql("CREATE TABLE later (a int)")
    assert ask(svc, "SELECT * FROM later")["data"]["sqlstate"] == "42501"


def test_names_that_need_quotes(server):
    """Each is a text that would end the quotes it stands in."""
    role = f"mi_test_{server.tag}_\"$mi$'\\"
    schema, table_, column = 'od"d $mi$', "t'a\\b", 'c"; DROP'
    names = [dbroles._name(n) for n in (schema, table_, column, role)]
    server.sql("CREATE SCHEMA {0}; CREATE TABLE {0}.{1} (a int, {2} text)".format(*names))
    try:
        server.sql(dbroles.role_sql(role, [schema], [(schema, table_, column)], 5))
        may = "has_column_privilege({}, {}, {}, 'SELECT')"
        place = dbroles._text(f"{names[0]}.{names[1]}")
        got = [server.one("SELECT " + may.format(dbroles._text(role), place, dbroles._text(c)))
               for c in ("a", column)]  # fmt: skip
        assert got == ["t", "f"]
    finally:
        server.sql(
            f"DROP SCHEMA {names[0]} CASCADE; DROP OWNED BY {names[3]}; DROP ROLE {names[3]}"
        )


def test_a_column_everybody_may_read_isnt_called_hidden(server):
    role = f"mi_test_{server.tag}_open"
    server.roles.append(role)
    server.sql("CREATE TABLE open_to_all (a int, b text); GRANT SELECT ON open_to_all TO PUBLIC")
    for hidden, says in ((("public", "open_to_all", "b"), "everybody may"),
                         (("public", "open_to_all", "nope"), "there is no column")):  # fmt: skip
        with pytest.raises(ServerError) as said:
            server.sql(dbroles.role_sql(role, ["public"], [hidden], 5))
        assert says in said.value.fields["M"]
    server.sql("CREATE VIEW open_view AS SELECT * FROM people; GRANT SELECT ON open_view TO PUBLIC")
    try:  # a view reads as its owner
        with pytest.raises(ServerError) as said:
            server.sql(dbroles.role_sql(role, ["public"], [("public", "people", "email")], 5))
        assert "everybody may" in said.value.fields["M"] and "open_view" in said.value.fields["M"]
    finally:
        server.sql("DROP VIEW open_view")
    with pytest.raises(ServerError) as said:
        server.sql(dbroles.role_sql(server.admin.user, ["public"], [], 5))
    assert "already" in said.value.fields["M"]


# ------------------------------------------------------ what the docs say it can't hold back


@alone
def test_what_a_read_only_transaction_lets_a_plain_role_do(server, plain):
    """docs/query-a-database.md names these. If a server comes to refuse one, that can go."""
    other = server.connect(user=plain.split("//")[1].split(":")[0], password="made-up-1")
    try:
        ended = "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = current_user AND pid <> pg_backend_pid()"  # fmt: skip
        assert [True] in rows(ask(plain, ended))
    finally:
        other.close()
    assert (
        ask(plain, "SELECT pg_logical_emit_message(false, 'mi', 'x') IS NOT NULL")["status"] == "ok"
    )
