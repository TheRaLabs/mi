"""What a Postgres role may do, for `query_db` and `mi databases` (docs/sdlc/next-asks/spec.md Q4
and Q9). A read-only transaction keeps a role from changing the database. It doesn't keep one from
what a query can do elsewhere, so mi looks at the role before it sends an agent's SQL.
"""

from __future__ import annotations

import json
from typing import Any

from mi_bot.config import DatabaseSpec
from mi_bot.postgres import Connection, PgError, ServerError

# Roles that reach outside a transaction, or into another one, and what they let a query do
ROLES = {
    "pg_execute_server_program": "it may run programs on the server",
    "pg_write_server_files": "it may write the server's files",
    "pg_read_server_files": "it may read the server's files",
    "pg_signal_backend": "it may end the queries of others",
    "rds_replication": "it may make and drop replication slots",  # RDS has no REPLICATION attribute
}
# Extensions whose functions open a connection, call a site or write a file
REACHING = ("dblink", "http", "adminpack", "aws_s3", "aws_lambda", "pg_background", "plsh")
FILES = ("lo_import", "lo_export", "pg_read_file", "pg_read_binary_file", "pg_ls_dir")
# And what a function that runs as its owner (SECURITY DEFINER) would say to do it for a role that
# can't. One that is written to hide it isn't seen: the docs say so. It is looked for in the whole
# definition, since a body that Postgres has parsed (BEGIN ATOMIC) isn't kept with the others
_DOES = (  # word ends as [[:<:]] and [[:>:]]: a backslash isn't one to every server's settings
    "dblink|[[:<:]]program[[:>:]]|[[:<:]]http_|[[:<:]]http[[:>:]]|lo_export|lo_import"
    "|pg_read_file|pg_read_binary_file|aws_s3|aws_lambda"
)

# mi's own query, and the one after which the transaction can't be turned to read-write. It says
# what the role may do, and keeps any limit of the role's that is lower than mi's. Every name in it
# is Postgres's own: the search path is only that while it runs.
_BEGIN = """\
BEGIN READ ONLY; SET LOCAL search_path TO pg_catalog; SET LOCAL bytea_output TO hex;
SET LOCAL datestyle TO ISO; SET LOCAL extra_float_digits TO 1;
WITH me AS (  -- every role it can become, with set_config('role', ...)
  SELECT oid, rolname, rolsuper, rolreplication FROM pg_roles
  WHERE pg_has_role(session_user, oid, 'MEMBER') OR pg_has_role(current_user, oid, 'MEMBER'))
SELECT json_build_object(
  'read_only', current_setting('transaction_read_only'),
  'limits', (SELECT count(set_config(s.name, least(nullif(s.setting::bigint, 0), v.most)::text, true))
    FROM pg_settings s JOIN (VALUES ('statement_timeout', {ms}), ('lock_timeout', {ms} / 2),
      ('idle_in_transaction_session_timeout', {ms} + 30000)) v(name, most) ON s.name = v.name),
  'superuser', (SELECT coalesce(bool_or(rolsuper), true) FROM me),
  'replication', (SELECT coalesce(bool_or(rolreplication), true) FROM me),
  'roles', (SELECT coalesce(json_agg(rolname::text), '[]') FROM me WHERE rolname IN ({roles})),
  'functions', (SELECT coalesce(json_agg(DISTINCT coalesce(e.extname, p.proname)::text), '[]')
    FROM pg_proc p JOIN pg_language l ON l.oid = p.prolang
      LEFT JOIN pg_depend d ON d.classid = 'pg_proc'::regclass AND d.objid = p.oid
        AND d.refclassid = 'pg_extension'::regclass AND d.deptype = 'e'
      LEFT JOIN pg_extension e ON e.oid = d.refobjid
    WHERE (e.extname IN ({reaching})
        OR p.pronamespace = 'pg_catalog'::regnamespace AND p.proname IN ({files})
        OR NOT l.lanpltrusted AND l.lanname NOT IN ('c', 'internal')
        OR CASE WHEN p.prosecdef THEN pg_get_functiondef(p.oid) ~* '{does}' END)
      AND p.prorettype NOT IN ('trigger'::regtype, 'event_trigger'::regtype)
      AND EXISTS (SELECT 1 FROM me WHERE has_function_privilege(me.oid, p.oid, 'EXECUTE')
        AND has_schema_privilege(me.oid, p.pronamespace, 'USAGE'))));
SET LOCAL search_path TO DEFAULT"""


def look(conn: Connection, spec: DatabaseSpec) -> dict[str, Any]:
    """Begin the read-only transaction, set its limits, and see what the role may do."""

    def among(names) -> str:
        return ", ".join(f"'{name}'" for name in names)

    sql = _BEGIN.format(ms=spec.timeout_seconds * 1000, roles=among(ROLES), files=among(FILES),
                        reaching=among(REACHING), does=_DOES)  # fmt: skip
    try:
        ((found,),) = conn.own(sql)
        seen = json.loads(found)
        begun = conn.status == b"T" and (seen["read_only"], seen["limits"]) == ("on", 3)
        known = all(isinstance(seen[k], bool) for k in ("superuser", "replication")) and all(
            isinstance(seen[k], list) for k in ("roles", "functions")
        )
    except ServerError as exc:
        raise PgError("not_checked", f"mi couldn't look at the role on this server (SQLSTATE "
                      f"{exc.state or 'unknown'}), so it asked it nothing else") from None  # fmt: skip
    except (ValueError, TypeError, KeyError):
        begun = False
    if not begun:
        raise PgError("not_read_only", "the server began no read-only transaction with mi's limits, "
                      "so mi asked it nothing else")  # fmt: skip
    if not known:
        raise PgError("not_checked", "the server's answer about the role isn't one mi can read, so it asked "
                      "it nothing else")  # fmt: skip
    return seen


def powers(seen: dict[str, Any]) -> list[str]:
    """What the role could do in spite of a read-only transaction, in words (Q4)."""
    if seen["superuser"]:
        return ["it is a superuser, or can become one"]
    found = [does for role, does in ROLES.items() if role in seen["roles"]]
    if seen["replication"]:
        found.append(ROLES["rds_replication"])
    if seen["functions"]:
        names = sorted(map(str, seen["functions"]))
        more = f" and {len(names) - 5} more" if len(names) > 5 else ""
        found.append(f"it may run {', '.join(names[:5])}{more}, which can reach other servers, programs "
                     "or files")  # fmt: skip
    return list(dict.fromkeys(found))


# --------------------------------------------------------------- `mi databases check`

# Parts of a column's name that suggest a secret, or something about a person
_PERSONAL = (
    "passw|secret|token|api_?key|private|credential|session|cookie|salt|hash|otp|e_?mail|phone|mobile"
    "|address|street|zip|postal|birth|dob|gender|ssn|social_sec|passport|licen[cs]e|tax_?id|iban|card"
    "|cvv|account_?n|salary|first_?name|last_?name|full_?name|surname|latitude|longitude"
)
SHOWN = 50  # of each list

_CHECK = """\
SET LOCAL search_path TO pg_catalog;
WITH t AS (
  SELECT c.oid, n.nspname, c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') AND n.nspname !~ '^pg_|^information_schema$'
    AND has_schema_privilege(n.oid, 'USAGE'))
SELECT json_build_object(
  'role', current_user,
  'database', current_database(),
  'version', current_setting('server_version'),
  'reads', (SELECT count(*) FROM t WHERE has_any_column_privilege(oid, 'SELECT')),
  'writes', (SELECT coalesce(json_agg(x), '[]') FROM (SELECT nspname || '.' || relname AS x FROM t
    WHERE has_table_privilege(oid, 'INSERT, UPDATE, DELETE, TRUNCATE') ORDER BY 1 LIMIT {most}) w),
  'personal', (SELECT coalesce(json_agg(x), '[]') FROM (
    SELECT nspname || '.' || relname || '.' || attname AS x FROM t JOIN pg_attribute a ON attrelid = oid
    WHERE attnum > 0 AND NOT attisdropped AND attname ~* '{personal}'
      AND has_column_privilege(oid, attnum, 'SELECT') ORDER BY 1 LIMIT {most}) p),
  'as_owner', (SELECT coalesce(json_agg(x), '[]') FROM (SELECT DISTINCT n.nspname || '.' || p.proname AS x
    FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE p.prosecdef AND p.prorettype NOT IN ('trigger'::regtype, 'event_trigger'::regtype)
      AND n.nspname !~ '^pg_|^information_schema$' AND has_schema_privilege(n.oid, 'USAGE')
      AND has_function_privilege(p.oid, 'EXECUTE') ORDER BY 1 LIMIT {most}) f),
  'others', (SELECT count(*) FROM pg_stat_activity
    WHERE usename = current_user AND pid <> pg_backend_pid()),
  'emits', current_setting('wal_level') = 'logical' AND EXISTS (SELECT 1 FROM pg_proc
    WHERE proname = 'pg_logical_emit_message' AND has_function_privilege(oid, 'EXECUTE')),
  'every_row', (SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user))"""


def report(conn: Connection, spec: DatabaseSpec) -> dict[str, Any]:
    """What the role may do, for the user: `powers`, and what else is worth knowing."""
    found = powers(look(conn, spec))
    try:
        ((text,),) = conn.own(_CHECK.format(personal=_PERSONAL, most=SHOWN + 1))
        return {"refused_for": found, **json.loads(text)}
    except (ValueError, TypeError):
        raise PgError("not_checked", "the server's answer about the role isn't one mi can read") from None  # fmt: skip


# ---------------------------------------------------------------- `mi databases role`


def _name(text: str) -> str:
    return '"' + text.replace('"', '""') + '"'


def _text(text: str) -> str:
    quoted = "'" + text.replace("'", "''") + "'"
    return "E" + quoted.replace("\\", "\\\\") if "\\" in text else quoted


_ROLE = """\
DECLARE
  reader CONSTANT text := {role};
  schemas CONSTANT text[] := ARRAY[{schemas}]::text[];
  hidden CONSTANT text[] := ARRAY[{hidden}]::text[];  -- schema, table, column, and the next one
  hides text[] := '{{}}';  -- each hidden column, as its table's number and its name
  tables oid[] := '{{}}';  -- the tables that have one
  views oid[];
  t record;
  names text;
  found oid;
BEGIN
  SELECT oid INTO found FROM pg_roles WHERE rolname = reader;
  IF found IS NULL THEN
    EXECUTE format('CREATE ROLE %I LOGIN CONNECTION LIMIT 5', reader);
    EXECUTE format('COMMENT ON ROLE %I IS %L', reader, 'made for mi: only reads');
  ELSIF shobj_description(found, 'pg_authid') IS DISTINCT FROM 'made for mi: only reads' THEN
    RAISE EXCEPTION 'there is a role % already, and it was not made for this. Give --role', reader;
  END IF;
  EXECUTE format('ALTER ROLE %I SET default_transaction_read_only = on', reader);
  EXECUTE format('ALTER ROLE %I SET statement_timeout = %L', reader, '{seconds}s');
  EXECUTE format('ALTER ROLE %I SET idle_in_transaction_session_timeout = %L', reader, '60s');
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), reader);

  -- a partition, or a table that inherits, has the column too, and can be read by itself
  FOR i IN 0 .. coalesce(array_length(hidden, 1), 0) / 3 - 1 LOOP
    SELECT c.oid INTO found FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
      JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
      WHERE n.nspname = hidden[i * 3 + 1] AND c.relname = hidden[i * 3 + 2]
        AND a.attname = hidden[i * 3 + 3];
    IF found IS NULL THEN
      RAISE EXCEPTION 'there is no column %.%.%', hidden[i * 3 + 1], hidden[i * 3 + 2], hidden[i * 3 + 3];
    END IF;
    FOR t IN WITH RECURSIVE kin(id) AS (SELECT found UNION
        SELECT CASE WHEN h.inhparent = kin.id THEN h.inhrelid ELSE h.inhparent END
        FROM kin JOIN pg_inherits h ON kin.id IN (h.inhparent, h.inhrelid)) SELECT id FROM kin LOOP
      hides := hides || (t.id || ' ' || hidden[i * 3 + 3]);
      tables := tables || t.id;
    END LOOP;
  END LOOP;
  -- a view reads as its owner, so one on such a table could show the column
  WITH RECURSIVE over(id) AS (SELECT unnest(tables) UNION
      SELECT r.ev_class FROM over JOIN pg_depend d ON d.refobjid = over.id
        AND d.refclassid = 'pg_class'::regclass AND d.classid = 'pg_rewrite'::regclass
      JOIN pg_rewrite r ON r.oid = d.objid)
    SELECT coalesce(array_agg(id), '{{}}') INTO views FROM over WHERE id <> ALL (tables);

  FOR t IN SELECT nspname FROM pg_namespace WHERE nspname = ANY (schemas) LOOP
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', t.nspname, reader);
  END LOOP;
  FOR t IN SELECT c.oid, n.nspname, c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = ANY (schemas) AND c.relkind IN ('r', 'p', 'v', 'm', 'f') ORDER BY 2, 3 LOOP
    EXECUTE format('REVOKE ALL ON %I.%I FROM %I', t.nspname, t.relname, reader);
    IF t.oid = ANY (views) THEN
      RAISE NOTICE 'left out the view %.%: it reads a table with a hidden column', t.nspname, t.relname;
    ELSIF t.oid = ANY (tables) THEN
      SELECT string_agg(quote_ident(attname), ', ' ORDER BY attnum) INTO names FROM pg_attribute
        WHERE attrelid = t.oid AND attnum > 0 AND NOT attisdropped
          AND (t.oid || ' ' || attname) <> ALL (hides);
      IF names IS NOT NULL THEN
        EXECUTE format('GRANT SELECT (%s) ON %I.%I TO %I', names, t.nspname, t.relname, reader);
      END IF;
    ELSE
      EXECUTE format('GRANT SELECT ON %I.%I TO %I', t.nspname, t.relname, reader);
    END IF;
  END LOOP;

  -- what everybody may read (PUBLIC), this role may too
  FOR t IN SELECT c.oid::regclass AS place, a.attname FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid
      WHERE a.attnum > 0 AND NOT a.attisdropped AND (c.oid || ' ' || a.attname) = ANY (hides)
        AND has_column_privilege(reader, c.oid, a.attnum, 'SELECT') LOOP
    RAISE EXCEPTION '% can still read % of %: everybody may (PUBLIC). Take that away first',
      reader, t.attname, t.place;
  END LOOP;
  FOR t IN SELECT id::regclass AS place FROM unnest(views) id
      WHERE has_any_column_privilege(reader, id, 'SELECT') LOOP
    RAISE EXCEPTION '% can still read the view %, which reads a table with a hidden column: everybody may (PUBLIC). Take that away first',
      reader, t.place;
  END LOOP;
  -- a function that runs as its owner reads what its owner may. Only its author knows what it returns
  IF hides <> '{{}}' THEN
    SELECT string_agg(name, ', ') INTO names FROM (SELECT DISTINCT n.nspname || '.' || p.proname AS name
      FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
      WHERE p.prosecdef AND p.prorettype NOT IN ('trigger'::regtype, 'event_trigger'::regtype)
        AND n.nspname !~ '^pg_|^information_schema$' AND has_schema_privilege(reader, n.oid, 'USAGE')
        AND has_function_privilege(reader, p.oid, 'EXECUTE') ORDER BY 1) f;
    IF names IS NOT NULL THEN
      RAISE WARNING '% may call functions that read as their owner, and could return a hidden column: %. If one does: REVOKE EXECUTE ON FUNCTION it FROM PUBLIC, and grant it to those who need it',
        reader, names;
    END IF;
  END IF;
END"""


def role_sql(
    role: str, schemas: list[str], hidden: list[tuple[str, str, str]], seconds: int
) -> str:
    """The SQL for a role that may only read, and not the `hidden` columns: (schema, table, column).
    Nothing here is run by mi. Printable names only: the caller checks that."""
    body = _ROLE.format(
        role=_text(role), schemas=", ".join(map(_text, schemas)), seconds=seconds,
        hidden=", ".join(_text(part) for column in hidden for part in column),
    )  # fmt: skip
    tag = "$mi$"
    while tag in body:  # in a name: it would end the text there
        tag = f"$mi_{len(tag)}$"
    return f"""\
-- A role for mi that can only read. Read this, then run it in psql, as the owner of the tables or
-- as an admin. Run it again when there are new tables: a new one stays closed until then.
BEGIN;
DO {tag}
{body} {tag};
COMMIT;

-- The role has no password yet, so nobody can sign in with it. In psql, this asks you for one and
-- sends the server only a hash:
--   \\password {_name(role)}
-- Elsewhere, with a long random password in place of the dots:
--   ALTER ROLE {_name(role)} PASSWORD '...';
"""
