"""`query_db`: one read of a Postgres database, for an agent that never sees its password
(docs/sdlc/next-asks/spec.md Q). No model runs. `call_api`'s sibling (calling.py).

Nothing the SQL says can change the database, and mi doesn't read the SQL to know that:

- The server runs one statement, since the protocol takes a text with two for a mistake.
- It runs in a read-only transaction. mi has already read something in it, and after that Postgres
  lets nobody turn it to read-write. The connection has no other transaction, and ends with it.
- mi rolls back whatever is left. Postgres lets a few writes through in a read-only transaction
  (`EXPLAIN ANALYZE CREATE TABLE ... AS`), and this undoes them.

What a transaction doesn't hold back is what leaves it: a program, a file, a second connection.
`COPY` is refused by its name, and a role that has another way is refused as a whole (dbroles.py).
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import math
import re
import secrets as pysecrets
import shlex
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from decimal import Decimal
from types import SimpleNamespace
from typing import Any

from mi_bot import confirm, dbroles, faults, net, postgres
from mi_bot.calling import check_unchanged
from mi_bot.config import Config, DatabaseSpec, SecretSpec
from mi_bot.policy import (
    MAX_ADDRESSES,
    REDACTED_MARKER,
    PolicyError,
    look_up,
    system_resolver,
)
from mi_bot.postgres import Column, Connection, PgError, ServerError, Target, Way
from mi_bot.scrub import REDACTED, Scrubber, ScrubResult, entropy_bits
from mi_bot.secrets.base import ConfirmationDenied, GivenUp, SecretError
from mi_bot.secrets.broker import SecretBroker
from mi_bot.tools import web
from mi_bot.tools.base import Cancelled, ToolError

TOOL = "query_db"
ARGS = {"database", "sql", "params", "reason"}
MAX_SQL, MAX_PARAMS = 20_000, 50
GRACE = 2  # seconds the server has beyond its own limit, before mi hangs up
MESSAGE = 1000  # characters of a server's error
WEAK = 60  # bits, at most, of a password an agent could guess: twelve random letters and digits have more

# What can only read, by its first word. Not what keeps a write out: that is the transaction. A
# read-only one still allows COPY ... TO PROGRAM, and has no use for the rest
READS = ("SELECT", "WITH", "TABLE", "VALUES", "EXPLAIN", "SHOW")

# A pooler gives the server's connection to someone else next, and a session's locks outlive the
# rollback. In one message, so that it is still the same connection
_END = "ROLLBACK; SELECT pg_catalog.pg_advisory_unlock_all()"

_TYPES = {
    16: "boolean", 17: "bytea", 20: "bigint", 21: "smallint", 23: "integer", 25: "text", 114: "json",
    700: "real", 701: "double precision", 1042: "character", 1043: "character varying", 1082: "date",
    1114: "timestamp without time zone", 1184: "timestamp with time zone", 1700: "numeric",
    2950: "uuid", 3802: "jsonb",
}  # fmt: skip
EXACT = 2**53  # past it, a JSON number isn't the same number to every program that reads it


class DatabaseError(SecretError):
    """The user has to do something about it: the URL, the role, the server's certificate."""

    needs_user = True

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass
class _Asked:
    """One query, checked."""

    spec: DatabaseSpec
    sql: str
    values: list[str | None] = field(default_factory=list)
    reason: str = ""


def call(service, args: Any, cancel: threading.Event | None = None) -> dict[str, Any]:
    from mi_bot.service import contract

    config, scrub = service.config, Scrubber(service.config.security.scrub_high_entropy)
    result = ScrubResult()  # counts what is taken out
    status, summary, data = _call(service, config, scrub, result, args, cancel or threading.Event())
    clean = scrub.scrub({"summary": summary, "data": data}, result)
    # mi's own word and number, whatever a value happens to be
    clean["data"] |= {k: data[k] for k in ("error", "row_count") if k in data}
    if "rows" in data or "sqlstate" in data:
        clean["data"]["mi"] = {"redactions": result.count}
    return contract(status, clean["summary"], clean["data"])


def _call(
    service, config: Config, scrub: Scrubber, result: ScrubResult, args: Any, cancel: threading.Event
) -> tuple[str, str, dict[str, Any]]:  # fmt: skip
    try:
        asked = _checked(config, args)
        service.uses.may([asked.spec.name])  # nobody is asked about what is locked
        _ask(service, config, asked, cancel)
        data = signed_in(service, config, asked, scrub, cancel,
                         lambda conn: _read(conn, asked, config, scrub, result))  # fmt: skip
        return "ok", _said(asked.spec, data), data
    except (PolicyError, ToolError) as exc:
        return "error", str(exc), {"error": exc.code}
    except (Cancelled, GivenUp):
        return "error", "the call was cancelled. A query changes nothing", {"error": "cancelled"}
    except SecretError as exc:
        return "needs_user" if exc.needs_user else "error", str(exc), {"error": exc.code}
    except ServerError as exc:
        return _failed(asked, exc, scrub, result)
    except PgError as exc:
        return "error", str(exc), {"error": exc.code}
    except TimeoutError:
        said = "the database's server didn't answer in time, so mi hung up"
        return "error", said, {"error": "timed_out"}
    except OSError as exc:
        said = f"the connection to the database's server failed ({faults.why(exc)})"
        return "error", said, {"error": "network"}
    except Exception as exc:  # noqa: BLE001 - a bug must not leak a message or kill the server
        return "error", f"internal error ({type(exc).__name__})", {"error": "internal"}


def check(service, name: str) -> dict[str, Any]:
    """`mi databases check`: what the role may do (Q9). For the user, so the answer names it."""
    from mi_bot.service import contract

    config, scrub = service.config, Scrubber("off")
    asked = _Asked(config.databases[name], "(mi databases check)")

    def work(conn: Connection) -> tuple[str, dict[str, Any]]:
        weak = entropy_bits(conn.target.password) < WEAK
        return "checked", dbroles.report(conn, asked.spec) | {"weak": weak}

    try:
        found = signed_in(service, config, asked, scrub, threading.Event(), work)
    except ServerError as exc:
        why = scrub.scrub(exc.fields.get("M", "")[:MESSAGE])
        return contract("error", f"{name} refused mi's own question: {why} (SQLSTATE {exc.state})")
    except (PgError, SecretError, ToolError) as exc:
        return contract("needs_user", scrub.scrub(str(exc)), {"error": exc.code})
    except OSError as exc:
        return contract("error", f"no answer from the server of {name} ({faults.why(exc)})")
    return contract("ok", "", scrub.scrub(found))


# ----------------------------------------------------------------------- what is asked


def _checked(config: Config, args: Any) -> _Asked:
    """The query, or why not. What the SQL may do is the server's to say."""

    def bad(why: str, code: str = "bad_args") -> ToolError:
        return ToolError(code, why)

    if not isinstance(args, dict):
        raise bad("arguments must be an object")
    if unknown := set(args) - ARGS:
        raise bad(f"unknown argument(s): {', '.join(sorted(map(repr, unknown)))}")
    name, sql, reason = args.get("database"), args.get("sql"), args.get("reason")
    if not isinstance(name, str) or not name:
        raise bad("`database` is the name of a configured database, as list_secrets shows it")
    if not isinstance(sql, str) or not sql.strip() or not _sendable(sql):
        raise bad("`sql` is one SQL statement, as text")
    if len(sql) > MAX_SQL:
        raise bad(f"`sql` is over {MAX_SQL:,} characters", "sql_too_long")
    if reason is not None and (not isinstance(reason, str) or len(reason) > confirm.MAX_WORDS):
        raise bad(f"`reason` is text of at most {confirm.MAX_WORDS} characters")
    values = _values(args.get("params"))
    if values is None:
        raise bad(f"`params` is a list of up to {MAX_PARAMS} texts, numbers, booleans or nulls, "
                  f"{MAX_SQL:,} characters in all: the values of $1, $2 and on in `sql`")  # fmt: skip
    texts = [sql, *filter(None, values)]
    if any(map(web.placeholders, texts)):
        raise bad("query_db puts no secret in SQL", "secret_in_sql")
    if any(
        REDACTED_MARKER in text for text in texts
    ):  # it would match nothing, and read as "no row"
        raise bad("[REDACTED] marks a value mi took out of an answer. It isn't the value: compare the "
                  "columns themselves in SQL instead", "redacted_marker")  # fmt: skip
    if (word := first_word(sql)) not in READS:
        raise bad(f"query_db only reads: a statement begins with {', '.join(READS[:-1])} or "
                  f"{READS[-1]}{f', and this one with {word[:20]}' if word else ''}", "not_a_read")  # fmt: skip
    if name not in config.databases:
        raise ToolError("unknown_database", f"no database named {name[:60]!r} is configured; "
                        "list_secrets shows them")  # fmt: skip
    return _Asked(config.databases[name], sql, values, (reason or "").strip())


def _values(given: Any) -> list[str | None] | None:
    """Each parameter as the text Postgres reads; None for a list that isn't one of values."""
    given = [] if given is None else given
    if not isinstance(given, list) or len(given) > MAX_PARAMS:
        return None
    values: list[str | None] = []
    for value in given:
        if isinstance(value, bool):
            value = "true" if value else "false"
        elif isinstance(value, int | float):
            value = repr(value)
        elif value is not None and not (isinstance(value, str) and _sendable(value)):
            return None
        values.append(value)
    return values if sum(len(v) for v in values if v) <= MAX_SQL else None


def _sendable(text: str) -> bool:
    try:
        text.encode()  # half of a surrogate pair, which JSON can hold
    except UnicodeEncodeError:
        return False
    return "\0" not in text  # the end of the text, to the server


def first_word(sql: str) -> str:
    """The word a statement begins with, in capitals, past what Postgres's own reader passes over:
    spaces, comments (`/* */` ones nest, `--` ones end at a carriage return too) and opening
    brackets. "" when it is none."""
    at, end = 0, len(sql)
    while at < end:
        if sql[at] in " \t\n\r\f\v(":
            at += 1
        elif sql.startswith("--", at):
            while at < end and sql[at] not in "\r\n":
                at += 1
        elif sql.startswith("/*", at):
            depth, at = 1, at + 2
            while at < end and depth:
                step = {"/*": 1, "*/": -1}.get(sql[at : at + 2], 0)
                depth, at = depth + step, at + (2 if step else 1)
        else:
            break
    word = re.compile(r"[A-Za-z]+(?![\w$])").match(sql, at)
    return word[0].upper() if word else ""


def _ask(service, config: Config, asked: _Asked, cancel: threading.Event) -> None:
    """The user's dialog, where the config wants one, before the password is even fetched."""
    if not (asked.spec.confirm or config.security.confirm_all):
        return
    reason = asked.reason if service.caller == "agent" else ""
    title, text, brief = confirm.query_text(asked.spec.name, asked.sql, asked.values, reason)
    answer = service.confirm(title, "change", text, brief) if service.confirm else None
    if service.log:
        status = {True: "ok", None: "needs_user"}.get(answer, "denied")
        service.log.event("confirm", tool=TOOL, status=status)
    if answer is not True:
        raise ConfirmationDenied(
            f"the user did not approve this query of {asked.spec.name}" if answer is False
            else f"{asked.spec.name} asks before each query (confirm), and no dialog can be shown here"
        )  # fmt: skip
    if cancel.is_set():
        raise Cancelled()


# ------------------------------------------------------------------------- the session


def signed_in(
    service, config: Config, asked: _Asked, scrub: Scrubber, cancel: threading.Event,
    work: Callable[[Connection], tuple[str, Any]],
) -> Any:  # fmt: skip
    """What `work` makes of a connection that has signed in. The query's entry in the record of
    uses is written before anything is sent, and ended however this ends: `work` gives its ending
    first and then its result."""
    spec = asked.spec
    key = SecretSpec(spec.name, spec.ref, inject=(), model_visible=False)
    broker = SecretBroker(config, service.stores, {spec.name}, scrub, None, service.log,
                          pysecrets.token_hex(8), specs={spec.name: key}, record=service.uses)  # fmt: skip
    try:
        # approved: `_ask` has asked, where the config wants it, and showed more than the broker can
        target = postgres.parse_url(broker.get(spec.name, TOOL, spec.name, approved=True))
    except PgError as exc:  # the URL itself is of no use
        raise DatabaseError(exc.code, f"mi can't use the URL kept for {spec.name}: {exc}") from None
    finally:
        broker.wipe()
    # the server may know it without the rest, and the scrubber finds it percent-encoded too
    scrub.add(spec.name, target.password)
    with service.in_flight():
        if cancel.is_set():
            raise Cancelled()
        check_unchanged(service, config, [spec.name], "read")
        use = service.uses.start(
            TOOL, [spec.name], scrub, command=_without_values(scrub, asked.sql), program=spec.name,
            values=[len(v or "") for v in asked.values],
        )  # fmt: skip
        conn, ended = None, "no_answer"
        try:
            conn = _connect(service, config, spec, target, cancel)
            service.uses.may([spec.name])  # signing in took a while
            ended, done = work(conn)
            return done
        except BaseException as exc:
            ended = _ending(exc)
            if conn is not None and not conn.ready:  # the server may be at it still
                conn.stop()
            raise
        finally:
            use.end(ended)
            if conn is not None:
                _end(conn)


def _ending(exc: BaseException) -> str:
    """How the record says it ended. "not_sent": the server never had the password. "locked": it
    was never asked anything."""
    if isinstance(exc, ServerError):
        return f"error {exc.state}".strip()
    if isinstance(exc, Cancelled | TimeoutError):
        return "cancelled" if isinstance(exc, Cancelled) else "timed_out"
    code = exc.code if isinstance(exc, PgError | SecretError) else "no_answer"
    unsent = ("cert_changed", "cert_untrusted", "dns_failed", "no_tls")
    return "not_sent" if code in unsent or isinstance(exc, ConnectionRefusedError) else code


def _connect(
    service, config: Config, spec: DatabaseSpec, target: Target, cancel: threading.Event
) -> Connection:
    person = service.caller == "person"  # an agent is told no host, user or address

    def still_wanted() -> None:
        if cancel.is_set():
            raise Cancelled()

    try:
        resolver = service.runner_kw.get("resolver") or system_resolver
        found = look_up(
            resolver, target.host, target.port, config.limits.http_seconds, still_wanted
        )
        if target.here:  # it may need no TLS, so it has to be this machine
            found = [ip for ip in found if ipaddress.ip_address(ip).is_loopback]
        if not found:
            raise OSError
    except (OSError, UnicodeError):
        where = target.host if person else f"the server of {spec.name}"
        raise DatabaseError("dns_failed", f"{where} can't be found by its name") from None
    # A private address needs no `allow_private_hosts`. That list is for places an agent or a page
    # names, and here nobody but the user names one. Adding the host there would let the local
    # model reach it with http_request too. TLS says whether it is the right server
    addresses = list(dict.fromkeys(found))[:MAX_ADDRESSES]
    way = Way(target, addresses, config.tools.certs.get(target.server),
              service.runner_kw.get("ssl_context"))  # fmt: skip
    try:
        conn = Connection(way, time.monotonic() + config.limits.http_seconds, cancel,
                          lambda: service.uses.may([spec.name]))  # fmt: skip
    except net.CertUntrusted as exc:
        raise _not_taken(exc, spec, target, person) from None
    except ServerError as exc:
        raise _not_signed_in(exc, spec, person) from None
    except PgError as exc:
        raise DatabaseError(exc.code, str(exc)) from None
    conn.until = time.monotonic() + spec.timeout_seconds + GRACE
    return conn


def _not_taken(
    exc: net.CertUntrusted, spec: DatabaseSpec, target: Target, person: bool
) -> DatabaseError:
    """The server's certificate isn't one mi takes. Nothing but a request for TLS was sent."""
    from mi_bot.launch import mi_shell

    changed = isinstance(exc, net.CertChanged)
    said = (
        "another certificate than the one pinned for it: it was renewed, or something is in between"
        if changed
        else "a certificate mi can't verify. Many hosted databases have one of their own"
    )
    do = (f"{mi_shell()} certs add {shlex.quote(f'postgres://{target.server}')}" if person
          else f"{mi_shell()} databases check {spec.name}")  # fmt: skip
    return DatabaseError(
        "cert_changed" if changed else "cert_untrusted",
        f"the server of {spec.name} showed {said}. The password was not sent. The user can look at "
        f"it with `{do}`, in a terminal",
    )


_SIGN_IN = {
    "28P01": "it doesn't take the password",
    "28000": "it lets no such user in from here, or not without TLS",
    "3D000": "it has no such database",
}


def _not_signed_in(exc: ServerError, spec: DatabaseSpec, person: bool) -> Exception:
    """Its own words name the user, the database and this machine's address, so only a person gets
    them."""
    why = _SIGN_IN.get(exc.state, "")
    said = f"the server of {spec.name} refused to let mi in"
    said += f": {why}" if why else f" (SQLSTATE {exc.state or 'unknown'})"
    if person:
        said += f". It said: {exc.fields.get('M', '')[:MESSAGE]}"
    if exc.state[:2] in ("53", "57"):  # too busy, or starting up
        return PgError("server_busy", f"{said}. Try again shortly")
    return DatabaseError("login_refused", said)


def _end(conn: Connection) -> None:
    """Take back whatever the transaction still holds, and hang up. A connection that is of no use
    any more is only closed, and then the server does the same."""
    conn.until = time.monotonic() + GRACE
    if conn.ready and conn.status in (b"T", b"E"):
        with contextlib.suppress(OSError, PgError, ServerError, Cancelled):
            conn.own(_END)
    conn.close()


# --------------------------------------------------------------------------- the read


def _read(
    conn: Connection, asked: _Asked, config: Config, scrub: Scrubber, result: ScrubResult
) -> tuple[str, dict[str, Any]]:
    from mi_bot.launch import mi_shell

    spec = asked.spec
    found = dbroles.powers(dbroles.look(conn, spec))
    if found and not spec.allow_powerful_role:
        raise DatabaseError(
            "powerful_role",
            f"mi doesn't read {spec.name} as the role in its URL: {'; '.join(found)}. A read-only "
            f"transaction can't hold that back. `{mi_shell()} databases role {spec.name}` prints the "
            "SQL for a role that can only read. The user can also accept this one, with "
            f"allow_powerful_role = true under [databases.{spec.name}]",
        )
    # one more than it may have, to know whether there was more
    answer = conn.read(asked.sql, asked.values, spec.max_rows + 1, config.limits.http_max_bytes)
    if not answer.cut and conn.status != b"T":  # with no error: the text ended the transaction
        raise PgError("transaction_ended", "the statement ended mi's transaction, so its answer isn't "
                      "one mi can vouch for")  # fmt: skip
    more = answer.cut or len(answer.rows) > spec.max_rows
    rows, short = _shown(answer.columns, answer.rows[: spec.max_rows], config, scrub, result)
    names = _type_names(conn, answer.columns)
    return f"{len(rows)} row(s)", {
        "columns": [{"name": c.name, "type": names[c.type]} for c in answer.columns],
        "rows": rows, "row_count": len(rows), "more": more or short,
        **({"truncated": True} if answer.cut or short else {}),
    }  # fmt: skip


def _type_names(conn: Connection, columns: list[Column]) -> dict[int, str]:
    """Each type's name. The server is asked only for one mi doesn't know: an enum, an array."""
    names = {c.type: _TYPES.get(c.type, "") for c in columns}
    unknown = [oid for oid, name in names.items() if not name]
    if unknown and conn.ready:
        asked = ", ".join(f"pg_catalog.format_type({oid}, NULL)" for oid in unknown)
        with contextlib.suppress(ServerError, ValueError):
            (found,) = conn.own(f"SELECT {asked}")
            texts = [text.decode("utf-8", "replace") if text else "" for text in found]
            names |= dict(zip(unknown, texts, strict=True))
    return {oid: name or f"type {oid}" for oid, name in names.items()}


def _said(spec: DatabaseSpec, data: dict[str, Any]) -> str:
    said = f"{data['row_count']} row(s) from {spec.name}"
    if data.get("truncated"):
        return (f"{said}, and there was more than one answer can hold. Ask for fewer columns, for part "
                "of a long one, such as left(body, 500), or for the next rows")  # fmt: skip
    if data["more"]:
        return (f"{said}, and there are more: this database gives {spec.max_rows} at a time. Count or "
                "group in SQL, or ask for the next ones with ORDER BY and OFFSET")  # fmt: skip
    return said


def _failed(
    asked: _Asked, exc: ServerError, scrub: Scrubber, result: ScrubResult
) -> tuple[str, str, dict[str, Any]]:
    """An error of the server's, for an agent that has to fix its SQL. Not its DETAIL, which quotes
    other rows."""
    name, state = asked.spec.name, exc.state
    data: dict[str, Any] = {"error": "query_failed", "sqlstate": state}
    if state == "57014":
        said = f"{name} stopped the query: it ran past the limit of {asked.spec.timeout_seconds} s, or somebody ended it"
        return "error", said, {**data, "error": "timed_out"}
    hides = _Hides()
    for key, letter in (("message", "M"), ("hint", "H")):
        if text := exc.fields.get(letter):
            clean = web.capture_by_shape(hides.context, _WHERE, scrub.scrub(text, result), ())
            data[key] = clean[:MESSAGE]
    result.hits["issued"] += hides.count
    if exc.fields.get("P", "").isdecimal():
        data["position"] = int(exc.fields["P"][:9])
    only = ". query_db only reads" if state in ("25006", "25001") else ""
    # true of any role: Postgres says the same of a table when only one of its columns is shut
    if state == "42501":
        only = (". mi adds: this role may not read all that the query names. Of a table it may still read "
                "some columns: name those in place of *. information_schema.columns lists them")  # fmt: skip
    said = f"{name} refused the query: {data.get('message', 'it gave no reason')}{only}"
    return "error", said, data


# ------------------------------------------------------------------- what comes back


_WHERE = "postgres://database"  # web's code wants the address an answer came from


class _Hides:
    """What web.py's rules for an API's answer need of a task, for rows. What they hide isn't kept
    as a value to look for elsewhere: a table can hold thousands, and each one makes every later
    search slower."""

    def __init__(self, scrub: Scrubber | None = None):
        self.count = 0
        self.public, self.shut = (scrub.public, scrub.shut) if scrub else ((), ())
        self.context = SimpleNamespace(scrub_all=self, scrub_hidden=self, state={"direct": True},
                                       config=SimpleNamespace(secrets={}))  # fmt: skip

    def note(self, kind: str) -> None:
        self.count += 1

    def find(self, text: str) -> set[str]:
        return set()

    def spans(self, text: str) -> list[tuple[int, int]]:
        return []

    def unchecked_label(self, text: str) -> None:
        return None

    def add(self, *args, **kw) -> None:
        pass

    def tick(self) -> None:
        pass


def _shown(
    columns: list[Column], raw: list[list[bytes | None]], config: Config, scrub: Scrubber,
    result: ScrubResult,
) -> tuple[list[list[Any]], bool]:  # fmt: skip
    """The rows for the caller, and whether some of it had to go: whole rows from the end, or,
    when one alone is too long, the ends of its texts. By column, a value under a name like a
    credential's is hidden, as in an API's answer. (An alias gets past that. Keeping a column from
    an agent is the role's to do: `mi databases role --hide`.)"""
    from mi_bot.agent import RESULT_CHARS

    rows, size, short = [], 0, False
    for cells in raw:
        row = [None if c is None else _value(col.type, c) for col, c in zip(columns, cells, strict=True)]  # fmt: skip
        size += len(json.dumps(row, ensure_ascii=False))
        if rows and size > RESULT_CHARS:
            short = True
            break
        rows.append(row)
    # all of them first, cell by cell since two columns can have one name: what is in a column of tokens is
    # no id in another
    cells = [
        (column.name, value) for row in rows for column, value in zip(columns, row, strict=True)
    ]
    scrub.learn([{name: value} for name, value in cells])
    hides = _Hides(scrub)

    def hidden(name: str, value: Any) -> Any:
        value = web.redact_issued(hides.context, _WHERE, {name: value})[name]
        return web.capture_by_shape(hides.context, _WHERE, scrub.scrub(value, result), ())

    for row in rows:
        for n, column in enumerate(columns):
            try:
                row[n] = hidden(column.name, row[n])
            except RecursionError:  # JSON nested deeper than Python follows
                row[n] = hidden(column.name, json.dumps(row[n], ensure_ascii=False))
    result.hits["issued"] += hides.count
    if len(rows) == 1 and size > RESULT_CHARS:  # cut after the scrub: half a value is no match
        rows, short = [[_cut(cell, RESULT_CHARS // len(columns)) for cell in rows[0]]], True
    return rows, short


def _cut(cell: Any, most: int) -> Any:
    text = cell if isinstance(cell, str) else json.dumps(cell, ensure_ascii=False)
    return cell if len(text) <= most else f"{text[:most]}... (cut: {len(text):,} characters)"


def _value(kind: int, raw: bytes) -> Any:
    """A cell as JSON, where that says exactly the same, and as Postgres writes it otherwise."""
    text = raw.decode("utf-8", "replace")
    try:
        if kind == 16:
            return {"t": True, "f": False}[text]
        if kind in (20, 21, 23):
            return _whole(text)
        if kind in (700, 701):
            return float(text) if math.isfinite(float(text)) else text
        if kind in (114, 3802):
            found = json.loads(text, parse_int=_whole, parse_float=_same, parse_constant=_none,
                               object_pairs_hook=_distinct)  # fmt: skip
            json.dumps(found, ensure_ascii=False).encode()  # half a letter can't be written out
            return found
    except (KeyError, ValueError, ArithmeticError, RecursionError):
        return text
    if kind == 17 and text.startswith("\\x"):
        return f"(binary, {(len(text) - 2) // 2:,} bytes)"
    return text


def _whole(text: str) -> int:
    if abs(number := int(text)) > EXACT:
        raise ValueError
    return number


def _same(text: str) -> float:
    if Decimal(repr(number := float(text))) != Decimal(text):
        raise ValueError
    return number


def _none(text: str) -> None:
    raise ValueError  # NaN and Infinity aren't JSON


def _distinct(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len(found := dict(pairs)) < len(pairs):  # `json` keeps a name that is there twice
        raise ValueError
    return found


def _without_values(scrubber: Scrubber, text: str) -> str:
    """The SQL for the record: `Uses.start` takes out what matches, and this also what overlaps."""
    out, at = [], 0
    for start, stop in scrubber.spans(text):
        out += [text[at:start], REDACTED]
        at = stop
    return "".join([*out, text[at:]])
