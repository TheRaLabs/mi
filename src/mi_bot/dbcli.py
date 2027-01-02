"""`mi databases`: the user's side of `query_db` (docs/sdlc/next-asks/spec.md Q9). cli.py has the
rest of the command line, and this module's parser is one of its own."""

from __future__ import annotations

import json
import re
import sys
from urllib.parse import quote

from mi_bot import faults, hidden, keyring, postgres, querying
from mi_bot.asking import in_a_file
from mi_bot.cli import (
    _cut,
    _history,
    _plain,
    _warn_if_empty,
    cant_name,
    err,
    load_config,
    mi_shell,
    shell_line,
)
from mi_bot.confirm import PromptCut
from mi_bot.paths import get_paths
from mi_bot.secrets.base import SecretError
from mi_bot.secrets.stores import DotenvStore, build_stores

EXITS = {"ok": 0, "error": 1, "needs_user": 3}
_PART = r'"(?:[^"]|"")+"|[^."]+'  # of TABLE.COLUMN: a name with a dot in it goes between quotes


def add_parser(sub) -> None:
    s = sub.add_parser("databases", help="Postgres databases an agent may read and never change")
    ds = s.add_subparsers(dest="action", required=True)
    ds.add_parser("list")
    a = ds.add_parser("add", help="add a database, by where its connection URL is kept")
    a.add_argument("name", help="what an agent calls it")
    a.add_argument("--ref", metavar="STORE://...",
                   help="where the URL is kept: any reference a secret can have "
                   "(default, with --store: keychain://mi/NAME)")  # fmt: skip
    a.add_argument("--store", action="store_true",
                   help="ask for the URL here, hidden, and keep it in the keychain first")  # fmt: skip
    a.add_argument("--replace", action="store_true",
                   help="with --store: replace a keychain item that exists")  # fmt: skip
    a.add_argument("--description", help="what is in it, for the agent")
    a.add_argument("--confirm", action="store_true", help="ask before each query, showing its SQL")
    a.add_argument("--max-rows", type=int, metavar="N", help="rows in one answer (default 200)")
    a.add_argument("--timeout", type=int, metavar="SECONDS", help="for one query (default 10)")
    ds.add_parser("remove", help="take a database out of the config").add_argument("name")
    c = ds.add_parser("check", help="sign in, change nothing, and say what the role may do")
    c.add_argument("name")
    q = ds.add_parser(
        "query", help="run one query as an agent would, and print the result contract"
    )
    q.add_argument("name")
    q.add_argument("sql")
    q.add_argument(
        "params", nargs="*", metavar="VALUE", help="the values of $1, $2 and on, as text"
    )
    r = ds.add_parser(
        "role", help="print the SQL for a role that can only read; mi runs none of it"
    )
    r.add_argument("name")
    r.add_argument("--hide", action="append", default=[], metavar="TABLE.COLUMN",
                   help="a column the role may not read (repeatable; SCHEMA.TABLE.COLUMN outside "
                   "public)")  # fmt: skip
    r.add_argument("--schema", action="append", default=[], metavar="NAME",
                   help="a schema it may read, in place of public (repeatable)")  # fmt: skip
    r.add_argument("--role", metavar="NAME", help="what to call the role (default: mi_NAME)")
    s.set_defaults(func=run)


def run(args) -> int:
    cfg = load_config()
    if args.action == "list":
        for name, spec in sorted(cfg.databases.items()):
            asks = ", asks before each query" if spec.confirm or cfg.security.confirm_all else ""
            print(f"{name:20} {spec.ref}  ({spec.max_rows} rows, {spec.timeout_seconds} s{asks})")
        return 0
    if args.action == "add":
        return _add(cfg, args)
    if args.action == "role":  # the database may not be there yet: this is how it begins
        return _role(cfg, args)
    if args.name not in cfg.databases:
        err(f"mi: no database named {args.name!r}")
        return 2
    if args.action == "remove":
        cfg_file, ref = get_paths().config_file, cfg.databases[args.name].ref
        if problem := _cut(cfg_file, "databases", args.name):
            err(f"mi: not removed: {problem}")
            return 1
        print(f"removed {args.name} from {cfg_file}. Its URL is still at {ref}, and the role still "
              "exists on the server")  # fmt: skip
        return 0
    from mi_bot.service import Service

    service = Service(cfg, caller="person")
    try:
        if args.action == "check":
            return _check(service, args.name)
        result = service.query_db({"database": args.name, "sql": args.sql, "params": args.params})
    finally:
        service.close()
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return EXITS[result["status"]]


# ------------------------------------------------------------------------------- add


def _add(cfg, args) -> int:
    if problem := cant_name(cfg, args.name, "databases"):
        err(f"mi: not added: {problem}")
        return 2
    ref = args.ref or (f"keychain://mi/{args.name}" if args.store else "")
    if not ref:
        err("mi: say where the connection URL is kept, with --ref STORE://..., or let mi keep it, with "
            "--store")  # fmt: skip
        return 2
    if args.replace and not args.store:
        err("mi: --replace goes with --store: it replaces the keychain item --store writes")
        return 2
    lines = [f"\n[databases.{args.name}]", f"ref = {keyring.toml(ref)}"]
    lines += [f"{key} = {keyring.toml(value)}" for key, value in (
        ("description", args.description), ("max_rows", args.max_rows),
        ("timeout_seconds", args.timeout), ("confirm", args.confirm or None),
    ) if value is not None]  # fmt: skip
    block, cfg_file = "\n".join(lines) + "\n", get_paths().config_file
    if problem := keyring.not_addable(cfg_file, block):  # before the user types anything
        err(f"mi: not added: {problem}")
        return 2
    if args.store and (code := _keep(cfg, args, ref)):
        return code
    if ref.startswith("dotenv://") and not _readable(
        ref
    ):  # any other store may have to be unlocked
        return 2
    try:
        with keyring.config_lock(cfg_file):
            problem = keyring.not_addable(cfg_file, block)
            if not problem:
                keyring.append(cfg_file, block)
    except keyring.Busy:
        problem = f"{cfg_file} is locked by another mi"
    except OSError as exc:
        problem = faults.unwritten(cfg_file, exc)
    if problem:
        err(f"mi: not added: {problem}" + (f". The URL is at {ref}" if args.store else ""))
        return 1
    print(f"added the database {args.name} to {cfg_file}. Now see what its role may do:\n"
          f"  {mi_shell()} databases check {args.name}")  # fmt: skip
    return 0


def _readable(ref: str) -> bool:
    """Whether the URL in a file is one mi can use, said here as --store says it. One that isn't there
    yet may come later, so that is a warning."""
    try:
        url = DotenvStore().fetch(ref).reveal()
    except SecretError:
        _warn_if_empty(ref)
        return True
    try:
        postgres.parse_url(url)
    except postgres.PgError as exc:
        err(f"mi: not added: what is at {ref} isn't a URL mi can use: {exc}")
        return False
    return True


def _keep(cfg, args, ref: str) -> int:
    """The URL, asked for here and put in the keychain. mi reads it before it is kept, so a password
    that isn't percent-encoded is noticed now and not by an agent. (`security` can't ask for it: it
    drops what comes after 128 characters.)"""
    item = keyring.split_item(ref)
    if item is None:
        err("mi: --store needs --ref keychain://SERVICE/ACCOUNT, or none; nothing stored")
        return 2
    if not sys.stdin.isatty():
        err("mi: --store asks for the URL at a terminal; run it in one. Nothing stored")
        return 2
    store = build_stores(cfg.stores)["keychain"]
    if problem := store.problem():
        command, there = in_a_file(args.name)
        again = [w for w in args.argv if w not in ("--store", "--replace")]
        err(f"mi: {problem}; nothing stored. To keep the URL in a private file instead, run these two (the "
            f"first one asks you for it):\n  {command}\n  {mi_shell()} {shell_line([*again, '--ref', there])}")  # fmt: skip
        return 2
    try:
        url = hidden.ask("The connection URL, postgres://user:password@host:port/database "
                         "(not shown): ").strip()  # fmt: skip
        postgres.parse_url(url)
        with keyring.item_lock(ref):
            keyring.put(store, *item, url, label=f"mi: {args.name}", replace=args.replace)
    except EOFError:
        err("mi: cancelled; nothing stored")
        return 1
    except PromptCut as exc:
        err(f"mi: {exc}. Nothing stored")
        return 2
    except postgres.PgError as exc:
        err(f"mi: that isn't a URL mi can use: {exc}. Nothing stored")
        return 2
    except keyring.ItemExists:
        err(f"mi: {ref} already exists and was left as it is; add --replace to change it")
        return 1
    except keyring.Busy:
        err(f"mi: another mi is storing {ref} now; nothing stored")
        return 1
    except (SecretError, OSError) as exc:
        err(f"mi: the URL may not be stored ({faults.why(exc)})")
        return 1
    history = _history()
    history.add("replaced" if args.replace else "saved", args.name, ref,
                fingerprint=history.fingerprint(url))  # fmt: skip
    print(f"{args.name}: stored the URL at {ref} (not shown)")
    return 0


# ----------------------------------------------------------------------------- check


def _check(service, name: str) -> int:
    result = querying.check(service, name)
    if result["status"] != "ok":
        err(f"mi: {_plain(result['summary'])}")
        return EXITS[result["status"]]
    found, lines = result["data"], []
    refused, spec = found["refused_for"], service.config.databases[name]
    lines.append(f"signed in to {name}: role {found['role']}, database {found['database']}, "
                 f"Postgres {found['version']}")  # fmt: skip
    for why in refused:
        lines.append(f"NOT SAFE     {why}")
    if refused:
        lines.append("             query_db works all the same: allow_powerful_role = true"
                     if spec.allow_powerful_role else
                     "             so query_db refuses it, unless the config has allow_powerful_role = true")  # fmt: skip
    lines.append(f"may read     {found['reads']} table(s) and view(s)"
                 + (", every row of them, whatever row security says" if found["every_row"] else ""))  # fmt: skip
    lines += _some("may change", found["writes"], "not through query_db, which only reads")
    lines += _some("look closer", found["personal"], "columns it may read that look personal or secret")  # fmt: skip
    lines += _some("look closer", found["as_owner"], "functions it may call that read as their owner, and "
                   "so could return a column this role may not read")  # fmt: skip
    if found["weak"]:
        lines.append("weak         the password can be guessed. An agent can have the database repeat "
                     "guesses, and see which one mi takes out")  # fmt: skip
    if found["others"]:
        lines.append(f"shared       {found['others']} other connection(s) use this role now, and a query "
                     "can end them. Give mi a role of its own")  # fmt: skip
    if found["emits"]:
        lines.append("messages     it may write messages for whatever reads this server's logical "
                     "replication (pg_logical_emit_message); a read-only transaction lets it")  # fmt: skip
    if refused or found["writes"] or found["personal"] or found["others"]:
        lines.append(f"The SQL for a role that only reads, and without the columns you name:\n"
                     f"  {mi_shell()} databases role {name} --hide TABLE.COLUMN")  # fmt: skip
    print("\n".join("\n".join(map(_plain, line.split("\n"))) for line in lines))
    return 1 if refused else 0


def _some(heading: str, names: list[str], what: str) -> list[str]:
    from mi_bot.dbroles import SHOWN

    if not names:
        return []
    more = [f"{'':12} and more"] if len(names) > SHOWN else []
    return [f"{heading:12} {what}:", *(f"{'':12} {name}" for name in names[:SHOWN]), *more]


# ------------------------------------------------------------------------------ role


def _role(cfg, args) -> int:
    from mi_bot.dbroles import role_sql

    if args.name not in cfg.databases and (problem := cant_name(cfg, args.name, "databases")):
        err(f"mi: {problem}")  # else the next step, `add`, would refuse it
        return 2
    schemas = args.schema or ["public"]
    hidden = []
    for text in args.hide:
        parts = [_unquoted(part) for part in re.findall(_PART, text)]
        if not re.fullmatch(rf"(?:{_PART})(?:\.(?:{_PART})){{1,2}}", text):
            err(f"mi: --hide takes TABLE.COLUMN or SCHEMA.TABLE.COLUMN, not {text!r}")
            return 2
        hidden.append(tuple(["public", *parts][-3:]))
    role = args.role or f"mi_{args.name}"
    names = [role, *schemas, *(part for column in hidden for part in column)]
    if not all(name.isprintable() and len(name.encode()) < 64 for name in names):
        err("mi: a name in Postgres has at most 63 printable characters")
        return 2
    if odd := [schema for schema, _, _ in hidden if schema not in schemas]:
        err(
            f"mi: the role may read nothing in {odd[0]}, so there is nothing to hide: give --schema too"
        )
        return 2
    spec = cfg.databases.get(args.name)
    print(role_sql(role, schemas, hidden, spec.timeout_seconds if spec else 10), end="")
    url = f"postgres://{quote(role, safe='')}:PASSWORD@HOST:5432/DATABASE"
    err(f"\nmi has run none of this. Once the role has its password, add the database:\n"
        f"  {mi_shell()} databases add {args.name} --store\n"
        f"and type {url} there, with the host and database you use now.")  # fmt: skip
    return 0


def _unquoted(part: str) -> str:
    return part[1:-1].replace('""', '"') if part.startswith('"') else part
