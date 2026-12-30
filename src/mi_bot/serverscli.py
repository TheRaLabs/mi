"""`mi attach` and `mi servers`: other MCP servers, with keys that mi holds
(docs/sdlc/mcp-servers/spec.md). cli.py has the rest of the command line."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import sys
from pathlib import Path

from mi_bot import faults, keyring
from mi_bot.cli import (
    _cut,
    _limited,
    _plain,
    config_problem,
    err,
    load_config,
    mi_command,
    mi_shell,
    stdio_lines,
)
from mi_bot.config import NAME_RE, ConfigError, McpServerSpec
from mi_bot.paths import get_paths
from mi_bot.presets import needs_node
from mi_bot.scrub import Scrubber, is_label, labelled_key

NEED_HOME = ("npx", "uvx", "docker")  # they keep what they download, or their settings, there
_URL_PASSWORD = re.compile(r"://[^/\s:@]*:[^/\s@]+@")


def add_parser(sub) -> None:
    s = sub.add_parser("attach", help="stand in for another MCP server, with its key: what the agent's "
                       "config names in place of that server")  # fmt: skip
    s.add_argument("name", help="as `mi servers list` shows it")
    s.set_defaults(func=attach)
    s = sub.add_parser("servers", help="other MCP servers, with keys that mi holds")
    ss = s.add_subparsers(dest="action", required=True)
    ss.add_parser("list")
    a = ss.add_parser("add", help="add a server, and print the line for your agent",
                      usage="mi servers add NAME [--env VAR=SECRET]... [--set VAR=TEXT]... "
                      "[--allow-tool PATTERN]... [options] -- PROGRAM [ARGS...]\n"
                      "       mi servers add NAME --url URL --secret SECRET "
                      "[--allow-tool PATTERN]... [options]")  # fmt: skip
    a.add_argument("name", help="what to call it, such as github")
    a.add_argument(
        "--url", help="the address of a server over HTTP (Streamable HTTP), in place of a program"
    )
    a.add_argument("--secret", metavar="SECRET", help="with --url: the secret of mi's that it gets, sent as "
                   "that secret's own config says")  # fmt: skip
    a.add_argument("--env", action="append", default=[], metavar="VAR=SECRET",
                   help="give it this secret of mi's in this variable (repeatable)")  # fmt: skip
    a.add_argument("--set", action="append", default=[], metavar="VAR=TEXT",
                   help="a setting that isn't secret (repeatable)")  # fmt: skip
    a.add_argument("--pass-env", action="append", default=[], metavar="VAR",
                   help="hand on this variable of the agent's (repeatable)")  # fmt: skip
    a.add_argument("--allow-tool", action="append", default=[], metavar="PATTERN",
                   help="the agent gets only tools whose whole name matches (repeatable)")  # fmt: skip
    a.add_argument("--deny-tool", action="append", default=[], metavar="PATTERN",
                   help="and none with this in its name (repeatable)")  # fmt: skip
    a.add_argument("--real-home", action="store_true", help="give it your home folder, not an empty one "
                   f"(always for {', '.join(NEED_HOME)})")  # fmt: skip
    a.add_argument("--description")
    a.add_argument("--dry-run", action="store_true", help="print the block, change nothing")
    program = a.add_argument("program", nargs="+", metavar="PROGRAM ARGS",
                             help="after --: how the server is started")  # fmt: skip
    program.required = False  # not with --url. (nargs="*" would match nothing before the options)
    ss.add_parser("check", help="start it, list its tools and which the agent gets, and stop it"
                  ).add_argument("name")  # fmt: skip
    ss.add_parser("remove", help="take a server out of the config").add_argument("name")
    s.set_defaults(func=run)


def attach(args) -> int:
    from mi_bot import attaching, config
    from mi_bot.service import Service

    # with python -u, a stream's own buffer is the raw stream already
    streams = [getattr(s.buffer, "raw", s.buffer) for s in (sys.stdin, sys.stdout, sys.stderr)]
    if os.name == "posix":  # a pipe set not to wait would look like one that ended
        for stream in streams:
            os.set_blocking(stream.fileno(), True)
    problem = ""
    try:
        cfg = config.load()
    except ConfigError as exc:
        err(f"mi: config error: {config_problem(exc)}")
        cfg = config.Config()
        problem = f"mi can't use its config: {exc.said}. `mi doctor` shows all of it"
    service = Service(cfg)
    try:
        return attaching.attach(service, args.name, *streams, problem=problem)
    finally:
        service.close()


def run(args) -> int:
    cfg, cfg_file = load_config(), get_paths().config_file
    if args.action == "add":
        return _add(cfg, args)
    if args.action == "list":
        for name, spec in sorted(cfg.mcp_servers.items()):
            print(_plain(f"{name:20} {_command(spec)}"))
            for detail in _details(spec):
                print(_plain(f"{'':20} {detail}"))
        return 0
    if args.name not in cfg.mcp_servers:
        err(f"mi: no MCP server named {args.name!r}")
        return 2
    if args.action == "check":
        return _check(cfg, args.name)
    if problem := _cut(cfg_file, "mcp_servers", args.name):
        err(f"mi: not removed: {problem}")
        return 1
    print(f"removed {args.name} from {cfg_file}. Take it out of your agent's config too: "
          f"`mi attach {args.name}` no longer works. Its keys are still in mi")  # fmt: skip
    return 0


def _command(spec: McpServerSpec) -> str:
    """How it is started, or where it is. What looks like a key is one the user wrote there."""
    return Scrubber("redact").scrub_text(spec.url or shlex.join([spec.path, *spec.args]))


def _details(spec: McpServerSpec) -> list[str]:
    gets = [spec.secret] if spec.url else [f"{var}={secret}" for var, secret in spec.env.items()]
    lines = [spec.description] if spec.description else []
    lines.append(f"gets: {', '.join(gets) or 'no key'}" + ("; your HOME" if spec.real_home else ""))
    if spec.allow_tools:
        lines.append(f"tools: {', '.join(spec.allow_tools)}")
    if spec.deny_tools:
        lines.append(f"not: {', '.join(spec.deny_tools)}")
    return lines


# ------------------------------------------------------------------------------- add


def _add(cfg, args) -> int:
    if args.url:
        return _add_site(cfg, args)
    if not args.program or args.secret:
        err("mi: give -- PROGRAM ARGS with --env VAR=SECRET, or --url URL with --secret SECRET")
        return 2
    program, given = args.program[0], args.program[1:]
    try:
        env, plain = _pairs(args.env, "--env", "SECRET"), _pairs(args.set, "--set", "TEXT")
    except ValueError as exc:
        err(f"mi: {exc}")
        return 2
    if _typed_key(cfg, args, env, plain, given):
        return 2
    path = shutil.which(program)
    if path is None:
        err(f"mi: {program} isn't installed (or not on PATH)")
        return 2
    path = os.path.abspath(path)
    if needs_node(path):
        err(f"mi: {path} needs node, which isn't beside it: mi starts a server with only its own folder "
            "and the system's on PATH")  # fmt: skip
        return 2
    home = args.real_home or Path(path).stem.lower() in NEED_HOME
    raw = {
        "path": path, "args": given, "description": args.description, "real_home": home,
        "pass_env": args.pass_env, "allow_tools": args.allow_tool, "deny_tools": args.deny_tool,
    }  # fmt: skip
    lines = [f"\n[mcp_servers.{args.name}]"]
    lines += [f"{key} = {keyring.toml(value)}" for key, value in raw.items() if value]
    for key, table in (("env", env), ("set_env", plain)):
        if table:
            pairs = ", ".join(f"{var} = {keyring.toml(value)}" for var, value in table.items())
            lines.append(f"{key} = {{ {pairs} }}")
    return _write(cfg, args, lines, sorted(set(env.values())))


def _add_site(cfg, args) -> int:
    """A server over HTTP (H5)."""
    given = (args.program, args.env, args.set, args.pass_env, args.real_home)
    if any(given) or not args.secret:
        err("mi: --url goes with --secret SECRET. A program, --env, --set, --pass-env and --real-home are for "
            "a server that mi starts")  # fmt: skip
        return 2
    if _URL_PASSWORD.search(args.url) or _looks_like_a_key("", args.url):
        err("mi: the address has something in it that looks like a key, and would be plain text in the "
            "config. Give it without, and the key's name with --secret: `auth` in that key's config says "
            'where it goes, such as auth = "query:api_key". Nothing was added')  # fmt: skip
        return 2
    if _typed_key(cfg, args, {"--secret": args.secret}, {}, []):
        return 2
    if problem := not_there(cfg, args.secret, args.url):
        err(f"mi: not added: {problem}")
        return 2
    raw = {"url": args.url, "secret": args.secret, "description": args.description,
           "allow_tools": args.allow_tool, "deny_tools": args.deny_tool}  # fmt: skip
    lines = [f"\n[mcp_servers.{args.name}]"]
    lines += [f"{key} = {keyring.toml(value)}" for key, value in raw.items() if value]
    return _write(cfg, args, lines, [])


def not_there(cfg, name: str, url: str) -> str:
    """Why this key may not be sent to a server at `url`, and what to write so that it may; or ""."""
    from mi_bot.policy import EgressPolicy, PolicyError

    entry, _, key = name.partition(".")
    spec = cfg.envfiles[entry].key_spec(key) if key else cfg.secrets[name]
    try:
        EgressPolicy(cfg, Scrubber("off"), [name], specs={name: spec}).check_slot(
            name, "auth", "POST", url
        )
    except PolicyError as exc:
        fix = f'. In mi\'s config, add "POST {url.partition("?")[0]}" to its allow_urls' if exc.code in (
            "url_not_allowed", "method_not_allowed") else ""  # fmt: skip
        return f"{str(exc).removesuffix('; public URLs need no auth')}{fix}"
    return ""


def _write(cfg, args, lines: list[str], given: list[str]) -> int:
    """Add the block, and say what to do next. `given`: the keys that a program gets."""
    block, cfg_file = "\n".join(lines) + "\n", get_paths().config_file
    try:
        with keyring.config_lock(cfg_file):
            if problem := keyring.not_addable(cfg_file, block):
                err(f"mi: not added: {problem}" + ("" if args.name not in cfg.mcp_servers else
                    f"\n{args.name} is there already: `mi servers remove {args.name}` first"))  # fmt: skip
                return 2
            if args.dry_run:
                print(block.strip())
                return 0
            keyring.append(cfg_file, block)
    except keyring.Busy:
        err(f"mi: {cfg_file} is locked by another mi; nothing added")
        return 1
    except OSError as exc:
        err(f"mi: {faults.unwritten(cfg_file, exc)}")
        return 1
    print(f"added the MCP server {args.name} to {cfg_file}:\n{block}")
    for secret in given:
        if _limited(cfg, secret):
            print(f"note: {secret} is limited to some methods, and mi can't limit what this server does "
                  "with it\n")  # fmt: skip
    command, rest = mi_command()
    print(f"See that it starts, and which tools your agent gets:\n  {mi_shell()} servers check {args.name}\n\n"
          "Then tell your agent, and take the old entry out of its config if there is one, with the key "
          "in it:\n")  # fmt: skip
    print("\n".join(stdio_lines(args.name, command, [*rest[:-1], "attach", args.name])))
    return 0


def _pairs(given: list[str], flag: str, what: str) -> dict[str, str]:
    """VAR=TEXT, each. The message has nothing of the text, which may be a key."""
    found: dict[str, str] = {}
    for pair in given:
        var, mark, text = pair.partition("=")
        if not mark or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", var):
            raise ValueError(f"{flag} takes VAR={what}")
        if var in found:
            raise ValueError(f"{flag} has {var} twice")
        found[var] = text
    return found


def _typed_key(cfg, args, env: dict[str, str], plain: dict[str, str], given: list[str]) -> bool:
    """Whether a key was typed as text. The user is told how to give it, and it isn't repeated."""
    var = why = ""
    for name, secret in env.items():
        if secret in cfg.secrets or secret.partition(".")[0] in cfg.envfiles:
            continue
        if NAME_RE.fullmatch(secret) and not _looks_like_a_key(name, secret):
            err(f"mi: no secret named {secret!r}. `{mi_shell()} secrets list` shows them, and "
                f"`{mi_shell()} secrets add {secret}` adds one")  # fmt: skip
            return True
        what = "--secret takes" if args.url else f"--env {name} takes"
        var, why = name, f"{what} the name of a secret, not the key itself"
    for name, text in plain.items():
        if is_label(name) or _looks_like_a_key(name, text):
            var, why = name, f"--set {name} looks like a key, and would be plain text in the config"
    for before, arg in zip(["", *given], given, strict=False):
        option = before.lstrip("-") if before.startswith("-") else ""
        if (_URL_PASSWORD.search(arg) or _looks_like_a_key("", arg)
                or (is_label(option) and labelled_key(arg))):  # fmt: skip
            why = ("an argument looks like a key. Every user of this computer can read a program's "
                   "arguments, so mi gives a server its keys in variables only: see which one it "
                   "reads")  # fmt: skip
    if not why:
        return False
    var = var or "VARIABLE"
    name = args.name if NAME_RE.fullmatch(args.name) and args.name not in cfg.secrets else "NAME"
    how, sent = f"--env {var}={name} ... -- PROGRAM ARGS", ""
    if args.url:
        how, sent = (
            f"--url {shlex.quote(args.url)} --secret {name}",
            f" --url {shlex.quote('POST ' + args.url)}",
        )
    err(f"mi: {why}. Nothing was added. Store the key first (it is asked for, not shown), then give its "
        f"name:\n  {mi_shell()} secrets add {name} --keychain keychain://mi/{name} --store{sent}\n"
        f"  {mi_shell()} servers add {args.name} {how}\n"
        "What you typed may be in your shell's history, so if it was the key, get a new one where it "
        f"was issued. If it wasn't, write it into the config by hand: `{mi_shell()} config path`")  # fmt: skip
    return True


def _looks_like_a_key(name: str, text: str) -> bool:
    folder = os.path.dirname(text)
    if os.path.isabs(text) and os.path.dirname(folder) != folder and os.path.isdir(folder):
        return False  # a file's path, and folders can have odd names
    shown = f"{name}={text}" if name else text
    return Scrubber("redact").scrub_text(shown) != shown


# ----------------------------------------------------------------------------- check


def _check(cfg, name: str) -> int:
    from mi_bot import attaching
    from mi_bot.secrets.base import SecretError
    from mi_bot.service import Service
    from mi_bot.tools.base import ToolError

    service = Service(cfg, caller="person")
    try:
        found = attaching.look(service, name, sys.stderr.buffer)
    except (ToolError, SecretError) as exc:
        err(f"mi: {_plain(str(exc))}")
        return 1
    finally:
        service.close()
    spec = cfg.mcp_servers[name]
    allowed = [tool for tool in found["tools"] if spec.allows(tool)]
    print(
        _plain(
            f"{name} {'answered' if spec.url else 'started'}: {found['server'] or 'it gives no name'}, MCP {found['protocol']}"
        )
    )
    for tool in found["tools"]:
        print(_plain(f"  {'yes' if tool in allowed else 'no ':3}  {tool}"))
    print(f"your agent gets {len(allowed)} of its {len(found['tools'])} tool(s)")
    return 0
