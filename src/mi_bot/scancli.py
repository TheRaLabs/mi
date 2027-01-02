"""`mi scan`: which files that agents keep hold a key (docs/sdlc/leaks/spec.md, part 1). cli.py has
the rest of the command line, and this module's parser is one of its own.

It prints no key and no part of one, so an agent may run it. It logs nothing."""

from __future__ import annotations

import contextlib
import json
import os
import sys
from pathlib import Path

from mi_bot import agentfiles, faults, keyshapes, records, scanning
from mi_bot.cli import err, load_config, mi_shell, progress
from mi_bot.secrets.stores import build_stores

SHOWN = 10  # files that couldn't be checked, by name; --json has them all
GUIDE = "https://github.com/TheRaLabs/mi/blob/main/docs/find-leaked-keys.md"
SERVERS = "https://github.com/TheRaLabs/mi/blob/main/docs/mcp-servers.md"


def add_parser(sub) -> None:
    s = sub.add_parser("scan", help="find keys in the files that agents keep: transcripts, prompt "
                       "history, MCP configs. It shows where, and never the key")  # fmt: skip
    s.add_argument("paths", nargs="*", metavar="PATH",
                   help="files and folders to read instead of the places agents use")  # fmt: skip
    s.add_argument("--since", type=records.since, metavar="TIME",
                   help="only files changed since then: 2h, 30d or 2026-12-01")  # fmt: skip
    s.add_argument("--key", metavar="NAME", help="look for one secret of mi's instead, in any form. "
                   "At a terminal only: its store may ask you")  # fmt: skip
    s.add_argument("--json", action="store_true", help="one JSON object, with every file")
    s.add_argument("--list", action="store_true", help="say where it would look, and read nothing")
    s.set_defaults(func=cmd_scan)


def cmd_scan(args) -> int:
    with contextlib.suppress(AttributeError):  # a path in letters that a pipe on Windows can't take
        sys.stdout.reconfigure(errors="replace")  # type: ignore[union-attr]
    places = [] if args.paths else agentfiles.places()
    if args.list:
        return _list(args, places)
    finder: scanning.AnyKey | scanning.OneKey = scanning.AnyKey()
    if args.key:
        if (one := _one_key(args.key)) is None:
            return 2
        finder = one
    roots = [(root, place.config) for place in places for root in place.roots()]
    roots += [(Path(path).expanduser(), None) for path in args.paths]
    result = scanning.scan(roots, finder, since=args.since, progress=progress("reading"))
    if args.json:
        print(json.dumps(_as_json(result), indent=2))
    else:
        _say(result, args.key)
        if not (result.read or result.not_checked or _skipped(result)):
            _say_nothing_there(args.paths)
    return result.exit_code


def _list(args, places: list[agentfiles.Place]) -> int:
    if args.paths:
        err("mi: --list says where `mi scan` looks when it is given no PATH: leave out one of them")
        return 2
    if args.json:
        rows = [{"program": p.program, "what": p.what, "path": scanning.clean_path(str(p)), "there": p.there(),
                 "known_from": p.source} for p in places]  # fmt: skip
        print(json.dumps(rows, indent=2))
        return 0
    for place in places:
        there = {True: "", False: "  (not there)", None: "  (permission denied)"}[place.there()]
        print(
            f"{place.program:15} {place.what:32} {_short(scanning.clean_path(str(place)))}{there}"
        )
    return 0


def _one_key(name: str) -> scanning.OneKey | None:
    """The value of one secret, from its store. Only for a person: a yes or a no about a key is
    theirs to ask for, and the store may show a dialog."""
    if not sys.stdin.isatty():
        err("mi: --key reads the key from its store, which may ask you, so run it at a terminal")
        return None
    cfg = load_config()
    spec = cfg.secrets.get(name)
    if spec is None:
        err(f"mi: no secret named {name!r}")
        return None
    try:
        value = build_stores(cfg.stores)[spec.scheme].fetch(spec.ref)
    except Exception as exc:  # noqa: BLE001 - the class and safe message only, as `test` does
        err(f"mi: {name}: {faults.why(exc)}")
        return None
    try:
        if len(value) < 8:
            err(f"mi: {name} is under 8 characters, so it would be found by chance")
            return None
        one = scanning.OneKey(name, value.reveal())
        if one.too_long:
            err(f"mi: {name} is too long to look for")
            return None
        return one
    finally:
        value.wipe()


# ------------------------------------------------------------------------------ what it says


def _as_json(result: scanning.Result) -> dict:
    return {
        "keys": [{"key": k.number, "kind": k.kind, "files": k.files, "times": k.times,
                  "replace_at": _page(k.kind)} for k in result.keys],
        "files": [{"path": f.path, "changed": f.changed.isoformat(timespec="seconds"),
                   "keys": [{"key": n, "times": t} for n, t in sorted(f.keys.items())]}
                  for f in result.files],
        "not_checked": [{"path": path, "why": why} for path, why in result.not_checked],
        "read": {"files": result.read, "bytes": result.size},
        "skipped": {"older": result.older, "pictures": result.pictures, "links": result.links},
    }  # fmt: skip


def _page(kind: str) -> str | None:
    return (keyshapes.KINDS[kind].page or None) if kind in keyshapes.KINDS else None


def _short(path: str) -> str:
    for home in (str(Path.home()), os.path.realpath(Path.home())):
        if len(home) > 1 and path.startswith(home + os.sep):
            return "~" + path[len(home) :]
    return path


def _count(n: int, what: str) -> str:
    return f"{n:,} {what}{'' if n == 1 else 's'}"


def _times(n: int) -> str:
    return "once" if n == 1 else f"{n:,} times"


def _say(result: scanning.Result, name: str | None) -> None:
    for file in result.files:
        print(f"{_short(file.path)}  (last changed {file.changed:%Y-%m-%d})")
        for number, times in sorted(file.keys.items()):
            what = name or f"key {number}: {result.keys[number - 1].kind}"
            print(f"    {what}, {_times(times)}")
    if result.files:
        print()
    _say_unchecked(result)
    size = f"{result.size / 1e6:,.0f} MB" if result.size >= 1e6 else "under 1 MB"
    print(f"Read {_count(result.read, 'file')} ({size}).{_skipped(result)}")
    if name:
        where = (
            f"is in {_count(len(result.files), 'file')}" if result.files else "is in none of them"
        )
        print(f"{name} {where}.")
    elif not result.files:
        if result.read:
            print("No key found in them.")
    else:
        print(
            f"{_count(len(result.keys), 'different key')} in {_count(len(result.files), 'file')}:"
        )
        for key in result.keys:
            page = _page(key.kind)
            print(f"    key {key.number}: {key.kind}, in {_count(key.files, 'file')}, "
                  f"{_times(key.times)}" + (f". Replace it: {page}" if page else ""))  # fmt: skip
    if result.files:
        _say_what_to_do(result, name)


def _say_nothing_there(paths: list[str]) -> None:
    """Or "0 files" would pass for a clean machine."""
    mi = mi_shell()
    print(
        "There is no file in what you named, so nothing was checked."
        if paths
        else "No agent that mi knows has kept a file here, so nothing was checked. To see where it looked: "
        f"{mi} scan --list\nTo read a folder of your own: {mi} scan PATH"
    )


def _skipped(result: scanning.Result) -> str:
    left = [
        (result.older, "older file"),
        (result.pictures, "picture or other media file"),
        (result.links, "link"),
    ]
    said = ", ".join(_count(n, what) for n, what in left if n)
    return f" Left out: {said}." if said else ""


def _say_unchecked(result: scanning.Result) -> None:
    if not result.not_checked:
        return
    print(
        f"Not checked, so there may be a key in them ({_count(len(result.not_checked), 'file')}):"
    )
    for path, why in result.not_checked[:SHOWN]:
        print(f"    {_short(path)}: {why}")
    if (more := len(result.not_checked) - SHOWN) > 0:
        print(f"    and {more:,} more: --json lists them all")
    if any(why == scanning.ZSTD for _, why in result.not_checked):
        print("To read the ones compressed with zstd: uvx --python 3.14 mi-subagent scan")
    print()


def _say_what_to_do(result: scanning.Result, name: str | None) -> None:
    mi = mi_shell()
    print("\nWhat to do:\n"
          "  1. Replace each key where it was issued, and end the old one. Deleting a file doesn't take\n"
          "     back what was already sent to a model.")  # fmt: skip
    if name:
        print(f"  2. Give mi the new one: {mi} secrets rotate {name}")
    else:
        print("  2. Give the new one to mi, and your agent can use it without seeing it:\n"
              f"     {mi} secrets rotate NAME if mi has it already, or {mi} secrets add NAME.")  # fmt: skip
    if any(key.in_config for key in result.keys):
        _say_configs(result, name)
    print(f"More: {GUIDE}")


def _say_configs(result: scanning.Result, name: str | None) -> None:
    """For a key in an MCP config: what puts it behind mi (L7)."""
    print("  3. In a settings file, every agent that can read the file has the key. Take it out of\n"
          "     there" + (":" if name else ", and give the new one to mi:"))  # fmt: skip
    for key in [key for key in result.keys if key.in_config][:SHOWN]:
        files = ", ".join(dict.fromkeys(_short(path) for path in key.in_config))
        print(f"     {name or f'key {key.number}'}, in {files}")
        if not name:
            api = keyshapes.KINDS[key.kind].api
            to = f"--api {api}" if api else "--url https://ITS-API/"
            api = api or "NAME"
            print(
                f"       {mi_shell()} secrets add {api} {to} --store --keychain keychain://mi/{api}"
            )
    print("     If an MCP server gets it from there, mi can start that server with the key, and your agent\n"
          f"     doesn't see it: {SERVERS}")  # fmt: skip
