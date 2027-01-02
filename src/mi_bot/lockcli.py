"""`mi allow` and `mi lock`: a key that can be used for a while, and everything off at once
(docs/sdlc/timed-access/spec.md). locking.py has the rule.

An agent with a shell can run both. Locking asks nothing. Opening asks the user in a dialog, which a program that only
runs the command can't answer. One that sets out to can write mi's files itself, as it can edit the config."""

from __future__ import annotations

import argparse
import re
import sys
import time

from mi_bot import confirm, faults, keyring
from mi_bot.cli import _yes, err, load_config, mi_shell
from mi_bot.config import ConfigError, load
from mi_bot.locking import MOST, USUAL, Locked, Locks, Thing, Unreadable, lockable
from mi_bot.paths import get_paths


def add_parser(sub) -> None:
    s = sub.add_parser("allow", help="let what has `locked = true` be used for a while. With no name: what is locked, and what "
                       "is open until when")  # fmt: skip
    s.add_argument(
        "names",
        nargs="*",
        metavar="NAME",
        help="a key, env file, database, mailbox, command or MCP server",
    )
    s.add_argument("--for", dest="seconds", type=_seconds, metavar="TIME",
                   help="30m or 4h, at most 24h (an hour when left out). It ends by itself")  # fmt: skip
    s.add_argument("--all", action="store_true", help="end `mi lock --all`")
    s.set_defaults(func=cmd_allow)
    s = sub.add_parser("lock", help="end that early. With --all: turn off everything in mi at once")
    s.add_argument("names", nargs="*", metavar="NAME", help="what `mi allow` opened")
    s.add_argument("--all", action="store_true",
                   help="no key, command, database, mailbox or MCP server is used any more, by any agent")  # fmt: skip
    s.set_defaults(func=cmd_lock)


def _seconds(text: str) -> int:
    said = re.fullmatch(r"([1-9][0-9]{0,3})([mh])", text)
    seconds = int(said[1]) * {"m": 60, "h": 3600}[said[2]] if said else 0
    if not 0 < seconds <= MOST:
        raise argparse.ArgumentTypeError("is a time such as 30m or 4h, and at most 24h")
    return seconds


def _for(seconds: int) -> str:
    """4 hours, or 1 hour and 30 minutes."""
    minutes = max(1, -int(-seconds // 60))
    parts = [
        f"{n} {word}{'s' * (n > 1)}"
        for n, word in ((minutes // 60, "hour"), (minutes % 60, "minute"))
        if n
    ]
    return " and ".join(parts)


def _clock(when: float) -> str:
    """The time of day, and the day too if it isn't today."""
    there = time.localtime(when)
    return time.strftime(
        "%H:%M" if there[:3] == time.localtime()[:3] else "%H:%M on %Y-%m-%d", there
    )


def cmd_allow(args) -> int:
    if args.all and (args.names or args.seconds):
        err(
            f"mi: --all goes alone: it ends `{mi_shell()} lock --all`. To open a key for a while, name it"
        )
        return 2
    if args.seconds and not args.names:
        err(
            f"mi: say what to open: {mi_shell()} allow NAME --for 4h. `{mi_shell()} allow` lists what is locked"
        )
        return 2
    try:
        if args.all:
            return _end_the_lock()
        cfg = load_config()
        locks = Locks(get_paths().state_dir, cfg)
        return _open(locks, args.names, args.seconds or USUAL) if args.names else _list(locks)
    except (Locked, keyring.Busy, OSError) as exc:
        err(f"mi: nothing was opened: {_why(exc)}")
        return 1


def cmd_lock(args) -> int:
    if bool(args.names) == args.all:
        err(
            f"mi: say what to lock: `{mi_shell()} lock NAME`, or `{mi_shell()} lock --all` for everything at once"
        )
        return 2
    if args.all:  # it needs no config: it may be broken
        try:
            Locks(get_paths().state_dir, None).lock_everything()
        except OSError as exc:
            err(f"mi: NOTHING WAS LOCKED: {get_paths().state_dir / 'locked'} can't be written ({faults.why(exc)}). Quit your "
                "agents, and `mi serve` if it runs")  # fmt: skip
            return 1
        print("Everything in mi is locked, for every agent: keys, commands, databases, mailboxes and MCP servers. A request or a "
              "command that had begun isn't taken back.\nOnly mi 0.5.0 and later know this lock. An agent that has an older one, "
              "from before you updated mi or from an old plugin, still uses your keys: update that, and restart the agent.\n"
              f"{mi_shell()} allow --all ends this.")  # fmt: skip
        return 0
    cfg = load_config()
    found, unknown = _found(cfg, args.names)
    if not found:
        return 2
    try:
        Locks(get_paths().state_dir, cfg).close(found)
    except (keyring.Busy, OSError) as exc:
        err(
            f"mi: it was not locked: {_why(exc)}. `{mi_shell()} lock --all` turns everything off, and needs none of that"
        )
        return 1
    print(f"locked: {_named(found)}")
    return 2 if unknown else 0


def _why(exc: Exception) -> str:
    return "another mi is at it now; try again" if isinstance(exc, keyring.Busy) else (
        str(exc) if isinstance(exc, Locked) else faults.why(exc))  # fmt: skip


def _named(things: list[Thing]) -> str:
    return ", ".join(thing.said for thing in things)


def _found(cfg, names: list[str]) -> tuple[list[Thing], bool]:
    """What these names stand for, and whether one of them stands for nothing that can be locked, which is said here."""
    found, unknown = [], False
    for name in dict.fromkeys(names):
        name = (
            name.partition(".")[0] if name.partition(".")[0] in cfg.envfiles else name
        )  # its keys go together
        if not (its := lockable(cfg, name)):
            there = any(name in table for table in (cfg.secrets, cfg.envfiles, cfg.databases, cfg.mail, cfg.commands, cfg.mcp_servers))  # fmt: skip
            err(f"mi: {name} isn't locked and can't be, until it has `locked = true` in mi's config. `{mi_shell()} lock --all` turns "
                "everything off" if there else
                f"mi: nothing in mi's config is called {name!r}. `{mi_shell()} allow` lists what is locked")  # fmt: skip
            unknown = True
        found += its
    return list(dict.fromkeys(found)), unknown


def _open(locks: Locks, names: list[str], seconds: int) -> int:
    found, unknown = _found(locks.config, names)
    if unknown:  # nothing is opened by half
        return 2
    if locks.everything() is not None:
        raise Locked(locks.why_not(person=True))
    answer = _asked(f"Let mi use this for {_for(seconds)}?",
                    [*(f"- {thing.said}" for thing in found), "",
                     "From your yes on, every agent that has mi can use it,",
                     "within its settings. It ends by itself."], locks.config.limits.confirm_seconds)  # fmt: skip
    if answer is not True:
        return answer
    locks.open(found, seconds)
    until = _clock(time.time() + seconds)
    print(
        f"open until {until}: {_named(found)}\n{mi_shell()} lock {' '.join(dict.fromkeys(t.name for t in found))} ends it earlier."
    )
    needs = {locks.why_not(of=thing, person=True) for thing in found} - {""}
    for why in sorted(needs):  # a command that is open is of no use while its key is locked
        print(f"But {why}")
    return 0


def _end_the_lock() -> int:
    locks = Locks(get_paths().state_dir, None)
    if locks.everything() is None:
        print(f"Nothing to end: `{mi_shell()} lock --all` isn't on. To open what has `locked = true`, name it: "
              f"{mi_shell()} allow NAME")  # fmt: skip
        return 0
    try:
        seconds = load().limits.confirm_seconds
    except ConfigError:
        seconds = confirm.TIMEOUT
    answer = _asked("End the lock of everything in mi?",
                    ["Every agent that has mi can use your keys again,", "within their settings. What has `locked = true` stays locked."],
                    seconds)  # fmt: skip
    if answer is not True:
        return answer
    locks.end_the_lock()
    print(
        f"The lock of everything has ended. What has `locked = true` is locked still: `{mi_shell()} allow` lists it."
    )
    return 0


def _asked(title: str, lines: list[str], seconds: int) -> bool | int:
    """True once the user said yes, or the exit code. In a dialog, which no program here can answer for them. Only where there is none, at
    the terminal: a program can have one of its own, so that is the weaker of the two."""
    text = "\n".join(
        [*lines, "", "If it wasn't you who typed this command just now,", "an agent did: say no."]
    )
    if not confirm.fits(confirm.message(title, "allow", text)):
        err("mi: that is more than a dialog can show: name fewer at once")
        return 2
    answer = confirm.os_confirm(title, "allow", text, seconds=seconds)
    if answer is None:
        if not sys.stdin.isatty():
            err(
                "mi: nothing was opened: no dialog can be shown here, so mi asks at a terminal, and this isn't one"
            )
            return 3
        err("\n".join([title, *lines]))
        answer = _yes("Allow it?")
    if not answer:
        err("mi: nothing was opened: there was no yes")
        return 1
    return True


def for_doctor(locks: Locks) -> list[str]:
    if (said := locks.everything()) is not None:
        return [
            f"everything{f' ({said})' if said else ''}, so no key can be used: {mi_shell()} allow --all ends that"
        ]
    if not (things := lockable(locks.config)):
        return []
    try:
        now = locks.opened()
    except Unreadable as exc:
        return [
            f"{_named(things)}. {exc}, so nothing is open; the next `{mi_shell()} allow NAME` begins it anew"
        ]
    shut = [thing for thing in things if str(thing) not in now]
    return ([f"{_named(shut)} ({mi_shell()} allow NAME)"] if shut else []) + [
        f"not {thing.said}, until {_clock(now[str(thing)])}"
        for thing in things
        if str(thing) in now
    ]


def _list(locks: Locks) -> int:
    cfg, things = locks.config, lockable(locks.config)
    if (said := locks.everything()) is not None:
        since = locks.since()
        print("everything is locked" + (f" since {_clock(since)}" if since else "") + (f" ({said})" if said else "")
              + f". {mi_shell()} allow --all ends that")  # fmt: skip
    try:
        now = locks.opened() if said is None else {}
    except Unreadable as exc:
        now = {}
        print(
            f"what was open counts as locked: {exc}. The next `{mi_shell()} allow NAME` begins it anew"
        )
    for thing in things:
        until = now.get(str(thing))
        print(f"{thing.name:20} {thing.said.removesuffix(thing.name).removeprefix('the '):12} "
              + (f"open until {_clock(until)}" if until else "locked"))  # fmt: skip
    if not things and said is None:
        print(f"Nothing in mi's config has `locked = true`, so all of it can be used at any time. Write that under a key in {cfg.path}, "
              f"and it needs your `{mi_shell()} allow NAME` first. `{mi_shell()} lock --all` turns everything off.")  # fmt: skip
    return 0
