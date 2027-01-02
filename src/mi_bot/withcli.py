"""`mi with NAME... -- COMMAND`: run a command that uses keys of mi's without having them
(docs/sdlc/scripts/spec.md)."""

from __future__ import annotations

import contextlib
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
from collections.abc import Iterator
from typing import TYPE_CHECKING

from mi_bot import faults, gitting
from mi_bot.config import ENV_NAME_RE, ConfigError, split_key

if TYPE_CHECKING:
    from mi_bot.standin import StandIn

# What the SDKs of these read by themselves: (variable, text), and what would win over it
SDKS: dict[str, tuple[dict[str, str], tuple[str, ...]]] = {
    "api.openai.com": ({"OPENAI_API_KEY": "{key}", "OPENAI_BASE_URL": "{url}/v1"}, ()),
    "api.anthropic.com": ({"ANTHROPIC_API_KEY": "{key}", "ANTHROPIC_BASE_URL": "{url}"}, ("ANTHROPIC_AUTH_TOKEN",)),
    "generativelanguage.googleapis.com": (
        {"GEMINI_API_KEY": "{key}", "GOOGLE_GEMINI_BASE_URL": "{url}"}, ("GOOGLE_API_KEY",)),
}  # fmt: skip
LET_GO = 5  # seconds the command has to end, once mi is told to
_FILL = re.compile(r"\{(key|url)(?::([A-Za-z0-9_.]+))?\}")


def add_parser(sub) -> None:
    s = sub.add_parser("with", help="run a script or a program that uses a key without having it",
                       usage="mi with NAME [NAME ...] [--env VAR=TEXT]... -- COMMAND [ARG ...]",
                       description="Run a command that sends its API requests through mi, which adds the key. The command "
                       "gets a made-up key and mi's address in its environment.")  # fmt: skip
    s.add_argument("--env", action="append", default=[], metavar="VAR=TEXT",
                   help="set a variable for the command: {url} in it is mi's address for the API, and {key} the made-up "
                   "key. With several keys, {url:NAME} and {key:NAME}")  # fmt: skip
    s.add_argument(
        "names",
        nargs="+",
        metavar="NAME",
        help="a key with `scripts = true`. After them, -- and the command",
    )
    s.set_defaults(func=run)


def split(argv: list[str]) -> tuple[list[str], list[str]]:
    """mi's own arguments, and the command after --. argparse can't: with an option between a list of names
    and the --, it takes neither for what it is."""
    at = 0
    while at < len(argv) and argv[at].startswith("-"):  # --config FILE
        at += 1 if "=" in argv[at] else 2
    if argv[at : at + 1] != ["with"] or "--" not in argv:
        return argv, []
    end = argv.index("--")
    return argv[:end], argv[end + 1 :]


def run(args) -> int:
    from mi_bot import config
    from mi_bot.cli import config_problem, err, mi_shell
    from mi_bot.policy import PolicyError
    from mi_bot.secrets.base import SecretError
    from mi_bot.service import Service
    from mi_bot.standin import StandIn, netloc, rules
    from mi_bot.tools.base import ToolError

    command, names = args.lent, args.names
    if not command:
        err(
            f"mi: say which key, then -- and the command: {mi_shell()} with openai -- python report.py"
        )
        return 2
    try:
        cfg = config.load()
    except ConfigError as exc:
        err(f"mi: config error: {config_problem(exc)}")
        return 2
    program = shutil.which(command[0])
    if program is None:
        err(f"mi: there is no program {command[0]!r} here")
        return 127
    service, standin = Service(cfg), None
    try:
        try:
            standin = StandIn(service, names, person=sys.stderr.isatty())
            env = environment(standin, args.env, dict(os.environ))
            for what in left_to_say(standin, args.env):
                err(f"mi: {what}")
            # Its variables can change what it does. The program comes first, where a long one can't hide it
            more = f" (with {shlex.join(args.env)})" if args.env else ""
            standin.approve(shlex.join(command) + more)
        except (PolicyError, ToolError, SecretError) as exc:
            err(f"mi: {exc}")
            return 2
        code = _run([program, *command[1:]], env)
        places = [
            f"{rule.scheme}://{netloc(rule)}{rule.path}"
            for spec in standin.specs.values()
            for rule in gitting.repositories(rules(spec))
        ]
        if places and gitting.talks(command) and not standin.asked:
            err("mi: git didn't ask mi for anything, so it used another way in, or none. Is the remote one of these? "
                f"`git remote -v` says: {', '.join(places)}")  # fmt: skip
        return code
    finally:
        if standin is not None:
            standin.close()
            for what in standin.said():
                err(f"mi: {what}")
        service.close()


def environment(standin: StandIn, extra: list[str], env: dict[str, str]) -> dict[str, str]:
    """The command's own variables, and how it finds mi."""
    from mi_bot.standin import key_variable, netloc, rules, variable
    from mi_bot.tools.base import ToolError

    def fill(text: str, default: str) -> str:
        def one(found: re.Match[str]) -> str:
            name = found[2] or default
            if name not in standin.keys:
                raise ToolError("bad_env", f"--env: {found[0]} needs the name of one of these keys: "
                                f"{', '.join(standin.names)}, such as {{{found[1]}:{standin.names[0]}}}")  # fmt: skip
            return standin.keys[name] if found[1] == "key" else standin.url(name)

        return _FILL.sub(one, text)

    own: dict[str, str] = {}
    for pair in extra:
        var, mark, text = pair.partition("=")
        if not mark or not ENV_NAME_RE.match(var):
            raise ToolError("bad_env", "--env: takes VAR=TEXT, such as STRIPE_API_BASE={url}")
        own[var] = fill(text, standin.names[0] if len(standin.names) == 1 else "")
    given: dict[str, str] = {}
    for_git: list[tuple[str, str]] = []
    for name in standin.names:
        for rule in gitting.repositories(rules(standin.specs[name])):
            for_git += gitting.settings(standin.base, netloc(rule), rule, standin.keys[name])
        sets, over = SDKS.get(netloc(rules(standin.specs[name])[0]), ({}, ()))
        for var in over:
            env.pop(var, None)
        texts = {key_variable(name): "{key}", f"{variable(name)}_URL": "{url}", **sets}
        if twice := sorted({*texts} & {*given} - {*own}):  # which one would it be?
            text = re.sub(r"\{(key|url)\}", rf"{{\1:{name}}}", texts[twice[0]])
            raise ToolError("bad_env", f"two of these keys would be in {twice[0]}. Say which it is, such as "
                            f"--env '{twice[0]}={text}', and give the other a variable of its own")  # fmt: skip
        its = {var: fill(text, name) for var, text in texts.items()}
        given |= its
    if for_git:
        given |= gitting.variables(for_git, env)
    given |= own
    # a proxy that the script would go through can't reach this address
    for var in ("NO_PROXY", "no_proxy"):
        said = given.get(var, env.get(var, ""))
        if said.strip() == "*":  # everything, but only on its own
            continue
        given[var] = ",".join(filter(None, [said, "127.0.0.1", "localhost"]))
    return env | given


def left_to_say(standin: StandIn, extra: list[str]) -> list[str]:
    """Which variables a key is in, where no SDK finds it by itself and no --env says more. Else a script for a
    proxy, or for another host with OpenAI's API, finds no key, and nothing says why."""
    from mi_bot.cli import shell_line
    from mi_bot.standin import key_variable, netloc, rules, variable

    said, several = [], len(standin.names) > 1
    for name in standin.names:
        rule = rules(standin.specs[name])[0]
        told = any(found[2] in (name, None) for pair in extra for found in _FILL.finditer(pair))
        if netloc(rule) in SDKS or told or gitting.repositories([rule]):
            continue
        pairs = [f"{var}={text}" for var, text in _likely(name, rule.path).items()
                 if text != "{key}" or not split_key(name)]  # fmt: skip  # a key of an env file has its own name
        if several:
            pairs = [re.sub(r"\{(key|url)\}", rf"{{\1:{name}}}", pair) for pair in pairs]
        such = shell_line([word for pair in pairs for word in ("--env", pair)])
        said.append(f"{name} goes to {netloc(rule)}, which is no API whose SDK mi knows. So the command has the made-up "
                    f"key in {key_variable(name)} and the address in {variable(name)}_URL, and if it reads other "
                    f"variables, say so before the --, such as:\n  {such}")  # fmt: skip
    return said


def _likely(name: str, path: str) -> dict[str, str]:
    """The variables that a script for this key probably reads, as --env takes them. `path`: of its first address."""
    stem = re.sub(r"(_API)?_(KEY|TOKEN)\Z", "", name.rpartition(".")[2].upper())
    usual = {f"{stem}_API_KEY": "{key}", f"{stem}_BASE_URL": "{url}"}
    texts = next((sets for sets, _ in SDKS.values() if f"{stem}_API_KEY" in sets), usual)
    before, version = re.fullmatch(r"(.*?)(?:(/v\d\w*)(?:/.*)?)?/?", path).groups()
    fits = {"{url}": f"{{url}}{before}", "/v1": version or "/v1"}
    return {var: re.sub(r"\{url\}|/v1", lambda m: fits[m[0]], text) for var, text in texts.items()}


@contextlib.contextmanager
def _signals_wait() -> Iterator[list[int]]:
    """A signal that comes in here is only noted. One that ended mi while it starts the command would leave that running
    with nobody to stop it, since mi knows its process only afterwards."""
    came: list[int] = []
    names = [
        getattr(signal, name) for name in ("SIGINT", "SIGTERM", "SIGHUP") if hasattr(signal, name)
    ]
    # one that is ignored stays so, in the command too
    names = [number for number in names if signal.getsignal(number) != signal.SIG_IGN]
    was = {number: signal.signal(number, lambda n, _: came.append(n)) for number in names}
    try:
        yield came
    finally:
        for number, handler in was.items():
            signal.signal(number, signal.SIG_DFL if handler is None else handler)


def _run(argv: list[str], env: dict[str, str]) -> int:
    """The command, in front: it has the terminal, and its exit code is mi's."""
    proc = None
    try:
        with _signals_wait() as came:
            try:
                proc = subprocess.Popen(argv, env=env)  # noqa: S603
            except OSError as exc:
                print(
                    f"mi: {os.path.basename(argv[0])} can't be run ({faults.why(exc)})",
                    file=sys.stderr,
                )
                return 126
        if ended := [
            n for n in came if n != signal.SIGINT
        ]:  # Ctrl-C is the command's too, as below
            raise SystemExit(128 + ended[0])
        while True:
            try:
                code = proc.wait()
                break
            except (
                KeyboardInterrupt
            ):  # Ctrl-C went to the command too, and it may have its own way to end
                continue
    finally:
        if proc and proc.poll() is None:  # mi itself is told to end
            proc.terminate()
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(LET_GO)
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    return code if code >= 0 else 128 - code
