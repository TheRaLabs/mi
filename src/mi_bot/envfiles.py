"""Env-file operations: keys, compare, copy, move and set, never showing a value.

Read docs/sdlc/env-file-commands/part1-spec.md first. The user decided these features
face no adversary (D1): the local model and the caller are trusted not to attack, so the
guards here are against accidents, the mistakes a small model or a person makes. What
holds regardless: no value in a result, a log, the model's prompt or argv, and no write
into a file git would commit.

A file is read in two layers. Its structure is checked on every read, and a file that
fails is refused, since nothing after a bad line can be read reliably. Value rules (the
places where python-dotenv, docker compose, Node's dotenv and godotenv read a value
differently) are judged per key, only for the keys an operation touches, so one
`${APP_NAME}` elsewhere doesn't make a Laravel file unusable.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

from mi_bot import faults
from mi_bot.config import KEY_RE, Config, EnvFileSpec, same_file
from mi_bot.history import History
from mi_bot.locking import Locked
from mi_bot.scrub import Scrubber
from mi_bot.secrets.base import SecretError, SecretNotFound
from mi_bot.secrets.stores import (
    _DOTENV_KEY,
    _DOTENV_MAX_BYTES,
    Assignment,
    _dotenv_scan,
    _read_regular_file,
    _Stray,
)

if TYPE_CHECKING:
    from mi_bot.uses import Uses


class EnvFileError(SecretError):
    """An env file mi won't read or write. The message names the rule and a line number,
    never text from the file. `code` is stable and logged."""

    code = "env_file_refused"

    def __init__(self, message: str, code: str | None = None):
        super().__init__(message)
        if code:
            self.code = code


@dataclass
class EnvFile:
    path: Path
    text: str  # UTF-8, byte-order mark removed, CRLF turned into LF
    bom: bool
    newline: str  # "\n" or "\r\n" as the file has them; "" for a mix, which is never written
    assignments: list[Assignment]

    def keys(self) -> list[str]:
        """Key names in the order they first appear."""
        return list(dict.fromkeys(a.key for a in self.assignments))

    def final(self, key: str) -> Assignment | None:
        found = [a for a in self.assignments if a.key == key]
        return found[-1] if found else None

    def problem(self, key: str) -> tuple[str, int]:
        """The first value rule any assignment of `key` breaks, and its line, or ("", 0)."""
        for a in self.assignments:
            if a.key == key and (a.problem or a.strict_problem):
                return a.problem or a.strict_problem, a.line
        return "", 0

    def value(self, key: str) -> str | None:
        """mi's reading of the key's last value, or None if the file doesn't assign it."""
        a = self.final(key)
        if a is None:
            return None
        self.check(key)
        return a.value

    def check(self, key: str) -> None:
        rule, line = self.problem(key)
        if rule:
            raise EnvFileError(f"{rule} (line {line})", "value_unreadable")

    def readings(self, key: str) -> dict[str, str]:
        """How each parser reads the key's last value: mi (python-dotenv and docker compose
        agree on it), the raw text, Node's dotenv and godotenv (supabase)."""
        self.check(key)
        a = self.final(key)
        if a is None:
            raise EnvFileError("no such key", "no_such_key")
        return readings_of(a)


def readings_of(a: Assignment) -> dict[str, str]:
    if a.quote == '"':
        # Node: value.replace(/\\n/g, '\n').replace(/\\r/g, '\r'), nothing else
        node = a.raw.replace("\\n", "\n").replace("\\r", "\r")
        # godotenv v1.5.1 expandEscapes: \n and \r first, then a backslash before any
        # character but $ is dropped. Go's `.` doesn't match a newline; nor does Python's.
        go = re.sub(r"\\.", lambda m: {"n": "\n", "r": "\r"}.get(m[0][1], m[0]), a.raw)
        go = re.sub(r"\\([^$])", r"\1", go)
    else:
        node = go = a.raw
    return {"mi": a.value, "raw": a.raw, "node": node, "go": go}


def read_env_file(path: Path) -> EnvFile:
    """Read and check an env file's structure. Value rules are left to each key."""
    try:
        data = _read_regular_file(Path(path), _DOTENV_MAX_BYTES + 1)
    except SecretError as exc:
        raise EnvFileError(
            str(exc).replace(".env file", "env file"), "env_file_unreadable"
        ) from None
    if len(data) > _DOTENV_MAX_BYTES:
        raise EnvFileError("the env file is over 1 MiB", "env_file_unreadable")
    try:
        decoded = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise EnvFileError("the env file is not UTF-8 text", "env_file_unreadable") from None
    crlf, lf = decoded.count("\r\n"), decoded.count("\n")
    newline = "\r\n" if crlf and crlf == lf else "\n" if not crlf else ""
    return parse_env_text(decoded.replace("\r\n", "\n"), Path(path),
                          data.startswith(b"\xef\xbb\xbf"), newline)  # fmt: skip


def parse_env_text(text: str, path: Path, bom: bool = False, newline: str = "\n") -> EnvFile:
    """Check LF-normalized env-file text as read_env_file does."""
    if "\r" in text:
        line = text.count("\n", 0, text.index("\r")) + 1
        raise EnvFileError(f"a carriage return that ends no line (line {line})")
    assignments: list[Assignment] = []
    try:
        for item in _dotenv_scan(text):
            if isinstance(item, _Stray):
                raise EnvFileError(
                    f"a line that is not an assignment or a comment (line {item.line})"
                )
            if _looks_like_a_value(item.key):
                # a value pasted with no name: base64 padding makes it read as NAME= , and
                # `keys` would hand the value out as a name
                raise EnvFileError(
                    f"a line whose name looks like a secret value, not a variable (line {item.line})"
                )
            if not _DOTENV_KEY.match(item.key):
                raise EnvFileError(f"a name no environment variable can have (line {item.line})")
            assignments.append(item)
    except EnvFileError:
        raise
    except SecretError as exc:  # a quote never closed, or an escaped backslash before one
        raise EnvFileError(str(exc).replace(".env file", "env file")) from None
    return EnvFile(path, text, bom, newline, assignments)


class EnvFileNeedsUser(EnvFileError):
    """A file the task named in `secrets` that can't be read: the user has to fix it."""

    needs_user = True


# ======================================================================= [envfiles] entries
# Part 2 (docs/sdlc/env-file-commands/part2-spec.md): every key of an entry's file is a
# secret named NAME.KEY. Names are read when a task starts; values on first use (broker.py).


def entry_path(spec: EnvFileSpec) -> Path:
    return Path(spec.path).expanduser()


def key_names(spec: EnvFileSpec) -> list[str]:
    """The entry's keys, read now with the file's structure checked and nothing else. What
    the read produced is dropped at once: values are read again, on first use. A key name
    too long for a placeholder (over 64 characters) isn't offered."""
    return [key for key in read_env_file(entry_path(spec)).keys() if KEY_RE.match(key)]


def check_alone(config: Config, name: str) -> None:
    """An entry's file must be its own when a task reads it, not only when the config
    loaded: a link made since (packages/api/.env -> ../../.env) can make it another entry's
    file, or a dotenv:// secret's, whose key would then go wherever this entry's keys may."""
    from mi_bot.secrets.stores import parse_dotenv_ref

    path, whole = entry_path(config.envfiles[name]), config.whole or config

    def shared(what: str) -> EnvFileError:  # a client isn't told what else there is
        what = "another entry's" if config.client else what
        return EnvFileError(f"its file is {what} file now", "env_file_overlap")

    for other, spec in whole.envfiles.items():
        if other != name and same_file(path, entry_path(spec)):
            raise shared(f"[envfiles.{other}]'s")
    for secret, spec in whole.secrets.items():
        if spec.scheme != "dotenv":
            continue
        try:
            file = parse_dotenv_ref(spec.ref)[0]
        except SecretNotFound:
            continue
        if same_file(path, file):
            raise shared(f"[secrets.{secret}]'s")


def entry_keys(config: Config, name: str) -> list[str]:
    """The keys an entry offers now: its file checked to be its own, then its names."""
    check_alone(config, name)
    spec = config.envfiles[name]
    return [key for key in key_names(spec) if spec.only is None or key in spec.only]


def key_names_at(given: str, cwd: str | None, config: Config) -> list[str]:
    """The key names of the env file `given` names, as an operation would resolve it, or []
    if it would refuse it. For the model tool's grounding, which needs names only: read with
    no dialog, as a task's start reads them (Q4); the operation itself asks as it should."""
    ctx = _Ctx(cwd, config, None, None, None, None, _configured_paths(config))
    try:
        path = _file(given, ctx)
        for name in _entries([path], ctx):
            check_alone(config, name)
        return read_env_file(path).keys()
    except (OpError, SecretError):
        return []


def key_names_in(path: Path) -> list[str]:
    """The names in a file, and none for one that mi can't read."""
    try:
        return read_env_file(path).keys()
    except (SecretError, OSError):
        return []


def blanked(env: EnvFile) -> str:
    """The file as a stdin command reads it (part3-spec.md S6): the normalized text with
    every comment blanked and line numbers kept. Each assignment keeps its own text up to
    the end of its value; a trailing comment is cut, and a comment line becomes an empty
    one, so a commented-out credential never reaches the program."""
    out, pos = [], 0
    for a in env.assignments:
        out.append("\n" * env.text.count("\n", pos, a.start))  # blank and comment lines
        if a.value_end is None:  # only _dotenv_scan's assignments know where a value ends
            raise ValueError("an assignment without its value's end")
        kept = env.text[a.start : a.value_end]
        out.append(kept + "\n" * (env.text.count("\n", a.start, a.end) - kept.count("\n")))
        pos = a.end
    out.append("\n" * env.text.count("\n", pos))
    return "".join(out)


def entry_of(config: Config, path: Path) -> str | None:
    """The [envfiles] entry whose file `path` is (by the file's identity, so another case,
    a hard link or a symlink counts), or None."""
    for name, spec in config.envfiles.items():
        if same_file(path, entry_path(spec)):
            return name
    return None


_ARMOR = re.compile(r"^-----(?:BEGIN|END) [A-Z0-9 ]+-----$")
MIN_FORM = 4  # F2: a value under 4 characters isn't secret
MIN_LINE = 8  # a line of a multi-line value worth matching on its own


def value_forms(env: EnvFile, entry: str, key: str) -> list[tuple[str, str]]:
    """(label, text) for everything of one key's value that could come back in output
    (B3): each reading of its final value, each line of a multi-line one (PEM armor
    excepted), and each reading of every earlier, overridden assignment, and its lines too,
    since a stdin command is handed those as well. Labels: NAME.KEY for mi's reading,
    NAME.KEY~raw|~node|~go|~line<N>|~old<N>|~old<N>line<M> for the rest."""
    label = f"{entry}.{key}"
    assignments = [a for a in env.assignments if a.key == key]
    if not assignments:
        return []
    *old, final = assignments
    out: list[tuple[str, str]] = []

    def add(name: str, text: str) -> None:
        if len(text) >= MIN_FORM and (name, text) not in out:
            out.append((name, text))

    def add_lines(name: str, text: str) -> None:
        for n, line in enumerate(text.split("\n") if "\n" in text else [], 1):
            line = line.strip()
            if len(line) >= MIN_LINE and not _ARMOR.match(line):
                add(f"{name}{n}", line)

    if len(final.raw) >= MIN_FORM:
        readings = readings_of(final)
        add(label, readings["mi"])
        for reading in ("raw", "node", "go"):
            if readings[reading] != readings["mi"]:
                add(f"{label}~{reading}", readings[reading])
        for text in dict.fromkeys(readings.values()):
            add_lines(f"{label}~line", text)
    for n, a in enumerate(old, 1):
        if len(a.raw) >= MIN_FORM:
            for text in dict.fromkeys(readings_of(a).values()):
                add(f"{label}~old{n}", text)
                add_lines(f"{label}~old{n}line", text)
    return out


def _looks_like_a_value(name: str) -> bool:
    """A credential, not a name. Either mixed case, a digit, and token-shaped to the
    scrubber; or 16+ letters and digits in one run with no underscore, holding a digit or
    random-looking letters, as a base32 2FA seed or a hex or base64 key does
    (JBSWY3DPEHPK3PXP...). UPPER_SNAKE and lower_snake names never qualify. Part 2 puts every name in the model's prompt, so a value read as one would
    leak there (K1)."""
    from mi_bot.scrub import _rare_pair_share, credential_spans

    digit = any(c.isdigit() for c in name)
    if "_" not in name and len(name) >= 16:
        # a digit, or letters that seldom meet in English: random letters score 0.29 or more
        # (the 1st percentile of 22-letter tokens), long names written as one word 0.15 at
        # most (DATABASEPASSWORD 0.07, NEXTPUBLICSUPABASEURL 0.15)
        if digit or _rare_pair_share(name) >= 0.25:
            return True
    has_case = any(c.islower() for c in name) and any(c.isupper() for c in name)
    return has_case and digit and bool(credential_spans(name))


# ============================================================================ operations

# The basenames an operation may touch: .env, .env.production, prod.env (an accident guard)
_ENV_NAME = re.compile(r"^(?:\.env(?:\..+)?|.+\.env)$")
_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_TEMP_MARK = ".mi-tmp-"
_STALE_SECONDS = 3600
_GIT_SECONDS = 15
# One operation at a time in this process: two copies into one file would each read it,
# and the second rename would drop the first's key (the MCP server runs requests on threads).
_LOCK = threading.Lock()

Confirm = Callable[[str, str, str], "bool | None"]  # (key, tool, destination), as confirm.py
ConfirmWrite = Callable[[dict], "bool | None"]  # a write's plan -> yes, no, or no one to ask
PromptValue = Callable[[str, str], "str | None"]  # (key, file) -> the value, or None


class OpError(Exception):
    """An operation refused. The message names the problem, never a value."""

    def __init__(self, code: str, message: str, status: str = "error", **extra: Any):
        super().__init__(message)
        self.code, self.status, self.extra = code, status, extra


@dataclass
class _Ctx:
    cwd: str | None
    config: Config
    prompt_value: PromptValue | None
    confirm_write: ConfirmWrite | None
    os_confirm: Confirm | None
    on_value: Callable[[str, str], None] | None
    configured: set[Path] = field(default_factory=set)
    # an [envfiles] entry's dialog, by entry name; the model's tool memoizes it per task
    confirm_entry: Confirm | None = None
    history: History | None = None  # where each write is recorded (ask-for-a-key K3)
    uses: Uses | None = None  # what is locked. None: for the user's own `mi envfile`, nothing is

    def wrote(self, what: str, key: str, path: Path, value: str, was: EnvFile | None,
              outcome: str = "ok", source: Path | None = None) -> str | None:  # fmt: skip
        """Record a write that has happened; returns the value's fingerprint. `was`: the file
        before it, whose value of this key may still be a key somewhere."""
        if self.history is None:
            return None
        mark, known = None, Scrubber()
        if not _public(source or path, key, self):
            mark = self.history.fingerprint(value)
            known.add(key, value)
            for label, text in value_forms(was, "old", key) if was else ():
                known.add(label, text)
        more = {"from": str(source)} if source else {}
        self.history.add(what, key, str(path), fingerprint=mark, outcome=outcome, known=known,
                         **more)  # fmt: skip
        return mark


def run_op(
    op: str,
    args: dict[str, Any],
    *,
    cwd: str | None = None,
    config: Config | None = None,
    prompt_value: PromptValue | None = None,
    confirm_write: ConfirmWrite | None = None,
    os_confirm: Confirm | None = None,
    on_value: Callable[[str, str], None] | None = None,
    confirm_entry: Confirm | None = None,
    history: History | None = None,
    uses: Uses | None = None,
) -> dict[str, Any]:
    """Run one operation and return the result contract. Nothing in it is a value.

    args: {"from": file, "to": file or directory, "key": name, "overwrite": bool}; `keys` and
    `set` use only "from" (and "key"), `compare` "from" and "to", `fill` "from", "example"
    and "defaults".
    """
    config = config or Config()
    ctx = _Ctx(cwd, config, prompt_value, confirm_write, os_confirm, on_value,
               _configured_paths(config), confirm_entry, history, uses)  # fmt: skip
    try:
        fn = _OPS.get(op)
        if fn is None:
            raise OpError("unknown_op", "the operation is keys, compare, copy, move, set or fill")
        if not isinstance(args, dict):
            raise OpError("bad_args", "arguments must be an object")
        with contextlib.nullcontext() if op == "fill" else _LOCK:  # fill locks for each key
            summary, data = fn(args, ctx)
        return {"status": "ok", "summary": summary, "data": {"op": op, **_named(data, ctx)}}
    except OpError as exc:
        return {"status": exc.status, "summary": str(exc),
                "data": {"op": op, "error": exc.code, **exc.extra}}  # fmt: skip
    except Locked as exc:
        return {"status": "needs_user", "summary": str(exc), "data": {"op": op, "error": exc.code}}
    except SecretError as exc:  # EnvFileError, or a dialog that never got its turn
        return {"status": "error", "summary": str(exc), "data": {"op": op, "error": exc.code}}
    except Exception as exc:  # noqa: BLE001 - a bug must not put a message (or a value) in a result
        return {"status": "error", "summary": f"internal error ({type(exc).__name__})",
                "data": {"op": op, "error": "internal"}}  # fmt: skip


_WHY_OFF = {
    "copy": "an agent may be able to read the file the key lands in",
    "move": "an agent may be able to read the file the key lands in",
    "compare": "comparing lets an agent test guesses at a value",
}


def off_for_agents(op: str, config: Config) -> str:
    """Why an agent caller (MCP, HTTP, run_task) can't run `op`, and the switch that allows
    it (docs/sdlc/release-blockers/spec.md B1). Names the setting, never a file's content."""
    where = str(config.path) if config.path else "mi's config file (`mi config path`)"
    why = _WHY_OFF.get(op, "the config doesn't list it")
    return (f"envfile {op} is off for agents (MCP and HTTP callers, and run_task): {why}. To "
            f'allow it, the user adds "{op}" to agent_envfile_ops under [security] in {where}. '
            "It applies from the next call; an agent lists the new tool once it reconnects to mi. "
            "`mi envfile` and `mi ask` on the user's terminal can run it now.")  # fmt: skip


def _named(data: dict[str, Any], ctx: _Ctx) -> dict[str, Any]:
    """Each resolved path that is an [envfiles] entry's file, named as that entry too
    (`from_entry`, `file_entry`...), however it was reached (spec.md D2). From the config,
    never from what was written."""
    out = dict(data)
    for slot in ("file", "from", "to", "a", "b"):
        path = data.get(slot)
        name = entry_of(ctx.config, Path(path)) if isinstance(path, str) else None
        if name is not None:
            out[f"{slot}_entry"] = name
    return out


def _configured_paths(config: Config) -> set[Path]:
    """Files named by dotenv:// secrets or [envfiles] entries: the user configured them,
    whatever their name."""
    from mi_bot.secrets.stores import parse_dotenv_ref

    paths = {Path(os.path.realpath(entry_path(spec))) for spec in config.envfiles.values()}
    for spec in config.secrets.values():
        if spec.scheme == "dotenv":
            try:
                paths.add(Path(os.path.realpath(parse_dotenv_ref(spec.ref)[0])))
            except SecretNotFound:
                continue
    return paths


# ---------------------------------------------------------------------------- the five


def _keys(args, ctx: _Ctx):
    path = _source(args, ctx)
    _ask_entries([path], "keys", str(path), ctx)
    keys = read_env_file(path).keys()
    return f"{len(keys)} key(s) in {path}", {"file": str(path), "keys": keys}


def _compare(args, ctx: _Ctx):
    a_path, b_path = _source(args, ctx), _file(_arg(args, "to"), ctx)
    _ask_entries([a_path, b_path], "compare", str(b_path), ctx)
    a, b = read_env_file(a_path), read_env_file(b_path)
    verdicts: dict[str, str] = {}
    for key in dict.fromkeys(a.keys() + b.keys()):
        if key not in b.keys():
            verdicts[key] = "only_in_a"
        elif key not in a.keys():
            verdicts[key] = "only_in_b"
        elif a.problem(key)[0] or b.problem(key)[0]:
            verdicts[key] = "unreadable"
        else:
            same = _digest(a.value(key)) == _digest(b.value(key))
            verdicts[key] = "same" if same else "differs"
    counts = {v: list(verdicts.values()).count(v) for v in dict.fromkeys(verdicts.values())}
    summary = ", ".join(f"{n} {v.replace('_', ' ')}" for v, n in counts.items()) or "no keys"
    return summary, {"a": str(a_path), "b": str(b_path), "keys": verdicts}


def _copy(args, ctx: _Ctx, move: bool = False):
    op = "move" if move else "copy"
    key = _key(args)
    overwrite = _overwrite(args)
    src_path = _source(args, ctx)
    dst_path = _destination(args, src_path, ctx)
    if dst_path == src_path or (
        src_path.exists() and dst_path.exists() and os.path.samefile(src_path, dst_path)
    ):
        # another case on a case-insensitive disk, or a hard link: one file, two paths
        raise OpError("same_file", "the source and the destination are the same file")
    _no_widening(src_path, key, dst_path, ctx)
    _ask_entries([src_path, dst_path], op, str(dst_path), ctx)  # before reading either
    src = read_env_file(src_path)
    final = src.final(key)
    if final is None:
        raise OpError("no_such_key", f"{src_path} has no key {key}")
    src.check(key)
    if move and not src.newline:
        raise OpError(
            "mixed_line_endings", f"{src_path} mixes CRLF and LF line endings; mi won't rewrite it"
        )
    dst = _existing(dst_path)
    text, overwrote = _with_line(dst, key, f"{key}={final.written}", overwrite)
    _check_git(dst_path)
    plan = {
        "op": op,
        "key": key,
        "from": str(src_path),
        "to": str(dst_path),
        "overwrites": overwrote,
    }
    _confirm(plan, key, [src_path, dst_path], ctx)
    _unchanged(dst_path, dst)  # the question may have waited while someone edited a file
    if move:
        _unchanged(src_path, src)
    expected = _fingerprint(final)
    _check_written(text, dst_path, key, expected)
    _write_atomic(dst_path, _encode(dst, text), _mode(dst_path))
    data = {"key": key, "from": str(src_path), "to": str(dst_path), "overwrote": overwrote}
    verb = "moved" if move else "copied"
    if move:
        written = _written(dst_path, key)
        if written is None or _fingerprint(written) != expected:
            ctx.wrote("copied", key, dst_path, final.value, dst, "verify_failed", src_path)
            raise OpError("verify_failed",
                          f"{key} was written to {dst_path} but did not read back the same, "
                          f"so {src_path} was left as it was", source_kept=True, **data)  # fmt: skip
        removed = _rewrite(src.text, [a for a in src.assignments if a.key == key], None)
        try:
            _write_atomic(src_path, _encode(src, removed), _mode(src_path))
        except OSError:
            ctx.wrote("copied", key, dst_path, final.value, dst, "source_not_removed", src_path)
            raise OpError("source_not_removed",
                          f"{key} was copied to {dst_path}, but {src_path} could not be "
                          "rewritten, so the key is in both files", copied=True, **data) from None  # fmt: skip
    ctx.wrote(verb, key, dst_path, final.value, dst, source=src_path)
    if ctx.on_value and not _public(src_path, key, ctx):
        ctx.on_value(key, final.value)
    return f"{verb} {key} from {src_path} to {dst_path}", data


def _written(path: Path, key: str) -> Assignment | None:
    """`key` as the file has it right after mi wrote it; None too if it can't be read, since
    the value was written all the same."""
    try:
        return read_env_file(path).final(key)
    except (EnvFileError, OSError):
        return None


def _move(args, ctx: _Ctx):
    return _copy(args, ctx, move=True)


def _set(args, ctx: _Ctx):
    key = _key(args)
    overwrite = _overwrite(args)
    path = _target(_arg(args, "from"), ctx)
    _ask_entries([path], "set", str(path), ctx)  # before reading it
    env = _existing(path)
    text, overwrote = _with_line(env, key, f"{key}=", overwrite)  # checks key_exists early
    _check_git(path)
    plan = {"op": "set", "key": key, "to": str(path), "overwrites": overwrote}
    _confirm(plan, key, [path], ctx)
    from mi_bot.confirm import PromptCancelled

    try:
        value = ctx.prompt_value(key, str(path)) if ctx.prompt_value else None
    except PromptCancelled:
        raise OpError("cancelled", "the value dialog was cancelled or timed out; nothing "
                      "was written") from None  # fmt: skip
    if value is None:
        raise OpError("no_prompt", "no way to ask for the value here. The user can enter it in a terminal on "
                      f"the machine mi runs on: {set_by_hand(path, key, overwrite=overwrite)}", status="needs_user")  # fmt: skip
    if not isinstance(value, str):
        raise OpError("no_prompt", "the prompt gave no value", status="needs_user")
    if not value:  # Enter alone, twice: a key that is there and has no value helps nobody
        raise OpError(
            "empty_value", "nothing was typed, so nothing was written", status="needs_user"
        )
    _still_open([path], ctx)
    form = _safe_form(key, value)
    if form is None:
        raise OpError("no_safe_form", "that value can't be written in a form that python-dotenv, "
                      "docker compose, Node and godotenv all read the same; nothing was written")  # fmt: skip
    _unchanged(path, env)
    text, overwrote = _with_line(env, key, f"{key}={form}", overwrite)
    expected = _digest(json.dumps({"mi": value, "node": value, "go": value}))
    _check_written(text, path, key, None, value)
    _write_atomic(path, _encode(env, text), _mode(path))
    written = _written(path, key)
    if written is None or _digest(json.dumps(_three(written))) != expected:
        ctx.wrote("set", key, path, value, env, "verify_failed")
        raise OpError(
            "verify_failed", f"{key} was written to {path} but did not read back the same"
        )
    mark = ctx.wrote("set", key, path, value, env)
    if ctx.on_value and not _public(path, key, ctx):
        ctx.on_value(key, value)
    data = {"key": key, "file": str(path), "overwrote": overwrote}
    if mark:  # of a value the user just typed: one read from a file would let a caller test
        data["fingerprint"] = mark  # guesses at it, as compare would (B1)
    return f"set {key} in {path}", data


MAX_FILL = 20  # dialogs in one fill


class _Skipped(Exception):
    """The user left the field empty: this key stays missing, and the next one is asked."""


def _fill(args, ctx: _Ctx):
    """Ask for each value the example file names and this one lacks, or has blank as a copy
    of the example does, and write it as `set` does (ask-for-a-key K5). The example is read
    for its names: whoever wrote it may be the caller, so its values are used only with
    `defaults`, which no agent can pass."""
    path, example = _target(_arg(args, "from"), ctx), _file(_arg(args, "example"), ctx)
    both = path.exists() and example.exists()
    if path == example or (both and os.path.samefile(path, example)):
        raise OpError("same_file", "the file and its example are the same file")
    _ask_entries([path, example], "fill", str(path), ctx)
    ctx = replace(ctx, confirm_entry=lambda *a: True)  # asked just now, for all of them
    model = read_env_file(example)

    def blank(file: EnvFile | None, key: str) -> bool:
        found = file.final(key) if file else None
        return found is None or not (found.value or found.problem)

    env = _existing(path)
    missing = [key for key in model.keys() if blank(env, key)]
    done: list[str] = []

    def told() -> dict[str, Any]:
        try:
            now = _existing(path)
            left = [key for key in missing if blank(now, key)]
        except (EnvFileError, OSError):  # an editor broke it meanwhile, or the disk did
            left = [key for key in missing if key not in done]
        return {"file": str(path), "example": str(example), "set": done, "still_missing": left,
                "in_example": [key for key in left if not blank(model, key)]}  # fmt: skip

    asked = missing[:MAX_FILL]
    for n, key in enumerate(asked, 1):
        given = model.final(key)
        if args.get("defaults") is True and not blank(model, key) and not given.problem:
            ask = _always(given.value)
        else:
            ask = _or_skip(ctx.prompt_value, f" ({n} of {len(asked)}; leave it empty to skip)")
        try:
            with _LOCK:
                env = _existing(path)  # as it is now: an editor may be open on it too
                if not blank(env, key):
                    continue
                there = env is not None and env.final(key) is not None  # blank: nothing to lose
                _set({"from": str(path), "key": key, "overwrite": there},
                     replace(ctx, prompt_value=ask))  # fmt: skip
            done.append(key)
        except _Skipped:
            continue
        except (OpError, SecretError, OSError) as exc:  # stop here: a cancel means all of it
            got = f"; set before that: {', '.join(done)}" if done else ""
            code, why = getattr(exc, "code", None), str(exc)
            if code is None:
                code, why = "os_error", f"couldn't write it ({faults.why(exc)})"
            raise OpError(code, f"{key}: {why}{got}", status="needs_user", **told()) from None
    data = told()
    left = f"; still missing: {', '.join(data['still_missing'])}" if data["still_missing"] else ""
    return f"set {len(done)} of {len(missing)} missing key(s) in {path}{left}", data


def _always(value: str) -> PromptValue:
    return lambda key, file: value


def _or_skip(prompt: PromptValue | None, progress: str) -> PromptValue | None:
    def ask(key: str, file: str) -> str | None:
        value = prompt(key, file + progress)
        if value == "":
            raise _Skipped()
        return value

    return ask if prompt else None


_OPS = {"keys": _keys, "compare": _compare, "copy": _copy, "move": _move, "set": _set,
        "fill": _fill}  # fmt: skip


# ---------------------------------------------------------------------------- pieces


def _arg(args, name: str) -> str:
    value = args.get(name)
    if not isinstance(value, str) or not value.strip():
        raise OpError("bad_args", f"`{name}` must name a file")
    return value


def _key(args) -> str:
    key = args.get("key")
    if not isinstance(key, str) or not _KEY.fullmatch(key):
        raise OpError("bad_key", "`key` must be a variable name such as API_KEY")
    return key


def _overwrite(args) -> bool:
    value = args.get("overwrite", False)
    if not isinstance(value, bool):
        raise OpError("bad_args", "`overwrite` must be true or false")
    return value


def _absolute(given: str, cwd: str | None) -> Path:
    path = Path(given).expanduser()
    if not path.is_absolute():
        if not cwd:
            raise OpError(
                "relative_path_needs_cwd", "a relative path needs the working directory (cwd)"
            )
        base = Path(cwd).expanduser()
        if not base.is_absolute():  # else it would resolve against mi's own directory
            raise OpError("cwd_not_absolute", "cwd must be an absolute path")
        path = base / path
    return path


def entry_collision(name: str, cwd: str | None, config: Config) -> Path | None:
    """What else a bare entry name could mean where the request runs: a path in the cwd
    called NAME, .env.NAME or NAME.env ("to staging" beside a .env.staging), unless it is
    the entry's own file. None when the name can only mean the entry."""
    if not cwd or name not in config.envfiles:
        return None
    own = entry_path(config.envfiles[name])
    for local in (name, f".env.{name}", f"{name}.env"):
        path = Path(cwd).expanduser() / local
        if os.path.lexists(path) and not same_file(path, own):
            return path
    return None


def _given(given: str, ctx: _Ctx) -> Path:
    """The path a `from` or `to` names. A bare word that is an [envfiles] entry's name names
    that entry's file (spec.md D2). If the cwd holds something the word could mean as well,
    neither is guessed: only the user can say which, so it needs the user."""
    spec = ctx.config.envfiles.get(given)  # entry names are bare: [a-z][a-z0-9_]*
    if spec is None:
        return _absolute(given, ctx.cwd)
    other = entry_collision(given, ctx.cwd, ctx.config)
    if other is not None:
        raise OpError("ambiguous_file", f"{given} could be [envfiles.{given}] "
                      f"({entry_path(spec)}) or {other}; the request must say which, by "
                      "writing that path", status="needs_user")  # fmt: skip
    return entry_path(spec)


def _given_name(given: str, ctx: _Ctx) -> str:
    """The file name a `from` stands for: an entry's file's own name, else the path's."""
    spec = ctx.config.envfiles.get(given)
    return entry_path(spec).name if spec is not None else Path(given).name


def _file(given: str, ctx: _Ctx) -> Path:
    """An existing env file, symlinks resolved, of an env-file name or configured."""
    path = Path(os.path.realpath(_given(given, ctx)))
    _check_shape(path, ctx)
    return path


def _target(given: str, ctx: _Ctx) -> Path:
    """A file to write, which may not exist yet: its directory must."""
    path = Path(os.path.realpath(_given(given, ctx)))
    if not path.parent.is_dir():
        make = "" if os.path.lexists(path.parent) else make_folder(path.parent)
        # a path with a ' is left out: quoting would respell it, and the scrubber, which looks
        # for a secret as it is written, could miss one in it
        raise OpError("no_such_directory", f"{path.parent} is not a directory" + (
            f". To create it: {make}" if make and "'" not in str(path) else ""))  # fmt: skip
    _check_shape(path, ctx)
    return path


def make_folder(folder: Path) -> str:
    """The shell command that makes a private folder; "" on Windows, where there's no such one."""
    return "" if os.name == "nt" else f"mkdir -p -m 700 {shlex.quote(str(folder))}"


def windows_word(target: str) -> str:
    """FILE#KEY for a command pasted into cmd or PowerShell. In double quotes both take these
    characters as they are. One either might expand or end the quote at (% $ ` and quotes of
    any kind) can't be written for both, so the user fills that path in."""
    return f'"{target}"' if re.fullmatch(r"[\w \\/:.#&()'~@=+,;\[\]{}-]+", target) else "FILE#KEY"


def set_command(mi: str, path: Path, key: str, *, overwrite: bool = False) -> str:
    """The shell command that asks the user for `key` and puts it in `path`, whatever is there
    now: it makes a missing folder, and replaces a key that has no value. `overwrite`: one that has
    a value too."""
    make = "" if os.path.lexists(path.parent) else make_folder(path.parent)
    try:
        values = [a.value for a in read_env_file(path).assignments if a.key == key]
    except (SecretError, OSError):
        values = []
    empty = bool(values) and not values[-1]  # never offer to replace a key that has a value
    words = [*shlex.split(mi), "envfile", "set", *(["--overwrite"] if overwrite or empty else []),
             f"{path}#{key}"]  # fmt: skip
    if os.name == "nt":
        return " ".join([*words[:-1], windows_word(words[-1])])
    return (f"{make} && " if make else "") + shlex.join(words)


def set_by_hand(path: Path, key: str, *, overwrite: bool) -> str:
    """`set_command` for a result, which is scrubbed. A path with a ' is left out, as in `_target`."""
    from mi_bot.launch import mi_shell

    if "'" in str(path):
        return f"{mi_shell()} envfile set {'--overwrite ' * overwrite}'FILE#{key}'"
    return set_command(mi_shell(), path, key, overwrite=overwrite)


def _source(args, ctx: _Ctx) -> Path:
    return _file(_arg(args, "from"), ctx)


def _destination(args, src: Path, ctx: _Ctx) -> Path:
    given = _arg(args, "to")
    path = _given(given, ctx)
    if given not in ctx.config.envfiles and path.is_dir():  # "to ../api": the source's name there
        path = path / _given_name(_arg(args, "from"), ctx)
    return _target(str(path), ctx)


def _check_shape(path: Path, ctx: _Ctx) -> None:
    if not (_ENV_NAME.match(path.name) or any(same_file(path, c) for c in ctx.configured)):
        raise OpError("not_an_env_file", f"{path.name} is not an env file (.env, .env.*, *.env)")


def _existing(path: Path) -> EnvFile | None:
    if not path.exists():
        return None
    env = read_env_file(path)
    if not env.newline:
        raise OpError(
            "mixed_line_endings", f"{path} mixes CRLF and LF line endings; mi won't rewrite it"
        )
    return env


def _unchanged(path: Path, before: EnvFile | None) -> None:
    """Refuse to write text read before a wait if the file changed meanwhile."""
    now = _existing(path) if path.exists() else None
    same = (before is None and now is None) or (
        before is not None and now is not None
        and (before.text, before.bom, before.newline) == (now.text, now.bom, now.newline)
    )  # fmt: skip
    if not same:
        raise OpError("changed_meanwhile", f"{path} changed while mi waited; nothing was "
                      "written, so run it again")  # fmt: skip


def _with_line(env: EnvFile | None, key: str, line: str, overwrite: bool) -> tuple[str, bool]:
    """The file's text with `line` added, or put where the key's last assignment was."""
    text = env.text if env else ""
    existing = [a for a in env.assignments if a.key == key] if env else []
    if existing:
        if not overwrite:
            raise OpError("key_exists", f"{key} is already in the destination")
        return _rewrite(text, existing, line), True
    sep = "" if not text or text.endswith("\n") else "\n"
    return f"{text}{sep}{line}\n", False


def _rewrite(text: str, assignments: list[Assignment], line: str | None) -> str:
    """Remove `assignments` from `text`; put `line` where the last one was, if given."""
    out, pos = [], 0
    for i, a in enumerate(assignments):
        out.append(text[pos : a.start])
        if line is not None and i == len(assignments) - 1:
            out.append(line + "\n")
        pos = a.end
    out.append(text[pos:])
    return "".join(out)


def _three(a: Assignment) -> dict[str, str]:
    r = readings_of(a)
    return {"mi": r["mi"], "node": r["node"], "go": r["go"]}


def _fingerprint(a: Assignment) -> str:
    return _digest(json.dumps(readings_of(a), sort_keys=True))


def _digest(value: str | None) -> str:
    return hashlib.sha256((value or "").encode("utf-8")).hexdigest()


def _check_written(text: str, path: Path, key: str, fingerprint: str | None, value=None) -> None:
    """The new text must read back exactly, before anything is written."""
    try:
        after = parse_env_text(text, path).final(key)
    except EnvFileError:
        after = None
    if after is None or after.problem or after.strict_problem:
        raise OpError("no_safe_form", f"{key} would not read back the same; nothing was written")
    if fingerprint is not None and _fingerprint(after) != fingerprint:
        raise OpError("no_safe_form", f"{key} would not read back the same; nothing was written")
    if value is not None and set(_three(after).values()) != {value}:
        raise OpError("no_safe_form", f"{key} would not read back the same; nothing was written")


def _safe_form(key: str, value: str) -> str | None:
    """The first way of writing `value` that mi, Node's dotenv and godotenv all read back as
    `value`: single quotes, then double quotes. None if neither does."""
    if "\r" in value or "\0" in value:
        return None
    double = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    for form in (f"'{value}'", f'"{double}"'):
        try:
            items = list(_dotenv_scan(f"{key}={form}\n"))
        except SecretError:
            continue
        if len(items) != 1 or not isinstance(items[0], Assignment):
            continue
        a = items[0]
        if (
            a.key == key
            and not (a.problem or a.strict_problem)
            and set(_three(a).values()) == {value}
        ):
            return form
    return None


def _encode(env: EnvFile | None, text: str) -> bytes:
    """Back to the file's own form: its line endings and byte-order mark."""
    if env is not None and env.newline == "\r\n":
        text = text.replace("\n", "\r\n")
    return (b"\xef\xbb\xbf" if env is not None and env.bom else b"") + text.encode("utf-8")


def _mode(path: Path) -> int | None:
    try:
        return path.stat().st_mode & 0o7777
    except FileNotFoundError:
        return None


def _write_atomic(path: Path, data: bytes, mode: int | None = None) -> None:
    """Write beside the file and rename over it, so a reader sees the old file or the new
    one. The temp file is 0600 and named <name>.mi-tmp-*, so a stale one is recognisable."""
    _sweep(path.parent)
    fd, tmp = tempfile.mkstemp(prefix=path.name + _TEMP_MARK, dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if mode is not None:
            os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _sweep(directory: Path) -> None:
    """Remove temp files a crash left behind. Only old ones: another mi process may be
    writing this directory right now."""
    now = time.time()
    try:
        entries = list(directory.iterdir())
    except OSError:
        return
    for entry in entries:
        if _TEMP_MARK in entry.name:
            try:
                if now - entry.stat().st_mtime > _STALE_SECONDS:
                    entry.unlink()
            except OSError:
                continue


def _git_binary() -> str | None:
    return shutil.which("git")


def _check_git(path: Path) -> None:
    """Refuse a destination git would commit: tracked under its name in any letter case, or
    in a work tree and not ignored.

    git is always asked, with GIT_* removed (an inherited GIT_DIR would answer for another
    repo) and core.fsmonitor off (it runs a command from the repo's config). Where a .git
    directory or file (a linked worktree) is found, anything but a clear answer fails closed.
    """
    directory = path.parent
    dotgit = any((p / ".git").exists() for p in (directory, *directory.parents))
    unavailable = OpError("git_unavailable", f"{directory} is in a git repository, but git "
                          "couldn't say whether it would commit the file, so nothing was written")  # fmt: skip
    git = _git_binary()
    if git is None:
        if dotgit:
            raise unavailable
        return
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}

    def run(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [git, "-c", "core.fsmonitor=false", "-C", str(directory), *args],
            capture_output=True, text=True, env=env, stdin=subprocess.DEVNULL,
            timeout=_GIT_SECONDS, check=False,
        )  # fmt: skip

    try:
        inside = run("rev-parse", "--is-inside-work-tree")
        if inside.returncode != 0 or inside.stdout.strip() != "true":
            if dotgit:
                raise unavailable
            return
        # In any letter case, read literally: on a case-insensitive disk (macOS, Windows)
        # .env.EXAMPLE is the tracked .env.example, while ls-files matches case by case.
        # A twin of a tracked name on a case-sensitive disk is refused too: one rule on every
        # OS. A git without this pathspec magic exits 128, so nothing is written.
        tracked = run("ls-files", "--error-unmatch", "--", f":(literal,icase){path.name}")
        if tracked.returncode == 0:
            raise OpError("would_commit", f"git tracks {path} (in some letter case), so a secret "
                          "written there would be committed")  # fmt: skip
        if tracked.returncode != 1:
            raise unavailable
        ignored = run("check-ignore", "-q", "--", path.name)
        if ignored.returncode == 1:
            raise OpError("would_commit", f"{path} is not ignored by git, so `git add` would commit "
                          "it; add it to .gitignore first")  # fmt: skip
        if ignored.returncode != 0:
            raise unavailable
    except (OSError, subprocess.TimeoutExpired):
        raise unavailable from None


def _entries(paths: list[Path], ctx: _Ctx) -> list[str]:
    """Every [envfiles] entry whose file one of these is, once each (more than one only
    when a link made since the config loaded joined two entries' files)."""
    found = (
        name
        for path in paths
        for name, spec in ctx.config.envfiles.items()
        if same_file(path, entry_path(spec))
    )
    return list(dict.fromkeys(found))


def _ask_entries(paths: list[Path], op: str, to: str, ctx: _Ctx) -> None:
    """Any operation on the file of an [envfiles] entry with confirm, reached by any path,
    asks first, naming the entry (D9b), before the file is read. The model's tool memoizes
    the answer per task through the broker, so HTTP use and operations share one yes.

    An entry whose file isn't its own any more (another entry's, or a dotenv:// secret's,
    through a link made since the config loaded) refuses the operation, as a task's read
    does: asking one entry's dialog for a file two entries share would skip the other's."""
    _still_open(paths, ctx)
    names = _entries(paths, ctx)
    for name in names:
        check_alone(ctx.config, name)  # env_file_overlap
    for name in names:
        if ctx.config.envfiles[name].confirm:
            _ask(name, op, to, ctx, ctx.confirm_entry)
            _still_open(paths, ctx)


def _still_open(paths: list[Path], ctx: _Ctx) -> None:
    """Raise Locked if one of these files is of an entry, or has the key or URL of a `dotenv://` secret or database, that is locked, whichever
    key of it is asked for; or if everything is. Before a file is read, and after each question."""
    from mi_bot.secrets.stores import parse_dotenv_ref

    if ctx.uses is None:
        return
    names = _entries(paths, ctx)
    for name, spec in {**ctx.config.secrets, **ctx.config.databases}.items():
        if spec.ref.startswith("dotenv://"):
            with contextlib.suppress(SecretNotFound):
                file = parse_dotenv_ref(spec.ref)[0]
                names += [name] if any(same_file(file, path) for path in paths) else []
    ctx.uses.may(names)


def _no_widening(src: Path, key: str, dst: Path, ctx: _Ctx) -> None:
    """A dotenv:// secret's key never goes into an [envfiles] entry's file: as NAME.KEY it
    would go wherever the entry's keys may, past the secret's own allow_urls and confirm.
    Configured secrets keep their guarantees whatever the model does (D1's scope)."""
    from mi_bot.secrets.stores import parse_dotenv_ref

    entry = entry_of(ctx.config, dst)
    if entry is None:
        return
    for name, spec in ctx.config.secrets.items():
        if spec.scheme != "dotenv":
            continue
        try:
            file, k = parse_dotenv_ref(spec.ref)
        except SecretNotFound:
            continue
        if k == key and same_file(file, src):
            raise OpError(
                "widens_secret",
                f"{key} in {src} is the secret [secrets.{name}]; in [envfiles.{entry}]'s file it "
                f"would go wherever {entry}'s keys may, so it wasn't copied",
            )


def _public(path: Path, key: str, ctx: _Ctx) -> bool:
    """Whether `key` is in the public_keys of the [envfiles] entry whose file `path` is:
    its value isn't secret, so it isn't registered (and stays readable)."""
    entry = entry_of(ctx.config, path)
    return entry is not None and key in ctx.config.envfiles[entry].public_keys


def _ask(label: str, op: str, to: str, ctx: _Ctx, ask: Confirm | None = None) -> None:
    from mi_bot import confirm

    if ask is None:
        ask = ctx.os_confirm or confirm.os_confirm
    # an agent may have named a folder to look like the dialog's text
    if not (confirm.plain(to) and confirm.fits(confirm.message(label, f"envfile {op}", to))):
        raise OpError(
            "bad_path", "the path is too long for a dialog, or holds characters one can't show"
        )
    answer = ask(label, f"envfile {op}", to)
    if answer is None:
        raise OpError("needs_confirmation", "this operation needs confirmation, but no dialog "
                      "is available", status="needs_user")  # fmt: skip
    if not answer:
        # the user said no: the task ends, as a denied secret use does, rather than letting
        # the model try again and raise the same dialog
        raise OpError("confirmation_denied", "the user did not approve this operation",
                      status="needs_user")  # fmt: skip


def _confirm(plan: dict, key: str, paths: list[Path], ctx: _Ctx) -> None:
    """Ask before writing: by OS dialog when the config says to (confirm_all, or a dotenv://
    secret with confirm on this file and key), then the caller's own question, if any. An
    [envfiles] entry's confirm was asked before the files were read (_ask_entries)."""
    from mi_bot.secrets.stores import parse_dotenv_ref

    if ctx.config.security.confirm_all:
        # before every write, never remembered: named by the entries it touches, else the key
        _ask(", ".join(_entries(paths, ctx)) or key, plan["op"], plan["to"], ctx)
    wanted = False
    for spec in ctx.config.secrets.values():
        if spec.confirm and spec.scheme == "dotenv":
            try:
                file, k = parse_dotenv_ref(spec.ref)
            except SecretNotFound:
                continue
            wanted = wanted or (k == key and any(same_file(file, p) for p in paths))
    if wanted and not ctx.config.security.confirm_all:  # asked just above
        _ask(key, plan["op"], plan["to"], ctx)
    if ctx.confirm_write is not None:
        answer = ctx.confirm_write(plan)
        if answer is None:
            raise OpError("needs_confirmation", "writes ask first; there is no terminal to ask "
                          "on, so pass --yes to allow them", status="needs_user")  # fmt: skip
        if answer is not True:
            raise OpError("denied", "the write was declined")
    _still_open(paths, ctx)
