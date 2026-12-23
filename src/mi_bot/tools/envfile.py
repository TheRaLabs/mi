"""envfile: the local model's way to the env-file operations (keys, compare, copy, move, set).

The model picks the operation and copies the key and the paths from the request. Before
anything is written, deterministic checks make sure the guess is grounded in what the user
asked (docs/sdlc/env-file-commands/part1-spec.md, P19). The user decided these features face
no adversary (D1), so the checks are against a small model's mistakes: a key, a file, a
direction or an overwrite the request never mentioned. A refused call writes nothing and
tells the model what to fix.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from mi_bot import envfiles
from mi_bot.secrets.base import SecretError
from mi_bot.tools.base import Catalog, Tool, ToolContext, ToolError

WRITES = ("copy", "move", "set")
# A task that names an env file; only then is the tool offered (it costs context)
MENTIONS = re.compile(
    r"(?<![\w.])\.env\b|[\w-]\.env\b|\benv[ -]?files?\b|\bdotenv\b", re.IGNORECASE
)


def names_an_env_file(task: str, config) -> bool:
    """Whether the task names an env file: .env, "env file", dotenv, or an [envfiles]
    entry's name as a word (spec.md E2). Not inside a path or a dotted name: "myapp" in
    "../myapp/x" or "myapp.KEY" is not the entry's file."""
    if MENTIONS.search(task):
        return True
    return any(names_entry(task, name) for name in config.envfiles)


def names_entry(task: str, name: str) -> bool:
    """Whether the task names the [envfiles] entry `name` as a word, in any case."""
    # a sentence's closing dot ends the word; a dot before a word makes it dotted
    return bool(re.search(rf"(?<![\w./~-]){re.escape(name)}(?![\w/-]|\.\w)", task, re.IGNORECASE))


_OVERWRITE = re.compile(r"\b(?:overwrit\w*|replac\w*)\b", re.IGNORECASE)
# A write must be the one the request asks for: asked to move a key the file lacked, the 4B
# model chose `set`, which opened a dialog for a value (eval, 2026-12-16)
_VERBS = {
    "move": re.compile(r"\b(?:move|moves|moving|mv|relocate|transfer)\b", re.IGNORECASE),
    "copy": re.compile(r"\b(?:copy|copies|copying|cp|duplicate)\b", re.IGNORECASE),
    "set": re.compile(r"\b(?:set|sets|setting|add|adds|adding|create|put|store|enter|change|"
                      r"update|write)\b", re.IGNORECASE),
}  # fmt: skip
# A read the request asks for, by its words: a repeat of one may finish the task (B2)
_READS = {
    "keys": re.compile(r"\b(?:list|lists|listing|show|shows|showing|names)\b|"
                       r"\b(?:which|what)\s+(?:keys|variables|names)\b", re.IGNORECASE),
    "compare": re.compile(r"\b(?:compar\w*|diff\w*|same|match\w*)\b", re.IGNORECASE),
}  # fmt: skip
_STRIP = "\"'`()[]{}<>,;:!?"
MIN_REGISTERED = 4  # F2: a value of 4 or more characters is secret


class NeedsUser(SecretError):
    """A step that needs the user: no terminal to ask on, or no dialog for a value."""

    needs_user = True

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class EnvFileTool(Tool):
    name = "envfile"
    description = (
        "Work with .env files without seeing their values: list keys, compare two files, "
        "copy or move one key to another file or folder, or set a key (the user types the "
        "value). Copy the key and paths exactly as the task writes them. Examples: "
        '"move API_KEY in .env to ../api" -> {"op": "move", "key": "API_KEY", "from": ".env", '
        '"to": "../api"}; "copy DB_URL from .env.local to .env.test" -> {"op": "copy", '
        '"key": "DB_URL", "from": ".env.local", "to": ".env.test"}; "compare .env and '
        '.env.example" -> {"op": "compare", "from": ".env", "to": ".env.example"}; "list the '
        'keys in .env" -> {"op": "keys", "from": ".env"}; "set TOKEN in .env" -> {"op": '
        '"set", "key": "TOKEN", "from": ".env"}.'
    )
    accepts_secrets = False  # it never gets a secret from the broker; values stay in files

    def schema(self, catalog: Catalog) -> dict[str, Any]:
        """One branch per operation, each requiring what it needs, so constrained decoding
        can't drop a destination (the 4B model left `to` out of a move). `overwrite` is
        offered only when the task asks to overwrite or replace: unasked, the model added it."""
        path = {"type": "string", "maxLength": 500}
        key = {"type": "string", "maxLength": 128, "pattern": "^[A-Za-z_][A-Za-z0-9_]*$"}
        asked = _asks_overwrite(catalog.task or "")

        def branch(op: str, fields: list[str]) -> dict[str, Any]:
            props: dict[str, Any] = {"op": {"const": op}}
            for name in fields:
                props[name] = key if name == "key" else path
            if asked and op in WRITES:
                props["overwrite"] = {"type": "boolean"}
            return {"type": "object", "properties": props, "required": ["op", *fields],
                    "additionalProperties": False}  # fmt: skip

        return {
            "anyOf": [
                branch("move", ["key", "from", "to"]),
                branch("copy", ["key", "from", "to"]),
                branch("keys", ["from"]),
                branch("compare", ["from", "to"]),
                branch("set", ["key", "from"]),
            ]
        }

    def finishes_on_repeat(self, args: dict[str, Any], ctx: ToolContext) -> bool:
        # a write ran only once grounded in the request (P19). A read is grounded here: the
        # read the request asks for, on the files it names, so a keys or compare the model
        # chose for a task that asked for something else doesn't end that task as done.
        if args.get("op") in WRITES:
            return True
        return _read_asked(args, ctx)

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        state = ctx.state
        op = args["op"]
        record: list = state.setdefault("envfile_ops", [])
        allowed = state.get("allowed_envfile_ops")
        if allowed is None:  # not told: as for an agent
            allowed = ctx.config.security.agent_envfile_ops
        if op not in allowed:
            # off for this caller (B1): before grounding, reading or writing anything. The
            # task ends needing the user, with the setting named, not a model's next guess.
            record.append({"op": op, "outcome": "agent_op_off"})
            raise NeedsUser("agent_op_off", envfiles.off_for_agents(op, ctx.config))
        try:
            if op in WRITES:
                args = _ground(dict(args), state, ctx)
        except ToolError as exc:
            record.append({"op": op, "outcome": exc.code})  # never the model's arguments
            raise

        def register(key: str, value: str) -> None:
            # a file value: redacted, but never part of the literal check (D1, B3), or a
            # moved NODE_ENV=production would make every later URL with that word an error
            if len(value) >= MIN_REGISTERED:
                ctx.scrub_all.add("envfile_value", value, literal=False)
                ctx.scrub_hidden.add("envfile_value", value, literal=False)

        result = envfiles.run_op(
            op, {k: v for k, v in args.items() if k != "op"}, cwd=state.get("cwd"),
            config=ctx.config, prompt_value=state.get("prompt_value") or _dialog,
            confirm_write=state.get("confirm_write"), os_confirm=state.get("os_confirm"),
            on_value=register, confirm_entry=_entry_confirm(ctx), history=state.get("history"),
        )  # fmt: skip
        data = result["data"]
        data.pop("fingerprint", None)  # noise to the local model; `mi history` has it
        if result["status"] == "ok" and ctx.broker is not None:
            # an operation on an [envfiles] entry's file is a use of it, and a write is a use
            # of the key it wrote, NAME.KEY (secrets_unused)
            for path in (data.get(k) for k in ("from", "to", "file", "a", "b")):
                used = envfiles.entry_of(ctx.config, Path(path)) if path else None
                if used is not None:
                    ctx.broker.note_use(f"{used}.{data['key']}" if data.get("key") else used)
        # every operation, by what mi resolved: never a path or key the model wrote
        entry: dict[str, Any] = {"op": op}
        if data.get("key"):
            entry["key"] = data["key"]
        source = data.get("from") or data.get("a") or (data.get("file") if op == "keys" else None)
        target = data.get("to") or data.get("b") or (data.get("file") if op == "set" else None)
        if source:
            entry["from"] = source
        if target:
            entry["to"] = target
        for field in ("from", "to"):  # the entry a resolved path is, from the config (D2)
            named = envfiles.entry_of(ctx.config, Path(entry[field])) if field in entry else None
            if named is not None:
                entry[f"{field}_entry"] = named
        entry["outcome"] = data.get("error", "ok")
        record.append(entry)
        if result["status"] == "needs_user":
            raise NeedsUser(data.get("error", "needs_user"), result["summary"])
        if result["status"] != "ok":
            raise ToolError(data.get("error", "envfile_failed"), result["summary"])
        return {"summary": result["summary"], **data}


def _read_asked(args: dict[str, Any], ctx: ToolContext) -> bool:
    """Whether a keys or compare is the read the request asks for, on the files it names:
    compare when the request says compare (diff, differ, same, match); keys when it asks
    for a listing and no comparison ("which keys differ" is a compare). Each file must be
    one the request writes, resolved as a write's paths are (P19), and a compare's two
    files must differ."""
    task: str = ctx.state.get("task") or ""
    op = args.get("op")
    compares = _asks(_READS["compare"], task)
    if op == "compare":
        asked = compares
    else:  # a listing, and no comparison: "which keys differ" asks to compare
        asked = op == "keys" and _asks(_READS["keys"], task) and not compares
    if not asked:
        return False
    cwd: str | None = ctx.state.get("cwd")
    tokens = _words(task) + list(_strings(ctx.state.get("context") or {}, skip="cwd"))
    resolved = {}
    for t in tokens:
        path = _resolve(t, cwd, ctx.config)
        if path is not None:
            resolved[path] = t
    pairs = _in_pairs(task, cwd)
    files = [args.get("from"), args.get("to")] if op == "compare" else [args.get("from")]
    paths = set()
    for given in files:
        if not isinstance(given, str):
            return False
        try:  # "the .env in ../api" first, as for a write: then .env alone is not it
            token = _in_pair_match(given, pairs, task, cwd, ctx.config)
        except ToolError:
            return False
        if token is None and _match(given, tokens, resolved, cwd, None, ctx.config) is None:
            return False
        paths.add(_resolve(given, cwd, ctx.config))
    return len(paths) == len(files)  # a file compared with itself compared nothing


def _entry_confirm(ctx: ToolContext):
    """An [envfiles] entry's dialog, asked through the broker, so one yes per entry holds
    for the task's HTTP use and operations alike (D9b). Only entry dialogs come here:
    confirm_all's dialog before each write is never remembered."""
    if ctx.broker is None:
        return None
    broker = ctx.broker

    def ask(entry: str, tool: str, destination: str) -> bool | None:
        return broker.ask(entry, tool.replace(" ", "_"), destination)  # logged: identifiers

    return ask


def _dialog(key: str, file: str) -> str | None:
    from mi_bot import confirm

    return confirm.os_secret_prompt(f"Type the value for {key}\nin {file}\n(mi will not show it)")


# ---------------------------------------------------------------------------- grounding


def _ground(args: dict[str, Any], state: dict, ctx: ToolContext) -> dict[str, Any]:
    """Check a write's arguments against the request (P19). Returns them, with the key
    as the file spells it."""
    task: str = state.get("task") or ""
    cwd: str | None = state.get("cwd")
    context_values = [v for v in _strings(state.get("context") or {}, skip="cwd")]
    op = args["op"]
    if not _asks(_VERBS[op], task):
        raise ToolError("ungrounded_op", f"the task does not ask to {op} a key; use the "
                        "operation it asks for, or finish and say what is missing")  # fmt: skip
    if not isinstance(args.get("key"), str):
        raise ToolError("missing_key", "copy, move and set need `key`")
    if op != "set" and not isinstance(args.get("to"), str):
        raise ToolError("missing_to", "copy and move need `to`")
    words = _words(task)
    tokens = words + context_values
    # every word is a token; an [envfiles] entry's name resolves to its file (spec.md E3)
    resolved = {}
    for t in tokens:
        path = _resolve(t, cwd, ctx.config)
        if path is not None:
            resolved[path] = t
    pairs = _in_pairs(task, cwd)
    src_token = _in_pair_match(args["from"], pairs, task, cwd, ctx.config)
    if src_token is None:
        src_token = _match(args["from"], tokens, resolved, cwd, None, ctx.config)
    if src_token is None:
        raise ToolError("ungrounded_path", f"{args['from']!r} is not a file the task names; "
                        "use the path exactly as the task writes it")  # fmt: skip
    if op != "set":
        entry = ctx.config.envfiles.get(args["from"])  # the entry file's own name
        basename = envfiles.entry_path(entry).name if entry else Path(args["from"]).name
        dst_token = _in_pair_match(args["to"], pairs, task, cwd, ctx.config)
        if dst_token is None:
            dst_token = _match(args["to"], tokens, resolved, cwd, basename, ctx.config)
        if dst_token is None:
            raise ToolError("ungrounded_path", f"{args['to']!r} is not a place the task names; "
                            "use the path exactly as the task writes it")  # fmt: skip
        if not _direction_ok(task, src_token, dst_token):
            raise ToolError("ungrounded_direction", "`from` and `to` look swapped: `from` is the "
                            "file the key comes from, as the task says")  # fmt: skip
    if args.get("overwrite") and not _asks_overwrite(task):
        raise ToolError("ungrounded_overwrite", "the task does not ask to overwrite or replace "
                        "a key; leave overwrite out")  # fmt: skip
    args["key"] = _ground_key(args["key"], task, context_values, args["from"], op, cwd, ctx)
    return args


def _ground_key(key: str, task: str, context_values: list[str], source: str, op: str,
                cwd: str | None, ctx: ToolContext) -> str:  # fmt: skip
    """The key as the source file spells it. It must be in the request: verbatim, or in
    another case when exactly one of the source's keys matches ("move stripe_key ...")."""
    verbatim = _word_in(key, task) or key in context_values
    loosely = _word_in(key, task, ignore_case=True) or key.lower() in (
        v.lower() for v in context_values
    )
    ungrounded = ToolError("ungrounded_key", f"{key} is not a key the task names; use the key "
                           "exactly as the task writes it")  # fmt: skip
    if not loosely:
        raise ungrounded
    if op == "set":  # set may create a key: only the exact name the request gives
        if not verbatim:
            raise ungrounded
        return key
    keys = envfiles.key_names_at(source, cwd, ctx.config)  # names only: no dialog
    if key in keys:
        return key
    names = [k for k in keys if k.lower() == key.lower()]
    if len(names) == 1:
        return names[0]
    if verbatim:
        return key  # the operation reports no_such_key
    raise ungrounded


# Anything that negates a word earlier in its clause. Wider than needed on purpose: missing a
# negation costs a value ("I don't want to move it"), seeing one costs a refusal. A clause ends
# at punctuation or a conjunction, so "X isn't in .env.test so copy it" still asks to copy.
_NEGATION = re.compile(
    r"n['\u2019]t\b|\b(?:not|no|never|without|instead of|rather than|avoid\w*)\b", re.IGNORECASE
)
_CLAUSE_END = re.compile(r"[,;!?\n]|\.(?=\s|$)|\b(?:so|and|then|but|because)\b", re.IGNORECASE)
# overwrite destroys a value, so any negation anywhere in the task keeps it unasked, before or
# after the word: "Do not, under any circumstances, overwrite", "overwriting it is not OK"
_ANY_NEGATION = re.compile(
    r"n['\u2019]t\b|\b(?:not|no|never|without|instead of|rather than|avoid\w*|unless|skip\w*|"
    r"only if)\b",
    re.IGNORECASE,
)


def _asks_overwrite(text: str) -> bool:
    return _OVERWRITE.search(text) is not None and _ANY_NEGATION.search(text) is None


def _asks(pattern: re.Pattern, text: str) -> bool:
    """Whether `text` asks for what `pattern` names: a match with no negation before it in
    its clause ("copy it, don't overwrite", "make sure it doesn't overwrite the old one")."""
    for m in pattern.finditer(text):
        start = max((c.end() for c in _CLAUSE_END.finditer(text, 0, m.start())), default=0)
        if not _NEGATION.search(text, start, m.start()):
            return True
    return False


def _word_in(word: str, text: str, ignore_case: bool = False) -> bool:
    """`word` as a whole word: not part of a path or a file name (".env" is no key ENV)."""
    flags = re.IGNORECASE if ignore_case else 0
    pattern = rf"(?<![\w./-]){re.escape(word)}(?![\w/-])"
    return re.search(pattern, text, flags) is not None


def _words(text: str) -> list[str]:
    """Each word of the task, as written and with surrounding quotes and punctuation removed
    (a sentence-final dot too, unless the word is all dots: "to .." stays "..")."""
    out = []
    for word in text.split():
        stripped = word.strip(_STRIP)
        if stripped.endswith(".") and stripped.strip("."):
            stripped = stripped[:-1]
        for w in (word, stripped):
            if w and w not in out:
                out.append(w)
    return out


def _strings(value: Any, skip: str):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            if k != skip:
                yield from _strings(v, skip)
    elif isinstance(value, list | tuple):
        for v in value:
            yield from _strings(v, skip)


def _resolve(given: str, cwd: str | None, config=None) -> str | None:
    entry = config.envfiles.get(given) if config is not None else None
    if entry is not None:
        # a word that is an entry's name stands for its file, unless the cwd holds something
        # it could mean too: then for neither, and only a path the request writes grounds
        if envfiles.entry_collision(given, cwd, config) is not None:
            return None
        return os.path.realpath(envfiles.entry_path(entry))
    path = Path(given).expanduser()
    if not path.is_absolute():
        if not cwd:
            return None
        path = Path(cwd) / path
    return os.path.realpath(path)


def _match(given: str, tokens: list[str], resolved: dict[str, str], cwd: str | None,
           basename: str | None, config=None) -> str | None:  # fmt: skip
    """The request's token `given` stands for: the same text, the same resolved path, or (a
    destination) a token's directory with the source's file name in it. `given` resolves as
    the operation will resolve it: a bare entry name is the entry's file, not a local path."""
    if given in tokens:
        return given
    path = _resolve(given, cwd, config)
    if path is None:
        return None
    if path in resolved:
        return resolved[path]
    if basename and os.path.basename(path) == basename:
        return resolved.get(os.path.dirname(path))
    return None


_STRONG_SOURCE = ("from",)
_STRONG_DESTINATION = ("to", "into", "onto")


# "the .env in ../api": an env file named in a folder
_IN_PAIR = re.compile(r"(?=(\S+)\s+in\s+(\S+))", re.IGNORECASE)


def _clean(word: str) -> str:
    word = word.strip(_STRIP)
    return word[:-1] if word.endswith(".") and word.strip(".") else word


def _in_pairs(task: str, cwd: str | None) -> list[tuple[str, str, str | None]]:
    """(name, folder, resolved folder/name) for each "NAME in FOLDER" whose NAME is an env
    file's name."""
    out = []
    for m in _IN_PAIR.finditer(task):
        name, folder = _clean(m[1]), _clean(m[2])
        if envfiles._ENV_NAME.match(name) and folder:
            out.append((name, folder, _resolve(os.path.join(folder, name), cwd)))
    return out


def _in_pair_match(given: str, pairs: list, task: str, cwd: str | None,
                   config=None) -> str | None:  # fmt: skip
    """A path written as FOLDER/NAME for a "NAME in FOLDER" of the task grounds, standing for
    FOLDER. NAME or FOLDER alone, where the task only writes them inside such a phrase, is
    refused: ".env" would be this directory's file and "../api" would get the source's name."""
    path = _resolve(given, cwd, config)
    for _name, folder, joined in pairs:
        if path is not None and path == joined:
            return folder
    for name, folder, _joined in pairs:
        for part in (name, folder):
            if (given == part or path == _resolve(part, cwd, config)) and _only_in_pairs(
                part, task
            ):
                raise ToolError("ungrounded_path", f"the task says {name} in {folder}: use "
                                f"{folder}/{name}")  # fmt: skip
    return None


def _only_in_pairs(token: str, task: str) -> bool:
    """Whether every place the task writes `token` is inside a "NAME in FOLDER" phrase."""
    found = list(re.finditer(_BEFORE + re.escape(token) + _AFTER, task))
    if not found:
        return False
    for m in found:
        after, before = task[m.end() :], task[: m.start()]
        as_name = envfiles._ENV_NAME.match(token) and re.match(
            r"[\"'`)\]}>]*\s+in\s+\S", after, re.IGNORECASE
        )
        prev = re.search(r"(\S+)\s+in\s+[\"'`(\[{<]*$", before, re.IGNORECASE)
        as_folder = prev is not None and envfiles._ENV_NAME.match(_clean(prev[1]))
        if not (as_name or as_folder):
            return False
    return True


def _direction_ok(task: str, src: str, dst: str) -> bool:
    """Read by the word before each path, then by order. "from" before the source or "to"
    before the destination decides; the other way round is a swap. "in" and "of" decide
    nothing ("the API_KEY in A to the one in B" is read by order). A token that isn't in
    the task text (a context value) can't be judged, and passes."""
    s, d = _position(task, src), _position(task, dst)
    if s < 0 or d < 0:
        return True

    def word_before(i: int) -> str:
        words = [w.strip(_STRIP) for w in task[:i].split()]
        words = [w for w in words if w]
        return words[-1].lower() if words else ""

    ws, wd = word_before(s), word_before(d)
    if ws in _STRONG_DESTINATION or wd in _STRONG_SOURCE:
        return False
    if ws in _STRONG_SOURCE or wd in _STRONG_DESTINATION:
        return True
    return s < d


# A path as a word of the task: after a space, a quote or a bracket, and before one, or
# before punctuation that ends a clause. ".env" is not found inside ".env.local".
_BEFORE = "(?<![^\\s\"'`(\\[{<])"
_AFTER = "(?=[\\s\"'`)\\]}>,;:!?]|\\.(?:\\s|$)|$)"


def _position(task: str, token: str) -> int:
    m = re.search(_BEFORE + re.escape(token) + _AFTER, task)
    if m:
        return m.start()
    return task.find(token)
