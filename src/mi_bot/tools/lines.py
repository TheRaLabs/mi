"""An agent's words as one line (docs/sdlc/ssh/spec.md S2, S3, S11): what a shell on a server is sent,
and what `allow_lines` and `deny_lines` judge, for a command there or here.

`allow_args` looks at each argument alone, so it can't say "get pods, but not get secrets". A line can,
and since every word that needs it is quoted, a pattern also sees where each one ends."""

from __future__ import annotations

import re
from collections.abc import Iterable

from mi_bot.config import CommandSpec
from mi_bot.tools.base import ToolError

# zsh reads a leading = as a program's path, and older versions of fish a leading % as a process
_PLAIN = re.compile(r"(?![=%])[A-Za-z0-9_@%+=:,./-]+")
_APART = {"'": r"\'", "\\": r"\\", "!": r"\!"}


def quoted(word: str) -> str:
    """`word` so that it stays one word, as it is, in each shell a Unix account may have. shlex.quote
    is for a POSIX one: between its single quotes fish still reads a backslash, so a word that ends in one
    would open the next word to it, and tcsh reads a `!`. Those go outside the quotes, escaped."""
    if _PLAIN.fullmatch(word):
        return word
    parts = re.findall(r"['\\!]|[^'\\!]+", word)
    return "".join(_APART.get(part) or f"'{part}'" for part in parts) or "''"


def line_of(words: Iterable[str]) -> str:
    return " ".join(map(quoted, words))


def must_ask(spec: CommandSpec, line: str) -> bool:
    """Whether the command's rules leave this line to the user. Raises ToolError for one they refuse."""
    if any(re.search(p, line) for p in spec.deny_lines):
        raise ToolError("line_not_allowed", f"not allowed: {spec.name} refuses {_shown(line)}")
    if not spec.allow_lines or any(re.fullmatch(p, line) for p in spec.allow_lines):
        return False
    if spec.ask_other:
        return True
    allowed = "  or  ".join(spec.allow_lines)
    raise ToolError("line_not_allowed", f"not allowed: {_shown(line)}. The whole line, with each argument "
                    f"quoted as it is here, must match one of these: {allowed}")  # fmt: skip


def _shown(line: str) -> str:
    return line[:300] + ("..." if len(line) > 300 else "") if line else "no arguments"
