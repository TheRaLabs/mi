"""`mi hook claude-code`: hide the keys in what a tool of Claude Code printed, before Claude reads it
(docs/sdlc/leaks/spec.md H2, and docs/sdlc/validated-gaps/spec.md D3).

Claude Code runs this after a tool, with what happened as JSON on stdin, and waits for the answer. So
it imports little, and start.py gets here without the rest of mi. It reads no secret and no config,
and it uses no network: it knows a key only by its format, or by a label before it.

It catches accidents. A command that fails doesn't come through here at all, and a key that looks
like nothing known isn't seen. hookcli.py turns it on and says so.
"""

from __future__ import annotations

import contextlib
import json
import re
import sys
from collections import Counter
from typing import Any

from mi_bot import keyshapes
from mi_bot.scrub import _LABELLED, REDACTED, labelled_key

# Claude took the word for what the file says, in a test. It would have written it over the key.
NOTE = ("mi, a tool on this computer, put {redacted} in place of {keys} in this result. The real "
        "output or file has the real value there, so don't write {redacted} back over it. The key can still "
        "be used through mi.")  # fmt: skip


# scrub.py's pattern, with a limit on the tags between a label and its value: "<token><token>..." was
# read again to its end from each of them
TAGS = r"(?:<[A-Za-z/][^<>]{0,40}>\s*)*"
_LABEL = re.compile(_LABELLED.pattern.replace(TAGS, r"(?:<[A-Za-z/][^<>]{0,40}>\s{0,40}){0,8}"))


def hide(text: str, hits: Counter) -> str:
    """`text` without the keys of a known format, and without what stands after a label such as
    "API key:" and reads as one. Not the scrubber's third rule, for what only looks random: it fired
    on 13% of real output, where these two do on 1%."""
    data, kept, last = text.encode("utf-8", "surrogatepass"), [], 0
    for one in keyshapes.find(data):
        kept += (data[last : one.start], REDACTED.encode())
        last = one.end
        hits["prefix"] += 1
    if kept:
        text = (b"".join(kept) + data[last:]).decode("utf-8", "surrogatepass")
    out, end = [], 0
    for match in _LABEL.finditer(text):
        value = match["value"].rstrip(".:!?")
        if text[match.end() : match.end() + 1] in ("(", "[") or not labelled_key(value):
            continue  # token = tokens[0] is code, and "the token is valid" a sentence
        start = match.start("value")
        out += (text[end:start], REDACTED)
        end = start + len(value)
        hits["label"] += 1
    return "".join(out) + text[end:]


def _within(answer: Any, hits: Counter) -> Any:
    """The same answer, in the same shape: Claude Code drops one of another shape."""
    if isinstance(answer, str):
        return hide(answer, hits)
    if isinstance(answer, dict):
        return {key: _within(value, hits) for key, value in answer.items()}
    if isinstance(answer, list):
        return [_within(value, hits) for value in answer]
    return answer


def run() -> int:
    """If it fails, the answer goes on as it was, and the user is told (R3.4): a hook that held
    everything back would break every command."""
    hits: Counter = Counter()
    try:
        event = json.loads(sys.stdin.buffer.read())
        answer = _within(event["tool_response"], hits)
        if hits:
            count = sum(hits.values())
            keys = f"{count} key{'s' * (count > 1)}"
            sys.stdout.write(json.dumps({
                "systemMessage": f"mi hid {keys} in what this tool returned",
                "hookSpecificOutput": {
                    "hookEventName": event["hook_event_name"],
                    "updatedToolOutput": answer,
                    "additionalContext": NOTE.format(keys=keys, redacted=REDACTED),
                },
            }))  # fmt: skip
            sys.stdout.flush()
    except Exception as exc:  # noqa: BLE001 - the class only: a message may quote the output
        print(f"mi could not look for keys in this ({type(exc).__name__}), so Claude got it as it was",
              file=sys.stderr)  # fmt: skip
        return 1
    if hits:
        from mi_bot.log import get_log

        with contextlib.suppress(OSError):  # hidden all the same
            get_log().event("scrub_redaction", count=sum(hits.values()), kinds=sorted(hits))
    return 0
