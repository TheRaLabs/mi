"""The output scrubber: the last thing every result passes through.

Two layers:

1. Exact matching against every secret used in the task, in each encoding a value tends
   to travel in: raw, JSON-escaped, URL-encoded, hex, and base64 (standard and URL-safe).
   Base64 is matched at all three byte alignments, so a secret is still caught when it
   sits inside a longer blob (e.g. `user:password` in a Basic auth header). Then the same in
   the text as it reads once its escapes are read, whichever letters they are of (escapes.py).
2. A heuristic pass for credential-shaped strings the task never registered: known token
   prefixes and long high-entropy tokens (with a digit, or letters that read as random),
   and any value that reads as a key right after a credential label ("API key: ..."). What an
   agent's next request needs is left alone: names made of words and numbers, and ids and
   cursors, known by the field they are in (docs/sdlc/readable-answers/plan.md).

The scrubber reports what it did (counts and kinds), never the values.
"""

from __future__ import annotations

import base64
import json
import math
import re
import unicodedata
from bisect import bisect_left, bisect_right
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Iterator
from dataclasses import dataclass, field
from itertools import accumulate, chain
from urllib.parse import quote, quote_plus, unquote_plus

from mi_bot import ids
from mi_bot.escapes import Reading, readings
from mi_bot.matching import LONG_FORM as LONG_FORM
from mi_bot.matching import SHORTEST, Index, begun, joined, ticking

REDACTED = "[REDACTED]"
# Field names mi itself writes in results and observations. A registered value can be an
# ordinary word (LOG_LEVEL=error); as a key it is left alone, since a key that is exactly the
# word reveals nothing more than the word. Values are scrubbed as always.
OWN_KEYS = frozenset({
    "status", "summary", "data", "error", "mi", "result", "refused", "question", "message",
    "secrets_unused", "sites", "task_id", "steps", "redactions", "blocked", "failed",
    "envfile_ops", "exit_code", "stdout", "stderr", "timed_out", "truncated", "preview", "op",
    "key", "keys", "from", "to", "file", "outcome", "overwrote", "source_kept",
    "from_entry", "to_entry", "file_entry", "a_entry", "b_entry",
    "columns", "name", "type", "rows", "row_count", "more", "sqlstate", "position", "hint",
    "withheld", "cut", "more_cuts", "at", "shown", "of", "text", "no_such_fields",
    "next_url", "next_page", "next_cursor", "total", "retry_after_seconds", "rate_limit", "remaining",
    "resets_in_seconds", "saved", "path", "bytes", "lines", "starts",
})  # fmt: skip
MIN_SECRET_LEN = SHORTEST  # 4: shorter values are matched raw with word boundaries only
# From this length on, a value with a digit is also looked for in capitals and in small letters. A
# site may write it so, and for a UUID or a hex key that is still the key. One with no digit may
# be a word: an env file's DB_USER=postgres mustn't hide the start of POSTGRES_PASSWORD
MIN_OTHER_CASE = 8
_B64_SKIP = {0: 0, 1: 2, 2: 3}  # leading chars mixed with the unknown preceding bytes

# Well-known credential prefixes. A match needs at least 10 chars after the prefix.
TOKEN_PREFIXES = (
    "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "sk-ant-", "sk-proj-",
    "sk-", "sk_live_", "rk_live_", "xoxb-", "xoxp-", "xoxa-", "xapp-", "AKIA", "ASIA", "AIza",
    "hf_", "npm_", "pypi-", "SG.", "dop_v1_", "shpat_", "op_",
)  # fmt: skip
_RUN_RE = re.compile(r"[A-Za-z0-9+/_\-=.~]{20,}")  # base64 alphabet + url-safe + dots
_JWT_RE = re.compile(r"^eyJ[A-Za-z0-9_\-]+(?:\.[A-Za-z0-9_\-]*){2,4}$")  # JWS (3), JWE (5)
_PATH_WORD = re.compile(r"^[a-z][a-z0-9_\-]{2,}$")
# A path segment that reads as a word: lowercase or a number (v1, cpu0, 12345, a hex id),
# or CamelCase words with lowercase in each (Library, Python3, workforcePools).
_PATH_SEGMENT = re.compile(r"^(?:[a-z0-9]+|[A-Z]?[a-z]+(?:[A-Z][a-z]+)*[0-9]*)$")  # linear
# file.ext (lowercase extension), host.name, v1.2: a '.' that marks a path, not a sentence end
_DOTTED_NAME = re.compile(
    r"^(?:[\w\-]+\.[a-z0-9]{1,5}|[a-z0-9\-]+(?:\.[a-z0-9\-]+)+|v?\d+(?:\.\d+)+)$"
)
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_HEX_LITERAL = re.compile(r"^0[xX][0-9a-fA-F]+[uUlL]*$")  # 0xff6c673bb6df71e7ULL
_CAMEL_WORD = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+")  # XMLHttp -> XML, Http
# Letter pairs common inside English words, by first letter: the 272 pairs that make up
# more than 1/2000 of all pairs in /usr/share/dict/words. Random letters form a pair
# outside this table 60% of the time; names built from words seldom do.
_COMMON_PAIRS = {
    "a": "bcdefgiklmnprstuvwy", "b": "aeiloru", "c": "acehiklortuy", "d": "adeilnoruy",
    "e": "abcdefgilmnoprstuvwx", "f": "aefiloru", "g": "aeghilnoruy", "h": "aeilortuy",
    "i": "abcdefgklmnoprstuvz", "j": "", "k": "aei", "l": "adeiloptuy", "m": "abeimopuy",
    "n": "acdefgiklnoprstuvy", "o": "abcdefgiklmnoprstuvwx", "p": "aehiloprstuy", "q": "u",
    "r": "abcdeghiklmnoprstuvy", "s": "acehiklmnopstuy", "t": "acehilortuy",
    "u": "abcdegilmnprst", "v": "aeio", "w": "aeio", "x": "i", "y": "acdlmnoprst", "z": "aeo",
}  # fmt: skip


# A credential label, then what it labels: "API key: X", "token=X", "password is X",
# "Bearer X", "<SecretKey>X". The label words are matched in any case, joined by ' ', '_',
# '-' or nothing (client_secret, apiKey), and start a word or a CamelCase part
# (GITHUB_TOKEN, secretAccessKey); a bare "key" is too common to count. The value is the
# next run of characters that can't end a quoted string, a list or markup, past any tags.
_LABEL_WORD = (
    r"(?i:token|secret|passw(?:or)?d|passphrase|session[ _-]?id"
    r"|(?:api|access|secret|private|signing|client|consumer|master|auth|license|"
    r"subscription|encryption)[ _-]?key)"
)
_TAG = r"<[A-Za-z/][^<>]{0,40}>\s*"
_VALUE = r"[\"'`]?(?P<value>[^\s\"'`<>()\[\]{},;&|\\]+)"
# the label with what joins it to the value
_LABEL = (
    r"(?:(?<![A-Za-z0-9])|(?<=[a-z])(?=[A-Z]))(?<!\{)(?<!\{\s)"  # not mi's {{secret:NAME}}
    r"(?:" + _LABEL_WORD + r"[\"']?(?:\s*(?:=>|:=|[:=])\s*|\s+is:?\s+|>)"
    r"|(?i:bearer)\s+)"
)
_LABELLED = re.compile(
    _LABEL
    +
    # "API key: <code>X" in HTML that was not parsed. So many tags at most: each of
    # "<token><token>..." is a label, and would be read on from to the end
    r"(?:"
    + _TAG
    + r"){0,32}"
    + _VALUE
)
# More of them, each run read as a whole. A label may end where it begins, or be anywhere in it
_MANY_TAGS = re.compile(r"(?:" + _TAG + r"){33,}")
_LABEL_END = re.compile(_LABEL)
_LABEL_AMONG = re.compile(_LABEL_WORD + r"|(?i:bearer)")
_AFTER_TAGS = re.compile(_VALUE)
# A label standing alone, as in a table cell or a <dt>: "API key", "Client secret".
_LABEL_ALONE = re.compile(r"(?:[A-Za-z]+[ _-]){0,3}" + _LABEL_WORD)
_SEGMENT = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")


def shannon_entropy(text: str) -> float:
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


# A name that Kubernetes made up: the words somebody chose, and what it adds for a replica set, a pod or a
# cron job's run. That has a known length and only these 27 characters, no vowel and no 0, 1 or 3. And a
# node of Google's
_MADE = "[bcdfghjklmnpqrstvwxz2456789]"
_KUBE_NAME = re.compile(
    r"(?P<words>(?:[a-z]+(?:[0-9]{1,3}[a-z]{0,3})?-|[0-9]{1,3}-)+?)"  # as few as will do
    rf"(?:(?:{_MADE}{{8,10}}-|[0-9]{{8}}-)?{_MADE}{{5}}|{_MADE}{{8,10}}|(?<=-)[0-9a-f]{{8}}-[0-9a-z]{{4}})"
)


def _kube_name(token: str) -> bool:
    """Whether it is one of those: a pod's name is no key, and an agent can't ask for its log without it.
    What stands before has to read as words, where it has the 10 letters it takes to tell."""
    match = _KUBE_NAME.fullmatch(token)
    if match is None:
        return False
    words = match["words"]
    return sum(map(str.isalpha, words)) < 10 or _rare_pair_share(words) < 0.4


MOST_ODD, MOST_DIGITS = 9, 14  # characters of a name that no word explains


def _name_like(token: str) -> bool:
    """Whether it reads as a name that people or their tools made: words and numbers with `-` or `_`
    between them, and at most a short piece that is neither, as a branch, a bucket or a preview has
    (gh-165192-getpass-echo, acme-assets-4f8a1c2e, my-app-9f3kx2lq7-acme). In one case throughout:
    a password that a phone suggests (xohsyt-Rozpox-4dingu) reads as syllables, and has a capital."""
    if token not in (token.lower(), token.upper()):
        return False
    pieces = [piece for piece in re.split(r"[-_~]+", token) if piece]
    words = [piece for piece in pieces if piece.isalpha()]
    digits = sum(len(piece) for piece in pieces if piece.isdecimal())
    odd = len("".join(pieces)) - len("".join(words)) - digits
    return (
        len(words) >= 2 and odd <= MOST_ODD and digits <= MOST_DIGITS
        and len("".join(words)) >= max(8, odd) and _rare_pair_share("-".join(words)) < 0.35
    )  # fmt: skip


def looks_high_entropy(token: str) -> bool:
    return _looks_random(token) and not _name_like(token)


def _looks_random(token: str) -> bool:
    if len(token) < 20 or _UUID_RE.match(token) or _HEX_RE.match(token) or _kube_name(token):
        return False
    if not re.search(r"[A-Za-z]", token):
        return False
    entropy = shannon_entropy(token)
    if entropy >= 3.6:
        # Letters and digits: random enough. A random token can still lack a digit (0.44%
        # of token_urlsafe(24) do), so then the letters themselves must look random.
        return bool(re.search(r"[0-9]", token)) or _random_letters(token)
    # A short sample scores low: 20 characters can't exceed log2(20) = 4.32 bits, and 0.5%
    # of random 20-char keys fall under 3.6. Under 32 characters, 3.0 will do for a token
    # that shows every other sign of a key: letters and digits only, with a digit, and
    # letters that read as random (or, lowercase, keep switching with digits). Any one
    # alone is common in names (HTTP_418_IM_A_TEAPOT, KCMakeKCRefFromFSRef); hex letters
    # pair rarely, so a C hex literal is excluded.
    return (
        len(token) < 32
        and entropy >= 3.0
        and re.fullmatch(r"[A-Za-z0-9]+", token) is not None
        and bool(re.search(r"[0-9]", token))
        and not _HEX_LITERAL.match(token)
        and (_random_letters(token) or _switching(token))
    )


def _switching(token: str) -> bool:
    """Lowercase letters and digits that keep switching (k3j9x0abq7ze81m5...): four runs or
    more, of three characters on average at most. Lowercase names with digits have a few
    long runs (wireframe3dzerocstride, scryptsalsa208sha256)."""
    runs = re.findall(r"[a-z]+|[0-9]+", token)
    return token.islower() and len(runs) >= 4 and len(token) <= 3 * len(runs)


def _random_letters(token: str) -> bool:
    """Whether a digit-free token's letters read as random rather than as a name.

    Entropy alone can't tell: ThisIsAVeryLongClassNameForSomething scores higher than many
    random tokens. Three signals, each weak alone, separate them:

    - rare pairs: adjacent letters that seldom meet in English (random ~0.6, names ~0.2);
    - mixed case: the share of letters in the less used case (random ~0.5, names ~0.15);
    - word length: the mean camelCase word (random ~2.5 letters, names ~6).

    Tuned on 13,816 mixed-case names from code (Python, TypeScript), checked on 100,737
    from Apple's SDK headers: it flags 2 and 7 of them, and catches ~98% of 32-character
    digit-free random tokens. Single-case tokens (words, SCREAMING_SNAKE) are never flagged.
    """
    letters = re.findall(r"[A-Za-z]", token)
    upper = sum(c.isupper() for c in letters)
    if not min(upper, len(letters) - upper):
        return False
    return _letter_score(token) >= 0.35


def _letter_score(token: str) -> float:
    """rare pairs + mixed case / 2 - mean camelCase word length / 12 (see _random_letters)."""
    letters = re.findall(r"[A-Za-z]", token)
    upper = sum(c.isupper() for c in letters)
    mixed = min(upper, len(letters) - upper) / len(letters)
    word_length = len(letters) / len(_CAMEL_WORD.findall(token))
    return _rare_pair_share(token) + mixed / 2 - word_length / 12


def _rare_pair_share(text: str) -> float:
    """The share of adjacent letter pairs in `text` that seldom meet in English words."""
    pairs = re.findall(r"(?=([a-z]{2}))", text.lower())  # only letters that touch
    return sum(pair[1] not in _COMMON_PAIRS[pair[0]] for pair in pairs) / max(len(pairs), 1)


def labelled_key(value: str) -> bool:
    """Whether the value after a credential label is the credential, not prose or a name.

    A label says what follows is a key, so shapes the unlabelled rules exempt (hex, UUIDs,
    short or single-case tokens) count here. What must stay readable is what also follows
    a label in prose and code: "the token is valid", "password: required",
    "token = self.peek_token", "api_key=YOUR_API_KEY", "Bearer {token}",
    "token: uint64_t". Those are short, or read as words: a few segments, each a word or a
    number (CamelCase, snake_case, sha256sum). A key breaks into many short segments where
    letters meet digits or the case flips, or, in one case throughout, its letters pair
    the way random letters do. Measured on held-out corpora and seeded canaries: see
    THREAT_MODEL.md.
    """
    if not 8 <= len(value) <= 256 or _DOTTED_NAME.match(value) or _HEX_LITERAL.match(value):
        return False
    if "://" in value or value.startswith(("/", "$", "%", "@")) or len(set(value)) < 5:
        return False  # a URL or path, a variable ($TOKEN, %s), a mask (********)
    if _UUID_RE.match(value) or (len(value) >= 16 and _HEX_RE.match(value) and re.search(r"[a-fA-F]", value)):  # fmt: skip
        return True  # ids and hashes unlabelled, keys after a label
    letters = re.sub(r"[^A-Za-z]", "", value)
    if len(letters) < 3:
        return False  # numbers, dates, versions (and PINs, which can't be protected anyway)
    segments = _SEGMENT.findall(re.sub(r"[^A-Za-z0-9]", "", value))  # '_' and '-' don't split
    if len(segments) >= 4 and sum(map(len, segments)) <= 3 * len(segments):
        return True  # aB3xK9mPq2, k3j9x0abq7: letters, digits and case keep switching
    if not re.fullmatch(r"[A-Za-z0-9_\-]+", value):
        return False
    if letters.islower() or letters.isupper():
        # qzvbxkwpmrtd, not maladjusted: a few words have rare pairs too, so 10+ letters
        return len(letters) >= 10 and value.isalnum() and _rare_pair_share(value) >= 0.3
    return _letter_score(value) >= 0.3  # mixed case: the digit-free rule, with a lower bar


def is_label(text: str) -> bool:
    """Whether `text` is nothing but a credential label ("API key", "Secret access key")."""
    return _LABEL_ALONE.fullmatch(text) is not None


def entropy_bits(value: str) -> float:
    """A rough upper bound on how guessable a value is: length x log2(alphabet in use).

    Separators are ignored: "1990-05-17" is eight digits, not ten characters from a
    44-symbol alphabet.
    """
    value = re.sub(r"[\s\-/.:()+]", "", value)
    classes = 0
    classes += 10 if re.search(r"[0-9]", value) else 0
    classes += 26 if re.search(r"[a-z]", value) else 0
    classes += 26 if re.search(r"[A-Z]", value) else 0
    classes += 33 if re.search(r"[^0-9A-Za-z]", value) else 0
    return len(value) * math.log2(max(classes, 2))


def _prefixed(token: str) -> bool:
    return any(token.startswith(p) and len(token) >= len(p) + 10 for p in TOKEN_PREFIXES)


def _path_like(run: str) -> bool:
    """A '/'-run that is a URL or file path, not standard base64."""
    # '_', '-' and '~' never occur in standard base64, so such a run is a path; a '.' counts
    # only in a file.ext, dotted lowercase name or version segment (not "key.Word").
    segments = run.split("/")
    if any(c in run for c in "_-~") or any(_DOTTED_NAME.match(seg) for seg in segments):
        return True
    # (A run with no lowercase word, like Org/Repo2024, is judged whole: telling CamelCase
    # apart from a random base64 key would risk missing a key, so it errs toward redaction.)
    if not (run.startswith("/") or any(_PATH_WORD.match(seg) for seg in segments)):
        return False
    # Every character could be base64, and a key starts with '/' or has a short lowercase
    # segment by chance (3% of AWS secret keys). So that is not enough: most of the run's
    # characters must be in words, which a random key seldom has. ('.' never occurs in
    # base64 either, so it splits words: google.pubsub.v1.Publisher is four.)
    words = re.split(r"[/.]", run)
    wordy = sum(len(word) for word in words if _PATH_SEGMENT.match(word))
    return 2 * wordy >= sum(len(word) for word in words)


def _field_before(text: str, start: int) -> str:
    """The name of the field whose value begins at `start`, in JSON (inside another JSON's text too), a
    form, YAML or a URL, or "". Read backwards: it is asked for each label in a text."""
    at = start
    while at > max(0, start - 12) and text[at - 1] in " \t\r\n:=>\"'`\\":
        at -= 1
    if ":" not in text[at:start] and "=" not in text[at:start]:
        return ""
    end = at
    while at > max(0, end - 64) and (text[at - 1].isalnum() or text[at - 1] in "_-"):
        at -= 1
    return text[at:end]


MOST_IDS = 50_000  # that a scrubber remembers
MOST_READ = 4_000_000  # characters that one remembers the keys of


def credential_spans(
    text: str, public: Collection[str] = (), shut: Collection[str] = ()
) -> list[tuple[int, int, str]]:
    """(start, end, kind) of every credential-shaped substring; kind is "prefix" or "entropy".

    One tokenizer for the final scrubber and for issued-credential capture, so the two
    can't drift apart. Rules, per run of base64/url-safe characters (20+ chars):
    trailing sentence periods are not part of a token; key=value runs are split at '=';
    JWT/JWE and known-prefix tokens are judged whole (dots allowed); a run with '/' is
    judged whole unless it is path-like (a '_' '-' '~' character, a segment that is a
    file.ext, a dotted lowercase name or a version, or most of its characters in segments
    that read as words), in which case each segment is judged alone, so standard base64
    (AWS secret keys) is caught and URLs stay readable; other dotted runs are judged part
    by part, so hostnames and file names pass.

    `public`: the ids that were seen, which aren't keys, and `shut`: what stood where a key does, which is
    one even if it reads as a name (`Scrubber.learn`).
    """
    spans, names = _judged(text)
    after = list(_labelled(text))
    labels = [(*span, "label") for match in after if (span := _key_in(text, match))]
    beside = _beside_a_label(text, after) if spans or names else None
    # after a label an id is a key all the same, and a name is a passphrase: `password: tiger-lamp-42-ocean`
    spans = [
        s for s in spans if s[2] != "entropy" or _core(text[s[0] : s[1]]) not in public or beside(s)
    ]
    spans += [s for s in names if _core(text[s[0] : s[1]]) in shut or beside(s)]
    return _merged([*spans, *labels])


# What may stand between a label and its key: `**`, a tag, a line that begins a block of code, `\\"`
_WRAP = r"(?:```[^\s`]{0,20}[ \t]{0,4}\r?\n|<[^<>]{0,40}>|[^\w\s&;,]|_|\s){0,24}"
# With it the key, or its start. One word can come first: `Authorization: Token KEY`, `auth=user:KEY`
_ZONE = re.compile(
    rf"{_WRAP}(?P<said>(?:[A-Za-z][\w\-]{{1,30}}(?:[ \t]{{1,4}}|:){_WRAP})?[A-Za-z0-9+/_\-=.~:]{{0,2048}})"
)


def _zones(text: str, after: list[re.Match[str]]) -> list[tuple[int, int]]:
    """What each label in `text` speaks of, and each field that lets somebody in (`auth=...`). (`after`: from
    `_labelled`. It goes by where a value begins, and `API key: **KEY**` begins with something else.)"""
    zones, ends = [match.span("value") for match in after], set()
    if _LABEL_AMONG.search(text):
        ends |= {label.end() for label in _LABEL_END.finditer(text)}
    ends = {end for end in ends if not ids.names_a_page(_field_before(text, end))}
    for opens in ids.WAY_IN_FIELD.finditer(text):
        name = _field_before(text, opens.end())
        said = _ZONE.match(text, opens.end())["said"]
        if ids.lets_in(name) and not ids.names_a_thing(name, _core(said)):
            ends.add(opens.end())
    return zones + [_ZONE.match(text, end).span() for end in ends]


def _beside_a_label(
    text: str, after: list[re.Match[str]]
) -> Callable[[tuple[int, int, str]], bool]:
    """Whether a span is what a label speaks of, or a part of it."""
    zones = _zones(text, after)
    zones.sort()
    starts, ends = [zone[0] for zone in zones], [*accumulate((zone[1] for zone in zones), max)]

    def beside(span: tuple[int, int, str]) -> bool:
        before = bisect_right(starts, span[1] - 1)
        return before > 0 and ends[before - 1] > span[0]

    return beside


def _core(text: str) -> str:
    """A key or an id without what a text can put around it that it may have of its own: `__KEY__`, `KEY==`.
    The two are compared by this."""
    return text.strip("_-~=.+/:")


def _bare(key: str) -> set[str]:
    """What an id would have to be to be this key: itself, or what is left of it behind a folder (`ops/KEY`)."""
    parts = key.split("/")
    ends = [
        "/".join(parts[n:])
        for n in {*range(min(len(parts), 8)), *range(max(0, len(parts) - 8), len(parts))}
    ]
    return {core for text in (*ends, *parts) if len(core := _core(text)) >= 12}


# What a key can be in a longer text, without its padding, which a text around it can hide (`_KEY==_`)
_PIECES = re.compile(r"[A-Za-z0-9+/_\-]{12,2048}")


_A_RUN = re.compile(r"[A-Za-z0-9+/_\-=.~]{12}")  # with none, there is no key in a text


def _keys_in(text: str) -> set[str]:
    """All in `text` that could be a key, if something says that there is one: no plain word. And what looks like
    one by itself, cut as an id is, so that the two can be compared."""
    pieces = (
        piece for piece in _PIECES.findall(text) if not (piece.isalpha() and piece[1:].islower())
    )
    alike = (text[a:b] for a, b, _ in chain(*_judged(text)))
    return {bare for piece in chain(pieces, alike) for bare in _bare(piece)}


# A word for a credential in a sentence, alone or in a name (`deployKey`), and the addresses in one, whose words say
# nothing. `Pass ID to the next call` is no password
_WORDS = ids.WAY_IN.replace("|pass|", "|")
_SPEAKS = re.compile(
    rf"{_LABEL_WORD}|(?i:{ids.ENDS})(?![a-z])|(?<![A-Za-z])(?i:{_WORDS}|pass(?=\s+is\b))(?![a-z])"
    rf"|(?<=[a-z])(?:{'|'.join(word.title() for word in _WORDS.split('|'))})(?![a-z])"
)
_ADDRESS = re.compile(r"[a-z][a-z0-9+.\-]{0,20}://[A-Za-z0-9\-._~:/?#@!$&*+=%]+")
_A_LETTER = re.compile(r"[^\W\d_]")
NEAR = 200  # characters


def _near_such_a_word(text: str) -> set[str]:
    """What looks random in a sentence that speaks of a credential, whatever is between the two: `Your API key for
    production: KEY`, `use KEY as your password`. A word in JSON doesn't count: its texts are looked at one by one."""
    if not _A_RUN.search(text):
        return set()
    said = _ADDRESS.sub(lambda address: " " * len(address[0]), ids.without_json(text))
    # all of it was JSON, and to look for the words in so much space is slow
    if not _A_LETTER.search(said):
        return set()
    words = [word.start() for word in _SPEAKS.finditer(said)]
    if not words:
        return set()
    keys: set[str] = set()
    done: set[tuple[int, int]] = set()
    alike = [(a, b) for a, b, kind in _judged(text)[0] if kind == "entropy"]
    starts = [a for a, _ in alike]
    # not one that is in an id by chance
    words = [w for w in words if not (n := bisect_right(starts, w)) or alike[n - 1][1] <= w]
    whole = [
        piece.span() for piece in _PIECES.finditer(text)
    ]  # one with a `/` can be judged in parts
    ends = [b for _, b in whole]
    for a, b in alike:
        first = bisect_left(words, a - NEAR)
        if first == len(words) or words[first] >= b + NEAR or ids.names_a_thing("sid", text[a:b]):
            continue
        keys |= _bare(text[a:b])
        piece = bisect_right(ends, a)
        if piece < len(whole) and whole[piece] not in done and whole[piece][0] < b:
            done.add(whole[piece])
            keys |= _bare(text[slice(*whole[piece])])
    return keys


def _after_a_label(text: str) -> set[str]:
    """What `text` calls a credential (`token: ...`): where the same stands with no label it is no id."""
    if not _A_RUN.search(text) or not (_LABEL_AMONG.search(text) or ids.WAY_IN_FIELD.search(text)):
        return set()
    keys: set[str] = set()
    start = end = (
        0  # those that touch are looked at as one: a page can have a label every few letters
    )
    for a, b in [*sorted(_zones(text, list(_labelled(text)))), (len(text) + 1, len(text) + 1)]:
        if a > end:
            keys |= _keys_in(text[start:end])
            start = a
        end = max(end, b)
    return keys


def _called_a_key(text: str) -> set[str]:
    """All that `text` says is a credential, also with an escape before it (`\\nKEY`, `user%3AKEY`). JSON is read
    already, text by text, and with the escapes in it read once more its quotes would be gone."""
    rest = ids.without_json(text)
    keys = _after_a_label(text) | _near_such_a_word(text)
    for reading in readings(rest) if _A_RUN.search(rest) else ():
        keys |= _after_a_label(reading.text) | _near_such_a_word(reading.text)
    return keys


def _judged(text: str) -> tuple[list[tuple[int, int, str]], list[tuple[int, int, str]]]:
    """What in `text` looks like a credential, and what would if it didn't read as a name."""
    spans: list[tuple[int, int, str]] = []
    names: list[tuple[int, int, str]] = []  # they read as names, and may stand after a label

    def judge(piece: str, start: int) -> None:
        if len(piece) < 20:
            return
        body = piece.rstrip("=")
        if "=" in body:  # key=value (query strings, config lines); '=' is padding only at the end
            offset = start
            *first, last = body.split("=")
            for part in (*first, last + piece[len(body) :]):
                judge(part, offset)
                offset += len(part) + 1
            return
        if _JWT_RE.match(piece) or _prefixed(piece):
            spans.append((start, start + len(piece), "prefix" if _prefixed(piece) else "entropy"))
            return
        if "/" in piece:
            if not _path_like(piece) and looks_high_entropy(piece):
                spans.append((start, start + len(piece), "entropy"))
                return
            offset = start
            for seg in piece.split("/"):
                judge(seg, offset)
                offset += len(seg) + 1
            return
        if "." in piece:
            offset = start
            for part in piece.split("."):
                judge(part, offset)
                offset += len(part) + 1
            return
        if _looks_random(piece) or _looks_random(body):  # its padding can hide how it is made
            (names if _name_like(piece) else spans).append((start, start + len(piece), "entropy"))

    for match in _RUN_RE.finditer(text):
        run = match.group(0).rstrip(".")
        judge(run, match.start())
    return spans, names


def labelled_spans(text: str) -> Iterator[tuple[int, int]]:
    """Where a value is that stands after a credential label and reads as a key (the hook of Claude
    Code goes by this too). In no order: those after many tags come last."""
    yield from (span for match in _labelled(text) if (span := _key_in(text, match)))


def _labelled(text: str) -> Iterator[re.Match[str]]:
    """What stands after each label, but for where a page begins (`"nextPageToken": "..."`)."""
    for match in chain(_after_labels(text), _after_many_tags(text)):
        if not ids.names_a_page(_field_before(text, match.start("value"))):
            yield match


def _key_in(text: str, match: re.Match[str]) -> tuple[int, int] | None:
    value = match["value"].rstrip(".:!?")
    if text[match.end() : match.end() + 1] in ("(", "["):
        return None  # password = splitpasswd(userinfo), token = tokens[0]: code, not a key
    start = match.start("value")
    return (start, start + len(value)) if labelled_key(value) else None


_SHORT = 128  # letters, which is more than a label has


def _after_labels(text: str) -> Iterator[re.Match[str]]:
    """What stands after each label. The next label may be in it (`token: API key: X`), or begin at its end
    (`token: k3j9x0abq7zeBearer X`), so the search goes on from where it begins, and in a long one from
    near its end: it would be read again for each label in it."""
    at = 0
    while match := _LABELLED.search(text, at):
        yield match
        at = max(match.start("value"), match.end() - _SHORT)


def _after_many_tags(text: str) -> Iterator[re.Match[str]]:
    """What stands after more tags than `_LABELLED` reads past, where a label ends right before them,
    however wide the space between, or is among them (`<SecretKey class="x"><b>...`)."""
    if not (runs := list(_MANY_TAGS.finditer(text))):
        return
    ends = {label.end() for label in _LABEL_END.finditer(text)}
    for run in runs:
        if run.start() in ends or _LABEL_AMONG.search(text, *run.span()):
            if value := _AFTER_TAGS.match(text, run.end()):
                yield value


def _merged(spans: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    """Spans in order, overlapping ones joined: a labelled value can contain a token."""
    out: list[tuple[int, int, str]] = []
    for start, end, kind in sorted(spans):
        if out and start < out[-1][1]:
            out[-1] = (out[-1][0], max(end, out[-1][1]), out[-1][2])
        else:
            out.append((start, end, kind))
    return out


def is_credential(value: str) -> bool:
    """Whether a whole value looks like a credential (used for cookies and keyed values)."""
    return bool(credential_spans(value)) or (len(value) >= 16 and entropy_bits(value) >= 40)


def _b64_variants(value: bytes) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    encoders = (("base64", base64.b64encode), ("base64url", base64.urlsafe_b64encode))
    for kind, encode in encoders:
        full = encode(value).decode()
        out.append((full, kind))
        out.append((full.rstrip("="), kind))
        if len(value) < 8:
            continue
        for k in range(3):  # alignment of the secret inside a larger blob
            data = b"\0" * k + value
            usable = (len(data) // 3) * 3  # whole 3-byte groups only
            core = encode(data[:usable]).decode()[_B64_SKIP[k] :]
            if len(core) >= 8:
                out.append((core, kind))
    return out


def _other_cases(value: str) -> list[str]:
    """The value all in capitals and all in small letters, where that is another text."""
    if len(value) < MIN_OTHER_CASE or not re.search(r"[0-9]", value):
        return []
    return [other for other in (value.upper(), value.lower()) if other != value]


def variants(value: str) -> list[tuple[str, str]]:
    """Every (string, kind) form of `value` the scrubber will look for."""
    raw = value.encode("utf-8")
    forms: list[tuple[str, str]] = [(value, "raw")]
    for ascii_only in (True, False):  # Python's way, and JSON.stringify's
        forms.append((json.dumps(value, ensure_ascii=ascii_only)[1:-1], "json"))
    # the usual ones: which letters are escaped is up to the writer, so `_escaped` finds the rest
    for encoded in (quote(value, safe=""), quote(value), quote_plus(value)):
        forms.append((encoded, "url"))
    # how a parser reading the raw value as form data sees it: "a+b" -> "a b"
    forms.append((unquote_plus(value), "url"))
    forms.append((raw.hex(), "hex"))
    forms.append((raw.hex().upper(), "hex"))
    forms.extend(_b64_variants(raw))
    for other in _other_cases(value):
        forms += [(other, "case"), (json.dumps(other, ensure_ascii=False)[1:-1], "case")]
    seen: dict[str, str] = {}
    for form, kind in forms:
        if form and form not in seen:
            seen[form] = kind if form != value else "raw"
    return [(form, kind) for form, kind in seen.items()]


_BESIDE = 8  # letters beside one that are enough to know a value by
_ODD = re.compile(r"[^\x00-\x7f]+")
_ASCII_END = re.compile(r"[\x00-\x7f]+\Z")
_ASCII_START = re.compile(rf"[\x00-\x7f]{{0,{_BESIDE}}}")


def _forms_of(value: str) -> Iterator[tuple[str, str]]:
    """`variants`, and what only text whose escapes were read has: a form's `+` for a space, and
    a value that looks like it has escapes of its own (`p%41ss`), once those are read too. And its
    letters with their accents apart, or as one."""
    yield from ((form, kind) for form, kind in variants(value) if len(form) >= MIN_SECRET_LEN)
    same = () if value.isascii() else (unicodedata.normalize(n, value) for n in ("NFC", "NFD"))
    for text in dict.fromkeys((value, *_other_cases(value), *same)):
        yield text, "raw"
        yield text.replace(" ", "+"), "url"
        yield from ((r.text, "escaped") for r in readings(text) if len(r.text) >= MIN_OTHER_CASE)


@dataclass
class ScrubResult:
    hits: Counter = field(default_factory=Counter)

    @property
    def count(self) -> int:
        return sum(self.hits.values())

    @property
    def kinds(self) -> list[str]:
        return sorted(self.hits)


def _bounded(short: str) -> str:
    """A short secret's pattern: only as a word of its own."""
    return r"(?<![A-Za-z0-9])" + re.escape(short) + r"(?![A-Za-z0-9])"


def _folded(text: str) -> str:
    """`text` for a caseless comparison: NFKC, case-folded, NFKC again (Unicode's
    NFKC_Casefold, near enough), so the three sigmas, or e-acute composed and not, are one."""
    return unicodedata.normalize("NFKC", unicodedata.normalize("NFKC", text).casefold())


class Distinct(dict):
    """An object whose names may become one when they are redacted: `[REDACTED]`, then
    `[REDACTED]#2` and so on, so that none overwrites another."""

    def __init__(self):
        super().__init__()
        self._again: Counter = Counter()

    def put(self, key: str, value) -> None:
        name = key
        while name in self:
            self._again[key] += 1
            name = f"{key}#{self._again[key] + 1}"
        self[name] = value


class Scrubber:
    """Holds the secrets of one task and redacts them from anything given to it."""

    def __init__(self, high_entropy: str = "redact"):
        if high_entropy not in ("redact", "warn", "off"):
            raise ValueError("high_entropy must be redact, warn or off")
        self.high_entropy = high_entropy
        # form -> (secret name, kind, checked). An unchecked form is redacted like any
        # other, but the literal check (find without unchecked) never sees it.
        self._forms: dict[str, tuple[str, str, bool]] = {}
        self.low_entropy: set[str] = set()  # names whose values could be enumerated
        # ids it was shown, which the second pass leaves alone, and what it was shown where a key is (`learn`)
        self.public: set[str] = set()
        self.shut: set[str] = set()
        self._lost = False
        # what `learn` found in each text. An answer is looked at several times on its way to the agent, and its
        # parts say the same over and over
        self._read: dict[str, frozenset[str]] = {}
        self._reads = 0  # characters of them
        self._short: dict[str, str] = {}  # short secrets, matched with word boundaries
        self._index = Index()  # of the forms
        # what stands before a letter beyond ASCII in a value, or after one that it begins with
        self._before: set[str] = set()
        self._after: set[str] = set()
        self._plain: list[str] | None = None  # every form, folded for `within`
        # called while it looks through a text, and may raise: a site chose the text, and a task has
        # its time. Never while a value is registered: that has to be done, and a sign-in goes on
        # past the task's time to keep its new token
        self.tick: Callable[[], None] = lambda: None
        self.tally = ScrubResult()  # everything this scrubber withheld, for the task's count

    def add(
        self, name: str, value: str, kind_override: str | None = None, *, literal: bool = True
    ) -> None:
        """Register a value. literal=False is for an env file's values (D1): redacted
        everywhere, but never something the policy's literal check refuses, so
        NODE_ENV=production doesn't make every later URL holding "production" an error."""
        self._plain = None
        if literal and entropy_bits(value) < 40:
            self.low_entropy.add(name)
        # a server, or a program, takes the space or the line break off a value's ends, and
        # repeats it without
        for text in dict.fromkeys(filter(None, (value, value.strip()))):
            if len(text) >= MIN_SECRET_LEN:
                for form, kind in _forms_of(text):
                    self._add_form(form, (name, kind_override or kind, literal))
                odd = () if text.isascii() else (text, unicodedata.normalize("NFC", text))
                for form in (form for one in odd for form in (one, *_other_cases(one))):
                    for odd in _ODD.finditer(form):
                        if odd.start():
                            before = form[max(0, odd.start() - _BESIDE) : odd.start()]
                            self._before.add(_ASCII_END.search(before)[0])
                        else:
                            self._after.add(_ASCII_START.match(form, odd.end())[0])
            elif literal:  # F2: a file value under 4 characters isn't secret
                self._short[text] = name

    def _add_form(self, form: str, entry: tuple[str, str, bool]) -> None:
        current = self._forms.get(form)
        # first checked name wins; a checked name replaces a file's, never the reverse
        if current is None or (entry[2] and not current[2]):
            self._forms[form] = entry
            self._index.add(form)

    def names(self) -> set[str]:
        return {n for n, _, _ in self._forms.values()} | set(self._short.values())

    def unchecked_label(self, text: str) -> str | None:
        """The literal=False name `text` is a whole form of, or None."""
        entry = self._forms.get(text)
        return entry[0] if entry is not None and not entry[2] else None

    def _places(self, text: str, unchecked: bool = True) -> list[tuple[int, int, str]]:
        """Where registered forms are in `text` as it stands, the longest at each place, in order:
        (start, end, form). Without `unchecked`, file forms are left out from the start, so a longer
        one can't hide a configured value that begins with it."""
        wanted = None if unchecked else lambda form: self._forms[form][2]
        found = self._index.look(text, wanted, self.tick)
        places = [(start, start + len(form), form) for start, form in found]
        for short in self._short:  # each as a word of its own
            if short in text:  # in a lookahead, so that one match doesn't hide the next
                words = re.finditer(f"(?={_bounded(short)})", text)
                places += [(m.start(), m.start() + len(short), short) for m in words]
        return sorted(places, key=lambda place: (place[0], -place[1])) if self._short else places

    def _matches(self, places: list[tuple[int, int, str]]) -> Iterator[tuple[int, int, str]]:
        """Those that one alternation of every form, longest first, would find: the leftmost, then
        the longest starting there, the next search starting where it ends."""
        end = 0
        for place in ticking(places, self.tick):
            if place[0] >= end:
                yield place
                end = place[1]

    def _escaped(
        self, text: str, places: list[tuple[int, int, str]], unchecked: bool = True
    ) -> Iterator[tuple[int, int, str]]:
        """And where they are once its escapes are read. The first reading that has one at a place
        says where it ends, the text itself (`places`) before all: a later one may take a quote
        after it along."""
        wanted, seen = None if unchecked else lambda form: self._forms[form][2], None
        for reading in readings(text):
            self.tick()
            found = self._index.look(reading.text, wanted, self.tick)
            if found and seen is None:
                seen = {(start, form) for start, _, form in places}
            for place, form in ticking(found, self.tick):
                start = reading.at(place)
                if (start, form) not in seen:
                    seen.add((start, form))
                    yield start, reading.at(place + len(form)), form

    def _every(self, text: str) -> Iterator[tuple[int, int]]:
        """Where forms are in `text`, written in any way: every place, overlapping ones too."""
        places = self._places(text)
        yield from ((start, end) for start, end, _ in places)
        yield from ((start, end) for start, end, _ in self._escaped(text, places))

    def spoiled(self, text: str) -> bool:
        """Whether a value may be in `text` with its letters beyond ASCII read in the wrong charset:
        one stands where the value has one, beside the same ASCII letters, and it isn't the value. It
        may be one that couldn't be read, U+FFFD, or by chance another. Of a letter's bytes in an old
        charset only the first is surely not ASCII, so what comes after it may be further on."""
        if not (self._before or self._after):
            return False
        whole = None
        for reading in (Reading(text), *readings(text)):
            seen = reading.text
            for odd in ticking(_ODD.finditer(seen), self.tick):
                # beside one that was read, a few letters are too little to know a value by
                least = 0 if "\ufffd" in odd[0] else 4
                before = seen[max(0, odd.start() - _BESIDE) : odd.start()]
                after = seen[odd.end() : odd.end() + _BESIDE + 3] if self._after else ""
                if not (
                    any(before[n:] in self._before for n in range(len(before) - max(least, 1) + 1))
                    or self._after
                    and any(
                        after[n:m] in self._after
                        for n in range(4)
                        for m in range(n + least, len(after) + 1)
                    )
                ):
                    continue
                whole = self.spans(text) if whole is None else whole
                at = reading.at(odd.start())
                n = bisect_right(whole, (at, len(text))) - 1
                if n < 0 or whole[n][1] <= at:
                    return True
        return False

    def within(self, text: str) -> bool:
        """Whether `text` is part of any registered form, compared in any case and Unicode
        normal form: for code that must repeat no part of any value, however the value is
        written where it found `text`. (Finding the value in that text instead misses
        overlapping matches, and every way a case or a normal form can differ.)"""
        if self._plain is None:
            self._plain = [_folded(form) for form in (*self._forms, *self._short)]
        part = _folded(text)
        return bool(part) and any(part in form for form in self._plain)

    def find(self, text: str, unchecked: bool = False) -> set[str]:
        """Names of the registered secrets that appear in `text`, in any known form.

        Unchecked (file) forms count only with unchecked=True: the literal check and the
        model's `carried` names leave them out, redaction keeps them."""
        if not text:
            return set()
        places = self._places(text, unchecked)
        found = [*self._matches(places), *self._escaped(text, places, unchecked)]
        forms = {form for _, _, form in found}
        return {
            self._forms[form][0] if form in self._forms else self._short[form] for form in forms
        }

    def stands(self, text: str) -> bool:
        """Whether a registered form is in `text` just as it stands: no escape in it is read."""
        return bool(self._places(text))

    def holds(self, text: str) -> bool:
        """Whether `text` has a registered value in it, in any form."""
        return next(self._every(text), None) is not None

    def spans(self, text: str) -> list[tuple[int, int]]:
        """Where registered forms are in `text`, every occurrence, with those that touch or
        overlap as one: for text that is kept, since scrub_text's leftmost match uses up the
        start of a value that overlaps it, and leaves that value's end."""
        return joined(self._every(text), touching=True)

    def max_bytes(self) -> int:
        """The longest registered form, in UTF-8 bytes: how far past an output cap a value
        that starts before the cap can reach."""
        return max((len(form.encode()) for form in (*self._forms, *self._short)), default=0)

    def whole_cut(self, text: str, at: int) -> int:
        """Where to cut `text`, at or before `at`, so that no registered form is cut in two:
        moved back to the start of any occurrence that starts before the cut and ends after
        it, until none does. `text` must run past `at` far enough to hold any form starting
        before it (max_bytes), or a straddling one isn't seen.

        Back, never forward: what is kept stays within `at`. Moving the cut to a straddling
        value's end would show text the cap dropped, and two overlapping values defeat the
        scrubber's leftmost match (it redacts the first and misses the second's tail).
        Every occurrence counts, overlapping ones included."""
        spans = joined(self._every(text), touching=False)
        return next((start for start, end in spans if start < at < end), at)

    def whole_tail(self, text: str) -> str:
        """`text`, cut off somewhere by a limit, without the start of a registered form at its
        end: the rest of the form is gone, so nothing else would match it. That start may be
        the end of a value that is whole, which is then taken out here, or what was left of it
        wouldn't match either."""
        text = text.rstrip("\ufffd")  # half a letter, where the cut fell inside one
        cut = len(text) - max((begun(text, short) for short in self._short), default=0)
        for reading in (Reading(text), *readings(text), *readings(text, cut=True)):
            for left in {reading.text, reading.whole_letters().text}:
                if size := self._index.begun(left, self.tick):
                    cut = min(cut, reading.at(len(left) - size))
        if cut == len(text):
            return text
        for start, end in self.spans(text):
            if start < cut < end:
                return text[:start] + REDACTED
        return text[:cut]

    def note(self, kind: str) -> None:
        """Count a value withheld outside the scrubber (a credential replaced by key)."""
        self.tally.hits[kind] += 1

    def scrub_text(self, text: str, result: ScrubResult | None = None) -> str:
        if self.high_entropy != "off":
            self.learn(text)
        return self._scrub_text(text, result)

    def _scrub_text(self, text: str, result: ScrubResult | None = None) -> str:
        result = result if result is not None else self.tally
        places = self._places(text)
        marks = [
            (start, end, self._forms[form][1] if form in self._forms else "raw")
            for start, end, form in self._matches(places)
        ]
        for start, end, _ in self._escaped(text, places):
            marks.append((start, end, "url" if "%" in text[start : start + 99] else "escaped"))
        kept, last = [], 0
        for start, end, kind in sorted(marks, key=lambda mark: mark[:2]):
            if start >= last:
                result.hits[kind] += 1
                kept += (text[last:start], REDACTED)
            last = max(last, end)
        if kept:
            text = "".join(kept) + text[last:]
        if self.high_entropy == "off":
            return text

        out, last = [], 0
        for start, end, kind in credential_spans(text, self.public, self.shut):
            if text[start:end] == REDACTED or start < last:
                continue
            result.hits[kind] += 1
            out.append(text[last:start])
            out.append(REDACTED if self.high_entropy == "redact" else text[start:end])
            last = end
        out.append(text[last:])
        return "".join(out)

    def _called_a_key(self, text: str) -> frozenset[str]:
        """The function of this name, asked once for each text. What it finds depends on nothing else."""
        found = self._read.get(text)
        if found is None:
            if self._reads > MOST_READ:  # `mi attach` keeps one scrubber as long as it runs
                self._read, self._reads = {}, 0
            found = self._read[text] = frozenset(_called_a_key(text))
            self._reads += len(text)
        return found

    def learn(self, obj) -> None:
        """Note the ids in `obj` (ids.py), so that they stay wherever this task shows them: in a link beside
        them, or in a summary. What also stands where a key would is none, now or later. A value that mi
        has is hidden all the same: `scrub_text` looks for those first."""
        if self._lost:
            return
        found: set[str] = set()
        keys = {*self._called_a_key(obj)} if isinstance(obj, str) else set()
        try:
            for name, text, closed in ids.texts(obj):
                self.tick()
                keys |= self._called_a_key(text)
                if closed:
                    for said in (text, *(reading.text for reading in readings(text))):
                        keys |= _keys_in(said)
                elif ids.is_id(name, text):
                    for a, b, kind in _judged(text)[0]:
                        if kind == "entropy":
                            found.add(_core(text[a:b]))
        except RecursionError:
            # nested deeper than Python follows. What comes behind it wasn't seen, so nothing is known to be no key
            self._lost = True
            found.clear()
            self.public.clear()
        if len(self.shut) <= MOST_IDS:
            self.shut |= keys
        self.public -= keys
        # `mi attach` keeps one scrubber as long as it runs. With more keys than that nothing is an id
        if len(self.public) > MOST_IDS or len(self.shut) > MOST_IDS:
            self.public.clear()
        if len(self.shut) <= MOST_IDS:
            self.public |= found - self.shut

    def scrub(self, obj, result: ScrubResult | None = None):
        """Scrub the strings (keys included) in JSON-like data."""
        if self.high_entropy != "off":
            self.learn(obj)
        return self._scrub(obj, result)

    def _scrub(self, obj, result: ScrubResult | None):
        result = result if result is not None else self.tally
        if isinstance(obj, str):
            return self._scrub_text(obj, result)
        if isinstance(obj, dict):
            out = Distinct()
            for k, v in obj.items():
                self.tick()
                key = k if k in OWN_KEYS else self._scrub_text(str(k), result)
                out.put(key, self._scrub(v, result))
            return dict(out)
        if isinstance(obj, list | tuple):
            return [self._scrub(v, result) for v in obj]
        self.tick()
        if isinstance(obj, int | float) and not isinstance(obj, bool):
            # a numeric secret (account number, ZIP) echoed as a JSON number. Matched by its
            # re-serialized text: exact for integers; a float secret stored as "49.00" would
            # not match 49.0 (accepted: secrets are text, and float secrets are rare).
            if self.find(json.dumps(obj), unchecked=True):
                result.hits["raw"] += 1
                return REDACTED
        return obj


def scrub_all(scrubber: Scrubber, items: Iterable[str]) -> list[str]:
    return [scrubber.scrub_text(s) for s in items]
