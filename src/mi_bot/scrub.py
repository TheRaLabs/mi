"""The output scrubber: the last thing every result passes through.

Two layers:

1. Exact matching against every secret used in the task, in each encoding a value tends
   to travel in: raw, JSON-escaped, URL-encoded, hex, and base64 (standard and URL-safe).
   Base64 is matched at all three byte alignments, so a secret is still caught when it
   sits inside a longer blob (e.g. `user:password` in a Basic auth header).
2. A heuristic pass for credential-shaped strings the task never registered: known token
   prefixes and long high-entropy tokens (with a digit, or letters that read as random),
   and any value that reads as a key right after a credential label ("API key: ...").

The scrubber reports what it did (counts and kinds), never the values.
"""

from __future__ import annotations

import base64
import json
import math
import re
import unicodedata
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from urllib.parse import quote, quote_plus, unquote_plus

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
})  # fmt: skip
MIN_SECRET_LEN = 4  # shorter values are matched raw with word boundaries only
# Forms this long are found with str.find, not compiled: re.compile costs ~1.6 us a pattern
# character, so a 300 KB env-file value (2.7 MB of forms) took 4.4 s, per scrubber
LONG_FORM = 256
_ESCAPES = re.compile(r"(?:%[0-9A-Fa-f]{2})+")
# half a letter, and half an escape, where a limit cut the text off
_HALF_ESCAPE = re.compile(r"[\udc80-\udcff]*(?:%[0-9A-Fa-f]?)?$")
ESCAPED_TIMES = 3  # a URL in a URL's query in another one's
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
_LABELLED = re.compile(
    r"(?:(?<![A-Za-z0-9])|(?<=[a-z])(?=[A-Z]))(?<!\{)(?<!\{\s)"  # not mi's {{secret:NAME}}
    r"(?:" + _LABEL_WORD + r"[\"']?(?:\s*(?:=>|:=|[:=])\s*|\s+is:?\s+|>)"
    r"|(?i:bearer)\s+)"
    r"(?:<[A-Za-z/][^<>]{0,40}>\s*)*"  # "API key: <code>X" in HTML that was not parsed
    r"[\"'`]?(?P<value>[^\s\"'`<>()\[\]{},;&|\\]+)"
)
# A label standing alone, as in a table cell or a <dt>: "API key", "Client secret".
_LABEL_ALONE = re.compile(r"(?:[A-Za-z]+[ _-]){0,3}" + _LABEL_WORD)
_SEGMENT = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")


def shannon_entropy(text: str) -> float:
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def looks_high_entropy(token: str) -> bool:
    if len(token) < 20 or _UUID_RE.match(token) or _HEX_RE.match(token):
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


def credential_spans(text: str) -> list[tuple[int, int, str]]:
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
    """
    spans: list[tuple[int, int, str]] = []

    def judge(piece: str, start: int) -> None:
        if len(piece) < 20:
            return
        body = piece.rstrip("=")
        if "=" in body:  # key=value (query strings, config lines); '=' is padding only at the end
            offset = start
            for part in piece.split("="):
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
        if looks_high_entropy(piece):
            spans.append((start, start + len(piece), "entropy"))

    for match in _RUN_RE.finditer(text):
        run = match.group(0).rstrip(".")
        judge(run, match.start())
    for match in _LABELLED.finditer(text):
        value = match.group("value").rstrip(".:!?")
        if text[match.end() : match.end() + 1] in ("(", "["):
            continue  # password = splitpasswd(userinfo), token = tokens[0]: code, not a key
        if labelled_key(value):
            spans.append((match.start("value"), match.start("value") + len(value), "label"))
    return _merged(spans)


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
    seen: dict[str, str] = {}
    for form, kind in forms:
        if form and form not in seen:
            seen[form] = kind if form != value else "raw"
    return [(form, kind) for form, kind in seen.items()]


@dataclass
class ScrubResult:
    hits: Counter = field(default_factory=Counter)

    @property
    def count(self) -> int:
        return sum(self.hits.values())

    @property
    def kinds(self) -> list[str]:
        return sorted(self.hits)


def _letters(escapes: re.Match[str]) -> str:
    """What percent-escapes in a row say."""
    return bytes.fromhex(escapes[0].replace("%", "")).decode("utf-8", "surrogateescape")


def _unescaped(text: str) -> tuple[str, list[int]] | None:
    """`text` with its percent-escapes read once, and where in `text` each letter of that begins
    (and, last, where the text ends). None when it has no escape."""
    out, at, last = [], [], 0
    for match in _ESCAPES.finditer(text):
        out.append(text[last : match.start()])
        at.extend(range(last, match.start()))
        said = _letters(match)
        out.append(said)
        here = match.start()
        for letter in said:
            at.append(here)
            here += 3 * len(letter.encode("utf-8", "surrogateescape"))
        last = match.end()
    if not last:
        return None
    at.extend(range(last, len(text) + 1))
    return "".join(out) + text[last:], at


def _bounded(short: str) -> str:
    """A short secret's pattern: only as a word of its own."""
    return r"(?<![A-Za-z0-9])" + re.escape(short) + r"(?![A-Za-z0-9])"


def _folded(text: str) -> str:
    """`text` for a caseless comparison: NFKC, case-folded, NFKC again (Unicode's
    NFKC_Casefold, near enough), so the three sigmas, or e-acute composed and not, are one."""
    return unicodedata.normalize("NFKC", unicodedata.normalize("NFKC", text).casefold())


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
        self._short: dict[str, str] = {}  # short secrets, matched with word boundaries
        # value, as it is once its escapes are read -> (secret name, checked)
        self._values: dict[str, tuple[str, bool]] = {}
        # of each value, the forms that have no other of its forms in them (`holds`)
        self._least: dict[str, None] = {}
        # unchecked? -> the regex of the shorter forms, and the long forms, longest first
        self._patterns: dict[bool, tuple[re.Pattern[str] | None, list[str]]] = {}
        self.tally = ScrubResult()  # everything this scrubber withheld, for the task's count

    def add(
        self, name: str, value: str, kind_override: str | None = None, *, literal: bool = True
    ) -> None:
        """Register a value. literal=False is for an env file's values (D1): redacted
        everywhere, but never something the policy's literal check refuses, so
        NODE_ENV=production doesn't make every later URL holding "production" an error."""
        if not value:
            return
        if not literal:
            if len(value) < MIN_SECRET_LEN:
                return  # F2: a file value under 4 characters isn't secret
            self._keep(value, name, False)
            for form, kind in variants(value):
                if len(form) >= MIN_SECRET_LEN:
                    self._forms.setdefault(form, (name, kind_override or kind, False))
            self._look_for(value)
            self._patterns.clear()
            return
        if entropy_bits(value) < 40:
            self.low_entropy.add(name)
        if len(value) < MIN_SECRET_LEN:
            self._short[value] = name
        else:
            self._keep(value, name, True)
            for form, kind in variants(value):
                current = self._forms.get(form)
                # first checked name wins; a checked name replaces a file's, never the reverse
                if current is None or not current[2]:
                    self._forms[form] = (name, kind_override or kind, True)
            self._look_for(value)
        self._patterns.clear()

    def _look_for(self, value: str) -> None:
        least: list[str] = []
        for form in sorted((form for form, _ in variants(value) if form in self._forms), key=len):
            if not any(shorter in form for shorter in least):
                least.append(form)
        self._least |= dict.fromkeys(least)

    def _keep(self, value: str, name: str, checked: bool) -> None:
        for text in {value, value.replace(" ", "+")}:  # a form writes a space as +
            if checked or text not in self._values:
                self._values[text] = (name, checked)

    def _escaped(self, text: str) -> list[tuple[int, int, str]]:
        """Where values are in `text` with some of their letters percent-escaped, perhaps more
        than once: (start, end, value). Encoders differ in which letters they escape and in the
        case of the digits, so the text is read as a server would, not matched with each way."""
        found, back = [], None
        for _ in range(ESCAPED_TIMES):
            if (read := _unescaped(text)) is None:
                break
            text, at = read
            back = at if back is None else [back[i] for i in at]
            for value in self._values:
                i = text.find(value)
                while i >= 0:
                    found.append((back[i], back[i + len(value)], value))
                    i = text.find(value, i + 1)
        return found

    def names(self) -> set[str]:
        return {n for n, _, _ in self._forms.values()} | set(self._short.values())

    def unchecked_label(self, text: str) -> str | None:
        """The literal=False name `text` is a whole form of, or None."""
        entry = self._forms.get(text)
        return entry[0] if entry is not None and not entry[2] else None

    def _compiled(self, unchecked: bool = True) -> tuple[re.Pattern[str] | None, list[str]]:
        """One alternation, longest form first, and the forms too long to compile in it
        (LONG_FORM), longest first. The checked set leaves file forms out, so a longer file
        form can't swallow a configured value inside it."""
        if unchecked not in self._patterns:
            forms = [f for f, (_, _, checked) in self._forms.items() if checked or unchecked]
            forms.sort(key=len, reverse=True)
            parts = [re.escape(f) for f in forms if len(f) < LONG_FORM]
            parts += [_bounded(s) for s in self._short]
            pattern = re.compile("|".join(parts)) if parts else None
            self._patterns[unchecked] = (pattern, [f for f in forms if len(f) >= LONG_FORM])
        return self._patterns[unchecked]

    def _matches(self, text: str, unchecked: bool = True) -> Iterator[tuple[int, int]]:
        """The spans of registered forms in `text`, as one alternation of every form,
        longest first, would find them: the leftmost, then the longest starting there, the
        next search starting where it ends. A long form is longer than every compiled one,
        so where both start at one place it wins, as it would in that alternation.

        Each source's next match is kept until a match passes its start, then searched for
        again from there: what is found at a place doesn't depend on where the search began
        (a lookbehind sees the whole text), and searching after every match would rescan
        the rest of the text each time."""
        pattern, long_forms = self._compiled(unchecked)
        # the long forms in the text (usually none), each to where it next starts
        ahead = {form: i for form in long_forms if (i := text.find(form)) >= 0}
        match = pattern.search(text) if pattern else None  # None: none left
        pos = 0
        while True:
            if match is not None and match.start() < pos:
                match = pattern.search(text, pos)
            best = match.span() if match else None
            for form, i in list(ahead.items()):
                if i < pos:  # overlapped by an earlier match: the next one after it
                    i = text.find(form, pos)
                    if i < 0:
                        del ahead[form]
                        continue
                    ahead[form] = i
                end = i + len(form)
                if best is None or i < best[0] or (i == best[0] and end > best[1]):
                    best = (i, end)
            if best is None:
                return
            yield best
            pos = best[1]

    def within(self, text: str) -> bool:
        """Whether `text` is part of any registered form, compared in any case and Unicode
        normal form: for code that must repeat no part of any value, however the value is
        written where it found `text`. (Finding the value in that text instead misses
        overlapping matches, and every way a case or a normal form can differ.)"""
        part = _folded(text)
        return bool(part) and any(part in _folded(form) for form in (*self._forms, *self._short))

    def find(self, text: str, unchecked: bool = False) -> set[str]:
        """Names of the registered secrets that appear in `text`, in any known form.

        Unchecked (file) forms count only with unchecked=True: the literal check and the
        model's `carried` names leave them out, redaction keeps them."""
        if not text:
            return set()
        found = set()
        for start, end in self._matches(text, unchecked):
            hit = text[start:end]
            if hit in self._forms:
                found.add(self._forms[hit][0])
            elif hit in self._short:
                found.add(self._short[hit])
        escaped = [self._values[value] for _, _, value in self._escaped(text)]
        return found | {name for name, checked in escaped if checked or unchecked}

    def holds(self, text: str) -> bool:
        """Whether `text` has a registered value in it, in any form: a fast no for a text that
        `scrub_text` would leave as it is, but for what only looks like a key. For an attached MCP
        server's messages, which can be many megabytes and seldom have one."""
        if any(form in text for form in self._least):
            return True
        if any(re.search(_bounded(short), text) for short in self._short):
            return True
        for _ in range(ESCAPED_TIMES):  # as `_escaped`, with no need to know where
            if "%" not in text or (read := _ESCAPES.sub(_letters, text)) == text:
                return False
            if any(value in read for value in self._values):
                return True
            text = read
        return False

    def spans(self, text: str) -> list[tuple[int, int]]:
        """Where registered forms are in `text`, every occurrence, with those that touch or
        overlap as one: for text that is kept, since scrub_text's leftmost match uses up the
        start of a value that overlaps it, and leaves that value's end."""
        found = [(start, end) for start, end, _ in self._escaped(text)]
        for form in self._forms:
            at = text.find(form)
            while at >= 0:
                found.append((at, at + len(form)))
                at = text.find(form, at + 1)
        for short in self._short:  # in a lookahead, so that one match doesn't hide the next
            starts = re.finditer(f"(?={_bounded(short)})", text)
            found += [(m.start(), m.start() + len(short)) for m in starts]
        out: list[tuple[int, int]] = []
        for start, end in sorted(found):
            if out and start <= out[-1][1]:
                start, end = out[-1][0], max(end, out.pop()[1])
            out.append((start, end))
        return out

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
        cut, moved = at, True
        while moved:
            moved = False
            for form in (*self._forms, *self._short):
                # the earliest occurrence starting in [cut - len + 1, cut), ending past cut
                i = text.find(form, max(0, cut - len(form) + 1), cut + len(form) - 1)
                if 0 <= i < cut:
                    cut, moved = i, True
        return cut

    def whole_tail(self, text: str) -> str:
        """`text`, cut off somewhere by a limit, without the start of a registered form at its
        end: the rest of the form is gone, so nothing else would match it. That start may be
        the end of a value that is whole, which is then taken out here, or what was left of it
        wouldn't match either."""
        text = text.rstrip("\ufffd")  # half a letter, where the cut fell inside one
        cut = len(text)
        for form in (*self._forms, *self._short):
            for size in range(min(len(form) - 1, len(text)), len(text) - cut, -1):
                if text.endswith(form[:size]):
                    cut = len(text) - size
                    break
        cut = min(cut, self._escaped_tail(text))
        if cut == len(text):
            return text
        for start, end in reversed(self.spans(text)):
            if start < cut < end:
                return text[:start] + REDACTED
        return text[:cut]

    def _escaped_tail(self, text: str) -> int:
        """Where the start of a value begins, with escaped letters, that `text` ends in."""
        cut = len(text)
        longest = max((len(value.encode()) for value in self._values), default=0)
        first = max(0, len(text) - longest * 3**ESCAPED_TIMES)  # no value begins before it
        text, back = text[first:], None
        for _ in range(ESCAPED_TIMES):
            if (read := _unescaped(text)) is None:
                break
            text, at = read
            back = at if back is None else [back[i] for i in at]
            whole = _HALF_ESCAPE.sub("", text)
            for value in self._values:
                for size in range(min(len(value) - 1, len(whole)), 0, -1):
                    if whole.endswith(value[:size]):
                        cut = min(cut, first + back[len(whole) - size])
                        break
        return cut

    def note(self, kind: str) -> None:
        """Count a value withheld outside the scrubber (a credential replaced by key)."""
        self.tally.hits[kind] += 1

    def scrub_text(self, text: str, result: ScrubResult | None = None) -> str:
        result = result if result is not None else self.tally
        kept, last = [], 0
        for start, end in self._matches(text):
            hit = text[start:end]
            result.hits[self._forms[hit][1] if hit in self._forms else "raw"] += 1
            kept += (text[last:start], REDACTED)
            last = end
        if kept:
            text = "".join(kept) + text[last:]
        kept, last = [], 0
        for start, end, _ in sorted(self._escaped(text)):
            if start >= last:
                result.hits["url"] += 1
                kept += (text[last:start], REDACTED)
            last = max(last, end)
        if kept:
            text = "".join(kept) + text[last:]
        if self.high_entropy == "off":
            return text

        out, last = [], 0
        for start, end, kind in credential_spans(text):
            if text[start:end] == REDACTED or start < last:
                continue
            result.hits[kind] += 1
            out.append(text[last:start])
            out.append(REDACTED if self.high_entropy == "redact" else text[start:end])
            last = end
        out.append(text[last:])
        return "".join(out)

    def scrub(self, obj, result: ScrubResult | None = None):
        """Recursively scrub strings (keys included) in JSON-like data."""
        result = result if result is not None else self.tally
        if isinstance(obj, str):
            return self.scrub_text(obj, result)
        if isinstance(obj, dict):
            out: dict = {}
            for k, v in obj.items():
                key = k if k in OWN_KEYS else self.scrub_text(str(k), result)
                while key in out:  # two keys redacted to the same text must not overwrite
                    key += "#"
                out[key] = self.scrub(v, result)
            return out
        if isinstance(obj, list | tuple):
            return [self.scrub(v, result) for v in obj]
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
