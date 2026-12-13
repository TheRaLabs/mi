"""The output scrubber: the last thing every result passes through.

Two layers:

1. Exact matching against every secret used in the task, in each encoding a value tends
   to travel in: raw, JSON-escaped, URL-encoded, hex, and base64 (standard and URL-safe).
   Base64 is matched at all three byte alignments, so a secret is still caught when it
   sits inside a longer blob (e.g. `user:password` in a Basic auth header).
2. A heuristic pass for credential-shaped strings the task never registered: known token
   prefixes and long high-entropy tokens.

The scrubber reports what it did (counts and kinds), never the values.
"""

from __future__ import annotations

import base64
import json
import math
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from urllib.parse import quote, quote_plus

REDACTED = "[REDACTED]"
MIN_SECRET_LEN = 4  # shorter values are matched raw with word boundaries only
_B64_SKIP = {0: 0, 1: 2, 2: 3}  # leading chars mixed with the unknown preceding bytes

# Well-known credential prefixes. A match needs at least 10 chars after the prefix.
TOKEN_PREFIXES = (
    "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "sk-ant-", "sk-proj-",
    "sk-", "sk_live_", "rk_live_", "xoxb-", "xoxp-", "xoxa-", "xapp-", "AKIA", "ASIA", "AIza",
    "hf_", "npm_", "pypi-", "SG.", "dop_v1_", "shpat_", "op_",
)  # fmt: skip
_PREFIX_RE = re.compile(
    "(?:" + "|".join(re.escape(p) for p in TOKEN_PREFIXES) + r")[A-Za-z0-9_\-.]{10,}"
)
_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+_\-=.~]{20,}")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")


def shannon_entropy(text: str) -> float:
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def looks_high_entropy(token: str) -> bool:
    if len(token) < 20 or _UUID_RE.match(token) or _HEX_RE.match(token):
        return False
    if not (re.search(r"[0-9]", token) and re.search(r"[A-Za-z]", token)):
        return False
    return shannon_entropy(token) >= 3.6


def entropy_bits(value: str) -> float:
    """A rough upper bound on how guessable a value is: length x log2(alphabet in use)."""
    classes = 0
    classes += 10 if re.search(r"[0-9]", value) else 0
    classes += 26 if re.search(r"[a-z]", value) else 0
    classes += 26 if re.search(r"[A-Z]", value) else 0
    classes += 33 if re.search(r"[^0-9A-Za-z]", value) else 0
    return len(value) * math.log2(max(classes, 2))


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
    escaped = json.dumps(value)[1:-1]
    forms.append((escaped, "json"))
    for encoded in (quote(value, safe=""), quote(value), quote_plus(value)):
        forms.append((encoded, "url"))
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


class Scrubber:
    """Holds the secrets of one task and redacts them from anything given to it."""

    def __init__(self, high_entropy: str = "redact"):
        if high_entropy not in ("redact", "warn", "off"):
            raise ValueError("high_entropy must be redact, warn or off")
        self.high_entropy = high_entropy
        self._forms: dict[str, tuple[str, str]] = {}  # form -> (secret name, kind)
        self.low_entropy: set[str] = set()  # names whose values could be enumerated
        self._short: dict[str, str] = {}  # short secrets, matched with word boundaries
        self._pattern: re.Pattern[str] | None = None

    def add(self, name: str, value: str, kind_override: str | None = None) -> None:
        if not value:
            return
        if entropy_bits(value) < 40:
            self.low_entropy.add(name)
        if len(value) < MIN_SECRET_LEN:
            self._short[value] = name
        else:
            for form, kind in variants(value):
                self._forms.setdefault(form, (name, kind_override or kind))
        self._pattern = None

    def names(self) -> set[str]:
        return {n for n, _ in self._forms.values()} | set(self._short.values())

    def _compiled(self) -> re.Pattern[str] | None:
        if self._pattern is None:
            parts = [re.escape(f) for f in sorted(self._forms, key=len, reverse=True)]
            parts += [r"(?<![A-Za-z0-9])" + re.escape(s) + r"(?![A-Za-z0-9])" for s in self._short]
            self._pattern = re.compile("|".join(parts)) if parts else None
        return self._pattern

    def find(self, text: str) -> set[str]:
        """Names of the registered secrets that appear in `text`, in any known form."""
        pattern = self._compiled()
        if not pattern or not text:
            return set()
        found = set()
        for match in pattern.finditer(text):
            hit = match.group(0)
            if hit in self._forms:
                found.add(self._forms[hit][0])
            elif hit in self._short:
                found.add(self._short[hit])
        return found

    def scrub_text(self, text: str, result: ScrubResult | None = None) -> str:
        result = result if result is not None else ScrubResult()
        pattern = self._compiled()
        if pattern:

            def exact(match: re.Match[str]) -> str:
                hit = match.group(0)
                kind = self._forms[hit][1] if hit in self._forms else "raw"
                result.hits[kind] += 1
                return REDACTED

            text = pattern.sub(exact, text)
        if self.high_entropy == "off":
            return text

        def prefix(match: re.Match[str]) -> str:
            result.hits["prefix"] += 1
            return REDACTED if self.high_entropy == "redact" else match.group(0)

        text = _PREFIX_RE.sub(prefix, text)

        def entropy(match: re.Match[str]) -> str:
            token = match.group(0)
            if token == REDACTED or not looks_high_entropy(token):
                return token
            result.hits["entropy"] += 1
            return REDACTED if self.high_entropy == "redact" else token

        return _CANDIDATE_RE.sub(entropy, text)

    def scrub(self, obj, result: ScrubResult | None = None):
        """Recursively scrub strings (keys included) in JSON-like data."""
        result = result if result is not None else ScrubResult()
        if isinstance(obj, str):
            return self.scrub_text(obj, result)
        if isinstance(obj, dict):
            return {self.scrub_text(str(k), result): self.scrub(v, result) for k, v in obj.items()}
        if isinstance(obj, list | tuple):
            return [self.scrub(v, result) for v in obj]
        return obj


def scrub_all(scrubber: Scrubber, items: Iterable[str]) -> list[str]:
    return [scrubber.scrub_text(s) for s in items]
