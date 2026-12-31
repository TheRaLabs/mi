"""The formats that keys come in, for `mi scan` (docs/sdlc/leaks/spec.md L3).

Known formats only, each with the prefix, length and letters its provider uses. Nothing here guesses
from how random a text looks: a transcript is full of ids, hashes and pictures in base64. scrub.py
does guess, since an answer that loses too much is safe and one that loses too little is not.

Where each format is from, read on 2026-12-30. These letters stand at the end of its line:
  G  gitleaks, config/gitleaks.toml
  B  betterleaks, config/betterleaks.toml
  T  trufflehog, pkg/detectors
  D  the provider's own docs or blog
A format that isn't in one of these isn't here.

Everything works on bytes. A file is read in pieces, and most of a piece is passed over by a search
for one letter (`_`, `-`, `.`), which is the only way Python does this at a useful speed.
"""

from __future__ import annotations

import re
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass

# How much a piece of a file needs of what is around it: an AWS secret has its id near it, and a
# private key is long.
BEFORE, AFTER = 1024, 64 * 1024

_BASE62 = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


@dataclass(frozen=True)
class Kind:
    """What can be said about a key of this kind. `page`: where one is replaced. Each was seen to
    exist on 2026-12-30: it answered where a wrong address beside it didn't, or the provider's docs
    name it. `api`: what `mi secrets add --api` calls the service."""

    page: str = ""
    api: str = ""


AWS, PRIVATE = "AWS secret access key", "private key"
KINDS = {
    "GitHub token": Kind("https://github.com/settings/tokens", "github"),
    "GitLab token": Kind("https://docs.gitlab.com/security/tokens/"),
    "npm token": Kind("https://docs.npmjs.com/revoking-access-tokens"),
    "PyPI token": Kind("https://pypi.org/manage/account/token/"),
    AWS: Kind(
        "https://docs.aws.amazon.com/IAM/latest/UserGuide/id-credentials-access-keys-update.html"
    ),
    "Google API key": Kind("https://console.cloud.google.com/apis/credentials"),
    "OpenAI API key": Kind("https://platform.openai.com/api-keys", "openai"),
    "Anthropic API key": Kind("https://platform.claude.com/settings/keys", "anthropic"),
    "Claude sign-in token": Kind(),
    "Slack token": Kind("https://api.slack.com/apps"),
    "Slack webhook": Kind("https://api.slack.com/apps"),
    "Stripe live key": Kind("https://dashboard.stripe.com/apikeys", "stripe"),
    "Stripe test key": Kind("https://dashboard.stripe.com/apikeys", "stripe"),
    "SendGrid API key": Kind("https://app.sendgrid.com/settings/api_keys"),
    "DigitalOcean token": Kind(
        "https://docs.digitalocean.com/reference/api/create-personal-access-token/"
    ),
    "Hugging Face token": Kind("https://huggingface.co/docs/hub/security-tokens"),
    "Shopify token": Kind(
        "https://shopify.dev/docs/apps/build/authentication-authorization/client-secrets/"
        "rotate-revoke-client-credentials"
    ),
    "1Password service account token": Kind(
        "https://developer.1password.com/docs/service-accounts/manage-service-accounts/"
    ),
    "Telegram bot token": Kind("https://core.telegram.org/bots/features#botfather"),
    "Cloudflare token": Kind(api="cloudflare"),
    "Vercel token": Kind(),
    "Supabase key": Kind("https://supabase.com/dashboard/account/tokens"),
    "Groq API key": Kind("https://console.groq.com/keys"),
    "xAI API key": Kind(),
    "OpenRouter API key": Kind("https://openrouter.ai/settings/keys"),
    "Perplexity API key": Kind(),
    "Replicate token": Kind("https://replicate.com/account/api-tokens"),
    "Tavily API key": Kind(),
    "Firecrawl API key": Kind(),
    "LangSmith key": Kind(),
    "Linear API key": Kind("https://linear.app/settings/account/security", "linear"),
    "Notion token": Kind(api="notion"),
    "Resend API key": Kind(api="resend"),
    "Figma token": Kind(),
    "Postman API key": Kind(),
    "Sentry token": Kind(),
    "Grafana token": Kind(api="grafana"),
    "Databricks token": Kind("https://docs.databricks.com/aws/en/dev-tools/auth/pat"),
    "Docker token": Kind("https://docs.docker.com/security/access-tokens/"),
    "HashiCorp Vault token": Kind(
        "https://developer.hashicorp.com/vault/docs/commands/token/revoke"
    ),
    PRIVATE: Kind(),
    # In a config file, by the name before it. One of these, and never the name as it is written
    # there: somebody else chose that, and it could hold anything.
    "token, by its name": Kind(),
    "secret, by its name": Kind(),
    "password, by its name": Kind(),
    "API key, by its name": Kind(),
    "Authorization header": Kind(),
}


@dataclass(frozen=True)
class Found:
    start: int
    end: int
    kind: str
    value: bytes  # the key, without what the file wraps it in. Never shown


@dataclass(frozen=True)
class _Shape:
    kind: str
    prefixes: tuple[bytes, ...]
    rest: re.Pattern[bytes]
    check: Callable[[bytes], bool] | None = None


def _checksum(key: bytes) -> bool:
    """GitHub's and npm's tokens end in the CRC32 of what is between the prefix and those last six
    letters, in base 62 (D: github.blog, "Behind GitHub's new authentication token formats" and
    "Announcing npm's new access token format"). Which letters come first in their base 62 is from
    CredSweeper's filter for them, value_github_check.py."""
    said = 0
    for letter in key[-6:]:
        said = said * 62 + _BASE62.index(letter)
    return said == zlib.crc32(key[4:-6])


def _shape(kind: str, prefixes: str, rest: str, check=None) -> _Shape:
    # nothing of the key's own letters may follow, or it is longer than the format allows
    return _Shape(
        kind,
        tuple(prefix.encode() for prefix in prefixes.split()),
        re.compile(f"(?:{rest})(?![\\w\\-])".encode()),
        check,
    )


_SHAPES = [
    _shape("GitHub token", "ghp_ gho_ ghu_ ghs_ ghr_", r"[A-Za-z0-9]{36}", _checksum),  # G D
    _shape("GitHub token", "ghs_", r"(?:[\w\-]{16,1000}+\.){2}[\w\-]{16,1000}"),  # T: an app's
    _shape("GitHub token", "github_pat_", r"\w{82}"),  # G. No checksum of these is documented
    _shape("GitLab token", "glpat- gldt- glrt- glft- glsoat- glffct-", r"[\w\-]{20}"),  # G D
    _shape("GitLab token", "glpat-", r"[\w\-]{27,300}+\.[0-9a-z]{9}"),  # G: the routable ones
    _shape("GitLab token", "glrt-", r"t\d_[\w\-]{27,300}+\.[0-9a-z]{9}"),  # G
    _shape("GitLab token", "glptt-", r"[0-9a-f]{40}"),  # G D
    _shape("GitLab token", "gloas-", r"[\w\-]{64}"),  # G D
    _shape("GitLab token", "glagent-", r"[\w\-]{50}"),  # G D
    _shape("npm token", "npm_", r"[A-Za-z0-9]{36}", _checksum),  # G D
    _shape("PyPI token", "pypi-", r"AgEIcHlwaS5vcmc[\w\-]{50,1000}"),  # G
    _shape("Google API key", "A", r"Iza[\w\-]{35}"),  # G
    _shape("Google API key", "AQ.", r"Ab8RN6[\w\-]{44}"),  # B: newer ones, for Gemini
    # B: "T3BlbkFJ" is "OpenAI" in base64, and is in the middle of each
    _shape("OpenAI API key", "sk-", r"[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}"),
    _shape("OpenAI API key", "sk-", r"(?:proj|svcacct|admin)-(?:[\w\-]{74}|[\w\-]{58}|[\w\-]{20})"
           r"T3BlbkFJ(?:[\w\-]{74}|[\w\-]{58}|[\w\-]{20})"),
    _shape("Anthropic API key", "sk-ant-", r"(?:api03|admin01)-[\w\-]{93}AA"),  # G T
    _shape("Claude sign-in token", "sk-ant-", r"o[ar]t01-[\w\-]{80,300}"),  # B
    _shape("OpenRouter API key", "sk-", r"or-v1-[0-9a-f]{64}"),  # T B
    _shape("Slack token", "xoxb-", r"[0-9]{10,13}-[0-9]{10,13}[A-Za-z0-9\-]{10,60}"),  # G
    _shape("Slack token", "xoxb-", r"[0-9]{8,14}-[A-Za-z0-9]{18,26}"),  # G
    _shape("Slack token", "xoxp- xoxe-", r"(?:[0-9]{10,13}-){3}[A-Za-z0-9\-]{28,34}"),  # G
    _shape("Slack token", "xoxe-", r"\d-[A-Za-z0-9]{146}"),  # G
    _shape("Slack token", "xapp-", r"\d-[A-Z0-9]{6,20}-\d{6,20}-[A-Za-z0-9]{20,100}"),  # G
    _shape("Stripe live key", "sk_live_ rk_live_", r"[A-Za-z0-9]{20,247}"),  # T
    _shape("Stripe test key", "sk_test_ rk_test_", r"[A-Za-z0-9]{20,247}"),  # G, and T's length
    _shape("SendGrid API key", "SG.", r"[\w\-]{22}\.[\w\-]{43}"),  # G: 66 in all. T: two parts
    _shape("DigitalOcean token", "dop_v1_ doo_v1_ dor_v1_", r"[0-9a-f]{64}"),  # G T
    _shape("Hugging Face token", "hf_ api_org_", r"[A-Za-z0-9]{34}"),  # T
    _shape("Shopify token", "shpat_ shpca_ shppa_ shpss_", r"[0-9a-fA-F]{32}"),  # G
    _shape("1Password service account token", "ops_", r"eyJ[A-Za-z0-9+/]{250,4000}={0,3}"),  # G
    _shape("Cloudflare token", "cfut_ cfat_", r"[A-Za-z0-9]{40}[0-9a-f]{8}"),  # B
    _shape("Vercel token", "vcp_ vck_ vca_ vcr_ vci_", r"[\w\-]{56}"),  # B
    _shape("Supabase key", "sbp_", r"[0-9a-z]{40}"),  # T
    _shape("Supabase key", "sb_secret_", r"[\w\-]{31}"),  # B
    _shape("Groq API key", "gsk_", r"[A-Za-z0-9]{52}"),  # T B
    _shape("xAI API key", "xai-", r"\w{80}"),  # T
    _shape("Perplexity API key", "pplx-", r"[A-Za-z0-9]{48}"),  # G
    _shape("Replicate token", "r8_", r"[\w\-]{37}"),  # T
    _shape("Tavily API key", "tvly-", r"[A-Za-z0-9]{32}|[A-Za-z0-9]{6}-[A-Za-z0-9]{42}"),  # B
    _shape("Firecrawl API key", "fc-", r"[0-9a-f]{32}"),  # B
    _shape("LangSmith key", "lsv2_pt_ lsv2_sk_", r"[0-9a-f]{32}_[0-9a-f]{10}"),  # T
    _shape("Linear API key", "lin_api_", r"[A-Za-z0-9]{40}"),  # G T
    _shape("Notion token", "ntn_", r"[0-9]{11}[A-Za-z0-9]{35}"),  # G
    _shape("Resend API key", "re_", r"[1-9A-HJ-NP-Za-km-z]{8}_[1-9A-HJ-NP-Za-km-z]{24}"),  # B
    _shape("Figma token", "figd_", r"[\w\-]{38,42}"),  # B
    _shape("Postman API key", "PMAK-", r"[0-9a-f]{24}-[0-9a-f]{34}"),  # G
    _shape("Sentry token", "sntryu_", r"[0-9a-f]{64}"),  # G T
    _shape("Grafana token", "glsa_", r"[A-Za-z0-9]{32}_[0-9A-Fa-f]{8}"),  # G
    _shape("Docker token", "dckr_pat_", r"[\w\-]{27}"),  # T B
    _shape("Docker token", "dckr_oat_", r"[\w\-]{32}"),  # T B
    _shape("HashiCorp Vault token", "hvs.", r"[\w\-]{90,120}"),  # G
]  # fmt: skip

# Each finds the letter a prefix ends in, and goes on at once unless a key could follow it.
_MARKS = [
    re.compile(mark)
    for mark in (
        rb"_(?<=[A-Za-z0-9]_)(?=[\w\-]{16}|(?i:access_?key))",
        rb"-(?<=[A-Za-z0-9]-)(?=[\w\-]{16})",  # not in a line of dashes
        rb"\.(?=[\w\-]{20})",
        rb"A(?=Iza|KIA|SIA)",
    )
]
_BY_PREFIX = [(prefix, shape) for shape in _SHAPES for prefix in shape.prefixes]
PREFIXES = tuple({prefix for prefix, _ in _BY_PREFIX})
_LONGEST = max(map(len, PREFIXES))

# What may stand right before a key: no letter or digit, but for the end of an escape (\n or \u001b
# in JSON, %3D in a URL) or of a color (ESC[32m).
_EDGE = re.compile(
    rb"(?:\A|[^A-Za-z0-9]|\\[nrtbfv]|\\[ux][0-9a-fA-F]{2,4}|%[0-9A-Fa-f]{2}|\[[0-9;]{0,9}m)\Z"
)

# ------------------------------------------------------------- those with no prefix of that sort

_TELEGRAM = re.compile(rb":(?=AA[\w\-]{33}(?![\w\-]))")  # T: the lengths. G: it begins with A
_TELEGRAM_ID = re.compile(rb"[0-9]{8,10}\Z")
_DATABRICKS = re.compile(rb"dapi[0-9a-f]{32}(?:-\d)?(?![\w\-])")  # G T
_WEBHOOK = re.compile(  # G
    rb"hooks\.slack\.com/(?:services|workflows|triggers)/([A-Za-z0-9+/]{43,56})(?![A-Za-z0-9+/])"
)
# The id is no secret (G has its letters). What counts is the secret near it, which has nothing to
# tell it by but 40 letters of base64 (T). A hash has 40 too, and no capitals.
_AWS_ID = re.compile(rb"A(?:KIA|SIA)[A-Z2-7]{16}(?![A-Za-z0-9])")
_AWS_SECRET = re.compile(rb"(?:(?<![A-Za-z0-9+/\\])|\\[nrt])([A-Za-z0-9+/]{40})(?![A-Za-z0-9+/=])")
_AWS_NAMED = re.compile(
    rb"(?i:access_?key)[\\\"'\s]{0,8}[:=][\\\"'\s]{0,8}([A-Za-z0-9+/]{40})(?![A-Za-z0-9+/=])"
)
_AWS_NEAR = 400

# A private key is read line by line, as it is or escaped in JSON (each level of which doubles the
# backslashes: 15 are four levels). A line may have before it the number that an agent's own tool for
# reading files puts there, and the sign of a diff, which is in the first column.
# (Every repeat in this file has a limit, or can't be begun anew inside itself: a text of nothing but
# backslashes must not take the square of its length. test_linear.py tries them.)
_END = rb"(?:\\{1,15}[nr]|\\{1,15}u000[aAdD]|[\r\n])"
_BEFORE_A_LINE = (
    _END
    + rb"(?: {0,8}[0-9]{1,6}(?:\\{1,15}t|\t|\xe2\x86\x92|\\{1,15}u2192))?(?P<sign>-{1,3}|\+?)[ \t]{0,40}"
)
_BASE64 = rb"(?:[A-Za-z0-9+/=]|\\{1,15}/|\\{1,15}u00[23][0-9a-fA-F])"
_PEM_BEGIN = re.compile(rb"-----BEGIN (?:[A-Z0-9]{1,12} ){0,3}\Z")
_PEM_HEAD = re.compile(rb"PRIVATE KEY(?: BLOCK)?-----(?P<text>" + _BASE64 + rb"{0,20000}+)")
_PEM_LINE = re.compile(  # or a header: "Proc-Type: 4,ENCRYPTED"
    _BEFORE_A_LINE
    + rb"(?:(?P<header>[A-Za-z\-]{3,20}: [^\\\r\n\"]{0,200})|(?P<text>"
    + _BASE64
    + rb"{0,20000}+))"
)
_PEM_LAST = re.compile(rb"(?:" + _BEFORE_A_LINE + rb")?-----END [A-Z ]{0,30}KEY(?: BLOCK)?-----")
_PEM_ESCAPED = re.compile(rb"\\{1,15}(?:/|u00([23][0-9a-fA-F]))")
_BLANKS = 20  # lines with nothing in them, one after another, before it is taken to have ended


def _private(data: bytes, start: int, at: int) -> Iterator[Found]:
    """The private key whose BEGIN is at `start`, and `at` its "PRIVATE KEY". Two of them, where a diff
    takes one out and puts another in its place."""
    if (head := _PEM_HEAD.match(data, at)) is None:
        return
    lines = [(start, b"", head["text"])] if head["text"] else []  # (where, sign, text)
    signs, at, blank = [], head.end(), 0
    end = at
    while blank < _BLANKS and (line := _PEM_LINE.match(data, at)):
        at = line.end()
        if line["text"]:
            lines.append((line.start(), line["sign"][:1], line["text"]))
        elif lines or line["header"] is None:  # a header comes before the key only
            blank += 1
            continue
        signs.append(line["sign"][:1])
        end, blank = at, 0
    if last := _PEM_LAST.match(data, end):
        end = last.end()
    # A + is a letter of base64 too. It is a diff's where other lines have a -, and where the first
    # line has one after a BEGIN that isn't at the start of its own line
    if b"-" not in signs and not (signs[:1] == [b"+"] and data[start - 1 : start] in (b"+", b" ")):
        lines = [(where, b"", sign + text) for where, sign, text in lines]
    first = next((sign for _, sign, _ in lines if sign), b"")
    turn = next((where for where, sign, _ in lines if sign not in (b"", first)), end)
    keys = [(start, turn, [text for _, sign, text in lines if sign in (b"", first)])]
    if turn < end:  # and the other one, from the first line with its sign
        keys.append((turn, end, [text for _, sign, text in lines if sign != first]))
    for begins, ends, texts in keys:
        key = _PEM_ESCAPED.sub(lambda m: bytes([int(m[1], 16)]) if m[1] else b"/", b"".join(texts))
        # 64 or more (G), which is what the shortest has (Ed25519). A guide's has dots there
        if len(key.rstrip(b"=")) >= 64 and len(set(key)) >= 16:
            yield Found(begins, ends, PRIVATE, key)


def _starts(data: bytes, at: int) -> bool:
    return _EDGE.search(data[max(0, at - 12) : at]) is not None


def _prefixed(data: bytes, lo: int, hi: int) -> Iterator[Found]:
    for mark in _MARKS:
        for match in mark.finditer(data, lo):
            at = match.end()
            if at > hi + _LONGEST:
                break
            before = data[max(0, at - _LONGEST) : at]
            if before.endswith(PREFIXES):
                yield from _with_prefix(data, at, before)
            if before[-7:].lower() == b"secret_":
                yield from _named_aws(data, at)
            elif data[at : at + 3] in (b"KIA", b"SIA"):
                yield from _beside_an_id(data, at - 1)


def _with_prefix(data: bytes, at: int, before: bytes) -> Iterator[Found]:
    for prefix, shape in _BY_PREFIX:
        if before.endswith(prefix) and (rest := shape.rest.match(data, at)):
            start, key = at - len(prefix), prefix + rest[0]
            if (
                _starts(data, start)
                and (shape.check is None or shape.check(key))
                and not is_example(rest[0])
            ):
                yield Found(start, rest.end(), shape.kind, key)
                return


def _named_aws(data: bytes, at: int) -> Iterator[Found]:
    """AWS_SECRET_ACCESS_KEY=..., and the SecretAccessKey that AWS answers with."""
    if (match := _AWS_NAMED.match(data, at)) and _aws_like(match[1]):
        yield Found(match.start(1), match.end(1), AWS, match[1])


def _beside_an_id(data: bytes, at: int) -> Iterator[Found]:
    if (ident := _AWS_ID.match(data, at)) and _starts(data, at):
        first = max(0, at - _AWS_NEAR)
        for secret in _AWS_SECRET.finditer(data[first : ident.end() + _AWS_NEAR]):
            if _aws_like(secret[1]):
                start = first + secret.start(1)
                yield Found(start, start + 40, AWS, secret[1])


def _aws_like(value: bytes) -> bool:
    return (
        len(set(value)) >= 20
        and all(re.search(letters, value) for letters in (rb"[a-z]", rb"[A-Z]", rb"[0-9]"))
        and not is_example(value)
    )


def _all(data: bytes, text: bytes, lo: int, hi: int) -> Iterator[int]:
    at = data.find(text, lo)
    while 0 <= at < hi:
        yield at
        at = data.find(text, at + 1)


def _others(data: bytes, lo: int, hi: int) -> Iterator[Found]:
    for match in _TELEGRAM.finditer(data, lo):
        if match.start() > hi:
            break
        bot = _TELEGRAM_ID.search(data[max(0, match.start() - 10) : match.start()])
        if bot is None:
            continue
        start, end = match.start() - len(bot[0]), match.end() + 35
        if _starts(data, start) and not is_example(data[match.end() : end]):
            yield Found(start, end, "Telegram bot token", data[start:end])
    for at in _all(data, b"dapi", lo, hi):
        match = _DATABRICKS.match(data, at)
        if match and _starts(data, at) and not is_example(match[0]):
            yield Found(at, match.end(), "Databricks token", match[0])
    for at in _all(data, b"hooks.slack.com/", lo, hi):
        if (match := _WEBHOOK.match(data, at)) and not is_example(match[1]):
            yield Found(at, match.end(), "Slack webhook", match[0])
    for at in _all(data, b"ecretAccessKey", lo, hi):
        yield from _named_aws(data, at + len(b"ecret"))
    for at in _all(data, b"PRIVATE KEY", lo, hi):
        begin = _PEM_BEGIN.search(data[max(0, at - 60) : at])
        if begin:
            yield from _private(data, at - len(begin[0]), at)


def find(data: bytes, lo: int = 0, hi: int | None = None) -> list[Found]:
    """The keys of a known format in `data`, in order, that begin from `lo` to before `hi`. The rest
    of `data` is what is around that part (BEFORE and AFTER)."""
    hi = len(data) if hi is None else hi
    # looked for a little further on both sides: a private key begins before its mark, and an AWS
    # secret may be on either side of its id
    wide = max(0, lo - _AWS_NEAR), min(len(data), hi + _AWS_NEAR + 100)
    found = apart([*_prefixed(data, *wide), *_others(data, *wide)])
    return [one for one in found if lo <= one.start < hi]


def apart(found: list[Found]) -> list[Found]:
    """In order, and of those that overlap only the first."""
    out: list[Found] = []
    for one in sorted(found, key=lambda f: (f.start, -f.end)):
        if not out or one.start >= out[-1].end:
            out.append(one)
    return out


# ----------------------------------------------------------------------------- what isn't a key

_EXAMPLE = re.compile(
    rb"example|placeholder|change[_\-]?me|redacted|dummy|sample[_\-]|insert[_\-]|your[_\-]|[_\-]your"
    rb"|\.\.\.|x{6}|\*{3}",
    re.IGNORECASE,
)


def is_example(rest: bytes) -> bool:
    """Whether what follows a prefix was made up for a guide: a word that says so, a few letters
    repeated, or letters in the order of the alphabet. A random key has these too seldom to count."""
    return bool(_EXAMPLE.search(rest)) or len(set(rest)) < 8 or _counts_up(rest)


def _counts_up(text: bytes) -> bool:
    """abcdefgh or 12345678: eight in a row, each one more than the last."""
    text, run = text.lower(), 1
    for one, following in zip(text, text[1:], strict=False):
        run = run + 1 if following == one + 1 else 1
        if run == 8:
            return True
    return False


# ----------------------------------------------------------------- by its name, in a config file

_NAME = re.compile(
    rb"(?i:(?P<header>authorization)|(?P<token>token)|(?P<secret>secret)"
    rb"|(?P<password>passw(?:or)?d|passphrase)"
    rb"|(?P<key>(?:api|access|secret|private|signing|client|consumer|master|auth|service|license"
    rb"|subscription|encryption)[_\-]?key))"
    rb"|(?P<other>(?<=[A-Z0-9])_KEY)"  # OPENAI_KEY
)
_SAID = {
    "header": "Authorization header",
    "token": "token, by its name",
    "secret": "secret, by its name",
    "password": "password, by its name",
    "key": "API key, by its name",
    "other": "API key, by its name",
}
_IS = re.compile(
    rb"\\{0,3}[\"']?(?:[ \t]{0,4}(?:=>|:=|[:=])[ \t]{0,4}|(?P<flag>\\{0,3}[\"']?,\s{0,40}|[ \t])(?=\S))"
)
# "in quotes", 'in quotes', or up to a space or a sign that ends it. Any quote may be escaped. (No
# more than a value may have, and one: a line of "token:token:..." would be read again for each)
_VALUE = re.compile(
    rb"\\{0,3}\"((?:[^\"\\\r\n]|\\{1,15}[^\"\\\r\n]){0,4097}+)|\\{0,3}'([^'\r\n]{0,4097}+)"
    rb"|([^\s\"'`,;(){}\[\]]{1,4097}+)"
)
_SCHEME = re.compile(
    rb"(?i:bearer|basic|token|bot|api-?key|key)\s{1,8}([^\s\"'`,;(){}\[\]\\]{1,4097}+)"
)
_FLAG = re.compile(rb"--[\w\-]{0,40}\Z")
_PUBLIC = re.compile(rb"(?i:public|publishable|anon)[\w\-]{0,20}\Z")
# Where the key is, and not the key: ${VAR}, {env:VAR}, {{x}}, %VAR%, op://..., a path, a host, or
# the name of a variable
_REFERENCE = re.compile(
    rb"[${<?]|%\w{1,64}%|[a-z][a-z0-9+.\-]{0,30}://|~?/|\.{1,2}/|[A-Za-z]:[\\/]"
    rb"|(?:[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+|[a-z0-9\-]+(?:\.[a-z0-9\-]+)+(?::\d+)?)\Z"
)
# a token whose checksum isn't right, since one with the right one was found by its format
_CHECKED = re.compile(rb"(?:gh[pousr]|npm)_[A-Za-z0-9]{36}\Z")


def find_named(data: bytes, lo: int = 0, hi: int | None = None) -> list[Found]:
    """In a config file: the value of a GITHUB_TOKEN, an "apiKey", an `--api-key` or an
    `Authorization: Bearer`, in any format, unless it says where a key is or is an example."""
    hi = len(data) if hi is None else hi
    found = []
    for name in _NAME.finditer(data, lo):
        if name.start() >= hi:
            break
        before = data[max(0, name.start() - 40) : name.start()]
        after = _IS.match(data, name.end())
        if after is None or _PUBLIC.search(before):
            continue
        # with only a comma or a space between the two, the name has to be a flag: "--token", "x"
        if after["flag"] is not None and not _FLAG.search(before):
            continue
        if (value := _VALUE.match(data, after.end())) is None:
            continue
        part = value.lastindex or 1
        start, text = value.start(part), value[part]
        if scheme := _SCHEME.match(data, start):
            start, text = scheme.start(1), scheme[1]
        text = text.rstrip(b"\\")
        if _is_value(text):
            found.append(Found(start, start + len(text), _SAID[name.lastgroup or ""], text))
    return apart(found)


def _is_value(value: bytes) -> bool:
    if not 8 <= len(value) <= 4096 or re.search(rb"\s", value):
        return False
    if _REFERENCE.match(value) or b"${" in value or b"{{" in value:
        return False
    if _EXAMPLE.search(value) or _counts_up(value) or _CHECKED.match(value):
        return False
    if len(set(value)) < (8 if len(value) >= 20 else 5):
        return False
    # a password that somebody chose has a digit or a sign in it. "required" is only a word, and
    # process.env.TOKEN three
    return bool(re.search(rb"[A-Za-z]", value) and re.search(rb"[^A-Za-z_\-.]", value))
