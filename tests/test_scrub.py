import base64
import json
import random
import re
import string
import time
from urllib.parse import quote, quote_plus

import pytest

from mi_bot.matching import Index, _Ladder, _sums
from mi_bot.scrub import LONG_FORM, REDACTED, Scrubber, looks_high_entropy, variants

ALPHABET = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]{};:,.<>/?|~ '\"\\"


def random_secret(rng: random.Random, n: int | None = None) -> str:
    return "".join(rng.choice(ALPHABET) for _ in range(n or rng.randint(8, 48)))


def encodings(secret: str) -> dict[str, str]:
    raw = secret.encode()
    return {
        "raw": secret,
        "json": json.dumps(secret)[1:-1],
        "quote": quote(secret, safe=""),
        "quote_plus": quote_plus(secret),
        "hex": raw.hex(),
        "HEX": raw.hex().upper(),
        "b64": base64.b64encode(raw).decode(),
        "b64_nopad": base64.b64encode(raw).decode().rstrip("="),
        "b64url": base64.urlsafe_b64encode(raw).decode(),
    }


@pytest.mark.parametrize("seed", range(40))
def test_every_encoding_is_caught_at_random_offsets(seed):
    rng = random.Random(seed)
    secret = random_secret(rng)
    s = Scrubber(high_entropy="off")
    s.add("tok", secret)
    for name, form in encodings(secret).items():
        before = "x" * rng.randint(0, 30)
        text = f"before {before}{form} after"
        out = s.scrub_text(text)
        assert form not in out, f"{name} survived"
        assert REDACTED in out


@pytest.mark.parametrize("seed", range(40))
def test_base64_inside_a_larger_blob_at_any_alignment(seed):
    rng = random.Random(1000 + seed)
    secret = random_secret(rng, rng.randint(10, 40))
    prefix = random_secret(rng, rng.randint(0, 20)).encode()
    suffix = random_secret(rng, rng.randint(0, 20)).encode()
    blob = base64.b64encode(prefix + secret.encode() + suffix).decode()
    s = Scrubber(high_entropy="off")
    s.add("tok", secret)
    assert s.find(blob) == {"tok"}, "secret embedded in base64 blob was not found"
    assert REDACTED in s.scrub_text(blob)


def test_basic_auth_header_password_is_caught():
    s = Scrubber(high_entropy="off")
    s.add("pw", "correct horse battery staple")
    header = "Basic " + base64.b64encode(b"alice:correct horse battery staple").decode()
    assert s.find(header) == {"pw"}


def test_nested_objects_and_keys_are_scrubbed(canary):
    s = Scrubber(high_entropy="off")
    s.add("tok", canary)
    data = {"summary": f"token is {canary}", "data": {canary: [1, {"x": quote(canary)}]}}
    out = json.dumps(s.scrub(data))
    for form in encodings(canary).values():
        assert form not in out


def test_result_counts_kinds_without_values(canary):
    from mi_bot.scrub import ScrubResult

    s = Scrubber(high_entropy="off")
    s.add("tok", canary)
    res = ScrubResult()
    s.scrub_text(f"{canary} {canary.encode().hex()}", res)
    assert res.count == 2 and res.kinds == ["hex", "raw"]


def test_short_secrets_use_word_boundaries():
    s = Scrubber(high_entropy="off")
    s.add("pin", "42")
    assert s.scrub_text("pin 42 ok") == f"pin {REDACTED} ok"
    assert s.scrub_text("version 1.420") == "version 1.420"


@pytest.mark.parametrize(
    "token",
    [
        "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
        "sk-ant-api03-" + "Zx9" * 10,
        "AKIAIOSFODNN7EXAMPLE",
        "xoxb-1234567890-abcdefghij",
    ],
)
def test_known_prefixes_redacted(token):
    out = Scrubber().scrub_text(f"key={token}")
    assert token not in out


def test_high_entropy_tokens_redacted_but_not_ids():
    s = Scrubber()
    jwtish = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    out = s.scrub_text(f"auth {jwtish} done")
    assert jwtish not in out
    keep = [
        "550e8400-e29b-41d4-a716-446655440000",  # uuid
        "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",  # sha256 hex
        "internationalization",  # long word
        "/api/v1/users/12345/repos",
    ]
    for token in keep:
        assert token in s.scrub_text(f"value {token} end")


def test_warn_mode_counts_but_keeps():
    from mi_bot.scrub import ScrubResult

    token = "Zq8xL2mN4pR7tV9wY1bC3dF5"
    assert looks_high_entropy(token)
    res = ScrubResult()
    assert token in Scrubber(high_entropy="warn").scrub_text(token, res)
    assert res.hits["entropy"] == 1


# Random tokens with no digit, each missed by the old has-a-digit rule. (A token_urlsafe(24)
# has none 0.44% of the time; an alphanumeric 20-char key 3%.) The rule is statistical:
# PHodIvuHgozHTYdEOuSu_caHlTU_FJ-O is still missed, its letter pairs happening to be common
# English ones, as are about 3% of 32-character digit-free tokens.
DIGIT_FREE_TOKENS = [
    "cqvFSuVtPtEtFB_LbQJwBlkqXukzIADc",
    "JSxuQPbxUGOhTtTZeYlRmKWBYJWEyGil",
    "XwAohtewJINouKRHR-hlTFjOpoX_FnwPrbjZVdaj-ZM",
    "njBbSzGOBHQTyhmJowQzyNyLWFfQFEyI",
    "WIxNVjSslEQJgzmgMTmOIsyQmlbnuLcxpbRoQtRx",
]


@pytest.mark.parametrize("token", DIGIT_FREE_TOKENS)
def test_random_tokens_with_no_digit_are_redacted(token):
    out = Scrubber().scrub_text(f"Your new key: {token}. Keep it safe.")
    assert token not in out and REDACTED in out


def test_most_random_tokens_with_no_digit_are_caught():
    """The digit-free rule is statistical, so measure it on a seeded population."""
    rng = random.Random(2026)
    alphabet = string.ascii_letters + "-_"  # a token_urlsafe body, minus its digits
    tokens = ["".join(rng.choice(alphabet) for _ in range(32)) for _ in range(2000)]
    missed = sum(not looks_high_entropy(t) for t in tokens)
    assert missed / len(tokens) < 0.05


@pytest.mark.parametrize(
    "name",
    [
        "ThisIsAVeryLongClassNameForSomething",
        "getElementsByTagName",
        "XMLHttpRequestEventTarget",
        "SecurityPolicyViolationEventInit",
        "AbstractSingletonProxyFactoryBean",
        "estimatedDeliveryDateTime",
        # acronyms and abbreviations: the hardest real names measured
        "kCVPixelBufferHeightKey",
        "CGIXMLRPCRequestHandler",
        "RTCDTMFSenderEventMap",
        "lbBoxLineDashSegLenF",
        "PyCF_ALLOW_INCOMPLETE_INPUT",
        "unstable_DEFAULT_INITIAL_NUM_TO_RENDER",
        "Donaudampfschifffahrtsgesellschaft",
    ],
)
def test_long_names_with_no_digit_are_kept(name):
    text = f"call {name} now"
    assert Scrubber().scrub_text(text) == text


def test_find_reports_which_secret():
    s = Scrubber(high_entropy="off")
    s.add("a", "first-secret-value")
    s.add("b", "second-secret-value")
    assert s.find(quote_plus("second-secret-value")) == {"b"}
    assert s.find("nothing here") == set()


@pytest.mark.parametrize(
    "text",
    # (CamelCase-only runs like Org/Repo2024 are deliberately still judged whole: telling
    # them apart from a random base64 key would risk missing a key; see scrub._path_like)
    [
        "Photos/IMG_20240512_1234.JPG",
        "release/v1.2.3-rc4/build_2024",
        "docs/sdlc/v0.1/plan.md",
    ],
)
def test_slash_runs_with_path_characters_are_not_base64(text):
    """Round-4 nit: '.', '_' or '-' never occur in standard base64, so such runs are paths."""
    assert Scrubber().scrub_text(text) == text


def test_dates_count_as_low_entropy():
    from mi_bot.scrub import entropy_bits

    assert entropy_bits("1990-05-17") < 40 and entropy_bits("94103-1234") < 40
    assert entropy_bits("tok-A1b2C3d4E5f6G7h8") > 40


def test_numeric_json_values_are_scrubbed():
    """Round-5 I-1: a numeric secret echoed as a JSON number must be redacted too."""
    s = Scrubber(high_entropy="off")
    s.add("acct", "123456789012345")
    out = s.scrub({"accounts": [{"number": 123456789012345, "balance": 90.5, "ok": True}]})
    assert out["accounts"][0]["number"] == REDACTED
    assert out["accounts"][0]["balance"] == 90.5 and out["accounts"][0]["ok"] is True


def test_base64_key_followed_by_a_capitalised_word_is_caught():
    """Round-5 nit 3: only an extension-like '.' is path evidence."""
    out = Scrubber().scrub_text("key wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY.Rotate it")
    assert "bPxRfiCYEXAMPLEKEY" not in out


# Standard base64 with a '/' (an AWS secret access key is 40 such characters). Each was
# missed, at least in part, when a leading '/' or one lowercase segment made the whole
# run count as a path: its pieces were then judged alone, each too short to flag.
SLASHED_BASE64_KEYS = [
    "/OrYIc1fCaLRMtcDjV95AHbC9QwOjPf5KCdWCDEK",  # starts with '/' (1 key in 64 does)
    "ley/8q5TcThBbQoI1VC3dukQisciZ8tsYEhgPQLz",  # 'ley' read as a path word
    "8mB4KAyF1mR7gCOmHhGBJ/vjcx7/fNgGTv+G3sWO",  # only the first 21 chars were redacted
    "h6jr6fzs5lxrq/mHwo6o/CgHh5wx3w6EXxBUfhu4",
    "/qkt87yiq0/iASQpIOx5yrwGuIbQfzNqRMAiLrCa",
]


@pytest.mark.parametrize("key", SLASHED_BASE64_KEYS)
def test_base64_keys_with_a_slash_are_redacted_whole(key):
    text = f"aws_secret_access_key = {key}"
    assert Scrubber().scrub_text(text) == f"aws_secret_access_key = {REDACTED}"


def test_aws_shaped_keys_are_redacted_whole():
    """Measured on a seeded population: 40-char standard base64, as AWS issues them."""
    rng = random.Random(4040)
    keys = [base64.b64encode(rng.randbytes(30)).decode() for _ in range(5000)]
    missed = [k for k in keys if Scrubber().scrub_text(f"key: {k}.") != f"key: {REDACTED}."]
    assert len(missed) / len(keys) < 0.001, missed[:5]


@pytest.mark.parametrize(
    "path",
    # Runs of base64 characters only, with digits enough to look random when judged
    # whole: they stay readable because most of their characters are path words.
    [
        "/v1/chat/completions",
        "/api/v1/users/12345/repos/",
        "proto2/compiler/internal/generator",
        "/sys/devices/system/cpu/cpu0/cpufreq",
        "/v1/locations/global/workforcePools/",
        "/Library/Frameworks/Python3/Versions/3/lib",
        "447976ef4fd09b1be88b316d1a81553f1aa7cd07/kernel/sched/",
        "/google.pubsub.v1.Publisher/CreateTopic",  # a gRPC method: '.' splits words too
    ],
)
def test_paths_of_base64_characters_stay_readable(path):
    text = f"GET {path} returned 200"
    assert Scrubber().scrub_text(text) == text


def test_path_words_are_matched_in_linear_time():
    """Codex review: (?:[A-Z]?[a-z]+)+ splits a lowercase run in exponentially many ways,
    so a response with this text stalled the scrubber (24 letters: 5 s, doubling each)."""
    start = time.perf_counter()
    Scrubber().scrub_text("/" + "a" * 24 + "B")
    assert time.perf_counter() - start < 0.5


def test_a_slash_run_with_no_lowercase_word_is_still_judged_whole():
    """Tightening the path rule must not loosen it: a run that was judged whole before
    (no leading '/', no lowercase word) still is, though its segments read as words."""
    key = "QzxVbnKqw/PzmRtxLkj7/WqoHvy9"
    assert Scrubber().scrub_text(f"key {key} end") == f"key {REDACTED} end"


# 20-char random keys whose letters repeat enough to score under 3.6 bits of entropy per
# character. A short sample can't score high (20 chars: at most log2(20) = 4.32), so 0.5%
# of random 20-char alphanumeric keys fell under the bar and were missed.
LOW_SCORING_SHORT_KEYS = [
    "whu9w1384y8HjM8u8Uu6",
    "Y8aavaTxbzOTLpOpQbKT",
    "fV0krX5NpXNdd20Qp065",
    "OxIFGPRxF20RGGrxcaOl",
    "UzQZy0qyY6YtQQHBQZGY",
]


@pytest.mark.parametrize("key", LOW_SCORING_SHORT_KEYS)
def test_short_keys_with_repeated_characters_are_redacted(key):
    assert Scrubber().scrub_text(f"api_key: {key}") == f"api_key: {REDACTED}"


def test_most_20_char_alphanumeric_keys_are_caught():
    rng = random.Random(2020)
    alphabet = string.ascii_letters + string.digits
    keys = ["".join(rng.choice(alphabet) for _ in range(20)) for _ in range(20000)]
    missed = sum(not looks_high_entropy(k) for k in keys)
    assert missed / len(keys) < 0.005  # was 0.74%; letters that read as a name remain


@pytest.mark.parametrize(
    "name",
    # Short names and numbers that score under 3.6 too: they must stay readable, so a
    # lower bar alone (it would flag 415 such names in the stdlib and site-packages)
    # is not the fix. Their letters are single-case or read as words, or they have
    # no digit, words joined by '-' or '_', or the shape of a C hex literal.
    [
        "HTTP_418_IM_A_TEAPOT",
        "atomic_int_least16_t",
        "Draft202012Validator",
        "SigningCertificateV2",
        "URLLib3ProtocolError",
        "fDAQmx_WF_IsFinished",
        "REC-html401-19991224",
        "gpt-5-mini-2025-08-07",
        # from Apple's SDK headers and node_modules: hex letters pair rarely, and an
        # acronym-heavy name reads as random as a key's letters do
        "0xff6c673bb6df71e7ULL",
        "KCMakeKCRefFromFSRef",
        "kSCSICmd_READ_CD_MSF",
        "WD-css-ui-4-20210316",
        # 36 chars: only a short sample gets the lower bar, since a long random one
        # scores far above 3.6
        "kvImage422CrYpCbYpCbYpCbYpCrYpCrYp10",
        # under 3.0 bits: repeated pairs, as in padding-heavy binary data
        "422CrYpCbYpCbYpCbYpCrYpCrYp10",
        "kABgAAAa0AAAGzAAcABgAA",
    ],
)
def test_names_and_numbers_under_the_bar_are_kept(name):
    text = f"use {name} here"
    assert Scrubber().scrub_text(text) == text


# --- values after a credential label --------------------------------------------------

# Keys the unlabelled rules exempt or miss: hex and UUIDs (ordinary as ids and hashes),
# 16 characters, one case, digit-free letters that read as a name.
LABELLED_KEYS = [
    "322d8eb27787fa6a13eb2249fbe3c5a4",
    "f8e743ecc49cfc1203163527957f3932de1c5a74",
    "1d2ff914-4a88-4498-a45b-1e225964ac9f",
    "RO5rOKXTEeIXsZgv",
    "ymbvvpnpufqebxbqdlszlmei",
    "YFYFBMUBXOCCVNFWGBWA",
    "jorxm3o46smmoturyvv3",
    "kOuKLaSCTMLHMCHlOrCa",
    "S66O2U5V63B7ANBN",
]
LABEL_CONTEXTS = [
    "Your new API key is @.",
    "API key: @",
    "Your API key is: `@` (copy it now)",
    '{"api_key": "@", "id": 7}',
    '"accessToken":"@"',
    "Authorization: Bearer @",
    "export GITHUB_TOKEN=@",
    "client_secret=@&grant_type=client_credentials",
    "Temporary password: @",
    "<CreateKeyResult><SecretAccessKey>@</SecretAccessKey></CreateKeyResult>",
    "'session_id' => '@',",
    # HTML that reached the scrubber unparsed, inside a JSON string or a plain-text body
    "<p>Your API key: <code>@</code></p>",
    "<strong>Token:</strong> <span class='mono'>@</span>",
]


@pytest.mark.parametrize("context", LABEL_CONTEXTS)
@pytest.mark.parametrize("key", LABELLED_KEYS)
def test_a_key_after_a_label_is_redacted_whatever_its_shape(key, context):
    assert Scrubber().scrub_text(f"call {key} now") == f"call {key} now"  # unlabelled: kept
    out = Scrubber().scrub_text(context.replace("@", key))
    assert key not in out and out == context.replace("@", REDACTED)


def test_most_labelled_keys_are_caught():
    """The value rule is statistical too: measured on seeded populations per shape."""
    shapes = {  # alphabet, length, the most that may get through
        "hex": ("0123456789abcdef", 32, 0.0),
        "alnum16": (string.ascii_letters + string.digits, 16, 0.015),
        "lower+digit20": (string.ascii_lowercase + string.digits, 20, 0.005),
        "letters20": (string.ascii_letters, 20, 0.03),
        "lower20": (string.ascii_lowercase, 20, 0.025),
        "base32": (string.ascii_uppercase + "234567", 16, 0.03),
    }
    for name, (alphabet, n, bar) in shapes.items():
        rng = random.Random(f"labelled:{name}")
        keys = ["".join(rng.choice(alphabet) for _ in range(n)) for _ in range(2000)]
        missed = sum(key in Scrubber().scrub_text(f"API key: {key}") for key in keys)
        assert missed / len(keys) <= bar, name


@pytest.mark.parametrize(
    "text",
    [
        # prose: what follows the label is a word
        "The token is valid until midnight.",
        "password: required",
        "Your password is incorrect. Try again.",
        "The API key is generated automatically when you sign up.",
        "Error: the access token is expired or revoked",
        "Bearer authentication sends the token in a header.",
        "secret: optional",
        # code and docs: a name, a call, a type, a placeholder or a variable
        "token = self.peek_token()",
        "jwt_token = self._create_jwt()",
        "user, passwd = splitpasswd(user)",
        "secret = randomHexKeyGen9x[0]",
        "private_key = rsa.key.PrivateKey.load_pkcs1(data)",
        "api_key=YOUR_API_KEY",
        "token: uint64_t",
        "password: Optional[str] = None",
        "SECRET_KEY = 'AWSSecretKey'",
        "SECRET_KEY = 'django-insecure-change-me'",
        "Authorization: Bearer <token>",
        "Authorization: Bearer ${GITHUB_TOKEN}",
        'headers = {"Authorization": f"Bearer {token}"}',
        "password: ********",
        "token_type: bearer, expires_in: 3600",
        "max_tokens=4096",
        "session id: 81723",
        "secret: /etc/mi/secret.txt",
        "token endpoint: https://auth.example.com/oauth/token",
        "client_secret: TokenTypeHint",
        # mi's own placeholder, and a value it already withheld
        "sent {{secret:gh2pat9x7k}} as the body",
        "API key: [REDACTED:issued_1]",
    ],
)
def test_prose_and_names_after_a_label_are_kept(text):
    assert Scrubber().scrub_text(text) == text


def test_a_label_in_an_element_of_its_own_is_joined_to_its_value():
    """html_text joins a label cell to the next one with ': ', so a table that shows a key
    reads as "API key: <key>" and the label rule sees it. Other cells still join with a space."""
    from mi_bot.tools.web import html_text

    key = LABELLED_KEYS[0]
    page = (
        "<table><tr><th>Name</th><td>ci</td></tr><tr><th>API key</th><td><code>"
        + key
        + "</code></td></tr></table><dl><dt>Client secret</dt><dd>"
        + LABELLED_KEYS[3]
        + "</dd></dl>"
    )
    _, text = html_text(page)
    assert text == f"Name ci API key: {key} Client secret: {LABELLED_KEYS[3]}"
    assert Scrubber().scrub_text(text) == f"Name ci API key: {REDACTED} Client secret: {REDACTED}"
    # Bearer takes whitespace, not ':', so a lone Bearer cell stays joined by a space
    _, text = html_text(f"<table><tr><th>Bearer</th><td>{key}</td></tr></table>")
    assert Scrubber().scrub_text(text) == f"Bearer {REDACTED}"


def test_a_labelled_value_before_a_token_is_redacted_too():
    """Label spans are found after the shape spans; both must be redacted, in text order."""
    text = "Authorization: Bearer jorxm3o46smmoturyvv3 and ghp_" + "a1B2c3D4e5" * 3
    assert Scrubber().scrub_text(text) == f"Authorization: Bearer {REDACTED} and {REDACTED}"


def test_the_label_rule_runs_in_linear_time():
    """Its own time, not the clock's, so that a busy machine doesn't count."""
    for text in (
        "token" + " " * 50_000 + "x",
        "token:" * 20_000,
        "Bearer " * 20_000,
        "token: " + "<b>" * 30_000,
        "token: <b>" * 20_000,
        "a" * 100_000,
    ):
        started = time.thread_time()
        Scrubber().scrub_text(text)
        assert time.thread_time() - started < 1.0


def test_most_20_char_lowercase_and_digit_keys_are_caught():
    """Unlabelled: 20 lowercase letters and digits fall under the 3.6-bit bar 9% of the
    time, and their letters, one case, never read as random to the mixed-case rule."""
    rng = random.Random(2021)
    alphabet = string.ascii_lowercase + string.digits
    keys = ["".join(rng.choice(alphabet) for _ in range(20)) for _ in range(20000)]
    missed = sum(not looks_high_entropy(k) for k in keys)
    assert missed / len(keys) < 0.03  # was 9%


@pytest.mark.parametrize(
    "name",
    # lowercase names and numbers with digits in the same band: few, long runs
    ["imagecreatefromgd2part", "wireframe3dzerocstride", "chapter2section2dest",
     "scryptsalsa208sha256", "zz1337820767766393qq", "0x16907b2a24abc16a2e5c004b1"],
)  # fmt: skip
def test_lowercase_names_with_digits_are_kept(name):
    text = f"use {name} here"
    assert Scrubber().scrub_text(text) == text


# ------------------------------------------------- file values: for redaction only (Q13, B3)


def test_a_file_value_is_redacted_but_not_found_by_the_literal_lookup():
    s = Scrubber(high_entropy="off")
    s.add("myapp.NODE_ENV", "production", literal=False)
    assert s.scrub_text("mode=production") == f"mode={REDACTED}"
    assert s.find("https://x.example/production") == set()  # the literal check's lookup
    assert s.find("https://x.example/production", unchecked=True) == {"myapp.NODE_ENV"}
    assert "myapp.NODE_ENV" not in s.low_entropy  # no bookkeeping for unchecked names


def test_a_numeric_file_value_as_a_json_number_is_redacted():
    s = Scrubber(high_entropy="off")
    s.add("myapp.TELEGRAM_CHAT_ID", "-1001234567890", literal=False)
    assert s.scrub({"id": -1001234567890, "n": 7}) == {"id": REDACTED, "n": 7}


@pytest.mark.parametrize("file_first", [True, False])
def test_a_configured_name_keeps_a_form_a_file_shares(file_first):
    token = "tok_" + "Zq81x" * 6
    s = Scrubber(high_entropy="off")
    adds = [("myapp.GH", token, False), ("github", token, True)]
    for name, value, literal in adds if file_first else adds[::-1]:
        s.add(name, value, literal=literal)
    # the configured secret's literal check is never relabelled or weakened by the file
    assert s.find(f"x {token} y") == {"github"}
    assert s.find(f"x {token} y", unchecked=True) == {"github"}


def test_a_longer_file_form_does_not_hide_a_configured_value():
    token = "tok_" + "Zq81x" * 6
    s = Scrubber(high_entropy="off")
    s.add("github", token)
    s.add("myapp.BLOB", f"prefix-{token}-suffix", literal=False)
    # one regex would match the longer file form and skip it, hiding the token inside
    assert s.find(f"prefix-{token}-suffix") == {"github"}
    assert REDACTED in s.scrub_text(f"prefix-{token}-suffix")


def test_a_short_file_value_is_not_registered():
    s = Scrubber(high_entropy="off")
    s.add("myapp.N", "abc", literal=False)  # under 4 characters (F2)
    assert s.scrub_text("abc abc") == "abc abc"
    assert s.find("abc", unchecked=True) == set()


# ------------------------------------------------- the output cap's cut (part 3, S10)


def test_whole_cut_moves_back_to_the_start_of_a_value_that_straddles():
    s = Scrubber(high_entropy="off")
    s.add("k", "sk_live_abcdefgh")
    text = "xx sk_live_abcdefgh yy"
    assert s.whole_cut(text, 7) == 3  # mid-value: back to its start, never past the cut
    assert s.whole_cut(text, 3) == 3  # a value starting at the cut isn't cut
    assert s.whole_cut(text, 19) == 19  # one ending at it neither


def test_whole_cut_sees_a_value_overlapping_an_earlier_one():
    s = Scrubber(high_entropy="off")
    s.add("vis", "tok_AAAA1234")
    s.add("hid", "1234secretvalue")
    text = "tok_AAAA1234secretvalue"
    # the leftmost match (tok_AAAA1234) ends before 14; the hidden one straddles it, and
    # moving back to its start (8) cuts the first, so the cut goes back to 0
    assert s.whole_cut(text, 14) == 0


def test_whole_cut_covers_short_and_file_values():
    s = Scrubber(high_entropy="off")
    s.add("pin", "123")
    s.add("file", "production", literal=False)
    assert s.whole_cut("a 123 b", 3) == 2
    assert s.whole_cut("env=production;", 6) == 4


def test_max_bytes_counts_a_short_secret_in_bytes():
    s = Scrubber(high_entropy="off")
    s.add("pin", "\u00e9\u20ac")  # 2 characters, 5 bytes: only in the short table
    assert s.max_bytes() == 5


def test_max_bytes_is_the_longest_form_in_utf8_bytes():
    s = Scrubber(high_entropy="off")
    assert s.max_bytes() == 0
    s.add("k", "\u00e9t\u00e9-secret")
    assert s.max_bytes() == max(len(f.encode()) for f, _ in variants("\u00e9t\u00e9-secret"))
    assert s.max_bytes() > len("\u00e9t\u00e9-secret".encode())  # hex is twice the bytes


# ------------------------------------------- long values: found without compiling them


def test_a_long_value_is_matched_without_compiling_it():
    """A 300 KB env-file value has 2.7 MB of forms. Compiled into the one alternation, that
    cost re.compile 4.4 s, once per scrubber and per add, and on a loaded machine a task ran
    past its deadline before the scrubbed result came back (the flaky
    test_a_program_that_exits_without_reading_its_stdin_is_fine, 2026-12-21)."""
    big = "".join(random.Random(7).choices(string.ascii_letters, k=300_000))
    s = Scrubber(high_entropy="off")
    s.add("myapp.BIG", big, literal=False)
    s.add("tok", "sk_live_short1234")
    started = time.process_time()
    assert s.scrub_text(f"a {big} b sk_live_short1234") == f"a {REDACTED} b {REDACTED}"
    assert s.find(f"x{big[:-1]}") == set()  # the checked lookup: a separate pattern
    assert s.find(big.encode().hex(), unchecked=True) == {"myapp.BIG"}
    assert time.process_time() - started < 1.0


def looked_at(values, text):
    """How often the matcher looks up a piece of the text, and what it finds."""
    index, n = Index(), 0
    for value in values:
        index.add(value)

    class Counted(dict):
        def get(self, *args):
            nonlocal n
            n += 1
            return super().get(*args)

    ladder = index._ladder(values[0][:16], None, lambda: None)
    ladder._rungs = [Counted(rung) for rung in ladder._rungs]
    return index.look(text, None, lambda: None), n


@pytest.mark.parametrize("end", ["", "b"])
def test_many_lengths_of_one_letter_take_a_few_looks_at_each_place(end):
    """Not one for each: a site can give a thousand values that begin alike, and a text to match."""
    values, text = ["a" * n + end for n in range(16, 1016)], "a" * 20_000
    found, looks = looked_at(values, text)
    assert 0 < looks <= len(text) * 11  # 1,000 lengths, by halves
    longest = [(n, "a" * min(1015, 20_000 - n)) for n in range(20_000 - 15)]
    assert found == ([] if end else longest)


def test_nor_do_many_beginnings_multiply_it():
    """What is compared one by one has one limit for all of them, and not one for each."""
    heads = [f"{n:016}" for n in range(300)]
    index, text = Index(), " ".join(heads * 4)
    for head in heads:
        for size in range(1, 100, 3):
            index.add(head + "x" * size)
    index.look(text, None, lambda: None)
    assert index._ladders  # those that were left once the limit was used up


def test_many_values_with_one_beginning_are_looked_up_together():
    """As the tokens of one site can be. To search the text for each of them took minutes for a page."""
    values = [f"Zk3xW9mPq2Lw8RtY{n:08}" for n in range(3_000)]
    index = Index()
    for value in values:
        index.add(value)
    found = index.look(" ".join(values), None, lambda: None)
    assert found == [(n * 25, value) for n, value in enumerate(values)] and index._ladders == {}


@pytest.mark.parametrize("seed", range(3))
def test_the_matcher_finds_what_a_plain_search_does(seed):
    """The longest at each place, in both ways it has, and what a text that was cut ends in."""
    rng = random.Random(seed)
    for _ in range(300):
        base = "".join(rng.choices("ab", k=rng.randint(1, 9)))
        text = "".join(rng.choice([base * rng.randint(1, 9), "".join(rng.choices("ab", k=9))]) for _ in range(6))  # fmt: skip
        values = {(base * 20)[: rng.randint(4, 60)] for _ in range(6)}
        values |= {
            text[(i := rng.randrange(len(text) - 4)) : i + rng.randint(4, 70)] for _ in range(6)
        }
        values = sorted(v for v in values if len(v) >= 4)
        at = [(i, [v for v in values if text.startswith(v, i)]) for i in range(len(text))]
        right = [(i, max(found, key=len)) for i, found in at if found]
        index, ladder, sums = Index(), _Ladder(values, lambda: None), _sums(text)
        for value in values:
            index.add(value)
        assert index.look(text, None, lambda: None) == right
        assert [(i, v) for i in range(len(text)) if (v := ladder.climb(sums, i))] == right
        starts = [n for v in values for n in range(1, len(v)) if text.endswith(v[:n])]
        assert index.begun(text, lambda: None) == max(starts, default=0)


def test_repeated_long_values_are_matched_in_linear_time():
    """Codex review: with no compiled form left in the text, searching the regex again
    after every long-form match rescanned the rest of it, so 1,024 copies of a 256-character
    value took 4 s. The regex's next match is kept until a match passes it."""
    value = "".join(random.Random(3).choices(string.ascii_letters, k=LONG_FORM))
    s = Scrubber(high_entropy="off")
    s.add("big", value)
    s.add("tok", "sk_live_short1234")  # a compiled form that never matches
    started = time.process_time()
    assert s.scrub_text(value * 1024) == REDACTED * 1024
    assert time.process_time() - started < 1.0


def _one_alternation(values: list[str], text: str) -> str:
    """What scrub_text did when every form went in one regex, longest first: the reference
    for the matcher that finds long forms with str.find. On text of "ab " only a value's
    raw form can match (hex, base64 and %-escapes use other characters), so only those, and
    without the spaces at their ends."""
    values = [*values, *(v.strip() for v in values if v.strip())]
    parts = [re.escape(v) for v in sorted({v for v in values if len(v) >= 4}, key=len)[::-1]]
    parts += [rf"(?<![A-Za-z0-9]){re.escape(v)}(?![A-Za-z0-9])" for v in values if len(v) < 4]
    return re.sub("|".join(parts), REDACTED, text)


@pytest.mark.parametrize("seed", range(6))
def test_long_forms_match_as_one_alternation_would(seed):
    """Leftmost first, then the longest at that place, never overlapping. Values are cut
    from one source on a three-character alphabet, so matches overlap everywhere; each long
    one has prefixes of its own, so forms on both sides of LONG_FORM (and short values, with
    their word boundaries) start at the same place and the longest must win."""
    rng = random.Random(seed)
    source = "".join(rng.choice("ab ") for _ in range(2_000))

    def cut(lo: int, hi: int) -> str:
        n = rng.randint(lo, hi)
        i = rng.randrange(len(source) - n)
        return source[i : i + n]

    longs = [cut(LONG_FORM // 2, LONG_FORM + 80) for _ in range(4)]
    prefixes = [v[: rng.randint(4, len(v) - 1)] for v in longs for _ in range(2)]
    values = [cut(4, 40) for _ in range(4)] + longs + prefixes + ["ab", "b"]  # short: words
    s = Scrubber(high_entropy="off")
    for n, value in enumerate(values):
        s.add(f"v{n}", value)
    for _ in range(20):
        pieces = [rng.choice([cut(1, LONG_FORM), rng.choice(values)]) for _ in range(6)]
        text = "".join(pieces)
        assert s.scrub_text(text) == _one_alternation(values, text)


def test_within_says_whether_text_is_part_of_any_registered_value():
    # for code that must repeat no part of a value, however the value is written
    s = Scrubber(high_entropy="off")
    s.add("a", "hunter2 Billing")
    s.add("long", "x" * LONG_FORM + "\u0391\u03a3 tail", literal=False)
    s.add("nfd", "cafe\u0301 menu", literal=False)
    s.add("sharp", "gro\u00dfe lieferung", literal=False)
    assert s.within("billing") and s.within("BILLING") and s.within("hunter2")
    assert s.within("\u03b1\u03c2 tail")  # the final sigma folds as the capital does
    assert s.within("caf\u00e9")  # composed, against a decomposed value
    assert s.within("GROSSE")  # casefold, not lower: sharp s is "ss"
    assert not s.within("billings") and not s.within("menus")
    assert not Scrubber(high_entropy="off").within("anything")


@pytest.mark.parametrize(
    ("values", "text", "spans"),
    [
        (["alpha", "alpha beta"], "x alpha beta", [(2, 12)]),
        (["alphabeta", "betagamma"], "alphabetagamma", [(0, 14)]),
        (["abcabc"], "abcabcabc", [(0, 9)]),
        (["alpha", "gamma"], "alpha gamma", [(0, 5), (6, 11)]),
        (["a b", "b c"], "a b c", [(0, 5)]),  # short ones, which count only as words
        (["a a"], "a a a", [(0, 5)]),
        (["ab"], "abc ab", [(4, 6)]),
        (["alpha"], "none here", []),
    ],
)
def test_spans_are_every_occurrence_overlapping_ones_too(values, text, spans):
    scrubber = Scrubber()
    for n, value in enumerate(values):
        scrubber.add(f"n{n}", value)
    assert scrubber.spans(text) == spans


KEY = "aB+c/d=é f&g"


@pytest.mark.parametrize("written", [
    "aB+c%2Fd=%C3%A9%20f&g", "aB%2bc/d=%c3%a9+f%26g",  # some of its letters, digits in any case
    "%61%42%2B%63%2F%64%3D%C3%A9%20%66%26%67",  # all of them
    "aB%252bc%252fd%253d%25c3%25a9%2520f%2526g",  # in a URL that is in another one
    "aB%2B%63%252Fd=%C3%A9 f&g", "aB%25252Bc/d=%C3%A9 f&g",  # and mixed
])  # fmt: skip
def test_a_value_is_found_whichever_of_its_letters_are_escaped(written):
    scrubber = Scrubber("off")
    scrubber.add("k", KEY)
    text = f"%2Fé%20 ?next={written}&x=%41"
    start = text.index(written)
    assert scrubber.scrub_text(text) == f"%2Fé%20 ?next={REDACTED}&x=%41"
    assert scrubber.spans(text) == [(start, start + len(written))]
    assert scrubber.find(text) == {"k"} and scrubber.tally.hits["url"] == 1
    for cut in range(1, len(written)):  # and what a limit left of it, half an escape included
        left = scrubber.whole_tail(f"%2Fé ?next={written[:cut]}")
        assert re.sub("%[0-9A-F]?$", "", left) == "%2Fé ?next="
    assert scrubber.scrub_text("aB%2Bc%2Fx %zz %") == "aB%2Bc%2Fx %zz %"


UUID = "3f2504e0-4f89-11d3-9a0c-0305e82c3301"


@pytest.mark.parametrize("value, written", [
    (UUID, UUID.upper()), (UUID.upper(), UUID), ("Ab1/cD2+eF3=", "ab1/cd2+ef3="),
    ("Ab1/cD2+eF3=", "AB1%2fCD2%2BEF3="),  # and with letters escaped
    ('ab"1cdefg', 'AB\\"1CDEFG'),  # in JSON
])  # fmt: skip
@pytest.mark.parametrize("literal", [True, False])
def test_a_value_in_capitals_or_small_letters_is_found(value, written, literal):
    scrubber = Scrubber("off")
    scrubber.add("k", value, literal=literal)
    assert scrubber.scrub_text(f"id={written};") == f"id={REDACTED};"
    assert scrubber.find(written, unchecked=True) == {"k"}
    assert scrubber.find(written) == ({"k"} if literal else set())
    if "%" not in written:
        assert scrubber.whole_cut(f"id={written};", 10) == 3
    assert scrubber.whole_tail(f"id={written[:7]}") == "id="


def test_a_word_in_capitals_is_not_a_value():
    scrubber = Scrubber("off")
    scrubber.add("app.DB_USER", "postgres", literal=False)
    scrubber.add("k", "abc123")  # and a short one is too much like others
    assert scrubber.scrub_text("POSTGRES_PASSWORD ABC123") == "POSTGRES_PASSWORD ABC123"


def test_a_files_value_is_found_escaped_but_not_by_the_literal_lookup():
    scrubber = Scrubber("off")
    scrubber.add("app.K", KEY, literal=False)
    text = "x aB%2bc/d=%C3%A9 f&g"
    assert scrubber.scrub_text(text) == f"x {REDACTED}"
    assert scrubber.find(text) == set() and scrubber.find(text, unchecked=True) == {"app.K"}


def test_escapes_are_read_in_linear_time():
    scrubber = Scrubber("off")
    for n in range(20):
        scrubber.add(f"k{n}", f"{KEY}{n:04}")
    started = time.process_time()
    for text in ("%41" * 300_000, "%25" * 300_000, '{"a": "x%20y"}, ' * 60_000):
        scrubber.scrub_text(text)
        scrubber.whole_tail(text)
    assert time.process_time() - started < 20


KUBE = "bcdfghjklmnpqrstvwxz2456789"  # what Kubernetes makes names of


def test_the_names_that_kubernetes_makes_up_stay_readable():
    """An agent can't ask for a pod's log without its name, and nine in ten looked like a key."""
    pick = random.Random(7)

    def made(n, chars=KUBE):
        return "".join(pick.choices(chars, k=n))

    apps = ["web", "coredns", "ingress-nginx-controller", "postgres14-backup", "s3-proxy", "k8s-dashboard", "loki-gateway",
            "argocd-application-controller", "svclb-traefik", "my-app-2-frontend", "mysql8", "rabbitmq", "vpc-cni", "cnpg"]  # fmt: skip
    for app in apps:
        for _ in range(100):
            names = [f"{app}-{made(pick.choice((8, 9, 10)))}-{made(5)}", f"{app}-{made(10)}", f"{app}-{made(5)}",
                     f"{app}-2893{made(4, '0123456789')}-{made(5)}", f"gke-prod-pool-1-{made(8, '0123456789abcdef')}-{made(4)}"]  # fmt: skip
            text = "\n".join(
                [
                    *(f"{n}   1/1   Running" for n in names),
                    f"Pulled pod/{names[0]}.18ca8943ef9c6733",
                ]
            )
            assert Scrubber("redact").scrub_text(text) == text


def test_that_is_no_way_out_for_a_key():
    """Neither one of random characters, nor one with the ending of such a name behind it or before a word."""
    pick = random.Random(11)

    def made(n, chars=string.ascii_lowercase + string.digits):
        return "".join(pick.choices(chars, k=n))

    makes = [lambda: made(32, string.ascii_letters + string.digits + "-_"), lambda: made(24), lambda: f"{made(20)}-{made(5, KUBE)}",
             lambda: f"my-key-{made(20)}", lambda: f"web-{made(20)}-{made(5, KUBE)}", lambda: f"sk-{made(24, KUBE)}",
             lambda: f"{made(12, 'bcdfghjklmnpqrstvwxz')}-{made(10, KUBE)}-{made(5, KUBE)}"]  # fmt: skip
    for make in makes:
        keys = [make() for _ in range(2000)]
        caught = sum(REDACTED in Scrubber("redact").scrub_text(f"it is {key} now") for key in keys)
        before = sum(before_kube(key) for key in keys)  # what the rules caught without this one
        assert caught >= 0.99 * before, (keys[:2], caught, before)
    # after a label it is a key all the same, and one that mi knows is always taken out
    name = "web-75b55878f5-x2pkp"
    assert Scrubber("redact").scrub_text(f"password: {name}") == f"password: {REDACTED}"
    known = Scrubber("redact")
    known.add("k", name)
    assert known.scrub_text(f"pod {name}") == f"pod {REDACTED}"


def before_kube(key: str) -> bool:
    from mi_bot import scrub

    rule, scrub._kube_name = scrub._kube_name, lambda token: False
    try:
        return REDACTED in Scrubber("redact").scrub_text(f"it is {key} now")
    finally:
        scrub._kube_name = rule


# ------------------------------------------------------- what it remembers of an answer


def _said(random, known):
    """A text or a JSON answer with labels, ids and keys in it, and some of them in several places."""
    words = ["token", "api key", "sid", "id", "nextPageToken", "deployKey", "is", "pass", "\u017fecret", "build fails",
             "https://a.example/?token=", "\\n", "%3A", "client_secret", "caf\u00e9", "true", "Bearer"]  # fmt: skip
    parts = random.choices([*words, *known], k=random.randint(1, 9))
    text = "".join(part + random.choice([" ", ": ", "=", ", ", '"', "", "\n"]) for part in parts)
    if random.random() < 0.5:
        return text
    answer = [{random.choice(words) + random.choice(["", "_id"]): random.choice([text, *known])} for _ in range(4)]  # fmt: skip
    return json.dumps(answer) if random.random() < 0.5 else answer


@pytest.mark.parametrize("seed", range(8))
def test_what_it_remembers_of_a_text_changes_no_result(monkeypatch, seed):
    import random

    from mi_bot import scrub

    dice = random.Random(seed)
    letters = "abcdefghijkLMNOPQRSTUVWXYZ0123456789"
    known = ["".join(dice.choices(letters, k=dice.randint(8, 40))) for _ in range(6)]
    said = [_said(dice, known) for _ in range(60)]
    results = []
    for most in (
        -1,
        200,
        scrub.MOST_READ,
    ):  # nothing is remembered; it is forgotten now and then; all is
        monkeypatch.setattr(scrub, "MOST_READ", most)
        one = Scrubber()
        one.add("k", known[0])
        results.append([(one.scrub(each), one.scrub(each), sorted(one.public), sorted(one.shut)) for each in said])  # fmt: skip
    assert results[0] == results[1] == results[2]


def test_each_text_of_an_answer_is_read_for_keys_once(monkeypatch):
    """A list of 30 GitHub issues has 4,700 texts on its way to the agent, and 600 different ones."""
    from mi_bot import scrub

    seen, read = [], scrub._called_a_key
    monkeypatch.setattr(scrub, "_called_a_key", lambda text: seen.append(text) or read(text))
    answer = [{"url": "https://api.github.com/repos/o/r", "note": "token: k3j9x0abq7ze"}] * 20
    one = Scrubber()
    for _ in range(3):
        one.scrub(answer)
    assert len(seen) == len(set(seen)) and "k3j9x0abq7ze" not in str(one.scrub(answer))


def test_what_it_remembers_of_texts_has_an_end(monkeypatch):
    """`mi attach` keeps one scrubber as long as it runs."""
    from mi_bot import scrub

    monkeypatch.setattr(scrub, "MOST_READ", 1000)
    one = Scrubber()
    for n in range(200):
        one.scrub(f"an answer of a server, number {n}")
        assert sum(map(len, one._read)) < 1100


def test_what_is_all_json_isnt_searched_for_words(monkeypatch):
    """What is left of it is white space, and that took half of the time."""
    from mi_bot import scrub

    class Words:
        searched = 0

        def finditer(self, text):
            self.searched += 1
            return speaks.finditer(text)

    speaks = scrub._SPEAKS
    monkeypatch.setattr(scrub, "_SPEAKS", words := Words())
    text = json.dumps([{"api key": "k3j9x0abq7zeQ81", "a": "b"}] * 3)
    assert scrub._near_such_a_word(text) == set() and words.searched == 0
    assert scrub._near_such_a_word(text + " use k3j9x0abq7zeQ81Lm2pXv as your password") != set()
    assert words.searched == 1
