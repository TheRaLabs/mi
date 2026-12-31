"""One secret in many places of random JSON (docs/sdlc/readable-answers/plan.md). The maker of the document knows
whether any of them calls it a credential. If one does, it is in nothing that comes out, whichever way the document
came. On 2026-12-31 this found in a minute what eight reviews had not."""

import base64
import json
import random
import string
from types import SimpleNamespace
from urllib.parse import urlencode

import pytest

from mi_bot import net
from mi_bot.querying import _shown
from mi_bot.scrub import Scrubber, ScrubResult, _looks_random, credential_spans
from mi_bot.tools import web

OPENS = ["session", "sessions", "token", "accessToken", "auth", "credentials", "api_key", "resetToken", "reset", "password",
         "cookie", "invite", "secret_config", "authentication", "privateKey", "user_session", "magic_link", "oauth", "sid", "Authorization",
         "key", "code", "db_pwd", "passcode", "creds"]  # fmt: skip
PLAIN = [
    "data",
    "user",
    "items",
    "node",
    "result",
    "owner",
    "meta",
    "attributes",
    "edges",
    "author",
    "project",
    "links",
]
IDS = ["id", "userId", "node_id", "uid", "orderIds", "next_cursor", "nextPageToken", "guid", "ID"]
LABELS = [
    "API key: {}", "token={}", "Your password is {}", "Bearer {}", "secret: {}", "access key: {}", "session id: {}", "client_secret => {}",
    "auth={}", "oauth: {}", "reset={}", "https://x.example/accept?a=1&invite={}", "magic_link: {}",
    "Authorization: Token {}", "authorization: Basic {}", "Proxy-Authorization: ApiKey {}", "auth=user:{}", "sid={}", "https://x.example/a?sid={}",
    "https://x.example/join?code={}", "https://x.example/feed?a=1&key={}", "https://x.example/j?pwd={}", "DEPLOY_KEY={}", "Key: {}",
]  # fmt: skip
SPOKEN = [
    "Your API key for production: {}", "The token for ann is {}", "auth=ann@x.example:{}", "Use {} as your password", "{} is the new token",
    "A session was started for ann, {}", "Here is your secret.\n\n{}", "login ok user=ann, sid {}",
    '<a href="https://x.example/keys">Token</a> for ann: {}', "see https://x.example/a,token {}", "[token](https://x.example/a) {}",
    '[2026-12-31 10:00:00] "API key" created for ann: {}', '["Token"] for ann: {}', '"New token" issued for ann: {}', '{{"Token"}} for ann: {}',
    "Your new key is {}. Copy it now", "DEPLOY_KEY={}", "Key: {}", "deployKey {}", "creds for ann {}", "pwd {}", "your passcode, {}", "the code is {}",
]  # fmt: skip
AROUND = [
    "{}",
    "**{}**",
    "`{}`",
    "**`{}`**",
    "_{}_",
    "({})",
    "<b>{}</b>",
    '"{}"',
    "ops/{}",
    "!{}",
    "[{}]",
    "~{}",
    "{}.",
]
WORDS = ["tiger", "lamp", "ocean", "rug", "river", "stone", "maple"]


SMALL, ALL = string.ascii_lowercase, string.ascii_letters + string.digits
ALPHABETS = [
    ALL,
    ALL + "~-_",
    string.ascii_letters,
    SMALL + string.digits,
    SMALL + string.digits + "~-_",
    SMALL + "~",
    string.ascii_uppercase + string.digits,
]


def looks_like_one(text: str) -> bool:
    """Whether mi takes all of it for a key where nothing says what it is."""
    return any(kind == "entropy" and text[a:b] == text for a, b, kind in credential_spans(text))


def made(pick: random.Random, words: bool) -> str:
    """A key, or a passphrase, that looks random where nothing says what it is."""
    while True:
        raw = pick.randbytes(pick.choice((13, 14, 15, 16, 18, 24, 32)))
        safe = base64.urlsafe_b64encode(raw).decode()
        letters = "".join(pick.choices(pick.choice(ALPHABETS), k=pick.choice((20, 21, 24, 32))))
        text = pick.choice(
            [letters, letters, base64.b64encode(raw).decode(), safe, safe.rstrip("=")]
        )
        if words:
            text = pick.choice("-_~").join([*pick.sample(WORDS, 4), str(pick.randint(10, 99))])
        if looks_like_one(text) or words and _looks_random(text):
            return text


def put(pick, secret: str, says: str, forms: list[str]) -> str:
    """The secret as `says` has it, written in a way in which mi hides it when that is all there is. (A key with a
    slash in it behind a `~` reads as a path, for one. That is no matter of ids.)"""
    for form in pick.sample(forms, len(forms)):
        text = says.format(form.format(secret))
        if secret not in Scrubber().scrub_text(text):
            return text
    raise AssertionError(f"{secret} is shown however `{says}` has it")


def document(pick, secret, words, depth=0, closed=False) -> tuple[dict, bool]:
    """And whether something in it calls the secret a credential."""
    out, told = {}, False
    for _ in range(pick.randint(1, 4)):
        roll, says = pick.random(), False
        if roll < 0.28 and depth < 4:
            opens = pick.random() < 0.3
            name = pick.choice(OPENS if opens else PLAIN)
            inner, says = document(pick, secret, words, depth + 1, closed or opens)
            value = pick.choice([inner, [inner], [1, inner], json.dumps(inner)])
        elif roll < 0.55 and not words:
            name = pick.choice(IDS)
            value, says = [secret] if name.endswith("Ids") else secret, closed
        elif roll < 0.66:
            name, says = pick.choice(OPENS), True
            value = secret if words else put(pick, secret, "{}", AROUND)
        elif roll < 0.80:
            name, says = pick.choice(["text", "note", "message"]), True
            value = pick.choice(["", "Hello. ", "a: 1, "]) + put(
                pick, secret, pick.choice(LABELS if words else LABELS + SPOKEN), AROUND
            )
            value += pick.choice(["", " (copy it)", "\nbye"])
        elif roll < 0.86 and closed:
            name, value, says = secret, {"n": 1}, True
        else:
            name = pick.choice(PLAIN)
            value = pick.choice([1, None, True, "plain text", "x" * 30, ["a", "b"], {"n": 2}])
        if name not in out:
            out[name], told = value, told or says
    return out, told


class Call:
    """What web.py needs of a call that carried a key."""

    def __init__(self):
        self.scrub_all, self.scrub_hidden = Scrubber(), Scrubber("off")
        self.state, self.config, self.uses = {"direct": True}, SimpleNamespace(secrets={}), None


def ways(data: dict):
    text = json.dumps(data)
    yield "a command", Scrubber().scrub_text(text)
    yield "a command, laid out", Scrubber().scrub_text(json.dumps(data, indent=2))
    yield "a command, one a line", Scrubber().scrub_text(f'{text}\n{{"id": 1}}')
    yield "a result", json.dumps(Scrubber().scrub(data))
    bodies = [("application/json", text)]
    if all(isinstance(value, str) for value in data.values()):
        bodies.append(("application/x-www-form-urlencoded", urlencode(data)))
    for kind, body in bodies:
        call, got = (
            Call(),
            net.HttpResult(
                200, "OK", [("content-type", kind)], body.encode(), False, "https://x.example/"
            ),
        )
        got.sent_cookies = True
        yield kind, json.dumps(call.scrub_all.scrub(web.observe(call, got)))
    columns = [
        SimpleNamespace(name=name, type=25 if isinstance(value, str) else 3802)
        for name, value in data.items()
    ]
    row = [
        (value if isinstance(value, str) else json.dumps(value)).encode() for value in data.values()
    ]
    for setting in ("redact", "off"):
        scrub = Scrubber(setting)
        rows, _ = _shown(columns, [row], None, scrub, ScrubResult())
        yield f"a table, {setting}", json.dumps(scrub.scrub(rows))


@pytest.mark.parametrize("seed", range(6))
def test_what_anything_calls_a_credential_is_shown_nowhere(seed):
    pick, told = random.Random(seed), 0
    for _ in range(150):
        words = pick.random() < 0.25
        secret = made(pick, words)
        data, says = document(pick, secret, words)
        told += says
        for way, out in ways(data) if says else ():
            assert secret not in out, (way, data)
    assert told > 50


def test_and_an_id_that_nothing_calls_one_is_shown():
    pick, plain = random.Random(1), 0
    for _ in range(600):
        secret = made(pick, False)
        data, says = document(pick, secret, False)
        if says or secret not in json.dumps(data):
            continue
        plain += 1
        for way, out in ways(data):
            assert out.count(secret) == json.dumps(data).count(secret), (way, data)
    assert plain > 50


ESCAPES = [
    "\\n",
    "\\t",
    "\\u003e",
    "\\u0022",
    "\\\\n",
    "\\\\u003c",
    "%3A",
    "%22",
    "%0a",
    "&#62;",
    "&gt;",
    "<b>",
    " ",
]


@pytest.mark.parametrize("seed", range(4))
def test_nor_where_an_escape_stands_before_it(seed):
    """What a program prints can end in the middle of a text, or not be JSON as a whole: nobody has read its escapes."""
    pick = random.Random(seed)
    for _ in range(150):
        secret = made(pick, words=False)
        said = (
            pick.choice(LABELS + SPOKEN).format(pick.choice(ESCAPES) + secret).replace("\n", "\\n")
        )
        ends = pick.choice(["", " and", "\\u00", "\\", '"}', '", "n": 1}'])
        text = (
            pick.choice(
                ['{"id": "@", "text": "', '{"id": "@"}\nINFO {"text": "', '{"id": "@"}\n']
            ).replace("@", secret)
            + said
            + ends
        )
        if secret not in Scrubber().scrub_text(said + ends):  # where no id is
            assert secret not in Scrubber().scrub_text(text), text
