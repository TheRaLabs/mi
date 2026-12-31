"""One secret in many places of random JSON (docs/sdlc/readable-answers/plan.md). The maker of the document knows
whether any of them calls it a credential. If one does, it is in nothing that comes out, whichever way the document
came. On 2026-12-31 this found in a minute what eight reviews had not."""

import json
import random
import string
from types import SimpleNamespace
from urllib.parse import urlencode

import pytest

from mi_bot import net
from mi_bot.querying import _shown
from mi_bot.scrub import Scrubber, ScrubResult, _looks_random
from mi_bot.tools import web

OPENS = ["session", "sessions", "token", "accessToken", "auth", "credentials", "api_key", "resetToken", "reset", "password",
         "cookie", "invite", "secret_config", "authentication", "privateKey", "user_session", "magic_link", "oauth"]  # fmt: skip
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
LABELS = ["API key: {}", "token={}", "Your password is {}", "Bearer {}", "secret: {}", "access key: {}", "session id: {}",
          "client_secret => {}"]  # fmt: skip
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


def made(pick: random.Random, words: bool) -> str:
    """A key, or a passphrase, that looks random where nothing says what it is."""
    while True:
        text = "".join(
            pick.choices(string.ascii_letters + string.digits, k=pick.choice((20, 24, 32)))
        )
        if words:
            text = "-".join(pick.sample(WORDS, 4)) + f"-{pick.randint(10, 99)}"
        if _looks_random(text):
            return text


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
            name, value, says = pick.choice(OPENS), secret, True
        elif roll < 0.80:
            name, said = (
                pick.choice(["text", "note", "message"]),
                pick.choice(AROUND).format(secret),
            )
            value = (
                pick.choice(["", "Hello. ", "a: 1, "])
                + pick.choice(LABELS).format(said)
                + pick.choice(["", " (copy it)", "\nbye"])
            )
            says = True
        elif roll < 0.86 and closed:
            name, value, says = secret, {"n": 1}, True
        else:
            name, value = (
                pick.choice(PLAIN),
                pick.choice([1, None, True, "plain text", "x" * 30, ["a", "b"], {"n": 2}]),
            )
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
