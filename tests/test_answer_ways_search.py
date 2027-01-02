"""A hostile site says the key back, at random: in any header, in any form, in pieces around the places where mi cuts or reads in
blocks, in a file (docs/sdlc/agent-answers/spec.md, Proof). The maker of an answer knows where a secret is in it, and a new
credential that the answer calls one. Neither is in what the agent gets, nor in the file. And what nothing calls a credential is:
a search that hides all would pass the first."""

import base64
import json
import random
import zlib
from urllib.parse import quote, unquote

import pytest
from test_call_api import key, web  # noqa: F401 - web is a fixture
from test_readable_ids_search import ALL, LABELS, OPENS, looks_like_one

from fakes.site import Store, service
from mi_bot.agent import RESULT_CHARS
from mi_bot.paths import get_paths
from mi_bot.secrets.base import SecretValue

HEADERS = ["Link", "X-Next-Page", "X-Next-Cursor", "X-MS-ContinuationToken", "x-ms-continuation", "X-Total-Count", "X-Total", "Content-Range",
           "Retry-After", "X-RateLimit-Remaining", "X-RateLimit-Reset", "RateLimit-Reset", "RateLimit", "X-RateLimit-Reset-After", "Date",
           "X-Request-Id", "Set-Cookie", "Location", "X-Echo", "WWW-Authenticate"]  # fmt: skip
PAGES = [
    "after",
    "cursor",
    "page_info",
    "pageToken",
    "marker",
    "page[after]",
    "starting_after",
    "since_id",
    "continuation",
    "$skiptoken",
]
OPEN = [
    "ticket",
    "t",
    "k",
    "session",
    "sid",
    "token",
    "access_token",
    "sig",
    "code",
    "after_token",
    "last_key",
    "grant",
    "hash",
    "invite",
]
FORMS = [
    lambda s: s, str.upper, str.lower, lambda s: quote(s, safe=""), lambda s: "".join(f"%{b:02X}" for b in s.encode()),
    lambda s: quote(quote(s, safe=""), safe=""), lambda s: base64.b64encode(s.encode()).decode(), lambda s: base64.urlsafe_b64encode(b"a:" + s.encode()).decode().rstrip("="),
    lambda s: s.encode().hex(), lambda s: json.dumps(s)[1:-1], lambda s: "".join(f"\\u{ord(c):04x}" for c in s), lambda s: "".join(f"&#{ord(c)};" for c in s),
]  # fmt: skip


def quote_all(text):
    return "".join(f"%{b:02X}" for b in text.encode())


def value(pick):
    """A key of the user's: of letters, a number, or with signs in it that an address or JSON writes in another way."""
    n = pick.choice((8, 12, 20, 32, 40))
    kind = pick.random()
    if kind < 0.15:
        return str(pick.randint(10**9, 10**11))
    letters = ALL + ('+/=&?#%;<>" ' if kind < 0.45 else "-_")
    return "k" + "".join(pick.choices(letters, k=n)) + "7z"


def new(pick):
    """What a service gives out: no format says so, only how random it is."""
    while not looks_like_one(text := "".join(pick.choices(ALL, k=pick.choice((20, 24, 32))))):
        pass
    return text


def forms_of(secret):
    """Every way in which finding it would be finding the key."""
    return {form(secret) for form in FORMS} | {secret.strip()}


def in_a_link(pick, said, base):
    name = pick.choice(PAGES + OPEN)
    return pick.choice([
        f"</list?{name}={said}>; rel=\"next\"", f"<{base}/list?page=2&{name}={said}>; rel=next", f"</{said}/list?page=2>; rel=\"next\"",
        f"<https://{said}@x.example/>; rel=\"next\"", f"</list?page=2>; rel=\"next\"; title=\"{said}\"", f"</list?{said}=1&page=2>; rel=\"next\"",
        f"</list?page=2>; rel=\"{said} next\"", f"</list?page=2#{said}>; rel=\"next\"", f"</a>; rel=\"prev\", </list?{name}=x{said}y>; rel=\"next\"",
    ])  # fmt: skip


def answer(pick, said, base):
    """Headers and a body of any kind with `said` in some of them."""
    headers, where = {}, pick.sample(HEADERS, pick.randint(1, 5))
    for name in where:
        headers[name] = (
            in_a_link(pick, said, base)
            if name == "Link"
            else pick.choice(
                [said, f"items 0-24/{said}", f"a={said}; Path=/", f"{said}, 5", f'"x";r={said}']
            )
        )
    headers = {k: v for k, v in headers.items() if v.isprintable() and v.isascii()}
    # around where a result is cut, and where mi reads from a socket
    pad = pick.choice(
        [0, 10, RESULT_CHARS - 200, RESULT_CHARS - 20, 65536 - 20, 131072 - 15, 200_000]
    ) + pick.randint(0, 30)
    kind, body = pick.choice([
        ("application/json", lambda: json.dumps({"a": "x" * pad, "b": [said, {"c": f"<{said}>"}], said: 1})),
        ("application/json", lambda: json.dumps([{"n": n, "s": said if n % 7 == 3 else "x"} for n in range(pad // 20 + 9)])),
        ("text/csv", lambda: "a,b\r\n" + "1,2\r\n" * (pad // 5) + f"3,{said}\r\n" + "4,5\r\n" * 9), ("text/plain", lambda: "x" * pad + said + "y" * 50),
        ("text/html", lambda: f"<title>{said[:200]}</title>" + "<p>x</p>" * (pad // 8) + f"<p>{said}</p>"),
        ("application/octet-stream", lambda: b"\x00\x01" * (pad // 2) + said.encode() + b"\xff\x00"),
        ("application/zip", lambda: b"\x00" + b"PK" + zlib.compress(b"\x00\xff" * (pad // 2) + said.encode() + b"\x00")),
        ("image/png", lambda: b"\x89PNG\x00\xff" + zlib.compress(b"\x00\xff" * 50 + said.encode())),
    ])  # fmt: skip
    made = body()
    return {"Content-Type": kind, **headers}, made if isinstance(made, bytes) else made.encode()


def told(reply):
    """All that an agent can read: the answer, and the file it names."""
    seen = json.dumps(reply, ensure_ascii=False)
    path = reply["data"].get("saved", {}).get("path")
    if path:
        with open(path, "rb") as file:
            seen += file.read().decode("latin-1")
    return seen


@pytest.mark.parametrize("seed", range(6))
def test_a_key_of_the_users_comes_back_in_no_way(web, seed):  # noqa: F811
    pick, saved = random.Random(seed), 0
    for _ in range(25):
        secret = value(pick)

        class One(Store):
            def fetch(self, ref, secret=secret):
                return SecretValue(secret)

        form = pick.choice(FORMS)(secret)
        headers, body = answer(pick, form, web.base)
        web.pages["/list"] = (pick.choice([200, 200, 200, 404, 429]), headers, body)
        svc = service(tok=key(web, scripts=pick.random() < 0.7), stores={"keychain": One()})
        args = {
            "method": "GET",
            "url": f"{web.base}/list",
            "secret": "tok",
            **({"save": True} if pick.random() < 0.6 else {}),
        }
        reply = svc.call_api(args)
        assert "status" in reply["data"], reply
        seen = told(reply)
        saved += "saved" in reply["data"]
        for shown in forms_of(secret):
            assert shown not in seen, (secret, form, headers, args, reply["summary"])
        # nor a good part of it, where something was cut
        for at in range(0, len(form) - 12, 5):
            if len(form) <= 50:
                assert form[at : at + 12] not in seen, (secret, form, headers, args)
    assert saved > 2
    assert all(
        path.suffix in {".json", ".csv", ".txt", ".bin", ".zip", ".png"}
        for path in get_paths().answers_dir.iterdir()
    )


@pytest.mark.parametrize("seed", range(4))
def test_a_credential_that_the_answer_calls_one_is_no_cursor(web, seed):  # noqa: F811
    """A service's own new one, which mi has never seen: in the next page's address, and called a credential somewhere."""
    pick, svc = random.Random(seed), service(tok=key(web))
    for _ in range(50):
        secret = new(pick)
        at, n = (
            pick.randrange(len(secret)),
            pick.choice((1, 2, 30)),
        )  # some of it as an escape, which a browser reads and a search doesn't
        said = pick.choice(
            [secret, secret[:at] + quote_all(secret[at : at + n]) + secret[at + n :]]
        )
        page = f'</list?{pick.choice(PAGES)}={said}>; rel="next"'
        if pick.random() < 0.15:  # called one by another link, and by nothing else
            other = pick.choice(
                [
                    '</a?{0}={1}>; rel="first"',
                    '</a#{0}={1}>; rel="first"',
                    '</a?next=%2Fb%3F{0}%3D{1}>; rel="up"',
                    '</{1}>; rel="up"',
                    '</a>; rel="up"; {0}="{1}"',
                ]
            )
            other = other.format(pick.choice(OPEN[3:9]), said)
            web.pages["/list"] = (200, {"Link": f"{page}, {other}"}, [1])
            reply = svc.call_api({"method": "GET", "url": f"{web.base}/list", "secret": "tok"})
            assert secret not in unquote(told(reply)) and "more pages" in reply["summary"], page
        way = pick.random()
        if way < 0.35:
            headers, body = (
                {"Link": page},
                {"data": {pick.choice(OPENS): pick.choice([secret, [secret], {"id": secret}])}},
            )
        elif way < 0.6:
            headers, body = {"Link": page}, {"text": pick.choice(LABELS).format(secret)}
        elif way < 0.8:
            headers, body = (
                {
                    "Link": page,
                    pick.choice(
                        [
                            "X-Auth-Token",
                            "Set-Cookie",
                            "X-Session-Id",
                            "X-Api-Key",
                            "X-Subject-Token",
                        ]
                    ): secret,
                },
                [1],
            )
        else:
            headers, body = (
                {
                    "Link": f"</list?{pick.choice(OPEN)}={secret}>; rel=next",
                    "X-Next-Cursor": pick.choice(["", "abc"]),
                },
                [1],
            )
        web.pages["/list"] = (200, headers, body)
        reply = svc.call_api({"method": "GET", "url": f"{web.base}/list", "secret": "tok"})
        assert reply["status"] == "ok" and secret not in unquote(told(reply)), (headers, body)
        assert "more pages" in reply["summary"]


SHAPES = [
    ("application/json", json.dumps), ("application/json", lambda s: json.dumps([s])), ("application/json", lambda s: json.dumps({"a": {"b": [1, {"c": f"x {s}"}]}})),
    ("application/json", lambda s: json.dumps({"a": json.dumps({"b": s})})), ("application/json", lambda s: json.dumps({s: {"id": 1}})), ("application/json", lambda s: json.dumps({"key": s})),
    ("application/json", lambda s: json.dumps({"url": f"https://x.example/{s}/list?after=1"})), ("application/json", lambda s: json.dumps({"url": f"/a?b={s}"})),
    ("application/json", lambda s: '{"a": "' + "".join(f"\\u{ord(c):04x}" for c in s) + '"}'), ("application/json", lambda s: '{"id": 1, "a": "' + s + '", "a": 2}'),
    ("text/csv", lambda s: f"a,b\r\n1,{s}\r\n"), ("text/plain", lambda s: s), ("text/plain", lambda s: f'{{}} {{"t": "{s}"}}'), ("text/plain", lambda s: f"[a] id={s}"),
    ("text/html", lambda s: f"[]<input name=t value={s}>"), ("text/html", lambda s: "<p>" + "".join(f"&#{ord(c)};" for c in s) + "</p>"), ("text/xml", lambda s: f'<a id="{s}"/>'),
    ("application/x-ndjson", lambda s: f'{{"id": 1}}\n{{"t": "{s}"}}\n'), ("application/x-www-form-urlencoded", lambda s: f"after={quote_all(s)}"), ("text/plain", lambda s: f"{s[:20]} {s[20:]}"),
]  # fmt: skip


@pytest.mark.parametrize("shape", range(len(SHAPES)))
def test_a_text_that_the_body_has_too_is_no_cursor(web, shape):  # noqa: F811
    """Each of the reviews had found one more way to call it a token. So it counts that it is there, and not what it is called."""
    (kind, write), pick, svc = SHAPES[shape], random.Random(shape), service(tok=key(web))
    for _ in range(6):
        secret = new(pick)
        page = pick.choice(
            [
                {"Link": f'</list?{pick.choice(PAGES)}={secret}>; rel="next"'},
                {"X-Next-Cursor": secret},
            ]
        )
        said = {}
        for name, headers in (("with", page), ("without", {})):
            web.pages["/list"] = (200, {"Content-Type": kind, **headers}, write(secret).encode())
            said[name] = svc.call_api({"method": "GET", "url": f"{web.base}/list", "secret": "tok"})
        assert [v for k, v in said["with"]["data"].items() if k.startswith("next_")] == [None], (
            page,
            write(secret),
        )
        assert secret in str(said["without"]["data"]["body"]) or secret not in str(
            said["with"]["data"]["body"]
        )


def test_and_a_cursor_that_nothing_calls_one_is_shown(web):  # noqa: F811
    pick, svc = random.Random(1), service(tok=key(web))
    for _ in range(60):
        cursor, name = new(pick), pick.choice(PAGES)
        made = pick.choice(
            [
                cursor,
                base64.urlsafe_b64encode(cursor.encode()).decode(),
                quote(base64.b64encode(pick.randbytes(33)).decode(), safe=""),
            ]
        )
        where = f"{web.base}/list?limit=5&{quote(name)}={made}"
        web.pages["/list"] = (200, {"Link": f'<{where}>; rel="next"'}, [{"id": cursor, "n": 1}])
        reply = svc.call_api({"method": "GET", "url": f"{web.base}/list", "secret": "tok"})
        assert reply["data"]["next_url"] == where and "next_url as the url" in reply["summary"]


@pytest.mark.parametrize("seed", range(4))
def test_a_file_is_what_the_answer_would_have_been(web, seed):  # noqa: F811
    """One way through the scrubber, with `save` and without, for documents that fit both."""
    from test_readable_ids_search import document, made

    pick, svc = random.Random(seed), service(tok=key(web))
    for _ in range(40):
        words = pick.random() < 0.25
        data, _ = document(pick, made(pick, words), words)
        web.pages["/list"] = (200, {}, data)
        args = {"method": "GET", "url": f"{web.base}/list", "secret": "tok"}
        plain, reply = svc.call_api(args), svc.call_api({**args, "save": True})
        with open(reply["data"]["saved"]["path"], encoding="utf-8") as file:
            assert json.load(file) == plain["data"]["body"]
