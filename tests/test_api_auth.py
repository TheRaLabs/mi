"""How an API wants its key (docs/sdlc/next-asks/spec.md A): text before it, the URL's query, or
two keys at once. The attacks run as an agent makes them: `call_api` through the dispatcher,
against a site that records what reached it and repeats what it is told to."""

import dataclasses
import json
from urllib.parse import quote, quote_plus, unquote, urlsplit

import pytest
from test_call_api import recorded
from test_changes import User
from test_key_limits import cli

from fakes.model import http
from fakes.site import Site, service
from mi_bot import api_presets
from mi_bot.config import ConfigError, load, parse
from mi_bot.log import EventLog
from mi_bot.mcp.protocol import Dispatcher, Session
from mi_bot.paths import get_paths
from mi_bot.secrets.base import SecretValue
from mi_bot.tools import web as sending

PLAIN = "k7Qw9ZtR4mXc2Lp8"
ODD = "aB+c/d=e f&g~h*i'(j)%41Z"  # each of these is written differently by some server
SECOND = "9f-the-other-key-0002"


@pytest.fixture
def web():
    server = Site()
    yield server
    server.close()


class Values:
    """A store that gives each reference its own value, and says which were asked for."""

    def __init__(self, **values):
        self.values, self.fetched = values, []

    def fetch(self, ref):
        self.fetched.append(ref.rsplit("/", 1)[1])
        return SecretValue(self.values[self.fetched[-1]])


def key(web, *entries, **kw):
    return {"allow_urls": [e.format(web.base) for e in entries or ("{}/",)], **kw}


def mi(steps=(), value=PLAIN, confirm=None, security=None, **secrets):
    store = Values(tok=value, two=SECOND)
    svc = service(steps, stores={"keychain": store}, confirm=confirm or User(), security=security,
                  **secrets)  # fmt: skip
    svc.log = EventLog(get_paths().state_dir / "test.log")
    svc.fetched = store.fetched
    return svc


def ask(svc, tool="call_api", **args):
    if tool == "call_api":
        args = {"method": "GET", "secret": "tok", **args}
    reply = Dispatcher(svc).handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": tool, "arguments": args}}, Session())  # fmt: skip
    return reply["result"]["structuredContent"]


def forms(value):
    """A value as a server may write it."""
    encoded = quote(value, safe="")
    return {
        "raw": value,
        "encoded": encoded,
        "encoded in lowercase": sending.re.sub("%..", lambda m: m[0].lower(), encoded),
        "a form's": quote_plus(value),
        "encodeURIComponent's": quote(value, safe="!'()*"),
        "URLSearchParams's": quote_plus(value, safe="*").replace("~", "%7E"),
        "inside another URL": quote(encoded, safe=""),
    }


def nowhere(value, *things):
    """No form of the value in what mi gave back or wrote down, nor once its escapes are read:
    mi's own list of forms isn't the judge."""
    state = get_paths().state_dir
    files = [p for p in state.rglob("*") if p.is_file()] if state.exists() else []
    written = [p.read_text(encoding="utf-8", errors="replace") for p in files]
    dumped = [json.dumps(t) for t in things if isinstance(t, dict)]
    for text in (*map(repr, things), *dumped, *written):
        for how, form in forms(value).items():
            assert form not in text, how
        while text != (text := unquote(text)):
            assert value not in text


# --------------------------------------------------------------------- A1, text before the key


def test_text_goes_before_the_key_and_only_the_key_is_taken_out(web):
    prefix = "PVEAPIToken=agent@pve!mi="
    web.pages["/x"] = lambda r: (200, {}, {"all": r.headers["authorization"], "part": f"<{PLAIN}>"})
    svc = mi(tok=key(web, auth="header:Authorization", auth_prefix=prefix))
    result = ask(svc, url=f"{web.base}/x")
    assert web.seen[0].headers["authorization"] == prefix + PLAIN
    assert result["data"]["body"] == {"all": f"{prefix}[REDACTED]", "part": "<[REDACTED]>"}
    nowhere(PLAIN, result)


@pytest.mark.parametrize("setting", [
    {"auth_prefix": "Token "}, {"auth": "basic", "auth_prefix": "Token "},
    {"auth": "query:k", "auth_prefix": "Token "}, {"auth": "header:X", "auth_prefix": "a\r\nHost: b"},
    {"auth": "header:X", "auth_prefix": "\u00e9"}, {"auth": "header:X", "auth_prefix": "x" * 65},
    {"auth": "header:Cookie", "auth_prefix": "sid="}, {"auth": "header:X", "auth_prefix": 5},
])  # fmt: skip
def test_a_prefix_that_cant_be_sent_is_a_config_error(setting):
    with pytest.raises(ConfigError, match="auth_prefix"):
        parse({"secrets": {"k": {"ref": "keychain://mi/k", **setting}}})
    if setting.get("auth"):
        with pytest.raises(ConfigError, match="envfiles.f.keys.K.auth_prefix"):
            parse({"envfiles": {"f": {"path": "~/x", "keys": {"K": setting}}}})


@pytest.mark.parametrize("name", [
    "Host", "content-length", "Transfer-Encoding", "Connection", "Upgrade", "TE", "Trailer", "Expect",
    "Content-Type", "Content-Encoding", "Accept-Encoding", "Range", "If-Range", "X-Original-URL",
])  # fmt: skip
def test_a_key_cant_be_a_header_that_steers_the_request(name):
    with pytest.raises(ConfigError, match="secrets.k.auth"):
        parse({"secrets": {"k": {"ref": "keychain://mi/k", "auth": f"header:{name}"}}})


def test_a_key_kept_as_a_cookie_still_loads():
    """It has always worked, and a config that no longer loads stops every call."""
    parse({"secrets": {"k": {"ref": "keychain://mi/k", "auth": "header:Cookie"}}})


@pytest.mark.parametrize("auth, header", [
    ("header:Authorization", "Authorization"), ("header:X-Api-Key", "X-Api-Key"),
    ("header:X-Api-Key", "x-api-key"), ("header:X-Api-Key", "X_Api_Key"),
])  # fmt: skip
def test_nobody_else_writes_the_header_a_key_goes_in(web, auth, header):
    svc = mi(tok=key(web, auth=auth, auth_prefix="Token "))
    result = ask(svc, url=f"{web.base}/x", headers={header: "Token mine"})
    assert result["data"] == {"error": "bad_header"} and web.seen == [] and svc.fetched == []
    step = http("GET", f"{web.base}/x", auth="tok", headers={header: "Token mine"})
    svc = mi([step], tok=key(web, auth=auth, auth_prefix="Token "))
    svc.run_task({"task": "look"})
    assert web.seen == [] and svc.fetched == []


def test_a_model_that_types_the_prefix_and_the_key_is_stopped(web):
    steps = [http("GET", f"{web.base}/x", auth="tok"),
             http("GET", f"{web.base}/y", headers={"X-Mine": f"Token {PLAIN}"})]  # fmt: skip
    svc = mi(steps, tok=key(web, auth="header:Authorization", auth_prefix="Token "))
    result = svc.run_task({"task": "look"})
    assert result["data"]["error"] == "literal_secret" and web.did() == ["GET /x"]


def test_a_prefix_belongs_to_its_auth_in_an_env_file():
    entry = parse({"envfiles": {"f": {
        "path": "~/x", "auth": "header:Authorization", "auth_prefix": "Bot ",
        "keys": {"A": {"auth": "bearer"}, "B": {"allow_urls": []}, "C": {"auth": "header:X", "auth_prefix": "y"}},
    }}}).envfiles["f"]  # fmt: skip
    got = {k: (entry.key_spec(k).auth, entry.key_spec(k).auth_prefix) for k in "ABCD"}
    assert got == {"A": ("bearer", ""), "B": ("header:Authorization", "Bot "), "C": ("header:X", "y"),
                   "D": ("header:Authorization", "Bot ")}  # fmt: skip


# ------------------------------------------------------------------------ A2, a key in the URL


@pytest.mark.parametrize("value", [PLAIN, ODD])
def test_a_key_in_the_url_is_in_the_request_and_nowhere_else(web, value, monkeypatch):
    kept, real = [], sending.send

    def spy(ctx, req):
        result = real(ctx, req)
        kept.append((ctx.sent_to, ctx.answers, ctx.state, result.url, result.redirects, req))
        return result

    monkeypatch.setattr(sending, "send", spy)
    web.pages["/x"] = lambda r: (200, {}, {"you_asked": r.path})
    user = User()
    svc = mi(value=value, confirm=user, tok=key(web, auth="query:api_key"))
    results = [ask(svc, url=f"{web.base}/x?q=1"), ask(svc, url=f"{web.base}/x", method="POST")]
    assert web.did() == [f"GET /x?q=1&api_key={quote(value, safe='')}",
                         f"POST /x?api_key={quote(value, safe='')}"]  # fmt: skip
    assert "authorization" not in web.seen[0].headers
    assert results[0]["data"]["body"] == {"you_asked": "/x?q=1&api_key=[REDACTED]"}
    assert [e["where"] for e in recorded()] == [f"{web.base}/x"] * 2 and len(user.shown) == 1
    nowhere(value, *results, kept, user.shown)


@pytest.mark.parametrize("how", forms(ODD))
@pytest.mark.parametrize("kind", ["application/json", "text/plain", "text/html", "text/xml"])
def test_every_way_a_site_repeats_the_url_is_taken_out(web, how, kind):
    """By the value's own forms: what looks like a key after a label is another rule, and off here."""
    said = f"next: /x?page=2&appid={forms(ODD)[how]}"
    text = f"<p>{said}</p>" if "html" in kind else said
    web.pages["/x"] = (200, {"Content-Type": kind}, {"links": [said]} if "json" in kind else text)
    spec, security = key(web, auth="query:appid"), {"scrub_high_entropy": "off"}
    result = ask(mi(value=ODD, tok=spec, security=security), url=f"{web.base}/x")
    assert result["status"] == "ok" and "REDACTED" in json.dumps(result["data"]["body"])
    nowhere(ODD, result)


@pytest.mark.parametrize("query", [
    "api_key=mine", "a=1&api_key=mine", "API_Key=mine", "api%5Fkey=mine", "api%255Fkey=mine", "api_key",
    "a=1;api_key=mine", "api.key=mine", "api[key=mine", "api_key[]=mine", "api_key[a]=mine",
    "+api_key=mine", "api_key%00=mine", "api_key=[REDACTED]",
])  # fmt: skip
def test_a_url_that_has_the_name_already_is_refused(web, query):
    user = User()
    svc = mi(confirm=user, tok=key(web, auth="query:api_key"))
    for method in ("GET", "POST"):
        result = ask(svc, url=f"{web.base}/x?{query}", method=method)
        assert result["data"] == {"error": "key_in_url"} and "api_key" in result["summary"]
    assert web.seen == [] and user.shown == [] and svc.fetched == [] and recorded() == []


def test_a_name_that_only_contains_it_is_fine(web):
    ask(mi(tok=key(web, auth="query:key")), url=f"{web.base}/x?monkey=1&key_id=2#key=3")
    assert web.did() == [f"GET /x?monkey=1&key_id=2&key={PLAIN}"]


@pytest.mark.parametrize(
    "name", ["", "a b", "a&b", "a=b", "a#b", "a%62", "a[]", "_", "x" * 65, "\u00e9"]
)
def test_a_query_name_that_isnt_plain_is_a_config_error(name):
    with pytest.raises(ConfigError, match="secrets.k.auth"):
        parse({"secrets": {"k": {"ref": "keychain://mi/k", "auth": f"query:{name}"}}})


def once(web, path):
    """The one request to `path` had the key once."""
    (seen,) = [r for r in web.seen if urlsplit(r.path).path == path]
    pairs = [p.partition("=") for p in urlsplit(seen.path).query.split("&")]
    return [unquote(v) for k, _, v in pairs if k == "api_key"] == [ODD]


@pytest.mark.parametrize("method, code", [("GET", 302), ("GET", 307), ("POST", 307), ("POST", 303)])
@pytest.mark.parametrize("location", [
    "/new", "/new?page=2", "{}/new?page=2", "/new?api_key=" + quote(ODD, safe=""),
    "/new?page=2&api_key=" + forms(ODD)["encoded in lowercase"], "/new?api_key=" + quote_plus(ODD) + "&page=2",
    "{}/new?API_KEY=" + quote(ODD, safe="") + "&api_key=" + quote(ODD, safe=""),
])  # fmt: skip
def test_a_redirect_on_the_same_site_has_the_key_once(web, method, code, location, monkeypatch):
    kept, real = [], sending.send
    monkeypatch.setattr(sending, "send", lambda ctx, req: kept.append(ctx) or real(ctx, req))
    web.pages["/old"] = (code, {"Location": location.format(web.base)}, {})
    web.pages["/new"] = lambda r: (200, {}, {"you_asked": r.path})
    svc = mi(value=ODD, tok=key(web, auth="query:api_key", confirm=False))
    result = ask(svc, url=f"{web.base}/old", method=method)
    assert result["status"] == "ok" and once(web, "/old") and once(web, "/new")
    assert ("page=2" in location) == ("page=2" in web.seen[1].path)
    assert [e["where"] for e in recorded()] == [f"{web.base}/old", f"{web.base}/new"]
    nowhere(ODD, result, kept[0].sent_to, kept[0].answers)


@pytest.mark.parametrize("location, why", [
    ("/new?api_key=another", "the key"),
    ("/new?api%5Fkey[]=another", "the key"),
    ("/login?next=" + quote("/old?api_key=" + quote(ODD, safe=""), safe=""), "the key"),
    ("/new/" + quote(ODD, safe=""), "the key"),
    ("/new?api_key=" + ODD.replace(" ", "%20"), "the key"),  # not encoded: it ends at its own &
    ("/elsewhere?api_key=" + quote(ODD, safe=""), "not allowed"),
    ("{}/new?api_key=" + quote(ODD, safe=""), "not allowed"),
    # written as neither mi nor any usual encoder would: only some of its letters escaped
    ("/new/" + quote(ODD, safe="+=~*'()&"), "the key"),
    ("/login?next=" + quote(forms(ODD)["encoded in lowercase"], safe=""), "the key"),
])  # fmt: skip
def test_a_redirect_mi_cant_be_sure_of_is_reported_and_not_followed(web, location, why):
    web.pages["/old"] = (302, {"Location": location.format(web.other)}, {})
    entries = ("{}/old", "{}/new", "{}/login")
    svc = mi(value=ODD, tok=key(web, *entries, auth="query:api_key"))
    result = ask(svc, url=f"{web.base}/old")
    assert len(web.seen) == 1 and result["data"]["status"] == 302
    assert why in result["data"]["note"], result
    host = web.other if location.startswith("{}") else web.base
    assert result["data"]["location_host"] == urlsplit(host).hostname
    nowhere(ODD, result)


def test_a_redirect_without_a_key_in_the_url_is_followed_as_before(web):
    """What a site says of a name is its own business when no key goes by it."""
    web.pages["/old"] = (302, {"Location": "/new?api_key=another"}, {})
    ask(mi(tok=key(web)), url=f"{web.base}/old")
    assert web.did() == ["GET /old", "GET /new?api_key=another"]


def test_a_request_that_fails_doesnt_quote_its_url(web, monkeypatch):
    from mi_bot import net

    def broken(method, url, *a, **k):
        raise ConnectionResetError(url)

    monkeypatch.setattr(net, "exchange", broken)
    spec = key(web, auth="query:api_key", confirm=False)
    results = [ask(mi(tok=spec), url=f"{web.base}/x", method=m) for m in ("GET", "POST")]
    step = http("GET", f"{web.base}/x", auth="tok")
    results += [mi([step], tok=spec).run_task({"task": "look"})]
    results += [ask(mi(tok=spec), "check_secret", name="tok", url=f"{web.base}/x")]
    assert [r["data"].get("error") for r in results[:2]] == ["network", "outcome_unknown"]
    nowhere(PLAIN, *results)


def test_check_secret_asks_with_the_key_in_the_url_and_without(web):
    web.pages["/me"] = lambda r: (200 if PLAIN in r.path else 401, {}, {})
    svc = mi(tok=key(web, "{}/me", auth="query:api_key"))
    result = ask(svc, "check_secret", name="tok")
    assert result["data"]["verdict"] == "accepted" and web.did() == [
        f"GET /me?api_key={PLAIN}",
        "GET /me",
    ]
    nowhere(PLAIN, result)


def test_mi_adds_a_forgotten_one_unless_the_model_filled_its_place(web):
    spec = key(web, auth="query:api_key")
    result = mi([http("GET", f"{web.base}/x")], tok=spec).run_task({"task": "look"})
    assert web.did() == [f"GET /x?api_key={PLAIN}"] and result["data"]["mi"]["attached"]
    nowhere(PLAIN, result)
    web.seen.clear()
    mi([http("GET", f"{web.base}/x?API_KEY=mine")], tok=spec).run_task({"task": "look"})
    assert web.did() == ["GET /x?API_KEY=mine"]


READ, QUERY = "GRAPHQL-READ {}/graphql", {"query": "{ viewer { id } }"}


def test_a_graphql_read_has_no_key_in_its_url(web):
    for spec in ({"auth": "query:k", "allow_urls": ["GRAPHQL-READ https://a.example/g"]},):
        with pytest.raises(ConfigError, match="GRAPHQL-READ"):
            parse({"secrets": {"k": {"ref": "keychain://mi/k", **spec}}})
        with pytest.raises(ConfigError, match="GRAPHQL-READ"):
            parse({"envfiles": {"f": {"path": "~/x", "allow_urls": spec["allow_urls"],
                                      "keys": {"K": {"auth": "query:k"}}}}})  # fmt: skip
    # nor another key's beside it: a server may go by the URL before the body
    svc = mi(tok=key(web, READ), two=key(web, "POST {}/", auth="query:query"))
    result = ask(svc, url=f"{web.base}/graphql", method="POST", json=QUERY, secret=["tok", "two"])
    assert (
        result["data"] == {"error": "not_a_graphql_read"} and web.seen == [] and svc.fetched == []
    )


def test_another_keys_query_name_doesnt_stop_mi_adding_a_graphql_key(web):
    svc = mi([http("POST", f"{web.base}/graphql", json=QUERY)],
             tok=key(web, READ), two=key(web, "{}/other", auth="query:k"))  # fmt: skip
    svc.run_task({"task": "look"})
    assert web.seen[0].headers.get("authorization") == f"Bearer {PLAIN}"


# --------------------------------------------------------------------------- A3, several keys

BOTH = {"secret": ["tok", "two"]}


def pair(web, *entries, a=None, b=None):
    return {"tok": key(web, *entries, auth="header:DD-API-KEY", **(a or {})),
            "two": key(web, *entries, auth="header:DD-APPLICATION-KEY", **(b or {}))}  # fmt: skip


def test_a_request_with_two_keys(web):
    web.pages["/x"] = (200, {}, {"a": f"-{PLAIN}-", "b": f"-{SECOND}-"})
    svc = mi(**pair(web))
    result = ask(svc, url=f"{web.base}/x", **BOTH)
    sent = web.seen[0].headers
    assert (sent["dd-api-key"], sent["dd-application-key"]) == (PLAIN, SECOND)
    assert result["data"]["body"] == {"a": "-[REDACTED]-", "b": "-[REDACTED]-"}
    assert [e["keys"] for e in recorded()] == [["tok", "two"]]
    nowhere(PLAIN, result)
    nowhere(SECOND, result)


def test_a_list_of_one_is_one_key_and_a_header_goes_with_a_query(web):
    ask(mi(tok=key(web)), url=f"{web.base}/x", secret=["tok"])
    ask(mi(tok=key(web), two=key(web, auth="query:k")), url=f"{web.base}/x", **BOTH)
    assert web.did() == ["GET /x", f"GET /x?k={SECOND}"]
    assert [r.headers["authorization"] for r in web.seen] == [f"Bearer {PLAIN}"] * 2


@pytest.mark.parametrize("names, code", [
    ([], "bad_args"), (["tok", "tok"], "bad_args"), (["tok", " tok "], "bad_args"),
    (["tok", ""], "bad_args"), (["tok", 1], "bad_args"), (["tok", None], "bad_args"),
    (["tok", ["two"]], "bad_args"), (["tok", "two", "a", "b"], "bad_args"),
    (["tok", "nope"], "unknown_secret"), ({"tok": 1}, "bad_args"),
])  # fmt: skip
def test_a_list_that_isnt_one_to_three_names(web, names, code):
    svc = mi(**pair(web), a=key(web, auth="header:A"), b=key(web, auth="header:B"))
    result = ask(svc, url=f"{web.base}/x", secret=names)
    assert result["data"] == {"error": code} and web.seen == [] and svc.fetched == []


@pytest.mark.parametrize("a, b", [
    ("bearer", "bearer"), ("bearer", "header:authorization"), ("basic", "bearer"),
    ("header:X-Key", "header:x-key"), ("query:key", "query:KEY"), ("query:api_key", "query:api.key"),
])  # fmt: skip
def test_two_keys_for_one_place_are_refused(web, a, b):
    user = User()
    svc = mi(confirm=user, tok=key(web, auth=a), two=key(web, auth=b))
    result = ask(svc, url=f"{web.base}/x", method="POST", **BOTH)
    assert result["data"] == {"error": "same_place"} and "tok" in result["summary"]
    assert web.seen == [] and user.shown == [] and svc.fetched == []


@pytest.mark.parametrize("second, method, code", [
    ({"allow_urls": ["https://a.example/"]}, "GET", "url_not_allowed"),
    ({"allow_urls": ["GET {}/"]}, "POST", "method_not_allowed"),
    ({"inject": ["body"]}, "GET", "slot_not_permitted"),
])  # fmt: skip
@pytest.mark.parametrize("order", [["tok", "two"], ["two", "tok"]])
def test_each_key_has_to_be_allowed(web, second, method, code, order):
    second = {k: [x.format(web.base) for x in v] for k, v in second.items()}
    svc = mi(tok=key(web, confirm=False), two=key(web, auth="header:X") | second)
    result = ask(svc, url=f"{web.base}/x", method=method, secret=order)
    assert result["data"] == {"error": code} and web.seen == [] and svc.fetched == []


@pytest.mark.parametrize("a, b, method, asked", [
    ({"confirm": False}, {}, "POST", ["change"]), ({}, {}, "POST", ["change"]),
    ({"confirm": False}, {"confirm": False}, "POST", []), ({}, {}, "GET", []),
    ({}, {"confirm": True}, "GET", ["call_api"]),
    ({"confirm": True}, {"confirm": True}, "GET", ["call_api", "call_api"]),
])  # fmt: skip
def test_any_of_the_keys_can_ask(web, a, b, method, asked):
    user = User()
    result = ask(
        mi(confirm=user, **pair(web, a=a, b=b)), url=f"{web.base}/x", method=method, **BOTH
    )
    assert result["status"] == "ok" and [t for t, _, _ in user.shown] == asked
    if asked == ["change"]:
        assert "with tok, two:" in user.shown[0][1]


def test_a_no_to_the_second_key_sends_neither(web):
    user = User(True, False)
    svc = mi(confirm=user, **pair(web, a={"confirm": True}, b={"confirm": True}))
    result = ask(svc, url=f"{web.base}/x", **BOTH)
    assert result["status"] == "needs_user" and len(user.shown) == 2 and web.seen == []


@pytest.mark.parametrize("which", ["tok", "two"])
def test_a_change_to_either_key_during_the_dialog_stops_the_call(web, which):
    user = User()
    svc = mi(confirm=user, **pair(web))

    def edit():
        spec = dataclasses.replace(svc.config.secrets[which], description="another")
        svc.config = dataclasses.replace(svc.config, secrets={**svc.config.secrets, which: spec})

    user.during = edit
    result = ask(svc, url=f"{web.base}/x", method="POST", **BOTH)
    assert result["data"]["error"] == "changed_meanwhile" and web.seen == []


@pytest.mark.parametrize("which", ["a", "b"])
def test_either_key_can_keep_the_answer_back(web, which):
    web.pages["/x"] = (200, {}, {"card": "4242"})
    result = ask(mi(**pair(web, **{which: {"response": "status"}})), url=f"{web.base}/x", **BOTH)
    assert "body" not in result["data"] and result["data"]["keys"] == ["card"]


def test_a_refused_request_names_every_key_it_carried(web):
    web.pages["/x"] = (403, {}, {})
    result = ask(mi(**pair(web)), url=f"{web.base}/x", **BOTH)
    refused = result["data"]["mi"]["rejected"]
    assert [r["secret"] for r in refused] == ["tok", "two"]
    assert "with tok and two, one of which may have expired" in result["summary"]


def test_a_model_gets_no_list(web):
    step = http("GET", f"{web.base}/x", auth=["tok", "two"])
    svc = mi([step, step, step], **pair(web))
    svc.run_task({"task": "look"})
    assert web.seen == [] and svc.fetched == []


# --------------------------------------------------------------------- what an agent is told


def test_list_secrets_says_how_a_key_is_sent(web):
    svc = mi(tok=key(web), two=key(web, auth="header:Authorization", auth_prefix="Bot "))
    listed = {s["name"]: s for s in ask(svc, "list_secrets")["data"]["secrets"]}
    assert "auth" not in listed["tok"]  # bearer, as use_in_meaning says
    assert (listed["two"]["auth"], listed["two"]["auth_prefix"]) == ("header:Authorization", "Bot ")
    entry = parse({"envfiles": {"f": {"path": "~/none", "auth": "query:k", "keys": {
        "K": {"auth": "header:X", "auth_prefix": "y"}}}}})  # fmt: skip
    svc.config = dataclasses.replace(svc.config, envfiles=entry.envfiles)
    (item,) = [s for s in ask(svc, "list_secrets")["data"]["secrets"] if s["name"] == "f"]
    assert item["auth"] == "query:k" and item["key_settings"]["K"]["auth_prefix"] == "y"


# --------------------------------------------------------------------------- A4 and A5, the CLI


def add(capsys, *argv, text=""):
    return cli(text, capsys, "secrets", "add", "k", "--ref", "pass://k", *argv)


def test_adding_a_key_with_text_before_it(capsys):
    code, _, saved = add(capsys, "--url", "https://a.example/", "--auth", "header:Authorization",
                         "--auth-prefix", "Token ")  # fmt: skip
    spec = load().secrets["k"]
    assert code == 0 and (spec.auth, spec.auth_prefix) == ("header:Authorization", "Token ")
    assert "auth: header:Authorization, after 'Token '" in cli(None, capsys, "secrets", "list")[1]
    code, _, after = cli(
        None, capsys, "secrets", "add", "b", "--ref", "pass://b", "--auth-prefix", "x"
    )
    assert code != 0 and after == saved  # it goes with a header of its own


def test_adding_a_key_that_goes_in_the_url_says_what_that_means(capsys):
    code, out, _ = add(capsys, "--url", "https://a.example/", "--auth", "query:key")
    assert code == 0 and "sites often keep in their logs" in out
    code, out, _ = cli(None, capsys, "secrets", "add", "b", "--ref", "pass://b", "--url",
                       "https://a.example/", "--auth", "bearer")  # fmt: skip
    assert code == 0 and "sites often" not in out


@pytest.mark.parametrize("api", api_presets.APIS)
def test_each_api_mi_knows_can_be_added(capsys, api):
    preset = api_presets.APIS[api]
    argv = ["--api", api]
    if preset.prefix_example:
        assert add(capsys, *argv)[0] == 2
        argv += ["--auth-prefix", preset.prefix_example]
    if not preset.url:
        code, _, saved = add(capsys, *argv)
        assert code == 2 and saved == ""
        argv += ["--url", f"GET {preset.example}"]
    code, out, saved = add(capsys, *argv)
    spec = load().secrets["k"]
    assert code == 0 and saved.strip() in out and preset.docs in out and preset.also in out
    assert spec.allow_urls == (preset.url or f"GET {preset.example}",)
    assert (spec.auth, spec.auth_prefix) == (preset.auth, preset.prefix or preset.prefix_example)
    assert preset.docs.startswith("https://") and preset.needs in spec.description


def test_how_each_api_takes_its_key():
    """Written out a second time, so that a slip in the table shows."""
    named = {
        "autotask": "header:Secret", "autotask-code": "header:ApiIntegrationCode",
        "brave": "header:X-Subscription-Token", "datadog": "header:DD-API-KEY",
        "datadog-app": "header:DD-APPLICATION-KEY", "discord": "header:Authorization|Bot ",
        "linear": "header:Authorization", "okta": "header:Authorization|SSWS ",
        "openweather": "query:appid", "proxmox": "header:Authorization|PVEAPIToken=agent@pve!mi=",
    }  # fmt: skip
    for api, preset in api_presets.APIS.items():
        said = "|".join(filter(None, (preset.auth, preset.prefix or preset.prefix_example)))
        assert said == named.get(api, "bearer"), api
    assert named.keys() <= api_presets.APIS.keys()


def test_what_the_user_says_of_an_api_mi_knows_stays(capsys):
    add(capsys, "--api", "github", "--url", "GET https://api.github.com/", "--description", "mine")
    spec = load().secrets["k"]
    assert spec.allow_urls == ("GET https://api.github.com/",) and spec.description == "mine"
    for how in (["--auth", "basic"], ["--auth-prefix", "x"]):
        assert add(capsys, "--api", "github", *how)[0] == 2


def test_a_key_added_for_an_api_is_sent_as_its_docs_say(web, capsys):
    """Discord's line, but for the address, on the site that records what reached it."""
    add(capsys, "--api", "discord")
    spec = load().secrets["k"]
    svc = mi(tok=key(web, auth=spec.auth, auth_prefix=spec.auth_prefix))
    ask(svc, url=f"{web.base}/x", headers={"User-Agent": "DiscordBot (https://a.example, 1.0)"})
    sent = web.seen[0].headers
    assert sent["authorization"] == f"Bot {PLAIN}" and sent["user-agent"].startswith("DiscordBot")
