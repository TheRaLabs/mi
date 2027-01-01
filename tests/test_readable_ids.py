"""What an agent needs for its next request stays readable, and keys don't
(docs/sdlc/readable-answers/plan.md R)."""

import json
import random
import string
import time

import pytest
from test_call_api import call, key, web  # noqa: F401 - web is a fixture

from fakes.site import VALUE, service
from mi_bot import ids
from mi_bot.scrub import REDACTED, Scrubber, looks_high_entropy

SECRET = "Zq8xL2mN4pR7tV9wY1bC3dF5"
DRIVE = "1BxiMVs0XRA5nFMdKvBdBZjgmUUqptlbs74OgVE2upms"
PAGE = "CAESBwoDCgEBGAEaBgiAtLzLBiIkMDFkZjU3"

SHOWN = {  # as each service's own documentation prints its answers
    "stripe": {"data": [{"id": "in_1MtHbELkdIwHu7ixl4OzzPMv", "charge": {"id": "ch_3MmlLrLkdIwHu7ix0snN0B15"}}]},
    "drive": {"nextPageToken": "~!!~AI9FV7Tc4k2Qz8Lm0XyRb3Nw5Pd6Gh1Js", "files": [
        {"webViewLink": f"https://docs.google.com/spreadsheets/d/{DRIVE}/edit", "id": DRIVE}]},
    "calendar": {"items": [{"id": "7cbh8rpc10lrc0ckih9tafss99", "iCalUID": "7cbh8rpc10lrc0ckih9tafss99@google.com"}]},
    "jira": {"issues": [{"id": "10002", "key": "PROJ-123", "fields": {"project": {"key": "PROJ"}}}], "nextPageToken": PAGE},
    "slack": {"response_metadata": {"next_cursor": "dGVhbTpDMDYxRkE1UEI1NzhkZjkwMTIz"}},
    "github": [{"node_id": "PR_kwDOBN0Z8c8AAAABb3xKHw", "head": {"ref": "gh-165192-getpass-echo-char-vmin"}}],
    "s3": {"Contents": [{"Key": "reports/2026-12/summary.csv"}], "Name": "acme-prod-assets-4f8a1c2e",
           "NextContinuationToken": "1ueGcxLPRx1Tr7XYExHnhbYLgveDs2J7wm36Hy4vbOwM"},
    "graph": {"value": [{"id": "AAMkAGI2THVSAAA0kLp9sQz7YtRwXbN3mVcD8fGhJ2kE5uI6oP1aS4dF7gH9jK0lZ"}]},
    "prisma": {"rows": [{"id": "cmb4k2x9q0001l708h3f7g2ab", "userId": "01J9ZK3T7M8QWXR5V2C6B4N0PD",
                         "orderIds": ["V1StGXR8_Z5jdHi6B-myT"]}]},
    "vercel": {"deployments": [{"uid": "dpl_89qyp1cskzkLrVicDaZoDbjyHuDJ", "url": "my-app-9f3kx2lq7-acme.vercel.app"}]},
    "graph's next page": {"@odata.nextLink": "https://graph.microsoft.com/v1.0/me/messages?$top=10&$skiptoken=" + PAGE},
    "a file in s3": {"Contents": [{"Key": "logs/2026/12/31/app.log"}, {"Key": "readme.txt"}]},
    "a dated file in s3": {"Contents": [{"Key": "exports/customer-orders-2026-12-31.csv"}], "Name": "customer-orders-2026-12-31"},
    "twilio": {"messages": [{"sid": "SM3f1a9c0e7b2d4856a1b2c3d4e5f60718"}]},
}  # fmt: skip


@pytest.mark.parametrize("name", SHOWN)
def test_an_agent_sees_what_its_next_request_needs(web, name):  # noqa: F811
    web.pages["/x"] = (200, {}, SHOWN[name])
    result = call(service(tok=key(web)), url=f"{web.base}/x")
    assert result["data"]["body"] == SHOWN[name]


JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
HIDDEN = {
    "a session's id": ({"session": {"id": SECRET}}, SECRET),
    "session_id": ({"session_id": SECRET}, SECRET),
    "sessionId": ({"sessionId": SECRET}, SECRET),
    "sid": ({"sid": SECRET}, SECRET),
    "a reset's id": ({"reset_id": SECRET}, SECRET),
    "loginId": ({"loginId": SECRET}, SECRET),
    "a new key": ({"id": "key_1", "key": SECRET}, SECRET),
    "a short new key": ({"key": "RO5rOKXTEeIXsZgv"}, "RO5rOKXTEeIXsZgv"),
    "a short code": ({"key": "K7QX2M"}, "K7QX2M"),
    "a base32 seed": ({"key": "JBSWY3DPEH"}, "JBSWY3DPEH"),
    "two words with a dot": ({"key": "qzvbxkwp.mrtdhjlf"}, "qzvbxkwp"),
    "a dotted passphrase": ({"key": "tiger.lamp.42.ocean.rug"}, "tiger"),
    "a key in credentials": ({"credentials": {"key": "PROJ-123"}}, "PROJ-123"),
    "a file in a session": ({"session": {"key": "reports/a.csv"}}, "reports"),
    "an authentication's id": ({"authentication": {"id": SECRET}}, SECRET),
    "the token before this one": ({"token": "x", "previous_token": SECRET}, SECRET),
    "verify_id": ({"verify_id": SECRET}, SECRET),
    "confirmation_id": ({"confirmation_id": SECRET}, SECRET),
    "magiclink_id": ({"magiclink_id": SECRET}, SECRET),
    "an invite's id": ({"invite": {"id": SECRET}}, SECRET),
    "an id that a text calls a key": ({"id": SECRET, "text": f"Your API key: {SECRET}"}, SECRET),
    "a key with padding": ({"note": "token=Zk3vQ9xT7mLr2WbN8sYc4g==", "id": "Zk3vQ9xT7mLr2WbN8sYc4g=="}, "Zk3vQ9xT7mLr2WbN8sYc4g"),
    "a key with a slash behind a folder": ({"id": "Zk3vQ9x/T7mLr2WbN8sYc4gH", "text": "API key: ops/Zk3vQ9x/T7mLr2WbN8sYc4gH"}, "T7mLr2WbN8sYc4gH"),
    "a key with a ~ in it": ({"client_secret": "Zk3v~Q9xT7mLr2WbN8sYc4gHt", "id": "Zk3v~Q9xT7mLr2WbN8sYc4gHt"}, "Q9xT7mLr2WbN8sYc4gHt"),
    "a key of small letters": ({"token": "qzvbxkwpmrtd3fghjklqw", "id": "qzvbxkwpmrtd3fghjklqw"}, "qzvbxkwpmrtd3fghjklqw"),
    "an invitation's link": ({"id": SECRET, "accept_url": f"https://app.example/accept?invite={SECRET}"}, SECRET),
    "a note that says auth": ({"id": SECRET, "note": f"auth={SECRET}"}, SECRET),
    "a long one": ({"id": "Zk3vQ9xT7mLr2WbN8sYc4gH" * 13, "text": f"API key: **{'Zk3vQ9xT7mLr2WbN8sYc4gH' * 13}**"}, "Zk3vQ9xT7mLr2WbN8sYc4gH" * 13),
    "a ~ in the middle": ({"note": "session id: vtw0z1ftsp~bhxjow3nzt.", "userId": "vtw0z1ftsp~bhxjow3nzt"}, "vtw0z1ftsp~bhxjow3nzt"),
    "a session's sid": ({"id": SECRET, "sid": SECRET}, SECRET),
    "a sid in a link": ({"id": SECRET, "url": f"https://app.example/a?sid={SECRET}"}, SECRET),
    "a header's scheme": ({"id": SECRET, "example": f"Authorization: Token {SECRET}"}, SECRET),
    "a scheme, and a tag": ({"id": SECRET, "example": f"Proxy-Authorization: ApiKey <b>{SECRET}</b>"}, SECRET),
    "words between": ({"id": SECRET, "text": f"Your API key for production: {SECRET}"}, SECRET),
    "a user's address": ({"id": SECRET, "note": f"auth=ann@x.example:{SECRET}"}, SECRET),
    "the key first": ({"id": SECRET, "text": f"Use {SECRET} as your password"}, SECRET),
    "in brackets, and first": ({"id": "8CoTvkhrOVkyGsNEF00=", "text": "[8CoTvkhrOVkyGsNEF00=] is the new token"}, "CoTvkhrOVkyGsNEF00"),
    "quoted in brackets": ({"id": SECRET, "text": f'["{SECRET}"] is the new token'}, SECRET),
    "with a slash, behind a ~": ({"id": "waldFtXpZmTcumqaz5fvRBIvD2FF/JHGLTubJFMZHRw=", "text": "Use ~waldFtXpZmTcumqaz5fvRBIvD2FF/JHGLTubJFMZHRw= as your password"}, "waldFtXpZmTcumqaz5fvRBIvD2FF/JHGLTubJFMZHRw"),
    "a link's text": ({"id": SECRET, "html": f'<a href="https://x.example/keys">Token</a> for ann: {SECRET}'}, SECRET),
    "right behind an address": ({"id": SECRET, "text": f"(https://x.example/a)Token for ann: {SECRET}"}, SECRET),
    "a log's line": ({"id": SECRET, "log": f'[2026-12-31 10:00:00] "API key" created for ann: {SECRET}'}, SECRET),
    "a log's line, all quoted": ({"id": SECRET, "log": f'[2026-12-31 10:00:00] "API key" "{SECRET}"'}, SECRET),
    "a field's name": ({"id": SECRET, f"The token for ann is {SECRET}": 1}, SECRET),
    "behind an address": ({"id": SECRET, "text": f"https://x.example/a）token：ann {SECRET}"}, SECRET),
    "a message with a new key": ({"id": SECRET, "message": f"Your new key is {SECRET}. Copy it now"}, SECRET),
    "a variable": ({"id": SECRET, "env": f"DEPLOY_KEY={SECRET}"}, SECRET),
    "a name in camel case": ({"id": SECRET, "env": f"deployKey {SECRET}"}, SECRET),
    "a link's code": ({"id": SECRET, "join_url": f"https://app.example/join?code={SECRET}"}, SECRET),
    "a link's key": ({"id": SECRET, "feed": f"https://app.example/feed?a=1&key={SECRET}"}, SECRET),
    "a code": ({"id": SECRET, "code": SECRET}, SECRET),
    "a pwd": ({"id": SECRET, "db_pwd": SECRET}, SECRET),
    "a userJwt": ({"id": SECRET, "text": f"Your userJwt is {SECRET}"}, SECRET),
    "a key and more": ({"id": SECRET, "deploy_key_current": SECRET}, SECRET),
    "a deployKey": ({"id": SECRET, "deployKey": SECRET}, SECRET),
    "a deploy-key": ({"id": SECRET, "deploy-key": SECRET}, SECRET),
    "one of the keys": ({"id": SECRET, "sshKeys": [SECRET]}, SECRET),
    "a link's streamKey": ({"id": SECRET, "url": f"https://x.example/feed?streamKey={SECRET}"}, SECRET),
    "after some JSON": ({"id": SECRET, "text": f'{{"a": 1}} is stored. The token for ann is {SECRET}'}, SECRET),
    "a user and a key": ({"id": SECRET, "note": f"auth=user:{SECRET}"}, SECRET),
    "one that is too short without": ({"note": "token=Zk3vQ9xT7mLr2WbN8s==", "id": "Zk3vQ9xT7mLr2WbN8s=="}, "Zk3vQ9xT7mLr2WbN8s"),
    "an id in a session that is a text": ({"id": SECRET, "session": json.dumps({"userId": SECRET})}, SECRET),
    "a note in credentials": ({"credentials": [1, {"note": f"Bearer ({SECRET})"}], "userId": SECRET}, SECRET),
    "a session's id as a name": ({"sessions": {SECRET: {"user": "ann"}}, "current": {"id": SECRET}}, SECRET),
    "an invitation's as a name": ({"latest": {"id": SECRET}, "invitations": {SECRET: {"email": "a@b.example"}}}, SECRET),
    "letters with a slash": ({"key": "qzvbxkwpmr/tdfghjk"}, "qzvbxkwpmr"),
    "an app password": ({"key": "qzvb xkwp mrtd hjlf"}, "qzvb"),
    "a private key": ({"key": "-----BEGIN PRIVATE KEY-----\n" + "MIIEvQIBADANBgkq\n" * 20 + "aB3xK9m=\n"}, "aB3xK9m"),
    "a key with a slash": ({"key": "aB3/xK9mPq2LzT8w"}, "xK9mPq2LzT8w"),
    "a hex key": ({"key": "322d8eb27787fa6a13eb2249fbe3c5a4"}, "322d8eb27787fa6a13eb2249fbe3c5a4"),
    "access_key": ({"access_key": "hunter2"}, "hunter2"),
    "a known prefix": ({"id": "xoxa-" + SECRET}, SECRET),
    "a known format": ({"id": "ghp_9f8Kq2LmZx7Tb4WnA1sD3fG5hJ6kL0aBcDeF"}, "ghp_9f8K"),
    "Linear's": ({"id": "lin_api_" + "Zq8xL2mN4p" * 4}, "lin_api_Zq8x"),
    "Vault's": ({"data": {"id": "hvs.CAESIJ8Lq2mZx7Tb4WnA1sD3fG5hJ6kL0aBcDeFgHiJkLmNoPqRs"}}, "CAESIJ8L"),
    "a JWT": ({"id": JWT}, "eyJzdWIi"),
    "in prose": ({"text": f"Use {SECRET} to sign in"}, SECRET),
    "in an id's prose": ({"id": f"use {SECRET}"}, SECRET),
    "after a label": ({"id": "7", "text": f"Your API key: {SECRET}"}, SECRET),
    "an id that is a token too": ({"id": SECRET, "links": [f"/u/{SECRET}"], "access_token": SECRET}, SECRET),
    "a refresh token": ({"refresh_token": SECRET, "nextPageToken": PAGE}, SECRET),
    "a page's access token": ({"page_access_token": SECRET}, SECRET),
}  # fmt: skip


@pytest.mark.parametrize("name", HIDDEN)
def test_a_key_is_hidden_whatever_field_it_is_in(web, name):  # noqa: F811
    body, secret = HIDDEN[name]
    web.pages["/x"] = (200, {}, body)
    result = call(service(tok=key(web)), url=f"{web.base}/x")
    assert result["status"] == "ok" and secret not in json.dumps(result)


@pytest.mark.parametrize("field", ["id", "userId", "next_cursor", "nextPageToken", "key", "ref"])
def test_the_key_mi_sent_is_hidden_in_an_id_too(web, field):  # noqa: F811
    web.pages["/x"] = (200, {}, {field: VALUE, "again": f"/things/{VALUE}"})
    result = call(service(tok=key(web)), url=f"{web.base}/x")  # `call` checks that VALUE is nowhere
    assert result["data"]["body"] == {field: REDACTED, "again": f"/things/{REDACTED}"}


# --------------------------------------------------------------------- R3, JSON that is still text

ID = "V1StGXR8_Z5jdHi6B-myT"


@pytest.mark.parametrize("text", [
    '{"id": "@", "n": 1}', '{"id":"@"}', '{"next_cursor": "@"}', '{"nextPageToken": "@"}', '{"a": {"orderIds": ["x", "@"]}}',
    '[{"id": "@"}, {"url": "/v1/@/lines"}]', '[{"url": "/v1/@/lines"}, {"id": "@"}]', '{"next": "https://x.example/v1?a=1&cursor=@&b=2"}',
    '{"key": "exports/customer-orders-2026-12-31.csv", "id": "@"}', '{"id": "@"}\n{"id": "@"}\n', '[{"id": "@"}][{"id": "@"}]',  # one a line, and one after the other
    '{"text": "{\\"id\\": \\"@\\"}"}',  # in another JSON's text
    '{"a": "}]", "id": "@"}', '{"token": null, "id": "@"}', '{"session": {"n": 1}, "id": "@"}', '{"session": ["a"], "id": "@"}',
    '{"data": [{"id": "@"}, {"id": "cut off he',  # the start of a long output
])  # fmt: skip
def test_an_id_in_json_that_is_text_stays(text):
    text = text.replace("@", ID)
    assert Scrubber().scrub_text(text) == text


@pytest.mark.parametrize("text", [
    '{"session_id": "@"}', "session id: @", '{"sid": "@"}', '{"token": "@"}', '{"id": "x @"}', "id @", "the id is @", '{"idea": "@"}',
    '{"id": "@", "url": "https://app.example/reset?token=@"}', '{"id": "@", "text": "Your API key: @"}', '{"text": "password: @", "id": "@"}',
    '{"sessions": {"@": {"user": "ann"}}, "current": {"id": "@"}}', '{"current": {"id": "@"}, "resets": {"a": 1}, "reset": {"@": 1}}',
    '{"id": "@", "score": NaN, "session": {"id": "@"}}', '{"id": "@", "a": -Infinity, "session": {"id": "@"}}',
    '{"key": "exports/@.csv", "id": "@"}',  # a `key` that looks random may be one, in a file's name too
    '"id": "@"', '"x": 1, "id": "@"',  # a piece of JSON, so nobody knows what is around it
    '{"id": "@", "token": "@"}', '{"token": "@", "id": "@"}', '{"id": "hvs.@"}', '{"id": "@.abcdef"}', '{"id": "@._abcdef"}',
    '{"id": "@ is your key"}', '{"accessToken": "@"}', '{"valid": "@"}',
    # what stands around it says that it lets whoever has it in
    '{"session": {"id": "@"}}', '{"reset": {"id": "@"}}', '{"auth": {"user": {"id": "@"}}}', '{"credentials": [{"id": "@"}]}',
    '{"session": {"a": "}}", "id": "@"}}', '{"session": {"url": "https://x.example/?id=@"}}', '{"session": "{\\"id\\": \\"@\\"}"}',
    '{"session": {"list": [1, {"id": "@"}, {"id": "cut off he',
    "Reset ID: @", "session:\n  id: @", "session.id=@", "id: @",  # no JSON, so nobody can tell
    "Reset your password: https://app.example/reset?id=@", "?page_token=@&x=1",
    '[INFO] new session: {"id": "@"}', '[12:00:01] password reset {"id": "@"}', '{session: {"id": "@"}}', '{"a": 1} session {"id": "@"}',
    '{"api_key": {"id": "@"}}', '{"access_key": {"id": "@"}}', '{"usersession": {"id": "@"}}', '{"authtoken": [{"id": "@"}]}',
    '{"url": "https://app.example/reset?id=@"}', '{"url": "https://app.example/magic-link/x?id=@"}', '{"text": "go to https://x.example/?id=@"}',
    '{"id": "@',  # cut off, so nobody knows how it goes on
    # a link's id may be all it takes
    '{"url": "https://app.example/verify?id=@"}', '{"invite_url": "https://app.example/join?id=@"}', '{"url": "/x?action=reset&uid=@"}',
])  # fmt: skip
def test_a_key_in_text_is_hidden(text):
    assert SECRET not in Scrubber().scrub_text(text.replace("@", SECRET))


@pytest.mark.parametrize("body", [
    {"reset": {"id": SECRET}}, {"auth": {"user": {"id": SECRET}}}, {"credentials": [{"id": SECRET}]}, {"id": SECRET, "login": [SECRET]},
    {"value": f"prod_{SECRET}"}, {"text": f"Use prod_{SECRET} to sign in"}, {"id": "7", "charge": f"prod_{SECRET}"},
])  # fmt: skip
def test_what_is_around_an_id_counts_in_an_answer_too(web, body):  # noqa: F811
    web.pages["/x"] = (200, {}, body)
    assert SECRET not in json.dumps(call(service(tok=key(web)), url=f"{web.base}/x"))


def test_the_number_of_the_next_page_stays(web):  # noqa: F811
    web.pages["/x"] = (200, {}, {"next_page_token": 2, "session_token": 482913})
    result = call(service(tok=key(web)), url=f"{web.base}/x")
    assert result["data"]["body"] == {"next_page_token": 2, "session_token": REDACTED}


def test_an_id_after_a_label_is_a_key_though_its_letters_read_as_a_word():
    """1 random key in 270 does, to the rule for what stands after a label."""
    key, scrub = "4Ynptgutmx0whKrkpaeW", Scrubber()
    assert key not in scrub.scrub_text(f'{{"id": "{key}", "token": "{key}"}}')
    scrub = Scrubber()
    assert scrub.scrub({"id": key}) == {"id": key}
    assert key not in scrub.scrub_text(f"token: {key}")


def test_what_was_an_id_once_stays_one_for_the_whole_task_and_a_key_never_does():
    scrub = Scrubber()
    scrub.scrub({"id": DRIVE})
    assert scrub.scrub({"summary": f"I opened {DRIVE}."}) == {"summary": f"I opened {DRIVE}."}
    scrub.add("k", DRIVE)  # it turns out to be a key
    assert DRIVE not in json.dumps(scrub.scrub({"id": DRIVE, "summary": f"I opened {DRIVE}."}))


# --------------------------------------------------------------------- R1, names

NAMES = [
    "gh-154279-run-pty-erase", "gh-165202-mozillacookiejar-save-validation", "gh-156206-ctypes-native-exceptions",
    "gh-149816-xidregistry-lock", "gh-165192-getpass-echo-char-vmin", "gh-165183-aix-c-stack-limits", "gh-156942-marshal-test-aix",
    "eng-4821-fix-login-page-timeout", "product-demo-gtm-ec1ebf", "acme-prod-assets-4f8a1c2e", "my-app-9f3kx2lq7-acme",
    "dependabot-npm-and-yarn-lodash-4-17-21", "release_2026_12_31_hotfix", "add_index_on_users_20261231",
]  # fmt: skip


@pytest.mark.parametrize("name", NAMES)
def test_a_name_of_words_and_numbers_stays(name):
    assert Scrubber().scrub_text(f"see {name} there") == f"see {name} there"


def made(kind: str, pick: random.Random) -> str:
    lower, every = string.ascii_lowercase + string.digits, string.ascii_letters + string.digits

    def some(chars, n):
        return "".join(pick.choices(chars, k=n))

    return {
        "20 letters and digits": lambda: some(every, 20),
        "token_urlsafe(16)": lambda: some(every + "-_", 22),
        "token_urlsafe(24)": lambda: some(every + "-_", 32),
        "24 lowercase and digits": lambda: some(lower, 24),
        "32, with dashes": lambda: some(lower + "-", 32),
        "four groups of five": lambda: "-".join(some(lower, 5) for _ in range(4)),
        "five groups, capitals": lambda: "-".join(some(string.ascii_uppercase + string.digits, 5) for _ in range(5)),
        "a prefix and 20": lambda: f"acme_live_{some(every, 20)}",
        "a prefix and 24 lowercase": lambda: f"my-key-{some(lower, 24)}",
        "a prefix and 40 hex": lambda: f"sbp_{some('0123456789abcdef', 40)}",
        "words around 16": lambda: f"prod-{some(lower, 16)}-key",
        "Apple's": lambda: "-".join((some(string.ascii_lowercase, 6), some(string.ascii_lowercase, 5) + some(string.ascii_uppercase, 1),
                                     some(string.digits, 1) + some(string.ascii_lowercase, 5))),
    }[kind]()  # fmt: skip


@pytest.mark.parametrize("kind", [
    "20 letters and digits", "token_urlsafe(16)", "token_urlsafe(24)", "24 lowercase and digits", "32, with dashes",
    "four groups of five", "five groups, capitals", "a prefix and 20", "a prefix and 24 lowercase", "a prefix and 40 hex",
    "words around 16", "Apple's",
])  # fmt: skip
def test_the_names_rule_is_no_way_out_for_a_key(kind, monkeypatch):
    from mi_bot import scrub

    pick = random.Random(3)
    keys = [made(kind, pick) for _ in range(3000)]
    caught = sum(map(looks_high_entropy, keys))
    monkeypatch.setattr(scrub, "_name_like", lambda token: False)
    before = sum(map(looks_high_entropy, keys))
    assert before > 2000 and caught >= 0.995 * before, (kind, before, caught)


AROUND = [
    "\r\n```shell-session \r\n@\r\n```",
    "\n```text\n@\n```",
    "\n```\n@\n```",
    "@",
    "**@**",
    "`@`",
    "**`@`**",
    "__@__",
    "*@*",
    "!@",
    "#@",
    "ops/@",
    "ops.@",
    "(@)",
    "<b>@</b>",
    '"@"',
    '\\"@\\"',
]


@pytest.mark.parametrize("around", AROUND)
@pytest.mark.parametrize(
    "label",
    [
        "password: @",
        "Your API key: @",
        '{"password": "@"}',
        "Temporary password is @",
        "client_secret=@",
        "Bearer @",
    ],
)
def test_a_passphrase_after_a_label_is_no_name(label, around):
    """Words and a number, as a password manager makes them. Without a label nobody can tell."""
    assert "tiger" not in Scrubber().scrub_text(
        label.replace("@", around.replace("@", "tiger-lamp-42-ocean-rug"))
    )


@pytest.mark.parametrize(
    "text", ['log: {"auth": "@"}', "reset=@", "oauth: @", "INFO invite: @ sent", '{"auth": "@"']
)
def test_nor_right_behind_a_field_that_lets_somebody_in_in_any_text(text):
    assert "tiger" not in Scrubber().scrub_text(text.replace("@", "tiger-lamp-42-ocean-rug"))
    assert (
        Scrubber().scrub_text("branch: tiger-lamp-42-ocean-rug")
        == "branch: tiger-lamp-42-ocean-rug"
    )


@pytest.mark.parametrize("around", AROUND)
def test_an_id_that_a_text_calls_a_key_is_none_however_it_is_written(web, around):  # noqa: F811
    text = f"Your API key: {around.replace('@', SECRET)} (copy it now)"
    assert SECRET not in Scrubber().scrub_text(json.dumps({"id": SECRET, "text": text}))
    web.pages["/x"] = (200, {}, {"id": SECRET, "text": text})
    assert SECRET not in json.dumps(call(service(tok=key(web)), url=f"{web.base}/x"))


@pytest.mark.parametrize("text", [
    '{"credentials": {"db": "tiger~lamp~42~ocean~rug"}}', '{"credentials": {"db": "@"}}', '{"session": ["@"]}', '{"credentials": {"db": "@"}, "id": "@", "note": "it is @"}',
])  # fmt: skip
def test_nor_is_one_under_a_credentials_name(text):
    assert "tiger" not in Scrubber().scrub_text(text.replace("@", "tiger-lamp-42-ocean-rug"))


def test_stripes_ids_stay_where_the_field_names_the_object_and_its_secrets_dont():
    s = Scrubber()
    shown = {"latest_charge": "ch_3MmlLrLkdIwHu7ix0snN0B15", "payment_intent": "pi_3MtwBwLkdIwHu7ix28a3tqPa",
             "default_payment_method": "pm_1Q0PsIJvEtkwdCNYMSaVuRz6", "text": "see ch_3MmlLrLkdIwHu7ix0snN0B15"}  # fmt: skip
    assert s.scrub(shown) == shown
    assert s.scrub({"charge": "in_1Q0PsIJvEtkwdCNYMSaVuRz6"}) == {
        "charge": REDACTED
    }  # another object's
    for secret in ("pi_3MtwBwLkdIwHu7ix28a3tqPa_secret_YrKJUKribcBjcG8HVhfZluoGH", "whsec_" + SECRET, "rk_live_" + SECRET,
                   "re_" + SECRET):  # fmt: skip
        assert s.scrub_text(f"it is {secret} now") == f"it is {REDACTED} now"


# --------------------------------------------------------------------- the other ways an answer comes


@pytest.mark.parametrize("setting", ["redact", "warn", "off"])
@pytest.mark.parametrize("columns", [["id", "access_token"], ["access_token", "id"]])
def test_an_id_that_is_a_token_in_another_column_is_none(setting, columns):
    import test_query_db as db

    server = db.FakePostgres()
    try:
        server.answer = lambda *a: db.table([(name, 25) for name in columns], [SECRET, SECRET])
        result = db.ask(db.service(server, security={"scrub_high_entropy": setting}))
    finally:
        server.close()
    assert result["data"]["rows"] == [[REDACTED, REDACTED]]


@pytest.mark.parametrize("names, row, shown", [
    (["access_token", "id", "access_token"], [SECRET, SECRET, "other"], [REDACTED, REDACTED, REDACTED]),
    (["id", "id"], ["cmb4k2x9q0001l708h3f7g2ab", ID], ["cmb4k2x9q0001l708h3f7g2ab", ID]),
])  # fmt: skip
@pytest.mark.parametrize("setting", ["redact", "off"])
def test_two_columns_of_one_name(names, row, shown, setting):
    import test_query_db as db

    server = db.FakePostgres()
    try:
        server.answer = lambda *a: db.table([(name, 25) for name in names], row)
        result = db.ask(db.service(server, security={"scrub_high_entropy": setting}))
    finally:
        server.close()
    assert result["data"]["rows"] == [shown]


@pytest.mark.parametrize("setting", ["redact", "warn", "off"])
def test_an_id_that_a_note_calls_a_token_is_none(setting):
    import test_query_db as db

    server = db.FakePostgres()
    try:
        server.answer = lambda *a: db.table(
            [("id", 25), ("note", 25)], [SECRET, f"token: {SECRET}"]
        )
        result = db.ask(db.service(server, security={"scrub_high_entropy": setting}))
    finally:
        server.close()
    assert result["data"]["rows"][0][0] == REDACTED


@pytest.mark.parametrize("setting", ["redact", "off"])
def test_an_id_that_is_a_name_in_a_column_of_tokens_is_none(setting):
    import test_query_db as db

    server = db.FakePostgres()
    try:
        server.answer = lambda *a: db.table(
            [("id", 25), ("tokens", 3802)], [SECRET, json.dumps({SECRET: {"n": 1}})]
        )
        result = db.ask(db.service(server, security={"scrub_high_entropy": setting}))
    finally:
        server.close()
    assert SECRET not in json.dumps(result)


def test_an_id_that_turns_out_to_be_a_token_is_none_from_then_on():
    scrub = Scrubber()
    assert SECRET in scrub.scrub_text(json.dumps({"id": SECRET}))
    scrub.scrub_text(json.dumps({"token": SECRET}))
    assert SECRET not in scrub.scrub_text(f"it was {SECRET}")


def test_a_key_after_a_label_is_no_id_later():
    scrub = Scrubber()
    scrub.scrub_text(f"Your API key: {SECRET}")
    assert SECRET not in scrub.scrub_text(json.dumps({"id": SECRET}))


def test_rows_of_a_database():
    """The column says what an id is, and the rows, which have no names, keep it."""
    import test_query_db as db

    server = db.FakePostgres()
    try:
        columns = [("id", 25), ("session_id", 25), ("note", 25)]
        cuid = "cmb4k2x9q0001l708h3f7g2ab"
        server.answer = lambda *a: db.table(
            columns, [cuid, SECRET, f"see {cuid}"], [cuid, SECRET, f"or {SECRET}"]
        )
        result = db.ask(db.service(server))
    finally:
        server.close()
    assert result["data"]["rows"] == [
        [cuid, REDACTED, f"see {cuid}"],
        [cuid, REDACTED, f"or {REDACTED}"],
    ]


def test_what_a_command_prints():
    import test_call_command as commands

    says = json.dumps(
        {"id": DRIVE, "branch": NAMES[0], "session_id": SECRET, "url": f"https://x.example/{DRIVE}"}
    )
    program = (
        f"print(bytes.fromhex({says.encode().hex()!r}).decode())"  # the ids aren't in what is run
    )
    result = commands.call(commands.service(commands.command(program)))
    printed = json.loads(result["data"]["stdout"])
    assert printed == {
        "id": DRIVE,
        "branch": NAMES[0],
        "session_id": REDACTED,
        "url": f"https://x.example/{DRIVE}",
    }


def test_the_local_model_can_go_on_from_an_id_and_say_it(web):  # noqa: F811
    from fakes.model import act, http

    web.pages["/files"] = (200, {}, {"files": [{"id": DRIVE, "session": {"id": SECRET}}]})
    web.pages[f"/files/{DRIVE}"] = (200, {}, {"name": "Budget"})
    svc = service([http("GET", f"{web.base}/files", auth="tok"), http("GET", f"{web.base}/files/{DRIVE}", auth="tok"),
                   act("finish", summary=f"{DRIVE} is called Budget")], tok=key(web))  # fmt: skip
    result = svc.run_task(
        {"task": f"what is the first file at {web.base}/files called?", "secrets": ["tok"]}
    )
    assert (
        result["status"] == "ok"
        and DRIVE in result["summary"]
        and web.did() == ["GET /files", f"GET /files/{DRIVE}"]
    )
    assert DRIVE in svc.runtime.prompts_text() and SECRET not in svc.runtime.prompts_text()


def test_the_ids_it_remembers_have_an_end(monkeypatch):
    monkeypatch.setattr("mi_bot.scrub.MOST_IDS", 100)
    scrub, pick = Scrubber(), random.Random(1)
    for _ in range(1000):
        text = json.dumps({"id": made("20 letters and digits", pick)})
        assert scrub.scrub_text(text) == text and len(scrub.public) <= 101


@pytest.mark.parametrize("text", [
    "auth=aB3xK9mPq2LzT8wQ5rN7" * 4_000, "token=aB3xK9mPq2LzT8wQ5rN7" * 4_000, "auth=a-b_c/d~e=" * 6_000, "a/a/a/a/a/auth=" * 6_000,
    '{"' + '\\"' * 100_000, "{" + '"' * 200_000, "[" * 200_000, "{" + '"a":' * 50_000, "{" + '"a"      ' * 20_000,
    "{ ?" + "&a=b" * 50_000, "[" + '"' + "\\\\" * 100_000,
])  # fmt: skip
def test_a_page_cant_hold_mi_up_with_json_that_never_ends(text):
    started = time.process_time()
    Scrubber().scrub_text(text)
    assert (
        time.process_time() - started < 5
    )  # 0.4 s. Begun again at each quote, the first took minutes


def test_a_key_seen_once_is_no_id_however_much_comes_between(monkeypatch):
    monkeypatch.setattr("mi_bot.scrub.MOST_IDS", 50)
    scrub, pick = Scrubber(), random.Random(2)
    scrub.scrub_text(json.dumps({"token": SECRET}))
    for _ in range(200):
        scrub.scrub_text(json.dumps({"id": made("20 letters and digits", pick)}))
    assert SECRET not in scrub.scrub_text(json.dumps({"id": SECRET}))
    for _ in range(200):  # and with too many of those to remember, nothing counts as an id
        scrub.scrub_text(json.dumps({"token": made("20 letters and digits", pick)}))
    assert SECRET not in scrub.scrub_text(json.dumps({"id": SECRET}))


def test_after_json_too_deep_to_read_nothing_is_an_id():
    """What comes behind it, and may be a token of the same value, wasn't seen."""
    deep = SECRET
    for _ in range(3000):
        deep = [deep]
    scrub = Scrubber()
    scrub.learn([{"a": {"id": SECRET}}, {"b": deep}, {"access_token": SECRET}])
    assert SECRET not in json.dumps(scrub.scrub({"id": SECRET}))


def test_json_that_names_a_token_twice(web):  # noqa: F811
    web.pages["/x"] = (
        200,
        {"Content-Type": "application/json"},
        f'{{"id": "{SECRET}", "token": "{SECRET}", "token": "x"}}',
    )
    assert SECRET not in json.dumps(call(service(tok=key(web)), url=f"{web.base}/x"))


def test_a_form_that_names_a_token_twice(web):  # noqa: F811
    web.pages["/x"] = (
        200,
        {"Content-Type": "application/x-www-form-urlencoded"},
        f"id={SECRET}&token={SECRET}&token=x",
    )
    assert SECRET not in json.dumps(call(service(tok=key(web)), url=f"{web.base}/x"))


def test_a_short_key_with_padding_is_found_as_without_it():
    """Its letters repeat, and only without the `=` is it letters and digits alone."""
    assert "k3j9" not in Scrubber().scrub_text("sig=k3j9k3j9x0b7x0b7q5q5=")


def test_twilios_sid_stays_in_what_a_command_prints_too():
    """A `sid` is a session's, unless it is made as Twilio's are."""
    sid = "SM3f1a9c0e7b2d4856a1b2c3d4e5f60718"
    for text in (
        f'{{"sid": "{sid}"}}',
        f"message_sid: {sid}",
        f"message_sid: {sid}: sent",
        f"https://x.example/a?MessageSid={sid}",
    ):
        said = Scrubber()
        said.scrub({"sid": sid})
        assert sid in said.scrub_text(text), text


@pytest.mark.parametrize("data", [
    {"id": "@", "_links": {"self": {"href": "https://x.example/auth/v1/users/@?expand=token"}}},  # an address isn't a sentence
    {"id": "@", "text": "Ask for a token first. " + "Then do as the page says, step by step. " * 8 + "See @"},  # far from it
    {"id": "@", "note": "The document is @", "count": {"tokens": 12}},
    '{"id": "@", "input_tokens": 12, "text": "ok"}',
])  # fmt: skip
def test_an_id_is_shown_where_nothing_near_it_speaks_of_a_credential(data):
    text = (data if isinstance(data, str) else json.dumps(data)).replace("@", SECRET)
    assert "[REDACTED]" not in Scrubber().scrub_text(text)
    assert "[REDACTED]" not in json.dumps(Scrubber().scrub(json.loads(text)))


@pytest.mark.parametrize("text", [
    '{"id": "@", "ok": true}\nThe token for ann is @',
    '{"id": "@", "ok": true}\n{"note": "The token for ann is @"}',
    '{"id": "@", "text": "The token for ann is @ and',  # cut
    '{"id": "@", "text": "The token for ann is:\\n@ and',
    '{"id": "@", "text": "The token for ann is:\\u003e@ and \\u00',
    '{"id": "@"}\nINFO {"text": "The token for ann is \\\\t@"}',
    '{"id": "@"}\nlogin as ann%3A@',
    '{"id": "@"}\nCreated. Key: @',
    '{"id": "@"}\nINFO {"key": "@"}',
    '{"id": "@", "deploy_key": "@',
    '{"id": "@"}\n"New token" issued for ann: @',
    '{"id": "@"}\n["Token"] for ann: @',
    '{"id": "@"}\n["Token": 1] for ann: @',
    '{"id": "@"}\n{"Token"} for ann: @',
    '{"id": "@"}\nINFO {"url":"https://x.example/a","msg":"Token for ann: @"}',
    '{"id": "@"}\nThe token for ann is <b>&#58;@</b>',
])  # fmt: skip
def test_a_program_prints_json_and_says_what_a_key_is(text):
    assert SECRET not in Scrubber().scrub_text(text.replace("@", SECRET))


def test_an_id_is_shown_in_json_that_was_cut_off():
    text = f'{{"id": "{SECRET}", "input_tokens": 12, "text": "and so'
    assert Scrubber().scrub_text(text) == text


@pytest.mark.parametrize("field", ["key", "issue_key", "issueKey", "projectKey", "objectKey"])
def test_what_a_ticket_or_a_file_is_called_stays_however_its_field_is_written(field):
    for value in ("PROJ-1234", "reports/2026-12/summary-for-the-board.csv"):
        assert Scrubber().scrub({field: value, "id": value}) == {field: value, "id": value}


@pytest.mark.parametrize("word", ["Key", "KEY", "Pwd", "code", "auth", "-key-", "_sid_"])
def test_an_id_can_have_such_a_word_in_it_by_chance(word):
    data = {"id": f"H4Nq7{word}9V61RdPd3cv0Bz", "text": f"See H4Nq7{word}9V61RdPd3cv0Bz for more"}
    assert Scrubber().scrub(data) == data


@pytest.mark.parametrize("field", ["key_id", "keyId", "access_key_id", "KeyIds", "code_id"])
def test_the_id_of_a_key_is_no_key(field):
    data = {field: SECRET, "text": f"See {SECRET}"}
    assert Scrubber().scrub(data) == data


@pytest.mark.parametrize("field", [
    "signatures", "licenses", "seeds", "passphrases", "salts", "passcodes", "mnemonics", "webhookSignatures", "backup_passphrases", "hmacs",
])  # fmt: skip
def test_more_than_one_of_them_lets_somebody_in_too(field):
    assert ids.lets_in(field)
    value = "k3J9x0aBq7Ze4TnV2mWc8Rf1"
    assert value not in json.dumps(Scrubber("redact").scrub({field: [{"id": value}], "n": 1}))


@pytest.mark.parametrize(
    "field",
    ["address", "addresses", "statuses", "class", "compass", "items", "bypasses", "processes"],
)
def test_a_word_that_only_ends_in_s_is_no_such_name(field):
    assert not ids.lets_in(field)
