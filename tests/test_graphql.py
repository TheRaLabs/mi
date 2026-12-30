"""Read-only for GraphQL: `GRAPHQL-READ` in `allow_urls` (docs/sdlc/next-asks/spec.md G).

The attacks run as an agent makes them: `call_api` through the dispatcher, against a site that
records what reached it. A refusal is checked for its reason too, so none passes for another
fault in the same body.
"""

import json

import pytest
from test_call_api import call, recorded
from test_changes import User
from test_key_limits import cli

from fakes.model import act, http
from fakes.site import VALUE, Site, Store, service
from mi_bot.config import METHODS, ConfigError, parse, split_entry
from mi_bot.mcp.protocol import TOOLS
from mi_bot.secrets.base import SecretValue

READ = "GRAPHQL-READ {}/graphql"
QUERY, MUTATION = "{ viewer { id } }", 'mutation { issueDelete(id: "A-1") { success } }'
JSON = {"Content-Type": "application/json"}
# the words of each reason a request isn't taken for a read
URL, TYPE = "its URL has a query string", "it isn't sent as application/json"
BODY, SHAPE = "its body isn't plain JSON", "and nothing else"
TEXT, KIND = "its text has an odd character or string", "something other than queries and fragments"


@pytest.fixture
def web():
    server = Site()
    yield server
    server.close()


def key(web, *entries, **kw):
    return {"allow_urls": [e.format(web.base) for e in entries or (READ,)], **kw}


def refused(web, why, path="/graphql", **args):
    user = User()
    result = call(service(tok=key(web), confirm=user), "POST", f"{web.base}{path}", **args)
    assert web.seen == [] and user.shown == [] and recorded() == []
    assert result["data"] == {"error": "not_a_graphql_read"} and why in result["summary"], result


# ------------------------------------------------------------ what isn't a read is never sent

HIDDEN = [
    (MUTATION, KIND),
    ("mutation M($id: ID!) @audit { del(id: $id) }", KIND),
    ("subscription { issues { id } }", KIND),
    ("{ a } mutation { del }", KIND),
    ("{a}mutation{del}", KIND),
    ("{ a },,,mutation,{ del }", KIND),
    ("query A { a } mutation B { del }", KIND),
    ("mutation B { del } query A { a }", KIND),
    ("fragment F on T { a } mutation { del }", KIND),
    ("fragment F on T { a } { ...F } mutation { del }", KIND),
    ("query Q mutation { del }", KIND),
    ("query Q @live mutation { del }", KIND),
    ("query ($a: Int = 1) mutation { del }", KIND),
    ("Mutation { del }", KIND),
    ("QUERY { a }", KIND),
    ("extend schema { mutation: M }", KIND),
    ("{ a } type T { a: Int }", KIND),
    ('"""{ a }""" mutation { del }', KIND),
    ('"{ a }" { b }', KIND),
    ("", KIND),
    ("# { a }", KIND),
    # comments: they end with the line, and what ends a line isn't the same for every server
    ("# { a }\nmutation { del }", KIND),
    ("# { a }\r\nmutation { del }", KIND),
    ('{ a } # "\nmutation { del } # "', KIND),
    ("{ a } # x\rmutation { del }", TEXT),
    ('{ a #\r(x:"""\n } mutation { del #""")\n }', TEXT),
    ("{ a } # x\u2028mutation { del }", TEXT),
    ("{ a } # x\u2029mutation { del }", TEXT),
    ("{ a } # x\x85mutation { del }", TEXT),
    ("{ a } # x\x0bmutation { del }", TEXT),
    ("{ a } # x\x0cmutation { del }", TEXT),
    # strings: a bracket in one doesn't count, and neither does a quote that is escaped
    ('{ a(x: "}") } mutation { del(x: "{") }', KIND),
    ('{ a(x: "\\"") } mutation { del(x: "\\"") }', KIND),
    ('{ a(x: "\\\\") } mutation { del(x: "\\\\") }', KIND),
    ('{ a(x: "") } mutation { del(x: "") }', KIND),
    ('{ a(x: "#") } mutation { del }', KIND),
    ('{ a(x: "\n") } mutation { del(x: "\n") }', TEXT),
    ('{ a(x: "\\q") } mutation { del(x: "\\q") }', TEXT),
    ('{ a(x: "\\u{22}") } mutation { del }', TEXT),
    ('{ a(x: "b) } mutation { del }', TEXT),
    # block strings: and one that ends elsewhere for a server that doesn't know them all
    ('{ a(x: """}""") } mutation { del(x: """{""") }', KIND),
    ('{ a(x: """\n#""") } mutation { del }', KIND),
    ('{ a(x: """ \\""" """) } mutation { del(x: """ \\""" """) }', KIND),
    ('{ a(x: """ " """) } mutation { del(x: """ " """) }', TEXT),
    ('{ a(x: ["""b" ]) } mutation { del(x: [" """]) }', TEXT),
    ('{ a(x: """\\\\""") } mutation { del(x: """) } # """) }', TEXT),
    ('{ a(x: """ } mutation { del }', TEXT),
    # characters that GraphQL ignores, ends a text at, or doesn't have
    ("{ a }\ufeffmutation { del }", TEXT),
    ("\ufeffmutation { del }", TEXT),
    ("{ a }\0mutation { del }", TEXT),
    ("{ a } # \ud800\nmutation { del }", TEXT),
    ("{ a } \u200bmutation { del }", TEXT),
    ("{ a } \xa0mutation { del }", TEXT),
    ("\uff5b a \uff5d mutation { del }", TEXT),
    ("qu\u0435ry { a }", TEXT),
    ("{ a? } mutation { del }", TEXT),
    # brackets that don't match
    ("{ a }} mutation { del", TEXT),
    ("{ a ( } ) mutation { del }", TEXT),
    ("{ a [ ) } mutation { del ( ] }", TEXT),
    ("query { a mutation { del }", TEXT),
    ("} { a } mutation { del }", TEXT),
]


@pytest.mark.parametrize("text, why", HIDDEN)
def test_a_query_that_hides_something_else_is_refused(web, text, why):
    refused(web, why, json={"query": text})


@pytest.mark.parametrize("body, why", [
    # which of two equal names counts is up to the server
    ('{"query": "{ a }", "query": "mutation { del }"}', BODY),
    ('{"query": "mutation { del }", "query": "{ a }"}', BODY),
    ('{"query": "{ a }", "qu\\u0065ry": "mutation { del }"}', BODY),
    ('{"query": "{ a }", "QUERY": "mutation { del }"}', SHAPE),  # Go reads names in any case
    ('{"query": "{ a }", "query\\u0000": "mutation { del }"}', SHAPE),
    ('{"query": "{ a }", "extensions": {"persistedQuery": {"sha256Hash": "5e3"}}}', SHAPE),
    ('{"query": "{ a }", "documentId": "5e3"}', SHAPE),
    ('{"id": "5e3"}', SHAPE),
    ('{"query": "{ a }", "_method": "DELETE"}', SHAPE),
    ('[{"query": "{ a }"}, {"query": "mutation { del }"}]', SHAPE),  # a batch
    ('[{"query": "{ a }"}]', SHAPE),
    ('"{ a }"', SHAPE), ('"query"', SHAPE), ('["query"]', SHAPE), ("1", SHAPE),
    ('{"query": ["mutation { del }"]}', SHAPE),
    ('{"query": {"kind": "Document"}}', SHAPE),
    ('{"query": null}', SHAPE),
    ("{}", SHAPE),
    ('{"query": "{ a }", "operationName": ["B"]}', SHAPE),
    ('{"query": "{ a }", "variables": "{}"}', SHAPE),
    # JSON that some parsers take and others don't
    ('{"query": "{ a }"} {"query": "mutation { del }"}', BODY),
    ('{"query": "{ a }", "variables": {"n": NaN}}', BODY),
    ('{"query": "{ a }", "variables": {"n": -Infinity}}', BODY),
    ('{/**/"query": "mutation { del }"}', BODY),
    ('{"query": "{ a }",}', BODY),
    ("{'query': 'mutation { del }'}", BODY),
    ('{"query": "{ a }\nmutation { del }"}', BODY),
    ('\ufeff{"query": "{ a }"}', BODY),
    ("\0".join('{"query": "{ a }"}'), BODY),
    ('{"query": "{ a }", "variables": {"n": ' + "[" * 90_000 + "]" * 90_000 + "}}", BODY),
    ('{"query": "{ a }", "variables": {"n": ' + "1" * 5000 + "}}", BODY),
    ("query=mutation { del }", BODY), ("", BODY),
])  # fmt: skip
def test_a_body_that_isnt_one_plain_query_is_refused(web, body, why):
    refused(web, why, body=body, headers=JSON)


def test_nor_a_post_with_no_body(web):
    refused(web, TYPE)
    refused(web, BODY, headers=JSON)


@pytest.mark.parametrize("kind", [
    None, "text/plain", "application/graphql", "application/x-www-form-urlencoded", "text/json",
    "application/vnd.api+json", "multipart/form-data; boundary=b", "application/json; charset=utf-7",
    "application/json; charset=utf-16", "application/json; charset=utf-8; charset=utf-7",
    "application/json, text/plain", "application/json; x=1", "xapplication/json",
])  # fmt: skip
def test_a_query_sent_as_something_else_is_refused(web, kind):
    headers = {"Content-Type": kind} if kind else {}
    refused(web, TYPE, body=json.dumps({"query": QUERY}), headers=headers)


# Some servers (express-graphql) run what the URL says, and not the body
IN_THE_URL = [
    "query=mutation%7Bdel%7D", "%71uer%79=mutation%7Bdel%7D", "QUERY=mutation%7Bdel%7D",
    "query=%7Ba%7D&query=mutation%7Bdel%7D", "x=1;query=mutation%7Bdel%7D", "query[]=mutation%7Bdel%7D",
    "operationName=B", "OperationName=B", "operation%4eame=B", "variables=%7B%7D", "Variables=%7B%7D",
    "extensions=%7B%7D", "EXTENSIONS=%7B%7D", "_method=DELETE", "%5Fmethod=PUT", "X-HTTP-Method=PUT",
    "documentId=5e3", "x",
]  # fmt: skip


@pytest.mark.parametrize("query", IN_THE_URL)
def test_a_url_that_may_say_what_to_run_is_refused(web, query):
    refused(web, URL, f"/graphql?{query}", json={"query": QUERY})


@pytest.mark.parametrize("code", [307, 308])
@pytest.mark.parametrize("query", IN_THE_URL)
def test_nor_is_one_that_a_redirect_gives(web, code, query):
    web.pages["/graphql"] = (code, {"Location": f"/graphql?{query}"}, {})
    result = call(service(tok=key(web)), "POST", f"{web.base}/graphql", json={"query": QUERY})
    assert web.did() == ["POST /graphql"] and "not followed" in result["data"]["note"]


@pytest.mark.parametrize("header", [
    {"X-HTTP-Method-Override": "DELETE"}, {"x_method_override": "PUT"}, {"Content-Encoding": "deflate"},
])  # fmt: skip
def test_a_header_that_changes_what_the_request_is_is_refused(web, header):
    result = call(service(tok=key(web)), "POST", f"{web.base}/graphql", json={"query": QUERY},
                  headers=header)  # fmt: skip
    assert result["data"]["error"] == "method_override" and web.seen == []


@pytest.mark.parametrize("path", ["/", "/rest/delete", "/graphql/", "/graphql/x", "/graphql/../rest",
                                  "/GraphQL", "/graph%71l", "/graphql;x", "//graphql"])  # fmt: skip
@pytest.mark.parametrize("entry", [READ, "GRAPHQL-READ {}/api/", "GRAPHQL-READ {}"])
def test_only_the_very_address_is_graphql(web, entry, path):
    """Under it could be another API, which does as its path says and ignores a `query`."""
    result = call(service(tok=key(web, entry)), "POST", f"{web.base}{path}", json={"query": QUERY})
    if (entry, path) == ("GRAPHQL-READ {}", "/"):
        assert result["status"] == "ok" and web.did() == ["POST /"]
        return
    assert result["data"]["error"] == "url_not_allowed" and web.seen == []
    assert "GRAPHQL-READ is for that exact address" in result["summary"]


@pytest.mark.parametrize("method", [m for m in METHODS if m != "POST"])
def test_no_other_method_goes_there(web, method):
    result = call(service(tok=key(web)), method, f"{web.base}/graphql", json={"query": QUERY})
    assert result["data"]["error"] == "method_not_allowed" and web.seen == []


# ------------------------------------------------------------------------ and real reads are

LINEAR = """query Issues($first: Int = 50, $filter: IssueFilter = {state: {type: {nin: ["completed"]}}}) {
  issues(first: $first, filter: $filter, orderBy: updatedAt) {
    nodes { ...Issue assignee { name } }
    pageInfo { hasNextPage endCursor }
  }
}

fragment Issue on Issue { id identifier title url priority }
"""
GITHUB = """# what is open in cli/cli, "newest" first {
query RepoIssues($owner: String!, $name: String!, $withBody: Boolean = false) {
  repository(owner: $owner, name: $name) {
    issues(last: 20, states: [OPEN], orderBy: {field: CREATED_AT, direction: DESC}) {
      edges { node { number, title, body @include(if: $withBody), ... on Issue { author { login } } } }
    }
  }
  rateLimit { remaining } # }
}"""
SHOPIFY = """query($handle: String!) @inContext(country: CA, language: FR) {
  productByHandle(handle: $handle) {
    variants(first: 5) { edges { node { id price { amount } } } }
    metafield(namespace: "custom", key: "mutation { x }") { value }
  }
  shop { name }
}"""
INTROSPECTION = """
    query IntrospectionQuery {
      __schema {
        queryType { name kind } mutationType { name kind } subscriptionType { name kind }
        types { ...FullType }
        directives { name description locations args { ...InputValue } }
      }
    }
    fragment FullType on __Type {
      kind name description
      fields(includeDeprecated: true) { name args { ...InputValue } type { ...TypeRef } isDeprecated }
      inputFields { ...InputValue } interfaces { ...TypeRef }
      enumValues(includeDeprecated: true) { name } possibleTypes { ...TypeRef }
    }
    fragment InputValue on __InputValue { name description type { ...TypeRef } defaultValue }
    fragment TypeRef on __Type { kind name ofType { kind name ofType { kind name } } }
"""
READS = [
    QUERY, "{a}", LINEAR, GITHUB, SHOPIFY, INTROSPECTION, LINEAR.replace("\n", "\r\n"),
    "query { countries { code } }", "query Q { a }", "query Q($a: [Int!]! = [1, -2.5e+3]) { b(a: $a) }",
    # the words of the language, where they are only names
    "query mutation { mutation }", "query query { query: fragment }", "{ mutation { subscription } }",
    "fragment mutation on query { on } query fragment { ...mutation }",
    "query on @mutation(a: {mutation: MUTATION}) @b { a @c }",
    # text that says mutation, and isn't one
    '{ search(q: "} mutation { del }") { id } }', '{ search(q: "\\"} mutation { del } #") }',
    '{ a(x: """\n  } mutation { del }\n  it\'s \\""" here\n""") }', '{ a(x: "", y: """""") }',
    "{ a # } mutation { del }\n}", "{ a } # mutation { del }",
    '{ a(x: "caf\u00e9 \U0001f600 \\u00e9 \\\\ \\/") } # \u4f60\u597d', "\t{ a(n: 0, f: 1.5, e: null, v: ENUM) }",
]  # fmt: skip


@pytest.mark.parametrize("text", READS)
def test_a_real_query_goes_unasked(web, text):
    user = User()
    web.pages["/graphql"] = (200, {}, {"data": {"viewer": {"id": "u1"}}})
    svc = service(tok=key(web), confirm=user)
    result = call(svc, "POST", f"{web.base}/graphql", json={"query": text})
    assert result["status"] == "ok", result
    assert result["data"]["body"] == {"data": {"viewer": {"id": "u1"}}} and user.shown == []
    (seen,) = web.seen
    assert json.loads(seen.body) == {"query": text}
    assert seen.headers["authorization"] == f"Bearer {VALUE}"
    (entry,) = recorded()  # as it was sent
    assert (entry["method"], entry["where"]) == ("POST", f"{web.base}/graphql")


@pytest.mark.parametrize("args", [
    {"json": {"query": LINEAR, "operationName": "Issues", "variables": {"text": "mutation { del }", "f": {}}}},
    {"json": {"query": "query A { a } query B { b }", "operationName": "B", "variables": None}},
    {"json": {"query": QUERY, "operationName": None}},
    {"body": ' {"query":"{ a }"}\n', "headers": JSON},
    {"body": '{"query": "{ a }"}', "headers": {"content-type": 'Application/JSON ; charset="UTF-8"'}},
    {"json": {"query": QUERY}, "headers": {"Accept": "application/graphql-response+json", "X-Page": "2"}},
])  # fmt: skip
def test_what_goes_with_a_query(web, args):
    assert call(service(tok=key(web)), "POST", f"{web.base}/graphql", **args)["status"] == "ok"
    assert web.did() == ["POST /graphql"]


# ------------------------------------------------------ G3: a read, for the keys that say so


@pytest.mark.parametrize("entries, confirm, text, asked", [
    ([READ], None, QUERY, []),
    ([READ], "changes", QUERY, []),
    ([READ], True, QUERY, ["call_api"]),  # as before a GET
    # no entry says GRAPHQL-READ here: a POST is a change, whatever its body looks like
    (["{}/"], None, QUERY, ["change"]),
    (["{}/"], "changes", QUERY, ["change"]),
    (["POST {}/graphql"], "changes", QUERY, ["change"]),
    (["{}/", "GRAPHQL-READ {}/other"], "changes", QUERY, ["change"]),
    # with one entry for reads and one for the rest, only the rest asks
    ([READ, "{}/"], None, QUERY, []),
    ([READ, "{}/"], None, MUTATION, ["change"]),
    ([READ, "POST {}/graphql"], "changes", QUERY, []),
    ([READ, "POST {}/graphql"], "changes", MUTATION, ["change"]),
    ([READ, "POST {}/graphql"], None, MUTATION, []),
])  # fmt: skip
def test_who_is_asked(web, entries, confirm, text, asked):
    user, kw = User(), {} if confirm is None else {"confirm": confirm}
    svc = service(tok=key(web, *entries, **kw), confirm=user)
    result = call(svc, "POST", f"{web.base}/graphql", json={"query": text})
    assert result["status"] == "ok" and web.did() == ["POST /graphql"]
    assert [tool for tool, _, _ in user.shown] == asked
    for said in (said for tool, said, _ in user.shown if tool == "change"):
        assert f"POST {web.base}/graphql" in said and "GRAPHQL" not in said


def task(web, *steps, confirm=None, **secrets):
    """What `run_task` did: the errors its model was told, and the result."""
    svc = service([*steps, act("finish", summary="done", return_last_result=True)],
                  confirm=confirm or User(), **secrets)  # fmt: skip
    result = svc.run_task({"task": "look"})
    return svc._runner.last_trace.tool_errors, result


def gql(web, text=QUERY, path="/graphql", **kw):
    return http("POST", f"{web.base}{path}", json={"query": text}, **kw)


def test_the_task_takes_on_the_limit(web):
    """With its cookie alone, or another key: a query goes, and nothing else does."""
    web.pages["/graphql"] = (200, {"Set-Cookie": "sid=alice"}, {})
    both = {"tok": key(web), "wide": key(web, "{}/")}
    errors, _ = task(web, gql(web, auth="tok"), gql(web, "{ b }"), gql(web, auth="wide"),
                     gql(web, MUTATION), **both)  # fmt: skip
    assert errors == ["not_a_graphql_read"] and web.did() == ["POST /graphql"] * 3
    assert web.seen[1].headers["cookie"] == "sid=alice"


@pytest.mark.parametrize("path, text, error", [
    ("/graphql", MUTATION, "not_a_graphql_read"), ("/rest", QUERY, "task_limited"),
])  # fmt: skip
def test_nor_does_another_key_lift_it(web, path, text, error):
    both = {"tok": key(web), "wide": key(web, "{}/")}
    errors, _ = task(web, gql(web, auth="tok"), gql(web, text, path, auth="wide"), **both)
    assert errors == [error] and web.did() == ["POST /graphql"]


@pytest.mark.parametrize("entry, errors", [
    ("GET {}/", ["task_limited"]), ("GRAPHQL-READ {}/other", ["task_limited"]), (READ, []), ("POST {}/", []),
])  # fmt: skip
def test_another_limited_key_has_to_allow_it_too(web, entry, errors):
    said, _ = task(web, http("GET", f"{web.base}/x", auth="first"), gql(web, auth="tok"),
                   first=key(web, entry, "GET {}/x"), tok=key(web))  # fmt: skip
    assert said == errors and web.did() == ["GET /x"] + ["POST /graphql"] * (not errors)


@pytest.mark.parametrize("first, second, said", [
    ("tok", "other", "'other' may not be sent with POST to this URL"),
    ("other", "tok", "This POST needs a task of its own"),
])  # fmt: skip
def test_a_refusal_says_what_would_have_been_sent(web, first, second, said):
    """GRAPHQL-READ is a word of the config, and no method."""
    steps = {"tok": gql(web, auth="tok"), "other": gql(web, auth="other")}
    if first == "other":
        steps["other"] = http("GET", f"{web.base}/graphql", auth="other")
    svc = service([steps[first], steps[second]], tok=key(web), other=key(web, "GET {}/graphql"))
    svc.run_task({"task": "look"})
    assert len(web.seen) == 1 and said in svc._runtime.prompts_text()


@pytest.mark.parametrize("entry, asked", [("{}/", 1), (READ, 0)])
def test_another_key_in_play_asks_unless_it_says_so_too(web, entry, asked):
    user = User()
    task(web, http("GET", f"{web.base}/x", auth="first"), gql(web, auth="tok"), confirm=user,
         first=key(web, entry, "GET {}/x", confirm="changes"), tok=key(web))  # fmt: skip
    assert len(user.shown) == asked and web.did() == ["GET /x", "POST /graphql"]


def test_a_token_a_query_brought_back_only_reads_too(web):
    web.pages["/graphql"] = (200, {}, {"access_token": "aB3xK9mQ2pL7wR5tY8nZ"})
    errors, _ = task(web, gql(web, auth="tok"), gql(web, auth="issued_1"),
                     gql(web, MUTATION, auth="issued_1"), http("GET", f"{web.base}/me", auth="issued_1"),
                     tok=key(web))  # fmt: skip
    assert errors == ["not_a_graphql_read", "url_not_allowed"]
    assert web.did() == ["POST /graphql"] * 2
    assert web.seen[1].headers["authorization"] == "Bearer aB3xK9mQ2pL7wR5tY8nZ"


def test_a_body_with_a_secret_in_it_isnt_read(web):
    """What mi checked would not be what it sends."""
    variables = {"k": "{{secret:tok}}"}
    step = http("POST", f"{web.base}/graphql", json={"query": "{ a }", "variables": variables})
    errors, _ = task(web, step, tok=key(web, inject=["auth", "body"]))
    assert errors == ["not_a_graphql_read"] and web.seen == []
    # with an entry for any POST beside it, it is one, and so a change
    user = User(False)
    task(web, step, confirm=user, tok=key(web, READ, "POST {}/graphql", inject=["auth", "body"],
                                          confirm="changes"))  # fmt: skip
    assert len(user.shown) == 1 and web.seen == []


def test_nor_one_with_a_value_typed_out(web):
    fetched = []

    class Visible(Store):
        def fetch(self, ref):
            fetched.append(ref)
            return SecretValue("orange marmalade" if ref.endswith("seen") else VALUE)

    typed = gql(web, '{ a(x: "orange marmalade") }', auth="tok")
    svc = service([act("read_secret", args={"name": "seen"}), typed], stores={"keychain": Visible()},
                  tok=key(web), seen=key(web, "{}/", inject=["body"], model_visible=True))  # fmt: skip
    svc.run_task({"task": "look"})
    assert svc._runner.last_trace.tool_errors == ["not_a_graphql_read"] and web.seen == []
    assert fetched == ["keychain://mi/seen"]  # refused before the key was got


def test_a_form_isnt_a_query(web):
    form = '<form action="/graphql" method="POST"><input name="query"></form>'
    web.pages["/page"] = (200, {}, form)
    args = {"url": f"{web.base}/page", "fields": {"query": MUTATION}}
    errors, _ = task(web, gql(web, auth="tok"), act("fill_form", args=args), tok=key(web))
    assert errors == ["not_a_graphql_read"] and web.did() == ["POST /graphql", "GET /page"]


# ----------------------------------------------------------------------- G4: redirects


@pytest.mark.parametrize("code, to, did", [
    (307, "/v2", ["POST /graphql", "POST /v2"]), (308, "/v2", ["POST /graphql", "POST /v2"]),
    (307, "/v2/x", ["POST /graphql"]), (307, "/rest", ["POST /graphql"]),
    (303, "/v2", ["POST /graphql"]),  # a GET, which these entries don't allow
    (303, "/page", ["POST /graphql", "GET /page"]),
])  # fmt: skip
def test_a_redirect_is_checked_again(web, code, to, did):
    web.pages["/graphql"] = (code, {"Location": to}, {})
    entries = [READ, "GRAPHQL-READ {}/v2", "GET {}/page"]
    call(service(tok=key(web, *entries)), "POST", f"{web.base}/graphql", json={"query": QUERY})
    assert web.did() == did


def test_a_redirect_to_where_it_would_be_a_change_isnt_followed(web):
    web.pages["/graphql"] = (307, {"Location": "/v2"}, {})
    user = User()
    svc = service(tok=key(web, READ, "{}/v2", confirm="changes"), confirm=user)
    call(svc, "POST", f"{web.base}/graphql", json={"query": QUERY})
    assert web.did() == ["POST /graphql"] and user.shown == []


# ----------------------------------------------------------- what is said when it goes wrong


@pytest.mark.parametrize("text, code", [(QUERY, "network"), (MUTATION, "outcome_unknown")])
def test_a_query_with_no_answer_changed_nothing(web, monkeypatch, text, code):
    from mi_bot import net

    def lost(*a, **k):
        raise ConnectionResetError

    monkeypatch.setattr(net, "exchange", lost)
    svc = service(tok=key(web, READ, "{}/"))
    result = call(svc, "POST", f"{web.base}/graphql", json={"query": text})
    assert result["data"]["error"] == code


def test_checking_such_a_key_needs_a_get(web):
    result = service(tok=key(web)).check_secret({"name": "tok"})
    assert result["data"] == {"error": "method_not_allowed"} and web.seen == []


# --------------------------------------------------------- mi's own fill of a missing `auth`


@pytest.mark.parametrize("text, secrets, filled", [
    (QUERY, {"tok": (READ, None)}, True),
    (QUERY, {"tok": (READ, "changes")}, True),
    (MUTATION, {"tok": (READ, None)}, False),  # sent as the model wrote it: with no key
    # a wide key alone needs the task to point at the write, for it is one
    (QUERY, {"wide": ("{}/", None)}, False),
    (QUERY, {"tok": (READ, None), "wide": ("{}/", None)}, False),  # two fit: one too many
])  # fmt: skip
def test_mi_adds_the_key_to_a_query_that_left_it_out(web, text, secrets, filled):
    given = {n: key(web, e, **({"confirm": c} if c else {})) for n, (e, c) in secrets.items()}
    errors, _ = task(web, gql(web, text), **given)
    assert errors == [] and ["authorization" in r.headers for r in web.seen] == [filled]


def test_the_wide_key_isnt_added_where_the_narrow_one_fits_too(web):
    """The task points at the address, so a write there may be filled, if only one key fits."""
    svc = service([gql(web)], tok=key(web), wide=key(web, "{}/"))
    svc.run_task({"task": f"ask {web.base}/graphql who I am"})
    assert ["authorization" in r.headers for r in web.seen] == [False]


def test_a_query_is_no_read_to_the_key_that_would_be_added(web):
    """`tok` says that it is one, but goes in no header. To `wide`, the one that fits, it is a
    write, and the task didn't point at it."""
    errors, _ = task(web, gql(web), tok=key(web, inject=["form"]), wide=key(web, "{}/"))
    assert errors == [] and ["authorization" in r.headers for r in web.seen] == [False]


# ------------------------------------------------------------------- the config, and who is told

API = "https://api.linear.app/graphql"


def test_an_entry_of_the_config():
    assert split_entry(f"GRAPHQL-READ {API}") == ("GRAPHQL-READ", API)
    file = {"path": "~/x/.env", "keys": {"K": [f"GRAPHQL-READ {API}"]}}
    cfg = parse({"secrets": {"k": {"ref": "memory://k", "allow_urls": [f"GRAPHQL-READ {API}"]}},
                 "envfiles": {"app": file}})  # fmt: skip
    assert cfg.secrets["k"].limited and cfg.envfiles["app"].key_spec("K").limited


@pytest.mark.parametrize("entry", [
    f"graphql-read {API}", f"GRAPHQL {API}", f"QUERY {API}", f"GRAPHQL-READ  {API}", "GRAPHQL-READ",
    "GRAPHQL-READ http://api.linear.app/graphql", f"GRAPHQL-READ {API}?x=1", f"GRAPHQL-READ POST {API}",
])  # fmt: skip
def test_an_entry_mi_cannot_read_is_a_config_error(entry):
    with pytest.raises(ConfigError, match="secrets.k.allow_urls"):
        parse({"secrets": {"k": {"ref": "memory://k", "allow_urls": [entry]}}})


def test_it_is_no_method_to_send(web):
    tool = next(t for t in TOOLS if t["name"] == "call_api")
    assert tool["inputSchema"]["properties"]["method"] == {"enum": list(METHODS)}
    url, body = f"{web.base}/graphql", {"query": QUERY}
    result = call(service(tok=key(web)), "GRAPHQL-READ", url, json=body)
    assert result["data"]["error"] == "bad_args" and web.seen == []
    svc = service([http("GRAPHQL-READ", url, auth="tok", json=body)], tok=key(web))
    svc.run_task({"task": "look"})
    assert web.seen == [] and '"GRAPHQL-READ"' not in json.dumps(svc._runtime.client.schemas)


def test_the_model_is_told_what_to_send(web):
    svc = service(tok=key(web, "GET {}/v1/", READ, inject=["auth", "body"]))
    svc.run_task({"task": "look"})
    prompt = svc._runtime.client.calls[0][-1]["content"]
    assert "GRAPHQL-READ" not in prompt
    ways = prompt.split('"auth": "tok" for requests starting with ')[1].split("; ")
    assert ways[0] == f"GET {web.base}/v1/ or POST {web.base}/graphql (a GraphQL query, as json)"
    assert ways[1].startswith(f'"{{{{secret:tok}}}}" as a body value for GET {web.base}/v1/')
    assert "graphql" not in ways[1]


def test_adding_and_listing_it(capsys):
    entry = f"GRAPHQL-READ {API}"
    code, _, saved = cli("", capsys, "secrets", "add", "k", "--ref", "memory://k", "--url", entry)
    assert code == 0 and f'allow_urls = ["{entry}"]' in saved
    assert entry in cli(None, capsys, "secrets", "list")[1]
    bad = f"graphql-read {API}"
    code, _, after = cli(None, capsys, "secrets", "add", "b", "--ref", "memory://b", "--url", bad)
    assert code != 0 and after == saved
