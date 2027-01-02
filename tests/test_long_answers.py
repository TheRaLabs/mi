"""A long answer is JSON still, and an agent can ask for a part of it
(docs/sdlc/readable-answers/plan.md L)."""

import json
import time

import pytest
from test_call_api import call, key, web  # noqa: F401 - web is a fixture

from fakes.site import VALUE, Store, service
from mi_bot import agent
from mi_bot.agent import RESULT_CHARS
from mi_bot.picking import fit, pick
from mi_bot.secrets.base import SecretValue

ISSUE = {"number": 1, "title": "It fails", "user": {"login": "ann", "id": 7}, "body": "word " * 800,
         "labels": [{"name": "bug", "color": "f00"}, {"name": "ui", "color": "0f0"}]}  # fmt: skip


def issues(n):
    return [{**ISSUE, "number": i} for i in range(n)]


def ask(web, body, status=200, **args):  # noqa: F811
    web.pages["/x"] = (status, {}, body)
    result = call(service(tok=key(web)), url=f"{web.base}/x", **args)
    assert len(json.dumps(result["data"].get("body"), ensure_ascii=False)) <= RESULT_CHARS
    return result


def test_as_many_whole_items_as_fit_and_how_many_there_were(web):  # noqa: F811
    result = ask(web, issues(30))
    body, note = result["data"]["body"], result["data"]["mi"]["cut"]
    assert result["status"] == "ok" and result["data"]["truncated"] is True
    assert body == issues(30)[: len(body)] and 10 < len(body) < 30
    assert note == [{"at": "", "shown": len(body), "of": 30}]
    assert f"the first {len(body)} of 30" in result["summary"] and "`fields`" in result["summary"]


def test_so_too_where_the_list_is_inside_an_object(web):  # noqa: F811
    result = ask(
        web, {"total": 30, "data": {"items": issues(30), "few": [1]}, "next_cursor": "abc"}
    )
    body = result["data"]["body"]
    assert body["total"] == 30 and body["next_cursor"] == "abc" and body["data"]["few"] == [1]
    assert result["data"]["mi"]["cut"] == [
        {"at": "data.items", "shown": len(body["data"]["items"]), "of": 30}
    ]


def test_an_answer_that_is_one_long_thing_has_its_texts_cut(web):  # noqa: F811
    result = ask(web, {"name": "a.txt", "text": "word " * 20_000})
    assert result["data"]["body"]["name"] == "a.txt" and result["data"]["truncated"] is True
    text = result["data"]["body"]["text"]
    assert (
        text.startswith("word word") and text.endswith("... (cut)") and 60_000 < len(text) < 65_536
    )
    (cut,) = result["data"]["mi"]["cut"]
    assert (
        cut["at"] == "text" and cut["of"] == 100_000 and "characters of text" in result["summary"]
    )


def test_an_answer_that_fits_says_nothing_of_it(web):  # noqa: F811
    result = ask(web, issues(3))
    assert result["data"]["body"] == issues(3) and "truncated" not in result["data"]
    assert "cut" not in result["data"].get("mi", {}) and "fields" not in result["summary"]


def test_text_is_cut_as_text(web):  # noqa: F811
    result = ask(web, "word " * 20_000)
    assert result["data"]["truncated"] is True and isinstance(
        result["data"]["body"], dict
    )  # a page
    web.pages["/x"] = (200, {"Content-Type": "text/plain"}, "word " * 20_000)
    result = call(service(tok=key(web)), url=f"{web.base}/x")
    body, last = result["data"]["body"].split("... (cut by mi: ")
    assert ("word " * 20_000).startswith(body) and last == "the first 65,436 of 100,000 characters)"
    assert len(result["data"]["body"]) <= RESULT_CHARS and result["data"]["truncated"] is True


def test_only_the_fields_that_were_asked_for(web):  # noqa: F811
    result = ask(web, issues(30), fields=["number", "user.login", "labels.name"])
    assert result["data"]["body"] == [
        {"number": i, "user": {"login": "ann"}, "labels": [{"name": "bug"}, {"name": "ui"}]} for i in range(30)
    ]  # fmt: skip
    assert "truncated" not in result["data"]  # it fits now


def test_a_field_that_isnt_there_is_named_with_those_that_are(web):  # noqa: F811
    result = ask(web, {"items": issues(2)}, fields=["items.number", "items.titel"])
    assert result["data"]["body"] == {"items": [{"number": 0}, {"number": 1}]}
    assert result["data"]["mi"]["no_such_fields"] == [2] and "items.title" in result["summary"]


def test_a_field_that_isnt_there_is_no_way_to_test_guesses_at_a_short_key(web):  # noqa: F811
    """Were the names repeated, the right one of ["4821", "4822"] would come back redacted."""

    class Pin(Store):
        def fetch(self, ref):
            return SecretValue("4822")

    svc = service(pin=key(web), stores={"keychain": Pin()})
    web.pages["/x"] = (200, {}, {"a": 1})
    said = [
        json.dumps(call(svc, url=f"{web.base}/x", secret="pin", fields=[guess]))
        for guess in ("4821", "4822")
    ]
    assert said[0] == said[1]


@pytest.mark.parametrize("body", [[], {"items": []}])
def test_an_empty_list_doesnt_lack_a_field(web, body):  # noqa: F811
    result = ask(web, body, fields=["items.number"] if isinstance(body, dict) else ["number"])
    assert result["data"]["body"] == body and "no_such_fields" not in result["data"].get("mi", {})


def test_more_than_mi_reads_is_said_to_be_cut_and_not_to_be_no_json(web):  # noqa: F811
    web.pages["/x"] = (200, {}, [{"n": "x" * 1000}] * 1500)
    result = call(service(tok=key(web)), url=f"{web.base}/x", fields=["n"])
    assert "http_max_bytes" in result["summary"] and "isn't JSON" not in result["summary"]
    assert result["data"]["truncated"] is True and "cut by mi" in result["data"]["body"]
    assert RESULT_CHARS - 100 < len(result["data"]["body"]) <= RESULT_CHARS


def test_an_error_is_shown_whole_whatever_was_asked_for(web):  # noqa: F811
    result = ask(web, {"message": "Bad credentials"}, status=401, fields=["number"])
    assert result["data"]["body"] == {"message": "Bad credentials"}


def test_fields_of_an_answer_that_isnt_json(web):  # noqa: F811
    web.pages["/x"] = (200, {"Content-Type": "text/plain"}, "just words")
    result = call(service(tok=key(web)), url=f"{web.base}/x", fields=["number"])
    assert result["data"]["body"] == "just words" and "isn't JSON" in result["summary"]


@pytest.mark.parametrize("fields", ["number", [], [""], [5], ["a"] * 31, ["x" * 201], {}])
def test_fields_have_to_be_a_list_of_names(web, fields):  # noqa: F811
    result = call(service(tok=key(web)), url=f"{web.base}/x", fields=fields)
    assert result["data"]["error"] == "bad_args" and web.seen == []


def test_no_half_of_a_key_is_left_where_an_answer_is_cut(web, monkeypatch):  # noqa: F811
    """The key stands at each place around the cut in turn. Cut before the scrub, its start would show. At the
    real length a few times, and at a shorter one, which takes a tenth of the time, for every single place."""
    for most, step in ((RESULT_CHARS, 23), (3000, 1)):
        monkeypatch.setattr(agent, "RESULT_CHARS", most)
        for before in range(most - 70, most, step):
            result = ask(web, {"text": "x" * before + VALUE + "y" * 100})
            assert result["data"]["truncated"] is True and VALUE[:6] not in json.dumps(result)


def test_a_field_asked_for_whole_and_in_part_is_whole():
    assert pick({"a": {"b": 1, "c": 2}}, ["a.b", "a"]) == ({"a": {"b": 1, "c": 2}}, [])
    assert pick({"a": {"b": 1, "c": 2}}, ["a", "a.b"]) == ({"a": {"b": 1, "c": 2}}, [])
    assert pick([{"a": None}, {}], ["a.b"]) == ([{"a": None}, {}], [1])


GRAPHQL = {
    "data": {
        "repository": {
            "issues": {
                "nodes": [{"n": n, "t": "x" * 40} for n in range(1500)],
                "pageInfo": {"endCursor": "abc"},
            }
        }
    }
}


@pytest.mark.parametrize("data", [
    [["x" * 9] * 50] * 50, {"a": {"b": {"c": {"d": ["x" * 90] * 90}}}}, [{"t": "x" * 9000}] * 9, list(range(9000)), "x" * 9000,
    {"a": ["x" * 3000, "y"], "b": ["z" * 10] * 200}, GRAPHQL, {"users": {f"u{n}": {"n": n} for n in range(3000)}},
    {"ok": True, "users": {f"u{n}": {"n": n} for n in range(3000)}}, {f"k{n}": "x" * 300 for n in range(100)}, {"t": '"' * 9000},
    {"ok": True, "a": ["x" * 90] * 90, "b": ["y" * 90] * 90}, [{"n": 1}, {"text": "x" * 100_000}], [{"n": 1}, {"text": "x" * 9000}, 3],
    {"n": 1, **{f"k{n}": "x" * 300 for n in range(100)}}, {"a": 1, "b": {"c": 2, "d": "x" * 9000, "e": "y" * 9000}},
])  # fmt: skip
@pytest.mark.parametrize("most", [300, 1000, 4000])
def test_what_is_cut_fits_is_most_of_what_may_be_shown_and_says_where(data, most):
    fitted, cuts = fit(data, most)
    size = len(json.dumps(fitted, ensure_ascii=False))
    assert most / 4 < size <= most and type(fitted) is type(data) and cuts
    assert all(cut["shown"] < cut["of"] for cut in cuts)


def test_a_graphql_answer_keeps_what_is_beside_its_long_list(web):  # noqa: F811
    result = ask(web, {**GRAPHQL, "big": "y"})
    issues = result["data"]["body"]["data"]["repository"]["issues"]
    assert issues["pageInfo"] == {"endCursor": "abc"} and 500 < len(issues["nodes"]) < 1500
    assert result["data"]["mi"]["cut"] == [
        {"at": "data.repository.issues.nodes", "shown": len(issues["nodes"]), "of": 1500}
    ]


def test_a_name_with_dots_in_it_can_be_asked_for():
    data = {
        "@odata.nextLink": "u",
        "value": [{"id": 1, "labels": {"app.kubernetes.io/name": "web", "x": 1}}],
    }
    assert pick(data, ["@odata.nextLink", "value.labels.app.kubernetes.io/name"]) == (
        {"@odata.nextLink": "u", "value": [{"labels": {"app.kubernetes.io/name": "web"}}]}, [])  # fmt: skip


def test_an_object_with_too_many_things_in_it_keeps_the_first(web):  # noqa: F811
    result = ask(web, {f"u{n}": {"n": n} for n in range(9000)})
    body = result["data"]["body"]
    assert body == {f"u{n}": {"n": n} for n in range(len(body))} and 1000 < len(body) < 9000
    assert result["data"]["mi"]["cut"] == [{"at": "", "shown": len(body), "of": 9000}]


def test_names_a_site_made_long_dont_make_the_summary_long(web):  # noqa: F811
    result = ask(web, {"k" * 5000: 1, "a": 2}, fields=["x"])
    assert len(result["summary"]) < 500 and "a" in result["summary"]


@pytest.mark.parametrize("inside", [[], {}, "", 7, None, [[]]])
def test_a_name_too_long_to_show_is_no_crash(web, inside):  # noqa: F811
    web.pages["/x"] = (200, {}, {"k" * 70_000: inside})
    result = call(service(tok=key(web)), url=f"{web.base}/x")
    assert result["status"] == "ok" and result["data"]["truncated"] is True
    start, missing = result["data"]["body"].split("... (cut by mi: ")  # its start, as text
    assert (
        start == '{"' + "k" * (len(start) - 2)
        and len(start) > RESULT_CHARS - 200
        and "characters)" in missing
    )


def test_a_text_that_is_whole_isnt_said_to_be_cut(web):  # noqa: F811
    """Its line breaks take two characters each in JSON, and it is no JSON."""
    text = ("x" * 31 + "\n") * 2000
    web.pages["/x"] = (200, {"Content-Type": "text/plain"}, text)
    result = call(service(tok=key(web)), url=f"{web.base}/x")
    assert (
        result["data"]["body"] == text
        and "truncated" not in result["data"]
        and "long" not in result["summary"]
    )


def test_a_deep_answer_is_cut_as_fast_as_a_flat_one():
    data = [n for n in range(150_000)]
    for _ in range(300):
        data = {"a": data}
    started = time.process_time()
    fitted, cuts = fit(data, RESULT_CHARS)
    assert cuts[0]["of"] == 150_000 and time.process_time() - started < 5


def test_two_long_lists_share_the_room(web):  # noqa: F811
    """GitHub's compare has its commits and its files."""
    result = ask(
        web, {"ok": True, "commits": [{"m": "x" * 90}] * 1000, "files": [{"f": "y" * 90}] * 900}
    )
    body, cuts = result["data"]["body"], result["data"]["mi"]["cut"]
    assert (
        body["ok"] is True and 250 < len(body["commits"]) < 400 and 250 < len(body["files"]) < 400
    )
    assert [(cut["at"], cut["of"]) for cut in cuts] == [("commits", 1000), ("files", 900)]


def test_a_part_that_cant_be_shown_doesnt_cost_the_rest_its_json(web):  # noqa: F811
    result = ask(
        web,
        {f"f{n}": {f"https://x.example/{'p' * 230}/{n}": 1, "b": "x" * 300} for n in range(300)},
    )
    assert isinstance(result["data"]["body"], dict) and len(result["data"]["body"]) > 50


def test_what_is_said_of_a_cut_is_short(web):  # noqa: F811
    result = ask(web, {"k" * 30_000: {f"a{n}": "x" * 300 for n in range(150)}})
    assert result["data"]["truncated"] is True and len(json.dumps(result["data"]["mi"])) < 10_000


def test_fields_of_an_answer_that_is_nested_very_deep(web):  # noqa: F811
    web.pages["/x"] = (200, {"Content-Type": "application/json"}, "[" * 700 + "1" + "]" * 700)
    result = call(service(tok=key(web)), url=f"{web.base}/x", fields=["a"])
    assert result["data"].get("error") != "internal"


def test_values_that_cant_be_shown_are_left_out_and_counted(web):  # noqa: F811
    result = ask(web, {f"{'p' * 200}{n}": "x" * 300 for n in range(300)} | {"a": 1})
    body, cut = result["data"]["body"], result["data"]["mi"]["cut"]
    assert (
        isinstance(body, dict)
        and cut[-1]["at"] == ""
        and cut[-1]["shown"] == len(body) < cut[-1]["of"] == 301
    )


def test_the_errors_of_a_graphql_answer_are_shown_whatever_was_asked_for(web):  # noqa: F811
    body = {"data": {"a": 1, "b": None}, "errors": [{"message": "b: forbidden"}]}
    assert ask(web, body, fields=["data.a", "data.b"])["data"]["body"] == body


def test_more_places_than_are_named_are_counted(web):  # noqa: F811
    result = ask(web, {f"k{n}": list(range(1000)) for n in range(100)})
    assert len(result["data"]["mi"]["cut"]) == 20 and result["data"]["mi"]["more_cuts"] == 80
    assert "and less of 97 more places" in result["summary"]


def test_what_mi_says_of_a_cut_keeps_its_names(web):  # noqa: F811
    """A value that is an ordinary word is taken out of an answer, and not out of mi's own words."""
    from mi_bot.scrub import OWN_KEYS

    result = ask(web, {"a": "x" * 90_000, "b": list(range(40_000))}, fields=["a", "b", "c"])
    notes = result["data"]["mi"]
    assert {*notes, *(name for cut in notes["cut"] for name in cut)} <= OWN_KEYS
