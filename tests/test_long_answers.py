"""A long answer is JSON still, and an agent can ask for a part of it
(docs/sdlc/readable-answers/plan.md L)."""

import json

import pytest
from test_call_api import call, key, web  # noqa: F401 - web is a fixture

from fakes.site import VALUE, service
from mi_bot.agent import RESULT_CHARS
from mi_bot.picking import fit, pick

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
    assert note == {"list": "", "shown": len(body), "of": 30}
    assert f"the first {len(body)} of 30" in result["summary"] and "`fields`" in result["summary"]


def test_so_too_where_the_list_is_inside_an_object(web):  # noqa: F811
    result = ask(
        web, {"total": 30, "data": {"items": issues(30), "few": [1]}, "next_cursor": "abc"}
    )
    body = result["data"]["body"]
    assert body["total"] == 30 and body["next_cursor"] == "abc" and body["data"]["few"] == [1]
    assert result["data"]["mi"]["cut"] == {
        "list": "data.items",
        "shown": len(body["data"]["items"]),
        "of": 30,
    }


def test_an_answer_that_is_one_long_thing_has_its_texts_cut(web):  # noqa: F811
    result = ask(web, {"name": "a.txt", "text": "word " * 20_000})
    assert result["data"]["body"]["name"] == "a.txt" and result["data"]["truncated"] is True
    assert result["data"]["body"]["text"].endswith("... (cut: 100,000 characters)")
    assert result["data"]["mi"]["cut"] == {"texts_cut_at": 4000} and "texts" in result["summary"]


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
    assert (
        result["data"]["body"] == ("word " * 20_000)[:RESULT_CHARS]
        and result["data"]["truncated"] is True
    )


def test_only_the_fields_that_were_asked_for(web):  # noqa: F811
    result = ask(web, issues(30), fields=["number", "user.login", "labels.name"])
    assert result["data"]["body"] == [
        {"number": i, "user": {"login": "ann"}, "labels": [{"name": "bug"}, {"name": "ui"}]} for i in range(30)
    ]  # fmt: skip
    assert "truncated" not in result["data"]  # it fits now


def test_a_field_that_isnt_there_is_named_with_those_that_are(web):  # noqa: F811
    result = ask(web, {"items": issues(2)}, fields=["items.number", "items.titel"])
    assert result["data"]["body"] == {"items": [{"number": 0}, {"number": 1}]}
    assert result["data"]["mi"]["no_such_fields"] == ["items.titel"]
    assert "titel" in result["summary"] and "title" in result["summary"]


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


def test_no_half_of_a_key_is_left_where_an_answer_is_cut(web):  # noqa: F811
    """The key stands at each place near the cut in turn. Cut before the scrub, its start would show."""
    for before in range(3990, 4001):
        result = ask(web, {"text": "x" * before + VALUE + "y" * 70_000})
        assert VALUE[:6] not in json.dumps(result)


def test_a_field_asked_for_whole_and_in_part_is_whole():
    assert pick({"a": {"b": 1, "c": 2}}, ["a.b", "a"]) == ({"a": {"b": 1, "c": 2}}, [])
    assert pick({"a": {"b": 1, "c": 2}}, ["a", "a.b"]) == ({"a": {"b": 1, "c": 2}}, [])
    assert pick([{"a": None}, {}], ["a.b"]) == ([{"a": None}, {}], ["a.b"])


@pytest.mark.parametrize("data", [
    [["x" * 9] * 50] * 50, {"a": {"b": {"c": {"d": ["x" * 90] * 90}}}}, [{"t": "x" * 9000}] * 9, {"k" * 9000: 1}, list(range(9000)),
    {"a": ["x" * 3000, "y"], "b": ["z" * 10] * 200},
])  # fmt: skip
@pytest.mark.parametrize("most", [100, 1000, 4000])
def test_what_fits_is_never_longer_than_it_may_be(data, most):
    fitted, note = fit(data, most)
    if note is None:
        assert fitted is None or fitted == data
    else:
        assert len(json.dumps(fitted, ensure_ascii=False)) <= most and type(fitted) is type(data)
