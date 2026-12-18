import pytest

from mi_bot.schema import SchemaError, check_schema, validate

STEP = {
    "anyOf": [
        {
            "type": "object",
            "properties": {
                "action": {"const": "http_request"},
                "args": {
                    "type": "object",
                    "properties": {
                        "method": {"enum": ["GET", "POST"]},
                        "url": {"type": "string", "maxLength": 50},
                        "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                    },
                    "required": ["method", "url"],
                    "additionalProperties": False,
                },
            },
            "required": ["action", "args"],
            "additionalProperties": False,
        },
        {
            "type": "object",
            "properties": {"action": {"const": "finish"}, "summary": {"type": "string"}},
            "required": ["action", "summary"],
            "additionalProperties": False,
        },
    ]
}


def test_valid_branches():
    assert validate({"action": "finish", "summary": "done"}, STEP) == []
    assert validate({"action": "http_request", "args": {"method": "GET", "url": "x"}}, STEP) == []


@pytest.mark.parametrize(
    "value, needle",
    [
        ({"action": "rm_rf", "args": {}}, "action: must be one of ['http_request', 'finish']"),
        ({"action": "http_request", "args": {"method": "PUT", "url": "x"}}, "method"),
        ({"action": "http_request", "args": {"method": "GET"}}, "missing required field 'url'"),
        ({"action": "http_request", "args": {"method": "GET", "url": "x", "x": 1}}, "unexpected"),
        ({"action": "http_request", "args": {"method": "GET", "url": "y" * 51}}, "longer"),
        ({"action": "http_request", "args": {"method": "GET", "url": "x", "headers": {"a": 1}}},
         "headers.a: expected string"),
        ({"action": "finish"}, "missing required field 'summary'"),
        ("not an object", "does not match any allowed shape"),
    ],
)  # fmt: skip
def test_errors_point_at_the_problem(value, needle):
    errors = validate(value, STEP)
    assert errors and any(needle in e for e in errors), errors


def test_bool_is_not_integer():
    assert validate(True, {"type": "integer"})
    assert validate(3, {"type": "integer"}) == []
    assert validate(3.5, {"type": "number"}) == []


def test_unsupported_keywords_rejected_at_registration():
    check_schema(STEP)
    with pytest.raises(SchemaError):
        check_schema({"type": "object", "patternProperties": {}})
    with pytest.raises(SchemaError):
        check_schema({"properties": {"a": {"$ref": "#/x"}}})


def test_http_request_declares_auth_before_the_body():
    # llama.cpp's grammar lets optional properties appear only in the order the schema
    # declares them. With auth after json, a model that wrote auth first could no longer
    # write a body: Qwen3.5-4B created issues with no title (eval baseline, 2026-12-17).
    from mi_bot.config import parse
    from mi_bot.tools.base import Catalog
    from mi_bot.tools.http_request import HttpRequest

    cfg = parse({"secrets": {"t": {"ref": "memory://t", "allow_urls": ["https://a.test/"]}}})
    order = list(HttpRequest().schema(Catalog(dict(cfg.secrets), set(), {}))["properties"])
    assert order.index("auth") == order.index("url") + 1
    assert order.index("auth") < min(order.index(k) for k in ("headers", "json", "body"))
