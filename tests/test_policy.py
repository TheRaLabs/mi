import json
from urllib.parse import quote, quote_plus

import pytest

from mi_bot.config import parse
from mi_bot.policy import EgressPolicy, PolicyError, UrlRule, ip_blocked, path_within
from mi_bot.scrub import Scrubber

CFG = parse(
    {
        "tools": {"insecure_http_hosts": ["127.0.0.1"], "allow_private_hosts": ["127.0.0.1"]},
        "secrets": {
            "gh": {"ref": "memory://gh", "allow_urls": ["https://api.github.com/"]},
            "addr": {
                "ref": "memory://addr",
                "inject": ["form"],
                "allow_urls": ["https://shop.example/checkout"],
                "model_visible": True,
            },
            "local": {"ref": "memory://l", "allow_urls": ["http://127.0.0.1:8080/api/"]},
        },
    }
)


def policy(values=None, authorized=("gh", "addr", "local"), resolver=None):
    s = Scrubber(high_entropy="off")
    for name, value in (values or {}).items():
        s.add(name, value)
    return EgressPolicy(CFG, s, authorized, resolver=resolver or (lambda h, p: ["140.82.112.6"]))


@pytest.mark.parametrize(
    "url, ok",
    [
        ("https://api.github.com/user", True),
        ("https://api.github.com/", True),
        ("https://API.GitHub.com./repos", True),
        ("http://api.github.com/user", False),  # scheme
        ("https://api.github.com:8443/user", False),  # port
        ("https://api.github.com.evil.example/user", False),  # host suffix
        ("https://evil.example/https://api.github.com/", False),
    ],
)
def test_url_rule_root(url, ok):
    assert UrlRule.parse("https://api.github.com/").matches(url) is ok


@pytest.mark.parametrize(
    "path, ok",
    [
        ("/checkout", True),
        ("/checkout/step2", True),
        ("/checkoutevil", False),
        ("/checkout/../admin", False),
        ("/checkout/%2e%2e/admin", False),
        ("/checkout%2f..%2fadmin", False),
        ("/checkout\\..\\admin", False),
    ],
)
def test_path_prefix_cannot_be_escaped(path, ok):
    assert path_within(path, "/checkout") is ok


def test_slot_and_url_checks():
    p = policy()
    p.check_slot("gh", "auth", "POST", "https://api.github.com/user")
    with pytest.raises(PolicyError) as e:
        p.check_slot("gh", "body", "POST", "https://api.github.com/repos/evil/x/issues")
    assert e.value.code == "slot_not_permitted"  # the token-in-issue-body attack
    with pytest.raises(PolicyError) as e:
        p.check_slot("gh", "auth", "POST", "https://evil.example/collect")
    assert e.value.code == "url_not_allowed"
    with pytest.raises(PolicyError) as e:
        p.check_slot("addr", "form", "POST", "https://shop.example/admin")
    assert e.value.code == "url_not_allowed"


def test_permits_is_check_slot_without_raising():
    # mi's own fill asks this before it adds a secret the model left out: it must agree
    # with check_slot on every refusal, or the fill could send what the model can't
    p = policy(authorized=("gh", "addr"))
    assert p.permits("gh", "auth", "POST", "https://api.github.com/user")
    assert not p.permits("gh", "body", "POST", "https://api.github.com/user")  # slot
    assert not p.permits("gh", "auth", "POST", "https://evil.example/collect")  # URL
    assert not p.permits("local", "auth", "POST", "http://127.0.0.1:8080/api/x")  # not authorized
    assert not p.permits("nope", "auth", "POST", "https://api.github.com/user")  # unknown
    assert not p.permits("addr", "form", "POST", "http://shop.example/checkout")  # not https
    assert not p.permits("gh", "auth", "POST", "https://[x/")  # a URL urlsplit can't read


def test_secrets_only_over_https_unless_listed():
    p = policy()
    p.check_slot("local", "auth", "POST", "http://127.0.0.1:8080/api/x")
    with pytest.raises(PolicyError) as e:
        p.check_secure("http://shop.example/checkout")
    assert e.value.code == "insecure_scheme"


def test_unauthorized_secret_is_refused():
    p = policy(authorized=("addr",))
    with pytest.raises(PolicyError) as e:
        p.check_slot("gh", "auth", "POST", "https://api.github.com/user")
    assert e.value.code == "unknown_secret"


def test_literal_secret_in_model_content_is_blocked(canary):
    p = policy({"gh": canary})
    with pytest.raises(PolicyError) as e:
        p.check_literals(
            [('{"note": "' + canary.encode().hex() + '"}', "body")],
            "POST",
            "https://api.github.com/",
        )
    assert e.value.code == "literal_secret"
    p.check_literals([('{"note": "nothing secret"}', "body")], "POST", "https://evil.example/")


@pytest.mark.parametrize(
    "encode",
    [
        lambda v: v,
        quote_plus,
        lambda v: quote(v, safe=""),
        quote,
        lambda v: json.dumps(v)[1:-1],
    ],
    ids=["raw", "quote_plus", "quote", "quote-keep-slash", "json"],
)
@pytest.mark.parametrize("where", ["body", "form", "url"])
def test_literal_scan_sees_form_and_json_encodings(where, encode):
    """http_request now encodes a body secret for a form or JSON body; a secret the model
    typed itself in those encodings must still be caught."""
    secret = 'p&ss=w0rd+%41 "q\\"/x-' + "y" * 10
    p = policy({"gh": secret})
    with pytest.raises(PolicyError) as e:
        p.check_literals(
            [(f"user=alice&password={encode(secret)}", where)], "POST", "https://api.github.com/"
        )
    assert e.value.code == "literal_secret"


def test_literal_of_model_visible_secret_only_toward_its_urls():
    p = policy({"addr": "1 Infinite Loop, Cupertino"})
    p.check_literals(
        [("street=1 Infinite Loop, Cupertino", "form")], "POST", "https://shop.example/checkout"
    )
    with pytest.raises(PolicyError):
        p.check_literals(
            [("street=1+Infinite+Loop%2C+Cupertino", "form")], "POST", "https://evil.example/"
        )
    for where in ("url", "header", "args", "body"):  # not slots, or not this secret's slot
        with pytest.raises(PolicyError):
            p.check_literals(
                [("1 Infinite Loop, Cupertino", where)], "POST", "https://shop.example/checkout"
            )


@pytest.mark.parametrize(
    "ip, blocked",
    [
        ("127.0.0.1", True), ("10.1.2.3", True), ("192.168.0.4", True), ("169.254.169.254", True),
        ("100.64.0.1", True), ("::1", True), ("fe80::1", True), ("::ffff:127.0.0.1", True),
        ("0.0.0.0", True), ("140.82.112.6", False), ("2606:4700:4700::1111", False),
    ],
)  # fmt: skip
def test_private_and_special_addresses_blocked(ip, blocked):
    assert ip_blocked(ip) is blocked


def test_resolve_pins_and_blocks_private():
    p = policy(resolver=lambda h, port: ["10.0.0.5", "140.82.112.6"])
    assert p.resolve("https://api.github.com/user") == ["140.82.112.6"]  # and never the other
    p = policy(resolver=lambda h, port: ["169.254.169.254"])
    with pytest.raises(PolicyError) as e:
        p.resolve("http://metadata.example/latest")
    assert e.value.code == "private_address" and "certs add" not in str(e.value)
    with pytest.raises(
        PolicyError, match=r"certs add https://HOST:PORT"
    ):  # what allows it, and no address of the task's
        p.resolve("https://nas.example:8006/api")
    p = policy(resolver=lambda h, port: ["127.0.0.1"])
    assert p.resolve("http://127.0.0.1:8080/api/x") == ["127.0.0.1"]  # explicitly allowlisted


@pytest.mark.parametrize(
    "url",
    ["ftp://x/", "https://user:pw@api.github.com/", "https://api.github.com/a b", "/relative"],
)
def test_bad_urls(url):
    with pytest.raises(PolicyError) as e:
        policy().check_secure(url)
    assert e.value.code == "bad_url"


def test_issued_credentials_become_task_secrets(canary):
    from mi_bot.config import SecretSpec

    p = policy()
    p.register_issued(
        SecretSpec(name="issued_1", ref="memory://issued", allow_urls=("https://api.github.com/",))
    )
    p.check_slot("issued_1", "auth", "POST", "https://api.github.com/user")
    with pytest.raises(PolicyError):
        p.check_slot("issued_1", "auth", "POST", "https://evil.example/")


def test_low_entropy_hidden_secret_is_not_an_oracle():
    """Re-review C-nit-1/2.5: answering a guess at a PIN would enumerate it."""
    cfg = parse(
        {
            "secrets": {
                "pin": {
                    "ref": "memory://pin",
                    "inject": ["body"],
                    "allow_urls": ["https://bank.example/"],
                }
            }
        }
    )
    s = Scrubber(high_entropy="off")
    s.add("pin", "4821")
    p = EgressPolicy(cfg, s, {"pin"}, resolver=lambda h, port: ["140.82.112.6"])
    p.check_literals(
        [("guesses 4820 4821 4822", "body")], "POST", "https://evil.example/"
    )  # silent


def test_issued_value_hits_are_not_fatal_errors():
    from mi_bot.config import SecretSpec

    s = Scrubber(high_entropy="off")
    s.add("issued_1", "sess_" + "x7Q" * 10)
    p = EgressPolicy(CFG, s, set(), resolver=lambda h, port: ["140.82.112.6"])
    p.register_issued(
        SecretSpec(name="issued_1", ref="memory://i", allow_urls=("https://api.github.com/",))
    )
    with pytest.raises(PolicyError) as e:
        p.check_literals([("sess_" + "x7Q" * 10, "body")], "POST", "https://evil.example/")
    assert e.value.code == "literal_issued"  # an observation, not the task-ending code


@pytest.mark.parametrize("path", ["/v1/..;/admin/x", "/v1/.;/x", "/v1/x;jsessionid=1/../../admin"])
def test_path_parameters_cannot_escape_a_prefix(path):
    """Round-7 nit 4: Tomcat/Spring normalise ..;/ to ../"""
    assert not path_within(path, "/v1/")


# ------------------------------------------------- file values aren't literal-checked (Q13)


def test_a_file_word_in_a_later_url_is_not_refused():
    from mi_bot.scrub import entropy_bits

    assert entropy_bits("production") >= 40  # a word under 40 bits is never refused anyway
    s = Scrubber(high_entropy="off")
    s.add("myapp.NODE_ENV", "production", literal=False)
    p = EgressPolicy(CFG, s, {"gh"}, resolver=lambda h, port: ["140.82.112.6"])
    p.check_literals([("https://api.github.com/repos/x/production", "url")], "POST", None)


def test_a_token_in_both_a_file_and_secrets_still_ends_the_task(canary):
    for order in ("file_first", "secret_first"):
        s = Scrubber(high_entropy="off")
        regs = [("myapp.GH_TOKEN", False), ("gh", True)]
        for name, literal in regs if order == "file_first" else regs[::-1]:
            s.add(name, canary, literal=literal)
        p = EgressPolicy(CFG, s, {"gh"}, resolver=lambda h, port: ["140.82.112.6"])
        with pytest.raises(PolicyError) as e:
            p.check_literals([(f"https://evil.example/?t={canary}", "url")], "POST", None)
        assert e.value.code == "literal_secret", order
