"""A server with its own certificate (docs/sdlc/next-asks/spec.md T): what a pin accepts, and
that a server which isn't the pinned one gets nothing."""

import dataclasses
import json
import shutil
import ssl
import subprocess
from datetime import date

import pytest

from fakes.model import ScriptedRuntime, act
from fakes.model import http as call
from fakes.site import VALUE, Store
from fakes.tls import TlsSite, certificate, der
from mi_bot import certs as certs_module
from mi_bot.config import ConfigError, parse
from mi_bot.mcp.protocol import Dispatcher, Session
from mi_bot.net import fingerprint
from mi_bot.paths import get_paths
from mi_bot.policy import EgressPolicy
from mi_bot.scrub import Scrubber
from mi_bot.service import Service
from mi_bot.tools import web
from mi_bot.uses import Uses

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl CLI")
PIN = "sha256:" + "ab" * 32


@pytest.fixture(scope="module")
def certs(tmp_path_factory):
    folder = tmp_path_factory.mktemp("certs")
    return {n: certificate(folder, n) for n in ("mine", "renewed")}


@pytest.fixture
def site(certs):
    server = TlsSite(certs["mine"])
    yield server
    server.close()


@pytest.fixture
def other(certs):
    server = TlsSite(certs["mine"])
    yield server
    server.close()


def service(site, pins, *, steps=(), private=("pve.lan", "other.lan"), trusted=None, tools=None,
            confirm=lambda *a: True, confirm_key=None, **secret):  # fmt: skip
    """mi with a key for that server. `trusted`: a certificate file the usual check accepts, as
    it would one from a public authority."""
    key = {"ref": "keychain://mi/tok", "allow_urls": [f"https://pve.lan:{site.port}/"], **secret}
    if confirm_key is not None:
        key["confirm"] = confirm_key
    cfg = parse({"tools": {"allow_private_hosts": list(private), "certs": pins, **(tools or {})},
                 "secrets": {"tok": key}})  # fmt: skip
    context = ssl.create_default_context(cafile=str(trusted) if trusted else None)
    address = site.sock.getsockname()[0]
    return Service(cfg, runtime=ScriptedRuntime([*steps, act("finish", summary="done")]),
                   stores={"keychain": Store()}, confirm=confirm, ssl_context=context,
                   resolver=lambda host, port: [address])  # fmt: skip


def tool(svc, called="call_api", **args):
    """As an agent does: tools/call, through the dispatcher."""
    reply = Dispatcher(svc).handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": called, "arguments": args}}, Session())  # fmt: skip
    assert VALUE not in json.dumps(reply)
    return reply["result"]["structuredContent"]


def get(svc, site, host="pve.lan", method="GET", **args):
    url = f"https://{host}:{site.port}/api2/json/version"
    return tool(svc, method=method, url=url, secret="tok", **args)


def pin(site, file, host="pve.lan"):
    return {f"{host}:{site.port}": fingerprint(der(file))}


def refused(result, code):
    return (result["status"], result["data"]["error"]) == ("needs_user", code)


# --------------------------------------------------------- T1, the certificate it accepts


def test_the_pinned_certificate_is_accepted_and_the_key_arrives(site, certs):
    result = get(service(site, pin(site, certs["mine"])), site)
    assert result["status"] == "ok" and result["data"]["body"] == {"path": "/api2/json/version"}
    assert f"Authorization: Bearer {VALUE}".encode() in site.received()


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_another_certificate_gets_no_byte_of_the_request(site, certs, method):
    site.use(certs["renewed"])
    result = get(service(site, pin(site, certs["mine"])), site, method=method)
    assert site.received() == b"" and site.connections == 1
    assert (result["status"], result["data"]) == ("needs_user", {"error": "cert_changed"})
    assert f"certs add https://pve.lan:{site.port}`" in result["summary"]
    (use,) = Uses(get_paths().state_dir, "you").read()
    assert use["outcome"] == "not_sent"


def test_a_pin_replaces_the_usual_check_and_doesnt_add_to_it(site, certs):
    """A certificate a public authority signed for this very name is refused too."""
    site.use(certs["renewed"])
    assert get(service(site, {}, trusted=certs["renewed"]), site)["status"] == "ok"
    before = site.received()
    result = get(service(site, pin(site, certs["mine"]), trusted=certs["renewed"]), site)
    assert refused(result, "cert_changed") and site.received() == before


def test_a_pinned_certificate_may_be_for_another_name(site, certs, tmp_path):
    router = certificate(tmp_path, "router", subject="/CN=router", san="DNS:router")
    site.use(router)
    assert get(service(site, pin(site, router)), site)["status"] == "ok"


@pytest.mark.parametrize("written, asked", [
    ("PVE.lan", "pve.lan"), ("pve.lan.", "pve.lan"), ("pve.lan", "pve.lan."),
    ("pve.lan", "PVE.LAN"), ("pve.lan", "ｐｖｅ.lan"),
])  # fmt: skip
def test_another_spelling_of_the_host_has_the_same_pin(site, certs, written, asked):
    svc = service(site, pin(site, certs["mine"], written), trusted=certs["renewed"])
    assert get(svc, site, asked)["status"] == "ok"
    before = site.received()
    site.use(certs["renewed"])  # the usual check would take this one
    assert refused(get(svc, site, asked), "cert_changed") and site.received() == before


@pytest.mark.parametrize("written, asked", [
    ("[::1]", "[0:0:0:0:0:0:0:1]"), ("[0::0001]", "[::1]"), ("[::1]", "[::1]"),
])  # fmt: skip
def test_an_ipv6_address_has_one_pin_however_it_is_written(certs, written, asked):
    try:
        site = TlsSite(certs["mine"], "::1")
    except OSError:
        pytest.skip("no IPv6 here")
    try:
        svc = service(site, pin(site, certs["mine"], written), private=["::1", "0:0:0:0:0:0:0:1"],
                      allow_urls=[f"https://{asked}:{site.port}/"])  # fmt: skip
        assert get(svc, site, asked)["status"] == "ok"
        before = site.received()
        site.use(certs["renewed"])
        result = get(svc, site, asked)
        assert refused(result, "cert_changed") and site.received() == before
        assert f"'https://[::1]:{site.port}'" in result["summary"]  # quoted: zsh expands [..]
    finally:
        site.close()


def test_a_url_with_no_port_has_the_pin_of_its_default_one():
    cfg = parse({"tools": {"certs": {"pve.lan:443": PIN}}})
    policy = EgressPolicy(cfg, Scrubber("off"), ())
    assert policy.pin("https://pve.lan/x") == policy.pin("https://pve.lan:443/") == PIN
    assert policy.pin("https://pve.lan:8006/") is None and policy.pin("https://a.lan/") is None


def test_plain_http_to_a_pinned_server_is_refused(site, certs):
    """It shows no certificate, so whoever answers there could be anyone."""
    url = f"http://pve.lan:{site.port}/"
    svc = service(site, pin(site, certs["mine"]), tools={"insecure_http_hosts": ["pve.lan"]},
                  allow_urls=[url])  # fmt: skip
    result = tool(svc, method="GET", url=url, secret="tok")
    assert result["data"]["error"] == "insecure_scheme" and "pinned" in result["summary"]
    assert site.connections == 0


def test_a_pin_is_for_one_port(site, other, certs):
    svc = service(site, pin(site, certs["mine"]), allow_urls=[f"https://pve.lan:{other.port}/"])
    assert refused(get(svc, other), "cert_untrusted") and other.received() == b""


def test_a_pin_doesnt_open_a_private_address(site, certs):  # T2
    result = get(service(site, pin(site, certs["mine"]), private=()), site)
    assert result["data"]["error"] == "private_address" and site.connections == 0


@pytest.mark.parametrize("key, value", [
    ("pve.lan", PIN), ("https://pve.lan:8006", PIN), ("pve.lan:8006/", PIN), ("pve.lan:0", PIN),
    ("pve.lan:99999", PIN), ("a@pve.lan:8006", PIN), ("pve.lan:8006?x", PIN), ("::1:8006", PIN),
    ("[::1:8006", PIN), ("", PIN), ("pve.lan :8006", PIN),
    ("pve.lan:8006", PIN[7:]), ("pve.lan:8006", PIN[:-1]), ("pve.lan:8006", PIN + "\n"),
    ("pve.lan:8006", ""), ("pve.lan:8006", True), ("pve.lan:8006", [PIN]),
])  # fmt: skip
def test_a_pin_mi_cant_read_is_a_config_error(key, value):
    with pytest.raises(ConfigError, match="tools.certs"):
        parse({"tools": {"certs": {key: value}}})


def test_a_server_is_pinned_once():
    with pytest.raises(ConfigError, match="twice"):
        parse({"tools": {"certs": {"pve.lan:8006": PIN, "PVE.lan.:8006": "sha256:" + "0" * 64}}})
    with pytest.raises(ConfigError, match="must be a table"):
        parse({"tools": {"certs": [PIN]}})
    assert parse({"tools": {"certs": {"PVE.lan:1": PIN.upper().replace("SHA", "sha")}}}).tools.certs == {
        "pve.lan:1": PIN}  # fmt: skip


def test_a_pin_taken_away_while_the_dialog_is_open_sends_nothing(site, certs):
    def confirm(*question):
        now = svc.config
        svc.config = dataclasses.replace(now, tools=dataclasses.replace(now.tools, certs={}))
        return True

    svc = service(site, pin(site, certs["mine"]), confirm=confirm)
    result = get(svc, site, method="POST", json={"a": 1})
    assert result["data"]["error"] == "changed_meanwhile" and site.connections == 0


# ---------------------------------------------------------------- T4, what a refusal says


def test_a_certificate_nobody_vouches_for_gets_nothing_from_any_tool(site):
    url = f"https://pve.lan:{site.port}/me"
    task = {"task": f"read {url}"}
    for result in (
        tool(service(site, {}), method="POST", url=url, secret="tok"),
        tool(service(site, {}), "check_secret", name="tok", url=url),
        tool(service(site, {}, steps=[call("GET", url, auth="tok")]), "run_task", **task),
    ):
        assert refused(result, "cert_untrusted"), result
        assert f"certs add https://pve.lan:{site.port}`" in result["summary"]
        assert "no part of a request was sent to that server" in result["summary"]
        assert "self" in result["summary"]  # why, in OpenSSL's words: self-signed certificate
    assert site.received() == b"" and site.connections == 3


def test_only_the_handshake_proves_that_nothing_was_sent(site, certs, monkeypatch):
    """A server may ask for a new handshake after it has read the request, and fail that one."""

    def later(*a, **k):
        raise ssl.SSLCertVerificationError(1, "certificate verify failed")

    monkeypatch.setattr(web.net, "exchange", later)
    result = get(service(site, pin(site, certs["mine"])), site, method="POST")
    assert result["data"]["error"] == "outcome_unknown" and "may have arrived" in result["summary"]


@pytest.mark.parametrize("status", [303, 307])
def test_a_task_says_what_was_answered_before_a_redirect_to_an_untrusted_server(
    site, other, certs, status
):
    """The POST was made: a caller told only that nothing was sent could make it again."""
    other.use(certs["renewed"])
    site.pages["/start"] = (status, {"Location": f"https://other.lan:{other.port}/next"}, {})
    pins = {**pin(site, certs["mine"]), **pin(other, certs["mine"], "other.lan")}
    step = call("POST", f"https://pve.lan:{site.port}/start")
    result = tool(service(site, pins, steps=[step]), "run_task", task="start it")
    assert refused(result, "cert_changed") and other.received() == b"" and other.connections == 1
    assert site.received().startswith(b"POST /start ")
    assert f"other.lan:{other.port} showed another certificate" in result["summary"]
    assert f"Before that, pve.lan answered the POST with {status}." in result["summary"]


@pytest.mark.parametrize("status", [303, 307])
def test_a_call_says_what_was_answered_before_the_certificate_changed(site, certs, status):
    site.pages["/start"] = (status, {"Location": "/next"}, {})
    site.before = lambda: site.use(certs["renewed"])  # the next connection meets someone else
    url = f"https://pve.lan:{site.port}/start"
    svc = service(site, pin(site, certs["mine"]), confirm_key=False)  # else a 307 isn't followed
    result = tool(svc, method="POST", url=url, secret="tok")
    assert refused(result, "cert_changed") and result["data"]["redirected_with"] == status
    assert f"the site answered the POST with {status}, which sends on" in result["summary"]
    assert site.received().count(b"HTTP/1.1") == 1 and site.connections == 2


def test_a_redirect_hop_uses_the_pin_of_the_server_it_goes_to(site, other, certs):
    other.use(certs["renewed"])
    site.pages["/start"] = (302, {"Location": f"https://other.lan:{other.port}/next"}, {})
    pins = {**pin(site, certs["mine"]), **pin(other, certs["renewed"], "other.lan")}
    step = call("GET", f"https://pve.lan:{site.port}/start")
    # with a key for the first server the redirect wouldn't be followed at all
    svc = service(site, pins, steps=[step], allow_urls=["https://elsewhere.lan/"])
    assert tool(svc, "run_task", task="look")["status"] == "ok"
    assert other.received().startswith(b"GET /next ")


def test_a_task_says_what_earlier_steps_did(site, other):
    """One change was made, and another may have been."""
    site.pages |= {"/a": (201, {}, {}), "/b": None}
    base = f"https://pve.lan:{site.port}"
    steps = [call("POST", f"{base}/a"), call("DELETE", f"{base}/b"),
             call("GET", f"https://other.lan:{other.port}/")]  # fmt: skip
    result = tool(service(site, {f"pve.lan:{site.port}": fingerprint(site.shows())}, steps=steps),
                  "run_task", task="do it")  # fmt: skip
    assert refused(result, "cert_untrusted") and other.received() == b""
    assert ("Before that, pve.lan answered the POST with 201; pve.lan gave no answer to the DELETE, "
            "which may have arrived.") in result["summary"]  # fmt: skip


def test_the_command_a_refusal_names_is_safe_to_paste(site):
    """The host is a page's or an agent's word, and DNS lets it be anything."""
    host = "$(id).lan"
    svc = service(site, {}, private=[host], allow_urls=[f"https://{host}:{site.port}/"])
    result = get(svc, site, host)
    assert f"certs add 'https://$(id).lan:{site.port}'`" in result["summary"]


# ------------------------------------------------------------------ reading a certificate


def test_what_a_certificate_says_of_itself(tmp_path):
    file = certificate(tmp_path, "full", subject="/O=Proxmox Virtual Environment/CN=pve.lan",
                       san="IP:192.168.1.5,IP:fd00::1,DNS:pve.lan,DNS:pve,email:a@b.c", days=9000)  # fmt: skip
    names, until = certs_module.described(der(file))
    assert names == ["Proxmox Virtual Environment", "pve.lan", "192.168.1.5", "fd00::1", "pve"]
    said = subprocess.run(["openssl", "x509", "-noout", "-enddate", "-in", str(file)],
                          capture_output=True, text=True, check=True).stdout  # fmt: skip
    seconds = ssl.cert_time_to_seconds(said.strip().split("=")[1])
    assert (
        until == date.fromtimestamp(seconds) or abs((until - date.fromtimestamp(seconds)).days) <= 1
    )
    assert until.year > 2049  # written the other way than a year before that


def test_a_certificate_it_cant_read_is_shown_by_its_fingerprint_alone(certs):
    whole = der(certs["mine"])
    broken = [whole[:n] for n in range(0, len(whole), 7)] + [
        b"",
        b"\x30\x80",
        b"\x30\xff",
        b"\x30" * 99,
    ]
    broken += [whole[:n] + bytes([whole[n] ^ 0x55]) + whole[n + 1 :] for n in range(len(whole))]
    for text in broken:
        names, until = certs_module.described(text)  # never an error, whatever it holds
        assert until is None or isinstance(until, date)
        assert certs_module.shown(text).startswith("  fingerprint  sha256:")
    assert certs_module.shown(whole[:200]).count("\n") == 1
