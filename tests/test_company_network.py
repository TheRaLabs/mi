"""Networks that are in mi's way: no DNS server answers, only a proxy gets out, or every site shows a
certificate of the company's."""

import dataclasses
import shutil
import socket
import subprocess
import threading
import time
import urllib.request

import pytest
import test_certs
import test_query_db
from test_call_api import call, key

from fakes.site import Site, service
from fakes.tls import TlsSite
from mi_bot import certs, cli, net, policy
from mi_bot.config import parse
from mi_bot.mcp.protocol import Dispatcher, Session
from mi_bot.policy import look_up
from mi_bot.service import Service

PROXY = "http://ann:made-up-pass-7Q@proxy.example:3128"


@pytest.fixture(autouse=True)
def nothing_of_this_computers(monkeypatch):
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "SSL_CERT_FILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(urllib.request, "getproxies", dict)


@pytest.fixture
def web():
    site = Site()
    yield site
    site.close()


@pytest.fixture
def silence():
    """A lookup that gets no answer, as with no network: until the test ends."""
    over = threading.Event()

    def resolver(host, port):
        resolver.asked.set()
        over.wait(60)
        raise socket.gaierror(8, "nodename nor servname provided, or not known")

    resolver.asked = threading.Event()
    yield resolver
    over.set()


def limited(svc, resolver, seconds):
    svc.config = dataclasses.replace(
        svc.config, limits=dataclasses.replace(svc.config.limits, http_seconds=seconds)
    )
    svc.runner_kw["resolver"] = resolver
    return svc


# --------------------------------------------------------------- a DNS server that is dead


def test_a_lookup_ends_with_the_limit_for_a_request(web, silence):
    """It took twice as long as the limit, and on some systems half a minute."""
    began = time.monotonic()
    result = call(limited(service(tok=key(web)), silence, 1), url=f"{web.base}/x")
    assert time.monotonic() - began < 10
    assert result["data"]["error"] == "dns_failed"
    assert "no DNS server answered within 1 s" in result["summary"]


def test_a_cancel_ends_a_lookup(web, silence):
    svc, session, results = limited(service(tok=key(web)), silence, 50), Session(), []
    thread = threading.Thread(
        target=lambda: results.append(call(svc, url=f"{web.base}/x", session=session, req_id=7))
    )
    thread.start()
    assert silence.asked.wait(20)
    Dispatcher(svc).handle(
        {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 7}}, session
    )
    thread.join(20)
    assert not thread.is_alive() and results[0]["data"]["error"] == "cancelled"
    assert "nothing was sent" in results[0]["summary"]


@pytest.mark.parametrize("how", ["the limit", "a cancel"])
def test_a_databases_host_is_looked_up_no_longer_either(silence, how):
    config = parse({"databases": {"app": {"ref": "keychain://mi/app"}},
                    "limits": {"http_seconds": 1 if how == "the limit" else 50}})  # fmt: skip
    url = "postgres://mi_shop:made-up-pass-7Q@db.example:5432/app"
    svc = Service(config, stores={"keychain": test_query_db.Keeps(url)}, resolver=silence)
    session, results = Session(), []
    thread = threading.Thread(
        target=lambda: results.append(test_query_db.ask(svc, session=session, req_id=7))
    )
    thread.start()
    assert silence.asked.wait(20)
    if how == "a cancel":
        session.cancels[7].set()
    thread.join(20)
    assert not thread.is_alive()
    assert test_query_db.code(results[0]) == ("dns_failed" if how == "the limit" else "cancelled")


def test_what_the_lookup_says_goes_through_as_it_is():
    def raises(exc):
        raise exc

    assert look_up(lambda host, port: [host, port], "a", 1, 5) == ["a", 1]
    with pytest.raises(socket.gaierror):
        look_up(lambda *_: raises(socket.gaierror(8, "no")), "a", 1, 5)
    with pytest.raises(KeyboardInterrupt):
        look_up(lambda *_: raises(KeyboardInterrupt()), "a", 1, 5)


def test_where_no_limit_is_given_it_has_one_all_the_same(monkeypatch, silence):
    """A mailbox's host, say."""
    monkeypatch.setattr(policy, "LOOKUP", 0.3)
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, port, **_: silence(host, port))
    with pytest.raises(TimeoutError):
        policy.system_resolver("a.example", 443)


def test_the_host_of_a_certificate_is_looked_up_no_longer_either(monkeypatch, silence):
    monkeypatch.setattr(certs, "system_resolver", silence)
    with pytest.raises(TimeoutError):
        certs.ask(parse({"limits": {"http_seconds": 1}}), "https://pve.lan:8006")


# ------------------------------------------------------------------- only a proxy gets out


def unknown(host, port):
    raise socket.gaierror(8, "nodename nor servname provided, or not known")


@pytest.mark.parametrize("where", ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "the settings"])
def test_an_error_says_that_mi_uses_no_proxy(web, monkeypatch, where):
    said = f"{where} is set"
    if where == "the settings":  # macOS and Windows have one
        monkeypatch.setattr(urllib.request, "getproxies", lambda: {"https": PROXY})
        said = "this computer's settings name a proxy"
    else:
        monkeypatch.setenv(where, PROXY)
    unresolved = limited(service(tok=key(web)), unknown, 5)
    refused = service(tok={"allow_urls": ["http://api.mock.test:9/"]})
    for svc, url in ((unresolved, f"{web.base}/x"), (refused, "http://api.mock.test:9/")):
        result = call(svc, url=url)
        # Windows has one variable for both spellings
        assert f"{said}, but mi uses no proxy".lower() in result["summary"].lower()
        assert result["status"] == "error"
        assert "made-up-pass" not in str(result) and "proxy.example" not in str(result)


def test_a_connection_that_gets_no_answer_says_so_too(web, monkeypatch):
    """A firewall that drops what doesn't come from the proxy."""

    def dropped(*args, **kw):
        raise TimeoutError

    monkeypatch.setattr(net, "exchange", dropped)
    svc = service(tok=key(web))
    assert "proxy" not in call(svc, url=f"{web.base}/x")["summary"]
    monkeypatch.setenv("HTTPS_PROXY", PROXY)
    assert "HTTPS_PROXY is set, but mi uses no proxy" in call(svc, url=f"{web.base}/x")["summary"]


def test_a_longer_limit_than_the_usual_one_counts(monkeypatch):
    monkeypatch.setattr(policy, "LOOKUP", 0.1)
    monkeypatch.setattr(policy, "_ask_the_system", lambda *_: time.sleep(0.5) or ["127.0.0.1"])
    assert look_up(policy.system_resolver, "a.example", 443, 20) == ["127.0.0.1"]


def test_and_nothing_of_a_proxy_where_there_is_none_or_the_site_was_reached(web, monkeypatch):
    unresolved = limited(service(tok=key(web)), unknown, 5)
    assert call(unresolved, url=f"{web.base}/x")["summary"] == "the host could not be resolved"
    monkeypatch.setenv("HTTPS_PROXY", PROXY)
    web.pages["/x"] = (500, {}, {})
    assert "proxy" not in call(service(tok=key(web)), url=f"{web.base}/x")["summary"]


def test_the_doctor_says_so_too(monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("HTTPS_PROXY", PROXY)
    mine = tmp_path / "company.pem"
    monkeypatch.setenv("SSL_CERT_FILE", str(mine))
    assert cli.main(["doctor"]) == 1
    out = capsys.readouterr().out
    assert "proxy        HTTPS_PROXY is set, but mi uses none" in out and "made-up-pass" not in out
    assert f"{mine} (SSL_CERT_FILE). That file isn't there" in out
    mine.touch()
    cli.main(["doctor"])
    assert f"{mine} (SSL_CERT_FILE)\n" in capsys.readouterr().out
    monkeypatch.delenv("HTTPS_PROXY")
    monkeypatch.delenv("SSL_CERT_FILE")
    cli.main(["doctor"])
    out = capsys.readouterr().out
    assert "\nproxy " not in out and "\ntrusted " not in out


# ---------------------------------------------------------------- a network that inspects TLS


@pytest.fixture
def inspected(tmp_path):
    """A site as such a network shows it: its certificate is signed by the company's own."""
    if shutil.which("openssl") is None:
        pytest.skip("needs openssl CLI")

    def openssl(*args):
        subprocess.run(["openssl", *args], check=True, capture_output=True, cwd=tmp_path)

    company = tmp_path / "company.pem"
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-keyout", "company.key", "-out",
            company.name, "-subj", "/CN=Example Corp CA", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign", "-addext", "subjectKeyIdentifier=hash")  # fmt: skip
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "site.key", "-out", "site.csr",
            "-subj", "/CN=pve.lan")  # fmt: skip
    (tmp_path / "san").write_text("subjectAltName=DNS:pve.lan\nauthorityKeyIdentifier=keyid\n")
    openssl("x509", "-req", "-in", "site.csr", "-CA", company.name, "-CAkey", "company.key", "-CAcreateserial",
            "-days", "30", "-extfile", "san", "-out", "site.pem")  # fmt: skip
    both = tmp_path / "both.pem"
    both.write_text((tmp_path / "site.pem").read_text() + (tmp_path / "site.key").read_text())
    site = TlsSite(both)
    yield site, company
    site.close()


def test_it_works_with_the_companys_certificate_and_the_error_says_how(inspected, monkeypatch):
    site, company = inspected
    svc = test_certs.service(site, {})
    svc.runner_kw["ssl_context"] = None  # mi's own, as in a mi that an agent starts
    monkeypatch.setattr(net, "_default_ctx", None)
    result = test_certs.get(svc, site)
    assert result["data"]["error"] == "cert_untrusted" and site.received() == b""
    assert "SSL_CERT_FILE set to a file that has the company's own certificate" in result["summary"]
    monkeypatch.setenv("SSL_CERT_FILE", str(company))
    monkeypatch.setattr(net, "_default_ctx", None)
    result = test_certs.get(svc, site)
    assert result["status"] == "ok", result


def test_with_such_a_file_set_it_isnt_named_as_the_way_out(monkeypatch, tmp_path):
    (tmp_path / "company.pem").touch()
    for file, said in (("company.pem", "it isn't among those"), ("gone.pem", "that file isn't there")):  # fmt: skip
        monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / file))
        told = str(certs.not_taken(net.CertUntrusted("self-signed certificate"), "https://a.example/"))  # fmt: skip
        assert said in told and "inspects TLS" not in told
