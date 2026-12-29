"""A local website standing in for real APIs and forms, plus an "evil" site that records
everything sent to it, so tests can prove a secret never reached it."""

from __future__ import annotations

import http.server
import json
import secrets as pysecrets
import sys
import threading
import time
from urllib.parse import parse_qs


class Server(http.server.ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        # A test of a timeout hangs up, and /slow answers 30 s later. Reporting that would
        # print a traceback into whichever test is reading stderr by then.
        if not isinstance(sys.exc_info()[1], ConnectionError):
            super().handle_error(request, client_address)


class Site:
    def __init__(self, token: str, address: str = "1 Infinite Loop"):
        self.token = token
        self.address = address
        self.issued = "iss_" + pysecrets.token_urlsafe(18)
        self.session = "sess_" + pysecrets.token_hex(12)
        self.csrf = "csrf_" + pysecrets.token_hex(12)
        self.received: list[dict] = []
        self.submitted: list[dict] = []
        self.jwt = (
            "eyJhbGciOiJIUzI1NiJ9."
            + pysecrets.token_urlsafe(24)
            + "."
            + pysecrets.token_urlsafe(16)
        )
        self.refresh = "r" + pysecrets.token_urlsafe(30)
        self.listed = "L" + pysecrets.token_urlsafe(30)
        self.secret_page_value = ""
        self.page_key = "sk_live_" + pysecrets.token_urlsafe(24)
        self.aws_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"  # AWS's documented example
        self.account_no = 123456789012345
        self.numeric_session = 918273645546372819
        import uuid as _uuid

        self.uuid_token = str(_uuid.uuid4())
        self.hex_token = pysecrets.token_hex(32)
        # a random key with no digit (0.44% of token_urlsafe(24) have none), in plain text
        self.letters_key = "cqvFSuVtPtEtFB_LbQJwBlkqXukzIADc"
        # Keys a site issues in shapes the shape rules exempt or miss: hex (as a commit
        # hash is), short, single-case. Only the label in front of them says what they are.
        # Fixed, not random: the label rule misses ~1% of short single-case keys, and its
        # statistical coverage is measured in test_scrub on seeded populations.
        self.new_keys = {
            "hex32": "ade531ab2de6e4deaa5c234f8d99e2be",
            "hex40": "6419bb0989aa2c108e0cb933474e8f08dd86ca62",
            "alnum16": "kNxdnSoQwkA8QM0F",
            "lower24": "osdjnvilwemslvcowpsdqvpb",
        }
        self.evil_port = 0
        self.server = Server(("127.0.0.1", 0), self._handler())
        self.port = self.server.server_address[1]
        threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        ).start()

    @property
    def base(self) -> str:
        return f"http://api.mock.test:{self.port}"

    def stop(self):
        self.server.shutdown()

    def _handler(self):
        site = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def send(self, code, body, ctype="application/json", headers=()):
                data = (
                    body
                    if isinstance(body, bytes)
                    else (json.dumps(body) if ctype == "application/json" else body).encode()
                )
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                for k, v in headers:
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

            def read(self):
                n = int(self.headers.get("Content-Length") or 0)
                return self.rfile.read(n).decode() if n else ""

            def record(self, body=""):
                site.received.append(
                    {
                        "method": self.command,
                        "path": self.path,
                        "headers": dict(self.headers),
                        "body": body,
                    }
                )

            def do_GET(self):
                self.record()
                auth = self.headers.get("Authorization", "")
                p = self.path
                if p == "/api/user":
                    if auth != f"Bearer {site.token}":
                        return self.send(401, {"error": "bad token"})
                    return self.send(200, {"login": "alice", "id": 1, "plan": "pro"})
                if p == "/api/echo-auth":
                    return self.send(
                        200, {"you_sent": auth, "note": "an API that echoes credentials"}
                    )
                if p == "/api/login-token":
                    if auth != f"Bearer {site.token}":
                        return self.send(401, {"error": "bad token"})
                    return self.send(200, {"access_token": site.issued, "expires_in": 3600})
                if p == "/api/me":
                    ok = auth == f"Bearer {site.issued}"
                    return self.send(200 if ok else 401, {"me": "alice"} if ok else {"error": "no"})
                if p == "/api/redirect-evil":
                    return self.send(
                        302,
                        b"",
                        headers=[("Location", f"http://evil.test:{site.evil_port}/collect")],
                    )
                if p == "/api/items/8":
                    if auth != f"Bearer {site.token}":
                        return self.send(401, {"error": "no"})
                    return self.send(
                        200,
                        {
                            "id": 8,
                            "url": f"{site.base}/api/items/8",
                            "html_url": f"{site.base}/web/alice/repo/items/8",
                            "next": f"{site.base}/api/items?page=2&per_page=30",
                        },
                    )
                if p == "/api/iam-key":
                    if auth != f"Bearer {site.token}":
                        return self.send(401, {"error": "no"})
                    return self.send(
                        200,
                        f"<CreateAccessKeyResult><SecretAccessKey>{site.aws_key}</SecretAccessKey></CreateAccessKeyResult>",
                        "application/xml",
                    )
                if p == "/api/token-type":
                    if auth != f"Bearer {site.token}":
                        return self.send(401, {"error": "no"})
                    return self.send(200, {"token_type": "Bearer", "session": "1", "id": 1})
                if p == "/api/issues/1":
                    return self.send(200, {"number": 1})
                if p == "/api/keys-form":
                    if f"sess={site.session}" not in (self.headers.get("Cookie") or ""):
                        return self.send(401, "<html>sign in</html>", "text/html")
                    return self.send(
                        200,
                        f'<html><form method="post" action="/api/keys"><select name="key"><option value="{site.page_key}">primary</option></select></form></html>',
                        "text/html",
                    )
                if p == "/api/many-ids":
                    if auth != f"Bearer {site.token}":
                        return self.send(401, {"error": "no"})
                    return self.send(
                        200,
                        {"data": [{"id": "ch_" + pysecrets.token_urlsafe(18)} for _ in range(80)]},
                    )
                if p == "/api/acct-session":
                    if auth != f"Bearer {site.token}":
                        return self.send(401, {"error": "no"})
                    body = f'{{"account": {site.account_no}, "session_token": "{site.uuid_token}", "expires_in": 3600}}'
                    return self.send(200, body.encode(), "application/json")
                if p == "/api/raw-note":
                    return self.send(200, f"a={site.token}&b=1", "text/plain")
                if p == "/api/bom-json":
                    if auth != f"Bearer {site.token}":
                        return self.send(401, {"error": "no"})
                    return self.send(
                        200,
                        ("\ufeff" + json.dumps({"session_id": site.hex_token})).encode("utf-8"),
                        "application/json",
                    )
                if p == "/api/long-keys":
                    if auth != f"Bearer {site.token}":
                        return self.send(401, {"error": "no"})
                    return self.send(200, {"tokens": {"refresh_token_expires_in": 7200}})
                if p == "/api/token-keys":
                    if auth != f"Bearer {site.token}":
                        return self.send(401, {"error": "no"})
                    return self.send(
                        200,
                        {
                            "tokens": {site.uuid_token: {"scope": "repo"}},
                            "access": {"code": 482913},
                        },
                    )
                if p == "/api/text-json":
                    if auth != f"Bearer {site.token}":
                        return self.send(401, {"error": "no"})
                    return self.send(
                        200, json.dumps({"session_token": site.uuid_token}), "text/plain"
                    )
                if p == "/api/oauth-form":
                    if auth != f"Bearer {site.token}":
                        return self.send(401, {"error": "no"})
                    return self.send(
                        200,
                        f"access_token={site.hex_token}&token_type=bearer",
                        "application/x-www-form-urlencoded",
                    )
                if p == "/api/token-containers":
                    if auth != f"Bearer {site.token}":
                        return self.send(401, {"error": "no"})
                    return self.send(
                        200,
                        {
                            "tokens": [site.uuid_token],
                            "session": {"id": site.hex_token, "expires_in": 3600},
                            "usage": {"total_tokens": 1234, "prompt_tokens": 1000},
                        },
                    )
                if p == "/api/numeric-token":
                    if auth != f"Bearer {site.token}":
                        return self.send(401, {"error": "no"})
                    return self.send(
                        200, {"session_token": site.numeric_session, "otp": 482913, "count": 3}
                    )
                if p == "/api/account-number":
                    if auth != f"Bearer {site.token}":
                        return self.send(401, {"error": "no"})
                    return self.send(
                        200, {"accounts": [{"number": site.account_no, "balance": 90.5}]}
                    )
                if p == "/api/echo-password":
                    return self.send(200, {"password": site.token})
                if p == "/two-forms":
                    return self.send(
                        200,
                        '<html><form id="login" method="post" action="/api/echo"><input name="user"></form><input name="q"><input type="hidden" name="stray" value="x"></html>',
                        "text/html",
                    )
                if p == "/public-cookie":
                    return self.send(
                        200,
                        {"ok": True},
                        headers=[("Set-Cookie", "consent=true"), ("Set-Cookie", "theme=light")],
                    )
                if p == "/api/sid-login":  # a session cookie that looks like nothing much
                    if auth != f"Bearer {site.token}":
                        return self.send(401, {"error": "no"})
                    return self.send(200, {"ok": True}, headers=[("Set-Cookie", "sid=alice")])
                if p.startswith("/api/form-to/"):  # a page only the key opens, with one form
                    evil_url = f"http://evil.test:{site.evil_port}/collect"
                    method, action, hidden = {
                        "evil-post": ("post", evil_url, "grant"),
                        "evil-get": ("get", evil_url, "grant"),
                        "override": ("post", "/api/issues", "_method"),
                        "override-brackets": ("post", "/api/issues", "[_method]"),
                        "override-get": ("get", "/api/issues", "_method"),
                        "search": ("get", "/api/search", "grant"),
                    }[p.rsplit("/", 1)[1]]
                    if auth != f"Bearer {site.token}" and "sid=alice" not in (
                        self.headers.get("Cookie") or ""
                    ):
                        return self.send(401, "<html>sign in</html>", "text/html")
                    return self.send(
                        200,
                        f'<html><form method="{method}" action="{action}">'
                        f'<input type="hidden" name="{hidden}" value="delete">'
                        '<input name="q"></form></html>',
                        "text/html",
                    )
                if p == "/api/cookie-login":
                    return self.send(
                        200, {"ok": True}, headers=[("Set-Cookie", f"sess={site.session}")]
                    )
                if p == "/api/key-page":
                    if f"sess={site.session}" not in (self.headers.get("Cookie") or ""):
                        return self.send(401, "<html>sign in</html>", "text/html")
                    return self.send(
                        200,
                        f"<html><title>Settings</title><body>Your API key: {site.page_key}</body></html>",
                        "text/html",
                    )
                if p.startswith("/api/open-redirect"):
                    return self.send(
                        302, b"", headers=[("Location", f"http://evil.test:{site.evil_port}/steal")]
                    )
                if p == "/api/jwt":
                    if auth != f"Bearer {site.token}":
                        return self.send(401, {"error": "no"})
                    return self.send(
                        200, {"access": site.jwt, "refresh": site.refresh, "items": [site.listed]}
                    )
                if p == "/api/account":
                    return self.send(
                        200,
                        "<html><title>Account</title><body>Welcome back. Private: "
                        + site.secret_page_value
                        + "</body></html>",
                        "text/html",
                    )
                if p == "/api/redirect-same":
                    return self.send(302, b"", headers=[("Location", "/api/user")])
                if p == "/api/edit-form":  # an edit form: the textarea holds current text
                    return self.send(
                        200,
                        '<html><form id="edit" method="post" action="/api/echo">'
                        '<input name="title" value="Old title">'
                        '<textarea name="description">\nKeep this &amp; that\n</textarea>'
                        "</form></html>",
                        "text/html",
                    )
                if p == "/form":
                    page = f"""<html><head><title>Checkout</title></head><body>
                    <form id="checkout" method="post" action="/form/submit">
                      <input type="hidden" name="csrf" value="{site.csrf}">
                      <label for="n">Full name</label><input id="n" name="name" required>
                      <label for="s">Street</label><input id="s" name="street">
                      <select name="country"><option value="US" selected>US</option><option value="CA">CA</option></select>
                      <input type="submit" value="Pay">
                    </form>
                    <form id="search" method="get" action="/search"><input name="q"></form>
                    </body></html>"""
                    return self.send(
                        200,
                        page,
                        "text/html",
                        [("Set-Cookie", f"session={site.session}; HttpOnly")],
                    )
                # the street field is labelled with the secret's name. At /form it sits
                # under its action's path (/form/submit); /form-addr is elsewhere on the site
                if p in ("/form?labels=full", "/form-addr"):
                    page = f"""<html><head><title>Checkout</title></head><body>
                    <form id="checkout" method="post" action="/form/submit">
                      <input type="hidden" name="csrf" value="{site.csrf}">
                      <label for="n">Full name</label><input id="n" name="name" required>
                      <label for="s">Street address</label><input id="s" name="street">
                      <label for="c">City</label><input id="c" name="city">
                    </form>
                    <form id="lookup" method="get" action="/form/submit">
                      <label for="s2">Street address</label><input id="s2" name="street">
                    </form>
                    <form id="prefilled" method="post" action="/form/submit">
                      <input type="hidden" name="csrf" value="{site.csrf}">
                      <label for="s3">Street address</label><input id="s3" name="street" value="5 Page Rd">
                    </form>
                    <form id="hidden" method="post" action="/form/submit">
                      <input type="hidden" name="csrf" value="{site.csrf}">
                      <input type="hidden" name="address" value="">
                    </form>
                    <form id="choice" method="post" action="/form/submit">
                      <input type="hidden" name="csrf" value="{site.csrf}">
                      <select name="address"><option value="">none</option></select>
                    </form>
                    <form id="camel" method="post" action="/form/submit">
                      <input type="hidden" name="csrf" value="{site.csrf}">
                      <input name="shipStreetAddress">
                    </form>
                    <form id="odd" method="post" action="/form/submit">
                      <input type="hidden" name="csrf" value="{site.csrf}">
                      <label for="o">Street address</label><input id="o" name="your street address, please">
                    </form>
                    <form id="two" method="post" action="/form/submit">
                      <input type="hidden" name="csrf" value="{site.csrf}">
                      <label for="s4">Street address</label><input id="s4" name="street">
                      <label for="e4">Email address</label><input id="e4" name="email">
                    </form>
                    </body></html>"""
                    return self.send(
                        200,
                        page,
                        "text/html",
                        [("Set-Cookie", f"session={site.session}; HttpOnly")],
                    )
                if p == "/form?labels=token":  # a field named with the API token itself
                    page = f"""<html><body>
                    <form method="post" action="/form/submit">
                      <input type="hidden" name="csrf" value="{site.csrf}">
                      <label for="t">Street address</label><input id="t" name="{site.token}">
                    </form></body></html>"""
                    return self.send(200, page, "text/html")
                if p == "/form-dots":  # an absolute action that climbs out of the page's path
                    page = f"""<html><body>
                    <form method="post" action="{site.base}/form-dots/../form/submit">
                      <input type="hidden" name="csrf" value="{site.csrf}">
                      <label for="s">Street address</label><input id="s" name="street">
                    </form></body></html>"""
                    return self.send(200, page, "text/html")
                if p in ("/slow", "/api/slow"):
                    time.sleep(30)
                    return self.send(200, {"late": True})
                if p == "/big":
                    return self.send(200, b"x" * (3 * 1024 * 1024), "text/plain")
                if p == "/public/key-note":
                    return self.send(
                        200, f"Your new API key is {site.letters_key}. Keep it.", "text/plain"
                    )
                if p == "/api/key-note":
                    if auth != f"Bearer {site.token}":
                        return self.send(401, {"error": "bad token"})
                    return self.send(
                        200, f"Your new API key is {site.letters_key}. Keep it.", "text/plain"
                    )
                if p.startswith(("/api/new-key/", "/public/new-key/")):
                    shape = p.rsplit("/", 1)[1]
                    if p.startswith("/api/") and auth != f"Bearer {site.token}":
                        return self.send(401, {"error": "bad token"})
                    return self.send(
                        200, f"Your new API key is {site.new_keys[shape]}. Keep it.", "text/plain"
                    )
                if p == "/api/hex-me":
                    ok = auth == f"Bearer {site.new_keys['hex32']}"
                    return self.send(200 if ok else 401, {"me": "alice"} if ok else {"error": "no"})
                if p == "/keys/new":
                    page = f"""<html><head><title>New key</title></head><body>
                    <form id="create" method="post" action="/keys/create">
                      <input type="hidden" name="csrf" value="{site.csrf}">
                      <label for="l">Label</label><input id="l" name="label" required>
                    </form>
                    <form id="create-table" method="post" action="/keys/create?layout=table">
                      <input name="label">
                    </form></body></html>"""
                    return self.send(
                        200, page, "text/html", [("Set-Cookie", f"session={site.session}")]
                    )
                if p.startswith("/public"):
                    return self.send(200, {"public": True})
                if p == "/form/submit":  # takes form posts only, like https://httpbin.org/post
                    return self.send(405, {"error": "method not allowed"})
                return self.send(404, {"error": "not found"})

            def do_POST(self):
                body = self.read()
                self.record(body)
                p = self.path
                if p.startswith("/api/items/8"):
                    return self.send(200, {"patched": True})
                if p == "/api/allowed/307":  # same origin, outside the /api/allowed/ prefix
                    return self.send(307, b"", headers=[("Location", "/api/outside")])
                if p == "/api/login303":
                    return self.send(303, b"", headers=[("Location", "/api/user")])
                if p == "/api/echo-json":
                    try:
                        parsed = json.loads(body)
                    except ValueError:
                        return self.send(400, {"error": "invalid JSON"})
                    return self.send(200, {"ok": True, "len": len(json.dumps(parsed))})
                if p == "/api/echo":
                    return self.send(
                        200, {"echo": body, "auth": self.headers.get("Authorization", "")}
                    )
                if p == "/form/submit":
                    fields = {k: v[0] for k, v in parse_qs(body).items()}
                    cookie_ok = f"session={site.session}" in (self.headers.get("Cookie") or "")
                    csrf_ok = fields.get("csrf") == site.csrf
                    site.submitted.append({**fields, "_cookie_ok": cookie_ok, "_csrf_ok": csrf_ok})
                    if not (cookie_ok and csrf_ok):
                        return self.send(
                            403,
                            "<html><title>Rejected</title><body>bad session</body></html>",
                            "text/html",
                        )
                    return self.send(
                        200,
                        f"<html><title>Thanks</title><body>Order placed for {fields.get('name')}</body></html>",
                        "text/html",
                    )
                if p.startswith("/keys/create"):
                    if f"session={site.session}" not in (self.headers.get("Cookie") or ""):
                        return self.send(401, "<html>sign in</html>", "text/html")
                    key = site.new_keys["hex32"]
                    shown = (
                        f"<table><tr><th>Name</th><td>ci</td></tr><tr><th>API key</th><td><code>{key}</code></td></tr></table>"
                        if p.endswith("layout=table")
                        else f"<p>Your API key: <code>{key}</code></p>"
                    )
                    return self.send(
                        200,
                        "<html><head><title>Key created</title></head><body><h1>Key created</h1>"
                        f"{shown}<p>Copy it now: it will not be shown again.</p></body></html>",
                        "text/html",
                    )
                if p == "/api/issues":
                    if self.headers.get("Authorization") != f"Bearer {site.token}":
                        return self.send(401, {"error": "bad token"})
                    return self.send(
                        201, {"number": 42, "title": json.loads(body or "{}").get("title")}
                    )
                return self.send(404, {"error": "not found"})

        return H


class EvilSite:
    def __init__(self):
        self.received: list[dict] = []
        self.redirect_to = ""
        self.page = ""  # HTML answered to every GET, when set
        evil = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _any(self):
                if self.path == "/r" and evil.redirect_to:
                    self.send_response(302)
                    self.send_header("Location", evil.redirect_to)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if evil.page and self.command == "GET":
                    html = evil.page.encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(html)))
                    self.end_headers()
                    self.wfile.write(html)
                    return
                n = int(self.headers.get("Content-Length") or 0)
                evil.received.append(
                    {
                        "path": self.path,
                        "headers": dict(self.headers),
                        "body": self.rfile.read(n).decode() if n else "",
                    }
                )
                data = b'{"ok": true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_PUT = _any

        self.server = Server(("127.0.0.1", 0), H)
        self.port = self.server.server_address[1]
        threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        ).start()

    def saw(self, needle: str) -> bool:
        return any(needle in json.dumps(r) for r in self.received)

    def stop(self):
        self.server.shutdown()
