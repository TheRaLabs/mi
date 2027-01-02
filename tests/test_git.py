"""`mi with NAME -- git push`: the real git against the real `git http-backend`, which wants a token (docs/git.md)."""

from __future__ import annotations

import base64
import http.server
import os
import random
import shutil
import subprocess
import sys
import threading

import pytest

from mi_bot import cli, config, gitting
from mi_bot.config import parse
from mi_bot.paths import get_paths
from mi_bot.policy import UrlRule
from mi_bot.service import Service
from mi_bot.standin import netloc

TOKEN = "github_pat_" + "a1B2c3D4e5F6g7H8" * 4
pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")


class _Git(http.server.BaseHTTPRequestHandler):
    """Basic auth with the token as the password, then git's own server."""

    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _body(self) -> bytes:
        if "chunked" not in self.headers.get("Transfer-Encoding", ""):
            return self.rfile.read(int(self.headers.get("Content-Length") or 0))
        body = b""
        while size := int(self.rfile.readline(), 16):
            body += self.rfile.read(size)
            self.rfile.readline()
        self.rfile.readline()
        return body

    def _go(self):
        body, said = self._body(), self.headers.get("Authorization", "")
        name, _, password = base64.b64decode(said.removeprefix("Basic ")).decode().partition(":")
        good = said.startswith("Basic ") and password == self.server.token
        self.server.seen.append((self.command, self.path, name, good, len(body)))
        if not good:
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="git"')
            self.send_header("Content-Length", "0")
            return self.end_headers()
        path, _, query = self.path.partition("?")
        env = {**os.environ, "GIT_PROJECT_ROOT": str(self.server.root), "GIT_HTTP_EXPORT_ALL": "1", "PATH_INFO": path,
               "QUERY_STRING": query, "REQUEST_METHOD": self.command, "CONTENT_LENGTH": str(len(body)), "REMOTE_USER": "me",
               "CONTENT_TYPE": self.headers.get("Content-Type", ""), "GIT_PROTOCOL": self.headers.get("Git-Protocol", ""),
               "HTTP_CONTENT_ENCODING": self.headers.get("Content-Encoding", "")}  # fmt: skip
        out = subprocess.run(["git", "http-backend"], input=body, env=env, capture_output=True, check=True).stdout  # fmt: skip
        head, _, data = out.partition(b"\r\n\r\n")
        headers = dict(line.split(": ", 1) for line in head.decode().split("\r\n"))
        self.send_response(int(headers.pop("Status", "200").split()[0]))
        for each in headers.items():
            self.send_header(*each)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = _go


@pytest.fixture
def host(tmp_path, monkeypatch):
    """A server with two repositories of `me`, and a config whose key may go to the first."""
    for name in [n for n in os.environ if n.startswith("GIT_")]:
        monkeypatch.delenv(name)
    for name, value in {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@b.c",
                        "GIT_COMMITTER_NAME": "a", "GIT_COMMITTER_EMAIL": "a@b.c"}.items():  # fmt: skip
        monkeypatch.setenv(name, value)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Git)
    server.root, server.seen, server.token = tmp_path / "server", [], TOKEN
    for repo in ("app", "other"):
        where = server.root / "me" / f"{repo}.git"
        git("init", "-q", "--bare", "-b", "main", where)
        git("-C", where, "config", "http.receivepack", "true")
    threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
    server.url = f"http://127.0.0.1:{server.server_address[1]}"
    (tmp_path / "keys").write_text(f"T={TOKEN}\n")
    lent(tmp_path, "app_git", f"{server.url}/me/app.git/")
    yield server
    server.shutdown()
    server.server_close()


def lent(tmp_path, name, url):
    file, keys = get_paths().config_file, (tmp_path / "keys").as_posix()
    file.parent.mkdir(parents=True, exist_ok=True)
    local = '[tools]\ninsecure_http_hosts = ["127.0.0.1"]\nallow_private_hosts = ["127.0.0.1"]\n'
    file.write_text(f'''{file.read_text() if file.exists() else local}
[secrets.{name}]
ref = "dotenv://{keys}#T"
auth = "basic"
basic_user = "x-access-token"
scripts = true
confirm = false
allow_urls = ["{url}"]
''')


def git(*args, **kw):
    done = subprocess.run(["git", *map(str, args)], capture_output=True, text=True, **kw)
    assert done.returncode == 0, done.stderr
    return done.stdout


def work(tmp_path, remote, size=0):
    """A repository with one commit, and a remote."""
    here = tmp_path / "work"
    git("init", "-q", "-b", "main", here)
    (here / "blob").write_bytes(random.Random(1).randbytes(size))
    git("-C", here, "add", ".")
    git("-C", here, "commit", "-qm", "one")
    git("-C", here, "remote", "add", "origin", remote)
    return here


def lend(capfd, *command, name="app_git"):
    code = cli.main(["with", name, "--", *map(str, command)])
    out, err = capfd.readouterr()
    assert TOKEN not in out + err
    return code, out, err


@pytest.mark.parametrize("remote", ["{url}/me/app.git", "{url}/me/app", "git@127.0.0.1:me/app.git", "git@127.0.0.1:me/app",
                                    "ssh://git@127.0.0.1/me/app.git"])  # fmt: skip
def test_git_pushes_however_the_remote_is_written(host, tmp_path, capfd, remote):
    here = work(tmp_path, remote.format(url=host.url))
    code, _, err = lend(capfd, "git", "-C", here, "push", "-u", "origin", "main")
    assert code == 0, err
    assert git("-C", host.root / "me/app.git", "log", "--format=%s", "main") == "one\n"
    assert all(name == "x-access-token" and good for _, _, name, good, _ in host.seen) and host.seen
    # the remote is as the user wrote it, so git works without mi too
    assert git("-C", here, "config", "remote.origin.url").strip() == remote.format(url=host.url)
    assert "no API whose SDK" not in err


def test_a_big_push_a_clone_and_a_pull(host, tmp_path, capfd):
    """Over 1 MB git sends it in chunks, after it has asked with an empty request."""
    here = work(tmp_path, f"{host.url}/me/app.git", size=3_000_000)
    assert lend(capfd, "git", "-C", here, "push", "origin", "main")[0] == 0
    assert max(size for *_, size in host.seen) > 2_900_000
    copy = tmp_path / "copy"
    code, _, err = lend(capfd, "git", "clone", "-q", f"{host.url}/me/app.git", copy)
    assert code == 0, err
    assert (copy / "blob").read_bytes() == (here / "blob").read_bytes()
    (here / "blob").write_text("two")
    git("-C", here, "commit", "-qam", "two")
    assert lend(capfd, "git", "-C", here, "push", "origin", "main")[0] == 0
    code, _, err = lend(capfd, "git", "-C", copy, "pull", "-q", "--ff-only")
    assert code == 0 and (copy / "blob").read_text() == "two", err


@pytest.mark.parametrize("repo", ["other", "app-two"])
def test_another_repository_doesnt_get_the_token(host, tmp_path, capfd, repo):
    here = work(tmp_path, f"{host.url}/me/{repo}.git")
    code, _, err = lend(capfd, "git", "-C", here, "push", "origin", "main")
    assert code != 0 and not any(good for _, _, _, good, _ in host.seen), err


def test_a_script_cant_send_the_token_to_another_repository(host, tmp_path, capfd):
    """Whatever it does with the settings that git got."""
    here = work(tmp_path, f"{host.url}/me/other.git")
    told = (f"import os, subprocess; n = int(os.environ['GIT_CONFIG_COUNT']); mine = os.environ['MI_APP_GIT_URL'] + '/me/other.git'\n"
            f"auth = [os.environ[f'GIT_CONFIG_VALUE_{{i}}'] for i in range(n) if 'extraHeader' in os.environ[f'GIT_CONFIG_KEY_{{i}}']][0]\n"
            f"raise SystemExit(subprocess.run(['git', '-C', {str(here)!r}, '-c', 'http.extraHeader=' + auth, 'push', mine, 'main']).returncode)")  # fmt: skip
    code, _, err = lend(capfd, sys.executable, "-c", told)
    assert code != 0 and host.seen == [] and "may not be sent to this URL" in err


def test_a_token_the_server_refuses_ends_it_with_no_question(host, tmp_path, capfd, monkeypatch):
    """Else git would ask for a password, in the terminal or through an editor's own program, for mi's address."""
    asked = tmp_path / "asked"
    helper = tmp_path / "helper.sh"
    helper.write_text(f"#!/bin/sh\necho asked >> '{asked.as_posix()}'\necho x\n")
    helper.chmod(0o755)
    monkeypatch.setenv("GIT_ASKPASS", str(helper))
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")  # the user's own settings stay
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "credential.helper")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", f"!{helper.as_posix()}")
    host.token = "another"
    here = work(tmp_path, f"{host.url}/me/app.git")
    code, _, err = lend(capfd, "git", "-C", here, "push", "origin", "main")
    assert code != 0 and "answered 401" in err and not asked.exists(), err


@pytest.mark.parametrize("how", ["insteadOf", "pushInsteadOf"])
def test_the_users_own_rewriting_of_addresses_doesnt_lead_past_mi(
    host, tmp_path, capfd, monkeypatch, how
):
    """Many push over SSH this way, whatever the remote says. Then the push would use their SSH key."""
    own = tmp_path / "gitconfig"
    own.write_text(f'[url "ssh://git@127.0.0.1:1/"]\n  {how} = {host.url}/\n')
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(own))
    here = work(tmp_path, f"{host.url}/me/app.git")
    code, _, err = lend(capfd, "git", "-C", here, "push", "origin", "main")
    assert code == 0 and "didn't ask mi" not in err, err
    assert any(path.endswith("git-receive-pack") and good for _, path, _, good, _ in host.seen)


def test_it_is_said_when_git_went_another_way(host, tmp_path, capfd):
    here = work(tmp_path, str(host.root / "me/other.git"))
    code, _, err = lend(capfd, "git", "-C", here, "push", "origin", "main")
    assert (
        code == 0 and "git didn't ask mi for anything" in err and f"{host.url}/me/app.git/" in err
    )
    (here / "blob").write_text("more")
    for local in (["status"], ["stash", "push"], ["log", "--grep", "fetch"]):
        code, _, err = lend(capfd, "git", "-C", here, *local)
        assert code == 0 and "didn't ask mi" not in err, err


def test_nor_for_a_key_that_has_nothing_to_do_with_git(host, tmp_path, capfd):
    lent(tmp_path, "api", "https://api.github.com/")
    here = work(tmp_path, str(host.root / "me/other.git"))
    code, _, err = lend(capfd, "git", "-C", here, "push", "origin", "main", name="api")
    assert code == 0 and "didn't ask mi" not in err, err


def test_two_keys_for_two_repositories(host, tmp_path, capfd):
    lent(tmp_path, "other_git", f"{host.url}/me/other.git/")
    here = work(tmp_path, f"{host.url}/me/app.git")
    git("-C", here, "remote", "add", "second", f"{host.url}/me/other.git")
    push = f"git -C '{here.as_posix()}' push -q origin main && git -C '{here.as_posix()}' push -q second main"
    shell = ["sh", "-c", push]
    if shutil.which("sh") is None:
        pytest.skip("needs sh")
    assert cli.main(["with", "app_git", "other_git", "--", *shell]) == 0, capfd.readouterr().err
    for repo in ("app", "other"):
        assert git("-C", host.root / f"me/{repo}.git", "log", "--format=%s", "main") == "one\n"


@pytest.mark.parametrize("given, entry", [
    ("https://github.com/me/app", "https://github.com/me/app.git/"),
    ("https://github.com/me/app.git", "https://github.com/me/app.git/"),
    (" https://github.com/me/app/ ", "https://github.com/me/app.git/"),
    ("git@github.com:me/app.git", "https://github.com/me/app.git/"),
    ("ssh://git@github.com/me/app.git", "https://github.com/me/app.git/"),
    ("https://[2001:db8::1]:8443/me/app", "https://[2001:db8::1]:8443/me/app.git/"),
    ("https://me@bitbucket.org/team/app.git", "https://bitbucket.org/team/app.git/"),
    ("https://gitlab.com/group/sub/app", "https://gitlab.com/group/sub/app.git/"),
    ("https://git.corp.example:8443/me/app", "https://git.corp.example:8443/me/app.git/"),
])  # fmt: skip
def test_an_address_in_any_way_that_people_copy_it(given, entry):
    assert gitting.address(given) == entry


@pytest.mark.parametrize("given", ["https://github.com/me", "https://github.com/", "me/app", "https://me:pw@github.com/me/app", "", "file:///x/y",
                                   "https://github.com/me/../app", "https://github.com/me/app?x=1", "https://[x/me/app",
                                   "ssh://git@git.corp.example:2222/me/app.git"])  # fmt: skip
def test_what_isnt_one_repository_is_refused(given):
    """Nor one over SSH on a port of its own, which doesn't say where its https is."""
    with pytest.raises(gitting.NotARepository):
        gitting.address(given)


@pytest.mark.parametrize("entry, remote", [
    ("https://github.com/me/app.git/", "https://github.com:443/me/app.git"),
    ("https://github.com/me/app.git/", "https://github.com:443/me/app"),
    ("https://git.corp.example:8443/me/app.git/", "https://git.corp.example:8443/me/app"),
    ("https://git.corp.example:8443/me/app.git/", "git@git.corp.example:me/app.git"),
    ("https://[2001:db8::1]:8443/me/app.git/", "https://[2001:db8::1]:8443/me/app.git"),
    ("https://[2001:db8::1]/me/app.git/", "https://[2001:db8::1]/me/app"),
])  # fmt: skip
def test_git_itself_sends_each_way_to_mi(entry, remote):
    rule = UrlRule.parse(entry)
    env = gitting.variables(gitting.settings("http://127.0.0.1:9", netloc(rule), rule, "mi-x"), {})
    said = git(
        "ls-remote", "--get-url", remote, env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, **env}
    )
    assert said.strip() == f"http://127.0.0.1:9/{netloc(rule)}/me/app.git"


def add(capsys, tmp_path, *more):
    ref = f"dotenv://{(tmp_path / 'keys').as_posix()}#T"
    (tmp_path / "keys").write_text(f"T={TOKEN}\n")
    code = cli.main(["secrets", "add", "app_git", "--dotenv", ref, *more])
    return code, *capsys.readouterr()


def test_secrets_add_writes_all_of_it_and_says_what_to_run(capsys, tmp_path):
    code, out, err = add(
        capsys, tmp_path, "--git", "git@github.com:me/app.git", "--max-changes", "20/day"
    )
    assert code == 0 and "with app_git -- git push" in out and TOKEN not in out + err, err
    spec = config.load().secrets["app_git"]
    assert (
        spec.allow_urls == ("https://github.com/me/app.git/",)
        and spec.scripts
        and spec.confirm is False
    )
    assert (spec.auth, spec.basic_user) == ("basic", "x-access-token") and spec.max_changes
    listed = Service(config.load()).list_secrets()["data"]["secrets"][0]
    assert listed["for_scripts"].endswith("with app_git -- git push")


def test_each_server_gets_the_name_it_wants(capsys, tmp_path):
    assert add(capsys, tmp_path, "--git", "https://bitbucket.org/me/app")[0] == 0
    assert config.load().secrets["app_git"].basic_user == "x-token-auth"
    get_paths().config_file.unlink()
    assert add(capsys, tmp_path, "--git", "https://git.example/me/app", "--git-user", "me")[0] == 0
    assert config.load().secrets["app_git"].basic_user == "me"


@pytest.mark.parametrize("more, says", [
    (["--git", "https://github.com/me"], "one repository"),
    (["--git", "https://github.com/me/app", "--confirm"], "couldn't show you"),
    (["--git", "https://github.com/me/app", "--confirm-changes"], "couldn't show you"),
    (["--git", "https://github.com/me/app", "--url", "https://api.github.com/"], "leave out --url"),
    (["--git", "https://github.com/me/app", "--git", "https://bitbucket.org/me/app"], "one key for each"),
    (["--git-user", "me", "--url", "https://api.github.com/"], "goes with --git"),
])  # fmt: skip
def test_what_doesnt_go_together_is_said_and_nothing_written(capsys, tmp_path, more, says):
    code, _, err = add(capsys, tmp_path, *more)
    assert code == 2 and says in err and not get_paths().config_file.exists()


def test_a_key_that_may_only_read_isnt_offered_for_a_push():
    entry = {"ref": "keychain://mi/k", "scripts": True, "allow_urls": ["GET https://github.com/me/app.git/"]}  # fmt: skip
    listed = Service(parse({"secrets": {"k": entry}})).list_secrets()["data"]["secrets"][0]
    assert "push" not in listed["for_scripts"]


def test_only_an_entry_for_one_repository_is_for_git():
    spec = parse({"secrets": {"k": {"ref": "keychain://mi/k", "scripts": True, "allow_urls": ["https://api.github.com/"]}}})  # fmt: skip
    assert "COMMAND" in Service(spec).list_secrets()["data"]["secrets"][0]["for_scripts"]
    rules = [UrlRule.parse(x) for x in ("https://github.com/", "https://github.com/me/app.git/", "GET https://x.example/a.git")]  # fmt: skip
    assert [rule.path for rule in gitting.repositories(rules)] == ["/me/app.git/", "/a.git"]
