"""A config that mi can't use: what an agent and a person are told, and that no key is used until
the file is right. Each through a surface: the CLI, a Dispatcher, or a mi of its own."""

import ast
import inspect
import json
import os
import subprocess
import sys
import threading
import urllib.error
import urllib.request

import pytest

from fakes.servers import HOST_KEY
from mi_bot import __version__, auth, cli, clients, config, launch
from mi_bot.log import EventLog
from mi_bot.mcp.http import make_server
from mi_bot.mcp.protocol import Dispatcher, Session
from mi_bot.paths import get_paths
from mi_bot.secrets.stores import MemoryStore
from mi_bot.service import Service

GOOD = '[secrets.tok]\nref = "memory://tok"\nallow_urls = ["https://api.example/"]\n'
TYPO = GOOD.replace("allow_urls", "allow_url")
OLD = GOOD + 'auth = "header:Host"\n'  # mi 0.3.6 took it
CALLS = {
    "call_api": {"method": "GET", "url": "https://api.example/", "secret": "tok"},
    "call_command": {"command": "x"}, "query_db": {"database": "x", "sql": "SELECT 1"},
    "run_task": {"task": "x"}, "check_secret": {"name": "tok"}, "list_secrets": {}, "health": {},
    "request_secret": {"name": "new", "reason": "x", "urls": ["https://api.example/"]},
    "envfile_keys": {"file": ".env"}, "envfile_set": {"file": ".env", "key": "K"},
    "envfile_fill": {"file": ".env", "example": ".env.example"},
    "read_mail": {"mailbox": "x"}, "draft_mail": {"mailbox": "x", "subject": "x", "text": "x"},
}  # fmt: skip
needs_modes = pytest.mark.skipif(
    os.name != "posix" or os.geteuid() == 0, reason="file modes stop this user"
)


def write(text: str | bytes):
    path = get_paths().config_file
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode() if isinstance(text, str) else text)
    return path


def mi(capsys, *argv):
    capsys.readouterr()
    try:
        code = cli.main(list(argv))
    except SystemExit as exc:
        code = exc.code
    out, err = capsys.readouterr()
    return code, out, err


class Agent:
    """`mi mcp` as an agent starts it."""

    def __init__(self):
        self.mi = subprocess.Popen([sys.executable, "-m", "mi_bot", "mcp"], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)  # fmt: skip
        self.count = 0

    def ask(self, method: str, **params):
        self.count += 1
        asked = {"jsonrpc": "2.0", "id": self.count, "method": method, "params": params}
        self.mi.stdin.write(json.dumps(asked).encode() + b"\n")
        self.mi.stdin.flush()
        # mi may say something by itself in between, such as that there are other tools now
        while (said := json.loads(self.mi.stdout.readline())).get("id") != self.count:
            assert "id" not in said, said
        return said["result"]

    def call(self, name: str, **args):
        return self.ask("tools/call", name=name, arguments=args)["structuredContent"]


@pytest.fixture
def agent():
    started = []

    def start() -> Agent:
        started.append(Agent())
        return started[-1]

    yield start
    for one in started:
        one.mi.communicate(timeout=60)


# --------------------------------------------------------------------------- an agent starts mi


@pytest.mark.parametrize("bad, says", [
    (TYPO, "Did you mean allow_urls?"), (OLD, "secrets.tok.auth: a key can't go in"),
    ("[secrets.tok\n", "it isn't valid TOML (at line 1"),
])  # fmt: skip
def test_mi_starts_with_a_config_it_cant_use_and_says_so(agent, bad, says):
    write(bad)
    mcp = agent()
    hello = mcp.ask("initialize", protocolVersion="2025-06-18", capabilities={}, clientInfo={})
    assert hello["serverInfo"]["name"] == "mi"
    # query_db too: an agent asks for the list once, and the config may have a database
    assert {*CALLS} <= {tool["name"] for tool in mcp.ask("tools/list")["tools"]}
    told = mcp.call("call_api", **CALLS["call_api"])
    assert told["status"] == "needs_user" and told["data"] == {"error": "config_error"}
    assert says in told["summary"] and str(get_paths().config_file) in told["summary"]
    assert "doctor` shows" in told["summary"] and "next call" in told["summary"]
    write(GOOD)  # and it works again by itself
    assert [s["name"] for s in mcp.call("list_secrets")["data"]["secrets"]] == ["tok"]


def broken(tmp_path, text=TYPO, **kw):
    """A Service as `mi mcp` makes it, with a store to look at and nobody to ask."""
    write(text)

    def nobody(*args):
        raise AssertionError("the user was asked")

    store = MemoryStore({"tok": "a-secret-value"})
    svc = Service(launch.config_for_a_server(), stores={"memory": store}, confirm=nobody,
                  prompt_secret=nobody, prompt_command=nobody, prompt_value=nobody,
                  log=EventLog(tmp_path / "mi.log", echo_warnings=False), **kw)  # fmt: skip
    return svc, store


def call(svc, name, args):
    asked = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
             "params": {"name": name, "arguments": args}}  # fmt: skip
    return Dispatcher(svc).handle(asked, Session())["result"]["structuredContent"]


@pytest.mark.parametrize("new", [
    'max_wonders = "5/day"', 'response = "never"', 'confirm = "sometimes"',
    "[wonders]\na = 1", "[limits]\nwonders = 5",
])  # fmt: skip
def test_an_older_mi_doesnt_ask_for_a_newer_ones_setting_to_be_taken_out(tmp_path, new):
    """A session that was open when the user upgraded mi, and then set a new limit."""
    svc, _ = broken(tmp_path, GOOD)
    assert call(svc, "list_secrets", {})["status"] == "ok"
    write(f"{GOOD}{new}\n")
    for _ in range(2):  # and it never goes on without the setting
        told = call(svc, "call_api", CALLS["call_api"])
        assert told["data"] == {"error": "config_error"}
        for part in (f"runs mi {__version__}", "If you upgraded mi, reconnect or restart this session", "leave that in"):  # fmt: skip
            assert part in told["summary"]
    write(GOOD + "[secrets.tok\n")  # no mi knows that
    assert "upgraded" not in call(svc, "call_api", CALLS["call_api"])["summary"]


@pytest.mark.parametrize("name", CALLS)
def test_no_call_does_anything_until_the_file_is_right(tmp_path, name):
    svc, store = broken(tmp_path)
    for _ in range(2):  # the second has no other answer than the first
        told = call(svc, name, CALLS[name])
        assert told["status"] == "needs_user" and told["data"] == {"error": "config_error"}
    assert store.fetches == [] and svc.config.secrets == {}


def test_a_config_that_was_right_once_gives_its_reason_too(tmp_path):
    write(GOOD)
    svc = Service(config.load(), log=EventLog(tmp_path / "mi.log"))
    write(TYPO)
    assert "Did you mean allow_urls?" in svc.list_secrets()["summary"]


def test_a_bad_config_that_is_deleted_leaves_the_defaults(tmp_path):
    svc, _ = broken(tmp_path)
    get_paths().config_file.unlink()
    assert svc.list_secrets()["status"] == "ok"


# ------------------------------------------------------------------- what it says of the file

KEY = "ghp_Pasted0In1The2Wrong3Place4"
LOW = "pasted_in_the_wrong_place_0001"  # could be a name
TOK = "[secrets.tok]\nref = 'op://a/b'\n"
TO = TOK + "allow_urls = ['https://a.example/']\n[secrets.tok.exchange]\n"
ENV = "[envfiles.e]\npath = '/x/.env'\n"
RUN = "[commands.c]\npath = '/x'\n"
SSH = "[commands.c.ssh]\nuser = 'agent'\nhost_key = 'x'\n"
NAS = f"[commands.c.ssh]\nhost = 'nas'\nuser = 'agent'\nhost_key = '{HOST_KEY}'\n"
MCP = "[mcp_servers.m]\npath = '/x'\n"
MAIL = f"{TOK}[mail.m]\nhost = 'a.example'\nuser = 'ann'\n"
SITE = "[mcp_servers.m]\nurl = 'https://a.example/'\n"
# Windows takes any ~name for a folder beside the user's own, so there it is no mistake
NO_SUCH_HOME = pytest.mark.skipif(os.name == "nt", reason="~name is always a folder on Windows")


@pytest.mark.parametrize("text", [
    f'[secrets.tok]\nref = "{KEY}"\n', f"{TOK}value = '{KEY}'\n", f"{TOK}{KEY} = 1\n", f"{TOK}{KEY}\n",
    f"[secrets.'{KEY}']\nref = 'op://a/b'\n", f"[envfiles.'{KEY}']\npath = '/x/.env'\n", f"{KEY} = 1\n",
    f"[tools.certs]\n'{KEY}' = 'x'\n", f"[tools.certs]\n'a.lan:1' = '{KEY}'\n",
    f"{TOK}auth = '{KEY}'\n", f"[security]\nexposure_mode = '{KEY}'\n",
    f"{TOK}max_changes = '{KEY}'\n", f"{TOK}max_uses = ['5/hour', '{KEY}']\n",
    f"{TOK}allow_urls = ['https://a.example/?k={KEY}']\n", f"{TOK}allow_urls = ['{KEY}']\n",
    f"{TOK}allow_urls = ['http://{KEY}.example/']\n", f"{TOK}allow_urls = ['GET {KEY} x']\n",
    f"{TOK}inject = ['{KEY}']\n", f"{TOK}response = '{KEY}'\n",
    f"{RUN}env = {{ TOKEN = '{KEY}' }}\n", f"{RUN}env = {{ {KEY} = 'nope' }}\n",
    f"{RUN}env = {{ '{KEY}-' = 'nope' }}\n", f"{RUN}env = {{ TOKEN = 'nope.{KEY}' }}\n",
    f"{RUN}stdin = '{KEY}'\n", f"{RUN}stdin = '{LOW}'\n", f"{RUN}allow_args = ['{KEY}(']\n",
    f"{RUN}allow_lines = ['{KEY}(']\n", f"{RUN}deny_lines = ['{KEY}(']\n", f"{RUN}ask_other = '{KEY}'\n",
    f"{SSH}host = '{KEY} x'\n", f"{NAS.replace('agent', KEY + ' x')}key = 'x'\n", f"{NAS}key = '{KEY}'\n", f"{NAS}key = '{LOW}'\n",
    f"{NAS}password = 'nope.{KEY}'\n", f"{NAS}{KEY} = 'x'\n", f"{NAS.replace(HOST_KEY, KEY)}key = 'x'\n",
    pytest.param(f"[envfiles.e]\npath = '~{KEY}/.env'\n", marks=NO_SUCH_HOME), f"{ENV}public_keys = ['{KEY}-']\n",
    f"{ENV}keys = {{ {KEY} = ['nope'] }}\n", f"{ENV}keys = {{ A = {{ {KEY} = 'x' }} }}\n",
    f"{ENV}{RUN}env_file = {{ file = 'e', via = 'env', keys = ['LD_{KEY}'] }}\n",
    f"[mcp_servers.'{KEY}']\npath = '/x'\n", f"{MCP}env = {{ '{KEY}-' = 'nope' }}\n",
    f"{MCP}env = {{ TOKEN = '{KEY}' }}\n", f"{MCP}set_env = {{ '{KEY}-' = 'x' }}\n",
    f"{MCP}pass_env = ['{KEY}']\nset_env = {{ {KEY} = 'x' }}\n", f"{MCP}allow_tools = ['{KEY}(']\n",
    f"{TOK}[mail.'{KEY}']\nhost = 'a.example'\nuser = 'ann'\npassword = 'tok'\n", f"{MAIL}password = '{KEY}'\n",
    f"{MAIL}password = '{LOW}'\n", f"{MAIL}sign_in = '{KEY}'\n", f"{MAIL}password = 'tok'\nsign_in = '{KEY}'\n",
    f"{MAIL}password = 'tok'\n{KEY} = 1\n", f"{MAIL}password = 'tok'\ndrafts = '{KEY} '\n",
    f"{MAIL}password = 'tok'\nfolders = ['{KEY}', '{KEY}']\n", f"{MAIL}password = 'tok'\nport = '{KEY}'\n",
    f"{MAIL.replace('a.example', KEY + ' x')}password = 'tok'\n", f"{MAIL.replace('ann', KEY + ' ')}password = 'tok'\n",
    f"{MCP}secret = '{KEY}'\n", f"{SITE}secret = '{KEY}'\n", f"{SITE}secret = '{LOW}'\n", f"{SITE}secret = 'nope.{KEY}'\n",
    f"{SITE}{KEY} = 1\n", f"{TOK}{SITE}secret = 'tok'\nallow_tools = ['{KEY}(']\n",
    *(f"[mcp_servers.m]\nsecret = 'tok'\nurl = '{url}'\n{TOK}" for url in (
        KEY, f"http://{KEY}.example/", f"https://u:{KEY}@a.example/", f"https://a.example/#{KEY}", f"https://a.example/{KEY} x",
        f"https://[{KEY}/", f"https://a.example/?k={KEY}#x")),
    f"[stores.bitwarden]\n{KEY} = 1\n", f"[stores.bitwarden]\nsession_ref = '{KEY}'\n",
    f"{TO}type = '{KEY}'\n", f"{TO}type = 'client_credentials'\nclient_id = 'x'\ntoken_url = '{KEY}'\n",
    f"{TO}type = 'github_app'\napp_id = '1'\ninstallation_id = '1'\npermissions = {{ {KEY} = 'x' }}\n",
    f"[x.{KEY}]\n[x.{KEY}]\n",  # Python's TOML parser repeats this one
    # what marks a quoted part, in the file itself
    f'["\\u0003{KEY}"]\n', f'{TOK}"\\u0003{KEY}" = 1\n', f'[secrets."\\u0003{KEY}"]\nref = "op://a/b"\n',
])  # fmt: skip
def test_the_reason_an_agent_gets_never_quotes_the_file(tmp_path, text):
    """A key can be in the file in the wrong place, and that is what is wrong with it."""
    svc, _ = broken(tmp_path, text)
    told = svc.list_secrets()
    assert told["data"] == {"error": "config_error"}, told
    assert len(told["summary"].partition("What is wrong: ")[2]) > 10
    for part in (KEY, KEY[4:], LOW):
        assert part not in json.dumps(told)


def test_everything_a_config_error_quotes_is_marked():
    """The test above has the places that somebody thought of. This one has all of them: what an
    error puts into its text is a place in the file, a word of mi's own, or goes through _quoted."""
    own = {
        "where", "at", "key", "name", "name!r", "lo", "hi", "field_name", "secret", "prior", "entry", "path",
        "spec.name", "program", "MAX_PREFIX", "ENV_FILE_MARK", "NAMES", "section", "wrong", "do", "meant", "exc",
        "list(options)", "', '.join(ENTRY_METHODS)", "_at(exc)", "toml_problem(exc)",
        "[s + '://' for s in schemes]", "limit", "caps.MOST", "who", "secret.name", "__version__",
    }  # fmt: skip
    found = set()
    for node in ast.walk(ast.parse(inspect.getsource(config))):
        if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "ConfigError":
            inner = [n for n in ast.walk(node) if isinstance(n, ast.FormattedValue)]
            marked = {id(x) for n in inner if ast.unparse(n.value).startswith("_quoted(")
                      for x in ast.walk(n) if isinstance(x, ast.FormattedValue)}  # fmt: skip
            # with !r it is a value, and not a name that was looked at before
            found |= {ast.unparse(n.value) + "!r" * (n.conversion == ord("r"))
                      for n in inner if id(n) not in marked}  # fmt: skip
    assert found and found <= own, found - own


def test_what_the_agents_program_keeps_of_stderr_doesnt_quote_the_file_either(agent):
    write(f"{TOK}{KEY} = 1\n")
    mcp = agent()
    assert mcp.call("list_secrets")["data"] == {"error": "config_error"}
    log = mcp.mi.communicate(timeout=60)[1].decode()
    assert "secrets.tok: unknown key(s) (not shown)" in log and "doctor` shows all" in log
    assert KEY not in log


def test_the_user_is_told_all_of_it(capsys):
    write(f"{TOK}{KEY} = 1\nallow_url = []\n")
    for argv in (("doctor",), ("secrets", "list")):
        code, out, err = mi(capsys, *argv)
        assert code != 0 and KEY in out + err and "Did you mean allow_urls?" in out + err


def test_a_client_is_told_nothing_of_the_file(tmp_path):
    """An agent in a container has some of the keys, and the reason can name another one."""
    svc, _ = broken(tmp_path, TYPO)
    token, digest = clients.new_token()
    clients.save(get_paths().clients_file, {"box": clients.Client("box", digest, ("other",))})
    view = clients.ForClient(svc, clients.holding(get_paths().clients_file, f"Bearer {token}"))
    for name in ("list_secrets", "call_api"):
        told = call(view, name, CALLS[name])
        assert told["data"] == {"error": "config_error"}
        assert "secrets.tok" not in told["summary"] and "config.toml" not in told["summary"]


# --------------------------------------------------------------------------------- mi serve


@pytest.fixture
def serving(monkeypatch):
    """`mi serve` in this process, on a free port: what it was made with."""
    made, threads = {}, []

    def make(service, token, port, host, names):
        made.update(service=service, port=port, host=host)
        made["server"] = make_server(service, token, 0, host, names)
        return made["server"]

    monkeypatch.setattr("mi_bot.mcp.http.make_server", make)
    monkeypatch.setattr(launch.signal, "signal", lambda *a: None)  # only the main thread may

    def start(*argv):
        thread = threading.Thread(target=cli.main, args=(["serve", *argv],), daemon=True)
        threads.append(thread)
        thread.start()
        while "server" not in made and thread.is_alive():
            thread.join(0.02)
        assert "server" in made, "mi serve didn't start"
        return made

    yield start
    if "server" in made:
        made["server"].shutdown()
    for thread in threads:
        thread.join(10)


def get(made, path="/v1/secrets", token=None):
    url = f"http://127.0.0.1:{made['server'].server_address[1]}{path}"
    token = token or auth.load_token(get_paths())
    asked = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(asked, timeout=20) as answer:
        return json.loads(answer.read())


@pytest.mark.parametrize("more, port", [("", 8765), ("[server]\nport = 9123\n", 9123)])
@pytest.mark.skipif(os.name != "posix", reason="the token is in the user's own Credential Manager")
def test_mi_serve_starts_too_and_stays_as_shut(serving, more, port):
    write(TYPO + more)
    made = serving()
    # it can't change its port without a restart, so the config's own where that can be read
    assert (made["port"], made["host"]) == (port, "127.0.0.1")
    assert get(made)["data"] == {"error": "config_error"}
    with pytest.raises(urllib.error.HTTPError, match="401"):
        get(made, token="wrong")
    write(GOOD + more)
    assert get(made)["status"] == "ok"


# ------------------------------------------------------------------------- a file nobody can read

EVERY = [("doctor",), ("secrets", "list"), ("secrets", "add", "z", "--op", "op://a/b/c"),
         ("commands", "list"), ("databases", "list"), ("mail", "list"), ("certs", "list"), ("clients", "list"),
         ("stores", "add", "vault"), ("config", "show"), ("mcp-config",), ("run", "x"), ("init", "--yes"),
         ("history", "--uses"), ("envfile", "keys", ".env")]  # fmt: skip


@pytest.mark.parametrize("argv", EVERY, ids=" ".join)
@pytest.mark.parametrize("how", ["a folder", pytest.param("no permission", marks=needs_modes)])
def test_a_config_that_cant_be_read_is_one_line(capsys, monkeypatch, argv, how):
    monkeypatch.setattr(cli.installer, "install_llama", lambda *a, **k: pytest.fail("downloaded"))
    path = get_paths().config_file
    if how == "a folder":
        path.mkdir(parents=True)
    else:
        write(GOOD).chmod(0)
    code, out, err = mi(capsys, *argv)
    said = [line for line in (out + err).splitlines() if str(path) in line]
    assert code != 0 and len(said) == 1
    if how == "a folder":
        assert "is a folder" in said[0] and "Move it" in said[0]
    else:
        assert "permission denied" in said[0] and f"chmod 600 {path}" in said[0]


@needs_modes
def test_an_agent_is_told_that_it_cant_be_read(tmp_path):
    svc, _ = broken(tmp_path, GOOD)
    get_paths().config_file.chmod(0)
    assert "it can't be read (permission denied)" in svc.health()["summary"]


# ------------------------------------------------------------------------------ editors, and typos


@pytest.mark.parametrize("mark", [b"", b"\xef\xbb\xbf"], ids=["no mark", "byte-order mark"])
@pytest.mark.parametrize("end", ["\n", "\r\n"], ids=["LF", "CRLF"])
def test_what_an_editor_writes_is_read_and_kept(capsys, mark, end):
    """Windows' editors write a mark at the start, and end lines with two characters."""
    text = '# mine\n[secrets.one]\nref = "op://a/b/c"\ndescription = "ключ"\n'.replace("\n", end)
    path = write(mark + text.encode())
    assert mi(capsys, "secrets", "list")[0] == 0
    code, _, err = mi(
        capsys, "secrets", "add", "two", "--op", "op://a/b/d", "--url", "https://a.example/"
    )
    assert code == 0, err
    code, _, err = mi(capsys, "secrets", "remove", "one")
    assert code == 0, err
    raw = path.read_bytes()
    assert raw.startswith(mark + b"# mine") and raw.count(b"\xef\xbb\xbf") == bool(mark)
    assert raw.count(b"\r\n") == (raw.count(b"\n") if end == "\r\n" else 0)
    assert [*config.load().secrets] == ["two"]
    code, out, _ = mi(capsys, "config", "show")
    assert code == 0 and "\ufeff" not in out


def test_another_encoding_is_said_with_what_to_do(capsys):
    write(GOOD.encode("utf-16"))  # what `>` writes in Windows PowerShell
    code, _, err = mi(capsys, "secrets", "list")
    assert code == 2 and "Save it as UTF-8" in err


def test_a_table_that_is_there_twice_is_named_as_it_is_written(capsys):
    write(GOOD + GOOD)
    code, _, err = mi(capsys, "secrets", "list")
    assert code == 2 and "[secrets.tok] is there twice (at line 4" in err


@pytest.mark.parametrize("argv", [("secrets", "list"), ("doctor",), ("config", "show"),
                                  ("commands", "run", "x"), ("envfile", "keys", ".env")])  # fmt: skip
def test_a_config_named_with_a_typo_isnt_an_empty_one(capsys, tmp_path, monkeypatch, argv):
    monkeypatch.setenv("MI_CONFIG", "")  # main() sets it: put back afterwards
    code, out, err = mi(capsys, "--config", str(tmp_path / "typo.toml"), *argv)
    assert code == 2 and "there is no config file" in err and "--config" in err and not out


def test_a_new_file_can_still_be_named(capsys, tmp_path, monkeypatch):
    monkeypatch.setenv("MI_CONFIG", "")
    file = tmp_path / "new.toml"
    argv = ("--config", str(file), "secrets", "add", "one", "--op", "op://a/b/c")
    assert mi(capsys, *argv)[0] == 0 and file.exists()
