"""A store that is any program printing one value (docs/sdlc/next-asks/spec.md S), used as an
agent does: a request with the key over MCP, from a real program to a real site."""

import json
import os
import sys
import time
import tomllib

import pytest
from test_call_api import call

from fakes import HERE, FakeCLI
from fakes.site import HOSTS, VALUE, Site
from mi_bot import cli, config, keyring, store_presets
from mi_bot.config import ConfigError, parse
from mi_bot.paths import get_paths
from mi_bot.secrets import SecretError
from mi_bot.secrets.command import MAX_OUTPUT
from mi_bot.secrets.stores import build_stores
from mi_bot.service import Service

PEM = "-----BEGIN KEY-----\nbWFkZQ==\n\n-----END KEY-----\n"


class Program:
    """The store's program. `says` sets what it prints and does; `runs` is what it was given."""

    def __init__(self, folder):
        self.folder = folder
        self.start = [sys.executable, "-I", str(HERE / "fake_store.py"), str(folder)]
        self.argv = [*self.start, "{path}", "{field}"]
        self.says()

    def says(self, out=VALUE + "\n", **plan):
        data = out.encode() if isinstance(out, str) else out
        (self.folder / "plan.json").write_text(json.dumps({"out": data.hex(), **plan}))

    def runs(self):
        log = self.folder / "runs.jsonl"
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []


@pytest.fixture
def program(tmp_path):
    folder = tmp_path / "program"
    folder.mkdir()
    return Program(folder)


@pytest.fixture
def web():
    server = Site()
    yield server
    server.close()


def raw(program, ref="box://team/app#api_key", *, urls=("https://api.example/",), **store):
    tools = {"insecure_http_hosts": HOSTS, "allow_private_hosts": HOSTS}
    return {"tools": tools, "stores": {"command": {"box": {"argv": program.argv, **store}}},
            "secrets": {"tok": {"ref": ref, "allow_urls": list(urls)}}}  # fmt: skip


def service(program, web, ref="box://team/app#api_key", **store):
    cfg = parse(raw(program, ref, urls=[web.base + "/"], **store))
    return Service(cfg, confirm=lambda *a: True, resolver=lambda host, port: ["127.0.0.1"])


def fetched(program, ref="box://team/app#api_key", **store):
    """The value itself, which no surface shows."""
    options = parse(raw(program, ref, **store)).stores
    return build_stores(options)["box"].fetch(ref).reveal()


# ------------------------------------------------------------------- S1, a key used by an agent


def test_a_key_from_a_program_is_used_and_never_shown(program, web, isolated_home):
    web.pages["/me"] = (200, {}, {"you_sent": f"Bearer {VALUE}"})
    result = call(service(program, web), url=f"{web.base}/me")
    assert result["status"] == "ok" and "[REDACTED]" in result["data"]["body"]["you_sent"]
    assert web.seen[0].headers["authorization"] == f"Bearer {VALUE}"
    (run,) = program.runs()
    assert run["args"] == ["team/app", "api_key"]
    kept = [f for f in isolated_home.rglob("*") if f.is_file()]
    assert kept and all(VALUE.encode() not in f.read_bytes() for f in kept)


@pytest.mark.parametrize("path", [
    "a b", "$(touch x)", "a;b|c&d", "`id`", "'\"", "*", "%PATH%", "a/../b", "{field}", "{path}", "é",
])  # fmt: skip
def test_a_path_is_one_argument_as_written(program, web, path):
    call(service(program, web, f"box://{path}#k"), url=f"{web.base}/me")
    assert program.runs()[0]["args"] == [path, "k"]


def test_a_placeholder_can_be_part_of_an_argument(program):
    program.argv = [*program.start, "-field={field}", "--in=/{path}/{path}"]
    fetched(program, "box://app#-k")  # after an =, a - is no option
    assert program.runs()[0]["args"] == ["-field=-k", "--in=/app/app"]


# ----------------------------------------------------------- S3, what a reference may not be


@pytest.mark.parametrize("ref, why", [
    ("box://-output=/tmp/x#k", "as an option"), ("box://--help#k", "as an option"),
    ("box://app#-k", "as an option"), ("box://app", "need a #field"), ("box://app#", "PATH#FIELD"),
    ("box://#k", "PATH#FIELD"), ("box://a\nb#k", "PATH#FIELD"), ("box://a\x00#k", "PATH#FIELD"),
    ("box://", "not a box:// reference"), ("bix://app#k", "'box://'"),
])  # fmt: skip
def test_a_reference_it_would_misread_is_a_config_error(program, ref, why):
    with pytest.raises(ConfigError, match="secrets.tok.ref") as e:
        parse(raw(program, ref))
    assert why in str(e.value)
    if ref.startswith("box"):  # and again where it runs: a reference can come another way
        with pytest.raises(SecretError):
            build_stores(raw(program)["stores"])["box"].fetch(ref)
    assert program.runs() == []


def test_a_field_the_program_isnt_given_is_refused(program):
    program.argv.remove("{field}")  # ignored, the whole secret would go out as the key
    assert fetched(program, "box://app") == VALUE
    with pytest.raises(ConfigError, match="take no #field"):
        parse(raw(program, "box://app#password"))


# ------------------------------------------------------------------------- S2, what it prints


@pytest.mark.parametrize("out, value", [
    (VALUE, VALUE), (VALUE + "\n", VALUE), (VALUE + "\r\n", VALUE), (VALUE + "\n\n", VALUE + "\n"),
    (f" {VALUE} \n", f" {VALUE} "), (PEM + "\n", PEM), ("x" * MAX_OUTPUT, "x" * MAX_OUTPUT),
])  # fmt: skip
def test_only_one_final_newline_goes(program, out, value):
    program.says(out)
    assert fetched(program) == value


@pytest.mark.parametrize("out, plan, code, says", [
    (VALUE, {"code": 3, "err": "no such secret: sekrit-detail"}, "store_unavailable", "exit 3"),
    ("", {}, "not_found", "no value"), ("\n", {}, "not_found", "no value"),
    (" \n\n", {}, "not_found", "no value"),
    ("x" * MAX_OUTPUT + "y", {}, "secret_error", "64 KiB"),
    (b"\xff\xfe" + VALUE.encode(), {}, "secret_error", "other than text"),
])  # fmt: skip
def test_a_failure_names_the_store_and_sends_nothing(program, web, out, plan, code, says):
    program.says(out, **plan)
    result = call(service(program, web), url=f"{web.base}/me")  # VALUE is in no reply
    assert result["data"]["error"] == code and says in result["summary"]
    assert "box store" in result["summary"] and "sekrit" not in json.dumps(result)
    assert "\\xff" not in json.dumps(result) and web.seen == []


def test_a_program_that_never_stops_printing_is_stopped(program, web):
    program.says(floods=True)
    started = time.monotonic()
    result = call(service(program, web, timeout_seconds=20), url=f"{web.base}/me")
    assert "64 KiB" in result["summary"] and time.monotonic() - started < 15
    if os.name == "posix":
        with pytest.raises(ProcessLookupError):
            os.kill(program.runs()[0]["pid"], 0)


def test_a_program_that_waits_is_killed_with_what_it_started(program, web):
    program.says("Password: ", waits=True)
    started = time.monotonic()
    result = call(service(program, web, timeout_seconds=3), url=f"{web.base}/me")
    assert (result["status"], result["data"]["error"]) == ("needs_user", "store_locked")
    assert "box store" in result["summary"] and time.monotonic() - started < 30
    if os.name == "posix":  # its child wrote a dot every tenth of a second
        beats = (program.folder / "beat").read_text()
        time.sleep(0.5)
        assert beats and (program.folder / "beat").read_text() == beats


def test_a_program_that_is_gone_or_wont_start_says_so(program, web, tmp_path):
    svc = service(program, web)
    broken = tmp_path / "broken.exe"
    broken.write_bytes(b"\x00not a program")
    broken.chmod(0o755)
    for path in (tmp_path / "gone.exe", broken):
        svc.stores = build_stores({"command": {"box": {"argv": [str(path), "{path}", "{field}"]}}})
        result = call(svc, url=f"{web.base}/me")
        assert (result["status"], result["data"]["error"]) == ("needs_user", "store_unavailable")
        assert "box store" in result["summary"]


# ----------------------------------------------------------------- a field of a JSON secret


@pytest.fixture
def in_json(program):
    program.argv.remove("{field}")
    program.says(json.dumps({"key": VALUE, "pin": 4711, "on": True, "none": None, "of": {"a": 1}}))
    return program


@pytest.mark.parametrize("ref, value", [("box://app#key", VALUE), ("box://app#pin", "4711")])
def test_a_field_is_taken_out_of_json(in_json, ref, value):
    assert fetched(in_json, ref, json_field=True) == value
    assert in_json.runs()[0]["args"] == ["app"]


def test_without_a_field_the_text_is_the_value(in_json):
    in_json.says("plain-text-key\n")
    assert fetched(in_json, "box://app", json_field=True) == "plain-text-key"


@pytest.mark.parametrize("out, field, says", [
    (None, "nope", "no such text field"), (None, "on", "no such text field"),
    (None, "none", "no such text field"), (None, "of", "no such text field"),
    (VALUE, "key", "JSON object"), (f'["{VALUE}"]', "key", "JSON object"),
    ("[" * 60_000, "key", "JSON object"), ('{"key": "\\ud800"}', "key", "other than text"),
    ('{"key": ""}', "key", "no value"),
])  # fmt: skip
def test_json_without_the_field_sends_nothing(in_json, web, out, field, says):
    if out is not None:
        in_json.says(out)
    svc = service(in_json, web, f"box://app#{field}", json_field=True)
    result = call(svc, url=f"{web.base}/me")
    assert result["status"] == "error" and says in result["summary"] and web.seen == []


# ------------------------------------------------------------------ what the program is given


def test_it_gets_none_of_mis_environment_but_what_is_named(program, tmp_path, monkeypatch):
    # an agent's session starts mi: its variables, and the project it is in, aren't the user's
    # word on where this program should look
    project = tmp_path / "project"
    project.mkdir()
    (project / ".infisical.json").write_text("{}")
    monkeypatch.chdir(project)
    for name in ("VAULT_ADDR", "OPENAI_API_KEY", "VAULT_TOKEN"):
        monkeypatch.setenv(name, f"value-of-{name}")
    fetched(program, pass_env=["VAULT_TOKEN", "NOT_SET"])
    (run,) = program.runs()
    env = run["env"]
    assert env["VAULT_TOKEN"] == "value-of-VAULT_TOKEN" and "NOT_SET" not in env
    assert "VAULT_ADDR" not in env and "OPENAI_API_KEY" not in env and "MI_HOME" not in env
    assert env["PATH"].split(os.pathsep)[0] == os.path.dirname(sys.executable)
    assert run["there"] == [] and run["stdin"] == "" and run["leader"]
    folder = os.path.basename(run["cwd"])  # the name alone: a temp folder's path has two forms
    assert folder.startswith("mi-store-") and not os.path.exists(run["cwd"])
    assert os.path.basename(env["HOME"]) == os.path.basename(env["TMPDIR"]) == folder


def test_it_cant_read_what_mi_reads(program):
    """mi's own stdin is the agent's messages: a program that read them would take a request
    away, or wait for one."""
    ours, theirs = os.pipe()
    kept = os.dup(0)
    try:
        os.dup2(ours, 0)
        os.write(theirs, b'{"method": "tools/call"}\n')
        assert fetched(program, timeout_seconds=10) == VALUE
    finally:
        os.dup2(kept, 0)
        for fd in (ours, theirs, kept):
            os.close(fd)
    assert program.runs()[0]["stdin"] == ""


def test_real_home_is_the_users_own(program):
    fetched(program, real_home=True)
    (run,) = program.runs()
    assert run["env"]["HOME"] == os.path.expanduser("~") != run["cwd"]


# ---------------------------------------------------------------------------- the config


@pytest.mark.parametrize("name", [*config.STORE_SCHEMES, "envfile", "My-Store", "box\n"])
def test_a_store_cant_take_a_name_mi_has_or_cant_read(program, name):
    data = {"stores": {"command": {name: {"argv": program.argv}}}}
    with pytest.raises(ConfigError, match=r"stores\.command"):
        parse(data)


@pytest.mark.parametrize("change, says", [
    ({"argv": []}, "absolute path"), ({"argv": ["vault", "{path}"]}, "absolute path"),
    ({"argv": "vault {path}"}, "list of strings"), ({"argv": [sys.executable]}, "{path}"),
    ({"argv": [sys.executable + "{path}", "{field}"]}, "{path}"),
    ({"argv": [sys.executable, "{path}", "{field}"], "json_field": True}, "json_field"),
    ({"pass_env": ["TOKEN=hunter2pass"]}, "without values"), ({"timeout_seconds": 0}, "[1, 120]"),
    ({"timeout_seconds": 121}, "[1, 120]"), ({"session_ref": "bw://a/b"}, "unknown key"),
    ({"name": "bw"}, "unknown key"), ({"shell": True}, "unknown key"),
])  # fmt: skip
def test_a_store_mi_cant_run_as_meant_is_a_config_error(program, change, says):
    with pytest.raises(ConfigError, match=r"stores\.command\.box") as e:
        parse(raw(program, **change) if "argv" not in change else
              {"stores": {"command": {"box": change}}})  # fmt: skip
    assert says in str(e.value) and "hunter2pass" not in str(e.value)


def test_a_windows_batch_file_is_refused(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    with pytest.raises(ConfigError, match="cmd.exe"):
        parse({"stores": {"command": {"box": {"argv": [os.path.abspath("gcloud.CMD"), "{path}"]}}}})


def test_the_templates_example_works_uncommented():
    text = config.render_template()
    block = text[text.index("# [stores.command.vault]") :].split("\n#\n")[0]
    toml = "\n".join(line.removeprefix("# ") for line in block.splitlines())
    if os.name == "nt":  # there, a path without a drive isn't an absolute one
        toml = toml.replace("/opt/homebrew", "C:/opt/homebrew")
    store = parse(tomllib.loads(toml)).stores["command"]["vault"]
    assert store["real_home"] is True and store["argv"][-1] == "{path}"


def test_a_secret_needs_its_store(program):
    data = raw(program)
    del data["stores"]
    with pytest.raises(ConfigError, match="mi stores add"):
        parse(data)


def test_bitwardens_session_key_may_come_from_one(program, tmp_path, monkeypatch):
    """It has no such key of its own, so there is nothing to go round in circles."""
    for name in ("FAKE_CLI_SCENARIO", "FAKE_CLI_LOG", "BW_SESSION"):
        monkeypatch.delenv(name, raising=False)
    bw = FakeCLI(
        tmp_path, "bw", [{"when": ["get"], "stdout": "from-bw"}], record_env=["BW_SESSION"]
    )
    data = raw(program)
    data["stores"]["bitwarden"] = {"binary": str(bw.path), "session_ref": "box://bw#session"}
    stores = build_stores(parse(data).stores)
    assert stores["bw"].fetch("bw://GitHub/password").reveal() == "from-bw"
    assert bw.calls()[0]["env"]["BW_SESSION"] == VALUE and VALUE not in str(bw.calls()[0]["argv"])
    data["stores"]["bitwarden"]["session_ref"] = "box://bw"  # said now, not as "no key there"
    with pytest.raises(ConfigError, match="session_ref: box:// references need a #field"):
        parse(data)


def test_keepassxcs_password_may_come_from_one(program, tmp_path, monkeypatch):
    for name in ("FAKE_CLI_SCENARIO", "FAKE_CLI_LOG"):
        monkeypatch.delenv(name, raising=False)
    kpxc = FakeCLI(tmp_path, "keepassxc-cli", [{"when": ["show"], "stdout": "from-kpxc\n"}])
    data = raw(program)
    data["stores"]["keepassxc"] = {"binary": str(kpxc.path), "database": "/v.kdbx",
                                   "password_ref": "box://kpxc#password"}  # fmt: skip
    assert build_stores(parse(data).stores)["kpxc"].fetch("kpxc://GitHub").reveal() == "from-kpxc"
    assert kpxc.calls()[0]["stdin"] == VALUE + "\n" and VALUE not in str(kpxc.calls()[0]["argv"])


# ------------------------------------------------------------------ an agent can't write one


def test_an_agent_cant_make_or_change_a_reference(program, web):
    def never(*args):
        raise AssertionError("the user was asked")

    svc = service(program, web)
    svc.prompt_secret = never
    ask = {"reason": "for the build", "urls": ["https://api.example/"]}
    for extra in ({"ref": "box://other#key"}, {"keep": "box"}, {"store": "box"}):
        result = svc.request_secret({"name": "new_key", **ask, **extra})
        assert result["data"]["error"] == "bad_args"
    result = svc.request_secret({"name": "tok", "reason": "it expired"})
    assert result["data"]["error"] == "kept_elsewhere" and program.runs() == []


# ---------------------------------------------------------------------------- the CLI


def run(capsys, *argv):
    code = cli.main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def written(*parts):
    data = tomllib.loads(get_paths().config_file.read_text(encoding="utf-8"))
    for part in parts:
        data = data[part]
    return data


@pytest.fixture
def cfg_file(program, tmp_path, monkeypatch):
    monkeypatch.setattr(keyring, "lock_dir", lambda: tmp_path / "locks")
    path = get_paths().config_file
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"[stores.command.box]\nargv = {json.dumps(program.argv)}\n", encoding="utf-8")
    return path


def test_secrets_add_and_test_from_the_terminal(program, capsys, cfg_file):
    code, _, _ = run(capsys, "secrets", "add", "tok", "--ref", "box://team/app#key",
                     "--url", "https://api.example/")  # fmt: skip
    assert code == 0 and written("secrets", "tok", "ref") == "box://team/app#key"
    code, out, _ = run(capsys, "secrets", "test", "tok")
    assert code == 0 and f"fetched {len(VALUE)} characters from box://" in out and VALUE not in out
    before = cfg_file.read_text()
    for ref in ("box://--help#key", "box://app", "bax://app#key"):
        code, _, err = run(capsys, "secrets", "add", "other", "--ref", ref)
        assert code == 2 and "secrets.other.ref" in err and cfg_file.read_text() == before
    program.says(VALUE, code=2, err=VALUE)
    code, out, err = run(capsys, "secrets", "test", "tok")
    assert code == 1 and "exit 2" in err and VALUE not in out + err
    code, _, err = run(capsys, "secrets", "rotate", "tok")  # mi only reads it
    assert code == 2 and "only reads it" in err


def test_doctor_runs_nothing_and_says_what_is_there(program, capsys, cfg_file, tmp_path):
    gone = json.dumps([str(tmp_path / "gone"), "{path}"])
    with cfg_file.open("a", encoding="utf-8") as fh:
        fh.write(f"[stores.command.gone]\nargv = {gone}\n")
    _, out, _ = run(capsys, "doctor")
    assert "store        box: available\n" in out and "store        gone: not found\n" in out
    assert program.runs() == []


# ------------------------------------------------------------------------ S5, mi stores add

ADDS = {
    "vault": (["--address", "https://vault.corp.example"], {}, "vault://secret/myapp#api_key",
              ["kv", "get", "-address=https://vault.corp.example", "-field=api_key", "secret/myapp"]),
    "doppler": (["--project", "web", "--config", "prd"], {}, "doppler://API_KEY",
                ["secrets", "get", "--plain", "--silent", "--no-check-version", "--project=web",
                 "--config=prd", "API_KEY"]),
    "infisical": (["--project-id", "P1", "--env", "prod"], {}, "infisical:///#API_KEY",
                  ["secrets", "get", "--plain", "--silent", "--projectId=P1", "--env=prod",
                   "--path=/", "API_KEY"]),
    "aws": (["--region", "eu-west-1"], {"AWS_PROFILE": "work"}, "aws://prod/myapp",
            ["secretsmanager", "get-secret-value", "--region=eu-west-1", "--profile=work",
             "--query", "join('', [SecretString])", "--output", "text", "--secret-id", "prod/myapp"]),
    "gcloud": (["--project", "acme"], {}, "gcloud://myapp-api-key",
               ["secrets", "versions", "access", "latest", "--quiet", "--project=acme",
                "--secret=myapp-api-key"]),
    "gopass": ([], {}, "gopass://web/github", ["show", "--password", "--nosync", "web/github"]),
}  # fmt: skip
SHELL = ("VAULT_ADDR", "VAULT_NAMESPACE", "AWS_REGION", "AWS_DEFAULT_REGION", "AWS_PROFILE",
         "INFISICAL_DOMAIN", *store_presets.LOGIN_VARS,
         *(var for preset in store_presets.STORES.values() for var in preset.env))  # fmt: skip


@pytest.fixture
def tools(program, cfg_file, tmp_path, monkeypatch):
    """The six tools on PATH, each the fake program."""
    if os.name != "posix":
        pytest.skip("POSIX stand-in CLIs")
    folder = tmp_path / "tools"
    folder.mkdir()
    for tool in store_presets.STORES:
        script = folder / tool
        code = f"import sys, runpy\nsys.argv[1:1] = [{str(program.folder)!r}]\n"
        code += f"runpy.run_path({str(HERE / 'fake_store.py')!r})\n"
        script.write_text(f"#!{sys.executable} -I\n{code}")
        script.chmod(0o755)
    monkeypatch.setenv("PATH", str(folder))
    for var in SHELL:
        monkeypatch.delenv(var, raising=False)
    cfg_file.unlink()
    return folder


@pytest.mark.parametrize("tool", ADDS)
def test_a_tools_block_fetches_with_its_own_command(tools, program, capsys, monkeypatch, tool):
    options, env, ref, args = ADDS[tool]
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    code, out, _ = run(capsys, "stores", "add", tool, *options)
    assert code == 0 and f"added the store {tool}" in out
    # one that nobody has seen fetch from the real service says so, with the check to do
    unproven = "hasn't been run against" in out
    assert unproven == (tool not in ("vault", "gopass"))
    assert "secrets test myapp" in out and f"{tool}://" in out
    assert run(capsys, "secrets", "add", "myapp", "--ref", ref)[0] == 0
    assert run(capsys, "secrets", "test", "myapp")[0] == 0
    (ran,) = program.runs()
    assert ran["args"] == args and ran["env"]["HOME"] == os.path.expanduser("~")
    assert written("stores", "command", tool, "argv")[0] == str(tools / tool)


@pytest.mark.parametrize("tool", ["aws", "gcloud"])
def test_a_secret_with_several_fields_works_too(tools, program, capsys, tool):
    run(capsys, "stores", "add", tool)
    assert run(capsys, "secrets", "add", "db", "--ref", f"{tool}://db#password")[0] == 0
    program.says(json.dumps({"user": "ann", "password": VALUE}))
    code, out, _ = run(capsys, "secrets", "test", "db")
    assert code == 0 and f"fetched {len(VALUE)} characters" in out


@pytest.mark.parametrize("argv, says", [
    (["vault"], "--address"), (["doppler", "--project", "web"], "--config"),
    (["infisical", "--project-id", "P1"], "--env"), (["gcloud", "--project", "a\nb"], "isn't a value"),
    (["gcloud", "--project", " x"], "isn't a value"), (["gopass", "--name", "pass"], "already has"),
    (["gopass", "--name", "My-Pass"], "lowercase"),
])  # fmt: skip
def test_what_it_cant_write_right_it_doesnt_write(tools, capsys, argv, says):
    code, _, err = run(capsys, "stores", "add", *argv)
    assert code == 2 and says in err and not get_paths().config_file.exists()


def test_its_config_option_isnt_mis(tools, capsys, monkeypatch):
    monkeypatch.delenv("MI_CONFIG", raising=False)
    run(capsys, "stores", "add", "doppler", "--project", "web", "--config", "prd")
    assert "MI_CONFIG" not in os.environ and get_paths().config_file.exists()


def test_login_variables_are_handed_on_by_name(tools, program, capsys, monkeypatch):
    monkeypatch.setenv("DOPPLER_TOKEN", "dp.st.made-up")
    monkeypatch.setenv("VAULT_FORMAT", "json")  # changes what a tool prints: never handed on
    assert run(capsys, "stores", "add", "doppler")[0] == 0  # the token names the config
    assert written("stores", "command", "doppler", "pass_env") == ["DOPPLER_TOKEN"]
    assert "dp.st" not in get_paths().config_file.read_text()
    run(capsys, "secrets", "add", "k", "--ref", "doppler://API_KEY")
    run(capsys, "secrets", "test", "k")
    env = program.runs()[0]["env"]
    assert env["DOPPLER_TOKEN"] == "dp.st.made-up" and "VAULT_FORMAT" not in env


def test_dry_run_name_and_a_second_one(tools, capsys):
    code, out, _ = run(capsys, "stores", "add", "gopass", "--name", "work", "--dry-run")
    assert code == 0 and out.startswith("[stores.command.work]")
    assert not get_paths().config_file.exists()
    assert run(capsys, "stores", "add", "gopass")[0] == 0
    before = get_paths().config_file.read_text()
    code, _, err = run(capsys, "stores", "add", "gopass")
    assert code == 2 and "not added" in err and get_paths().config_file.read_text() == before


def test_a_tool_that_isnt_there(capsys, monkeypatch):
    monkeypatch.setattr(store_presets.shutil, "which", lambda name, **_: None)
    code, _, err = run(capsys, "stores", "add", "gopass")
    assert code == 2 and "gopass isn't installed" in err
