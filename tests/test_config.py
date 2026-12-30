import os
import sys
import tomllib

import pytest

from mi_bot import config
from mi_bot.config import ConfigError, load, parse


def test_defaults_are_secure():
    cfg = parse({})
    assert cfg.security.exposure_mode == "reference"
    assert cfg.server.host == "127.0.0.1"
    assert cfg.runtime.model_sources == "official"
    assert cfg.tools.insecure_http_hosts == ()


def test_template_is_valid_and_parses():
    text = config.render_template(model="qwen3.5-2b")
    cfg = parse(tomllib.loads(text))
    assert cfg.runtime.model == "qwen3.5-2b"


def test_agents_may_only_list_and_set_env_file_keys_by_default():
    # B1 (docs/sdlc/release-blockers/spec.md R4): copy, move and compare are opt-in
    assert parse({}).security.agent_envfile_ops == ("keys", "set")
    text = config.render_template()
    assert 'agent_envfile_ops = ["keys", "set"]' in text
    assert parse(tomllib.loads(text)).security.agent_envfile_ops == ("keys", "set")
    every = ["keys", "compare", "copy", "move", "set"]
    assert parse({"security": {"agent_envfile_ops": every}}).security.agent_envfile_ops == tuple(
        every
    )
    assert parse({"security": {"agent_envfile_ops": []}}).security.agent_envfile_ops == ()


@pytest.mark.parametrize("value", [["cp"], ["copy", "delete"], "copy", [True]])
def test_agent_envfile_ops_takes_only_operation_names(value):
    with pytest.raises(ConfigError, match="security.agent_envfile_ops"):
        parse({"security": {"agent_envfile_ops": value}})


@pytest.mark.parametrize("host", ["0.0.0.0", "192.168.1.10", "example.com", "::"])
def test_server_rejects_non_loopback_host(host):
    with pytest.raises(ConfigError, match="loopback"):
        parse({"server": {"host": host}})


def test_stores_bitwarden_session_ref_is_checked():
    cfg = parse({"stores": {"bitwarden": {"session_ref": "keychain://mi/bw-session"}}})
    assert cfg.stores["bitwarden"]["session_ref"] == "keychain://mi/bw-session"
    parse({"stores": {"bitwarden": {"session_ref": ""}}})  # empty means unset
    for bad in (
        {"session_ref": "mi/bw-session"},  # no scheme
        {"session_ref": "vault://mi/bw-session"},  # no such store
        {"session_ref": 1},
        {"session_ref": False},  # falsy non-strings must not read as "unset"
        {"session_ref": 0},
        {"session_ref": []},
        {"sesion_ref": "keychain://mi/bw-session"},  # a typo must not silently do nothing
    ):
        with pytest.raises(ConfigError, match="stores.bitwarden"):
            parse({"stores": {"bitwarden": bad}})


def test_unknown_keys_are_errors():
    with pytest.raises(ConfigError, match="unknown key"):
        parse({"security": {"exposure_mod": "direct"}})
    with pytest.raises(ConfigError, match="unknown key"):
        parse({"secrets": {"gh": {"ref": "op://a/b/c", "alow_urls": []}}})


def test_secret_requires_https_urls():
    with pytest.raises(ConfigError, match="https"):
        parse({"secrets": {"gh": {"ref": "op://a/b/c", "allow_urls": ["http://api.example/"]}}})
    cfg = parse(
        {
            "tools": {"insecure_http_hosts": ["127.0.0.1"]},
            "secrets": {"gh": {"ref": "op://a/b/c", "allow_urls": ["http://127.0.0.1:9/"]}},
        }
    )
    assert cfg.secrets["gh"].allow_urls == ("http://127.0.0.1:9/",)


def test_secret_ref_scheme_and_slots():
    with pytest.raises(ConfigError, match="ref"):
        parse({"secrets": {"gh": {"ref": "file:///etc/passwd"}}})
    with pytest.raises(ConfigError, match="inject"):
        parse({"secrets": {"gh": {"ref": "op://a/b/c", "inject": ["url"]}}})
    with pytest.raises(ConfigError, match="auth"):
        parse({"secrets": {"gh": {"ref": "op://a/b/c", "auth": "header:bad name"}}})


def test_url_prefix_rejects_credentials_and_query():
    for url in ["https://u:p@api.example/", "https://api.example/?x=1"]:
        with pytest.raises(ConfigError):
            parse({"secrets": {"gh": {"ref": "op://a/b/c", "allow_urls": [url]}}})


# Absolute on this host: a rooted path with no drive is relative to the current drive on
# Windows, which the config rightly refuses there.
GH = os.path.abspath("/bin/gh")


def test_command_requires_absolute_path_and_known_secret():
    secrets = {"gh": {"ref": "op://a/b/c"}}
    with pytest.raises(ConfigError, match="absolute"):
        parse({"secrets": secrets, "commands": {"gh": {"path": "gh"}}})
    with pytest.raises(ConfigError, match="unknown secret"):
        parse({"secrets": secrets, "commands": {"gh": {"path": GH, "env": {"T": "nope"}}}})
    cfg = parse({"secrets": secrets, "commands": {"gh": {"path": GH, "env": {"GH_TOKEN": "gh"}}}})
    assert cfg.commands["gh"].env == {"GH_TOKEN": "gh"}


def test_model_visible_follows_mode():
    secrets = {"a": {"ref": "op://x/y/z"}, "b": {"ref": "op://x/y/w", "model_visible": True}}
    cfg = parse({"secrets": secrets})
    assert not cfg.model_visible(cfg.secrets["a"])
    assert cfg.model_visible(cfg.secrets["b"])
    direct = parse(
        {"security": {"exposure_mode": "direct"}, "secrets": {"a": {"ref": "op://x/y/z"}}}
    )
    assert direct.model_visible(direct.secrets["a"])


def test_load_missing_file_gives_defaults(tmp_path):
    cfg = config.load(tmp_path / "nope.toml")
    assert cfg.runtime.backend == "llamacpp"


def test_windows_batch_files_refused(monkeypatch):
    """Review 2.2: cmd.exe re-parses arguments of .cmd/.bat files (BatBadBut)."""
    import sys as _sys

    monkeypatch.setattr(_sys, "platform", "win32")
    secrets = {"t": {"ref": "op://a/b/c"}}
    for path in ("C:/tools/deploy.cmd", "C:/tools/x.BAT"):
        with pytest.raises(ConfigError, match="cmd.exe"):
            parse({"secrets": secrets, "commands": {"d": {"path": path, "env": {"T": "t"}}}})
    parse(
        {
            "secrets": secrets,
            "commands": {
                "d": {"path": os.path.abspath("/opt/tools/deploy.exe"), "env": {"T": "t"}}
            },
        }
    )


def test_windows_batch_trailing_dots_and_spaces(monkeypatch):
    import sys as _sys

    from mi_bot.config import is_batch_file

    for path in ("C:/t/x.bat.", "C:/t/x.cmd ", "C:/t/X.CmD. ."):
        assert is_batch_file(path, platform="win32")
    assert not is_batch_file("C:/t/x.exe", platform="win32")
    assert not is_batch_file("/t/x.cmd", platform="linux")
    assert _sys.platform  # keep the import used


@pytest.mark.parametrize("name", ["cookie", "issued_1", "issued_x"])
def test_names_mi_uses_internally_are_reserved(name):
    """Round-3 N4: a configured secret must not collide with mi-registered names."""
    with pytest.raises(ConfigError, match="reserved"):
        parse({"secrets": {name: {"ref": "op://a/b/c"}}})


@pytest.mark.parametrize(
    "ref", ["dotenv://relative/.env#TOKEN", "dotenv:///abs/.env", "dotenv:///abs/.env#bad-key"]
)
def test_dotenv_ref_needs_an_absolute_path_and_a_key(ref):
    with pytest.raises(ConfigError, match="dotenv"):
        parse({"secrets": {"tok": {"ref": ref, "allow_urls": ["https://api.example.com/"]}}})


def test_dotenv_ref_parses():
    cfg = parse({"secrets": {"tok": {"ref": "dotenv://~/proj/.env#API_TOKEN"}}})
    assert cfg.secrets["tok"].scheme == "dotenv"


# ---------------------------------------------------------------- [envfiles] (part 2, Q1-Q3)


def _entry(**fields):
    return {"envfiles": {"myapp": {"path": "~/repos/myapp/.env", **fields}}}


def test_envfile_entry_takes_defaults_for_every_key():
    cfg = parse(_entry(description="myapp secrets", allow_urls=["https://api.supabase.com/"]))
    entry = cfg.envfiles["myapp"]
    assert entry.path == "~/repos/myapp/.env"
    assert entry.inject == ("auth",) and entry.auth == "bearer" and entry.confirm is None
    spec = entry.key_spec("STRIPE_KEY")
    assert spec.name == "myapp.STRIPE_KEY"
    assert spec.allow_urls == ("https://api.supabase.com/",)
    assert spec.description == "myapp secrets"
    assert spec.model_visible is False  # never model-visible, in either exposure mode (Q8)
    assert cfg.model_visible(spec) is False
    assert parse({**_entry(), "security": {"exposure_mode": "direct"}}).model_visible(spec) is False


def test_envfile_path_is_required_and_absolute():
    with pytest.raises(ConfigError, match=r"envfiles.myapp.path"):
        parse({"envfiles": {"myapp": {}}})
    with pytest.raises(ConfigError, match=r"envfiles.myapp.path"):
        parse({"envfiles": {"myapp": {"path": "repos/myapp/.env"}}})
    parse({"envfiles": {"myapp": {"path": os.path.abspath("x.env")}}})


def test_envfile_unknown_keys_and_model_visible_are_refused():
    with pytest.raises(ConfigError, match=r"envfiles\.myapp: unknown key"):
        parse(_entry(alow_urls=[]))
    with pytest.raises(ConfigError, match=r"envfiles\.myapp: unknown key"):
        parse(_entry(model_visible=True))  # a key is never model-visible
    with pytest.raises(ConfigError, match=r"envfiles\.myapp\.keys\.A: unknown key"):
        parse(_entry(keys={"A": {"confirm": True}}))  # confirm is per entry
    with pytest.raises(ConfigError, match=r"envfiles\.myapp: unknown key"):
        parse(_entry(name="other"))  # the table's name is its key, NAME in NAME.KEY


@pytest.mark.parametrize("name", ["Myapp", "my.app", "cookie", "overflow", "issued_1", "x" * 33])
def test_envfile_name_follows_the_secret_rule(name):
    import re

    with pytest.raises(ConfigError, match=rf"^envfiles\.{re.escape(name)}:"):
        parse({"envfiles": {name: {"path": "/x/.env"}}})


def test_envfile_name_cannot_be_a_secret_name():
    with pytest.raises(ConfigError, match="envfiles.github"):
        parse(
            {
                "secrets": {"github": {"ref": "op://a/b/c"}},
                "envfiles": {"github": {"path": "/x/.env"}},
            }
        )


def test_envfile_per_key_list_replaces_the_entry_urls():
    cfg = parse(
        _entry(
            allow_urls=["https://api.supabase.com/"],
            keys={"BUNNY_API_KEY": ["https://video.bunnycdn.com/"]},
        )
    )
    entry = cfg.envfiles["myapp"]
    # replaces rather than narrows: Bunny's key can't go to Supabase, and no other key
    # (Stripe's, or one added tomorrow) can go to Bunny
    assert entry.key_spec("BUNNY_API_KEY").allow_urls == ("https://video.bunnycdn.com/",)
    assert entry.key_spec("STRIPE_KEY").allow_urls == ("https://api.supabase.com/",)


def test_envfile_per_key_table_overrides_each_setting():
    cfg = parse(
        _entry(
            allow_urls=["https://api.supabase.com/"],
            keys={
                "BUNNY_API_KEY": {
                    "allow_urls": ["https://video.bunnycdn.com/"],
                    "auth": "header:AccessKey",
                    "inject": ["auth", "body"],
                    "response": "status",
                },
                "DB_PASSWORD": {"auth": "basic", "basic_user": "postgres"},
            },
        )
    )
    bunny = cfg.envfiles["myapp"].key_spec("BUNNY_API_KEY")
    assert bunny.auth == "header:AccessKey" and bunny.inject == ("auth", "body")
    assert bunny.response == "status"
    db = cfg.envfiles["myapp"].key_spec("DB_PASSWORD")
    assert db.auth == "basic" and db.basic_user == "postgres"
    assert db.allow_urls == ("https://api.supabase.com/",)  # a table without URLs keeps them


@pytest.mark.parametrize(
    "fields",
    [
        {"allow_urls": ["http://api.example/"]},  # https only
        {"inject": ["header"]},
        {"auth": "token"},
        {"response": "partial"},
        {"keys": {"1KEY": ["https://a.example/"]}},  # not a variable name
        {"keys": {"A" * 65: ["https://a.example/"]}},  # over 64 characters
        {"keys": {"A": ["http://a.example/"]}},
        {"keys": {"A": {"inject": ["header"]}}},
        {"keys": {"A": "https://a.example/"}},  # a list or a table
        {"keys": {"A": {"alow_urls": []}}},
        {"public_keys": ["not a name"]},
        {"public_keys": "SUPABASE_URL"},
    ],
)
def test_envfile_settings_are_checked_like_a_secrets(fields):
    with pytest.raises(ConfigError, match="envfiles.myapp"):
        parse(_entry(**fields))


def test_envfile_keys_needn_t_be_in_the_file_at_load(tmp_path):
    # the file is read at task time, so it needn't even exist now
    cfg = parse(
        {
            "envfiles": {
                "myapp": {
                    "path": str(tmp_path / "missing.env"),
                    "keys": {"LATER": ["https://a.example/"]},
                    "public_keys": ["SUPABASE_URL"],
                }
            }
        }
    )
    assert cfg.envfiles["myapp"].public_keys == ("SUPABASE_URL",)


def test_command_env_may_name_an_envfile_key():
    psql = sys.executable  # any absolute path, on every OS
    cfg = parse(
        {
            **_entry(),
            "commands": {"psql": {"path": psql, "env": {"PGPASSWORD": "myapp.DB_PASSWORD"}}},
        }
    )
    assert cfg.commands["psql"].env == {"PGPASSWORD": "myapp.DB_PASSWORD"}
    for bad in ("nope.DB_PASSWORD", "myapp.1BAD", "myapp.", "myapp"):
        with pytest.raises(ConfigError, match="commands.psql.env"):
            parse({**_entry(), "commands": {"psql": {"path": psql, "env": {"P": bad}}}})


def test_template_has_a_commented_envfiles_example():
    text = config.render_template()
    assert "# [envfiles." in text
    parse(tomllib.loads(text))


@pytest.mark.skipif(os.name != "posix", reason="the README's paths are POSIX paths")
def test_every_toml_block_in_the_docs_parses():
    import re
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    pages = [root / "README.md", *(root / "docs").glob("*.md")]  # an sdist has only the first
    blocks = {page.name: re.findall(r"^```toml\n(.*?)^```", page.read_text(encoding="utf-8"), re.S | re.M)
              for page in pages}  # fmt: skip
    assert blocks["README.md"] and (len(pages) == 1 or blocks["configuration.md"])
    for page, found in blocks.items():
        for block in found:
            try:
                parse(tomllib.loads(block))
            except (ConfigError, tomllib.TOMLDecodeError) as exc:
                pytest.fail(f"{page}: {exc}\n{block}")


def test_a_dotenv_secret_cannot_name_a_key_of_an_entrys_file(tmp_path):
    # both would offer the key: the entry's URLs and confirm would bypass the secret's
    env = tmp_path / ".env"
    link = tmp_path / "link.env"
    link.symlink_to(env)
    for ref in (f"dotenv://{env}#STRIPE_KEY", f"dotenv://{link}#OTHER"):
        with pytest.raises(ConfigError, match=r"secrets.stripe.ref: .*envfiles.app"):
            parse(
                {
                    "secrets": {"stripe": {"ref": ref, "allow_urls": ["https://api.stripe.com/"]}},
                    "envfiles": {"app": {"path": str(env)}},
                }
            )
    parse(
        {
            "secrets": {"stripe": {"ref": f"dotenv://{tmp_path}/other.env#STRIPE_KEY"}},
            "envfiles": {"app": {"path": str(env)}},
        }
    )


def test_two_entries_cannot_name_one_file(tmp_path):
    env = tmp_path / ".env"
    link = tmp_path / "link.env"
    link.symlink_to(env)
    for other in (env, link):
        with pytest.raises(ConfigError, match=r"envfiles.prod.path: .*envfiles.dev"):
            parse(
                {
                    "envfiles": {
                        "dev": {"path": str(env)},
                        "prod": {"path": str(other), "confirm": True},
                    }
                }
            )


def test_envfile_parse_leaves_its_input_alone():
    raw = _entry(keys={"A": {"allow_urls": ["https://a.example/"]}})
    parse(raw)
    assert raw["envfiles"]["myapp"]["keys"]["A"]["allow_urls"] == ["https://a.example/"]


def _case_insensitive(directory) -> bool:
    probe = directory / "CaseProbe"
    probe.write_text("")
    try:
        return (directory / "caseprobe").exists()
    finally:
        probe.unlink()


def test_same_file_by_name_only_when_neither_exists(tmp_path):
    from mi_bot.config import same_file

    # neither there yet: one directory, the name in any case, as a case-insensitive disk sees it
    assert same_file(tmp_path / ".env", tmp_path / ".ENV")
    assert not same_file(tmp_path / ".env", tmp_path / "other.env")
    (tmp_path / ".env").write_text("A=1\n")
    if _case_insensitive(tmp_path):
        assert same_file(tmp_path / ".env", tmp_path / ".ENV")  # one file, by identity
    else:
        assert not same_file(tmp_path / ".env", tmp_path / ".ENV")  # two files here


@pytest.mark.skipif(os.name != "posix", reason="Windows' realpath resolves case itself")
def test_same_file_on_a_case_sensitive_disk_keeps_case_variants_apart(tmp_path, monkeypatch):
    # simulated, so it runs on a Mac too: .ENV is not there beside an existing .env
    import os

    from mi_bot.config import same_file

    (tmp_path / ".env").write_text("A=1\n")
    real_exists, real_samefile = os.path.exists, os.path.samefile

    def exists(path):
        return not str(path).endswith(".ENV") and real_exists(path)

    def samefile(a, b):
        if str(a).endswith(".ENV") or str(b).endswith(".ENV"):
            raise FileNotFoundError(2, "No such file")
        return real_samefile(a, b)

    monkeypatch.setattr(os.path, "exists", exists)
    monkeypatch.setattr(os.path, "samefile", samefile)
    assert not same_file(tmp_path / ".env", tmp_path / ".ENV")


@pytest.mark.skipif(os.name != "posix", reason="Windows maps ~user to a sibling home")
def test_a_home_that_cannot_be_found_is_a_config_error():
    # pathlib raises RuntimeError for ~nosuchuser; the config must name the field instead
    with pytest.raises(ConfigError, match=r"envfiles.app.path"):
        parse({"envfiles": {"app": {"path": "~nosuchuser-mi-test/repos/app/.env"}}})
    with pytest.raises(ConfigError, match=r"secrets.x.ref"):
        parse({"secrets": {"x": {"ref": "dotenv://~nosuchuser-mi-test/.env#K"}}})


def test_a_secret_or_command_table_cannot_rename_itself():
    # {"name": name, **raw} let `name = "y"` in [secrets.x] make the secret y, keyed as x
    with pytest.raises(ConfigError, match=r"secrets\.gh: unknown key"):
        parse({"secrets": {"gh": {"ref": "op://a/b/c", "name": "other"}}})
    with pytest.raises(ConfigError, match=r"commands\.tool: unknown key"):
        parse({"commands": {"tool": {"path": sys.executable, "name": "other"}}})


# ------------------------------------------------ [commands.*] env_file (part 3, S1-S3)

TOOL = sys.executable  # any absolute path, on every OS


def _with_command(**command):
    return {**_entry(), "commands": {"sync": {"path": TOOL, **command}}}


def test_a_command_takes_an_entry_over_stdin_or_as_variables():
    from mi_bot.config import EnvFileUse

    cfg = parse(_with_command(env_file={"file": "myapp", "via": "stdin"}))
    assert cfg.commands["sync"].env_file == EnvFileUse("myapp", "stdin", None)
    cfg = parse(_with_command(env_file={"file": "myapp", "via": "env"}))
    assert cfg.commands["sync"].env_file == EnvFileUse("myapp", "env", None)  # every key
    cfg = parse(_with_command(env_file={"file": "myapp", "via": "env", "keys": ["A", "B"]}))
    assert cfg.commands["sync"].env_file.keys == ("A", "B")
    assert parse(_with_command()).commands["sync"].env_file is None


@pytest.mark.parametrize(
    ("env_file", "match"),
    [
        ("myapp", "must be a table"),
        (
            {"file": "myapp", "via": "stdin", "path": "x"},
            r"env_file: unknown key\(s\) \['path'\]",
        ),
        ({"file": "nope", "via": "stdin"}, r"env_file\.file"),
        ({"via": "stdin"}, r"env_file\.file"),
        ({"file": ["myapp"], "via": "stdin"}, r"env_file\.file"),
        ({"file": "myapp"}, r"env_file\.via"),
        ({"file": "myapp", "via": "path"}, r"env_file\.via"),
        ({"file": "myapp", "via": "none"}, r"env_file\.via"),
        ({"file": "myapp", "via": "stdin", "keys": ["A"]}, r"env_file\.keys"),
        ({"file": "myapp", "via": "env", "keys": []}, r"env_file\.keys"),
        ({"file": "myapp", "via": "env", "keys": "A"}, r"env_file\.keys"),
        ({"file": "myapp", "via": "env", "keys": ["1BAD"]}, r"env_file\.keys"),
        ({"file": "myapp", "via": "env", "keys": ["A-B"]}, r"env_file\.keys"),
    ],
)
def test_a_commands_env_file_is_checked(env_file, match):
    with pytest.raises(ConfigError, match=match):
        parse(_with_command(env_file=env_file))


@pytest.mark.parametrize(
    "key",
    ["PATH", "path", "HOME", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "SystemRoot",
     "PATHEXT", "LD_PRELOAD", "ld_library_path", "DYLD_INSERT_LIBRARIES", "MY_LOG", "GH_TOKEN"],
)  # fmt: skip
def test_a_listed_key_may_not_replace_a_variable_mi_sets(key):
    command = {"pass_env": ["MY_LOG"], "env": {"GH_TOKEN": "myapp.TOKEN"}}
    with pytest.raises(ConfigError, match=r"env_file\.keys.*mi sets"):
        parse(_with_command(**command, env_file={"file": "myapp", "via": "env", "keys": [key]}))
    # the same key is fine over stdin, where it names no variable
    parse(_with_command(**command, env_file={"file": "myapp", "via": "stdin"}))


def test_the_env_file_placeholder_goes_with_stdin_only(monkeypatch):
    monkeypatch.setattr(sys, "platform", "darwin")  # where /dev/stdin exists, on every runner
    stdin = {"file": "myapp", "via": "stdin"}
    cfg = parse(
        _with_command(args_prefix=["secrets", "set", "--env-file", "{env_file}"], env_file=stdin)
    )
    assert cfg.commands["sync"].args_prefix[-1] == "{env_file}"
    parse(_with_command(args_prefix=["--env-file={env_file}"], env_file=stdin))
    for env_file in (None, {"file": "myapp", "via": "env"}):
        extra = {"env_file": env_file} if env_file else {}
        with pytest.raises(ConfigError, match=r"args_prefix.*\{env_file\}"):
            parse(_with_command(args_prefix=["--env-file", "{env_file}"], **extra))
    monkeypatch.setattr(sys, "platform", "win32")
    with pytest.raises(ConfigError, match=r"args_prefix.*Windows"):
        parse(_with_command(args_prefix=["{env_file}"], env_file=stdin))


def test_template_has_a_commented_env_file_example():
    text = config.render_template()
    assert "# env_file = {" in text
    parse(tomllib.loads(text))


# ------------------------------------------------ [commands.*] stdin and confirm (push-one-secret)


def _with_stdin(**command):
    secrets = {"railway": {"ref": "keychain://mi/railway"}}
    return {**_with_command(**command), "secrets": secrets}


def test_stdin_names_one_secret_and_turns_confirm_on():
    # P1, P3: an env-file key or a [secrets] name; confirm defaults on with stdin
    for name in ("myapp.ANTHROPIC_API_KEY", "railway"):
        command = parse(_with_stdin(stdin=name)).commands["sync"]
        assert command.stdin == name and command.confirm is True
    command = parse(_with_stdin()).commands["sync"]
    assert command.stdin is None and command.confirm is False  # as before


def test_real_home_is_off_unless_set_and_turns_confirm_on():
    # the CLI's own login (spec, "Changed after approval"): every login under the home
    command = parse(_with_stdin()).commands["sync"]
    assert command.real_home is False and command.confirm is False
    command = parse(_with_stdin(real_home=True)).commands["sync"]
    assert command.real_home is True and command.confirm is True
    command = parse(_with_stdin(real_home=True, confirm=False)).commands["sync"]
    assert command.confirm is False
    with pytest.raises(ConfigError, match=r"commands\.sync\.real_home"):
        parse(_with_stdin(real_home="yes"))


def test_confirm_can_be_set_either_way():
    assert parse(_with_stdin(stdin="railway", confirm=False)).commands["sync"].confirm is False
    assert parse(_with_stdin(confirm=True)).commands["sync"].confirm is True
    with pytest.raises(ConfigError, match=r"commands\.sync\.confirm"):
        parse(_with_stdin(confirm="yes"))


@pytest.mark.parametrize(
    ("stdin", "match"),
    [
        (["myapp.A"], r"stdin: must name one secret"),  # one value only
        (["myapp.A", "myapp.B"], r"stdin: must name one secret"),
        ("", r"stdin: must name one secret"),
        (3, r"stdin: must name one secret"),
        ({}, r"stdin: must name one secret"),  # a table needs its prompt (P2)
        ("nope", r"stdin: unknown secret 'nope'"),
        ("myapp", r"stdin: unknown secret 'myapp'"),  # the entry, not one key
        ("other.KEY", r"stdin: 'other.KEY' is not an \[envfiles\] entry's NAME.KEY"),
        ("myapp.1BAD", r"stdin: 'myapp.1BAD' is not an \[envfiles\] entry's NAME.KEY"),
    ],
)
def test_a_commands_stdin_is_checked(stdin, match):
    with pytest.raises(ConfigError, match=match):
        parse(_with_stdin(stdin=stdin))


def test_stdin_prompt_takes_a_typed_value_under_a_variable_name():
    # P2: the label is the key the value goes to, as the dialog shows it
    command = parse(_with_stdin(stdin={"prompt": "ANTHROPIC_API_KEY"})).commands["sync"]
    assert command.stdin is None and command.stdin_prompt == "ANTHROPIC_API_KEY"
    assert command.confirm is True  # P3: the value dialog is the confirmation
    assert parse(_with_stdin(stdin="railway")).commands["sync"].stdin_prompt is None


@pytest.mark.parametrize(
    ("stdin", "match"),
    [
        ({"prompt": "1BAD"}, r"stdin\.prompt: .* variable name"),
        ({"prompt": "has space"}, r"stdin\.prompt: .* variable name"),
        ({"prompt": "K" * 65}, r"stdin\.prompt: .* variable name"),
        ({"prompt": ""}, r"stdin\.prompt: .* variable name"),
        ({"prompt": 3}, r"stdin\.prompt: .* variable name"),
        ({"prompt": "KEY", "label": "x"}, r"stdin: unknown key\(s\) \['label'\]"),  # any other key
        ({"secret": "railway"}, r"stdin: unknown key\(s\) \['secret'\]"),
    ],
)
def test_a_stdin_prompt_is_checked(stdin, match):
    with pytest.raises(ConfigError, match=match):
        parse(_with_stdin(stdin=stdin))


def test_a_stdin_prompt_cannot_turn_its_dialog_off():
    # the value dialog asks before each run: confirm = false would say it doesn't
    with pytest.raises(ConfigError, match=r"commands\.sync\.confirm: .*prompt"):
        parse(_with_stdin(stdin={"prompt": "KEY"}, confirm=False))
    assert parse(_with_stdin(stdin={"prompt": "KEY"}, confirm=True)).commands["sync"].confirm


def test_stdin_and_an_env_file_on_stdin_are_refused_together():
    with pytest.raises(ConfigError, match=r"stdin: .*env_file .*stdin"):
        parse(_with_stdin(stdin="railway", env_file={"file": "myapp", "via": "stdin"}))
    with pytest.raises(ConfigError, match=r"stdin: .*env_file .*stdin"):
        parse(_with_stdin(stdin={"prompt": "K"}, env_file={"file": "myapp", "via": "stdin"}))
    both = _with_stdin(stdin="railway", env_file={"file": "myapp", "via": "env", "keys": ["A"]})
    assert parse(both).commands["sync"].env_file.via == "env"


@pytest.mark.skipif(os.name != "posix", reason="the example's path is a POSIX path")
def test_the_template_railway_example_parses_uncommented():
    # P16: the example works as written, once its comment marks are taken off
    text = config.render_template()
    start = text.index("# [commands.railway_anthropic_key]")
    block = text[start : text.index("# confirm = true", start)]
    block += text[text.index("# confirm = true", start) :].split("\n", 1)[0]
    toml = "\n".join(line[2:] for line in block.split("\n") if line.startswith("# "))
    cfg = parse({**tomllib.loads(toml), **_entry()})
    command = cfg.commands["railway_anthropic_key"]
    assert command.stdin == "myapp.ANTHROPIC_API_KEY" and command.confirm is True
    assert command.real_home is True and command.env == {}  # the operator's own login
    prefix = command.args_prefix
    assert prefix[prefix.index("--project") + 1] == "PROJECT_ID"  # mi's cwd is never linked
    assert prefix[-1] == "--service"  # the model gives only the service
    assert "logos" not in text  # the public template names no private project (#31)


@pytest.mark.parametrize("section", ["runtime", "security", "limits", "tools", "server", "secrets",
                                     "commands", "envfiles", "stores"])  # fmt: skip
@pytest.mark.parametrize("value", [[], [1], 1, "x"], ids=str)
def test_a_section_that_isnt_a_table_is_a_config_error(section, value):
    with pytest.raises(ConfigError, match=f"{section}: must be a table"):
        parse({section: value})


@pytest.mark.parametrize("section, key", [("secrets", "ref"), ("commands", "path"),
                                          ("envfiles", "path")])  # fmt: skip
def test_an_entry_without_what_it_needs_is_a_config_error(section, key):
    with pytest.raises(ConfigError, match=rf"{section}\.a\.{key}"):
        parse({section: {"a": {}}})
    for value in (1, "x", []):
        with pytest.raises(ConfigError, match=rf"{section}\.a: must be a table"):
            parse({section: {"a": value}})


def test_a_file_that_isnt_text_is_a_config_error(tmp_path):
    (tmp_path / "config.toml").write_bytes(b"\xff\xfe")
    with pytest.raises(ConfigError, match="UTF-8"):
        load(tmp_path / "config.toml")
