import os
import tomllib

import pytest

from mi_bot import config
from mi_bot.config import ConfigError, parse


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
