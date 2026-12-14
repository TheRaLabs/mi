from importlib.metadata import EntryPoint

import pytest

import mi_bot.tools as tools_mod
from mi_bot.tools import PluginError, load_tools


@pytest.fixture
def fake_entry_points(monkeypatch):
    eps = [
        EntryPoint("echo", "fakes.plugin:EchoTool", "mi_bot.tools"),
        EntryPoint("bad", "fakes.plugin:BadSchemaTool", "mi_bot.tools"),
        EntryPoint("notatool", "fakes.plugin:NOT_A_TOOL", "mi_bot.tools"),
    ]
    monkeypatch.setattr(
        tools_mod, "entry_points", lambda group: [e for e in eps if e.group == group]
    )


def test_installed_plugins_do_not_load_unless_enabled(fake_entry_points):
    assert "echo_text" not in load_tools(())


def test_enabled_plugin_loads_with_schema_and_secret_flag(fake_entry_points):
    tools = load_tools(("echo",))
    assert "echo_text" in tools and tools["echo_text"].accepts_secrets is False
    assert {"http_request", "fill_form", "run_command", "read_secret", "inspect_form"} <= set(tools)


@pytest.mark.parametrize(
    "name, match", [("bad", "unsupported"), ("notatool", "Tool"), ("missing", "not installed")]
)
def test_bad_plugins_rejected(fake_entry_points, name, match):
    with pytest.raises((PluginError, Exception), match=match):
        load_tools((name,))


def test_builtin_tools_declare_secrets():
    tools = load_tools(())
    assert tools["http_request"].accepts_secrets and tools["run_command"].accepts_secrets
    assert not tools["inspect_form"].accepts_secrets
