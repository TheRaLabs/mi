"""Built-in tools and opt-in plugins.

Plugins are discovered from the `mi_bot.tools` entry-point group but load only when
named in `[tools] enabled_plugins`; installing a package is not enough to give it access.
A plugin entry point must resolve to a Tool instance or a zero-argument factory.
"""

from __future__ import annotations

from importlib.metadata import entry_points

from mi_bot.schema import check_schema
from mi_bot.tools.base import Catalog, Tool, ToolContext, ToolError
from mi_bot.tools.envfile import EnvFileTool
from mi_bot.tools.forms import FillForm, InspectForm
from mi_bot.tools.http_request import HttpRequest
from mi_bot.tools.read_secret import ReadSecret
from mi_bot.tools.run_command import RunCommand

RESERVED = {"finish", "refuse", "ask_user"}

__all__ = ["Catalog", "Tool", "ToolContext", "ToolError", "builtin_tools", "load_tools"]


def builtin_tools() -> list[Tool]:
    return [HttpRequest(), InspectForm(), FillForm(), RunCommand(), ReadSecret(), EnvFileTool()]


class PluginError(Exception):
    pass


def load_plugins(enabled: tuple[str, ...], group: str = "mi_bot.tools") -> list[Tool]:
    if not enabled:
        return []
    found = {ep.name: ep for ep in entry_points(group=group)}
    tools = []
    for name in enabled:
        if name not in found:
            raise PluginError(f"plugin {name!r} is enabled in config but not installed")
        obj = found[name].load()
        tool = obj() if callable(obj) and not isinstance(obj, Tool) else obj
        if not isinstance(tool, Tool):
            raise PluginError(f"plugin {name!r} does not provide a Tool")
        tools.append(tool)
    return tools


def validate_tool(tool: Tool, sample: Catalog) -> None:
    if not tool.name or tool.name in RESERVED or not tool.name.replace("_", "").isalnum():
        raise PluginError(f"invalid tool name {tool.name!r}")
    if not isinstance(tool.accepts_secrets, bool):
        raise PluginError(f"{tool.name}: accepts_secrets must be declared")
    check_schema(tool.schema(sample))


def load_tools(enabled_plugins: tuple[str, ...] = ()) -> dict[str, Tool]:
    tools = builtin_tools() + load_plugins(enabled_plugins)
    sample = Catalog({}, set(), {})
    out: dict[str, Tool] = {}
    for tool in tools:
        validate_tool(tool, sample)
        if tool.name in out:
            raise PluginError(f"duplicate tool name {tool.name!r}")
        out[tool.name] = tool
    return out
