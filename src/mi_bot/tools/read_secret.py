"""read_secret: show the model a secret it is allowed to see.

Only secrets that are model-visible appear in this tool's enum: every secret in `direct`
mode, and in `reference` mode only those with `model_visible = true` (e.g. a username).
The value is registered with the scrubber, so it never leaves in a result.
"""

from __future__ import annotations

from typing import Any

from mi_bot.tools.base import Catalog, Tool, ToolContext, ToolError


class ReadSecret(Tool):
    name = "read_secret"
    description = "Read the value of a secret you are allowed to see."
    accepts_secrets = True

    def available(self, catalog: Catalog) -> bool:
        return bool(catalog.visible)

    def schema(self, catalog: Catalog) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {"name": {"enum": sorted(catalog.visible)}},
            "required": ["name"],
            "additionalProperties": False,
        }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        name = args["name"]
        spec = ctx.policy.spec(name)
        if not ctx.config.model_visible(spec):
            raise ToolError("not_visible", "this secret is not visible to the model")
        if ctx.broker is None:
            raise ToolError("no_secrets", "this tool cannot receive secrets")
        return {"name": name, "value": ctx.broker.get(name, self.name, "model")}
