from mi_bot.tools.base import Tool


class EchoTool(Tool):
    name = "echo_text"
    description = "Echo text back."
    accepts_secrets = False

    def schema(self, catalog):
        return {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}

    def run(self, args, ctx):
        return {"echo": args["text"]}


class BadSchemaTool(EchoTool):
    name = "bad_schema"

    def schema(self, catalog):
        return {"type": "object", "patternProperties": {}}


NOT_A_TOOL = object()
