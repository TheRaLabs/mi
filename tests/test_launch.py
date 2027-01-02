"""How `mi mcp` starts: with nothing of the CLI, and with all that a call will need."""

import ast
import io
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

import mi_bot
from mi_bot import launch
from mi_bot.config import parse
from mi_bot.mcp import stdio
from mi_bot.service import Service

SRC = Path(mi_bot.__file__).parent.parent
LIST = {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
HELLO = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-06-18", "capabilities": {}}}  # fmt: skip


def _file(module):
    path = SRC.joinpath(*module.split("."))
    path = path / "__init__.py" if path.is_dir() else path.with_suffix(".py")
    return path if path.exists() else None


def _needed(*start):
    """Every module of mi's that these import, at the top or in a function, and so on."""
    found, left = set(), list(start)
    while left:
        module = left.pop()
        if module in found or (path := _file(module)) is None:
            continue
        found.add(module)
        if module == "mi_bot.cli":  # what it imports for a command is none of a call's
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("mi_bot"):
                left += [node.module, *(f"{node.module}.{name.name}" for name in node.names)]
            elif isinstance(node, ast.Import):
                left += [name.name for name in node.names if name.name.startswith("mi_bot")]
    return found


def _imported(*args, **run):
    """What a mi of its own imported, by Python's own account of it."""
    done = subprocess.run([sys.executable, "-X", "importtime", "-m", "mi_bot", *args],
                          capture_output=True, text=True, timeout=120, **run)  # fmt: skip
    assert done.returncode == 0, done.stderr[-2000:]
    return {line.rpartition("|")[2].strip() for line in done.stderr.splitlines() if line.startswith("import time:")}  # fmt: skip


def test_an_agents_mi_starts_with_no_command():
    had = _imported("mcp", input=json.dumps(HELLO) + "\n")
    assert "mi_bot.service" in had and {"mi_bot.cli", "argparse"}.isdisjoint(had)


def test_once_it_has_listed_its_tools_it_has_all_that_a_call_will_need():
    """What it lacked would come from another version, once mi is upgraded under an open session."""
    had = _imported("mcp", input="".join(json.dumps(message) + "\n" for message in (HELLO, LIST)))
    needed = _needed("mi_bot.launch", "mi_bot.mcp.stdio", "mi_bot.service")
    assert "mi_bot.mailing" in needed and needed - had == set()
    assert [name for name in had if re.fullmatch(r"mi_bot\.\w+cli", name)] == []


def test_the_agent_has_its_tools_before_the_rest_is_imported():
    out, when = io.BytesIO(), []
    messages = (HELLO, LIST, LIST, {"jsonrpc": "2.0", "id": 3, "method": "ping"})
    said = b"".join(json.dumps(message).encode() + b"\n" for message in messages)
    service = Service(parse({}), stores={})
    stdio.serve(service, io.BytesIO(said), out, listed=lambda: when.append(len(out.getvalue().splitlines())))  # fmt: skip
    assert when == [2]  # once, when both answers were written
    assert len(out.getvalue().splitlines()) == 4


CALL = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_secrets"}}


@pytest.mark.parametrize(
    "first", [CALL, [CALL], [LIST]], ids=["a call", "a batch", "a list in one"]
)
def test_an_agent_that_doesnt_list_them_alone_has_the_rest_before_its_first_call(first):
    """It may know them from before. And the older protocol has batches."""
    when, said = [], b"".join(json.dumps(m).encode() + b"\n" for m in (HELLO, first, LIST))
    out = io.BytesIO()
    stdio.serve(Service(parse({}), stores={}), io.BytesIO(said), out, listed=lambda: when.append(len(out.getvalue().splitlines())))  # fmt: skip
    assert when == [1] and len(out.getvalue().splitlines()) == 3


def test_mi_mcp_with_an_option_before_it_is_the_same_server(tmp_path):
    (tmp_path / "other.toml").write_text('[secrets.k]\nref = "op://a/b/c"\n')
    ask = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_secrets"}}
    done = subprocess.run([sys.executable, "-m", "mi_bot", "--config", str(tmp_path / "other.toml"), "mcp"],
                          input=json.dumps(ask) + "\n", capture_output=True, text=True, timeout=120)  # fmt: skip
    data = json.loads(done.stdout)["result"]["structuredContent"]["data"]
    assert [secret["name"] for secret in data["secrets"]] == ["k"]


def test_a_folder_it_cant_write_in_is_said_in_words(capsys):
    def shut():
        raise PermissionError(13, "Permission denied", "/x/y")

    assert launch.run(shut) == 1
    said = capsys.readouterr().err
    assert said.startswith("mi: /x/y: ") and "MI_HOME" in said and "Traceback" not in said
