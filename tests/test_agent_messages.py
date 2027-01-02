"""What mi tells an agent, where real agents went wrong without it (docs/sdlc/agent-answers/spec.md; 106 runs on
2027-01-02). Each of these says what to do next."""

import json
import os
import sys
import threading
from pathlib import Path

import pytest
from test_call_api import call, key, web  # noqa: F401 - web is a fixture
from test_mcp import rpc
from test_request_secret import NEW, keychain, make, user  # noqa: F401 - fixtures
from test_with import lend, site  # noqa: F401 - fixtures

from fakes.site import service
from mi_bot import config, withcli
from mi_bot.config import parse
from mi_bot.mcp import protocol, stdio
from mi_bot.mcp.protocol import Dispatcher, Session
from mi_bot.paths import ensure_private_dir, get_paths
from mi_bot.service import Service

NOWHERE = str(
    Path(sys.executable).parent / "nowhere" / ".env"
)  # an absolute path, as this system writes one
keychains = pytest.mark.skipif(os.name != "posix", reason="POSIX fake keychain tools")
MAIN = 12_463  # characters of tools/list on 2027-01-02, which every session of an agent pays for


def listed(svc):
    return [
        tool["name"]
        for tool in Dispatcher(svc).handle(rpc("tools/list"), Session())["result"]["tools"]
    ]


# -------------------------------------------------------------------------- scripts


def secrets(**kw):
    return {name: {"ref": f"keychain://mi/{name}", **spec} for name, spec in kw.items()}


def test_an_agent_learns_how_the_user_turns_scripts_on():
    """4 of 4 told the user to export the key."""
    svc = Service(parse({"secrets": secrets(a={"allow_urls": ["https://a.test/"]}, b={"allow_urls": ["https://b.test/"], "scripts": True},
                                            form={"allow_urls": ["https://c.test/"], "inject": ["form"]}, nowhere={})}), stores={})  # fmt: skip
    data = svc.list_secrets()["data"]
    assert data["no_scripts_with"] == [
        "a"
    ]  # the last two can't be for scripts whatever the user writes
    assert (
        "`scripts = true` under [secrets.NAME]" in data["to_allow_scripts"]
        and "never tell them to put a key in a shell" in data["to_allow_scripts"]
    )
    on = Service(
        parse({"secrets": secrets(b={"allow_urls": ["https://b.test/"], "scripts": True})}),
        stores={},
    )
    assert "to_allow_scripts" not in on.list_secrets()["data"]


def test_an_env_file_has_a_section_and_a_command_of_its_own():
    file = {"app": {"path": NOWHERE, "allow_urls": ["https://x.test/"]}}
    said = Service(parse({"envfiles": file}), stores={}).list_secrets()["data"]["to_allow_scripts"]
    assert (
        "[envfiles.NAME]" in said
        and "with NAME.KEY -- COMMAND" in said
        and "[secrets." not in said
        and "with NAME -- " not in said
    )
    both = Service(
        parse({"envfiles": file, "secrets": secrets(a={"allow_urls": ["https://a.test/"]})}),
        stores={},
    )
    said = both.list_secrets()["data"]["to_allow_scripts"]
    assert (
        "[envfiles.NAME]" in said
        and "[secrets.NAME]" in said
        and "with NAME -- " in said
        and "with NAME.KEY -- " in said
    )


def test_but_not_where_they_would_be_of_no_use():
    off = parse(
        {
            "secrets": secrets(a={"allow_urls": ["https://a.test/"]}),
            "security": {"agent_call_api": False},
        }
    )
    assert "to_allow_scripts" not in Service(off, stores={}).list_secrets()["data"]


def test_an_agent_is_told_to_send_to_mis_address():
    """3 of 4 sent the made-up key to the site itself."""
    svc = Service(parse({"secrets": secrets(
        openai={"allow_urls": ["POST https://api.openai.com/v1/"], "scripts": True}, bill={"allow_urls": ["GET https://api.bill.test/v1/"], "scripts": True},
    ), "envfiles": {"app": {"path": NOWHERE, "allow_urls": ["https://x.test/"], "scripts": True}}}), stores={})  # fmt: skip
    bill, openai, app = (item["script_sends_to"] for item in svc.list_secrets()["data"]["secrets"])
    assert openai.startswith(
        "$OPENAI_BASE_URL in place of https://api.openai.com/v1, with $OPENAI_API_KEY as the key"
    )
    assert bill.startswith(
        "$MI_BILL_API in place of https://api.bill.test/v1, with $MI_BILL_KEY as the key"
    )
    assert (
        app.startswith("$MI_APP_KEY_API in place of the site, with $KEY")
        and "refuses that key" in bill
    )


def test_git_needs_no_address_from_the_agent():
    """mi gives it that in its own settings (#108)."""
    repository, api = "https://git.test/o/r.git", "GET https://git.test/api/"
    svc = Service(
        parse(
            {
                "secrets": secrets(
                    a={"allow_urls": [repository], "scripts": True},
                    b={"allow_urls": [repository, api], "scripts": True},
                )
            }
        ),
        stores={},
    )
    alone, both = svc.list_secrets()["data"]["secrets"]
    assert alone["for_scripts"].endswith("-- git push") and "script_sends_to" not in alone
    assert both["for_scripts"].endswith("-- git push") and "script_sends_to" in both


def test_a_script_has_the_address_with_the_path_the_key_may_go_to(lend):  # noqa: F811
    """MI_K_URL has no /v1, and two agents left it out."""
    lent = lend()
    path = lent.specs["k"].allow_urls[0].split("://")[1].partition("/")[2].rstrip("/")
    env = withcli.environment(lent, ["A={api}/x", "B={api:k}"], {})
    assert env["MI_K_API"] == (f"{env['MI_K_URL']}/{path}" if path else env["MI_K_URL"])
    assert env["A"] == env["MI_K_API"] + "/x" and env["B"] == env["MI_K_API"]


@pytest.mark.parametrize("entry, path", [
    ("https://a.test/v1/", "/v1"), ("GET https://a.test/v1", "/v1"), ("https://a.test/", ""), ("GRAPHQL-READ https://a.test/graphql", "/graphql"),
])  # fmt: skip
def test_whatever_the_first_address_is(lend, entry, path):  # noqa: F811
    lent = lend(
        ["o"], others={"o": {"ref": "keychain://mi/o", "scripts": True, "allow_urls": [entry]}}
    )
    assert withcli.environment(lent, [], {})["MI_O_API"] == f"{lent.base}/a.test{path}"


# ---------------------------------------------------------------- the list of tools


def test_a_tool_that_cant_work_isnt_listed():
    svc = Service(parse({}), stores={})
    assert {"run_task", "call_command"}.isdisjoint(listed(svc))
    with_one = Service(parse({"commands": {"x": {"path": sys.executable}}}), stores={})
    assert "call_command" in listed(with_one)
    assert "run_task" in listed(service())  # it has a model


@pytest.mark.parametrize(
    "text",
    [
        "[]",
        "{}",
        '{"models": 5}',
        '{"llama": [], "models": {}}',
        '{"models": {"x": {}}, "default_model": "x"}',
        "no json",
        "null",
    ],
)
def test_a_broken_list_of_what_is_installed_costs_no_other_tool(text):
    get_paths().data_dir.mkdir(parents=True)
    get_paths().installed_manifest.write_text(text)
    names = listed(Service(parse({"runtime": {"llama_server": sys.executable}}), stores={}))
    assert "call_api" in names and "run_task" not in names


@pytest.mark.skipif(
    os.name != "posix" or os.geteuid() == 0, reason="POSIX modes, which root doesn't mind"
)
def test_nor_does_a_model_in_a_folder_mi_may_not_look_into(tmp_path):
    shut = tmp_path / "shut"
    shut.mkdir()
    svc = Service(parse({"runtime": {"llama_server": str(shut / "llama-server")}}), stores={})
    shut.chmod(0)
    try:
        assert "call_api" in listed(svc) and "run_task" not in listed(svc)
    finally:
        shut.chmod(0o700)


def test_an_agent_hears_of_a_tool_that_works_by_now(tmp_path):
    """It may have been connected before the user ran `mi init`, or added a command."""
    ensure_private_dir(get_paths().config_dir)
    file = get_paths().config_file
    file.write_text("[secrets]\n")
    svc = Service(config.load(), stores={})
    answers = []

    class In:
        """One message after the other, each once the last is answered."""

        def __iter__(self):
            for n, (method, params) in enumerate([("initialize", {"protocolVersion": "2025-06-18"}), ("tools/list", {}),
                                                  ("tools/call", {"name": "list_secrets"}), ("tools/call", {"name": "list_secrets"}),
                                                  ("tools/call", {"name": "list_secrets"})]):  # fmt: skip
                if n == 3:
                    file.write_text(f"[commands.x]\npath = {json.dumps(sys.executable)}\n")
                there.clear()
                yield json.dumps(rpc(method, params, id=n)).encode() + b"\n"
                assert there.wait(20)
                done.wait(0.3)

    there, done = threading.Event(), threading.Event()

    class Out:
        def write(self, data):
            answers.append(json.loads(data))
            if "id" in answers[-1]:
                there.set()

        def flush(self):
            pass

    stdio.serve(svc, In(), Out())
    assert answers[0]["result"]["capabilities"] == {"tools": {"listChanged": True}}
    said = [a.get("method") or a["id"] for a in answers]
    assert said == [0, 1, 2, 3, "notifications/tools/list_changed", 4]


def test_over_http_mi_doesnt_promise_to_say_so():
    reply = Dispatcher(Service(parse({}), stores={})).handle(
        rpc("initialize", {}), Session(), transport="http"
    )
    assert reply["result"]["capabilities"] == {"tools": {"listChanged": False}}


def test_the_descriptions_dont_grow():
    usual = [
        t
        for t in protocol.TOOLS
        if t["name"]
        not in (
            "query_db",
            "read_mail",
            "draft_mail",
            "envfile_compare",
            "envfile_copy",
            "envfile_move",
        )
    ]
    assert len(json.dumps(usual, ensure_ascii=False, separators=(",", ":"))) <= MAIN


def test_an_env_files_key_may_be_one_that_mi_has():
    """4 of 4 had the user type a key that mi had."""
    (tool,) = [t for t in protocol.TOOLS if t["name"] == "envfile_set"]
    said = tool["description"]
    assert "If list_secrets has that key, first ask" in said and "`mi with`" in said


# --------------------------------------------------------------------------- refusals


@pytest.mark.parametrize("header, said", [
    ("Range", "could come in two halves, and mi wouldn't see it. Ask for all of it, with save: true"), ("If-Range", "with save: true"),
    ("Accept-Encoding", "has to read an answer as it is"), ("Authorization", "use `secret` for credentials"), ("Cookie", "leave it out"), ("Host", "leave it out"),
])  # fmt: skip
def test_a_header_that_isnt_the_agents_says_why_and_what_to_do(web, header, said):  # noqa: F811
    result = call(service(tok=key(web)), url=f"{web.base}/x", headers={header: "bytes=5-"})
    assert result["data"]["error"] == "bad_header" and said in result["summary"] and web.seen == []
    assert header in ("Authorization",) or "credentials" not in result["summary"]


@keychains
@pytest.mark.parametrize("url, entry", [
    ("https://api.linear.app/graphql", "GRAPHQL-READ https://api.linear.app/graphql"), ("https://x.example/admin/api/2026-10/graphql.json", "GRAPHQL-READ {}"),
    ("https://x.example/GraphQL/", "GRAPHQL-READ {}"), ("POST https://api.linear.app/graphql", "{}"), ("GET https://x.example/graphql", "{}"),
    ("https://x.example/graphql/v2", "{}"), ("https://x.example/", "{}"), ("https://graphql.example/v1", "{}"),
])  # fmt: skip
def test_a_graphql_address_reads_unless_the_agent_says_it_writes(make, user, url, entry):  # noqa: F811
    """4 of 4 left GRAPHQL-READ out, and the first query opened a question about a change."""
    result = make().request_secret({**NEW, "urls": [url]})
    assert result["status"] == "ok" and config.load().secrets["openai"].allow_urls == (
        entry.replace("{}", url),
    )
    reads = entry.startswith("GRAPHQL-READ")
    assert (
        "read only, GraphQL" in "".join(" ".join(user.shown).split("\n")).replace("  ", "")
    ) or not reads
    assert ("may only query there" in result["summary"]) is reads


@keychains
def test_so_it_can_where_the_user_wrote_that_it_may_do_all(make, keychain, user):  # noqa: F811
    keychain.add("mi", "linear", "an-older-value-1") if hasattr(keychain, "add") else None
    svc = make(
        '[secrets.linear]\nref = "keychain://mi/linear"\nallow_urls = ["https://api.linear.app/graphql"]\n'
    )
    result = svc.request_secret(
        {"name": "linear", "reason": "it expired", "urls": ["https://api.linear.app/graphql"]}
    )
    assert result["status"] == "ok" and config.load().secrets["linear"].allow_urls == (
        "https://api.linear.app/graphql",
    )
    assert "can write" in user.shown[0]  # the dialog says what is so, and not what the agent thinks


@keychains
def test_a_new_value_can_be_asked_for_with_the_address_as_it_was_given(make, keychain, user):  # noqa: F811
    svc = make()
    ask = {**NEW, "urls": ["https://api.linear.app/graphql"]}
    assert svc.request_secret(ask)["status"] == "ok"
    user.answer = "another-value-0002"
    assert svc.request_secret(ask)["data"]["replaced"] is True
