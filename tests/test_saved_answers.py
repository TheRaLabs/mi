"""A whole answer in a file of mi's (docs/sdlc/agent-answers/spec.md S). mi runs outside the agent's sandbox, so most of
this is on what an agent must not get with it: a place, a name, a program, or anything that `call_api` hides."""

import io
import json
import os
import stat
import time
import zipfile

import pytest
from test_call_api import call, key, web  # noqa: F401 - web is a fixture

from fakes import keys
from fakes.site import HOSTS, VALUE, service
from mi_bot import cli, clients, saving
from mi_bot.agent import RESULT_CHARS
from mi_bot.clients import Client, ForClient
from mi_bot.mcp import stdio
from mi_bot.paths import get_paths

CSV = "date,invoice,amount\r\n" + "".join(
    f"2026-11-{n % 30 + 1:02d},INV-{n},{n}.50\r\n" for n in range(6000)
)
PDF = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj <</Type /Catalog>> endobj\n" + bytes(range(256)) * 40
posix = pytest.mark.skipif(os.name != "posix", reason="POSIX modes and links")


def ask(web, body, kind="text/csv", status=200, *, has=None, svc=None, method="GET", **args):  # noqa: F811
    web.pages["/x"] = (status, {"Content-Type": kind}, body)
    result = call(
        svc or service(tok=key(web, confirm=False, **(has or {}))),
        method,
        url=f"{web.base}/x",
        **args,
    )
    assert VALUE not in json.dumps(result)
    return result


def folder():
    return get_paths().answers_dir


def files():
    return sorted(folder().iterdir()) if folder().exists() else []


# ----------------------------------------------------------------------- what it gives


def test_a_long_csv_is_in_a_file_whole(web):  # noqa: F811
    result = ask(web, CSV, save=True)
    saved = result["data"]["saved"]
    (file,) = files()
    assert (
        saved["path"] == str(file) and file.suffix == ".csv" and file.read_bytes() == CSV.encode()
    )
    assert (saved["bytes"], saved["lines"]) == (len(CSV), 6001) and CSV.startswith(saved["starts"])
    assert saved["starts"].endswith("\r\n") and len(saved["starts"]) <= 1500
    assert (
        "body" not in result["data"]
        and "truncated" not in result["data"]
        and "saved.path" in result["summary"]
    )


def test_json_is_json_with_lines_and_only_the_fields(web):  # noqa: F811
    rows = [{"id": n, "name": "Ann é", "more": "x" * 90} for n in range(1200)]
    result = ask(web, rows, "application/json", save=True, fields=["id", "name"])
    (file,) = files()
    assert json.loads(file.read_text(encoding="utf-8")) == [
        {"id": r["id"], "name": r["name"]} for r in rows
    ]
    assert result["data"]["saved"]["lines"] > 1200 and file.suffix == ".json"


def test_a_page_is_the_text_that_mi_reads_of_it(web):  # noqa: F811
    ask(web, "<title>Hi</title><script>alert(1)</script><p>One</p>", "text/html", save=True)
    (file,) = files()
    assert file.read_text() == "Hi\n\nOne" and file.suffix == ".txt"


@pytest.mark.parametrize("kind, body, ending", [
    ("text/csv", "a\n", ".csv"), ("text/plain", "a", ".txt"), ("text/x-shellscript", "#!/bin/sh\nrm -r x\n", ".txt"), ("application/x-sh", "echo", ".txt"),
    ("image/svg+xml", "<svg><script>1</script></svg>", ".txt"), ("application/javascript", "alert(1)", ".txt"), ("text/../../evil", "a", ".txt"),
    ("application/pdf", "only text", ".txt"), ("", "a", ".txt"),
])  # fmt: skip
def test_the_ending_is_one_of_mis(web, kind, body, ending):  # noqa: F811
    ask(web, body, kind, save=True)
    (file,) = files()
    assert file.suffix == ending and saving._NAME.fullmatch(file.name) and file.parent == folder()


@posix
def test_only_the_user_can_read_it_and_nobody_can_run_it(web):  # noqa: F811
    ask(web, CSV, save=True)
    (file,) = files()
    assert (
        stat.S_IMODE(file.stat().st_mode) == 0o600
        and stat.S_IMODE(folder().stat().st_mode) == 0o700
    )
    folder().chmod(0o750)  # an older umask, or a copy
    ask(web, CSV, save=True)
    assert stat.S_IMODE(folder().stat().st_mode) == 0o700


@pytest.mark.parametrize("save", ["/tmp/x", "x.csv", 1, {"path": "/tmp/x"}, ["a"]])
def test_an_agent_says_only_that_it_wants_one(web, save):  # noqa: F811
    result = ask(web, CSV, save=save)
    assert result["data"]["error"] == "bad_args" and web.seen == [] and files() == []


# ------------------------------------------------------------------------ what it hides


def test_what_is_hidden_in_an_answer_is_hidden_in_the_file(web):  # noqa: F811
    new = "q7Lw2mZx9RtK4vBn8YcD"
    rows = [
        {"n": n, "echo": f"Bearer {VALUE}", "token": new, "text": f"key: {VALUE.upper()}"}
        for n in range(2000)
    ]
    result = ask(web, rows, "application/json", save=True)
    (file,) = files()
    text = file.read_text()
    assert (
        VALUE not in text and VALUE.upper() not in text and new not in text and "[REDACTED]" in text
    )
    out = text.count("[REDACTED")
    assert f"mi took {out:,} values out of it that are keys or look like one" in result["summary"]
    short = json.loads(text)[:5]
    assert short == ask(web, rows[:5], "application/json")["data"]["body"]  # just as without `save`


def test_a_key_that_the_local_model_may_see_is_hidden_in_the_file_too(web):  # noqa: F811
    ask(web, "a,b\r\n" * 3000 + f"1,{VALUE}\r\n", save=True, has={"model_visible": True})
    (file,) = files()
    assert VALUE not in file.read_text() and "[REDACTED]" in file.read_text()


def test_a_text_that_mi_cant_read_isnt_called_a_file_that_scripts_may_have(web):  # noqa: F811
    for more in ({"save": True}, {}):
        assert "scripts" not in ask(web, b"\xff\xfe\x00" + PDF, "text/csv", **more)["summary"]


def test_a_key_is_taken_out_wherever_it_stands(web):  # noqa: F811
    # where the answer would be cut without `save`, and where mi reads in blocks
    for before in range(65_500, 65_540, 4):
        ask(web, "x" * before + "\n" + VALUE + "\n" + "y" * 2000, "text/plain", save=True)
    assert len(files()) == 10
    for file in files():
        assert VALUE[:8] not in file.read_text()


def test_a_path_with_a_stored_word_in_it_can_still_be_opened(web, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setenv("MI_HOME", str(tmp_path / VALUE))
    web.pages["/x"] = (200, {"Content-Type": "text/csv"}, CSV)
    svc = service(tok=key(web))
    from mi_bot.mcp.protocol import Dispatcher, Session

    args = {"method": "GET", "url": f"{web.base}/x", "secret": "tok", "save": True}
    reply = Dispatcher(svc).handle(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "call_api", "arguments": args},
        },
        Session(),
    )
    assert os.path.isfile(reply["result"]["structuredContent"]["data"]["saved"]["path"])


# ---------------------------------------------------------------- an answer that isn't text


def test_a_pdf_is_for_a_key_with_scripts_only(web):  # noqa: F811
    result = ask(web, PDF, "application/pdf", save=True)
    assert files() == [] and result["status"] == "ok" and result["data"]["body"] is None
    assert (
        "`scripts = true` under [secrets.tok]" in result["summary"]
        and "Only the user" in result["summary"]
    )
    result = ask(web, PDF, "application/pdf", save=True, has={"scripts": True})
    (file,) = files()
    assert file.read_bytes() == PDF and file.suffix == ".pdf"
    assert result["data"]["saved"] == {
        "path": str(file),
        "bytes": len(PDF),
    }  # and nothing of what is in it


def test_each_key_of_the_request_has_to_have_it(web):  # noqa: F811
    svc = service(tok=key(web, scripts=True), b=key(web, auth="header:X-Key"))
    result = ask(web, PDF, "application/pdf", svc=svc, save=True, secret=["tok", "b"])
    assert files() == [] and "[secrets.b]" in result["summary"]


def zipped(data):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("a.bin", data)
    return out.getvalue()


@pytest.mark.parametrize("body, kind", [
    (PDF + VALUE.encode() + PDF, "application/pdf"), (PDF + VALUE.encode("utf-16-le") + PDF, "application/pdf"), (zipped(PDF + VALUE.encode()), "application/zip"),
    (PDF + VALUE.encode(), "application/octet-stream"), (b"\x00" + VALUE.encode(), "text/plain"), (b"\xff\xfe\x00" + PDF, "text/csv"),
])  # fmt: skip
def test_a_file_with_the_key_in_it_or_a_text_mi_cant_read_isnt_saved(web, body, kind):  # noqa: F811
    result = ask(web, body, kind, save=True, has={"scripts": True})
    assert files() == [] and "wasn't saved" in result["summary"] and result["data"]["body"] is None


def test_nor_is_one_that_is_cut_off_with_most_of_the_key_at_its_end(web, monkeypatch):  # noqa: F811
    """No check finds half a key. (The first review.)"""
    monkeypatch.setattr(saving, "MOST", len(PDF) + len(VALUE) - 1)
    result = ask(
        web, PDF + VALUE.encode() + PDF, "application/pdf", save=True, has={"scripts": True}
    )
    assert files() == [] and "wasn't saved" in result["summary"]
    monkeypatch.setattr(saving, "MOST", 10**7)  # or it breaks off
    web.pages["/x"] = (
        200,
        {"Content-Type": "application/pdf", "Content-Length": "99999"},
        PDF + VALUE.encode()[:-1],
    )
    result = call(service(tok=key(web, scripts=True)), url=f"{web.base}/x", save=True)
    assert files() == [] and "wasn't saved" in result["summary"]


def test_a_pdf_with_no_type_isnt_said_to_say_that_it_is_text(web):  # noqa: F811
    result = ask(web, PDF, "", save=True, has={"scripts": True})
    assert "its type is one of text, or it has none" in result["summary"]


def test_nor_is_a_part_of_a_file(web):  # noqa: F811
    for more in ({"Content-Range": "bytes 0-9/99"}, {}):
        web.pages["/x"] = (206, {"Content-Type": "application/pdf", **more}, PDF)
        result = call(service(tok=key(web, scripts=True)), url=f"{web.base}/x", save=True)
        assert files() == [] and "wasn't saved" in result["summary"]
        plain = call(service(tok=key(web, scripts=True)), url=f"{web.base}/x")
        assert "save: true" not in plain["summary"]  # nor is it offered


# ------------------------------------------------------------------- where it doesn't work


def test_a_client_in_a_container_cant_read_it(web):  # noqa: F811
    web.pages["/x"] = (200, {"Content-Type": "text/csv"}, CSV)
    whole = service(tok=key(web))
    box = Client("box", "0" * 64, ("tok",), tuple(HOSTS))
    clients.save(get_paths().clients_file, {"box": box})
    client = ForClient(whole, box)
    result = client.call_api(
        {"method": "GET", "url": f"{web.base}/x", "secret": "tok", "save": True}
    )
    assert result["data"]["error"] == "not_allowed" and web.seen == [] and files() == []
    plain = client.call_api({"method": "GET", "url": f"{web.base}/x", "secret": "tok"})
    assert plain["data"]["truncated"] is True and "save" not in plain["summary"]


def test_a_key_whose_answers_are_kept_keeps_them(web):  # noqa: F811
    result = ask(web, {"a": 1}, "application/json", save=True, has={"response": "status"})
    assert result["data"]["error"] == "not_allowed" and web.seen == [] and files() == []


def test_an_error_is_shown_and_not_saved(web):  # noqa: F811
    result = ask(web, {"message": "no such report"}, "application/json", 404, save=True)
    assert result["data"]["body"] == {"message": "no such report"} and files() == []


def test_nor_is_a_redirect_that_wasnt_followed(web):  # noqa: F811
    web.pages["/x"] = (302, {"Location": "https://elsewhere.example/a.csv"}, "moved")
    result = call(service(tok=key(web)), url=f"{web.base}/x", save=True)
    assert (
        files() == []
        and "saved" not in result["data"]
        and "redirect not followed" in result["data"]["note"]
    )
    said = result["summary"]
    assert "It wasn't saved, since the site sent mi on" in said and "save: true" not in said


@pytest.mark.parametrize("body", ["null", "5", "true", '"a"', "[]", "{}"])
def test_any_json_is_json(web, body):  # noqa: F811
    ask(web, body, "application/json", save=True)
    (file,) = files()
    assert file.read_text() == ("a" if body == '"a"' else body)  # a text is written as one


@pytest.mark.parametrize("kind, body", [
    ("application/vnd.github.html+json", '{"id": 1, "name": "x"}'), ("text/html", "id=1&name=x"),
    ("application/vnd.github.html+json", '{"title": "a", "text": "b"}'),
])  # fmt: skip
def test_only_a_page_is_written_as_one(web, kind, body):  # noqa: F811
    ask(web, body, kind, save=True)
    (file,) = files()
    assert json.loads(file.read_text())["title" if "title" in body else "name"] in ("a", "x")


def test_lines_dont_make_a_small_answer_a_big_file(web):  # noqa: F811
    """Each number in 200 lists would stand behind 200 spaces."""
    body = "[" * 200 + ",".join("1" * 20_000) + "]" * 200
    ask(web, body, "application/json", save=True)
    (file,) = files()
    assert file.stat().st_size < 3 * len(body) and json.loads(file.read_text()) == json.loads(body)


def test_uninstall_removes_them(web, capsys):  # noqa: F811
    ask(web, CSV, save=True)
    assert cli.main(["uninstall"]) == 0 and not folder().exists()


def test_without_it_nothing_is_written(web):  # noqa: F811
    ask(web, CSV)
    ask(web, PDF, "application/pdf", has={"scripts": True})
    assert not folder().exists()


def test_an_empty_answer_makes_no_file(web):  # noqa: F811
    assert "empty" in ask(web, "", "text/csv", save=True)["summary"] and files() == []


def test_over_the_limit_nothing_is_saved_and_its_start_is_shown(web, monkeypatch):  # noqa: F811
    monkeypatch.setattr(saving, "MOST", len(CSV) - 1)
    result = ask(web, CSV, save=True)
    assert (
        files() == []
        and "wasn't saved" in result["summary"]
        and "save: true" not in result["summary"]
    )
    assert result["data"]["truncated"] is True and "cut by mi" in result["data"]["body"]
    monkeypatch.setattr(saving, "MOST", len(CSV))
    assert "saved" in ask(web, CSV, save=True)["data"]


def test_more_than_an_answer_may_be_without_it(web):  # noqa: F811
    long = CSV * 8
    assert len(long) > 2**20
    ask(web, long, save=True)
    (file,) = files()
    assert file.read_bytes() == long.encode()


# ----------------------------------------------------------------------------- the folder


@posix
def test_a_folder_that_is_a_link_gets_nothing_and_loses_nothing(web, tmp_path):  # noqa: F811
    theirs = tmp_path / "theirs"
    theirs.mkdir(mode=0o755)
    old = theirs / "answer-0123456789ab.csv"
    old.write_text("mine")
    os.utime(old, (1, 1))
    folder().parent.mkdir(parents=True)
    folder().symlink_to(theirs)
    result = ask(web, CSV, save=True)
    saving.tidy(get_paths())
    assert [f.name for f in theirs.iterdir()] == [old.name] and stat.S_IMODE(
        theirs.stat().st_mode
    ) == 0o755
    assert (
        "link" in result["summary"]
        and result["data"]["truncated"] is True
        and "cut by mi" in result["data"]["body"]
    )


def test_old_files_go_and_others_stay(web):  # noqa: F811
    ask(web, CSV, save=True)
    (kept,) = files()
    for name in (
        "answer-0123456789ab.csv",
        "answer-0123456789ab.csv.txt",
        "notes.csv",
        "answer-.csv",
    ):
        (folder() / name).write_text("x")
        os.utime(folder() / name, (1, 1))
    (folder() / "answer-aaaaaaaaaaaa.csv").mkdir()
    saving.tidy(get_paths())
    assert {f.name for f in files()} == {
        kept.name,
        "answer-0123456789ab.csv.txt",
        "notes.csv",
        "answer-.csv",
        "answer-aaaaaaaaaaaa.csv",
    }


def test_an_mcp_server_removes_them_as_it_starts(web):  # noqa: F811
    ask(web, CSV, save=True)
    (file,) = files()
    os.utime(file, (1, 1))
    stdio.serve(service(tok=key(web)), io.BytesIO(b""), io.BytesIO())
    assert files() == []


def test_the_oldest_make_room_but_none_of_the_last_hour(web, monkeypatch):  # noqa: F811
    monkeypatch.setattr(saving, "MOST_IN_ALL", len(CSV) * 3)
    for _ in range(3):
        ask(web, CSV, save=True)
    full = ask(web, CSV, save=True)
    assert (
        len(files()) == 3 and "is full" in full["summary"] and "cut by mi" in full["data"]["body"]
    )
    oldest, second, _ = files()
    os.utime(second, (time.time() - 7200,) * 2)
    os.utime(oldest, (time.time() - 9000,) * 2)
    ask(web, CSV, save=True)
    assert len(files()) == 3 and not oldest.exists() and second.exists()


@posix
def test_half_a_file_is_removed(web, monkeypatch):  # noqa: F811
    class Full(io.FileIO):
        def write(self, data):
            super().write(bytes(data)[:10])
            raise OSError(28, "No space left on device")

    monkeypatch.setattr(saving, "open", lambda fd, mode: Full(fd, mode), raising=False)
    result = ask(web, CSV, save=True, method="POST")
    assert files() == []
    # the change was made, and the agent has its answer
    assert (
        result["status"] == "ok"
        and "no space left" in result["summary"]
        and "cut by mi" in result["data"]["body"]
    )


@posix
def test_a_file_that_is_there_is_never_written_over(web, monkeypatch):  # noqa: F811
    monkeypatch.setattr(saving.secrets, "token_hex", lambda n: "0123456789ab")
    folder().mkdir(parents=True)
    there = folder() / "answer-0123456789ab.csv"
    there.write_text("another's")
    assert (
        "wasn't saved" in ask(web, CSV, save=True)["summary"] and there.read_text() == "another's"
    )
    there.unlink()
    (folder().parent / "elsewhere").write_text("mine")
    there.symlink_to(folder().parent / "elsewhere")
    ask(web, CSV, save=True)
    assert (folder().parent / "elsewhere").read_text() == "mine"


# ------------------------------------------------------------------------------- without it


def test_a_long_text_ends_with_what_is_missing(web):  # noqa: F811
    result = ask(web, CSV)
    body = result["data"]["body"]
    *rows, last = body.split("\r\n")
    assert last == f"... (cut by mi: lines 1 to {len(rows):,} of 6,001)" and CSV.startswith(
        "\r\n".join(rows) + "\r\n"
    )
    assert len(body) <= RESULT_CHARS and len(rows) > 2000 and "save: true" in result["summary"]


def test_of_an_answer_that_mi_read_only_the_start_of_too(web):  # noqa: F811
    svc = service(tok=key(web))
    object.__setattr__(svc.config.limits, "http_max_bytes", 30_000)
    result = ask(web, CSV, svc=svc)
    *rows, last = result["data"]["body"].split("\r\n")
    assert (
        last == f"... (cut by mi: lines 1 to {len(rows):,}, and there are more)"
        and "save: true" in result["summary"]
    )
    assert CSV.startswith("\r\n".join(rows) + "\r\n")


def test_one_long_line_is_cut_where_it_has_to_be(web):  # noqa: F811
    body = ask(web, "x" * 90_000, "text/plain")["data"]["body"]
    assert (
        body.endswith("... (cut by mi: the first 65,436 of 90,000 characters)")
        and len(body) <= RESULT_CHARS
    )


def test_it_is_offered_only_where_asking_again_changes_nothing_and_helps(web):  # noqa: F811
    assert "save: true" not in ask(web, CSV, method="POST")["summary"]
    assert "save: true" in ask(web, [{"t": "x" * 900}] * 90, "application/json")["summary"]
    assert "save" not in ask(web, "a\n")["summary"]
    assert "`scripts = true` under [secrets.tok]" in ask(web, PDF, "application/pdf")["summary"]
    assert "save: true" in ask(web, PDF, "application/pdf", has={"scripts": True})["summary"]
    assert (
        "save" not in ask(web, b"\xff\xfe\x00" + PDF, "text/csv", has={"scripts": True})["summary"]
    )  # it wouldn't work


def test_known_formats_are_hidden_in_a_file_that_isnt_text(web):  # noqa: F811
    import random

    new = keys.github(random.Random(3)).encode()
    ask(
        web,
        b"a" * 50 + b"\n\0" + new + b"\n" + b"b" * 50,
        "application/octet-stream",
        save=True,
        has={"scripts": True},
    )
    assert files() == []


def test_the_guessing_is_off_for_the_file_only(web):  # noqa: F811
    """Any picture has what looks like a key in it. What stands beside the file in the result goes through all of it."""
    new = "q7Lw2mZx9RtK4vBn8YcD"
    result = ask(web, PDF, f"application/x-{new}", save=True, has={"scripts": True})
    assert len(files()) == 1 and new not in json.dumps(result)
