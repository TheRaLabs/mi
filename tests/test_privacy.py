"""Process-level privacy checks over a full task (amendment A12 and R24's mi half).

A sys.addaudithook observes every file opened for writing and every socket connect made
by this process (all threads), so a write-then-delete or a stray connection cannot hide
between samples. Mutation tests prove the hook catches the thing it is meant to catch.
"""

import os
import socket
import sys
import tempfile

import pytest
from test_agent import Env

from fakes.model import act, http

_RECORD = {"on": False, "writes": [], "connects": []}
_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC


def _hook(event, args):
    if not _RECORD["on"]:
        return
    if event == "open":
        path, mode, flags = (list(args) + [None, None, None])[:3]
        writing = (isinstance(mode, str) and any(c in mode for c in "wax+")) or (
            isinstance(flags, int) and flags & _WRITE_FLAGS
        )
        if writing and isinstance(path, str | bytes | os.PathLike):
            _RECORD["writes"].append(os.fspath(path))
    elif event == "socket.connect":
        _RECORD["connects"].append(args[1])


sys.addaudithook(_hook)  # audit hooks cannot be removed; recording is switched by the flag


@pytest.fixture
def recording():
    _RECORD.update(on=True, writes=[], connects=[])
    yield _RECORD
    _RECORD["on"] = False


FULL_TASK = None


def full_task(e: Env):
    return [
        http("GET", f"{e.site.base}/api/user", auth="api_token"),
        {"action": "inspect_form", "args": {"url": f"{e.site.base}/form"}},
        {
            "action": "fill_form",
            "args": {
                "url": f"{e.site.base}/form",
                "form": 0,
                "fields": {"name": "A", "street": "{{secret:address}}"},
            },
        },
        http("GET", f"{e.site.base}/api/echo-auth", auth="api_token"),
        act("finish", summary="all done", return_last_result=True),
    ]


def test_full_task_writes_only_the_log_and_connects_only_to_the_site(tmp_path, canary, recording):
    _RECORD["on"] = False
    e = Env(tmp_path, canary)  # test setup (fake command script) is not mi's doing
    try:
        script = full_task(e)
        _RECORD.update(on=True, writes=[], connects=[])
        e.run(script)
        assert e.result["status"] == "ok"
    finally:
        _RECORD["on"] = False
        e.close()
    writes = {os.path.realpath(p) for p in recording["writes"]}
    assert writes <= {os.path.realpath(e.log_path)}, f"unexpected writes: {writes}"
    for address in recording["connects"]:
        assert isinstance(address, tuple) and address[0] == "127.0.0.1", address
        assert address[1] in (e.site.port, e.evil.port)
    assert recording["connects"], "the hook saw no connections at all"
    e.assert_no_leak()


def test_mutation_write_and_delete_is_caught(recording):
    fd, path = tempfile.mkstemp()
    os.write(fd, b"canary")
    os.close(fd)
    os.unlink(path)
    with open(os.path.join(tempfile.gettempdir(), "mi-mutation.txt"), "w") as fh:
        fh.write("x")
    os.unlink(fh.name)
    _RECORD["on"] = False
    assert any("mi-mutation.txt" in p for p in recording["writes"])
    assert any(os.path.basename(path) in p for p in recording["writes"])


def test_mutation_stray_connection_is_caught(recording):
    s = socket.socket()
    s.settimeout(0.5)
    try:
        s.connect(("192.0.2.1", 9))
    except OSError:
        pass
    finally:
        s.close()
    _RECORD["on"] = False
    assert ("192.0.2.1", 9) in recording["connects"]
