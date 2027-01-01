"""How long a question stays open ([limits] confirm_seconds), and that it goes when the agent gives up."""

import dataclasses
import os
import re
import stat
import subprocess
import sys
import threading
import time

import pytest
from test_call_api import call, key

from fakes.model import act
from fakes.site import Site, service
from mi_bot import confirm
from mi_bot.config import ConfigError, parse
from mi_bot.mcp.protocol import Dispatcher, Session

pytestmark = pytest.mark.skipif(
    os.name != "posix", reason="a stand-in for the dialog's program, as a script"
)


@pytest.fixture
def web():
    server = Site()
    yield server
    server.close()


@pytest.fixture
def dialog(tmp_path, monkeypatch):
    """A program in place of zenity, on a machine that is no Mac: it keeps what it was told, and waits."""
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("DISPLAY", ":9")
    told, program = tmp_path / "told", tmp_path / "zenity"
    program.write_text(f'#!/bin/sh\necho "$$ $*" >> "{told}"\nexec sleep "${{MI_TEST_SLEEP:-0}}"\n')
    program.chmod(program.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setattr(
        confirm.shutil, "which", lambda name, *a, **kw: str(program) if name == "zenity" else None
    )
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    return told


def asks(web, steps=(), **limits):
    svc = service(steps, tok=key(web, confirm="changes"), confirm=confirm.os_confirm)
    svc.config = dataclasses.replace(
        svc.config, limits=dataclasses.replace(svc.config.limits, **limits)
    )
    return svc


def asked(told):
    """The process that asks, once it does."""
    until = time.monotonic() + 10
    while not (told.exists() and told.read_text()):
        assert time.monotonic() < until
        time.sleep(0.02)
    return int(told.read_text().split()[0])


def gone(pid):
    until = time.monotonic() + 5
    while time.monotonic() < until:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.05)
    return False


def test_a_question_stays_open_for_as_long_as_the_config_says(web, dialog):
    for limits in ({}, {"confirm_seconds": 900}):
        assert call(asks(web, **limits), "POST", f"{web.base}/x")["status"] == "ok"
    assert re.findall("--timeout=([0-9]+)", dialog.read_text()) == ["60", "900"]


@pytest.mark.parametrize("seconds", [9, 3601, 0, "60", True])
def test_from_ten_seconds_to_an_hour(seconds):
    with pytest.raises(ConfigError, match="confirm_seconds"):
        parse({"limits": {"confirm_seconds": seconds}})


def test_each_way_to_ask_has_the_time(monkeypatch):
    seen = []
    monkeypatch.setattr(
        confirm,
        "_run",
        lambda argv, env=None, timeout=None: (
            seen.append((argv, timeout)) or subprocess.CompletedProcess(argv, 0, "Allow", "")
        ),
    )
    monkeypatch.setenv("DISPLAY", ":9")
    for platform, only in (
        ("darwin", None),
        ("win32", None),
        ("linux", "zenity"),
        ("linux", "kdialog"),
    ):
        monkeypatch.setattr(sys, "platform", platform)
        monkeypatch.setattr(
            confirm.shutil,
            "which",
            lambda name, *a, only=only, **kw: name if name == only else None,
        )
        assert confirm.os_confirm("k", "run_task", "x", seconds=700) is True
        assert seen[-1][1] == 705
    monkeypatch.setattr(sys, "platform", "darwin")
    confirm.os_confirm("k", "change", "x", "short", seconds=700)
    said = [" ".join(argv) for argv, _ in seen]
    assert (
        "giving up after 700" in said[0]
        and "SECONDS" not in said[0]
        and "--timeout=700" in said[2]
        and " 700 " in said[4]
    )


def test_a_late_yes_to_a_task_still_counts(web, dialog, monkeypatch):
    monkeypatch.setenv("MI_TEST_SLEEP", "2")
    steps = [act("http_request", args={"method": "POST", "url": f"{web.base}/x", "auth": "tok"})]
    result = asks(web, steps, confirm_seconds=900, task_seconds=1).run_task({"task": "post it"})
    assert result["status"] == "ok" and web.did() == ["POST /x"]


@pytest.mark.parametrize("before", [False, True], ids=["while it is open", "before it opens"])
def test_it_goes_when_the_agent_gives_up(web, dialog, monkeypatch, before):
    monkeypatch.setenv("MI_TEST_SLEEP", "60")
    svc, session, results = asks(web, confirm_seconds=900), Session(), []
    if before:  # another one is open
        svc.dialog_lock.acquire()
    thread = threading.Thread(
        target=lambda: results.append(call(svc, "POST", f"{web.base}/x", session=session, req_id=7))
    )
    thread.start()
    pid = None if before else asked(dialog)
    while 7 not in session.cancels:
        time.sleep(0.02)
    Dispatcher(svc).handle(
        {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 7}}, session
    )
    if before:
        svc.dialog_lock.release()
    thread.join(10)
    assert not thread.is_alive() and results[0]["status"] != "ok" and web.seen == []
    assert not dialog.exists() if before else gone(pid)
    monkeypatch.setenv("MI_TEST_SLEEP", "0")
    assert call(svc, "POST", f"{web.base}/x")["status"] == "ok"  # and the next one has its turn


def test_no_answer_in_time_is_a_no(web, dialog, monkeypatch):
    monkeypatch.setenv("MI_TEST_SLEEP", "60")
    began = time.monotonic()
    assert (
        confirm.os_confirm("k", "call_api", "x", seconds=-4) is False
        and time.monotonic() - began < 5
    )
    assert gone(asked(dialog))
