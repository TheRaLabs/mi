import json

import pytest

from mi_bot.log import EventLog, LogFieldError


def test_event_writes_typed_fields(tmp_path):
    log = EventLog(tmp_path / "mi.log")
    log.event("tool_call", task_id="0123456789ab", tool="http_request", status="ok", duration_ms=12)
    rec = json.loads((tmp_path / "mi.log").read_text())
    assert rec["tool"] == "http_request" and rec["status"] == "ok" and rec["duration_ms"] == 12


@pytest.mark.parametrize(
    "kwargs",
    [
        {"tool": "https://evil.example/?token=abc"},  # a URL cannot pass as a tool name
        {"status": "Bearer abc123"},
        {"task_id": "not-a-task-id"},
        {"error_type": "ValueError: token=abc"},  # exception messages cannot be logged
        {"kinds": ["raw", "the secret"]},
        {"duration_ms": "12"},
    ],
)
def test_free_form_values_are_rejected(tmp_path, kwargs):
    log = EventLog(tmp_path / "mi.log")
    with pytest.raises(LogFieldError):
        log.event("tool_call", **kwargs)
    assert not (tmp_path / "mi.log").exists()


def test_unknown_event_rejected(tmp_path):
    with pytest.raises(LogFieldError):
        EventLog(tmp_path / "x.log").event("prompt_dump")


def test_log_file_is_private(tmp_path):
    import os
    import stat

    log = EventLog(tmp_path / "mi.log")
    log.event("task_start", task_id="0123456789ab")
    if os.name == "posix":
        assert stat.S_IMODE((tmp_path / "mi.log").stat().st_mode) == 0o600


def test_redaction_warning_has_no_value(tmp_path, capsys):
    log = EventLog(tmp_path / "mi.log")
    log.warning_redacted("0123456789ab", 2, ["raw", "base64"])
    err = capsys.readouterr().err
    assert "redacted 2 value(s) (base64, raw)" in err
