import os
import secrets as _secrets
import sys
from pathlib import Path

import pytest

# pytester runs the gate's own tests; model_gate adds `--require-model` (make test-model).
pytest_plugins = ["pytester", "model_gate"]

ROOT = Path(__file__).resolve().parent.parent
FAKES = ROOT / "tests" / "fakes"


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    """Every test gets its own MI_HOME so nothing touches the real config or logs. And its own
    folder for locks: mi finds that one without MI_HOME, so it would be the developer's real one."""
    home = tmp_path / "mi-home"
    monkeypatch.setenv("MI_HOME", str(home))
    monkeypatch.delenv("MI_CONFIG", raising=False)
    # `mi hook` and `mi uninstall` look at Claude Code's settings: never the real ones
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude-config"))
    from mi_bot import confirm, keyring, log

    monkeypatch.setattr(keyring, "lock_dir", lambda: tmp_path / "mi-locks")
    # the tests' user is at a screen, also on a machine that has none
    monkeypatch.setattr(confirm, "can_ask", lambda **_: True)
    log.set_log(None)
    yield home
    log.set_log(None)


@pytest.fixture
def canary():
    """A fresh high-entropy secret value per test."""
    return "cnry_" + _secrets.token_urlsafe(24)


def python_exe() -> str:
    return sys.executable


def has_posix() -> bool:
    return os.name == "posix"
