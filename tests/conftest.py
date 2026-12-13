import os
import secrets as _secrets
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FAKES = ROOT / "tests" / "fakes"


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    """Every test gets its own MI_HOME so nothing touches the real config or logs."""
    home = tmp_path / "mi-home"
    monkeypatch.setenv("MI_HOME", str(home))
    monkeypatch.delenv("MI_CONFIG", raising=False)
    from mi_bot import log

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
