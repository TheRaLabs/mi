"""Where mi keeps its files, per OS.

Layout (POSIX, XDG defaults):
    config  ~/.config/mi/config.toml
    data    ~/.local/share/mi/      models/, bin/, installed.json, answers/
    state   ~/.local/state/mi/      mi.log, http-token, clients.json
Windows uses %APPDATA%\\mi for config and %LOCALAPPDATA%\\mi for data and state.

MI_HOME puts everything under one directory (tests, portable installs).
MI_CONFIG points at a specific config file.

Runtime sockets never live under these dirs: Unix socket paths are limited to ~104
bytes on macOS, so each model runtime gets a fresh 0700 dir from mkdtemp() under /tmp.
"""

from __future__ import annotations

import os
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

APP = "mi"


@dataclass(frozen=True)
class Paths:
    config_dir: Path
    data_dir: Path
    state_dir: Path

    @property
    def config_file(self) -> Path:
        override = os.environ.get("MI_CONFIG")
        return Path(override).expanduser() if override else self.config_dir / "config.toml"

    @property
    def log_file(self) -> Path:
        return self.state_dir / "mi.log"

    @property
    def token_file(self) -> Path:
        return self.state_dir / "http-token"

    @property
    def clients_file(self) -> Path:
        return self.state_dir / "clients.json"

    @property
    def models_dir(self) -> Path:
        return self.data_dir / "models"

    @property
    def bin_dir(self) -> Path:
        return self.data_dir / "bin"

    @property
    def answers_dir(self) -> Path:
        """Files an agent asked for (saving.py). Not beside mi's token: an agent has to be able to read here."""
        return self.data_dir / "answers"

    @property
    def installed_manifest(self) -> Path:
        return self.data_dir / "installed.json"


def get_paths() -> Paths:
    home = os.environ.get("MI_HOME")
    if home:
        root = Path(home).expanduser()
        return Paths(root / "config", root / "data", root / "state")
    if sys.platform == "win32":
        appdata = Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming")
        local = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
        return Paths(appdata / APP, local / APP / "data", local / APP / "state")

    def xdg(var: str, default: str) -> Path:
        value = os.environ.get(var)
        return Path(value) if value and os.path.isabs(value) else Path.home() / default

    return Paths(
        xdg("XDG_CONFIG_HOME", ".config") / APP,
        xdg("XDG_DATA_HOME", ".local/share") / APP,
        xdg("XDG_STATE_HOME", ".local/state") / APP,
    )


def ensure_private_dir(path: Path) -> Path:
    """Create a directory readable only by the current user (0700 on POSIX)."""
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(path, 0o700)
    return path


def _runtime_base() -> str | None:
    return "/tmp" if os.name == "posix" and os.path.isdir("/tmp") else None  # noqa: S108


def new_runtime_dir() -> Path:
    """A fresh private directory for a runtime's socket. Short path on purpose."""
    # mkdtemp creates a fresh 0700 dir, so a shared /tmp is safe; it keeps the path short.
    return Path(tempfile.mkdtemp(prefix="mi-", dir=_runtime_base()))


def is_runtime_dir(path: Path) -> bool:
    """True only for a dir new_runtime_dir() could have made, so removing it is safe."""
    base = os.path.realpath(_runtime_base() or tempfile.gettempdir())
    return path.name.startswith("mi-") and os.path.realpath(path.parent) == base
