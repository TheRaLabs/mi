"""The OS keychain tools, faked and alone on PATH, for any test that stores a value."""

import json
import stat
import sys

from fakes import HERE

TOOLS = {"darwin": "security", "linux": "secret-tool"}


class Keychain:
    """The OS keychain tool, faked (tests/fakes/fake_keychain.py) and alone on PATH, so no
    test reaches the real keychain. `typed` is what the operator types at its prompt."""

    def __init__(self, tmp_path, monkeypatch, platform: str):
        self.platform, self.tool = platform, TOOLS[platform]
        bin_dir = tmp_path / "keychain-bin"
        bin_dir.mkdir()
        exe = bin_dir / self.tool
        exe.write_text(f'#!/bin/sh\nexec "{sys.executable}" -I -S "{HERE / "fake_keychain.py"}" '
                       f'{self.tool} "$@"\n')  # fmt: skip
        exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
        self.db, self.log = tmp_path / "keychain.json", tmp_path / "keychain.log"
        self.typed = "rwtok_" + "k3y" * 12
        for name, value in {"FAKE_KEYCHAIN_DB": self.db, "FAKE_KEYCHAIN_LOG": self.log,
                            "FAKE_KEYCHAIN_TYPED": self.typed, "PATH": bin_dir}.items():  # fmt: skip
            monkeypatch.setenv(name, str(value))
        monkeypatch.setattr(sys, "platform", platform)

    def items(self) -> dict:
        return json.loads(self.db.read_text()) if self.db.exists() else {}

    def calls(self) -> list[list[str]]:
        text = self.log.read_text() if self.log.exists() else ""
        return [json.loads(line) for line in text.splitlines()]

    def stores(self) -> list[list[str]]:
        return [c for c in self.calls() if c[1] in ("add-generic-password", "store")]
