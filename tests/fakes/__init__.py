"""Test doubles: fake CLIs, a fake OpenAI-compatible server, a mock website."""

import json
import os
import stat
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


class FakeCLI:
    """Creates an executable named `name` that runs fakecli.py with a scenario."""

    def __init__(self, tmp: Path, name: str, rules=None, default=None, record_env=()):
        self.dir = tmp / f"bin-{name}"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.scenario = self.dir / "scenario.json"
        self.log = self.dir / "calls.jsonl"
        self.record_env = list(record_env)  # env vars each call logs, as calls()[i]["env"]
        self.set(rules or [], default)
        if os.name == "nt":
            self.path = self.dir / f"{name}.cmd"
            self.path.write_text(f'@"{sys.executable}" "{HERE / "fakecli.py"}" %*\r\n')
        else:
            self.path = self.dir / name
            self.path.write_text(
                f'#!/bin/sh\nexec "{sys.executable}" "{HERE / "fakecli.py"}" "$@"\n'
            )
            self.path.chmod(self.path.stat().st_mode | stat.S_IXUSR)
        os.environ["FAKE_CLI_SCENARIO"] = str(self.scenario)
        os.environ["FAKE_CLI_LOG"] = str(self.log)

    def set(self, rules, default=None):
        data = {"rules": rules, "record_env": self.record_env}
        if default is not None:
            data["default"] = default
        self.scenario.write_text(json.dumps(data))

    def calls(self):
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines()]
