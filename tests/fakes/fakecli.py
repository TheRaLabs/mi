"""A scriptable stand-in for a CLI (op, bw, keepassxc-cli, pass, security, osascript...).

Driven by a JSON scenario file named in FAKE_CLI_SCENARIO:
    {"rules": [{"when": ["read", "op://v/i/f"], "stdout": "...", "stderr": "", "code": 0}],
     "default": {"stdout": "", "stderr": "not found", "code": 1}}
A rule matches when every string in "when" is one of the argv items. Each invocation is
appended to FAKE_CLI_LOG as {"argv": [...], "stdin": "...", "env": {...}}, where "env" holds
the variables the scenario's "record_env" list names (None when unset).
"""

import json
import os
import sys


def main() -> int:
    argv = sys.argv[1:]
    stdin = "" if sys.stdin is None or sys.stdin.isatty() else sys.stdin.read()
    with open(os.environ["FAKE_CLI_SCENARIO"], encoding="utf-8") as fh:
        scenario = json.load(fh)
    log = os.environ.get("FAKE_CLI_LOG")
    if log:
        env = {name: os.environ.get(name) for name in scenario.get("record_env", [])}
        entry = {"argv": argv, "stdin": stdin, "env": env, "name": os.environ.get("FAKE_CLI_NAME")}
        with open(log, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
    chosen = scenario.get("default", {"code": 1, "stderr": "no rule"})
    for rule in scenario.get("rules", []):
        if all(w in argv for w in rule["when"]):
            chosen = rule
            break
    sys.stdout.write(chosen.get("stdout", ""))
    sys.stderr.write(chosen.get("stderr", ""))
    return int(chosen.get("code", 0))


if __name__ == "__main__":
    raise SystemExit(main())
