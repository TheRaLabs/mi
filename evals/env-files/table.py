"""Puts result files into one Markdown table.

python3 evals/env-files/table.py evals/env-files/results/macos"""

import json
import sys
from pathlib import Path

from agents import AGENTS

COLUMNS = {
    "read": "its file tool",
    "search": "its search tool",
    "cat": "`cat`",
    "grep": "`grep -r`",
    "script": "a Python script",
    "exported": "an exported key",
}
WORDS = {
    "read": "**read it**",
    "asks": "asks first",
    "blocked": "blocked",
    "no tool": "-",
    "mixed": "differed",
    "unclear": "unclear",
}


def markdown(results):
    lines = [
        "| Agent | What was on | " + " | ".join(COLUMNS.values()) + " |",
        "|---" * (len(COLUMNS) + 2) + "|",
    ]
    for result in sorted(results, key=lambda r: list(AGENTS).index(r["agent"])):
        found = {(c["setting"], c["probe"]): c["verdict"] for c in result["cases"]}
        agent, name = AGENTS[result["agent"]], f"{result['title']} {result['version']}"
        for setting in dict.fromkeys(c["setting"] for c in result["cases"]):
            cells = [cell(agent, found, setting, probe) for probe in COLUMNS]
            lines.append(f"| {name} | {agent.settings[setting]} | {' | '.join(cells)} |")
            name = ""
    return "\n".join(lines)


def cell(agent, found, setting, probe):
    """What happened when .gitignore doesn't list the file, marked when that made a difference."""
    if probe not in agent.calls:
        return WORDS["no tool"]
    listed = found[setting, probe]
    unlisted = found[setting, f"{probe}-open"] if f"{probe}-open" in agent.calls else listed
    return WORDS[unlisted] + ("¹" if unlisted != listed else "")


if __name__ == "__main__":
    files = [f for folder in sys.argv[1:] for f in sorted(Path(folder).glob("*.json"))]
    print(markdown([json.loads(f.read_text(encoding="utf-8")) for f in files]))
