#!/usr/bin/env python3
"""Check registry.toml pins against the providers' APIs.

    uv run python scripts/pin_registry.py --check

For each model: the commit exists, the file at that commit has the registered size and
sha256 (the LFS oid), and the repo's license tag matches. For each llama.cpp asset: the
release asset's GitHub digest matches. Network access to huggingface.co and
api.github.com only; $GITHUB_TOKEN, if set, goes to api.github.com alone (CI's rate limit).
Exit 1 on any mismatch.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tomllib
import urllib.request
from pathlib import Path

REGISTRY = Path(__file__).resolve().parent.parent / "src" / "mi_bot" / "registry.toml"
LICENSES = {"apache-2.0": "Apache-2.0", "mit": "MIT", "gemma": "Gemma Terms of Use"}


def get(url: str):
    req = urllib.request.Request(url, headers={"User-Agent": "mi-pin-check"})
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        # Unauthenticated, the shared CI runner IP hits GitHub's rate limit. Unredirected,
        # so urllib never carries the token on to another host.
        req.add_unredirected_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.load(resp)


def check() -> int:
    reg = tomllib.loads(REGISTRY.read_text())
    bad = 0
    for mid, m in reg["models"].items():
        tree = get(f"https://huggingface.co/api/models/{m['repo']}/tree/{m['commit']}")
        entry = next((f for f in tree if f["path"] == m["file"]), None)
        info = get(f"https://huggingface.co/api/models/{m['repo']}")
        tags = [t.split(":", 1)[1] for t in info.get("tags", []) if t.startswith("license:")]
        problems = []
        if entry is None:
            problems.append("file not found at commit")
        else:
            if entry["size"] != m["size"]:
                problems.append(f"size {entry['size']} != {m['size']}")
            if (entry.get("lfs") or {}).get("oid") != m["sha256"]:
                problems.append("sha256 differs")
        if not tags or LICENSES.get(tags[0]) != m["license"]:
            problems.append(f"license tag {tags} vs {m['license']}")
        print(f"{'ok ' if not problems else 'BAD'} {mid:20} {'; '.join(problems)}")
        bad += bool(problems)
    build = reg["llama_cpp"]["build"]
    rel = get(f"https://api.github.com/repos/ggml-org/llama.cpp/releases/tags/{build}")
    digests = {
        a["browser_download_url"]: (a.get("digest") or "").split(":")[-1] for a in rel["assets"]
    }
    for key, a in reg["llama_cpp"]["assets"].items():
        ok = digests.get(a["url"]) == a["sha256"]
        print(f"{'ok ' if ok else 'BAD'} llama {key}")
        bad += not ok
    return 1 if bad else 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--check", action="store_true", required=True)
    parser.parse_args()
    sys.exit(check())
