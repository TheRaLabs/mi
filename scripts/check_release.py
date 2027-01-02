#!/usr/bin/env python3
"""Refuse a release whose tag, version and built files disagree.

    python scripts/check_release.py v0.1.0              # before the build
    python scripts/check_release.py v0.1.0 --dist dist  # after it, before the upload

The tag must be `v` followed by [project].version, and mi_bot.__version__ and server.json
(the MCP registry's listing) must name that version. The README must hold the registry's
ownership marker, since the registry reads it from PyPI. The plugin for Claude Code must run
this release or the one before it: it can only name what PyPI has. With --dist, the directory must hold
that version's sdist and wheel and nothing else. A PyPI release is permanent, so release.yml
runs this before it publishes. Exit 1 on any mismatch. Stdlib only.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def module_version(init: Path) -> str | None:
    for node in ast.parse(init.read_text()).body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "__version__" for t in node.targets
        ):
            return ast.literal_eval(node.value)
    return None


def listing_problems(root: Path, name: str, version: str) -> list[str]:
    """What would make the MCP registry refuse server.json, or list another version."""
    listing = json.loads((root / "server.json").read_text())
    found = []
    if listing["version"] != version:
        found.append(f"server.json is {listing['version']}, pyproject.toml says {version}")
    for package in listing["packages"]:
        if (package["identifier"], package["version"]) != (name, version):
            found.append(
                f"server.json lists {package['identifier']} {package['version']}, "
                f"expected {name} {version}"
            )
    # The registry wants the exact name, then a space, a tag or the end of the line.
    marker = rf"mcp-name: {re.escape(listing['name'])}(?=\s|<|$)"
    readme = (root / "README.md").read_text()
    if not re.search(marker, readme):
        found.append(f"README.md has no `mcp-name: {listing['name']}` marker")
    # between releases it says what PyPI's version lacks, which a release makes untrue
    lacks = re.search(r"The version on PyPI, ([\w.]+), doesn't have", readme)
    if lacks and lacks[1] != version:
        found.append(f"README.md still says what {lacks[1]} on PyPI doesn't have: take that out")
    return found


def plugin_problems(root: Path, name: str, version: str) -> list[str]:
    """plugins/mi runs one version of mi, by its hash on PyPI, so it gets a new one after the
    upload. Nothing else would notice that somebody forgot that at the last release."""
    plugin = root / "plugins" / "mi"
    if not plugin.is_dir():  # an sdist has none
        return []
    wants = tomllib.loads((plugin / "pyproject.toml").read_text())["project"]["dependencies"]
    lock = tomllib.loads((plugin / "uv.lock").read_text())["package"]
    locks = [f"{p['name']}=={p['version']}" for p in lock if p["name"] == name]
    says = json.loads((plugin / ".claude-plugin" / "plugin.json").read_text())["version"]
    if not wants == locks == [f"{name}=={says}"]:
        return [f"plugins/mi says {says}, asks for {wants} and locks {locks}: make them one"]
    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    # one that was yanked says so in its heading, and the plugin stays on the one before
    released = re.findall(r"^## (\d[\w.]*)(?!.*yanked)", changelog, re.M)
    last = next((v for v in released if v != version), version)
    if says not in (version, last):
        return [f"plugins/mi runs {says}, not {last}: step 7 in packaging/README.md"]
    return []


def problems(tag: str, root: Path, dist: Path | None) -> list[str]:
    project = tomllib.loads((root / "pyproject.toml").read_text())["project"]
    version = project["version"]
    found = []
    if tag != f"v{version}":
        found.append(f"tag {tag} does not name version {version} from pyproject.toml")
    in_module = module_version(root / "src" / "mi_bot" / "__init__.py")
    if in_module != version:
        found.append(f"mi_bot.__version__ is {in_module}, pyproject.toml says {version}")
    found += listing_problems(root, project["name"], version)
    found += plugin_problems(root, project["name"], version)
    if dist is not None:
        stem = re.sub(r"[-_.]+", "_", project["name"]).lower() + f"-{version}"
        expected = {f"{stem}.tar.gz", f"{stem}-py3-none-any.whl"}
        actual = {p.name for p in dist.iterdir() if not p.name.startswith(".")}
        if actual != expected:
            found.append(f"{dist} holds {sorted(actual)}, expected exactly {sorted(expected)}")
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("tag", help="the pushed tag, e.g. v0.1.0")
    parser.add_argument("--dist", type=Path, help="the built distribution directory")
    parser.add_argument("--root", type=Path, default=ROOT, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    found = problems(args.tag, args.root, args.dist)
    for problem in found:
        print(f"release check: {problem}", file=sys.stderr)
    if not found:
        print(f"ok  {args.tag}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
