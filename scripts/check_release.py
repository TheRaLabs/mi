#!/usr/bin/env python3
"""Refuse a release whose tag, version and built files disagree.

    python scripts/check_release.py v0.1.0              # before the build
    python scripts/check_release.py v0.1.0 --dist dist  # after it, before the upload

The tag must be `v` followed by [project].version, mi_bot.__version__ must equal that
version, and with --dist the directory must hold that version's sdist and wheel and nothing
else. A PyPI release is permanent, so release.yml runs this before it publishes. Exit 1 on
any mismatch. Stdlib only.
"""

from __future__ import annotations

import argparse
import ast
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


def problems(tag: str, root: Path, dist: Path | None) -> list[str]:
    project = tomllib.loads((root / "pyproject.toml").read_text())["project"]
    version = project["version"]
    found = []
    if tag != f"v{version}":
        found.append(f"tag {tag} does not name version {version} from pyproject.toml")
    in_module = module_version(root / "src" / "mi_bot" / "__init__.py")
    if in_module != version:
        found.append(f"mi_bot.__version__ is {in_module}, pyproject.toml says {version}")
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
