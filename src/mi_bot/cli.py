"""Command-line interface. Filled in as the subsystems land."""

from __future__ import annotations

import argparse

from mi_bot import __version__


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mi", description=__doc__)
    parser.add_argument("--version", action="version", version=f"mi {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    build_parser().parse_args(argv)
    return 0
