# Packaging

| Channel | Command | Status |
|---|---|---|
| uv (any OS) | `uvx mi-subagent init`, or `uv tool install mi-subagent` | ready once on PyPI (`release.yml`) |
| pipx (any OS) | `pipx install mi-subagent` | ready once on PyPI |
| Homebrew (macOS, Linux) | `brew install theralabs/tap/mi-subagent` | formula in `homebrew/`; needs a tap repo and the sdist sha256 at release |
| winget (Windows) | `winget install astral-sh.uv` then `uv tool install mi-subagent` | see below |

**Why no native winget manifest in v0.1:** winget installs an installer or a portable
executable, and mi is a Python package with no native build. The supported Windows path
is winget for `uv` (an official package), then one `uv` command. A native winget package
needs a standalone, signed `mi.exe` (e.g. a frozen build). That is a follow-up, kept out
so that v0.1 adds no build-time machinery that must itself be audited.

## Release checklist

1. Bump `version` in `pyproject.toml` and `src/mi_bot/__init__.py`.
2. `make test`, `make test-model`, and `uv run python scripts/pin_registry.py --check`.
3. Tag `vX.Y.Z` and push the tag: `release.yml` builds and publishes to PyPI.
4. Update `homebrew/mi-subagent.rb` (`url`, `sha256`) in the tap.
