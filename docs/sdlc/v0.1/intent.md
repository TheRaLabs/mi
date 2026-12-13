# Intent: mi v0.1, a local subagent for sensitive tasks

**Date:** 2026-12-13 · **Status:** accepted (scope and language settled in chat, 2026-12-13)

## Problem

AI agents (Claude, ChatGPT, Codex, local coding agents) increasingly need to act with the
user's credentials and personal details: call an API with a token, fill a form with an
address, run `gh` as the user. Today the only way is to hand the secret to the agent, which
means it enters a cloud model's context, its logs and possibly its training data. Password
managers keep secrets safe at rest but offer no way to *use* one without revealing it to
whoever asked.

## Proposed outcome

An open-source tool, `mi` (PyPI: `mi-bot`), that any MCP-capable agent can hand a sensitive
task to. A small LLM running entirely on the user's machine plans the task, a tool layer
injects secrets just in time, and the calling agent gets back a scrubbed result in a fixed
contract: `{ "status": "ok" | "error" | "needs_user", "summary": string, "data": object }`.

Checkable after v0.1:

- `uvx mi-bot init` on an 8 GB CPU-only machine detects the hardware, downloads and
  verifies a pinned llama.cpp build and a tier-1 model, and prints MCP config snippets.
- An MCP client (stdio or local HTTP) can call `run_task` and complete a real task, such as
  an authenticated HTTP call, without the secret value appearing in anything returned to it.
- The eval suite runs on the tier-1 model on CPU and reports accuracy, leak rate, tokens/s
  and peak RAM.

## Affected users and systems

- Users of agents who want secrets kept off cloud models. Baseline is an 8 GB laptop with no
  GPU, on Linux, macOS or Windows.
- External integrations: llama.cpp release binaries (GitHub), GGUF models (Hugging Face),
  optionally Ollama, plus the secret-store CLIs (1Password `op`, Bitwarden `bw`,
  `keepassxc-cli`, `pass`) and OS keychains.
- Contributors who submit eval results for new models and hardware.

## Constraints

- Python with **no runtime dependencies** (stdlib only); chosen in chat on 2026-12-13.
  Dev-only tools (pytest, ruff) are fine.
- Full v0.1 scope (every section of the brief), chosen in chat. Backends that can't be run
  on this Mac are tested against fake CLIs here and on real OSes in CI.
- Name: `mi`; distribution `mi-bot` because `mi` is taken on PyPI.
- Never require a GPU. Every default is designed for tier 1 (8 GB, CPU).
- No telemetry. Network traffic only for install-time downloads and the user's own tools.
- License Apache-2.0. Models that are the default must be permissively licensed.
- Model choices date from Dec 2026 and live in one registry file.

## Open questions

- No official org publishes a Q4_K_M GGUF of Qwen3.5-2B (the brief's tier-1 default) or
  Qwen3.5-9B. That conflicts with "download only from official org repos", so the user has
  to choose (spec, flagged concern 1).
- Which secret-exposure mode is the default (spec, design).
- How much `run_command` and `http_request` may do with no per-secret policy (spec,
  security).

## Not doing

- vLLM or any multi-user serving.
- A browser-automation form filler. v0.1 fills plain HTML forms over HTTP and documents the
  limit.
- Biometric confirmation. v0.1 confirms with an OS dialog, which satisfies "OS prompt or
  biometric where available", and documents biometric as a follow-up.
- Publishing to PyPI, Homebrew, or winget, or creating a GitHub repo. Those need the user's
  accounts. v0.1 ships the manifests and the release workflow, ready to run.
- Windows named-pipe transport. HTTP on 127.0.0.1 with a bearer token covers Windows.
