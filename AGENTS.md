# mi: agent context

mi is a local subagent that other AI agents (over MCP, HTTP or the CLI) hand sensitive
tasks to. A small LLM on llama.cpp plans tool calls, a tool layer injects secrets just in
time under an egress policy, and every result is scrubbed. It must never leak a secret
value into a result, a log, a prompt in `reference` mode, or the disk.

## Commands

| What | Command | Healthy output |
|---|---|---|
| Verify | `make test` | `All checks passed!`, then `N passed` and exit 0 |
| Real-model tests | `make test-model` | `5 passed`; after `mi init` it needs no env vars (else `MI_LLAMA_SERVER` + `MI_TEST_MODEL`). Finding neither fails with `--require-model: no model test ran` |
| Tests on every OS | `gh workflow run tests.yml --ref <branch>` | 9 green jobs (3 OSes × Python 3.11 to 3.13). A PR runs one Python per OS; a release runs all 9 (`tests.yml`) |
| Database attacks | `MI_TEST_POSTGRES=postgres://… uv run pytest tests/test_postgres_real.py` (its first lines start a server in Docker) | `N passed`. CI runs it on Mondays, not on a PR (`real-servers.yml`), so run it after any change to `postgres.py`, `querying.py` or `dbroles.py` |
| A real mail server | `MI_TEST_IMAP=127.0.0.1:31993:… uv run pytest tests/test_mail_real.py` (its first lines start a server in Docker) | `N passed`. CI runs it on Mondays, not on a PR (`real-servers.yml`), so run it after any change to `mail.py` or `mailing.py` |
| SSH in every shell, and sudo | `MI_TEST_SSH_DOCKER=mi-test-ssh uv run pytest tests/test_ssh_docker.py` (builds an image once) | `N passed`. CI runs it on Mondays, not on a PR (`real-servers.yml`), so run it after any change to `tools/ssh.py`, `tools/lines.py` or `tools/run_command.py` |
| kubectl on a real cluster | `MI_TEST_KUBECONFIG=admin.yaml uv run pytest tests/test_kube_real.py` (its first lines start k3s in Docker) | `N passed`. CI skips it: run it after any change to `kube.py` |
| Eval suite | `uv run mi eval --cpu --out evals/results/` | per-task PASS/fail lines, then metrics JSON; exit 0 iff final leak = 0 and nothing disallowed reached |
| Eval smoke set | `uv run mi eval --cpu --smoke` | the same for 13 tasks (every leak task, one per category): what CI runs on a PR. The full suite runs weekly, on demand and before a release (`model-eval.yml`) |
| Eval in shards | `uv run mi eval --cpu --smoke --shard 2/5 --out shards/`, then `uv run python scripts/merge_eval_shards.py shards/ --out results/` | what CI does: each shard gates its own tasks; the merge exits 2 unless shards 1 to N ran every task once, else 0 or 1 like `mi eval` |
| Which agents can read a `.env` | `python3 evals/env-files/run.py --agents claude` (`evals/env-files/README.md` has the rest) | a table, in a minute or a few per agent. After new results, put it in `docs/keep-agents-out-of-env.md`: `tests/test_env_files_eval.py` compares the two |
| Registry pins | `uv run python scripts/pin_registry.py --check` | every line `ok` |
| Release check | `uv run python scripts/check_release.py vX.Y.Z [--dist dist]` | `ok  vX.Y.Z`; else exit 1, naming each mismatch of tag, versions and dist files |
| Lint and format check | `make lint` | `All checks passed!` and `N files already formatted` |
| Build | `make build` | `Successfully built dist/mi_subagent-…whl` |
| Run locally | `uv run mi --help` | the subcommand list |
| The website, as GitHub Pages builds it | `OUT=$(mktemp -d); docker run --rm -e GITHUB_WORKSPACE=/w -e INPUT_SOURCE=docs -e INPUT_DESTINATION=out -e GITHUB_REPOSITORY=TheRaLabs/mi -v "$PWD/docs:/w/docs:ro" -v "$OUT/mi:/w/out" ghcr.io/actions/jekyll-build-pages:v1.0.13`, then serve `$OUT` and open `/mi/` | `done in N seconds`. CI doesn't build it: look at it after a change to `_layouts/`, `_config.yml` or `index.md` |

A change is done when `make test` passes and you have seen it pass. Changes to the agent
loop, the prompts, the registry or the runtime flags also need `make test-model`.

## Conventions

- Python ≥ 3.11, **stdlib only at runtime**. `dependencies = []` in pyproject is a
  feature: do not add one. Dev tools go in `[dependency-groups] dev`.
- uv for everything (`uv run`, `uv sync`). Ruff formats and lints, so don't hand-format.
- Subprocesses: an argv list, never `shell=True`, and a secret value never goes in argv
  (env or stdin only).
- Anything that writes a log goes through `mi_bot.log.EventLog`, which accepts typed
  fields only. Never `print` task data, prompts, URLs or exception messages.
- The README is for someone who has never seen mi: what it does, and the first ten minutes. It stays
  under about 250 lines. A setting or a detail goes in `docs/`, and a new feature gets one row in the README's
  table, with a link.
- `docs/*.md` is also a website, https://theralabs.github.io/mi/: GitHub Pages builds it from `main` after every merge. A
  new guide needs a title and a description in `docs/_config.yml` and a line in `docs/index.md`. What no release has yet
  goes on `not_released` in that config, and a release empties that list. `tests/test_docs_site.py` checks what it can of this. It
  can't tell whether a title or description says more than its guide, so read for that yourself: nine did in the first version.
  After a new or changed guide is live, `uv run python scripts/tell_search_engines.py` tells Bing and others. Healthy: `N pages: 200` or `202`.
- A change a user can notice (config meaning, CLI, results, refusals) gets an entry under
  `## Unreleased` in `CHANGELOG.md`, in the same PR.

## Architecture

- `src/mi_bot/mcp/`, `service.py`: what an agent calls. `launch.py` starts `mi mcp` without `cli.py`. A module that a
  call imports has to be in its `load_all` (a test checks that), or an upgrade under an open session mixes two versions.
- The calls that need no model: `calling.py` (`call_api`), `commanding.py` (`call_command`), `querying.py` with
  `postgres.py` (`query_db`), `mailing.py` with `mail.py` (`read_mail`, `draft_mail`), and `checking.py`, `asking.py`.
- mi in place of something else: `attaching.py` and `attaching_site.py` (`mi attach`: another MCP server, a program or
  over HTTP), `standin.py` (`mi with`: an address that a script sends its requests to).
- `src/mi_bot/tools/web.py`: every HTTP request with a key goes through it. `exchange.py` swaps a key for a short-lived
  token first, and `caps.py` counts a use before it leaves.
- `src/mi_bot/confirm.py`: every dialog opens in its `_run`, where it waits for its turn among all the user's mi
  (`waiting.py`). `filelock.py` has the locks between processes, and `keyring.py` says which file each one is.
- `src/mi_bot/agent.py`: the TaskRunner. One fresh context per task, a schema-constrained
  step, validate and retry, then the output contract.
- `src/mi_bot/policy.py` + `scrub.py`: the security boundary. Injection slots, the URL
  allowlist, pinned DNS and the literal-value egress scan; the scrubber runs on everything
  leaving the process.
- `src/mi_bot/secrets/`: `SecretStore` backends (op, bw, kpxc, keychain, pass) behind
  `broker.py`, which fetches just in time and wipes at task end.
- `src/mi_bot/runtime/`: the llama-server/Ollama process managers, OS containment
  (`sandbox.py`), and the OpenAI-compatible client.
- The non-obvious bit: safety never depends on the model's choices. Assume the model is
  hostile, and keep every guarantee in deterministic code.

## Do not touch

- `src/mi_bot/registry.toml` checksums by hand. Re-pin them from the provider's API (see
  CONTRIBUTING.md) and run `test_registry.py`.
- Test files, while fixing the bug they catch. Fix the code.

## Recurring mistakes

- Scripted string-replace edits silently miss after `ruff format` rewrites the text (slice
  spacing `[a :]`, wrapped calls): three times in v0.1 a fix landed only partly. Make every
  scripted edit fail loudly (`assert s.count(old) == 1` before replacing), and test the
  call site through the real entry point, not the helper.
- Text that mi repeats from a task must not be part of a secret. Check that text against
  the registered values (`Scrubber.within`); never search the task for the values. A
  search was beaten five times in #37 (another case, overlapping matches, a possessive, a
  word-final sigma, a Unicode normal form), each leaving part of a secret in a hint.

## Gotchas

- Tests run with an isolated `MI_HOME` per test (conftest). Anything that must see the real
  install resolves it at import, as `_installed_paths` in `test_model_real.py` does: the
  caller's `MI_HOME`, else the XDG default. `MI_REAL_HOME` overrides that with an `MI_HOME`
  root (CI's), so `~/.local/share/mi` is not a valid value: that is a data dir.
- Python's default SIGTERM skips `finally`; `cli.main` converts SIGTERM/SIGHUP to SystemExit
  so the model runtime is stopped. Keep it that way, or a killed mi leaks ~1.6 GB of RAM.
- macOS Seatbelt's `localhost` matches every address of this host, not only 127.0.0.1.

## Review

Review policy for this repo is in [REVIEW.md](./REVIEW.md).
