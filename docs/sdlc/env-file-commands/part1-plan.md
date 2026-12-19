# Plan, part 1: env-file operations and `mi ask`

**Spec:** [part1-spec.md](./part1-spec.md) · **Date:** 2026-12-16 · **Status:** merged (#20)

## Files

| File | Change |
|---|---|
| `src/mi_bot/secrets/stores.py` | `_dotenv_assignments` scanner (shared); `_dotenv_value` on top of it, unchanged in behaviour; `read_env_file` and `EnvFile` (P1–P5) |
| `src/mi_bot/envfiles.py` (new) | Resolve, `keys`, `compare`, `copy`, `move`, `set`, atomic write, git guard, lock, confirm hooks (P6–P16) |
| `src/mi_bot/confirm.py` | `os_secret_prompt` (hidden-answer dialog) for `set` |
| `src/mi_bot/tools/envfile.py` (new), `tools/__init__.py` | The model tool, grounding (P18, P19) |
| `src/mi_bot/agent.py` | Gate the tool on the task text; pass task text, context, cwd and the write-confirm callback through `ctx.state`; `data.mi.envfile_ops`; restore `status` and mi's `data.error` after the scrub (P21, P22) |
| `src/mi_bot/service.py`, `src/mi_bot/mcp/protocol.py` | Five `envfile_*` MCP tools; `run_task` description mentions `context.cwd` |
| `src/mi_bot/cli.py` | `mi envfile ...`, `mi ask`, `--yes`, the stderr y/N (P17, P20) |
| `src/mi_bot/evals/runner.py`, `evals/tasks.jsonl` | An env-file fixture per task, `context.cwd`, `envfile:` effects, an unchanged-files check, fixture values as leak canaries |
| `tests/test_stores.py`, `tests/test_envfiles.py` (new), `test_agent.py`, `test_cli.py`, `test_mcp.py`, `test_privacy.py`, `test_eval_runner.py` | Tests, each written to fail first |
| `README.md`, `THREAT_MODEL.md` | Docs, and the part-1 delta |

## Order

Each step: write the failing test, watch it fail, write the code, watch it pass. `make
test` stays green at the end of each step.

1. Per-key regression cases (P4) pass on today's code. Refactor to the scanner; they
   still pass.
2. `read_env_file`: structure, value rules, readings, line endings (P1–P3, P5).
3. `envfiles.py`:
   1. resolve and shape (P7);
   2. `keys` and `compare` (P8);
   3. atomic write (P12);
   4. git guard (P13), against real temp repos;
   5. `cp` and `mv` (P9, P10);
   6. `set` (P11);
   7. the lock (P14);
   8. confirm (P15).
4. Surfaces: the CLI `mi envfile` and the MCP tools (P6, P16).
5. `mi ask`, `--yes` and the y/N (P17, P20).
6. The model tool, gating, grounding, record and registration, plus status restore
   (P18, P19, P21, P22). Then P23's real-entry-point tests with the scripted model.
7. Eval tasks and runner support.
8. Docs.
9. Guard deletions; `make test`, `make lint` and `make test-model`. `mi eval` on the
   envfile tasks, 5 runs with `qwen3.5-4b`.
10. Review: Codex if an account has credits, else a fresh `claude -p` self-review. Then
    the PR, with no merge.

## Risks

- **The refactor changes the per-key reader.** The regression cases and all existing
  tests must pass before step 2.
- **The parser emulations are wrong.** They're taken from the source. `set` only writes
  a form whose three readings agree under those emulations.
- **The 4B model misses grounding.** The eval says so. The fallback is better tool
  examples, then a deterministic parser for the common sentence shapes, which isn't in
  part 1.
- **The `.env` hook blocks `.env` paths in my own commands.** Tests create their files
  in `tmp_path` and never name them in a shell command.
