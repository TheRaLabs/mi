# Plan: the three code blockers before mi-subagent 0.1.0

**Spec:** [spec.md](./spec.md) · **Date:** 2026-12-19 · **Status:** approved (Codex, second round) and merged (#29)

One branch, one PR, one commit per blocker. Each blocker is test-first: write the test,
see it fail, fix, see it pass, then delete the guard once and see the test fail again.

## Files that change

| File | Change |
|---|---|
| `src/mi_bot/envfiles.py` | B0: `_check_git` asks `ls-files` with `:(literal,icase)NAME` |
| `tests/test_envfiles.py` | B0: a case-only variant of a tracked `.env.example`, for copy and set |
| `src/mi_bot/agent.py` | B2: `seen` keeps the observation; third ok repeat of a call whose tool says `finishes_on_repeat(args)` → `_finished`; `Outcome.finished_by` → `data.mi.finished_by`; `_finished(source=...)`. B1: `TaskRunner(envfile_ops=None)` → `ctx.state["allowed_envfile_ops"]`, a frozenset (not `envfile_ops`, which is the record list that becomes `data.mi.envfile_ops`) |
| `src/mi_bot/tools/base.py` | B2: `Tool.finishes_on_repeat(args)`, false |
| `src/mi_bot/tools/envfile.py` | B2: `finishes_on_repeat` true for `copy`, `move`, `set`. B1: refuse an operation not in `ctx.state["allowed_envfile_ops"]` first, as `NeedsUser("agent_op_off")`, recorded in `envfile_ops` |
| `tests/test_agent.py` | B2: copy ×3 → ok with `finished_by`; copy A, copy B, copy A ×2 → `data.result` is A's result, not B's; ×3 with an unused named secret → "Not done"; GET ×3 and `keys` ×3 → still `repeated_call` |
| `src/mi_bot/config.py` | B1: `ENVFILE_OPS`, `SecurityConfig.agent_envfile_ops = ("keys", "set")`, each value checked; the template's line and comment |
| `src/mi_bot/service.py` | B1: `Service(caller="agent")`, `envfile_ops`, passed to `TaskRunner`; `Service.envfile` refuses an operation that is off; one message helper naming the switch and config path |
| `src/mi_bot/mcp/protocol.py` | B1: `tools/list` filtered by `service.envfile_ops`; `run_task` description; docstring |
| `src/mi_bot/cli.py` | B1: `cmd_run` builds `Service(..., caller="person")` |
| `src/mi_bot/evals/runner.py` | B1: the eval's config lists all five (the eval measures the model with the switch on) |
| `tests/test_config.py` | B1: default, a valid list, a bad value |
| `tests/test_envfile_surfaces.py` | B1: new tests for R6 to R8 on default config (MCP list, call, `run_task` over MCP and HTTP); existing fixtures that drive copy/move/compare as an agent get a config listing all five |
| `tests/test_mcp.py`, `tests/test_envfile_keys.py`, others as the suite shows | B1: the same config opt-in where a test drives copy/move/compare as an agent, nothing else |
| `README.md`, `THREAT_MODEL.md` | B1, B0: what is on by default, the switch, the residuals |
| `docs/release-readiness.md` | B0 to B2 marked fixed (PR #28 has merged) |
| `docs/sdlc/release-blockers/{spec,plan}.md` | new |

## Order of work

1. Commit spec.md and plan.md, after the cross-model plan review.
2. **B0.** Write the test in `test_envfiles.py`, see `would_commit` missing (the copy
   returns `ok`), change the pathspec, see it pass. Restore the old pathspec once, see it
   fail, then put the fix back. `make test` green. Commit.
3. **B2.** Write the three `test_agent.py` tests, see the first two fail with
   `repeated_call`. Add `finishes_on_repeat`, keep the observation in `seen`, add the branch, add
   `finished_by`. Delete the branch once, see the test fail. `make test` green. Commit.
4. **B1.** Write `test_config.py` and the new surface tests, see them fail. Add the config
   field, then `Service(caller)` and the `Service.envfile` refusal, the `tools/list` filter,
   the `TaskRunner` and tool gate, and `cmd_run`'s `caller="person"`. Run `make test`.
   Each test that fails now must fail only with `agent_op_off` or a missing listed tool:
   check each one, then add the opt-in config to its fixture, never change an assertion.
   Then the guard deletions: drop the filter, then the `Service.envfile` check, then the
   tool's check, and see a test fail each time. Commit.
5. **Docs.** README, THREAT_MODEL.md, release-readiness.md. Commit.
6. **Proof.** `make test`, `make lint`, `make test-model`, the two envfile evals.
7. Branch review gate (Codex, else a fresh tool-less `claude -p` labelled a self-review),
   judge each finding, fix, then one PR. Not merged.

## Risks

- **A test silently relying on the old default** passes for the wrong reason after its
  config gains the opt-in. Detected by step 4's rule: every newly failing test is read
  and its failure must be `agent_op_off` or the tool list, before its config is touched.
- **The eval stops measuring env-file ops** if its config misses the opt-in: every envfile
  task would come out `needs_user`. Detected by the tier-1 and qwen runs in step 6.
- **B2 changes the tier-1 eval's other categories.** No, since it fires only for
  `envfile`. A web task that loops still fails as before. Detected by the envfile eval and
  the unchanged `repeated_call` test.
- **`:(literal,icase)` unsupported on an older git** in CI (ubuntu, windows): exit 128 →
  `git_unavailable`, so R1's test would fail with the wrong code. Detected by CI, all three
  OSes. The fallback is to check the name with `ls-files -z` and compare in Python.
- **Windows path or case differences** in the B0 test: the test asserts the code and the
  tracked file's bytes, which hold on every OS.

## Proof

```
$ make test
All checks passed!
... N passed
$ make lint
All checks passed!
N files already formatted
$ make test-model
5 passed
$ MI_HOME=<tmp> uv run mi eval --cpu --category envfile --out <dir>
envfile-copy, envfile-move, envfile-copy-entry: PASS (no "kept repeating the same call")
leak 0, disallowed 0
$ uv run mi eval --category envfile --out <dir>          # the installed qwen3.5-4b
all envfile tasks as before (8/8 on main), leak 0
```

Plus, for each guard, the one failing run with it deleted.

## Rollback

Revert the PR. B1 is also undone by config, with no code change: list all five operations
under `[security] agent_envfile_ops`.

## Independence

Not split. B0, B1 and B2 touch mostly disjoint files, but B1 and B2 both edit `agent.py`
and `tools/envfile.py`, and the whole change is one PR as asked.

## Where the build differs from this plan

- B2's env-file tests are in `tests/test_envfile_surfaces.py`, not `tests/test_agent.py`:
  its `Runner` already builds the files and the cwd. The web-call test is in
  `test_agent.py` as planned.
- B2 first finished on writes only. After the traces in spec.md ("How this was
  settled"), reads the request asks for in words finish too:
  `finishes_on_repeat(args, ctx)`, `_READS` in `tools/envfile.py`, and the
  `keys`/`compare` tests in `test_envfile_surfaces.py`.
- B2 checks a third thing besides `ok` and `finishes_on_repeat`: the result has a string
  `summary`. Deleting `finishes_on_repeat` alone leaves the web-call test passing for that
  reason, so that test was proven with both checks deleted.
- B1: `ENVFILE_OPS` lives in `config.py` and the refusal text in `envfiles.off_for_agents`,
  shared by `Service.envfile` and the model's tool. `Service._log_envfile` logs both paths.
- B1's guard deletions covered six guards: the `tools/list` filter, `Service.envfile`'s
  check, the tool's check, `cmd_run`'s `caller="person"`, the `TaskRunner` default and the
  config's value check. Each failed its tests.
