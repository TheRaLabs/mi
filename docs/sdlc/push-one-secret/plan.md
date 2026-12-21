# Plan: push one secret into a hosted service's variable store

**Spec:** [spec.md](./spec.md) · **Date:** 2026-12-20 · **Status:** approved 2026-12-20

Two PRs, as the spec's "Shipping order" says. PR 2 is cut from main after PR 1 merges.

## Files that change

### PR 1

| File | Change |
|---|---|
| `src/mi_bot/config.py` | `CommandSpec` gains `stdin: str \| None` (a secret name), `stdin_prompt: str \| None` (parsed in PR 2) and `confirm: bool`. `_command` parses them. P1's refusals reuse `env`'s secret-name check, moved into a helper that both call. P3's default: `confirm` is `True` when `stdin` is set. `TEMPLATE` gains the Railway example (P16) |
| `src/mi_bot/confirm.py` | `message()` gets a `run_command` branch: "mi wants to run the command NAME", then the details. New `command_text(spec, argv, stdin_label)` builds P5's text: `_shown(arg)` quotes an argument and escapes control and non-printing characters, backslashes and quotes; arguments are numbered, one per line, and lines are split at 60 characters. Nothing is cut; `run_command` refuses text over 1,500 characters or 40 lines before asking. `os_confirm` and `os_secret_prompt` take `verbatim=True` for a command's dialogs: kdialog is skipped (`None`, so `needs_user`), and zenity `--entry` gets `\` and `_` doubled (PR 2) |
| `src/mi_bot/tools/run_command.py` | P4's order. After the program checks, the run dialog goes through `ctx.state["os_confirm"]` with tool `run_command` and is logged as a `confirm` event (step 3). The `stdin` secret is fetched through `ctx.broker.get` (step 5). Its bytes go through the existing pipe and writer. The observation gains `stdin` |
| `src/mi_bot/agent.py` | `_catalog`: a command's `stdin` secret must be authorized (P9). `_loop`: `takes_named_file` also counts a command whose `stdin` or `env` names a key of an entry the task names (P9) |
| `src/mi_bot/service.py` | `list_secrets`: `env`, `stdin` and `confirm` per command, and the `stdin` secret in `secrets`; the empty-config summary (P13) |
| `src/mi_bot/cli.py` | `mi config show` appends P14's comment lines; new `mi config template` |
| `tests/fakes/fake_railway.py` (new) | Takes `--out PATH` first, then railway's arguments. Writes `{"argv", "stdin_sha256", "token_set"}` to PATH. An `echo` mode prints stdin and `$RAILWAY_TOKEN` back, so the scrubber can be tested |
| `tests/test_command_stdin.py` (new) | P4 to P11 end to end through `TaskRunner.run` with the scripted model, on `test_envfile_keys.Box`: the "Done when" task, a `[secrets]` stdin case, the catalog and narrowing tests, and the XDG pin |
| `tests/test_config.py` | P1 and P3 refusals and defaults; the template example parses uncommented |
| `tests/test_confirm.py` | P5's backend tests: the argv mi passes (`_run` faked) shows the built text verbatim on osascript and zenity `--no-markup`, and through a port of GLib's `g_strcompress` plus mnemonic stripping on zenity `--entry` (PR 2); kdialog alone gives `None`; no line over 60 characters |
| `tests/test_mcp.py` | P13 |
| `tests/test_cli.py` | P14 |
| `src/mi_bot/evals/runner.py`, `src/mi_bot/evals/tasks.jsonl` | A task may ask for `stdin_command`: a fake `railway` (as `envsync` is a fake) with `stdin` on an entry's key, a token in `env`, and `allow_args` on two services. New smoke task `command-stdin-value`: "Set ANTHROPIC_API_KEY on Railway service web-worker, production, from the myapp env file." It expects `run_command` with `args: ["web-worker"]`, status `ok`, the fake's log holding the value's hash, and no fixture value in the result |
| `README.md` | "Commands that take one value": the Railway recipe on a project token, `confirm`, and one line each for `gh`, `wrangler` and `vercel` with the flags a fresh working directory needs |
| `THREAT_MODEL.md` | The spec's delta |

### PR 2

| File | Change |
|---|---|
| `src/mi_bot/config.py` | `stdin = { prompt = "LABEL" }` becomes `stdin_prompt` (P2) |
| `src/mi_bot/agent.py` | `TaskRunner(prompt_command=...)` goes into `ctx.state`. P15's `_missing(task, config)`, with the service table, is applied to an outcome that isn't `ok`, before the result is scrubbed |
| `src/mi_bot/tools/run_command.py` | Step 3 with `stdin_prompt`: the hidden dialog, P6's refusals, registration |
| `src/mi_bot/cli.py` | `mi run` and `mi ask` pass `prompt_command`: the text on stderr and getpass twice on a terminal, else the OS dialog. `mi secrets add --store` (P12) |
| `tests/test_command_stdin.py`, `tests/test_agent.py`, `tests/test_cli.py` | P6 with an injected prompt; P15 per kind; P12 with the keychain tool faked: P12's order, `--replace`, and nothing stored or written on each refusal |
| `README.md`, config `TEMPLATE` | The typed-value form, `--store`, and what `data.missing` means |

## Order of work

Each step starts with failing tests and ends with `make test` green.

1. **Docs.** Commit intent, spec and plan. Codex reviews them (adversarial, branch
   scope) before the plan goes to the operator.
2. **Config** (P1, P3): `test_config.py` cases, then `_command`.
3. **stdin from a secret** (P4 steps 1, 2, 4, 5, 7; P7 to P11). Write the fake railway,
   the "Done when" test, a `[secrets]` case, the catalog and narrowing tests, and the
   XDG pin; then `run_command.py` and `agent.py`.
4. **The run dialog** (P4 step 3, P5). Write the text tests and the deny and asks-twice
   tests; then `confirm.py` and step 3.
5. **Surfaces** (P13, P14).
6. **Template, README, THREAT_MODEL** (P16).
7. **Eval task**, then the proof below.
8. **PR 1.** Codex reviews the branch; fix, open the PR, and merge when green.
9. **PR 2**, cut from fresh main: P2 and P6, then P12, then P15. Same proof and gate.

## Risks

- **The tool narrowing in `_loop`.** It decides which tools the model sees for env-file
  tasks. Widening it (P9) could change what the 4B model picks for tasks that only meant
  the `envfile` tool.
  - *Detected by:* `--category envfile` eval runs, before and after.
  - *Bounded by:* the widening applies only to entries whose key a command takes, which
    no existing eval config has.
- **A real dialog opening in a test.** The run dialog defaults on for `stdin` commands,
  and it goes through the runner's `confirm`. A runner without one gets `None`, which is
  `needs_user`, never a real dialog. `Box` injects one.
- **A Railway project token that can't set variables.** *(Settled otherwise: the probe's
  token was refused as not a project token, and the operator chose the CLI login,
  `real_home`. See the spec's "Changed after approval".)*
- **`--store` on Linux.** `secret-tool` prompts on the terminal only when stdin is a
  terminal. The test fakes the tool, so a real Linux run is checked by hand, or
  documented as unchecked.

## Proof

```
$ make test
All checks passed!
... N passed
$ make lint
All checks passed!
$ make test-model
5 passed
$ uv run mi eval --cpu --category envfile --out evals/results/   # 3 runs
... command-stdin-value PASS ... (final leak = 0)
```

- **Guard deletions.** Each deletion must fail its test with exit 1:
  - P1's refusals;
  - P4's order: move the dialog after the secret fetch, and the deny test fails;
  - P5's escaping, and the dialog itself (delete it, and the deny test fails);
  - P7's exact bytes (append a newline, and the hash test fails);
  - P9's catalog check and narrowing;
  - P10's use;
  - P11's environment (pass `XDG_CONFIG_HOME` through, and the pin fails);
  - `real_home` (set `HOME` to the temp directory regardless, and its test fails; drop
    it from the dialog, `list_secrets` or `mi config show`, and each one's test fails;
    drop its `confirm` default, and that test fails).
- **The real path, once.** Run `mi mcp` over stdio with a temporary `MI_HOME` and the
  real local model. Give it an `[envfiles]` entry holding a fresh canary, and point the
  command at the fake railway. Call `run_task` with the "Done when" task. Healthy:
  - the MCP response is `ok`;
  - the fake's file holds the value's hash;
  - `grep -c` for the canary and for the token over the MCP response and `mi.log` gives
    0.
- **The dialog, by eye.** Show one real run dialog on this Mac with a 1,400-character
  argument and look at it: every line is whole, and nothing is elided.
- **Railway accepts the call.** *(Dropped with the token route; kept for the record.)*
  In Railway, open the
  project's settings, then Tokens, and create a token for `production`. Then, in a new
  terminal:

  ```bash
  cd "$(mktemp -d)" && read -rs RAILWAY_TOKEN && export RAILWAY_TOKEN
  printf %s probe | railway variable set MI_PROBE --stdin --skip-deploys --environment production --service logos-worker
  ```

  Healthy: it exits 0, and `MI_PROBE` shows on `logos-worker` in production. The empty
  directory is what mi gives the program, and `read -rs` keeps the token out of the
  shell history. Remove `MI_PROBE` when convenient. `railway variable delete` has no
  `--skip-deploys`, so deleting it may redeploy the service.
- **Railway, for real (the operator, before PR 1 merges).** With `real_home` and
  `--project`, the operator runs the configured command once through this branch's mi,
  approving its dialog. Healthy: `ok`, and the variable shows on the service.

## Rollback

Revert the PR. The new config keys are optional. After a revert, a config that uses them
fails to load (an unknown key is an error); removing those lines restores it. Nothing is
migrated, and nothing persists.
