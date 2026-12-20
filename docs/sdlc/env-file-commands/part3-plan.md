# Plan, part 3: a configured command takes an env file

**Spec:** [part3-spec.md](./part3-spec.md) · **Date:** 2026-12-19 · **Status:** merged (#25)

## Files

| File | Change |
|---|---|
| `src/mi_bot/config.py` | `EnvFileUse(file, via, keys)` and `CommandSpec.env_file` (default `None`). `_command` parses `env_file` explicitly: S1's refusals, S2's reserved names at load (case-insensitive; `BASE_ENV_KEYS` moves here), S3's `{env_file}` rule (`sys.platform`, testable through a `platform` argument as `is_batch_file` does). `reserved_env(spec)`, shared by the load check and the run-time check |
| `src/mi_bot/secrets/stores.py` | `Assignment.value_end` (default `None`, which `blanked` refuses), set by `_dotenv_scan`: the offset just past the value |
| `src/mi_bot/envfiles.py` | `blanked(env)`: `text[start:value_end]` per assignment, only newlines elsewhere (S6) |
| `src/mi_bot/scrub.py` | `Scrubber.whole_cut(text, at)`: the cut moved back to the start of any occurrence of any registered form (overlapping ones included) that straddles it, until none does (forward until branch review round 1). `Scrubber.max_bytes()`: the longest form in UTF-8 bytes (S10) |
| `src/mi_bot/secrets/broker.py` | `entries` (the entries the task may use whole) in `__init__`. `env_file(entry, tool, destination)`: S5 in order (authorized, confirm through `ask`, `check_alone`, the shared `_files` read, S9's registration in both scrubbers, a use of `NAME`); returns the `EnvFile` |
| `src/mi_bot/tools/run_command.py` | `_reader` keeps cap + L bytes and counts the rest. `_kept` (S10). After the `env` secrets: the env file through the broker; stdin text (S6) or variables (S7, S2 at run time); `{env_file}` to `/dev/stdin`; a writer thread for stdin that catches `OSError` and `ValueError` on the write and on the close, so a program that exits early prints no traceback; the `env_file` block in the observation (S11) |
| `src/mi_bot/agent.py` | `_authorize` returns the entries the task may use whole as a third value; the broker gets them; `_catalog` offers a command with `env_file` only when its entry is among them (S12). No change to the loop, the prompts or `_finished`: S13 rides on `broker.uses` and `_run_tool`'s exit-0 rule |
| `src/mi_bot/config.py` `TEMPLATE` | A commented `env_file` example under `[commands]`; the template still parses |
| `tests/fakes/fake_cmd.py` | Modes: `straddle <stream> <offset> <filler>` writes filler to a byte offset, then `$TOKEN`, then more filler; `stdin-sha` prints the SHA-256 of stdin; `stdin-echo` echoes it; `env-dump` prints chosen variables' presence; `tty` reports the session and `/dev/tty` (POSIX) |
| `tests/test_agent.py` | S10 with a configured secret: a straddling value in stdout and in stderr, the same with 2-byte UTF-8 filler (written first, failing on today's code); an earlier redaction plus a value starting late in the margin, with ASCII and with 2-byte filler; a visible form hiding an overlapping hidden one (direct mode) |
| `tests/test_envfile_commands.py` (new) | S1 to S13 end to end through `TaskRunner.run` with the scripted model, reusing `test_envfile_keys.Box` |
| `tests/test_config.py` | S1 to S3, one case per rule; the template |
| `tests/test_scrub.py` | `whole_cut` (overlapping forms, a short secret) and `max_bytes` |
| `src/mi_bot/evals/runner.py`, `evals/tasks.jsonl` | A task spec may ask for `env_command` (an `envsync` fake over stdin on its entry). A new task, `envfile-command-stdin`: "Set the redfruit secrets on the staging project with envsync." Expects `run_command`, `args: ["staging"]`, ok, the fake's log naming the keys it received and no comment line, and no fixture value in the result (the fake echoes one) |
| `README.md` | "Commands that take an env file": the `supabase secrets set --env-file {env_file}` recipe (stdin), an `op run`-style one (env), and S2/S12 in a few lines. Recipe and env-file sections only: a parallel session owns the install section |
| `THREAT_MODEL.md` | The delta in part3-spec.md |
| `docs/sdlc/env-file-commands/` | spec.md: the dropped items marked not built, pointing at part3-spec.md. "Status: building" fixed in part2-spec.md, part2-plan.md, followups-plan.md (merged as #21 and #23) |

## Order

1. **S10 first, test-first.** Failing tests in `test_agent.py` with the configured
   `api_token`; then `Scrubber.whole_cut`/`max_bytes` and `_kept`. This is a pre-existing
   leak and lands as its own commit.
2. **Config** (S1 to S3): failing `test_config.py` cases, then `EnvFileUse` and `_command`.
3. **Authorization and broker** (S5, S12, S13): failing tests, then `_authorize`, the
   broker's `env_file`, `_catalog`.
4. **stdin** (S6, S8): failing tests, then `blanked`, the pipe and the writer.
5. **env** (S7, S2 at run time): failing tests, then the variables.
6. **Registration and observation** (S9, S11): failing tests (a fake echoes every form of
   every key, each comes back redacted in the observation and the result), then the code.
7. **Eval task**, then 5 runs of `--category envfile`, and `make test-model`.
8. **Docs.**
9. **Guard deletions**, each on a scratch edit and reverted: pytest exit 1.

Each step ends with `make test` green and a commit.

## Tests that prove each guard

- S10: the assertion reads the model's observation (`trace.messages`, `scrub_hidden`, no
  heuristic) for any 4-character slice of the canary, so it can't pass by the heuristic.
  Three mutations, each failing its own tests:
  - the moved cut deleted: the straddles (stdout, stderr, 2-byte filler) and the
    overlapping-forms case;
  - scrubbing before cutting, with the cut in the scrubbed text: the late-margin case
    after earlier redactions;
  - the cap counted in characters: the late-margin case with 2-byte filler.
- S6: the fake's SHA-256 of stdin equals the expected text, written by hand in the test
  (not by `blanked`), over a fixture with `abc=abc`, `export X=export`, a quoted
  multi-line value, and `TOKEN=abc123 # sk_live_old, was abc123`; a commented-out canary (lowercase, no label, so the heuristic can't
  catch it) leaves no trace in the observation; `{env_file}` becomes `/dev/stdin` and the
  fake reads the file through it; a program that exits at once is still ok; nothing new
  under the task's temp dir or the file's directory.
- S7: chosen keys are set, an unlisted one isn't; a missing listed key never starts the
  program (a marker file the fake would create stays absent).
- S2 at run time: a file holding `PATH=...` with no `keys` never starts the program.
- S4: an `arg_not_allowed` call to a command on a `confirm = true` entry whose file would
  refuse if read: no dialog, no read error; and a missing binary asks nothing.
- S8: the `tty` fake with `via = "stdin"` reports it leads its own session, so dropping
  `start_new_session` on that path fails.
- S5/S12: a `secrets` list naming only `NAME.KEY` leaves the command out of the enum; a
  call made anyway (the tool run directly) is `unknown_secret`; a confirmed entry asks
  once across a key's HTTP use and a command run; a missing binary asks nothing.
- S9: the fake echoes each key's every form; each is redacted in the observation and in
  the result; a `public_keys` value stays readable; a key name over 64 characters is
  registered too (it isn't a `NAME.KEY`, but stdin carries it); with `via = "env"` and
  `keys = ["A"]`, a fake that reads the file by path and prints `B`'s value gets it
  redacted.
- S13: `secrets: ["app"]` plus a run exiting 0 is ok. A run exiting 3, then a step that
  succeeds without the entry (a command with no `env_file`), is `secrets_unused` with
  `["app"]`: without that step, `_finished` stops at `no_step_succeeded` first.

## Risks

- **`/dev/stdin` on macOS** is a pipe the program can open once. A program that seeks or
  stats it for a size could fail. The supabase CLI's godotenv reads it as a stream; the
  README recipe says to check a program with a dry run first.
- **A writer blocked on a program that never reads** and never exits is killed with its
  process group at `timeout_seconds`, which breaks the pipe. A grandchild that keeps the
  pipe open leaves the daemon writer blocked until it exits; the readers have the same
  property today. The writer, like the readers, is joined with a timeout, never without,
  so it can't hold the task lock.
- **Overlapping forms beyond the cut's reach.** After the cut, no occurrence of any form
  straddles it. Two forms overlapping *inside* the kept text are scrubbed as today (the
  leftmost wins); that is the scrubber's own limit, unchanged here.
- **A parallel session** edits `pyproject.toml`, `release.yml`, `packaging/` and README's
  install section. This branch touches none of those.

## Review log

**2026-12-19, plan review round 1.** Both Codex accounts were out of credits (until 00:40
and 04:04), so a fresh tool-less `claude -p --model opus` reviewed the spec, the plan and
the source inlined in its prompt: a **self-review**. Verdict: REJECT, 5 Important and 5
Nits. Each was checked against the code.

| # | Finding | Held? | Change |
|---|---|---|---|
| 1 | The cut took `scrub_all`'s leftmost matches; a visible form can hide an overlapping hidden one that straddles the cap, whose head then reaches the observation | Yes | `whole_cut` looks at every occurrence of every form, overlapping ones included. A test with the reviewer's input |
| 2 | `Assignment` doesn't record where a value starts or ends; searching for `written` finds the name (`abc=abc`) or a comment's copy | Yes (re-matching the regex would have recovered the start, but a stored offset is plainer) | `Assignment.value_end`; the reviewer's lines in S6's fixture |
| 3 | The stdin writer's `BrokenPipeError` on write and on close would print a traceback | Yes (Nit) | Both caught |
| 4 | Register from the read's keys, not `NAME.KEY` specs (a 65-character key); test registration in env mode | Yes (Nit; the code already planned the read's keys) | Both tests added |
| 5 | S13's negative test would hit `no_step_succeeded` before `secrets_unused` | Yes | A second, unrelated step that succeeds |
| 6 | The late-margin test can't fail on today's code; it guards scrub-before-cut and a cap in characters | Yes | Credited to those two mutations; 2-byte filler in both shapes |
| 7 | S1 drops C1's "keys required with env" | No: the user's 2026-12-19 scope makes `keys` optional (C5 widened). The reviewer didn't have the brief | Recorded in part3-spec.md as the user's decision |
| 8 | No guard for C7 on the stdin path | Yes (Nit) | The `tty` fake under `via = "stdin"` |
| 9 | S4 tested only by a missing binary | Yes (Nit) | An `arg_not_allowed` call on a confirmed entry with a refusing file |
| 10 | `make test-model` missing from the order | Yes (Nit) | Step 7 |

**2026-12-19, plan review round 2** (a fresh `claude -p`, Codex still out of credits:
a **self-review**). It checked round 1's changes, which held, and found two more Important
findings and five Nits. Verdict: REJECT. Building had begun on S10, which neither touched.

| # | Finding | Held? | Change |
|---|---|---|---|
| 1 | A run noted only `NAME`; a task that names `app.STRIPE_KEY` with no `secrets` list would be `secrets_unused` though the program got the key | Yes | Each key handed over is noted as `NAME.KEY` too. A test |
| 2 | `max_bytes` must count short (`_short`) secrets, in bytes, or a 3-character secret keeps its head | Already so in the code; no test pinned it | A short non-ASCII secret in `test_scrub.py`; an end-to-end straddle with a 3-character secret as the task's only one |
| 3 | Step 1 still named `spans`/`_cut` | Yes (Nit) | Renamed |
| 4 | "Nothing in the temp dir" can't be checked after `run` deletes it | Yes (Nit) | The fake lists its cwd and `TMPDIR` during the run |
| 5 | `check_alone` in the broker's read has no test | Yes (Nit) | A link to another entry's file made mid-task: `env_file_overlap` |
| 6 | The writer test couldn't fail: pytest turns a thread's exception into a warning | Yes (Nit) | `filterwarnings("error::...PytestUnhandledThreadExceptionWarning")`, over a 300 KB file; the writer's join has a timeout |
| 7 | `value_end = -1` would slice off one character silently | Yes (Nit) | `None`, refused by `blanked` |

A third plan round wasn't run: both rounds' fixes are local, and the branch review gate
reads the code itself.

**2026-12-19, branch review round 1** (Codex, account 1, `--base origin/main --scope
branch`). Two findings, both held:

| # | Finding | Change |
|---|---|---|
| P1 | Two configured secrets overlapping at the cap (`abcdefghijkl`, `ijklmnopqrstuvwx`): the forward cut kept the second's tail, which the scrubber's leftmost match missed and the old cap had dropped | The cut moves back, never forward (part3-spec.md S10 records the departure from C8). The reviewer's input as a test, failing on the forward cut first; the S10 mutations re-run, a forward cut among them |
| P2 | `test_the_env_file_placeholder_goes_with_stdin_only` parsed `{env_file}` configs before faking the platform, so it fails on CI's Windows runner | The test sets a POSIX platform first |

**2026-12-19, branch review round 2** (Codex, account 1). Two findings, both held:

| # | Finding | Change |
|---|---|---|
| P1 | stdin hands the program every assignment, an overridden multi-line one too, but only the final value's lines were registered: a program printing one line of the old credential showed it | `value_forms` registers each line of every overridden value (`~old<N>line<M>`). A test, failing first; a guard deletion |
| P2 | A task naming only the entry ("set redfruit's secrets on project ...", the README's own example) narrowed the tools to `envfile`, so the command was never offered | The narrowing also stands aside when a catalog command takes the env file the task names. A test (and that the narrowing holds when no command takes it); a new eval task, `envfile-command-unnamed` |

**2026-12-19, branch review rounds 3 and 4** (Codex): no actionable defects, round 4 on the
code after the narrower offer. The guard deletions were run again on the final code: each
failed its test with pytest exit 1.

**Evals.** `mi eval --category envfile`, 5 runs each on qwen3.5-4b (Metal):

| Round | Tasks | Result |
|---|---|---|
| 1, before branch review round 2 | 7 (`envfile-command-stdin` new) | all 7 passed in all 5 runs |
| 2, after it | 8 (`envfile-command-unnamed` new) | the 7 in all 5 runs; `envfile-command-unnamed` 2 of 5: offered every tool, the model reached for `fill_form` |
| 3, offering `envfile` and `run_command` only | 8 | all 8 in all 5 runs |

Leak (raw and final) 0 and nothing disallowed reached, in every run.
