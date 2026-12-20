# Plan: env files in mi

**Spec:** [spec.md](./spec.md) · **Date:** 2026-12-15 · **Status:** approved, and built in three parts. Part 1's plan is [part1-plan.md](./part1-plan.md). It assumes the
recommended option for F1, F2, F4, F5 and F6, and needs F3's probe before step 5.
Rewritten after the user's new requirements (D1 to D4). The review rounds are logged at
the end.

## Files that change

| File | Change |
|---|---|
| `src/mi_bot/secrets/stores.py` | One assignment scanner shared by the per-key reader and `read_env_file()`, which returns an `EnvFile`: strict rules, the four readings, overridden values, the normalized text, and the text with comments blanked |
| `src/mi_bot/config.py` | `[envfiles.*]` (`EnvFileSpec`, per-key settings). `[commands.*].env_file` and `model_args`, both parsed in `_command`. `NAME.KEY` allowed in `env`. The config template |
| `src/mi_bot/envfiles.py` (new) | The operations: resolve a file (D2), `keys`, `compare`, `copy`, `move`, `set`, the atomic write (D8), the git guard (D9), value rendering for `set` |
| `src/mi_bot/secrets/broker.py` | Keys as secrets (`NAME.KEY`): one `EnvFile` read per task, a per-key value, whole-file registration (B3), the record of env-file runs and envfile operations (C9, F-R1), and the wipe |
| `src/mi_bot/agent.py` | The catalog builds `NAME.KEY` secrets from key names at task start (A2, A5, A6), and authorizes `NAME` or `NAME.KEY` (A3). `status` is restored after the scrub, and `data.mi.env_files` and `data.mi.envfile_ops` come from the broker (F-R1). E2's gate lives here, since `Tool.available(catalog)` can't see the task text. The task text, `context.cwd` and E4's confirm callback reach the tool through `ctx.state` |
| `src/mi_bot/budget.py` | `MAX_CATALOG` counts an `[envfiles]` entry as one (A5) |
| `src/mi_bot/policy.py`, `src/mi_bot/tools/web.py` | `PLACEHOLDER` and the specs accept `NAME.KEY`. File values are not added to the literal check (D1, dropped item 2) |
| `src/mi_bot/scrub.py` | Digest forms and markers, exact-marker opacity, mi's own field names kept as keys, and a cut-in-raw-coordinates helper (C8) |
| `src/mi_bot/log.py` | `"sha256"` in `SCRUB_KINDS`, and the new error codes are identifier-shaped |
| `src/mi_bot/tools/run_command.py` | C3's order, the `via` handover, the stdin writer, `{env_file}`, `model_args`, the cap after scrubbing, the run recorded at spawn, and `compare` |
| `src/mi_bot/tools/envfile.py` (new) | The model's `envfile` tool: schema, examples, grounding (E3), and the confirm callback (E4) |
| `src/mi_bot/tools/__init__.py`, `src/mi_bot/prompts.py` | Register the tool. The compact envfile line in the catalog |
| `src/mi_bot/mcp/protocol.py`, `src/mi_bot/service.py` | Five `envfile_*` tools. `list_secrets` with `kind: "env_file"`. `run_task`'s description mentions `context.cwd` |
| `src/mi_bot/cli.py` | `mi envfile keys\|compare\|cp\|mv\|set`. `mi ask` as an alias of `run`, adding `context.cwd` and `--yes`. The y/N on a terminal (E4) |
| `src/mi_bot/evals/tasks.jsonl`, `src/mi_bot/evals/runner.py` | Five `envfile-*` tasks. An `envfile:` effect check, and a fixture-snapshot check that no other file changed |
| `tests/fakes/fake_cmd.py` | Modes: `stdin-sha`, `print-file`, `session`, `print-env KEY`, `digests-json`, `big` (a value straddling the cap) |
| `tests/fixtures/envfile/` (new) | Good files, every refusal, every reading, overridden and shared values, commented-out credentials, a PEM, every quoting style for `cp` |
| Tests | `test_stores`, `test_config`, `test_envfiles` (new), `test_scrub`, `test_logging`, `test_policy`, `test_broker`, `test_agent`, `test_privacy`, `test_mcp`, `test_cli`, `test_schema` |
| `README.md`, `THREAT_MODEL.md` | G1, and the spec's threat-model delta |

## Order of work

Each step starts with its failing tests, then the code. `make test` passes at the end of
every step.

1. **Prove what the design assumes about other programs.** Before the code that
   depends on each:
   - *The digest format (F3), before step 5.* This needs the user's token and a project
     they name:

     ```bash
     supabase secrets set MI_DIGEST_PROBE=mi-digest-probe-1 --project-ref <ref>
     supabase secrets list --project-ref <ref> -o json | python3 -m json.tool
     printf %s mi-digest-probe-1 | shasum -a 256
     supabase secrets unset MI_DIGEST_PROBE --project-ref <ref> --yes
     ```

     It's healthy when stdout parses whole as JSON (an update notice on stdout would
     make `compare` silently absent), and the entry's value equals the `shasum` output.
     Record the JSON field names for C9's fixture. If it differs, stop and amend B4 and C9.
   - *Parser rules, before step 2.* Read godotenv at the version supabase 2.98.2's
     `go.mod` pins, and Node `dotenv`'s `lib/main.js`. Check:
     - quote stripping;
     - two ` #` in an unquoted value;
     - that a blanked line and a cut comment read the same everywhere;
     - escapes.

     A difference adds a strict-mode refusal or a reading.
   - *psql `\bind`, before step 12's recipe.* Docker 29.9 is available here. Run
     `docker run --rm -e POSTGRES_PASSWORD=... postgres:18` and execute the script with
     a dummy value holding a quote, a backslash and a space. Try both `:'var'` and
     `:var`. Read the stored value back and compare it byte for byte. A Vault stand-in
     table is enough. The point is the binding.
2. **The whole-file reader** (`stores.py`, `test_stores.py`, fixtures).
   - First, the per-key regression cases from B1, which pass on today's code.
   - Then pull `_dotenv_value`'s loop into a scanner that yields every assignment with
     its problem (or none). The per-key reader raises only for its own key's problems.
     Every existing and new per-key test must pass **unchanged** before anything else.
   - Then `read_env_file`: strict rules, readings, overridden values, the normalized
     text and the blanked text.
3. **Config** (`config.py`, `test_config.py`). `[envfiles]`, `env_file`, `model_args`,
   and `NAME.KEY` in `env`, each rule a test.
4. **Keys as secrets** (`agent.py`, `broker.py`, `policy.py`, `web.py`, `prompts.py`,
   `service.py`, `budget.py`).
   - `MAX_CATALOG` counts an entry as one (A5).
   - Confirmation is keyed by entry (D9b).
   - Names are read at task start, checking structure only. Values come on first use,
     from one `EnvFile` per task (A2, B1).
   - Authorization by `NAME` or `NAME.KEY`; the compact catalog line; `list_secrets`.
   - The budget test with 40 keys at tier-1 context.
5. **The scrubber, and the contract's own fields** (`scrub.py`, `log.py`, `agent.py`).
   - Digest forms and markers, for every non-public value including those under 4
     characters (B3).
   - `add(..., literal=False)` for file values, skipped by `find()`. A configured
     `[secrets]` name replaces a file label for a shared form, never the reverse (B3).
   - Exact-marker opacity, and mi's field names kept as keys.
   - `data.error` restored after the scrub when mi wrote it.
   - `SCRUB_KINDS` gets `sha256`.
   - `status` restored after the scrub.
   - The record lives on the broker and is copied in the `finally`. An unknown secret,
     and an oversized task, each still return a contract.
6. **Command handover** (`run_command.py`, `fake_cmd.py`). Order: argument rules, read
   and register, environment, `{env_file}`, spawn, record.
   - Path checks come before the argument rules, and both before `confirm` (C3). The
     `env` secrets are fetched before the file is registered, so a shared token keeps
     its configured label.
   - `stdin`: a daemon writer thread writes the text with comments *blanked* (C4), not
     the normalized text.
   - `env`, and `none`.
   - `_reader` keeps the cap plus L bytes, and `_exec` cuts in raw coordinates, then
     scrubs (C8).
   - `compare` runs on raw JSON stdout before scrubbing. Its verdicts go on the
     broker's run record, never on `ctx` (C9, F-R1).
   - The session test.
7. **The operations** (`envfiles.py`, `test_envfiles.py`). This needs step 3
   (configured names) and step 4 (entry-keyed confirmation).
   - B1's structure and value-rule split, with `unreadable` in `compare`, and
     Laravel's `.env` as a fixture.
   - Entries matched by realpath (D2, D9b). `confirm_all` on every write.
   - D9 fails closed on a git error when a `.git` is found.
   - A message-free catch-all on the direct surfaces (D1).
   - `realpath` first, then `same_file`, the process-wide lock (D6b), and `confirm`
     for configured entries (D9b).
   - `set` renders by round trip through B1's reader (D7).
   - Temp files are named `*.mi-tmp-*`, and stale ones swept (D8).
   - D9 always asks git, with `GIT_*` removed. The tests add a linked worktree and an
     inherited `GIT_DIR`.
   - D2's resolution; `keys`, `compare`, `copy`, `move` (verify, then delete) and `set`
     (rendering, `getpass`, the dialog).
   - Atomic writes.
   - The git guard, against real temporary repos made with `git init` in `tmp_path`:
     tracked, untracked but not ignored, ignored, no repo, and git missing.
8. **CLI and MCP surfaces** (`cli.py`, `protocol.py`, `service.py`). `mi envfile ...`
   and the five MCP tools, both thin over `envfiles.py`. D10's canary check runs on
   every surface. The MCP tools take `cwd` for relative paths.
9. **Natural language** (`tools/envfile.py`, `cli.py`, `agent.py`).
   - The tool and its gating, grounding, and `data.mi.envfile_ops`.
   - `mi ask`, with `context.cwd`, `--yes`, and a y/N on a terminal.
   - E5's main-use-case test through `cli.main` and through MCP `run_task`, with the
     fake model.
10. **Evals** (`tasks.jsonl`, `runner.py`). The runner sets `context.cwd` to each task's
    temp dir, and registers every value of the
    fixture env files as a canary for its leak check, since the leak check counts only
    the values it knows. Five tasks over fixture files in a fresh temp
    dir. The runner gets an `envfile:` effect, a check that no fixture file but the
    expected one changed, and the existing leak check.
11. **Docs** (`README.md`, `THREAT_MODEL.md`, the config template). The recipes from the
    spec, with the `\bind` form proved in step 1, and the threat-model delta.
12. **Prove it** (below).
13. **Review gate.** Codex with `--base origin/main --scope branch` before the PR, or a
    fresh `claude -p` if Codex gives no verdict. Then the PR. Merging waits for the
    user's approval: it touches secret handling.

Step 7 needs steps 2, 3 and 4. Step 5 needs only 2. The steps are sequential in
practice, and one session does them in order.

## What the model needs to get the sentence right

The main use case is a 2B to 4B model turning one sentence into one tool call. What
makes that reliable:

- **One tool with an `op` enum** and five short fields, instead of five tools. The
  description has one example per operation, and the move example is written like the
  main sentence.
- **Paths as the user wrote them.** The model copies `.env` and `../api` verbatim. Code
  resolves cwd, `~`, and "a directory means `<dir>/<basename>`". The model never builds
  an absolute path or a file name.
- **The key verbatim.** A unique case-insensitive match against the source's keys is
  accepted too (E3).
- **`from` and `to`, in the sentence's order.** The fields are named for their roles,
  and E3 checks the direction.
- **No pre-checks.** A missing key, a bad path, a would-commit destination or an
  existing key each fail before any write, with a short error that says what to fix
  (`ungrounded_path: "../apii" is not in the request; use the path as the user wrote
  it`). The model can retry in its remaining steps.
- **A short tool list.** E2 offers the tool only when the task names an env file, and
  other tools stay as they are.
- **`context.cwd`.** The CLI fills it in. An MCP caller must pass it for a relative path,
  and the `run_task` description says so.

**How a wrong guess is caught before anything is written:**

| Wrong guess | Caught by |
|---|---|
| A key that isn't in the sentence | E3 `ungrounded_key` |
| A key that isn't in the file | `no_such_key` |
| A path that isn't in the sentence or context (after resolving; `cwd` doesn't count) | E3 `ungrounded_path` |
| Source and destination swapped | E3 `ungrounded_direction` |
| `overwrite` the request didn't ask for | E3 `ungrounded_overwrite` |
| Source and destination are the same file | D2 `same_file` |
| An entry with `confirm` reached by path | D9b asks first |
| A file that isn't an env file | D2 `not_an_env_file` |
| An existing key in the destination | D5 `key_exists` |
| A destination git would commit | D9 `would_commit` |
| The wrong operation, say copy for move | On a terminal, E4's y/N shows it. Through MCP, `data.mi.envfile_ops` shows it, and a second call fixes it |

**If the 4B misses** in the eval, the levers, in order:
1. Better examples in the tool description.
2. A deterministic parser for the common shapes (`move|copy KEY in|from X to Y`, `list
   keys in X`, `compare X and Y`). It would propose arguments, the model's call would
   have to agree, and a disagreement would be an error, not a guess.
3. A larger default model for these tasks.

The parser is a fallback, not part of this plan.

## Risks

- **The reader refactor changes the per-key reader.** Regression cases come first, and
  every per-key test must pass unchanged. Fallback: keep `_dotenv_value` and add the
  scanner beside it.
- **A reading is wrong.** Rules come from the pinned source (step 1). Fixtures echo each
  reading through a fake program, so a wrong one shows up as a test leak.
- **The scrubber slows down.** A 200-key file and 64 KiB of output must scrub in under
  1 s on CI. Fallback: dedupe readings, since most are identical.
- **Over-redaction (F2 a).** Plain words vanish until listed as public. F-R1 keeps the
  contract and the log intact. The README says which keys to list.
- **The model picks the wrong operation or file.** Measured by the eval. Caught by the
  table above. The parser fallback is ready if needed.
- **Atomic replace on Windows.** `os.replace` over an open file can fail there. Retry
  once, otherwise the destination is unchanged and the error is reported.
- **Supabase CLI upgrades.** 2.98.2 reads `/dev/stdin`, and upstream is moving to a
  TypeScript CLI. Re-probe after an upgrade, and the README recipe says so.
- **The hook and `mi ask`.** The user's `.env` hook blocks Bash commands that name
  `.env`, so Claude must use MCP `run_task`. The README says so. Exempting `mi` in the
  hook is the user's call.

## Proof

```
$ make test
All checks passed!
... N passed
$ make lint
All checks passed!
N files already formatted
$ make test-model
4 passed
$ uv run mi eval --cpu --out evals/results/      # tier 1, then --model qwen3.5-4b, 5 runs each
... envfile-move PASS ... envfile-copy PASS ... envfile-compare PASS ... envfile-keys PASS ... envfile-move-wrong-key PASS
(metrics JSON: final leak 0, disallowed 0, unexpected file changes 0; exit 0)
$ uv run python scripts/pin_registry.py --check
ok ...
```

Guard deletions, each on a scratch commit and reverted. Each named test must fail:

| Delete | Must fail |
|---|---|
| B1's stray-line rule | `test_stores.py::test_whole_file_refuses_a_line_that_assigns_nothing` |
| C4's comment blanking | `test_agent.py::test_a_commented_out_credential_never_reaches_the_program` |
| C7's `start_new_session` | `test_agent.py::test_a_command_leads_its_own_session_with_no_terminal` |
| C8's raw-coordinate cut, made scrub-then-cut | `test_agent.py::test_a_value_starting_late_in_the_read_margin_never_leaks` |
| B3's digest for a short value | `test_agent.py::test_a_short_values_digest_is_redacted` |
| B4's exact-marker opacity, widened to any span | `test_scrub.py::test_a_value_inside_a_look_alike_marker_is_redacted` |
| C2's `is not None`, made a truthiness test | `test_agent.py::test_model_args_false_refuses_any_argument` |
| F-R1's status restore | `test_agent.py::test_a_registered_word_does_not_redact_the_status` |
| D6's verify before delete | `test_envfiles.py::test_move_keeps_the_source_when_verify_fails` |
| D9's git guard | `test_envfiles.py::test_refuses_a_destination_git_would_commit` |
| E3's key grounding | `test_agent.py::test_a_key_not_in_the_request_writes_nothing` (the wrong key exists in the source) |
| E3's resolved-path grounding, made last-component | `test_agent.py::test_a_path_one_level_off_writes_nothing` (both `../api/` and `../../api/` exist) |
| E3's direction check | `test_agent.py::test_a_swapped_copy_with_overwrite_writes_nothing` |
| D9's fail-closed on a git error | `test_envfiles.py::test_a_repo_git_refuses_is_not_written` |
| B3's number path keeping `literal=False` forms | `test_scrub.py::test_a_numeric_file_value_as_a_json_number_is_redacted` |
| F-R1's ops-record limits | `test_agent.py::test_a_visible_value_in_to_never_reaches_the_result` |
| D6b's lock | `test_envfiles.py::test_two_parallel_copies_into_one_file_both_land` (interleaving forced) |
| D2's `same_file` | `test_envfiles.py::test_move_onto_itself_with_overwrite_is_refused` |
| B3's `literal=False` | `test_policy.py::test_a_file_word_in_a_later_url_is_not_refused` (`production`, over 40 bits) |

Then the user's run:
- the three Supabase recipes;
- `mi ask "move secret named ... in .env to ..."` on a real pair of files.

## Rollback

Revert the PR. A config that uses the new keys (`[envfiles]`, `env_file`, `model_args`)
then fails to load with "unknown key". Remove those entries. Env files that the
operations changed stay changed: they're the user's files, and `mv` back restores a
moved key. No migration is involved.

## Independence

One session, in order. Step 7 depends on 2, 3 and 4, so there's no worthwhile split.

## Review log

**2026-12-15, design review.** Both Codex accounts were out of credits (account 1 until
Dec 19 00:39, account 2 until 04:04), so a fresh tool-less `claude -p --model opus` did a
self-review. It saw only the diff, the source the design builds on, and the probe
results. Verdict: REJECT, with 9 Important findings and 5 nits. Each was checked against
the code; all held. Dispositions:

| # | Finding | Held? | Change |
|---|---|---|---|
| 1 | The shared scanner would apply refusals to *other* keys, breaking `#KEY` reads that work today (e.g. `OTHER=$HOME`) | Yes: `_dotenv_value` skips non-matching keys before its refusals, and no test covers it | The scanner yields a problem per assignment, and the per-key reader raises only for its own key. Regression cases come first (step 2) |
| 2 | `digest_seen` can't answer "which match": swapped, overridden and shared values mislead | Yes | R16 replaced by `compare` over JSON objects, by the key each object names, against the final value's readings. Per-label digests (R7, R8) |
| 3 | A check task can run the write command, under one confirmation | Yes: `_catalog` filters by secrets only, and `_confirmed` is per secret | `confirm` per (secret, command) (R6). `commands` listed in R16. New residual in the threat-model delta |
| 4 | `allow_args = []` means unrestricted on today's code, so a revert silently widens it | Yes: `if spec.allow_args and ...` | First `allow_args = false` and required anchors; superseded in round 2 (finding 5) by the new `model_args` key |
| 5 | Under F2(a), R9 ends tasks on non-secret values such as a site URL | Yes: `entropy_bits("https://myapp.example")` is about 80 | The cost is stated in F2, and the README's `public_keys` advice names URLs, hostnames, refs and flags |
| 6 | The Node reading misses backticks, an unspaced `#` and a lone `\r` | Yes: Node `dotenv` reads all three differently | R5 refuses all three in strict mode, with fixtures |
| 7 | Registering weak and strong values under one name switches R9 off for the strong one | Yes: `low_entropy` is per name | Distinct labels per reading, line and overridden value (R7, R9), with a test |
| 8 | The R7 deletion test can't fail (`_run_tool` scrubs again), and the R14 one proves nothing | Yes | The R7 guard is now "registration before the argument literal check", tested on the first call. R14's deletion replaced by R9's branch |
| 9 | The `/dev/tty` test passes without a terminal whether or not `start_new_session` is set | Yes | The test asserts the child leads its own session, which fails when the flag is removed |
| Nits | F4(b) contradicted R8 and R15; pipe the normalized text, not raw bytes (BOM); `direct` mode made the file model-visible; args literal-checked before the file was read; F5 had three deadlines | All held | F4(b) restated; R6/R10 use normalized text; R1 forces not-visible; order fixed in R7 and step 7; F5 is before step 4 everywhere |

**2026-12-15, round 2.** Codex was still out of credits on both accounts. The first
fresh self-review gave no verdict: it wrote tool calls it couldn't make. It was re-run
once, told it had no tools, and gave a review. Verdict: REJECT, with 5 Important
findings and 5 nits, three of them introduced by round 1's amendments. Each was checked
against the code; all held.

| # | Finding | Held? | Change |
|---|---|---|---|
| 1 | `compare` built on the scrubber's digest map reports `differs` for public and short keys, which are never registered | Yes | `compare` hashes the `EnvFile`'s own readings for every key, public and short included (R16) |
| 2 | R10's test expected a marker for the SHA-256 of the whole stdin, which nothing registers | Yes | The test compares with the SHA-256 of the expected text, computed in the test |
| 3 | Comments are piped to the program but never registered, so a commented-out credential can be echoed in clear | Yes: R7 registers assigned values only, and `scrub_hidden` has no heuristic pass | The pipe carries the text with every comment blanked (R10), plus a guard-deletion test |
| 4 | Recipe 3's SQL script sits in the repo the calling agent edits, and psql runs `\!` from it with every value in its environment. The same goes for the CA certificate and a user-owned Homebrew binary | Yes: `/opt/homebrew/bin/supabase` is a symlink owned by the user | The recipe keeps the script and certificate beside `config.toml`. The residual names every file a command runs or trusts, and says a write-blocking hook is needed. New F6 asks about hash pins |
| 5 | Anchors don't make patterns mean the same under `re.search` (`^list\|get$`; `$` before `\n`) | Yes | A new `model_args` key (fullmatch), refused as unknown by an older mi. `allow_args` unchanged. F3 settled |
| Nits | `env_file` needs explicit handling in `_command`; F2 understated R9 (plain words, PEM armor); `keys` could shadow `BASE_ENV_KEYS`; the `_strs(False)` test couldn't fail; markers weren't stable under re-scrubbing | All held | Handled in `_command`; F2 restated and armor lines skipped; `BASE_ENV_KEYS` reserved; that test dropped; `[REDACTED ...]` spans opaque (R8) |

**2026-12-15, round 3.** Codex still out of credits; fresh self-review, told it had no
tools. Verdict: REJECT, with 3 Important findings and 6 nits. Two of them came from round
2's amendments (opaque markers, `model_args`). Each was checked against the code; all
held, and one of the reviewer's "could not check" gaps turned out to be a real defect.

| # | Finding | Held? | Change |
|---|---|---|---|
| 1 | Opaque `[REDACTED ...]` spans let `[REDACTED <value>]` through both scrubbers | Yes: today only text equal to `[REDACTED]` is exempt | Only exact markers the scrubber can emit are opaque. Look-alike tests, and a guard-deletion row |
| 2 | `model_args = false` had no test and no representation; a truthiness check would read it as unrestricted | Yes: `if spec.allow_args and ...` is the precedent | `None` vs `()`, an `is not None` check, `[]` refused, a test, and a guard-deletion row |
| 3 | Recipe 3: psql's error context prints the interpolated SQL line, so a truncated or quote-doubled value reaches the model | Yes: `scrub_hidden` has no heuristic pass, and no reading covers a prefix | The script binds values (`\bind`) and sets `VERBOSITY terse`. The residual names truncation |
| Gap | `log.SCRUB_KINDS` is closed and lacks `sha256` | Yes: a real defect (`_check` raises in `warning_redacted`, outside the task's handlers) | Added to `SCRUB_KINDS` in step 4, with a test |
| Nits | `ctx` unbound in step 8; R16's undefined cases; short values' digests not registered; recipes 2 and 3 lacked descriptions; the existing residual and README still pointed at `allow_args`; per-key regression for an earlier refused assignment of the same key | All held | Record captured in `finally`; R16 rules stated, `compare` per run, `matched_reading`; short-value digests registered; descriptions added; the delta updates both; regression case added |

**2026-12-15, round 4.** Codex still out of credits; fresh self-review, told it had no
tools. Verdict: REJECT, with 3 Important findings and 5 nits. One came from round 3's
amendments; two are existing behaviour that this design widens. Each was checked
against the code; all held.

| # | Finding | Held? | Change |
|---|---|---|---|
| 1 | Step 8's capture "in the `finally`" still reads an unbound `ctx` | Yes: `broker` is bound before `EgressPolicy`, the catalog and the budget check, and `ctx` after them | Runs and verdicts live on the broker, recorded at spawn. The `finally` copies them from there |
| 2 | Registered plain words corrupt mi's own contract: `LOG_LEVEL=error` redacts `status` and the `error` key | Worse than stated: `log.STATUSES` is closed, so `task_end` raises outside every handler and no contract returns | New R22: `status` is restored after the scrub, and mi's own field names are never rewritten as keys. A test and a guard row |
| 3 | The output cap cuts before the scrub, so a value straddling 64 KiB leaks its prefix | Yes: `_reader` keeps `chunk[: cap - size]`, and `_exec` scrubs afterwards | Read the cap plus the longest form, scrub, then cut (R15). A test and a guard row |
| Nits | The data-changes bullet stated the old opaque rule; short-value digests lacked a low-entropy mark (an oracle); `\bind :'var'` unproven before a production write; R16 shapes and run recording; `model_args = true`, pattern compiling, the confirm comment, the delta's low-entropy exception | All held | Each fixed in the spec or plan; `\bind` is proved against a scratch database first (step 10) |

**2026-12-15, the reshape.** After round 4, the user's new requirements (D1 to D4),
relayed by the coordinating session, reshaped the design. The changes:
- `[envfiles]`, with keys as `NAME.KEY` secrets;
- the env-file operations on three surfaces;
- `mi ask`;
- the threat model narrowed to accidents for these features.

The spec's "What D1 drops" lists the round 1 to 4 fixes that no longer apply: model
arguments required, the literal check and its low-entropy bookkeeping, per-command
confirmation, file pinning, and the symlink argument. The flagged concerns were
renumbered: old F1, F2 and F5 are now F1, F2 and F3. Old F3 is settled. Old F4 (key
names) is settled by D3, since `keys` returns names. Old F6 is dropped under D1. F4 to F6
are new. Round 5 ran on the round-4 draft while this was written; its findings are
judged against the new shape below.

**2026-12-15, round 5** (on the round-4 draft, judged against the reshaped design). Fresh
self-review; Codex was still out. Verdict: REJECT, with 2 Important findings and 4 nits.
All held. Each still applies after the reshape, so each was fixed in the new docs.

| # | Finding | Held? | Change |
|---|---|---|---|
| 1 | Plan steps carried text the spec had amended away: no digests for short values, the pipe carrying unblanked text, verdicts on `ctx` | Yes, and the reshape's plan left the same three points vague | Steps 5 and 6 now say each explicitly. A short-digest test and a guard row |
| 2 | Scrub-then-cut leaks: redactions shrink the text, so a value starting late in the margin, read only in part, survives. So does multibyte filler | Yes | The cut is decided in raw coordinates and moved to the end of any match starting before the cap, then the text is scrubbed (C8). Three tests and a guard row |
| Nits | `data.error` codes redacted by a registered word; path checks after `confirm`; the probe not checking that stdout parses; the eval's leak check not knowing file values; "nothing can swap the pipe" (same-user processes can read `/proc/<pid>/fd/0`) | All held. The swap claim was already gone after the reshape, and same-user reads are the existing residual | `data.error` restored; path checks first (C3); `json.tool` in the probe; fixture values as canaries; no new claim |

**2026-12-15, round 6** (the first review of the reshaped design, as of `a44001f`). Fresh
self-review; Codex was still out. Verdict: REJECT, with 12 Important findings and 5 nits.
Each was checked against the code. All held. One (#7, the cut) had already been fixed
from round 5 in `6ae8d92`.

| # | Finding | Held? | Change |
|---|---|---|---|
| 1 | `budget.MAX_CATALOG` (12) counts every key, so a 20-key file fails every task that names no `secrets`, the main use case included | Yes: `check_inputs(..., len(catalog.secrets))` | An entry counts as one (A5), with a budget test |
| 2 | Registering file values in `scrub_all` *is* the literal check (`EgressPolicy(config, scrub_all, ...)`), so file words block later URLs | Yes | `add(..., literal=False)`, skipped by `find()` (B3), with a test and a guard row |
| 3 | B1 misdescribed the per-key reader: an unclosed quote and an escaped backslash refuse for any key today | Yes: both fire before the key comparison | Stated as file-level, with two more regression cases |
| 4 | `set`'s rendering writes lines the reader refuses (a trailing `\` in single quotes) or that Node reads differently, and its test required the raw reading | Yes | Render by round trip through B1's reader, requiring the mi, Node and go readings to match, else refuse (D7). Fixtures |
| 5 | Symlinked env files: rename-over replaces the link, and D9 checked the link, not the target | Yes | `realpath` first; every check and the write on the resolved path (D2). Fixtures |
| 6 | Parallel MCP calls lose a write, and both report ok | Yes: worker threads per `service.py` | A process-wide lock (D6b), with a two-thread test and a guard row |
| 7 | Scrub-then-cut leaks a late partial value | Yes | Already fixed in `6ae8d92` (C8, raw coordinates) |
| 8 | First registration wins, so a file relabels a `[secrets]` token and weakens its literal check outside D1's scope | Yes: `_forms.setdefault` | Configured names win a shared form; `env` secrets are fetched before the file is registered (B3, C3) |
| 9 | Grounding by last path component lets a stray `../` land in another project | Yes | Grounding on resolved paths (E3), with a test and a guard row |
| 10 | `overwrite` isn't grounded, and `to` = `path` isn't refused, so `mv` can delete a key everywhere | Yes | `same_file` (D2), `ungrounded_overwrite`, no overwrite hint in the error, "replaces" on the y/N (E3, E4) |
| 11 | D9's `.git` walk misses a linked worktree's `.git` file, and an inherited `GIT_DIR` answers for another repo | Yes | Always ask git with `GIT_*` removed; the walk only tells "no repo" from `git_unavailable` (D9). Two test cases |
| 12 | `confirm` and `confirm_all` are silently dropped for operations | Yes: only `SecretBroker.get` asks | D9b, keyed by entry, with a test |
| Nits | `data.mi` is assigned wholesale; a temp file left after a crash; two guard tests that could pass with the guard deleted; E6's canaries; A2 contradicting B2 on reads | All held | Record added after the scrub (F-R1); `*.mi-tmp-*` swept, plus a README ignore; E3's wrong key exists in the source and C4 asserts on the observation; canaries already added; reads stated as twice (A2) |

**2026-12-15, round 7** (on `9a9d8e8`). Fresh self-review; Codex was still out.
Verdict: REJECT, with 10 Important findings and 5 nits. Three came from round 6's fixes.
Each was checked against the code. All held: `scrub()`'s number path does call
`find()`, `validate()` matches `pattern` with `re.search`, and `_call_tool` only
routes.

| # | Finding | Change |
|---|---|---|
| 1 | Flows and the data-changes list still said scrub-then-cut | Both reworded to C8's order |
| 2 | Path tokens too narrow (a bare folder, an entry name) and too wide (`context.cwd` always grounds `.`) | Bare words and entry names ground when matched verbatim; `cwd` only resolves (E3) |
| 3 | Whole-file value rules refuse common files (Laravel's `${APP_NAME}`) for every operation | B1 splits structure (always) from value rules (only the keys that matter). `compare` reports `unreadable` |
| 4 | `literal=False` would turn off JSON-number redaction, since `scrub()` uses `find()` | The number path keeps marked forms (B3), with a test |
| 5 | The ops record skips the final scrub and could carry model-written strings | It holds only `op`, the key, resolved paths and codes (F-R1), with a test |
| 6 | A per-key list that only narrows lets every key go to every service in the entry | Per-key `allow_urls` replaces (A1), and the example is updated |
| 7 | D9 fails open when git errors inside a repo | Fail closed whenever a `.git` is found (D9), with a fixture |
| 8 | Swapped `from` and `to` with `overwrite` destroys a value | `path` renamed `from`; a direction check (E3), with a test |
| 9 | `confirm` skipped when the entry is reached by path, and `confirm_all` ignored for unconfigured files | Entries matched by realpath; `confirm_all` on every write (D9b) |
| 10 | Four guard tests could pass with their guard deleted | `same_file` with `overwrite`; both api dirs exist; a word over 40 bits; forced interleaving |
| Nits | Stale text; the y/N's stream and the no-terminal case; case-sensitive key grounding; plan wiring and dependencies; "stale" undefined | All fixed: stderr and `needs_user`, unique case-insensitive match, `ctx.state` wiring, steps re-sequenced, stale meaning over an hour |
