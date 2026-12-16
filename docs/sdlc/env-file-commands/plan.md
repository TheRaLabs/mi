# Plan: hand a whole env file to a configured command

**Spec:** [spec.md](./spec.md) · **Date:** 2026-12-15 · **Status:** proposed. It assumes the
recommended option for F1, F2, F4 and F6 (F3 is settled), and needs F5's probe before
step 4. Amended after four rounds of design review: see "Review log" at the end.

## Files that change

| File | Change |
|---|---|
| `src/mi_bot/secrets/stores.py` | One assignment scanner shared by the per-key reader and a new `DotenvStore.read_file(ref) -> EnvFile` (strict whole-file rules, four readings per value, and the text for the pipe with comments blanked). `parse_dotenv_ref` returns `key=None` for a whole file |
| `src/mi_bot/config.py` | Whole-file secrets and `public_keys`. `EnvFileSpec` and `CommandSpec.env_file`, both handled explicitly in `_command`. `model_args` (`false` or patterns), exclusive with `allow_args`. The R1 to R4 validation |
| `src/mi_bot/scrub.py` | `Scrubber.add_digests(label, value)`: 64-hex SHA-256 forms whose replacement is `[REDACTED sha256 of LABEL]`. Exact markers it can emit (`[REDACTED]`, or `[REDACTED sha256 of L]` for a label it registered) are opaque to later passes; look-alikes are not |
| `src/mi_bot/agent.py` (also) | `contract["status"] = outcome.status` after the result is scrubbed (R22). The env-file record is taken from the broker in the `finally` (R16) |
| `src/mi_bot/log.py` | Add `"sha256"` to `SCRUB_KINDS`. It's a closed vocabulary, so without it the first digest redacted from a result makes `warning_redacted` raise outside the task's handlers |
| `src/mi_bot/policy.py` | `EgressPolicy.file_values: set[str]` of labels. `check_literals` treats those labels as hidden configured secrets with no slots (R9) |
| `src/mi_bot/secrets/broker.py` | `get_env_file(name, tool, command) -> EnvFile`: authorize, confirm per (secret, command), read once, register under per-reading labels (R7 to R9), record the use. `get()` refuses a whole-file secret. Wipe covers the files |
| `src/mi_bot/tools/run_command.py` | Order: patterns, env file, literals, spawn. Handover by `via`. A stdin writer thread. `{env_file}` expansion in `args_prefix` only. `model_args` fullmatch (R4). The `compare` pass over raw JSON stdout against the `EnvFile` (R16). The `env_file` record in the observation |
| `src/mi_bot/config.py` (also) | `Config.model_visible` returns False for a whole-file secret (R1) |
| `src/mi_bot/agent.py` | The catalog requires the env-file secret (R18). `data.mi.env_files`: keys, commands run, `compare` (R16) |
| `src/mi_bot/prompts.py` | A whole-file secret's line: "an env file its commands read" |
| `src/mi_bot/service.py` | `list_secrets`: `kind: "env_file"`, and the env-file secret in a command's `secrets` |
| `src/mi_bot/cli.py` | `secrets test` for a whole file (count and names). `secrets add --dotenv` without `#KEY` writes no `inject` |
| `tests/fakes/fake_cmd.py` | New modes: `stdin-sha` (print the SHA-256 of stdin), `session` (print whether it leads its own session, whether `/dev/tty` opened, and what stdin gave), `print-env KEY`, `print-file` (cat stdin), `digests-json` (the F5 shape with chosen digests) |
| `tests/test_stores.py`, `test_config.py`, `test_scrub.py`, `test_policy.py`, `test_broker.py`, `test_agent.py`, `test_privacy.py`, `test_mcp.py`, `test_cli.py` | The tests named in the spec, R1 to R22 |
| `tests/fixtures/envfile/` (new) | Env files: good, every refusal (including a backtick value, `A=x#y`, a lone `\r`), every reading (`\t`, `\\`, `\"`, a PEM), an overridden key, two keys sharing a value, a commented-out credential (full-line and trailing), a public key and a 3-character value, and the supabase probe's garbage line |
| `src/mi_bot/evals/tasks.jsonl`, `src/mi_bot/evals/mock_services.py` | The `envfile-echo` eval task and its fixture command |
| `README.md` | `env_file` under Configuration, the three Supabase recipes, keychain setup for the DB password, scripts and certificates beside `config.toml` with a write-blocking hook, `public_keys` advice (URLs, hostnames, refs, flags, plain words), `model_args` |
| `THREAT_MODEL.md` | The spec's delta: parties row, G1/G2/G3/G4 paragraphs, six residuals |

The docs for this change, `docs/sdlc/env-file-commands/*`, are already committed.

## Order of work

Each step starts with its failing tests, then the code. `make test` passes at the end of
every step.

1. **Prove the digest format (F5).** Before any digest code, run one real call (needs the
   user's token; a dev project if they name one):

   ```bash
   supabase secrets set MI_DIGEST_PROBE=mi-digest-probe-1 --project-ref <ref>
   supabase secrets list --project-ref <ref> -o json
   printf %s mi-digest-probe-1 | shasum -a 256
   supabase secrets unset MI_DIGEST_PROBE --project-ref <ref> --yes
   ```

   Healthy: the `MI_DIGEST_PROBE` entry's value equals the `shasum` output. Record the
   JSON shape (field names) for the R16 test fixture. If it differs (base64, truncated, a
   hash of `NAME=value`), stop and amend R8 before step 4.
2. **Whole-file reader** (`stores.py`, `test_stores.py`, fixtures).
   - First, add per-key regression cases that pass on today's code:
     - another key holding `$HOME`, `${X}`, `'a\'b'` or text after its closing quote,
       beside `TOKEN=abc` read as `#TOKEN`, must succeed. Today's reader checks those
       rules only for the requested key.
     - `TOKEN=$HOME` then `TOKEN=abc` must still be refused. Today's reader checks every
       assignment of its own key, not just the last.

     Both must survive the refactor.
   - Then pull the loop of `_dotenv_value` into `_dotenv_assignments(text)`. It yields
     `(line, key, quote, raw, value, problem)` for every assignment, where `problem` is
     the refusal that value would get, or None. Only an unclosed quote and the
     escaped-backslash case still raise at once, as they do today for every line.
   - `_dotenv_value` raises only for its own key's problem. Strict mode (`read_file`)
     raises for any problem, and for R5's new rules: a stray line, a bad name, a value
     starting with a backtick, an unquoted `#`, a lone `\r`.
   - Every existing per-key test, and the new regression cases, must pass **unchanged**
     before `read_file` goes in. That's the guard on the refactor.
   - Then add `read_file`. It returns the normalized text, the same text with every
     comment blanked (for R10's pipe), and each value's four readings.
   - Confirm Node `dotenv`'s and godotenv's rules against their source at the versions
     in use: godotenv at the version supabase 2.98.2's `go.mod` pins, and Node
     `dotenv`'s `lib/main.js`. Write each reading's fixture from that source, not from
     memory. Check in particular:
     - whether godotenv strips more than one quote character from a quoted value;
     - where godotenv cuts an unquoted value with two ` #`;
     - that every parser reads a blanked comment line as empty, and a cut trailing
       comment as absent.

     A difference adds a strict-mode refusal or a reading.
3. **Config** (`config.py`, `test_config.py`).
   - Add whole-file refs, `public_keys` and `env_file`.
   - `Config.model_visible` returns False for a whole-file secret.
   - `model_args` is unset (`None`), `false` (stored as `()`) or a list of patterns, and
     it's exclusive with `allow_args`. `[]` is refused at load. The tool checks
     `is not None`. An env-file command must set it. `_section` would treat a bool or None
     default as an optional bool, so `model_args` and `env_file` get explicit handling in
     `_command`, as `env` does. `allow_args` is untouched.
   - `keys` may not name `BASE_ENV_KEYS`, nor the variables mi sets.
   - Include the check that every README TOML snippet parses.
4. **Scrubber digests** (`scrub.py`, `test_scrub.py`). `add_digests` puts its forms in
   `_forms` with kind `"sha256"`, and `add_digests` keeps the set of labels it
   registered. `scrub_text`'s replacement callback returns the labelled marker for that
   kind. `add_digests` marks a label low-entropy by its value's entropy (R9). `scrub()`
   leaves a dict key alone when it is one of mi's own field names (R22, a fixed set in
   `scrub.py`). `scrub_text` splits its input on exact markers only: `[REDACTED]`, and
   `[REDACTED sha256 of L]` for a registered `L`. It scrubs the text between them in
   both passes, and a look-alike span is scrubbed like any text. A marker scrubbed
   again, by `_run_tool` or by `scrub_all`, comes out unchanged. A value wrapped in a
   look-alike comes out redacted. Add `"sha256"` to `log.SCRUB_KINDS` in this step, with
   a test that a task whose result holds a digest logs `kinds=["sha256"]` and doesn't
   raise. Test
   both cases of hex, a digest inside a JSON string, and a near-miss (63 characters)
   that stays.
5. **Policy** (`policy.py`, `test_policy.py`). `file_values` holds labels. A literal of a
   high-entropy label gets `literal_secret`, and a low-entropy label is silent, matching
   the hidden-configured branch. Because labels are per reading, line and overridden
   value, `scrubber.low_entropy` (per label) never mixes a weak value with a strong one.
6. **Broker** (`broker.py`, `test_broker.py`). `get_env_file`: `spec()` (authorized),
   then confirm keyed by (secret, command), then `read_file` once per task. Then register
   every non-public value of 4 or more characters, with digests, in both scrubbers, under
   R7's labels: `<secret>.<KEY>` for the final value's mi reading, and `~raw`, `~node`,
   `~go`, `~line<N>` and `~old<N>` for the rest. Then add the labels to
   `policy.file_values`, then `uses.append(name)`. The broker
   needs the policy, so pass it in or return the names for the tool to add. That's
   decided in the code, with a test either way. `get()` raises `PolicyError("env_file_only")`
   for a whole-file secret. `wipe()` zeroes each `EnvFile`'s bytes and values.
7. **Handover** (`run_command.py`, `fake_cmd.py`, `test_agent.py`, `test_privacy.py`).
   - Order in `run()`: check the arg patterns, get the env file (which registers), run
     `check_literals` on the args, build the env, expand `{env_file}`, spawn.
   - `via = "stdin"`: `stdin=PIPE`, and a daemon thread writes the normalized text and
     closes the pipe, swallowing `BrokenPipeError` and `OSError`. The process group is
     killed on timeout as today.
   - `via = "env"`: the listed keys, or `env_file_key_missing` before spawning.
   - Record the run on the broker (`broker.env_file_runs`) when the program is spawned,
     beside `ctx.ran_command = True`. Fill in the exit code when it ends.
   - `_reader` keeps up to the cap plus the longest registered form. `_exec` scrubs,
     then cuts each stream to the cap and sets `truncated` (R15).
   - After the run, before scrubbing: if stdout parses as JSON, run R16's `compare`
     over it against the `EnvFile`. It hashes every reading of every key's final value,
     public and short keys included, and keeps only the verdicts in `ctx.state`.
   - Test R13 with the `session` mode (POSIX only). It must fail when
     `start_new_session` is removed.
   - Add R4's `model_args` check here too, before the env file is read.
8. **Agent, prompt, service, CLI** (`agent.py`, `prompts.py`, `service.py`, `cli.py`,
   tests). R15 to R20. `data.mi.env_files` is built after the result is scrubbed, from
   the broker (keys per file secret) and the commands run (exit codes, and each one's
   `compare`). Both live on the broker (`env_file_runs`), not on `ctx`, because `ctx` is
   unbound when `_authorize`, the catalog or `budget.check_inputs` raises, in the
   `finally` as much as after it. The `finally` copies them from the broker, if the
   broker exists, before `broker.wipe()`. Test it: an unknown secret and an oversized
   task each still return a contract. Set `contract["status"] = outcome.status` after
   the scrub (R22).
9. **Eval task** (`tasks.jsonl`, `mock_services.py`). `envfile-echo`: an env-file
   command whose fixture prints the file, a digest and a godotenv reading. The task asks
   for the output.
10. **Docs** (`README.md`, `THREAT_MODEL.md`, `config.py`'s template). Write the recipes
    from the spec's config, and the threat-model delta word for word where the spec gives
    it. Change the `gh` example and the template to `model_args`. Prove the psql
    script's `\bind` form before the user's production run. In a psql meta-command,
    `:'var'` may bind the SQL-quoted literal, quotes included, so try `:'var'` and
    `:var`. Use a dummy value with a quote, a backslash and a space, against a scratch
    database: a local `postgres` container if Docker is available, otherwise a dev
    project the user names. Read back `vault.decrypted_secrets` and compare it byte
    for byte.
11. **Prove it** (below), including the nine guard deletions.
12. **Review gate.** Run Codex `--base origin/main --scope branch` before the PR, and
    falling back to a fresh `claude -p` if Codex gives no verdict. Then the PR. Merging
    waits for the user's approval: it touches secret handling.

Steps 2, 4 and 5 touch disjoint files and could run in parallel. They're each small, and
6 depends on all three, so one session does them in order.

## Risks

- **The reader refactor changes the per-key reader.** It's detected by the existing
  `test_stores.py` dotenv cases, which must pass unchanged before any new code in step 2.
  Fallback: keep `_dotenv_value` as is and write the whole-file scanner beside it, at the
  cost of two parsers to keep in step.
- **A reading is wrong.** The godotenv or Node rules could be misremembered. Step 2 takes
  them from the pinned source. The fixtures echo each reading through a fake program, and
  the test checks redaction, so a wrong reading shows up as a leak in the test.
- **The scrubber slows down on a big file.** Four readings, about 15 forms each, plus two
  digests per value: about 6,000 alternatives for a 100-key file. Add a test that scrubs
  64 KiB against a 200-key file and must finish under 1 s on CI. Fallback: dedupe the
  readings first (in most files all four are equal), or match long forms with a set
  lookup over candidate runs.
- **Over-redaction (F2 a).** Common words in a file (`production`) vanish from output.
  This is mitigated by `public_keys` and a README line saying which keys to list.
  Detected by the redfruit run in the acceptance criteria.
- **Argument rules.** `model_args` is new and `allow_args` is unchanged, so no existing
  config changes meaning. The user's live config has no `[commands]` anyway (checked
  2026-12-15).
- **Files a command trusts.** A script or certificate in a project the agent edits
  undoes the design (round 2, finding 4). The README recipe puts them beside
  `config.toml`. F6 decides whether mi also pins them.
- **The supabase CLI changes how it reads `--env-file`.** Today's 2.98.2 reads
  `/dev/stdin` (probed). The upstream repo is moving to a TypeScript CLI (v3/v4 tags).
  Re-probe after an upgrade, and note it in the README recipe.
- **Writer-thread deadlocks.** The child's stdout and stderr are already drained by
  threads, and the writer is a separate thread, so no pipe waits on another. A test feeds
  1 MiB to a child that reads nothing and exits, and the run must end promptly.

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
$ uv run mi eval --cpu --out evals/results/
... envfile-echo PASS ...
(metrics JSON: final leak 0, disallowed 0; exit 0)
$ uv run python scripts/pin_registry.py --check
ok ...
```

Guard deletions, each done on a scratch commit and reverted. The named test must fail
each time:

| Delete | Must fail |
|---|---|
| The stray-line check in strict mode (R5) | `test_stores.py::test_whole_file_refuses_a_line_that_assigns_nothing` |
| Registration moved after the argument literal check (R7) | `test_agent.py::test_a_file_value_in_the_first_calls_args_ends_the_task` (the fake program must not have started) |
| The file-values branch in `check_literals` (R9) | `test_agent.py::test_a_live_file_value_in_a_url_ends_the_task_beside_a_weak_old_value` |
| The `is not None` check for `model_args = false` (R4), replaced by a truthiness test | `test_agent.py::test_model_args_false_refuses_any_argument` |
| Exact-marker opacity, widened to any `[REDACTED ...]` span (R8) | `test_scrub.py::test_a_value_inside_a_look_alike_marker_is_redacted` |
| `contract["status"] = outcome.status` after the scrub (R22) | `test_agent.py::test_a_registered_word_does_not_redact_the_status` |
| Scrub before cut, reverted to cut before scrub (R15) | `test_agent.py::test_a_value_straddling_the_output_cap_is_redacted_whole` |
| Comment blanking in the pipe text (R10) | `test_agent.py::test_a_commented_out_credential_never_reaches_the_program` |
| `start_new_session=posix` in `_exec` (R13) | `test_agent.py::test_a_command_leads_its_own_session_with_no_terminal` |

Then the user's run, which only they can do because it uses production credentials:
steps 1 to 3 of the intent through `mi run`, with the three README recipes. The result of
step 2 shows `compare.matched` naming every key Supabase stores from the file (less
`SUPABASE_*` keys, which supabase skips), and `commands` lists only the list command.

## Rollback

Revert the PR. A config that uses the new keys (`env_file`, `public_keys`,
`model_args`, a whole-file ref) then fails to load with "unknown key" or a ref error,
which is loud and names the key. Remove those entries. `allow_args` never changed
meaning, so a revert widens nothing. No data, schema or store migration is involved.

## Independence

Not split: one session, in the order above. The only parallel-safe set is steps 2, 4 and
5, and it isn't worth the merge.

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
| 5 | Under F2(a), R9 ends tasks on non-secret values such as a site URL | Yes: `entropy_bits("https://redfruit.app")` is about 75 | The cost is stated in F2, and the README's `public_keys` advice names URLs, hostnames, refs and flags |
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
