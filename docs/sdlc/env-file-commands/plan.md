# Plan: hand a whole env file to a configured command

**Spec:** [spec.md](./spec.md) · **Date:** 2026-12-15 · **Status:** proposed. It assumes the
recommended option for F1 to F4, and needs F5's probe before step 6.

## Files that change

| File | Change |
|---|---|
| `src/mi_bot/secrets/stores.py` | One assignment scanner shared by the per-key reader and a new `DotenvStore.read_file(ref) -> EnvFile` (strict whole-file rules, four readings per value). `parse_dotenv_ref` returns `key=None` for a whole file |
| `src/mi_bot/config.py` | Whole-file secrets and `public_keys`. `EnvFileSpec` and `CommandSpec.env_file`. `allow_args: tuple \| None` (unset vs `[]`). The R1 to R4 validation |
| `src/mi_bot/scrub.py` | `Scrubber.add_digests(name, value)`: 64-hex SHA-256 forms whose replacement is `[REDACTED sha256 of NAME]`. `digest_hits: set[str]` |
| `src/mi_bot/policy.py` | `EgressPolicy.file_values: set[str]`. `check_literals` treats those names as hidden configured secrets with no slots (R9) |
| `src/mi_bot/secrets/broker.py` | `get_env_file(name, tool, command) -> EnvFile`: authorize, confirm, read once, register (R7 to R9), record the use. `get()` refuses a whole-file secret. Wipe covers the files |
| `src/mi_bot/tools/run_command.py` | Handover by `via`. A stdin writer thread. `{env_file}` expansion in `args_prefix` only. `allow_args` semantics (R4, F3). The `env_file` record in the observation |
| `src/mi_bot/agent.py` | The catalog requires the env-file secret (R18). `data.mi.env_files` from the broker and both scrubbers' digest hits (R16) |
| `src/mi_bot/prompts.py` | A whole-file secret's line: "an env file its commands read" |
| `src/mi_bot/service.py` | `list_secrets`: `kind: "env_file"`, and the env-file secret in a command's `secrets` |
| `src/mi_bot/cli.py` | `secrets test` for a whole file (count and names). `secrets add --dotenv` without `#KEY` writes no `inject` |
| `tests/fakes/fake_cmd.py` | New modes: `stdin-sha` (print the SHA-256 of stdin), `tty` (open `/dev/tty`, then read stdin), `print-env KEY`, `print-file` (cat stdin), `digests` |
| `tests/test_stores.py`, `test_config.py`, `test_scrub.py`, `test_policy.py`, `test_broker.py`, `test_agent.py`, `test_privacy.py`, `test_mcp.py`, `test_cli.py` | The tests named in the spec, R1 to R21 |
| `tests/fixtures/envfile/` (new) | Env files: good, every refusal, every reading (`\t`, `\\`, `\"`, a PEM), and the supabase probe's garbage line |
| `src/mi_bot/evals/tasks.jsonl`, `src/mi_bot/evals/mock_services.py` | The `envfile-echo` eval task and its fixture command |
| `README.md` | `env_file` under Configuration, the three Supabase recipes, keychain setup for the DB password, the `allow_args = []` change |
| `THREAT_MODEL.md` | The spec's delta: parties row, G1/G2/G3/G4 paragraphs, five residuals |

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
2. **Whole-file reader** (`stores.py`, `test_stores.py`, fixtures). Pull the loop of
   `_dotenv_value` into `_dotenv_assignments(text)`, which yields `(line, key, quote, raw,
   value)` for every assignment. It raises at the first ambiguous value, and in strict
   mode at the first stray line or bad name. `_dotenv_value` becomes "last value for key
   over the non-strict scan". The existing per-key tests must pass **unchanged** before
   any new code goes in: that's the guard on the refactor. Then add `read_file` with the
   four readings. Confirm Node dotenv's and godotenv's escape rules against their source
   at the versions in use: godotenv at the version supabase 2.98.2's `go.mod` pins, and
   Node `dotenv`'s `lib/main.js`. Write each reading's fixture from that source, not from
   memory.
3. **Config** (`config.py`, `test_config.py`). Whole-file refs, `public_keys`,
   `env_file`, and `allow_args` as `None` vs `()`. `_section` treats a `None` default as
   an optional bool, so `allow_args` gets explicit handling in `_command`, as `env`
   does. Include the check that every README TOML snippet parses.
4. **Scrubber digests** (`scrub.py`, `test_scrub.py`). `add_digests` puts its forms in
   `_forms` with kind `"sha256"`. `scrub_text`'s replacement callback returns the labelled
   marker for that kind and records the name in `digest_hits`. Test both cases of hex, a
   digest inside a JSON string, and a near-miss (63 characters) that stays.
5. **Policy** (`policy.py`, `test_policy.py`). `file_values`. A high-entropy literal gets
   `literal_secret`, and a low-entropy one is silent, matching the hidden-configured
   branch.
6. **Broker** (`broker.py`, `test_broker.py`). `get_env_file`: `spec()` (authorized),
   then confirm, then `read_file` once per task. Then register every non-public value of 4
   or more characters in each reading, plus lines of 8 or more characters, plus digests,
   in both scrubbers. Then `policy.file_values`, then `uses.append(name)`. The broker
   needs the policy, so pass it in or return the names for the tool to add. That's
   decided in the code, with a test either way. `get()` raises `PolicyError("env_file_only")`
   for a whole-file secret. `wipe()` zeroes each `EnvFile`'s bytes and values.
7. **Handover** (`run_command.py`, `fake_cmd.py`, `test_agent.py`, `test_privacy.py`).
   - Order in `run()`: check args, get the env file (which registers), build the env,
     expand `{env_file}`, spawn.
   - `via = "stdin"`: `stdin=PIPE`, and a daemon thread writes the bytes and closes the
     pipe, swallowing `BrokenPipeError` and `OSError`. The process group is killed on
     timeout as today.
   - `via = "env"`: the listed keys, or `env_file_key_missing` before spawning.
   - Test R13 with the `tty` mode (skipped on Windows).
   - Add the R4/F3 argument changes here too.
8. **Agent, prompt, service, CLI** (`agent.py`, `prompts.py`, `service.py`, `cli.py`,
   tests). R15 to R20. `data.mi.env_files` is built after the result is scrubbed, from
   `broker` (keys per file secret) and the union of both scrubbers' `digest_hits`. The
   broker's key lists must be read before `broker.wipe()`, so capture them in the
   `finally`, before the wipe.
9. **Eval task** (`tasks.jsonl`, `mock_services.py`). `envfile-echo`: an env-file
   command whose fixture prints the file, a digest and a godotenv reading. The task asks
   for the output.
10. **Docs** (`README.md`, `THREAT_MODEL.md`). Write the recipes from the spec's config,
    and the threat-model delta word for word where the spec gives it.
11. **Prove it** (below), including the three guard deletions.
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
- **The `allow_args = []` tightening.** The user's live config has no `[commands]`
  (checked 2026-12-15), so nothing breaks here. It goes in the changelog for others.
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
| Registration before spawn, moved to after (R7) | `test_agent.py::test_env_file_value_echoed_is_redacted_from_the_observation` |
| `additionalProperties: False` on `run_command`'s schema (R14) | `test_agent.py::test_model_cannot_name_an_env_file` |

Then the user's run, which only they can do because it uses production credentials:
steps 1 to 3 of the intent through `mi run`, with the three README recipes. The result of
step 2 shows `digest_seen` naming every key Supabase stores from the file.

## Rollback

Revert the PR. A config that uses the new keys (`env_file`, `public_keys`, a whole-file
ref) then fails to load with "unknown key", which is loud and names the key. Remove those
entries. The `allow_args = []` change reverts with it. No data, schema or store
migration is involved.

## Independence

Not split: one session, in the order above. The only parallel-safe set is steps 2, 4 and
5, and it isn't worth the merge.
