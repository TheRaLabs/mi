# Plan, part 2: `[envfiles]`, keys as secrets

**Spec:** [part2-spec.md](./part2-spec.md) · **Date:** 2026-12-17 · **Status:** building

## Files

| File | Change |
|---|---|
| `src/mi_bot/config.py` | `EnvFileSpec` and `[envfiles.*]` parsing (Q1). `Config.envfiles`, added after `path` so positional callers keep working. `_secret`'s slot, URL, `auth` and `response` checks pulled into one helper that entries and per-key tables share. `NAME.KEY` in `[commands.*].env` (Q2). The template's commented example (Q3) |
| `src/mi_bot/envfiles.py` | `key_names(spec)`: structure-only read for task start and listing (Q4). `key_spec(entry, key)` builds the `SecretSpec` (Q4, Q8). `forms(env, key, public)`: the labelled forms to register (Q12). `entry_of(config, path)`. `_configured_paths` adds entry paths (Q14). Entry confirmation on every operation, `confirm_all` on writes (Q15) |
| `src/mi_bot/scrub.py` | `add(..., literal=True)`; checked forms win a shared form; two compiled patterns; `find(text, unchecked=False)`; the number path uses `unchecked=True` (Q13) |
| `src/mi_bot/secrets/broker.py` | A per-task `specs` table. `ask(who, tool, destination)`: entry-keyed confirmation, memoized per task (Q9). Env-file keys: one `read_env_file` per entry per task, the key's value, registration of Q12's forms with `literal=False` in both scrubbers, `not_found` and `value_unreadable` (Q7). The wipe drops file reads (Q20) |
| `src/mi_bot/policy.py` | `EgressPolicy(..., specs=None)`: the task's table (Q10) |
| `src/mi_bot/tools/web.py` | `PLACEHOLDER` accepts `NAME.KEY` (Q10). `_handle_text` checks `find(value, unchecked=True)` against configured secrets and file labels (Q13) |
| `src/mi_bot/tools/base.py` | `Catalog.envfiles` (entry specs, for the prompt) and `Catalog.size()`, which counts an entry once (Q18) |
| `src/mi_bot/agent.py` | `_authorize` and `_catalog` build the task's table: key names at task start, `NAME` and `NAME.KEY`, unreadable files (Q4–Q6). The table goes to the broker and the policy. `check_inputs` gets `catalog.size()`. A use of `NAME.KEY` counts for `NAME` (Q11) |
| `src/mi_bot/prompts.py` | The compact entry line (Q17) |
| `src/mi_bot/tools/envfile.py` | Values registered with `literal=False` (Q13). OS confirmation through the broker's entry memo, and a successful operation on an entry noted as a use (Q15) |
| `src/mi_bot/service.py`, `src/mi_bot/cli.py`, `src/mi_bot/mcp/protocol.py` | `list_secrets` and `mi secrets list` show entries (Q16). `run_task`'s `secrets` description mentions `NAME` and `NAME.KEY` |
| `tests/test_envfile_keys.py` (new) | End-to-end tests through `TaskRunner.run` with the scripted model and the mock site |
| `tests/test_config.py`, `test_scrub.py`, `test_policy.py`, `test_envfiles.py`, `test_mcp.py`, `test_cli.py` | Unit tests per rule |
| `tests/test_model_real.py` | Q19's tokenizer budget, and one real-model task that sends `NAME.KEY` as `auth` |
| `README.md`, `THREAT_MODEL.md`, `AGENTS.md` | `[envfiles]` docs, the delta, and `make test-model`'s new healthy count |

## Order

Each step: write the failing test, watch it fail, write the code, watch it pass. `make
test` stays green at the end of each step.

1. **Config** (Q1–Q3). One test per rule, plus: every ```toml block in README.md parses.
2. **Scrubber** (Q13). `literal=False` skipped by `find()`, seen by `find(unchecked=True)`
   and by the number path; checked forms win a shared form both ways round; a longer
   file form doesn't hide a configured value from the literal check.
3. **Policy** (Q13). A registered file word (`production`, over 40 bits) in a later URL
   isn't refused; a token in both a file and `[secrets]` still ends the task when typed.
4. **Keys as secrets** (Q4–Q11, Q17, Q18, Q20), end to end in `test_envfile_keys.py`:
   - a key appended between two tasks is usable in the second; a removed key is gone;
   - the file is read twice per task at most, and names are read without a dialog;
   - `secrets` naming `NAME`, `NAME.KEY`, an unknown key, and no list;
   - an unreadable file: other secrets work; named, it's `needs_user` with the rule and
     line and no file text;
   - `auth: "NAME.KEY"` and `{{secret:NAME.KEY}}` reach the mock API; a key without its
     own list can't go to another key's URL, a key with one can't go to the entry's URL
     (fails under union), and does reach its own (fails under intersection);
   - direct mode: no `read_secret` for a key, and an echo is redacted from the
     observation, the result and the prompts;
   - two keys of one confirmed entry ask once, naming the entry; a denial stops it;
   - a command's `env` gets `NAME.KEY`, and the program's echo of it comes back redacted;
   - `secrets: ["NAME"]` with a key used is ok; one that missed the site the task named
     is `not_sent_where_asked`;
   - an issued credential joins the entry's keys in the enum (`_refresh_catalog`);
   - the compact line; a 40-key entry plus 11 secrets runs with no `secrets` list, and
     one own-line key more is refused;
   - the wipe.
5. **Registration** (Q12). A fake API echoes each form back: every reading, a line of a
   multi-line value, an overridden value; each comes back redacted. A public key's value
   and a 3-character value aren't registered. A JSON number echo is redacted. An echo
   under a credential key is `[REDACTED]`, not a handle.
6. **Operations on entries** (Q14, Q15). An entry's path of any name is an env file;
   `confirm = true` asks on `keys`, `compare` and `move`, named or by path, once per
   entry per task on the model surface (shared with HTTP use); a denial writes nothing;
   an operation on an entry counts as its use.
7. **Listing** (Q16), on MCP and the CLI, with a canary value never shown.
8. **Budget** (Q19). `check_inputs` in `make test`; the real tokenizer in
   `make test-model`. Plus one real-model task using `NAME.KEY` as `auth`.
9. **Docs.** README `[envfiles]`, THREAT_MODEL delta, AGENTS.md's count.
10. **Proof.** Guard deletions (part2-spec.md, Proof); `make test`, `make lint`,
    `make test-model`.
11. **Review.** Codex with `--base origin/main --scope branch`, else a fresh `claude -p`.
    Then the PR, with no merge: it touches secret handling.

## Review log

**2026-12-17, plan review round 1.** Both Codex accounts were out of credits (until 00:40
and 04:04), so a fresh tool-less `claude -p --model opus` reviewed the spec, the plan,
spec.md's sections A, B1-B3 and D9b, and the source they build on. Verdict: REJECT, with 9
Important findings and 3 nits. Each was checked against the code.

| # | Finding | Held? | Change |
|---|---|---|---|
| 1 | Q11 maps keys to entries for `secrets_unused` but not for missed sites | Yes, in the plan's text; the code already mapped all three | A test: a key that missed the site the task named is `not_sent_where_asked` |
| 2 | `MAX_CATALOG` counts an entry once however many own-line keys it prints | Yes | `Catalog.lines()` decides the lines; the prompt and `size()` both use it. A test |
| 3 | `_refresh_catalog` would drop `Catalog.envfiles` | Not in effect: the first message is built once per task, so the rebuilt catalog only feeds the step schema, which never reads the entries. The code uses `dataclasses.replace` anyway | A test that an issued credential joins the entry's keys in the enum. Not a guard: deleting `replace` changes nothing observable |
| 4 | A `dotenv://` secret and an entry on one file: the entry's URLs and `confirm` bypass the secret's | Yes | Refused at config load, by realpath (Q1). A test, symlink included |
| 5 | "Checked wins" must cover `_short`, where the last writer wins | No: file values under 4 characters return before `_short`, so it only ever holds checked values; `MIN_SECRET_LEN` is 4, so the 7-character PIN of the example goes to `_forms` | None; the short-value test stays |
| 6 | An all-caps base32 seed pasted alone parses as a key name, now in every prompt | Yes: `JBSWY3DPEHPK3PXPJBSWY3DPEH======` read as a name, and neither part 1's rule nor `credential_spans` caught it | Part 1's rule widened (Q4). Tests: two one-case tokens refused, 22 common names kept |
| 7 | Nit: issued, cookie and overflow labels are checked too, and `envfile_value`'s status | Partly. An issued credential equal to a file value is literal-checked as issued, which is right for a credential the server issued. `envfile_value` is now unchecked, so `_handle_text` withholds it | None |
| 8 | The enums' cost goes unmeasured if tool schemas are in the prompt | No: the step schema goes to llama-server as `response_format`, a grammar. `auth` is the only slot enum | Q18 says so. The real-model test runs the 51-name grammar |
| 9 | The replace-not-narrow test can't fail | No: the test also sends the own-list key to the entry's URL (fails under union) and to its own (fails under intersection). The plan didn't say so | Plan step 4 says so |
| 10 | Nit: F2 per value, not per key | Yes, in the spec's text; the code was per value | Q12 reworded |
| 11 | Nit: "wiped" vs "dropped" for `str` reads | Yes | In the threat-model delta |
| 12 | Nit: no check that a program's echo of a key comes back redacted | No: the command test runs the fake program's `leak` mode and checks the result, the prompts and the log | Plan step 4 says so |

A gap the reviewer named, how an operation "names" an entry, turned out to be a real
omission between the parts: see part2-spec.md, "Not in part 2".

**2026-12-17, branch review round 1** (`--base origin/main`, on `ab851b0`). Codex was
still out of credits on both accounts, so a fresh tool-less `claude -p --model opus`
reviewed the branch diff under REVIEW.md's three passes. Verdict: REJECT, with 11 Important
findings and 5 nits. Each was checked against the code.

| # | Finding | Held? | Change |
|---|---|---|---|
| 1 | Nothing caps an entry's line, so a big file overflows the prompt while `check_inputs` passes | Partly. A5 (approved) counts an entry as one, and the exact count in `_messages` already refuses an oversized prompt before the model runs. The README's "costs about what one secret does" was 7x off | README restated (about 300 tokens for 40 keys). A test that a 2,000-key file fails closed with no model call |
| 2 | Two entries on one file: operations see the first, and the other's `confirm` is skipped | Yes | Refused at load, by realpath. A test |
| 3 | `list_secrets` shows `confirm: false` under `confirm_all` | Yes | `confirm or confirm_all`. A test |
| 4 | A key named like an entry borrows the entry's memo | Yes | Entry dialogs get their own callback (`confirm_entry`); key dialogs never reach the memo. A test |
| 5 | Copying a `dotenv://` secret's key into an entry's file gives it the entry's URLs | Yes | `widens_secret` (Q15b). A test |
| 6 | `confirm_all`'s dialog before a write was remembered per entry | Yes | Asked before every write, never remembered. A test |
| 7 | "A denial reads nothing" didn't hold for writes | Yes | The entry dialog moved before any read in copy, move and set. A test counting reads |
| 8 | `mi secrets list` omits description, per-key URLs, `public_keys`, `confirm` | Yes | Printed under the entry's line. A test |
| 9 | `~node` and `~go` untested | Yes, and worse: the assertions searched a JSON dump of the trace, which escapes a value's backslashes twice, so no escaped reading could ever match | A `shown()` helper searches each text as written, through the scrubber's encodings. A test whose four readings, and mi's JSON escape, all differ |
| 10 | The plan claims redirect coverage that doesn't exist | Yes | A test: a same-origin redirect is followed with the key; another origin isn't |
| 11 | The unreadable-file test doesn't show the other secret works | Yes: it got a 401 | The API now expects the configured secret's value; the test checks ok and the header |
| Nits | "22" vs 19 listed; `app.KEY` could be a real key; `literal_issued` too narrow; `entry` rebound; `parse` mutates its input | 1, 3 and 5 fixed; 4 was already fixed; 2 declined: the enum constrains the name, and the real model read the line correctly | |

Writing these tests found a real bug. An entry's dialog, routed through the broker, logged
`tool="envfile copy"`, which the log's closed vocabulary refuses (`LogFieldError`). So an
operation before any HTTP use on a confirmed entry failed as `internal`. The test that
should have caught it ran HTTP first. Fixed (the logged name is an identifier), with a test
that runs the operation first. Re-running the guard deletions also showed the script
counted a missing test as caught; it now counts only pytest's exit 1.

## Risks

- **Merge with the parallel "attach the secret" session.** It changes `prompts.py`,
  `agent.py`, `http_request.py` and `forms.py`. Part 2 keeps its edits there small and
  local (the catalog line, `_authorize`, `_catalog`, `_finished`). Whichever merges
  second rebases and re-runs `make test` and `make test-model`.
- **The dotted name breaks something that assumed `[a-z0-9_]`.** Every place that reads a
  secret name is listed above; the end-to-end tests send a dotted name through `auth`, a
  placeholder, a redirect and a command.
- **Over-redaction.** A used key's value is redacted wherever it appears, even a plain
  word. Part 2 registers only the keys a task uses (part 3 registers whole files), and
  `public_keys` opts a key out.
- **The real model misreads the compact line.** The real-model task shows it. The lever
  is the line's wording, not the enum, which already constrains `auth`.
