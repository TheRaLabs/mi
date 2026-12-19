# Plan, part 2: `[envfiles]`, keys as secrets

**Spec:** [part2-spec.md](./part2-spec.md) · **Date:** 2026-12-17 · **Status:** merged (#21)

## Files

| File | Change |
|---|---|
| `src/mi_bot/config.py` | `EnvFileSpec` (with `key_spec`, which builds a key's `SecretSpec`, never model-visible) and `[envfiles.*]` parsing (Q1). `same_file`: file identity for every entry and `dotenv://` match. `Config.envfiles`, added after `path` so positional callers keep working. `_secret`'s slot, URL, `auth` and `response` checks pulled into one helper that entries and per-key tables share. `NAME.KEY` in `[commands.*].env` (Q2). The template's commented example (Q3) |
| `src/mi_bot/envfiles.py` | `key_names(spec)`: structure-only read for task start and listing (Q4). `value_forms(env, entry, key)`: the labelled forms to register (Q12; the broker skips `public_keys`). `entry_of(config, path)`, by file identity. `_configured_paths` adds entry paths (Q14). Entry confirmation before any read, `confirm_all` before every write, `widens_secret` (Q15, Q15b). The one-case pasted-value rule (Q4) |
| `src/mi_bot/scrub.py` | `add(..., literal=True)`; checked forms win a shared form; two compiled patterns; `find(text, unchecked=False)`; the number path uses `unchecked=True` (Q13) |
| `src/mi_bot/secrets/broker.py` | A per-task `specs` table. `ask(who, tool, destination)`: entry-keyed confirmation, memoized per task (Q9). Env-file keys: one `read_env_file` per entry per task, the key's value, registration of Q12's forms with `literal=False` in both scrubbers, `not_found` and `value_unreadable` (Q7). The wipe drops file reads (Q20) |
| `src/mi_bot/policy.py` | `EgressPolicy(..., specs=None)`: the task's table (Q10) |
| `src/mi_bot/tools/web.py` | `PLACEHOLDER` accepts `NAME.KEY` (Q10). `_handle_text` withholds an echo of a configured secret (substring) or of a whole file value (`unchecked_label`) (Q13) |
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

**2026-12-17, branch review round 2** (on `14404ae`). Same fallback reviewer. Verdict:
REJECT, with 5 Important findings (one minor) and 5 nits. It confirmed round 1's fixes
1-9 and 11, and found #10's fix incomplete. Each finding was checked against the code.

| # | Finding | Held? | Change |
|---|---|---|---|
| P1-1 | A write counted only as a use of `NAME`, so `secrets: ["app.KEY"]` with that key moved was `secrets_unused` | Yes | A write notes `NAME.KEY`; `_with_entries` maps it to `NAME` too. A test |
| P2-1 | Files matched by realpath string: on a case-insensitive disk (APFS by default) `~/Repos/app/.env` misses the entry for `~/repos/app/.env`, skipping Q15's dialog and `widens_secret`, and passing `_no_overlap` | Yes; part 1's `dotenv://` confirm check had the same gap | `config.same_file`: realpath, then file identity (`samefile`), then the directory's identity and the name in any case. Used for every entry and `dotenv://` match, and the shape check. A test on a case-variant directory, skipped on case-sensitive volumes |
| P2-2 | THREAT_MODEL states no-widening as unconditional, but two copies get around it | Yes | Stated exactly; the two-step case is under "What doesn't hold" |
| P3-1 | The redirect test's cross-origin half can't fail: the other host was refused twice over | Yes | The other host is reachable and one of the key's URLs, so only the cross-origin rule stops it. A guard deletion proves it |
| P3-2 | The CLI prints no error code for an unreadable file | Yes | Printed. A test |
| Gaps | `fill_form` placeholders; other `find()` callers; `PermissionError`; `~` in `dotenv://` | None held: `fill_form` uses `web.placeholders`; there are no other callers; `_read_regular_file` wraps every `OSError`; `parse_dotenv_ref` expands `~` | A mode-000 test |
| Nits | CLI settings without field names; the Files table; a test name; `other` vs `OTHER`; imports in a loop | All held | All fixed |

**2026-12-17, branch review round 3** (on `c2f6dd1`). Same fallback reviewer. Verdict:
REJECT, with 4 Important findings and 3 nits. It confirmed round 2's P1-1, P3-1 and P3-2,
and found P2-1 and P2-2 partly fixed. Each finding was checked against the code.

| # | Finding | Held? | Change |
|---|---|---|---|
| P1 | `same_file`'s name branch ran whenever one path was missing, so on a case-sensitive disk `.ENV` beside an existing `.env` counted as the entry's file | Yes | The name branch runs only when neither file exists; one there and one not are two files. A test that simulates a case-sensitive disk, so it runs on a Mac too |
| P2-1 | One file per entry, and no `dotenv://` secret in an entry's file, were checked only at load: a link made while the MCP server runs (`packages/api/.env -> ../../.env`) offers the secret's key under the entry's URLs | Yes | `check_alone` runs whenever a task reads an entry's file: at task start (an overlap is unreadable, `env_file_overlap`, `needs_user` when named), at first use, and when listing. Tests for a link made before the task and one made mid-task |
| P2-2 | `_handle_text` withheld any credential that merely contained a file word (`access-production-...`) and registered it nowhere | Yes | A file value counts only as a whole form (`Scrubber.unchecked_label`); configured secrets keep the substring match. A test |
| P3 | No test reached the name branch with matching names | Yes | Two `same_file` tests |
| Nits | "Both are within" after three bullets; "keep G1" vs the literal-check bullet; `pytest.raises(Exception)`; a vacuous assert | All held | All fixed |
| Gaps | `_forms` 3-tuples elsewhere; a multi-line key as an auth header (`http.client`'s `ValueError` holds the value); the real-model test's token; dotted names in `_named_in_task` | None held: only scrub.py reads `_forms`; `_run_tool`'s catch-all keeps the exception's type name only; the mock site wants the canary, so the test can fail; dotted names are matched verbatim | A test that a multi-line key used as auth fails as `tool_failed` with no trace of the value |

**2026-12-18, branch review round 4** (on `e7b875e`). Same fallback reviewer. Verdict:
REJECT, with 3 Important findings and 4 nits. It confirmed every round-3 fix, with the
entry-against-entry half of the runtime overlap check untested. Each was checked against
the code.

| # | Finding | Held? | Change |
|---|---|---|---|
| P1 | `~nosuchuser/...` makes pathlib raise `RuntimeError`, not `ConfigError` | Yes; `dotenv://~nosuchuser/...` did too, before this branch | Both are config errors naming the field. A test |
| P2 | A pasted value of 16+ letters and no digit (base64 or base32, about 1% and 0.5% of 128-bit keys) passes the name guard, into every prompt | Yes | The 16+ rule also fires on letters that seldom meet in English (rare-pair share 0.25 or more; random tokens score 0.29+ at the 1st percentile, long one-word names 0.15 at most). Tests: both pasted lines refused; seven long one-word names kept |
| P3 | No test for the entry-against-entry runtime overlap | Yes | A test: a link makes two entries one file; neither offers keys, naming the other, and no dialog is bypassed |
| Nits | Q13's and the plan's `_handle_text` wording; the tool registers a `public_keys` value it copies; two identical dialogs under `confirm` plus `confirm_all`; a denied operation is a retryable error | 1, 2 and 4 held and are fixed: a copied or set public key isn't registered; a denied OS dialog ends the task as `needs_user`, as a denied secret use does. 3 is as the spec says (the entry's yes, then `confirm_all`'s per-write question), so it stays | |
| Gaps | `NAME.KEY` through MCP `run_task`; overridden assignments breaking a value rule | Neither held: `run_task`'s `secrets` items are plain strings; an earlier assignment that breaks a value rule refuses the key, as part 1's per-key reader does (B1's regression case) | |

**2026-12-18, branch review round 5** (on `3c34f67`). Same fallback reviewer. Verdict:
REJECT, with 1 Important finding and 3 nits. It confirmed every round-4 fix, and found
nothing new in the security pass. Each was checked against the code.

| # | Finding | Held? | Change |
|---|---|---|---|
| 1 | An operation on a file two entries share since load (a later link) matched only the first entry, so the second's `confirm` was skipped; round 4's `confirms == []` assert couldn't fail | Yes | Operations run `check_alone` on every entry the paths match, and refuse with `env_file_overlap` before asking or reading. Tests for `keys`, `copy` and `set`; round 4's test now runs an operation, so its assert can fail |
| Nits | The Proof's date; the test API's routes ignored the query string and answered 404; part 1's denial status changed without a note | All held | Date fixed; routes ignore the query; Q15 records `needs_user` and the CLI's exit 3 | |
| Gaps | `path`'s type, `EnvFileNeedsUser`'s mapping, `_forms` users, more one-word names, the CLI's exit code | None held: `_section` checks `path` is a string; `SecretError.needs_user` maps to `needs_user`; only scrub.py reads `_forms`; the CLI maps `needs_user` to exit 3 | |

Round 5 found one Important issue, against eleven, five, four and three in rounds 1-4.
With that fixed and nothing new in the security pass, the PR opens here. The merge hook
reviews the final diff again before any merge.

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
