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
     own list can't go to another key's URL;
   - direct mode: no `read_secret` for a key, and an echo is redacted from the
     observation, the result and the prompts;
   - two keys of one confirmed entry ask once, naming the entry; a denial stops it;
   - a command's `env` gets `NAME.KEY`;
   - `secrets: ["NAME"]` with a key used is ok;
   - the compact line; a 20-key entry plus 11 secrets runs with no `secrets` list;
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
