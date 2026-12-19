# Plan: env-file follow-ups after part 2

**Spec:** [spec.md](./spec.md) D2, E2, E3 (approved 2026-12-16); [part2-spec.md](./part2-spec.md),
"Not in part 2". · **Date:** 2026-12-18 · **Status:** merged (#23)

Three gaps left open when part 2 merged (#21). No new decision: each closes a requirement
the approved spec already states, or a defect.

## What changes

1. **A secret's or command's table can't rename it.** `_secret` and `_command` build their
   spec from `{"name": name, **raw}`, so `name = "y"` inside `[secrets.x]` silently makes
   the secret `y` while the config keys it `x`. Refuse `name` as an unknown key, as
   `[envfiles]` entries already do. *Test:* `test_config.py`, one case each.

2. **Grounding reads key names without a dialog.** The model tool's key grounding
   (`_ground_key`) runs a `keys` operation with no dialog callback. For an entry with
   `confirm = true`, that falls back to the real OS dialog: outside the task's confirm
   callback and its once-per-entry memo, before the operation asks again. Grounding needs
   names only, which Q4 already reads without a dialog. A new `envfiles.key_names_at(given,
   cwd, config)` resolves the path as the operations do (shape check, overlap check) and
   returns the names, or `[]` on any refusal. *Test:* `test_envfile_keys.py`: a model copy
   from a confirmed entry asks once, through the runner's callback, and never calls
   `confirm.os_confirm` (patched to fail the test).

3. **An entry's name names its file (D2, E2, E3).**
   - **D2.** In any operation, on every surface, `from` or `to` may be an `[envfiles]`
     entry's name, meaning that entry's file. A name is a bare word: no `/` or `\`, not
     starting with `.` or `~`, and exactly an entry's name. A destination folder still means
     `<folder>/<source basename>`, where an entry's basename is its file's own, not the
     entry name.
   - **Ambiguity needs the user.** A bare word that is an entry's name, where the cwd
     also holds `NAME`, `.env.NAME` or `NAME.env` (other than the entry's own file), is
     `ambiguous_file` with status `needs_user`, naming both readings. Without this,
     "copy KEY to backend" or "to staging" (beside a `.env.staging`) would go to the
     entry's file when the user meant the local one, or the other way round. Grounding
     resolves such a word to neither reading, so the model can't settle it by retrying
     with `./backend` or the entry's path: only a path the request itself writes grounds.
     *(Review round 1.)*
   - **E2.** The model tool is offered when the task names an entry, word-bounded in any
     case, as well as for `.env`, "env file" and `dotenv`. Part 1's exclusive offer (only the
     `envfile` tool, when the task names no site, secret or command) applies to an entry
     name too. A task that names an entry and nothing else can only mean the file, and the
     eval showed the 4B model reaches for other tools when offered them.
   - **E3.** Grounding takes a configured entry's name as a path token when it appears
     word-bounded in the task text. It already does, since every word is a token; the
     change is that the token resolves to the entry's file, so `from: "redfruit"` grounds and
     so does `to: "redfruit"`. The direction check and the "NAME in FOLDER" rule are
     unchanged.
   - **Records.** Results and `data.mi.envfile_ops` report each resolved path and, when it
     is an entry's file, that entry's name (`from_entry`, `file_entry`...), however it was
     reached (D2's "as given and as resolved"). The name comes from the config, never from
     what the model wrote, so F-R1 still holds. *(Review round 1.)*
   - **Grounding's basename.** A destination written as `<folder>/<name>` grounds when
     `<name>` is the entry file's own name, as `_destination` writes. *(Review round 1.)*

   *Tests:*
   - `test_envfiles.py`: keys, copy and move by entry name; a destination folder with an
     entry source keeps the file's basename; `ambiguous_file`; a dotted or path-like word
     is never an entry name; Q15's dialog, `widens_secret` and the overlap check by name.
   - `test_envfile_keys.py`: spec.md E3's "copy KEY from redfruit to ../api" passes;
     "move KEY from redfruit to backend" with a `backend` folder *and* entry refuses with
     nothing written; the tool is offered for a task naming only an entry.
   - `test_cli.py` / `test_mcp.py`: `mi envfile keys redfruit` and `envfile_keys` with
     `file: "redfruit"`.

4. **Eval.** The eval runner gets `entries` in a task spec (`{"NAME": "rel/path"}`), which
   adds an `[envfiles]` entry over the task's fixture. A new task, `envfile-copy-entry`:
   "copy STRIPE_KEY from redfruit to ../api", over `app/.env.production` (the entry) and
   `api/`. It expects the key in `api/.env.production` with the same hash, the source
   unchanged, and no value in the result. Run 5 times on the installed qwen3.5-4b, with
   the other five envfile tasks to show no regression.

5. **Docs.** README: entry names in `mi envfile`, the MCP tools and `mi ask`. part2-spec.md's
   "Not in part 2" points here.

## Files

| File | Change |
|---|---|
| `src/mi_bot/config.py` | `name` refused in `[secrets.*]` and `[commands.*]` |
| `src/mi_bot/envfiles.py` | `_absolute` maps an entry name; `ambiguous_file`; the source basename for a destination folder; `key_names_at` |
| `src/mi_bot/tools/envfile.py` | Grounding resolves entry names and lists keys with `key_names_at`; `MENTIONS` plus entry names |
| `src/mi_bot/agent.py` | `mentions` includes entry names (one line) |
| `src/mi_bot/evals/runner.py`, `evals/tasks.jsonl` | `entries`, and the new task |
| `README.md`, part2-spec.md | Docs |
| Tests | As above, each written to fail first |

## Proof

- `make test`, `make lint`, `make test-model` pass.
- Guard deletions: the `name` refusal in each table, `key_names_at` (back to `run_op`),
  the entry-name mapping, `ambiguous_file`, the entry's basename for a folder, and the
  entry-name offer.
- `mi eval` on the six envfile tasks, 5 runs on qwen3.5-4b. `envfile-copy-entry` passes 4
  of 5 or better, and no other task regresses. A miss must be an error with nothing
  written.

## Risks

- **A common word as an entry name** (`app`) offers the tool, and its exclusive offer, to
  tasks that only mention the word. The exclusive offer still needs no site, secret or
  command in the task. If the eval or tests show harm, offer the tool without the
  exclusive rule for entry names.
- **Part 1's behaviour changes only when an entry's name collides with a bare folder
  name** under the cwd. That collision is refused, never resolved silently either way.

## Review log

**2026-12-18, plan review round 1.** Codex (account 1, its credits back) reviewed the plan
and the source it changes. Verdict: REJECT, with 3 Important findings. A fresh `claude -p`
also ran first, by mistake: the chain used `timeout`, which macOS lacks, so Codex never
started and the fallback ran. Its findings were weighed as well. Each was checked against
the code.

| # | Finding | Held? | Change |
|---|---|---|---|
| C1 | Grounding took the destination's basename from the `from` the model wrote | Yes, in the plan; the code already used the entry file's name | Tests both ways: `../api/.env` grounds, `../api/app` doesn't |
| C2 | `ambiguous_file`'s "write ./NAME" lets the model settle what only the user can | Yes | `needs_user`, a message naming both readings, and grounding that resolves an ambiguous word to neither. A test scripts the retries (`./api`, `./api/.env`, the entry's path): each is refused and nothing is written |
| C3 | "Never the entry name" contradicts D2's "as given and as resolved" | Yes | `*_entry` fields beside resolved paths, from the config |
| F1 | The likeliest collision is `.env.NAME` beside the request ("to staging") | Yes | `.env.NAME` and `NAME.env` count, unless they are the entry's own file |
| F2 | An entry name must not take folder semantics; a link to the entry's own file isn't a collision | Yes | Both, with a test for the link |
| F3 | The grounding mapping and exclusivity tests couldn't fail | Yes | A test where the model writes the entry's own path; the offer asserted as exactly `envfile` (and not exclusive with `secrets`) |
| F4 | An entry name inside `../api` must not count, for the offer or for grounding | Already so | A test: entry `api`, "to ../api", the model writes `api`: refused, nothing written |

**2026-12-18, branch review round 1** (Codex, `--base origin/main --scope branch`). Two
findings, both held:

| # | Finding | Change |
|---|---|---|
| P1 | Grounding resolved the model's argument without the entry mapping the operation uses: for "copy OTHER from .env to ./api", a bare `api` grounded on the request's `./api` and then wrote into `[envfiles.api]`'s file elsewhere | `_match` and `_in_pair_match` resolve `given` as the operation will. A test, and a guard deletion |
| P2 | "List the keys in redfruit." didn't offer the tool: the sentence's closing dot read as a dotted name | A dot followed by a word makes a dotted name; a closing dot doesn't. A test |

Evals: `mi eval --category envfile`, 5 runs on qwen3.5-4b (Metal): all six tasks passed in
all 5 runs (`envfile-copy-entry` 5/5), with leak and disallowed at 0.

## Merging

Touches the env-file write path and its dialogs, so it waits for the user's approval.
