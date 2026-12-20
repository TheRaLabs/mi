# Spec: env files in mi

**Intent:** [intent.md](./intent.md) · **Plan:** [plan.md](./plan.md) · **Date:** 2026-12-15 ·
**Status:** approved by the user on 2026-12-16 and built in three parts. Part 1 (the env-file operations and `mi ask`) is [part1-spec.md](./part1-spec.md). Part 2 is `[envfiles]` ([part2-spec.md](./part2-spec.md)). Part 3 is commands with an env file ([part3-spec.md](./part3-spec.md)); on 2026-12-19 the user narrowed it, and the digest check (B4, B3's SHA-256 forms, C9, F3), `via = "none"` (C6), C2 and `via = "path"` are not built. Their answers: F1 stdin only (path later, part 3); F2 yes; F3 deferred to part 3; F4 (a); F5 (a); F6 (a). Rewritten after the user's
new requirements (D1 to D4). The four review rounds on the earlier shape are logged in
plan.md.

## The user's decisions this spec builds on

- **D1. "There is no adversarial party."** It applies to the features in this spec:
  `[envfiles]`, commands that take an env file, the env-file operations, and the
  natural-language path to them. The local model and the calling agent are treated as
  cooperative but fallible. They make mistakes; they don't attack. This departs from
  AGENTS.md's "assume the model is hostile" for these features only. Everything else in
  mi keeps that assumption.
  *Amended 2026-12-19 by the user's B1 decision ([release-blockers spec](../release-blockers/spec.md)):*
  an agent caller (MCP, HTTP, `run_task`) may run only the operations `[security]
  agent_envfile_ops` lists, `keys` and `set` by default; copy, move and compare are opt-in.
- **D2.** One `[envfiles.NAME]` entry per file. Every key in it is a secret named
  `NAME.KEY`, read fresh each task.
- **D3.** Env-file operations (`keys`, `compare`, `cp`, `mv`, `set`) as MCP tools and as
  CLI commands. No value ever appears in their output.
- **D4.** Natural language first: `mi ask "move secret named KEY in .env to another
  folder"`, from the CLI and from MCP `run_task`.

These were relayed by the coordinating session on 2026-12-15 as the user's words.

### What D1 keeps

- **K1.** A value never appears in a result, a log, or the model's prompt, in either
  exposure mode. That includes partial values: a prefix cut by the output cap, a line of
  a PEM key, a digest of a short value.
- **K2.** A value never goes in argv.
- **K3.** Accident guards stay:
  - no write into a file git would commit;
  - no overwrite unless asked;
  - verify before delete on `mv`;
  - atomic writes;
  - writes only to env-file-shaped names;
  - refusal of a file mi can't read the way every common parser does;
  - a model's guess grounded in the request before anything is written;
  - `allow_urls` for HTTP use of a key, since a wrong URL by mistake is still a leak.

### What D1 drops

Compared with the four reviewed drafts of this spec (plan.md, Review log):

1. **Restricting a command's arguments is no longer required** of env-file commands.
   `model_args` stays as an optional accident guard (it makes a recipe a fixed command),
   but its revert-safety rationale is dropped.
2. **The literal check on file values** (old R9): ending the task when the model types a
   file value. The model never sees one, so it can't type one by accident. File values
   are not added to the policy's literal check, so there's no `literal_secret` and no
   per-label low-entropy bookkeeping for them.
3. **Per-command confirmation** (old R6) and the "a check task runs the write command"
   residual. `confirm` works per entry: for HTTP use and for operations (D9b). The result still lists the commands
   that ran, since that costs nothing.
4. **Pinning or relocating the files a command runs** (old F6). The "agent edits the
   psql script" residual goes too. A script may live in the project.
5. **The symlink-swap argument against `via = "path"`.** F1 is now only about comments
   and an exact read.
6. **Digest-marker low-entropy marks** (old R9 oracle). Digests of short values are
   still redacted, under K1.

## Requirements

"Test" means a pytest test under `tests/`, run by `make test`. `[model]` marks an eval
task that needs the real model (`mi eval`).

### A. `[envfiles]`: one entry per file

1. **A1. The table.** `[envfiles.NAME]` takes:
   - `path`, required: absolute, or starting with `~`;
   - `description`;
   - `allow_urls`, `inject` (default `["auth"]`), `auth` (default `"bearer"`),
     `basic_user` and `response`: the same meaning as on a secret, as defaults for
     every key;
   - `confirm`;
   - `public_keys`;
   - `keys`, for per-key settings. A key maps to a list of URLs, which *replaces* the
     entry's `allow_urls` for that key, or to a table with any of `allow_urls`,
     `inject`, `auth`, `basic_user` and `response`.

   `NAME` follows the secret naming rule, and can't equal a `[secrets]` name. Unknown
   keys are errors. A per-key list replaces rather than narrows. If it only narrowed,
   one Bunny key would force Bunny onto the entry's list, and every key in the file
   (Stripe's included, and any added tomorrow) could then go to Bunny by a small model's
   wrong pick. So the entry's `allow_urls` should be the destination most keys share,
   and each key bound for somewhere else names its own. A key named under `keys`
   needn't exist in the file at load, since the file is read at task time. *Verified
   by:* `test_config.py`, one case per rule. In `test_agent.py`, a key without its own
   list can't be sent to another key's URL.
2. **A2. Every key is a secret.** At task start mi reads the file's key names (names
   only, with B1's reader) and makes one secret per key, named `NAME.KEY`, with the entry's
   defaults and the key's own settings. A key added to the file later is there at the
   next task with no config change. A key that leaves the file is gone.

   The file is read at most twice per task. At task start, names only: the strict parse
   runs, the values it produced are wiped at once, and `confirm` isn't asked. At first
   use, values: after `confirm`, cached until the task ends. *Verified by:*
   `test_agent.py`. A key appended to the file between two tasks is usable in the
   second.
3. **A3. Names in tasks.** A task's `secrets` list may name `NAME`, meaning every key of
   the file, or `NAME.KEY`. With no list, all are authorized, as today. `auth` and
   `{{secret:...}}` accept `NAME.KEY`. `PLACEHOLDER` and the slot enums take a dotted
   name. *Verified by:* `test_agent.py`, `test_policy.py`.
4. **A4. Never model-visible.** An env-file key is hidden from the model in both
   exposure modes (K1). It's never in `read_secret`'s list, and a fetched value goes
   into both scrubbers. *Verified by:* `test_agent.py` with `exposure_mode = "direct"`.
5. **A5. The model's catalog.** Envfile keys are listed compactly, one line per entry,
   because tier 1 has 4,096 tokens: `redfruit (an env file; keys: A, B, C): "auth":
   "redfruit.KEY" for URLs starting with ...`. A key whose settings differ gets its own
   line.

   `budget.MAX_CATALOG` (12) counts an entry as one, not one per key. Today a 20-key
   file would refuse every task that names no `secrets`, including `mi ask` and the main
   use case. The `auth` and placeholder enums still list each key usable in that slot,
   and the budget test measures what they cost. *Verified by:* `test_agent.py` (prompt
   text), and a `budget` test: a 40-key entry plus 11 secrets passes `check_inputs`, and
   the prompt fits tier-1 context.
6. **A6. An unreadable file.** If the file can't be read at task start (missing, or
   refused by B1), its keys aren't offered. A task that names it in `secrets` ends
   `needs_user`, with the rule and the line number. Other secrets still work.
   *Verified by:* `test_agent.py`.
7. **A7. Listing.** MCP `list_secrets` and `mi secrets list` show each entry with
   `"kind": "env_file"`, its path, its key names and its URL rules, and never a value.
   *Verified by:* `test_mcp.py`, `test_cli.py`.
8. **A8. `dotenv://path#KEY` stays** as it is, for a single key in a `[secrets]` entry.

### B. Reading an env file (shared by everything below)

1. **B1. Reading a file: structure always, value rules where they matter.**

   **Structure**, checked on every read. A file that fails it is refused:
   - a regular file, opened without blocking, at most 1 MiB, UTF-8;
   - every line is blank, a `#` comment, or part of a well-formed assignment;
   - every name matches `[A-Za-z_][A-Za-z0-9_]*`;
   - every quote closes, with no escaped backslash before a closing quote;
   - no `\r` is left after CRLF line endings are normalized.

   **Value rules** are the per-key reader's refusals: a `$` outside single quotes;
   `\'`, `\\` or `${` inside them; an escaped `'` in double quotes; text after a
   closing quote. Two are new: a value starting with a backtick (Node `dotenv` strips
   backticks as quotes), and an unquoted value holding a `#` (Node cuts it there). They
   apply only to the keys whose values matter:
   - every key, for a command with `via = "stdin"` or `"none"`. The program reads the
     whole file, or its digests are compared, so each value must be registered the way
     the program reads it;
   - the listed keys, for `via = "env"`;
   - the key used, for HTTP use of `NAME.KEY`, as `dotenv://#KEY` does today;
   - for an operation, the key it copies, moves or sets. `keys` needs none. `compare`
     applies them per key and reports a failing key as `unreadable`, rather than
     refusing the file.

   Laravel's default `.env` holds `VITE_APP_NAME="${APP_NAME}"`, and Next.js documents
   `$VAR` expansion. Such files pass the structure, so their other keys still work for
   operations and HTTP use. A refusal gives the rule and the 1-based line number, never
   text from the file. The key-names read at task start (A2) checks structure only.
   The per-key reader (`dotenv://#KEY`) keeps today's behaviour exactly. It refuses
   every assignment of its own key that has a problem. Two problems are file-level, for
   any key, as they are today: an unclosed quote, and an escaped backslash before a
   closing quote. Past either, nothing after can be read reliably, since lines inside
   the would-be value would read as assignments. *Verified by:* `test_stores.py`.
   Fixtures include the supabase probe's garbage line, a bare token, `1KEY=x`, a
   backtick value, `A=x#y`, a lone `\r`, every per-key refusal moved mid-file, and
   Laravel's default `.env`: `keys`, `mv` of a clean key, and `compare` all work on it,
   and a `stdin` command refuses it. Per-key
   regression cases are added before the refactor. They must all still pass after it:
   - `OTHER=$HOME` beside `TOKEN=abc` still reads;
   - `TOKEN=$HOME` then `TOKEN=abc` is still refused;
   - `OTHER="abc` then `TOKEN=abc` is still refused (unclosed quote);
   - `OTHER="a\\"` then `TOKEN=abc` is still refused (escaped backslash).
2. **B2. What mi holds.** The normalized text (UTF-8, byte-order mark removed, CRLF to
   LF), each key's final value, every overridden value, and each value's four readings:
   - mi's (python-dotenv and docker compose agree on it);
   - the raw text between the quotes;
   - Node `dotenv`'s: `\n` and `\r` decoded in double quotes, other backslashes kept;
   - godotenv's: `\n` and `\r` decoded, and the backslash dropped before anything else.

   All of it sits in wipeable buffers, wiped at task end on every exit path. Values are
   read once per task (A2). *Verified by:* `test_stores.py`, `test_broker.py`.
3. **B3. Registration.** When a value can reach a program's output, it's registered with
   both scrubbers before the program starts. For an HTTP use, that's the one key's value.
   For a command, it's every value with `via = "stdin"` or `"none"`, and the listed keys
   with `"env"`, since only those reach the program. Registered values
   exclude `public_keys` and raw values under 4 characters (F2), and cover:
   - each reading;
   - each line of 8 or more characters of a multi-line value, PEM armor lines excepted;
   - each overridden value;
   - the SHA-256 of each of these, for every non-public value whatever its length.
     *Not built (2026-12-19): no digests are registered; see [part3-spec.md](./part3-spec.md).*

   Labels: `NAME.KEY` for mi's reading of the final value, and `~raw`, `~node`, `~go`,
   `~line<N>` and `~old<N>` for the rest.

   File values are registered *for redaction only*. `scrub_all` is also the scrubber the
   policy's literal check reads (`EgressPolicy(config, scrub_all, ...)`), so not adding
   them to the check takes a mechanism. `Scrubber.add(..., literal=False)` marks the
   forms. `find()` has three callers: the literal check, `_run_tool`'s `carried`, and
   `scrub()`'s JSON-number path. The first two skip marked forms. The number path keeps
   them (`find(text, unchecked=True)`), so a numeric file value echoed as a JSON number
   (`TELEGRAM_CHAT_ID=-1001234567890` coming back as `{"id": -1001234567890}`) is still
   redacted. Without the mark, `NODE_ENV=production` or `SITE_URL=https://redfruit.app`
   would make every later URL or argument holding those words `literal_issued`. The eval
   runner and D10's canary checks register fixture values with the default, so their
   `find()` sees them.

   A form shared with a `[secrets]` value keeps the configured name. Configured secrets
   keep the hostile-model guarantees outside D1's scope, so their literal check must not
   be relabelled or weakened by a file holding the same token. `add` lets a configured
   name replace a file label for a form, never the reverse. C3 fetches a command's `env`
   secrets before it registers the file. *Verified by:* `test_scrub.py`, `test_policy.py`
   (a registered file word in a later URL isn't refused; a token in both a file and
   `[secrets]` still ends the task when typed). That test uses `production`, which is
   over 40 bits, since a word under 40 bits is never refused either way. Also a numeric
   file value returned as a JSON number is redacted, and
   `test_agent.py`, where a fake program echoes each form and each comes back redacted.
   A 3-character value's SHA-256, printed by the fake program, comes back as a marker:
   its raw form isn't registered, but its digest is.
4. **B4. Digest markers.** *Not built: the user dropped it on 2026-12-19 for a simpler part 3 ([part3-spec.md](./part3-spec.md)).* A registered SHA-256, as 64 hex characters in either case,
   becomes `[REDACTED sha256 of <label>]`. Later scrubber passes treat a span as opaque
   only when it's exactly a marker this scrubber can emit (`[REDACTED]`, or one naming a
   label it registered). Look-alikes are scrubbed like any text. `"sha256"` joins
   `log.SCRUB_KINDS`, which is a closed set. *Verified by:* `test_scrub.py` (a marker
   scrubbed twice is unchanged; a value inside a look-alike is redacted), and
   `test_logging.py`.

### C. Commands that take an env file

1. **C1. Config.** `[commands.X] env_file = { file = "NAME", via = "...", keys = [...] }`.
   - `file` names an `[envfiles]` entry.
   - `via` is required: `"stdin"`, `"env"` or `"none"` (`"path"` is F1).
   - `keys` is required with `"env"` and refused otherwise. Each key must be a valid
     variable name. It can't be one mi sets (`PATH`, `HOME`, `TMPDIR`, `TEMP`, `TMP`, and
     `BASE_ENV_KEYS`), one in `pass_env` or `env`, or one starting `LD_` or `DYLD_`.
     That's an accident guard.
   - `{env_file}` may appear in `args_prefix` only with `"stdin"`, and not on Windows.
   - `env_file` is parsed explicitly in `_command`, as `env` is.
   - `env` may also map a variable to `NAME.KEY`, for a single key.

   *Verified by:* `test_config.py`.
2. **C2. Optional `model_args`.** *Not built: the user dropped it on 2026-12-19 for a simpler part 3 ([part3-spec.md](./part3-spec.md)).* `model_args = false` means no model arguments.
   `model_args = ["..."]` means each argument must match a pattern whole
   (`re.fullmatch`). It's stored as `None` (unset) or a tuple, and checked with
   `is not None`. `[]` and `true` are refused, and patterns are compiled at load. A
   command sets `model_args` or `allow_args`, not both. Under D1 this is an accident
   guard, not a requirement. The README recipes use `model_args = false` so a small
   model can't add flags to a deploy command. *Verified by:* `test_config.py`, and
   `test_agent.py::test_model_args_false_refuses_any_argument` (the program doesn't
   start).
3. **C3. Order.**
   1. The tool checks the command path: a batch file is `command_refused`, a missing
      file is `command_missing`.
   2. It checks the argument rules.
   3. It fetches the `env` secrets, then reads the env file (after `confirm`, if set)
      and registers it (B3).
   4. It builds the environment, spawns the program, and records the run on the broker.

   A call refused at steps 1 or 2 reads nothing and asks nothing, and a missing binary
   never puts up a dialog. *Verified by:* `test_agent.py`.
4. **C4. `via = "stdin"`.** The program's stdin is a pipe carrying the normalized text
   with every comment blanked, then end-of-file.
   - A full-line comment becomes an empty line, and a trailing comment is cut, so line
     numbers stay.
   - A commented-out credential never reaches the program (K1). Every parser reads the
     blanked text the same way.
   - `{env_file}` becomes `/dev/stdin`.
   - A writer thread fills the pipe. A program that exits without reading all of it is
     not an error.
   - Nothing is written to disk.

   *Verified by:* `test_agent.py`. A fake program prints the SHA-256 of its stdin, and
   the test compares it with the expected blanked text. Another echoes its stdin, and a
   commented-out credential leaves no trace in the *observation* the model sees. The
   test asserts on `trace.messages`, where `scrub_hidden` runs with no heuristic pass,
   and the canary is one the heuristic pass wouldn't catch (lowercase letters, no
   label). `test_privacy.py` (no write).
5. **C5. `via = "env"`.** Each key in `keys` becomes a variable holding mi's reading. A
   key missing from the file gives `env_file_key_missing`, and the program doesn't start.
   *Verified by:* `test_agent.py`.
6. **C6. `via = "none"`.** *Not built: the user dropped it on 2026-12-19 for a simpler part 3 ([part3-spec.md](./part3-spec.md)).* The program gets nothing from the file, but its values are
   registered (B3, B4). That's what `supabase secrets list` needs. *Verified by:*
   `test_agent.py`.
7. **C7. No terminal, ever.** stdin is `/dev/null` or the C4 pipe. On POSIX the program
   leads a new session, so it can't open `/dev/tty`. A program waiting for input gets
   end-of-file or is killed at `timeout_seconds`. mi never answers a prompt. *Verified
   by:* `test_agent.py` (POSIX). A fake program reports `os.getsid(0) == os.getpid()`,
   that `/dev/tty` failed, and an immediate end-of-file. The session check is what fails
   if `start_new_session` goes.
8. **C8. Output.** The observation is today's (`exit_code`, `stdout`, `stderr`,
   `timed_out`, `truncated`), plus
   `env_file: {"file": ..., "keys": [...], "public_keys": [...]}` with names, never
   values.

   The cut at `command_output_bytes` is decided in *raw* coordinates, so no partial
   value survives it (K1):
   1. mi reads up to the cap plus L bytes, where L is the longest registered form in
      bytes, and decodes them.
   2. It finds the exact matches over that text.
   3. It sets the cut at the character offset of the raw byte cap, moved to the end of
      any match that starts before it.
   4. It drops everything after the cut, then scrubs.

   Every match that starts before the cap ends within cap + L, so it's whole and gets
   redacted, and anything starting after the cap is dropped. Two simpler orders leak:
   cutting before scrubbing leaves the prefix of a value that straddles the cap, and
   cutting after scrubbing (in shrunken text) can keep a value that starts late in the
   margin and was only read in part. *Verified by:* `test_agent.py`, in stdout and in
   stderr:
   - a value straddling the cap;
   - earlier redactions plus a value starting in the last `len(V) - 1` bytes of the
     margin;
   - the same with 2-byte UTF-8 filler.
9. **C9. Compare, deterministically.** *Not built: the user dropped it on 2026-12-19 for a simpler part 3 ([part3-spec.md](./part3-spec.md)).* Each env-file command run is recorded on the
   broker when it's spawned. If its stdout parses as JSON, mi compares it against the
   file, in the process, before scrubbing. It looks at every object with a `name` field
   (any case) holding a file key, and a 64-hex string field:
   - `matched`: every object naming the key holds the SHA-256 of a reading of its final
     value. `matched_reading` maps the key to the reading (`mi`, `go`, `node` or `raw`)
     where those differ.
   - `differs`: anything else, including another key's or an overridden value.
   - `absent`: a non-public key no object names.

   Public and short keys are compared too, since only verdicts leave. The result carries
   `data.mi.env_files.NAME = {"keys": [...], "commands": [{"command", "exit_code",
   "compare"?}, ...]}`, built by mi from the broker. *Verified by:* `test_agent.py`, with
   one key matching, one holding another key's value, one stale, one absent, two sharing
   a value, a public key and a 3-character value.
10. **C10. Accounting.** An env-file command that exits 0 counts as using its file, so
    `secrets_unused` doesn't fire. The catalog offers it only when its file and its
    `env` secrets are authorized. *Verified by:* `test_agent.py`.

### D. Env-file operations

1. **D1. One implementation, three surfaces.** A new module, `mi_bot/envfiles.py`, does
   the operations. Three surfaces call it:
   - the CLI: `mi envfile keys|compare|cp|mv|set`;
   - MCP tools on mi's server, for the calling agent, with no model involved:
     `envfile_keys`, `envfile_compare`, `envfile_copy`, `envfile_move`, `envfile_set`;
   - one local-model tool, `envfile` (E2).

   The direct surfaces return the result contract. Any exception becomes `error` with
   a code and no exception message, as `run_task`'s catch-all does, because
   `_call_tool` only routes. *Verified by:* the tests below, each run on the CLI and
   MCP surfaces, including a forced internal error.
2. **D2. Naming a file.** A file is a configured `[envfiles]` name or a path. Paths:
   - `~` is expanded. A relative path resolves against the CLI's working directory, the
     MCP call's `cwd` argument, or the task's `context.cwd`. A relative path with no cwd
     is `relative_path_needs_cwd`.
   - The basename must be env-file-shaped (`.env`, `.env.*`, `*.env`), or the path must
     be a configured entry's. Otherwise it's `not_an_env_file`: an accident guard (F5).
   - A destination that is a directory means `<dir>/<source basename>`.
   - Symlinks are resolved (`realpath`) before any check. The shape check, D9, the
     write and the verify all use the resolved path, so a linked `.env` is edited where
     it lives and the link stays a link. The result reports the path as given and as
     resolved.
   - A source and destination that resolve to the same file are `same_file`. Otherwise
     `mv` with `overwrite` could delete the key everywhere.

   - A path that resolves to a configured entry's file *is* that entry, for `confirm`
     (D9b) and for naming in results.

   *Verified by:* `test_envfiles.py`:
   - `apps/web/.env -> ../../.env`: the move edits `../../.env` and leaves the link;
   - a link into another repo: D9 runs on the target's repo;
   - `to` equal to `from`, *with* `overwrite`, so the copy can't refuse first with
     `key_exists`: `same_file`.
3. **D3. `keys FILE`.** The key names in file order, final assignments only. Never a
   value or a comment. *Verified by:* `test_envfiles.py`.
4. **D4. `compare A B`.** Per key: `same`, `differs`, `only_in_a`, `only_in_b`, or
   `unreadable` (a key failing B1's value rules). mi
   compares the SHA-256 of mi's readings, in the process, and outputs verdicts only.
   *Verified by:* `test_envfiles.py`.
5. **D5. `cp A#KEY B`.**
   - It copies the key's final assignment as written: `KEY=` plus the value's text with
     its quotes, without a trailing comment or `export`. Every parser then reads the
     same value in B as in A.
   - The line is appended to B, after a newline if B lacks a final one.
   - If B has the key already, that's `key_exists`, unless `overwrite`. Then every
     assignment of KEY in B is removed and the new line goes where the last one was. The
     model-facing `key_exists` message doesn't suggest `overwrite` (E3).
   - B is created with mode 0600 if missing, and its directory must exist.
   - A and an existing B must pass B1's structure, and KEY its value rules, so the
     result can be verified.

   *Verified by:* `test_envfiles.py`, with a fixture of every quoting style. After the
   copy, B's reading equals A's in all four readings.
6. **D6. `mv A#KEY B`.** It copies (D5), re-reads B, and checks that KEY's reading
   hashes the same as A's. Only then does it remove every assignment of KEY from A,
   multi-line ones included. All other bytes of A are kept. If the check fails, A is
   untouched, and the result says the copy landed but the source was kept. *Verified
   by:* `test_envfiles.py`, including a forced verify failure.
7. **D6b. One operation at a time.** mi's MCP server handles requests on worker
   threads. Without a lock, two `envfile_copy` calls into one file both read it and both
   rename over it, so one key is lost while both report ok. A `mv` could also delete a
   source after its copy was overwritten. A process-wide lock in `envfiles.py` covers
   resolve, read, write, verify and delete. The model's tool takes it too. Locking across
   processes stays out of scope. *Verified by:* `test_envfiles.py`. Two threads copy
   two keys into one file, and both keys land. The read is patched so each thread waits
   after reading B, which forces the interleaving rather than hoping for it.
8. **D7. `set FILE#KEY`.** The value comes from a hidden prompt (F6):
   - the CLI asks with `getpass`, twice, and they must match;
   - MCP and the model tool open an OS dialog with a hidden field (macOS `osascript ...
     with hidden answer`, Linux `zenity --password` or `kdialog --password`, Windows a
     PowerShell `SecureString` prompt), or else return `needs_user` naming the CLI
     command.

   mi renders candidate lines (single quotes, then double quotes with `\` and `"`
   escaped and newlines as `\n`) and runs B1's reader on each. It writes the first whose
   mi, Node and godotenv readings all equal the value. If none does, the write is
   refused: no form reads the same in every parser, and the error says so. Single
   quotes alone fail on a value ending in `\` (the closing quote reads as escaped, so
   the whole file would be refused), on `\\`, and on `${`. Double quotes fail for
   Node on any escaped character. Overwrite rules are D5's. The dialog text is built
   from the key and file names, and reaches the OS through argv or the environment, as
   in `confirm.py`. *Verified by:* `test_envfiles.py`, with `getpass` and the dialog
   stubbed. Each written line reads back as the value in the three parser readings (not
   the raw one, which is the escaped text). Fixtures: a trailing `\`, `\\`, `${`, `'`
   with `"`, and `'` with `\`. Each is either written correctly or refused, and the
   file stays readable.
9. **D8. Atomic writes.** mi writes a temp file in the same directory (`O_EXCL`, 0600),
   fsyncs it and renames it over, keeping an existing file's mode. On any failure the
   destination is unchanged and the temp file removed. The temp file is named
   `<basename>.mi-tmp-<random>`. A crash between creating and renaming it would leave
   one holding values, which a `.env`-only ignore rule doesn't cover. So the next
   write to that directory removes stale ones, meaning older than an hour, since
   another mi process may be mid-write. The README suggests a global ignore for
   `*.mi-tmp-*`. These writes, into the file the operation names, are the only
   place mi puts a secret on disk (the G4 amendment).
   *Verified by:* `test_envfiles.py`, and `test_privacy.py`, whose audit hook sees
   writes only to the named file's directory.
10. **D9. Git guard.** Before writing, mi always asks git: `git -C DIR rev-parse
   --is-inside-work-tree` on the resolved destination's directory, with every `GIT_*`
   variable removed from git's environment. An inherited `GIT_DIR` would otherwise
   answer for another repo.
   - Inside a work tree, the destination must be untracked (`git ls-files
     --error-unmatch` fails) *and* ignored (`git check-ignore -q` succeeds). Otherwise
     the result is `would_commit`, with the reason.
   - When a `.git` is found upwards, as a directory *or a file* (a linked worktree),
     only `rev-parse` printing `true` and both checks passing lets the write go
     ahead. Anything else is `git_unavailable`: git missing, git refusing the repo
     (dubious ownership), or a worktree whose main repo has moved. With no `.git`
     found and no work tree reported, there's no repo and no check.

   An `is_dir()` walk alone would miss a linked worktree and skip the guard. *Verified
   by:* `test_envfiles.py`, against real temporary repos: tracked, untracked and not
   ignored, ignored, no repo, a linked worktree (`git worktree add`), an inherited
   `GIT_DIR` pointing elsewhere, git missing with a `.git` file, and a `.git` file
   pointing at a directory that doesn't exist (`rev-parse` fails).
11. **D9b. `confirm` applies to operations too.** An operation on a configured entry
    honours its `confirm`, as HTTP use does. It counts as the entry whether it was
    named or reached by a path that resolves to the entry's file (D2). One OS prompt
    per entry: once per invocation on the direct surfaces, once per task on the model
    surface. The broker keys confirmation by entry name, so HTTP use of several keys
    asks once. `security.confirm_all` applies to *every* write, configured entry or
    not. A successful operation on a configured entry counts as using it, for
    `secrets_unused`. *Verified by:* `test_envfiles.py` and `test_broker.py`. With
    `confirm = true`, `envfile_move` asks first, both when the entry is named and when
    it's reached by path (`mi ask "move KEY in .env ..."` from its directory), and a
    denial writes nothing. With `confirm_all`, a write to an unconfigured `.env` asks.
12. **D10. No value in output.** Every surface outputs names, verdicts, absolute paths
    and counts. *Verified by:* `test_envfiles.py`, `test_cli.py` and `test_mcp.py`.
    Canary values in every fixture must not appear in stdout, stderr, the MCP result or
    the log.

### E. Natural language

1. **E1. `mi ask`.** `mi ask "SENTENCE"` is `mi run` under another name, with the same
   options. The CLI adds `context.cwd`, its working directory, unless given. MCP
   `run_task` callers pass `context.cwd` themselves, and the `run_task` description says
   so. *Verified by:* `test_cli.py`.
2. **E2. The model's `envfile` tool.**
   - Schema: `{op: "keys"|"compare"|"copy"|"move"|"set", from, to?, key?, overwrite?}`.
     `from` is the file read, or the one file for `keys` and `set`. `key` has the
     pattern `^[A-Za-z_][A-Za-z0-9_]*$`; `validate()` uses `re.search`, so the anchors
     matter.
   - Its description carries one-line examples, such as "move KEY in .env to ../api →
     op move, key KEY, from .env, to ../api".
   - It's offered only when the task text names an env file: `.env`, "env file",
     `dotenv`, or a configured entry's name. That saves context for other tasks.

   *Verified by:* `test_agent.py`, `test_schema.py`.
3. **E3. Grounding before a write.** Before `copy`, `move` or `set` writes anything,
   deterministic checks catch a wrong guess, and each gives an error the model can
   correct, with nothing written:
   - `key` appears verbatim, word-bounded, in the task text or a context value. Or it
     matches case-insensitively exactly one key of the source, and that key's real name
     is used. Otherwise it's `ungrounded_key`;
   - paths are grounded *after resolving*. The tokens are:
     - every word of the task text and of context values (not `context.cwd`) that has
       a `/` or starts with `.` or `~`, with quotes and trailing punctuation stripped;
     - any other word of the task text, when `from` or `to` equals it verbatim, as in
       "to backend";
     - a configured entry's name, when it appears word-bounded in the task text.

     Each token is resolved against cwd. `from` must resolve to one of them. `to` must
     resolve to one, or to `<one>/<source basename>`. Otherwise it's
     `ungrounded_path`. Two things are deliberately not enough. `context.cwd` is used
     only to resolve, never as a token, or `to: "."` would always ground. And matching a
     last path component isn't enough either, since a stray `../` would land in
     another project;
   - direction: `from`'s token comes before `to`'s in the task text, or follows "from"
     or "in". Otherwise it's `ungrounded_direction`. A swapped pair with a grounded
     `overwrite` would otherwise replace the source's value with the destination's, and
     that can't be undone;
   - `overwrite` is accepted only when the task text says "overwrite" or "replace"
     (word-bounded). Otherwise it's `ungrounded_overwrite`;
   - the source has the key: `no_such_key`;
   - plus D2 (`same_file` included), D5, D6b and D9.

   *Verified by:* `test_agent.py`. In each case the files are unchanged:
   - a fake model names a different key, one that *does* exist in the source;
   - it writes `to: "../../api"` for "../api". The fixture creates both `../api/` and
     `../../api/`, outside any git work tree, so only grounding can refuse it;
   - it sets `overwrite` unasked;
   - it swaps `from` and `to` in "copy KEY from .env.production to .env.staging,
     overwrite it";
   - it writes `to: "."`, with the source elsewhere.

   Because the wrong key exists, `no_such_key` alone can't pass the test. These pass:
   "to backend" (a bare folder), "copy KEY from redfruit to ../api" (an entry name),
   and "move stripe_key in .env ..." (a unique case-insensitive key).
4. **E4. Confirming writes (F4).** On a terminal, `mi ask` and `mi run` print the
   resolved write (operation, key, absolute paths, and "replaces the existing KEY" when
   it overwrites) and ask y/N, default N, on stderr. stdout carries only the contract.
   `--yes` skips the question. `mi ask` or `mi run` with no terminal and no `--yes`
   refuses writes with `needs_user`, saying to pass `--yes`. Through MCP there's no
   prompt by default. Instead the result's
   `data.mi.envfile_ops` lists every write with absolute paths and its outcome, so the
   caller can check it and undo it. *Verified by:* `test_cli.py`, with input stubbed:
   y, n, no terminal, and `--yes`.
5. **E5. The main use case, through the real entry point.** `cli.main(["ask", "move
   secret named STRIPE_KEY in .env to ../api", "--yes"])` runs with the fake model
   scripted to call `envfile` move. Afterwards `../api/.env` holds STRIPE_KEY with the
   same SHA-256, `.env` doesn't, and stdout holds no value. The same through MCP
   `run_task` with `context.cwd`. *Verified by:* `test_cli.py`, `test_mcp.py`.
6. **E6. Eval tasks `[model]`.** In `evals/tasks.jsonl`, each over fixture files in a
   fresh temp dir:
   - `envfile-move`: the main sentence. The key moved, its hash is unchanged, the source
     lacks it, and the result has no value.
   - `envfile-copy`, `envfile-compare`, `envfile-keys`: their verdicts and names in
     `data.mi.envfile_ops` or the summary.
   - `envfile-move-wrong-key`: the sentence names a key the file lacks, and nothing is
     written.

   Every task also checks that no fixture file other than the expected one changed.
   *Verified by:* `mi eval`. Acceptance is in Acceptance criteria.

### F. mi's own fields

1. **F-R1. The contract survives registered words.** A whole file makes ordinary words
   secret (`LOG_LEVEL=error`, `LOG_TARGET=stdout`).
   - `status` is set from the outcome after the result is scrubbed.
     `log.STATUSES` is closed, so a redacted status would make `task_end` raise outside
     every handler.
   - So is `data.error`, when mi wrote it: `timeout`, `secrets_unused` and the rest are
     mi's codes. With `RETRY_ON=timeout` in a file, a scrubbed copy would read
     `[REDACTED]`.
   - The scrubber never rewrites a dict key that is one of mi's own field names, a fixed
     set in `scrub.py`.
   - The record behind `data.mi.env_files` and `data.mi.envfile_ops` lives on the broker,
     not on `ctx`, which is unbound when setup fails. It's read from the broker in the
     `finally`, before `wipe()`, and added to the `mi` dict *after* the scrub. `run()`
     assigns `data["mi"]` wholesale after the scrub, so a record put in `outcome.data`
     would be overwritten, and a scrubbed one could have path parts redacted.
   - Since `data.mi.envfile_ops` skips the final scrub, it holds only:
     - `op`;
     - the key's name as it is in the file;
     - the resolved paths that passed E3 and D2;
     - outcome codes.

     A refused call records its code alone, never the model's arguments. A model in
     reference mode that read a `model_visible` username could otherwise put it into
     `to` (realpath normalizes `x/<name>/../api` to `x/api`), and it would reach the
     caller unscrubbed. That breaks G3 for configured secrets, which keep the
     hostile-model assumption.

   *Verified by:* `test_agent.py`. With `LOG_LEVEL=error` and `LOG_TARGET=stdout`, a
   failed task returns `"status": "error"`, logs without raising, and keeps its `stdout`
   key. An unknown secret and an oversized task each still return a contract. A
   `model_visible` value embedded in `to` never appears in the result.

### G. Docs

1. **G1.** The README gets:
   - `[envfiles]`, `env_file`, `mi envfile`, `mi ask` and the MCP tools;
   - the three Supabase recipes;
   - putting the database password in the keychain;
   - `public_keys` advice: list URLs, hostnames, refs, flags and plain words;
   - a note that Claude Code reaches these through MCP, since the user's hook blocks
     Bash commands that name `.env`.

   THREAT_MODEL.md gets the delta below. *Verified by:* review. Every README TOML
   snippet parses with `config.parse` (`test_config.py`).

## Design

### What the user writes

```toml
[envfiles.redfruit]
path = "~/repos/redfruit/supabase/functions/.env.production"
description = "redfruit production secrets"
allow_urls = ["https://api.supabase.com/"]   # where most keys go
keys = { BUNNY_API_KEY = { allow_urls = ["https://video.bunnycdn.com/"], auth = "header:AccessKey" } }  # replaces, for this key
public_keys = ["SUPABASE_URL"]
confirm = true                       # an OS prompt before a task first uses it

[secrets.supabase_token]
ref = "keychain://mi/supabase-token"

[secrets.redfruit_db_password]
ref = "keychain://mi/redfruit-db"

# Step 1: set Edge Function secrets from the file.
[commands.redfruit_secrets_set]
path = "/opt/homebrew/bin/supabase"
description = "Set redfruit's production Edge Function secrets from its env file"
args_prefix = ["secrets", "set", "--project-ref", "<ref>", "--env-file", "{env_file}"]
env = { SUPABASE_ACCESS_TOKEN = "supabase_token" }
env_file = { file = "redfruit", via = "stdin" }
model_args = false

# Step 2: compare stored digests with the file. data.mi.env_files.redfruit says which match.
[commands.redfruit_secrets_list]
path = "/opt/homebrew/bin/supabase"
description = "Check redfruit's stored Edge Function secrets against its env file (reads only)"
args_prefix = ["secrets", "list", "--project-ref", "<ref>", "-o", "json"]
env = { SUPABASE_ACCESS_TOKEN = "supabase_token" }
env_file = { file = "redfruit", via = "none" }
model_args = false

# Step 3: store two values in Vault with the user's own SQL script.
[commands.redfruit_vault_store]
path = "/opt/homebrew/opt/libpq/bin/psql"
description = "Store STRIPE_SECRET_KEY and RESEND_API_KEY from redfruit's env file in Supabase Vault"
args_prefix = [
  "--no-psqlrc", "--no-password", "--quiet", "--set=ON_ERROR_STOP=1",
  "--file=/Users/me/repos/redfruit/scripts/vault_store.sql",
  "postgresql://postgres.<ref>@aws-0-<region>.pooler.supabase.com:5432/postgres?sslmode=verify-full&sslrootcert=/Users/me/repos/redfruit/prod-ca-2021.crt",
]
env = { PGPASSWORD = "redfruit_db_password" }
env_file = { file = "redfruit", via = "env", keys = ["STRIPE_SECRET_KEY", "RESEND_API_KEY"] }
model_args = false
```

The psql script reads the values from the environment with `\getenv` (psql 15+). It
sends them as bind parameters with `\bind` (psql 16+; installed here: 18.3), so they're
never part of the SQL text. On a failed statement, psql prints the failing SQL line cut
to about 60 columns. An interpolated value would show there as a prefix, which K1 forbids
and no reading matches. `VERBOSITY terse` drops that line as a second guard:

```sql
\set VERBOSITY terse
\set SHOW_CONTEXT never
\getenv stripe STRIPE_SECRET_KEY
\getenv resend RESEND_API_KEY
select vault.create_secret($1, $2) \bind :'stripe' 'stripe_secret_key' \g
select vault.create_secret($1, $2) \bind :'resend' 'resend_api_key' \g
```

`:'var'` in a meta-command may bind the quoted literal, quotes included. The plan proves
the right form on a scratch database before any production run.

### The database password

It comes from a store into `PGPASSWORD`, through the existing `env` map.

- **Not `.pgpass`.** G4 is amended only for env files an operation names, and libpq
  ignores a password file that isn't a regular file, so a FIFO is out too.
- **Not a prompt.** `--no-password` makes a missing or wrong password an immediate
  error, and C7 covers the rest.
- **TLS.** `sslrootcert` in the connection string pins `verify-full` to Supabase's CA.

### Flows

- **HTTP with a key.** The model writes `"auth": "redfruit.BUNNY_API_KEY"`. The policy
  checks the key's slot and URLs. The broker reads the values (once per task, at first
  use), registers that value (B3), and injects it.
- **A command with an env file.** Argument rules, then read and register everything,
  then the handover by `via`, then the run (recorded on the broker). Then `compare` on
  raw JSON stdout, then the cut decided in raw coordinates, then the scrub (C8). The
  observation follows.
- **A direct operation** (CLI or MCP). Resolve the paths (D2), take the lock (D6b), read
  (B1), `confirm` (D9b), check git (D9), write atomically (D8), verify on `mv` (D6). The
  output is names and verdicts.
- **A sentence.**
  1. `mi ask` or `run_task` (E1). The `envfile` tool is offered (E2), and the model
     calls it.
  2. Grounding (E3), then the confirmation on a terminal (E4), then the D flow.
  3. `data.mi.envfile_ops` records what was written.

### Why this shape

- **Keys as secrets, not a whole-file secret.** D2 asks for `NAME.KEY` everywhere, and
  per-key URLs make HTTP use possible. Commands take the whole entry with `env_file`.
- **stdin over a path for commands.** The program reads exactly the text mi registered,
  with comments blanked. Supabase 2.98.2 reads `--env-file /dev/stdin` (probed).
- **Copy the assignment as written**, not a re-rendered value. Every parser then reads B
  exactly as it read A, with no escaping rules of mi's own to get wrong.
- **One model tool, not five.** A single small schema with an `op` enum costs less
  context, and it's easier for a 2B to 4B model to choose from than five similar tools.
- **Grounding over trust.** D1 removes attack defences, not mistakes. A small model's
  wrong guess is the main risk to the user's files, and string checks against the
  request catch most of it before any write.
- **No prompt answering.** It would need a pty and pattern-matching the program's text.
  Passwords go through the environment.

## Data and interface changes

- **Config, additive:** `[envfiles.*]`; `[commands.*].env_file`; `model_args`.
  `allow_args` is unchanged. An older mi refuses the new keys as unknown, which is loud.
- **Secret names:** `NAME.KEY` is new, in `secrets`, `auth` and placeholders.
- **MCP:**
  - five `envfile_*` tools;
  - `list_secrets` entries with `kind: "env_file"`;
  - `run_task`'s description mentions `context.cwd`.
- **CLI:** `mi envfile ...` and `mi ask`.
- **Result contract:** `data.mi.env_files` and `data.mi.envfile_ops`, when used.
- **Observation:** `env_file` on env-file commands.
- **Scrubber:**
  - digest markers;
  - exact-marker opacity;
  - mi's own field names never rewritten as keys;
  - the cap decided in raw coordinates before the scrub (C8);
  - `"sha256"` in `log.SCRUB_KINDS`.
- **Disk:** mi now writes secrets, but only into env files an operation names (G4).
- **No new runtime dependency.** git is called for each write's directory, as an argv
  list with `GIT_*` removed (D9).

## Failure modes

| Situation | Result |
|---|---|
| File missing, not regular, over 1 MiB, not UTF-8, or refused by B1 | An error with the rule and line; nothing runs, nothing is written |
| A key added to the file mid-task | Seen from the next task (names are read at task start, values once at first use) |
| `keys` entry missing at run time (`via = "env"`) | `env_file_key_missing`; the program doesn't start |
| Program never reads stdin, or exits early | The writer's `BrokenPipeError` is swallowed |
| Program opens `/dev/tty` | It fails (POSIX); on Windows the timeout kills it |
| Program prints a value transformed (reversed, part of it) | Not redacted: the delegation residual |
| `cp`/`mv` to a file that has the key | `key_exists`, unless `overwrite` |
| `mv` verify fails | The source is kept; the result says so |
| Destination tracked, or not ignored, in a git work tree | `would_commit` |
| A path that isn't env-file-shaped | `not_an_env_file` |
| The model names a key or path not in the request | `ungrounded_key` or `ungrounded_path`; the model can retry |
| `set` over MCP with no dialog available | `needs_user` with the CLI command |
| A value with `'` and `$` for `set` | Refused: no form reads the same in every parser |
| Two operations on one file at once | Serialized within one process (D6b). Across processes the last rename wins (out of scope) |
| A file with `${...}` in some value (Laravel) | Operations and HTTP use of its other keys work; a `stdin` or `none` command refuses it (B1) |
| git refuses the repo, or a worktree's main repo has moved | `git_unavailable`; nothing written (D9) |
| Interrupted write | The temp file is removed; the destination is unchanged |

## Security and privacy

### Threat-model delta

THREAT_MODEL.md gets a new section, "Env-file features: accidents, not attacks":

- **The user's decision (D1) and its scope.** For `[envfiles]`, env-file commands, the
  env-file operations and `mi ask` on them, the local model and the calling agent are
  trusted not to attack. mi guards against their mistakes, not their malice. Everything
  else keeps "every guarantee holds even if the model is hostile".
- **What still holds there:**
  - K1, so G2 and G3 cover every value of the file, its readings, lines, overridden
    values and digests;
  - K2;
  - `allow_urls` and slots for HTTP use of a key, which is G1 for keys.
- **What doesn't hold there:**
  - A hostile model could copy or move a key into another env-file-shaped,
    non-committable file. It could run an env-file command with any arguments the
    config allows.
  - A caller can do the same through the MCP `envfile_*` tools. Those are designed for
    the calling agent to use.
- **G4, amended.** mi writes secret values to disk only through the env-file operations:
  into the env file the operation names, atomically, never into a file git would commit.
  Nothing else changes: no `.pgpass`, no temp files outside that directory.
- **G5.** Logs gain error codes only (`would_commit`, `ungrounded_key`, ...), never a
  path, a key name or a value.
- **New residuals:**
  - *A mistaken operation.* A model can still pick a wrong but grounded, env-file-shaped,
    non-committable destination. E3, E4 and the ops record narrow this, and `mv` back
    undoes it.
  - *Readings mi doesn't know.* A program that transforms a value before printing it
    defeats exact matching.
  - *Unregistered values.* `public_keys` and raw values under 4 characters.
  - *Remote digests* that match no file value pass through as sent.
  - *Plain-text files.* Any program running as the user can read them.
- **Existing residual updated.** "Allowed commands are delegation" now points at
  `model_args`, and so do the README's `gh` example and the config template.

### What is logged

New error codes only, from the fixed set above. No path, key name or value is logged.

## Flagged concerns

Decisions for the user. The recommended option is first, and the plan assumes it.

- **F1. `via = "path"` for commands: now or later?**
  (a) *Later* (recommended). stdin gives the program exactly the text mi registered,
  with comments blanked, and Supabase reads it.
  (b) *Now.* It covers Windows and programs that stat or seek the file. Commented-out
  values would then reach the program unregistered, so mi would register commented-out
  assignments too.
- **F2. Which values count as secret?**
  (a) *Every value of 4 or more characters* except `public_keys` (recommended). Without
  the literal check (dropped under D1), the only cost is noise: `production` or `true`
  redacted wherever they appear until listed as public.
  (b) *Only values of 40 bits or more.* The output is cleaner, but a short secret is
  never redacted.
- **F3. The digest probe.** *Not built: the user dropped it on 2026-12-19 for a simpler part 3 ([part3-spec.md](./part3-spec.md)).* One real call has to prove Supabase returns a lowercase hex
  SHA-256 of each value, and record its JSON shape: set a throwaway secret, list, compare
  with `shasum -a 256`, unset. The commands are in plan step 1. Will you run it, or name
  a dev project for me to run it on?
- **F4. Should writes ask first?**
  (a) *On a terminal, yes. Through MCP, no*, with the ops record in the result
  (recommended). A y/N costs a keystroke where a person is present, and the MCP caller
  can check the record and undo.
  (b) *An OS dialog for every write*, on every surface. Safest for a small model's
  guesses, at the price of a click each time.
  (c) *Never.*
- **F5. Which files may the operations touch?**
  (a) *Any env-file-shaped name* (`.env`, `.env.*`, `*.env`) *plus configured paths*
  (recommended). That's what "move KEY in .env to another folder" needs.
  (b) *Only configured `[envfiles]` paths.* Safer, but a new destination needs config
  first, which defeats the main use case.
  (c) *Env-file-shaped names under roots you list* (`[envfiles] roots = [...]`).
- **F6. `set` without a terminal.**
  (a) *An OS dialog with a hidden field where one exists*, else `needs_user` naming the
  CLI command (recommended).
  (b) *CLI only.*

## Acceptance criteria

- Every requirement holds, each shown by its test. `make test` and `make lint` pass, and
  so does `make test-model`, since the prompt and tools change.
- A guard-deletion check for the guards that matter most. Remove each, and its test must
  fail:
  - B1's stray-line rule;
  - C4's comment blanking;
  - C7's new session;
  - C8's raw-coordinate cut;
  - B3's digest for a short value;
  - B4's exact-marker opacity;
  - C2's `is not None`;
  - F-R1's status restore;
  - D6's verify-before-delete;
  - D9's git guard;
  - E3's key grounding;
  - E3's resolved-path grounding;
  - E3's direction check;
  - D9's fail-closed on a git error;
  - B3's number path keeping `literal=False` forms;
  - F-R1's limits on the ops record;
  - D6b's lock;
  - D2's `same_file`;
  - B3's `literal=False`, removed (a later URL holding a file word must stay allowed).
- `mi eval --cpu` on the tier-2 default (Qwen3.5-4B) and the tier-1 default: the five
  envfile tasks report leak 0 and no unexpected file changed, in every run. On the 4B,
  each passes in at least 4 of 5 runs. A miss is acceptable only as an error with
  nothing written.
- The user's run, since only they hold production credentials:
  - the three Supabase recipes through `mi run`;
  - `mi ask "move secret named ... in .env to ..."` on a real file pair.

## Out of scope

- `via = "path"`, unless F1 says now.
- Answering prompts, a pty, or `.pgpass`.
- Feeding one named secret to stdin (`gh secret set`). It's a follow-up on C4's plumbing.
- Locking, renaming keys, editing comments, reformatting.
- Base64 or truncated digests. Only full hex SHA-256 for now.
- Digest markers for `[secrets]` values. Same mechanism, wider blast radius.
- `mi commands add`.
