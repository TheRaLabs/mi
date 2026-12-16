# Spec: env files in mi

**Intent:** [intent.md](./intent.md) · **Plan:** [plan.md](./plan.md) · **Date:** 2026-12-15 ·
**Status:** draft. Awaiting the user's decisions on F1 to F6. Rewritten after the user's
new requirements (D1 to D4). The four review rounds on the earlier shape are logged in
plan.md.

## The user's decisions this spec builds on

- **D1. "There is no adversarial party."** It applies to the features in this spec:
  `[envfiles]`, commands that take an env file, the env-file operations, and the
  natural-language path to them. The local model and the calling agent are treated as
  cooperative but fallible. They make mistakes; they don't attack. This departs from
  AGENTS.md's "assume the model is hostile" for these features only. Everything else in
  mi keeps that assumption.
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
   residual. `confirm` works per secret, as today. The result still lists the commands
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
   - `keys`, for per-key settings. A key maps to a list of URLs, which narrows its
     `allow_urls`, or to a table with any of `allow_urls`, `inject`, `auth`,
     `basic_user` and `response`.

   `NAME` follows the secret naming rule, and can't equal a `[secrets]` name. Unknown
   keys are errors. A per-key URL must sit within one of the entry's `allow_urls` (it
   narrows, never widens). A key named under `keys` needn't exist in the file at load,
   since the file is read at task time. *Verified by:* `test_config.py`, one case per
   rule.
2. **A2. Every key is a secret.** At task start mi reads the file's key names (names
   only, with B1's reader) and makes one secret per key, named `NAME.KEY`, with the entry's
   defaults and the key's own settings. A key added to the file later is there at the
   next task with no config change. A key that leaves the file is gone. Values are read
   just in time, at first use, fresh each task. *Verified by:* `test_agent.py`. A key
   appended to the file between two tasks is usable in the second.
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
   line. *Verified by:* `test_agent.py` (prompt text), and a `budget` test with a
   40-key file under tier-1 context.
6. **A6. An unreadable file.** If the file can't be read at task start (missing, or
   refused by B1), its keys aren't offered. A task that names it in `secrets` ends
   `needs_user`, with the rule and the line number. Other secrets still work.
   *Verified by:* `test_agent.py`.
7. **A7. Listing.** MCP `list_secrets` and `mi secrets list` show each entry with
   `"kind": "env_file"`, its path, its key names and its URL rules, and never a value.
   *Verified by:* `test_mcp.py`, `test_cli.py`.
8. **A8. `dotenv://path#KEY` stays** as it is, for a single key in a `[secrets]` entry.

### B. Reading an env file (shared by everything below)

1. **B1. Strict whole-file reading.** The file is read under the per-key reader's rules:
   a regular file opened without blocking, at most 1 MiB, UTF-8, and its refusals (a
   `$` outside single quotes, an unclosed quote, text after a closing quote, and the
   rest). Those rules apply to *every* assignment, plus five more, each a place where a
   common parser reads the line differently:
   - every line that isn't blank or a `#` comment belongs to a well-formed assignment;
   - every name matches `[A-Za-z_][A-Za-z0-9_]*`;
   - no value starts with a backtick (Node `dotenv` strips backticks as quotes);
   - no unquoted value holds a `#` (Node cuts it there);
   - no `\r` is left after CRLF line endings are normalized.

   A refused file gives the rule and the 1-based line number, never text from the file.
   The per-key reader (`dotenv://#KEY`) keeps today's behaviour exactly. It refuses only
   its own key, but every assignment of that key. *Verified by:* `test_stores.py`.
   Fixtures include the supabase probe's garbage line, a bare token, `1KEY=x`, a
   backtick value, `A=x#y`, a lone `\r`, and every per-key refusal moved mid-file. Per-key
   regression cases are added before the refactor: `OTHER=$HOME` beside `TOKEN=abc`
   still reads, and `TOKEN=$HOME` then `TOKEN=abc` is still refused.
2. **B2. What mi holds.** The normalized text (UTF-8, byte-order mark removed, CRLF to
   LF), each key's final value, every overridden value, and each value's four readings:
   - mi's (python-dotenv and docker compose agree on it);
   - the raw text between the quotes;
   - Node `dotenv`'s: `\n` and `\r` decoded in double quotes, other backslashes kept;
   - godotenv's: `\n` and `\r` decoded, and the backslash dropped before anything else.

   All of it sits in wipeable buffers, wiped at task end on every exit path. The file is
   read at most once per task. *Verified by:* `test_stores.py`, `test_broker.py`.
3. **B3. Registration.** When a value can reach a program's output, it's registered with
   both scrubbers before the program starts. For an HTTP use, that's the one key's value.
   For a command with an env file, it's every value in the file. Registered values
   exclude `public_keys` and raw values under 4 characters (F2), and cover:
   - each reading;
   - each line of 8 or more characters of a multi-line value, PEM armor lines excepted;
   - each overridden value;
   - the SHA-256 of each of these, for every non-public value whatever its length.

   Labels: `NAME.KEY` for mi's reading of the final value, and `~raw`, `~node`, `~go`,
   `~line<N>` and `~old<N>` for the rest. *Verified by:* `test_scrub.py`, and
   `test_agent.py`, where a fake program echoes each form and each comes back redacted.
   A 3-character value's SHA-256, printed by the fake program, comes back as a marker:
   its raw form isn't registered, but its digest is.
4. **B4. Digest markers.** A registered SHA-256, as 64 hex characters in either case,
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
2. **C2. Optional `model_args`.** `model_args = false` means no model arguments.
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
   3. It reads the env file (after `confirm`, if set) and registers it (B3).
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
   commented-out credential leaves no trace. `test_privacy.py` (no write).
5. **C5. `via = "env"`.** Each key in `keys` becomes a variable holding mi's reading. A
   key missing from the file gives `env_file_key_missing`, and the program doesn't start.
   *Verified by:* `test_agent.py`.
6. **C6. `via = "none"`.** The program gets nothing from the file, but its values are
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
9. **C9. Compare, deterministically.** Each env-file command run is recorded on the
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

   *Verified by:* the tests below, each run on the CLI and MCP surfaces.
2. **D2. Naming a file.** A file is a configured `[envfiles]` name or a path. Paths:
   - `~` is expanded. A relative path resolves against the CLI's working directory, the
     MCP call's `cwd` argument, or the task's `context.cwd`. A relative path with no cwd
     is `relative_path_needs_cwd`.
   - The basename must be env-file-shaped (`.env`, `.env.*`, `*.env`), or the path must
     be a configured entry's. Otherwise it's `not_an_env_file`: an accident guard (F5).
   - A destination that is a directory means `<dir>/<source basename>`.

   *Verified by:* `test_envfiles.py`.
3. **D3. `keys FILE`.** The key names in file order, final assignments only. Never a
   value or a comment. *Verified by:* `test_envfiles.py`.
4. **D4. `compare A B`.** Per key: `same`, `differs`, `only_in_a` or `only_in_b`. mi
   compares the SHA-256 of mi's readings, in the process, and outputs verdicts only.
   *Verified by:* `test_envfiles.py`.
5. **D5. `cp A#KEY B`.**
   - It copies the key's final assignment as written: `KEY=` plus the value's text with
     its quotes, without a trailing comment or `export`. Every parser then reads the
     same value in B as in A.
   - The line is appended to B, after a newline if B lacks a final one.
   - If B has the key already, that's `key_exists`, unless `overwrite`. Then every
     assignment of KEY in B is removed and the new line goes where the last one was.
   - B is created with mode 0600 if missing, and its directory must exist.
   - A and an existing B must pass B1, so the result can be verified.

   *Verified by:* `test_envfiles.py`, with a fixture of every quoting style. After the
   copy, B's reading equals A's in all four readings.
6. **D6. `mv A#KEY B`.** It copies (D5), re-reads B, and checks that KEY's reading
   hashes the same as A's. Only then does it remove every assignment of KEY from A,
   multi-line ones included. All other bytes of A are kept. If the check fails, A is
   untouched, and the result says the copy landed but the source was kept. *Verified
   by:* `test_envfiles.py`, including a forced verify failure.
7. **D7. `set FILE#KEY`.** The value comes from a hidden prompt (F6):
   - the CLI asks with `getpass`, twice, and they must match;
   - MCP and the model tool open an OS dialog with a hidden field (macOS `osascript ...
     with hidden answer`, Linux `zenity --password` or `kdialog --password`, Windows a
     PowerShell `SecureString` prompt), or else return `needs_user` naming the CLI
     command.

   The value is written in single quotes if it has no `'`. Otherwise it goes in double
   quotes with `\` and `"` escaped and newlines as `\n`, which is refused if the value
   holds a `$`: no form reads the same in every parser, and the error says so.
   Overwrite rules are D5's. The dialog text is built from the key and file names, and
   reaches the OS through argv or the environment, as in `confirm.py`. *Verified by:*
   `test_envfiles.py`, with `getpass` and the dialog stubbed: the written line reads
   back, in all four readings, as the value given.
8. **D8. Atomic writes.** mi writes a temp file in the same directory (`O_EXCL`, 0600),
   fsyncs it and renames it over, keeping an existing file's mode. On any failure the
   destination is unchanged and the temp file removed. These writes, into the file the
   operation names, are the only place mi puts a secret on disk (the G4 amendment).
   *Verified by:* `test_envfiles.py`, and `test_privacy.py`, whose audit hook sees
   writes only to the named file's directory.
9. **D9. Git guard.** Before writing, if the destination is inside a git work tree
   (a `.git` found upwards, then `git -C DIR rev-parse --is-inside-work-tree`), it must
   be untracked (`git ls-files --error-unmatch` fails) *and* ignored (`git check-ignore
   -q` succeeds). Otherwise the result is `would_commit`, with the reason. If a `.git`
   is found but git can't run, it's `git_unavailable`. Outside any work tree there's no
   check. *Verified by:* `test_envfiles.py`, against real temporary repos: tracked,
   untracked and not ignored, ignored, no repo.
10. **D10. No value in output.** Every surface outputs names, verdicts, absolute paths
    and counts. *Verified by:* `test_envfiles.py`, `test_cli.py` and `test_mcp.py`.
    Canary values in every fixture must not appear in stdout, stderr, the MCP result or
    the log.

### E. Natural language

1. **E1. `mi ask`.** `mi ask "SENTENCE"` is `mi run` under another name, with the same
   options. The CLI adds `context.cwd`, its working directory, unless given. MCP
   `run_task` callers pass `context.cwd` themselves, and the `run_task` description says
   so. *Verified by:* `test_cli.py`.
2. **E2. The model's `envfile` tool.**
   - Schema: `{op: "keys"|"compare"|"copy"|"move"|"set", path, to?, key?, overwrite?}`.
     `key` has the pattern `[A-Za-z_][A-Za-z0-9_]*`.
   - Its description carries one-line examples, such as "move KEY in .env to ../api →
     op move, key KEY, path .env, to ../api".
   - It's offered only when the task text names an env file: `.env`, "env file",
     `dotenv`, or a configured entry's name. That saves context for other tasks.

   *Verified by:* `test_agent.py`, `test_schema.py`.
3. **E3. Grounding before a write.** Before `copy`, `move` or `set` writes anything,
   deterministic checks catch a wrong guess, and each gives an error the model can
   correct, with nothing written:
   - `key` appears verbatim, word-bounded, in the task text: `ungrounded_key`;
   - `path` and `to` each appear in the task text or context, as written or as their
     last path component: `ungrounded_path`;
   - the source has the key: `no_such_key`;
   - plus D2, D5 and D9.

   *Verified by:* `test_agent.py`. A fake model that names a different key, or a path not
   in the task, gets the error, and the files are unchanged.
4. **E4. Confirming writes (F4).** On a terminal, `mi ask` and `mi run` print the
   resolved write (operation, key, absolute paths) and ask y/N, default N. `--yes` skips
   the question. Through MCP there's no prompt by default. Instead the result's
   `data.mi.envfile_ops` lists every write with absolute paths and its outcome, so the
   caller can check it and undo it. *Verified by:* `test_cli.py`, with input stubbed.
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
     not on `ctx`, which is unbound when setup fails. It's copied in the `finally`.

   *Verified by:* `test_agent.py`. With `LOG_LEVEL=error` and `LOG_TARGET=stdout`, a
   failed task returns `"status": "error"`, logs without raising, and keeps its `stdout`
   key. An unknown secret and an oversized task each still return a contract.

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
allow_urls = ["https://api.supabase.com/", "https://video.bunnycdn.com/"]
keys = { BUNNY_API_KEY = { allow_urls = ["https://video.bunnycdn.com/"], auth = "header:AccessKey" } }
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
  checks the key's slot and URLs. The broker reads the file (once per task), registers
  that value (B3), and injects it.
- **A command with an env file.** Argument rules, then read and register everything,
  then the handover by `via`, then the run (recorded on the broker). Then `compare` on
  raw JSON stdout, then scrub, then cut at the cap. The observation follows.
- **A direct operation** (CLI or MCP). Resolve the paths (D2), read strictly (B1), check
  git (D9), write atomically (D8), verify on `mv` (D6). The output is names and verdicts.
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
  - the cap applied after the scrub;
  - `"sha256"` in `log.SCRUB_KINDS`.
- **Disk:** mi now writes secrets, but only into env files an operation names (G4).
- **No new runtime dependency.** git is called only when a `.git` is found, and only as
  an argv list.

## Failure modes

| Situation | Result |
|---|---|
| File missing, not regular, over 1 MiB, not UTF-8, or refused by B1 | An error with the rule and line; nothing runs, nothing is written |
| A key added to the file mid-task | Seen from the next task (the file is read once per task) |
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
| Two writers on one file at once | Last rename wins; not locked (out of scope) |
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
- **F3. The digest probe.** One real call has to prove Supabase returns a lowercase hex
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
  - E3's key grounding.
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
