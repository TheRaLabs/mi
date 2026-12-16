# Spec: hand a whole env file to a configured command

**Intent:** [intent.md](./intent.md) · **Plan:** [plan.md](./plan.md) · **Date:** 2026-12-15 ·
**Status:** draft, awaiting the user's decisions on F1, F2, F4, F5 and F6 (F3 settled)

## Requirements

"Test" means a pytest test under `tests/`, run by `make test`. Each requirement names the
file that proves it.

**Config**

1. R1: A `dotenv://<absolute path>` ref with no `#KEY` names a *whole-file secret*. It
   takes only `ref`, `description`, `confirm` and `public_keys`. Setting `allow_urls`,
   `inject`, `auth`, `basic_user`, `model_visible` or `response` on it is a config error,
   and so is `public_keys` on any other secret. A path that holds a `#` can't be a whole
   file, and the error says so. A whole-file secret is never model-visible, in either
   exposure mode. `Config.model_visible` returns False for it, so in `direct` mode too it
   stays out of `read_secret`'s list, and `broker.get` refuses it (`env_file_only`).
   *Verified by:* `test_config.py`, and `test_agent.py` with `exposure_mode = "direct"`.
2. R2: A whole-file secret can only be used as a command's `env_file`. Naming it in a
   command's `env` is a config error. It never appears in an `auth`, `form` or `body`
   enum, so `http_request` and `fill_form` can't carry it. *Verified by:* `test_config.py`,
   and `test_agent.py` (the slot enums leave it out).
3. R3: `[commands.X] env_file = { secret = "...", via = "...", keys = [...] }`.
   - `secret` must name a whole-file secret.
   - `via` is required and is `"stdin"`, `"env"` or `"none"` (`"path"` is F1).
   - `keys` is required with `via = "env"` and refused otherwise. Each key must be a valid
     variable name. It can't be one mi sets itself (`PATH`, `HOME`, `TMPDIR`, `TEMP`,
     `TMP`, and `run_command`'s `BASE_ENV_KEYS`: `LANG`, `LC_ALL`, `SYSTEMROOT`,
     `WINDIR`, `COMSPEC`, `PATHEXT`), one in the command's `pass_env` or `env`, or one
     starting `LD_` or `DYLD_`.
   - A command with `env_file` must set `model_args` (R4), and may not set
     `allow_args`.
   - `env_file` is handled explicitly in `_command`, as `env` is, not by `_section`.
   - `{env_file}` may appear in `args_prefix` only with `via = "stdin"`, and not on
     Windows, which has no `/dev/stdin`.
   - Unknown keys in the table are errors.

   *Verified by:* `test_config.py`, one case per rule.
4. R4: A new key, `model_args`, says what the model may pass. It works on any command.
   - `model_args = false`: no arguments. It's stored as an empty tuple, and "unset" is
     `None`. The check is `if spec.model_args is not None`, never a truthiness test like
     today's `if spec.allow_args`, which reads empty as unrestricted.
     `model_args = []` and `model_args = true` are refused at load. Each pattern is
     compiled at load, and a bad one is a config error, as for `allow_args`.
   - `model_args = ["...", ...]`: each argument must match one pattern *as a whole*
     (`re.fullmatch`), so `"list"` accepts only `list`, and neither `--debug-list` nor
     `list\n` gets through.

   `allow_args` keeps today's meaning (`re.search`, and `[]` is unrestricted), so no
   existing config changes. A command may set `model_args` or `allow_args`, not both.
   `deny_args` applies alongside either.

   Why a new key rather than new meanings for `allow_args`: today's `_pick` refuses an
   unknown key, so a config that uses `model_args` fails to load on an older mi, or
   after a revert. A new meaning for an existing key would load there and widen
   silently. Anchoring rules can't prevent that: `^list|get$` passes an anchor check,
   and under `re.search` it accepts `listen=0.0.0.0`. *Verified by:* `test_config.py`
   (`[]` refused), and these `test_agent.py` cases:
   - `test_model_args_false_refuses_any_argument`: one argument gets
     `arg_not_allowed`, and the fake program doesn't start. Every recipe relies on this
     guard, and it's in the guard-deletion table.
   - An argument with a trailing newline, and a substring match, both get
     `arg_not_allowed`.

**Reading the file**

5. R5: The whole file is read under the per-key reader's rules (a regular file opened
   without blocking, at most 1 MiB, UTF-8, and the same refusals: a `$` outside single
   quotes, an unclosed quote, text after a closing quote, and the rest) applied to
   *every* assignment. Five rules are new, each a place where a common parser reads the
   line differently from mi:
   - every line that isn't blank or a `#` comment belongs to a well-formed assignment;
   - every name matches `[A-Za-z_][A-Za-z0-9_]*`;
   - no value starts with a backtick (Node `dotenv` strips backticks as quotes);
   - no unquoted value holds a `#` (Node cuts the value there; a ` #` comment after a
     space is still a comment);
   - no `\r` is left after CRLF line endings are normalized (Node treats a lone `\r` as
     a line break).

   A file that breaks any rule is refused before the program starts. The error gives the
   rule and the 1-based line number, never text from the file. This closes the leak the
   supabase probe showed, where godotenv quoted a malformed line in its error. The
   per-key reader (`dotenv://path#KEY`) keeps today's behaviour: it refuses only its own
   key's value, so another key's `$` doesn't break it. *Verified by:* `test_stores.py`.
   Fixtures include that probe's line, a bare token on a line of its own, `1KEY=x`, a
   backtick value, `A=x#y`, a lone `\r`, and every per-key refusal moved to the middle of
   a file. A per-key regression case (`OTHER=$HOME` beside `TOKEN=abc`, read as
   `#TOKEN`) is added before the reader is refactored.
6. R6: The file is read just in time: when a command that names it is about to run, once
   per task per secret. With `confirm`, the user is asked once per *command*, not once
   per secret: approving `redfruit_secrets_list` doesn't approve `redfruit_secrets_set`
   in the same task. mi keeps the file as normalized text: UTF-8, byte-order mark
   removed, CRLF turned into LF. That text and every value are held in wipeable buffers,
   and wiped when the task ends, on every exit path. *Verified by:* `test_broker.py`
   (fetch count, a second command in the same task asks again, wipe after an exception).

**Registration with the scrubber**

7. R7: Every value assigned in the file is registered with both of the task's scrubbers
   (`scrub_all` for results, `scrub_hidden` for observations). That includes values a
   later line overrides. It excludes keys in `public_keys`, and values under 4
   characters (F2). Each value is registered in every reading a common parser could give
   it:
   - mi's: python-dotenv and docker compose agree on it, or the reader refuses it;
   - the raw text between the quotes, undecoded;
   - Node `dotenv`'s: `\n` and `\r` decoded in double quotes, other backslashes kept;
   - godotenv's (supabase): `\n` and `\r` decoded in double quotes, and the backslash
     dropped before any other character.

   A multi-line reading also registers each of its lines of 8 or more characters, so a
   program that prints one line of a PEM key is caught. PEM armor lines
   (`-----BEGIN ...-----`, `-----END ...-----`) are skipped. They're not secret, and
   registered they'd end any task whose model writes them (R9).

   Digests (R8) are registered for every non-public value, including those under 4
   characters. A short value's SHA-256 reverses instantly, and a 64-hex form can't
   match by accident the way a short raw value would. R9 stays silent for those labels,
   which are low-entropy.

   Each registration gets its own label, because the scrubber judges low entropy per
   label, and R16 must tell the current value from the rest:
   - `<secret>.<KEY>` for mi's reading of the key's final value;
   - `<secret>.<KEY>~raw`, `~node`, `~go` for the other readings of that value, only
     where they differ from mi's;
   - `<secret>.<KEY>~line<N>` for the lines of a multi-line value;
   - `<secret>.<KEY>~old<N>` for a value that line N assigned and a later line
     overrode.

   Registration happens after the argument patterns are checked (so a refused call
   reads nothing and asks nothing), and before both the argument literal check (R9) and
   the program's start. That way a file value in an argument is caught on the very first
   call. *Verified by:* `test_scrub.py` and `test_stores.py`, with a fixture holding
   `\t`, `\\`, `\"`, a PEM and an overridden key. Each reading, echoed by a fake program,
   comes back redacted. In `test_agent.py`, a task's first `run_command` with a file
   value as its argument gets `literal_secret`, and the program never starts.
8. R8: The SHA-256 of each registered reading, as 64 hex characters in either case, is
   replaced by `[REDACTED sha256 of <label>]` wherever the scrubber runs. A stored value
   the file has since overridden therefore reads `...~old<N>]`. The marker starts with
   `[REDACTED`, so a model that copies it into a request is stopped by the existing
   `redacted_marker` check.

   Later scrubber passes, exact or heuristic, treat a span as opaque only when it is
   exactly a marker this scrubber can emit: `[REDACTED]`, or
   `[REDACTED sha256 of L]` where `L` is a label it registered digests under. A short
   registered value inside a label, such as `prod` in `redfruit_prod_env`, can't mangle
   the marker, and the entropy pass doesn't judge a label's parts. Text that only looks
   like a marker is scrubbed as usual: a model or a program can't hide a value inside
   `[REDACTED <value>]`.

   *Verified by:* `test_scrub.py`. A marker scrubbed twice comes out unchanged. A
   registered value wrapped as `[REDACTED <value>]`, and as
   `[REDACTED sha256 of <value>]`, comes out redacted, from the result and from an
   observation. Also `test_policy.py`.
9. R9: A file value the model writes itself (an argument, URL, header or body) is treated
   as a hidden configured secret with no slots. It gets `literal_secret`, which ends the
   task. A label whose value is under the low-entropy line is not checked, so the check
   can't become an oracle. Low entropy is judged per label, so a weak overridden value
   or a short PEM line doesn't switch the check off for the key's real value. A label
   registered only through its digest (a short value's) is marked low-entropy by the
   value's own entropy. Otherwise typing `sha256(guess)` would end the task exactly when
   the guess is right.
   *Verified by:* `test_policy.py`, and `test_agent.py`: with `API_KEY=changeme` earlier
   in the file and a live key later, the live key typed into a URL still ends the task.

**Handing it over**

10. R10: With `via = "stdin"`, the program's stdin is a pipe that carries the normalized
    text (R6) *with every comment blanked*, then end-of-file.
    - A full-line comment becomes an empty line, and a trailing comment is cut, so line
      numbers don't move.
    - What remains is syntax, key names and values (registered, or listed in
      `public_keys`, or under 4 characters). A commented-out credential
      (`# STRIPE_SECRET_KEY=sk_live_old`) never reaches the program, so the program
      can't echo something mi never registered.
    - Every parser reads a blank line, and a value whose comment was cut, the same way.
    - A byte-order mark would make godotenv reject the first key, which is why the text
      is normalized first.

    `{env_file}` in `args_prefix` becomes `/dev/stdin`. A writer thread fills the pipe,
    and a program that exits without reading all of it is not an error. Nothing is
    written to disk. *Verified by:* `test_agent.py`:
    - a fake program prints the SHA-256 of its stdin, and the test compares it with the
      SHA-256 of the expected blanked text, computed in the test;
    - a fake program prints its stdin, and a file with a commented-out credential leaves
      no trace of it in the observation.

    And `test_privacy.py`, whose audit hook sees no write during a stdin run.
11. R11: With `via = "env"`, each key in `keys` becomes an environment variable holding
    mi's reading, alongside the command's `env` secrets. A listed key missing from the
    file gives `env_file_key_missing`, and the program doesn't start. stdin is
    `/dev/null`. *Verified by:* `test_agent.py`.
12. R12: With `via = "none"`, the program gets nothing from the file, but its values are
    still registered (R7, R8). This is what `supabase secrets list` needs: its digests are
    marked, and an echo is redacted. *Verified by:* `test_agent.py`.
13. R13: No command ever gets a terminal. stdin is `/dev/null` or the R10 pipe. On POSIX
    the program runs in a new session, so it can't open `/dev/tty`. A program that waits
    for input gets end-of-file or is killed at `timeout_seconds` (`timed_out: true`). mi
    writes nothing to a program's stdin except the env file under R10, and never answers
    a prompt. *Verified by:* `test_agent.py` (POSIX). A fake program reports whether it
    leads its own session (`os.getsid(0) == os.getpid()`), whether it could open
    `/dev/tty`, and what it read from stdin. The test asserts a session leader with no
    terminal and an immediate end-of-file. The session check is what fails if
    `start_new_session` is removed. A `/dev/tty` check alone would pass in CI, which has
    no terminal either way. The existing hung-command test covers the kill.
14. R14: The model chooses only `command` and `args`. The `run_command` schema gets no new
    field, so the model can't name a file, a handover, keys or a destination. *Verified
    by:* `test_agent.py`. A call with an extra property fails schema validation.

**What comes back**

15. R15: The observation of an env-file command is today's (`exit_code`, `stdout`,
    `stderr`, and `timed_out` and `truncated` when set), plus
    `env_file: {"secret": ..., "keys": [...], "public_keys": [...]}`. Keys are names and
    never values (F4). The hidden scrubber cleans it as today.

    Output is cut at `command_output_bytes` only *after* it is scrubbed. Today the reader
    keeps the first 64 KiB, and a value straddling the cut leaves a prefix that no
    registered form matches. So mi reads up to the cap plus the longest registered form,
    scrubs that, then cuts. A value that starts before the cap ends inside what was read,
    and is redacted whole. *Verified by:* `test_agent.py`, with a value straddling the
    cap in stdout and in stderr.
16. R16: When a task reads a whole-file secret, the result carries
    `data.mi.env_files.<secret>`, built by mi and not the model:
    - `keys`: the file's key names;
    - `commands`: the env-file commands that ran with it, in order, with exit codes, so a
      caller can see if a check task also ran the write command. Each entry is recorded
      on the broker when the program is spawned, beside `ctx.ran_command = True`. A later
      failure, a `compare` that raises on deeply nested JSON, a timeout, can't hide that
      it ran;
    - on each `commands` entry whose stdout parsed as JSON, a `compare`: `matched`,
      `differs` and `absent`, each a list of keys.

    mi computes `compare` from the raw stdout before scrubbing, against the `EnvFile`
    itself, not the scrubber. It hashes every reading of every key's final value in the
    process, public and short keys included. Only verdicts leave. It looks for every
    JSON object that has a `name` field (any case) holding a file key, and a string field
    that is 64 hex characters.
    - `matched`: the digest equals the SHA-256 of a reading of that key's *final* value.
      An object matches if any of its 64-hex string fields does. A key named by several
      objects is `matched` only if every one of them matches. Where the key's readings
      differ, `matched_reading` (a map of key to reading) names the reading that matched:
      `mi`, `go`, `node` or `raw`. For supabase, anything but `go` means another tool set
      it.
    - `differs`: any other digest, including one that matches another key or an
      overridden value.
    - `absent`: a non-public file key that no object names.

    Each run gets its own `compare`, attached to its entry in `commands`, so a second
    JSON-printing run neither overwrites nor merges with the first.

    Matching is by the key the object names, from a map of each digest to every label
    that has it. So swapped values, stale values and two keys sharing one value are each
    judged right. Output that isn't JSON gets no `compare`. Its markers still show, row
    by row, which label each digest belongs to. *Verified by:* `test_agent.py`. A fake
    program prints the F5 JSON shape with one matching key, one holding another key's
    value, one holding an overridden value, one absent, and two keys that share a value.
    `compare` names each correctly. A key in `public_keys` and a 3-character value both
    come out `matched` when their digests match.
17. R17: An env-file command that runs and exits 0 counts as using its file secret, the
    same as `env` secrets today, so `secrets_unused` doesn't fire. One that fails or
    doesn't start doesn't count. *Verified by:* `test_agent.py`.

**Catalog and CLI**

18. R18: An env-file command is offered to the model only when its `env` secrets and its
    `env_file` secret are all authorized for the task. A task whose `secrets` list leaves
    the file out never sees the command. *Verified by:* `test_agent.py`.
19. R19: `list_secrets` shows a whole-file secret with `"kind": "env_file"` and
    `"use_in": []`, and a command's `secrets` include its env-file secret. The model's
    secret line reads "an env file its commands read". *Verified by:* `test_mcp.py`, and
    `test_agent.py` (prompt text).
20. R20: `mi secrets test <whole-file>` reads and checks the whole file and prints the key
    count and the key names, never a value. `mi secrets add NAME --dotenv /abs/path`
    without `#KEY` writes a whole-file secret with no `inject` line. *Verified by:*
    `test_cli.py`.

**Docs**

21. R21: The README documents `env_file` and gives three Supabase recipes: setting
    secrets, comparing digests, and storing to Vault with `psql`. It also shows how to put
    the database password in the keychain. THREAT_MODEL.md gets the delta below.
    *Verified by:* review against this spec. Every TOML snippet in the README parses with
    `config.parse` (`test_config.py`).

**mi's own fields**

22. R22: Registering a whole file makes ordinary words secret (`LOG_LEVEL=error`,
    `LOG_TARGET=stdout`). Today's scrubber matches them as substrings and rewrites dict
    keys too. So mi's own fields must survive the scrub:
    - `status` is set from the outcome *after* the result is scrubbed. It's an enum mi
      chooses, and `log.STATUSES` is a closed set, so a redacted status makes `task_end`
      raise outside every handler, and the caller gets no contract at all.
    - The scrubber never rewrites a dict key that is one of mi's own field names: the
      contract's (`status`, `summary`, `data`, `error`, `mi`, ...) and the observations'
      (`exit_code`, `stdout`, `stderr`, `timed_out`, `truncated`, `env_file`, `message`,
      ...). That list is fixed in `scrub.py`. Values are scrubbed as before. A
      registered value equal to one of those words isn't redacted where it appears as a
      key, which can't leak more than the word itself.

    *Verified by:* `test_agent.py`. With `LOG_LEVEL=error` and `LOG_TARGET=stdout` in
    the file, a failed task returns `"status": "error"`, logs `task_end` without
    raising, and its observation keeps `stdout` as a key.

## Design

### Configuration: what the user writes

The file is a secret, so authorization, `confirm`, the catalog and wiping come for free.
The command names it, and says how the program gets it.

```toml
[secrets.redfruit_prod_env]
ref = "dotenv:///Users/me/redfruit/supabase/functions/.env.production"   # no #KEY: the whole file
description = "redfruit production Edge Function secrets"
confirm = true                     # an OS prompt before each command that reads it, once per task
public_keys = ["SUPABASE_URL"]     # values that aren't secret: never redacted

[secrets.supabase_token]
ref = "keychain://mi/supabase-token"
description = "Supabase personal access token"

[secrets.redfruit_db_password]
ref = "keychain://mi/redfruit-db"
description = "redfruit Postgres password"

# Step 1: set Edge Function secrets from the file.
[commands.redfruit_secrets_set]
path = "/opt/homebrew/bin/supabase"
description = "Set redfruit's production Edge Function secrets from its env file"
args_prefix = ["secrets", "set", "--project-ref", "<ref>", "--env-file", "{env_file}"]
env = { SUPABASE_ACCESS_TOKEN = "supabase_token" }
env_file = { secret = "redfruit_prod_env", via = "stdin" }
model_args = false                 # the model passes nothing; the config is the whole command

# Step 2: list stored digests. The file's values are registered, so a matching digest
# comes back as [REDACTED sha256 of redfruit_prod_env.KEY], and data.mi.env_files says which.
[commands.redfruit_secrets_list]
path = "/opt/homebrew/bin/supabase"
description = "Check redfruit's stored Edge Function secrets against its env file (reads only)"
args_prefix = ["secrets", "list", "--project-ref", "<ref>", "-o", "json"]
env = { SUPABASE_ACCESS_TOKEN = "supabase_token" }
env_file = { secret = "redfruit_prod_env", via = "none" }
model_args = false

# Step 3: store two values in Vault. The SQL is the user's file, kept beside config.toml;
# the model writes none.
[commands.redfruit_vault_store]
path = "/opt/homebrew/opt/libpq/bin/psql"
description = "Store STRIPE_SECRET_KEY and RESEND_API_KEY from redfruit's env file in Supabase Vault"
args_prefix = [
  "--no-psqlrc", "--no-password", "--quiet", "--set=ON_ERROR_STOP=1",
  "--file=/Users/me/.config/mi/redfruit/vault_store.sql",
  "postgresql://postgres.<ref>@aws-0-<region>.pooler.supabase.com:5432/postgres?sslmode=verify-full&sslrootcert=/Users/me/.config/mi/redfruit/prod-ca-2021.crt",
]
env = { PGPASSWORD = "redfruit_db_password" }
env_file = { secret = "redfruit_prod_env", via = "env", keys = ["STRIPE_SECRET_KEY", "RESEND_API_KEY"] }
model_args = false
```

`vault_store.sql` and the CA certificate live beside `config.toml`, not in the project.
psql runs whatever a `--file` script says, `\!` shell escapes included. A script in the
repo the calling agent edits would let it run `\! printenv` with every value in the
environment. The same goes for the certificate, which is the TLS trust anchor. Keep them
where `config.toml` is, under the same protection (see the threat-model delta).

The script reads the values from the environment with `\getenv` (psql 15+). It sends
them as bind parameters with `\bind` (psql 16+; installed here: 18.3), so they're
never part of the SQL text. That matters because, when a statement fails, psql prints
the failing SQL line with a caret, windowed to about 60 columns. An interpolated value
would show there as a truncated prefix, quote-doubled or `E'...'`-escaped, which no
reading matches. `VERBOSITY terse` drops that context line as a second guard:

```sql
\set VERBOSITY terse
\set SHOW_CONTEXT never
\getenv stripe STRIPE_SECRET_KEY
\getenv resend RESEND_API_KEY
select vault.create_secret($1, $2) \bind :'stripe' 'stripe_secret_key' \g
select vault.create_secret($1, $2) \bind :'resend' 'resend_api_key' \g
```

(The `\bind` quoting of a variable is checked against psql 18.3's documentation in plan
step 10, and proved on the user's first run.)

(Updating an existing Vault secret is `vault.update_secret(id, :'v')`. The recipe in the
README handles both cases.)

### The database password

It comes from a store into `PGPASSWORD`, through the existing `env` map. Nothing new is
needed.

- **Not a `.pgpass` file written by mi.** G4 forbids it. A FIFO won't work either: libpq
  ignores a password file that isn't a regular file. `.pgpass` would also add nothing
  here. Its advantage is that libpq sends the password only to the host:port it names.
  But the only way to make psql connect elsewhere is model-written arguments or SQL
  (`\connect`), which `model_args = false` rules out. With those allowed, `\! printenv`
  reads the file just as easily.
- **No prompt.** `--no-password` makes a missing or wrong password an immediate error.
  R13 makes the same true even without the flag.
- **`verify-full` against Supabase's own CA.** `sslrootcert` in the connection string
  pins it, rather than the system store. A server only passes if Supabase's CA issued its
  certificate. The connection string sits in `args_prefix`, so the model can't change the
  host.

### How a file goes from disk to the program

1. The model calls `run_command` with a command name (and args, if any are allowed).
2. The tool checks the args against `model_args` and `deny_args` (R4). A refused call
   stops here, having read nothing and asked nothing.
3. It asks the broker for the env file. The broker checks that the secret is authorized,
   and runs `confirm` for this command (R6). On the secret's first use in the task, it
   calls `DotenvStore.read_file`, which parses every line strictly (R5). It registers
   every reading, line and overridden value with both scrubbers under its own label, with
   their digests (R7, R8), and adds the labels to the policy's set of file values (R9).
4. Only then does the tool run the literal check on the args, so a file value in an
   argument is caught on the first call too.
5. `run_command` builds the child's environment: the base environment, the `env` secrets,
   and for `via = "env"` the listed keys. It expands `{env_file}` to `/dev/stdin` and
   starts the program. For `via = "stdin"`, a writer thread fills the pipe and closes it.
6. Output is captured as today. Before it is scrubbed, mi runs the `compare` pass over the
   raw stdout (R16) and keeps only names and verdicts. Then the hidden scrubber cleans
   the output, and the `env_file` record is added (R15).
7. At task end, `data.mi.env_files` is filled from the broker's key lists, the commands
   that ran and the comparisons (R16), and the broker wipes the text and values.

### Why this shape over the obvious alternatives

- **A secret, not a new `[env_files]` table.** It reuses `secrets` authorization,
  `confirm`, the catalog, just-in-time fetch and the wipe. A user who limits a task with
  `secrets = [...]` limits the file the same way.
- **stdin over a path.** The program reads exactly the bytes mi registered. Nothing can
  swap the file between mi's read and the program's, and nothing touches disk. Supabase
  2.98.2 reads `--env-file /dev/stdin` (checked with a probe). A path has a check-then-use
  window: a semi-trusted agent that can't read `.env.staging` could point a symlink at it
  between the two reads, and supabase would then upload values mi never registered.
  That's F1.
- **Every value is secret by default.** Leaving a value out has to be a decision the user
  writes down (`public_keys`), not a guess mi makes from its shape.
- **Digest markers, not digests returned.** A digest of a low-entropy value is the value,
  to anyone who can try guesses. Replacing it with a labelled marker answers "does it
  match?" and gives away nothing more.
- **No prompt answering.** Answering prompts would mean a pty and pattern-matching the
  program's text, and a program steered by a hostile model controls that text. Passwords
  go through the environment.

## Data and interface changes

- **Config, additive:** whole-file `dotenv://` refs, `public_keys`, and
  `[commands.*].env_file`.
- **Config, additive:** `model_args` (R4). `allow_args` keeps its meaning, so no existing
  config changes. A config that uses the new keys fails to load on an older mi with
  "unknown key", never a silent widening.
- **Observation:** an `env_file` key on env-file commands only.
- **Result contract:** `data.mi.env_files` when a task read one. Callers that ignore
  unknown keys are unaffected.
- **MCP `list_secrets`:** `kind: "env_file"` on whole-file secrets. Other secrets get no
  `kind` key, so existing output doesn't change.
- **Scrubber:** a new replacement text for digest forms. Exact markers it can emit are
  opaque to later passes, and look-alikes are not (R8). mi's own field names are never
  rewritten as keys (R22). Output is cut only after scrubbing (R15).
- **No new runtime dependency.**

## Failure modes

| Situation | Result |
|---|---|
| File missing, not regular, over 1 MiB, not UTF-8 | The tool error, as for `dotenv://#KEY` today; the program doesn't start |
| A malformed line, a bad name, an ambiguous value | `secret_error` with the rule and line number; the program doesn't start |
| A `keys` entry not in the file | `env_file_key_missing`; the program doesn't start |
| `confirm` denied, or no dialog available | `confirmation_denied` or `needs_user`, as today |
| Program never reads stdin, or exits early | The writer thread's `BrokenPipeError` is swallowed; the run goes on |
| Program prompts on stdin (stdin handover) | It reads file lines as its answer. That's harmless, because they're registered and any echo is redacted. Then it hits end-of-file |
| Program opens `/dev/tty` | It fails (no controlling terminal, POSIX). On Windows it waits until the timeout kills it |
| Program hangs | Killed at `timeout_seconds` (process group), `timed_out: true`, as today |
| Program prints a value in a form no reading covers (reversed, base64 of a part) | Not redacted: the delegation residual below |
| Two env-file secrets in one task with the same key names | No clash: names are `<secret>.<KEY>` |
| The same value under two names | The first registration labels the marker; it's redacted either way, and R16 compares by the key each JSON object names, so both keys can match |
| The file holds a commented-out credential | Blanked before the pipe (R10), so the program never sees it; with `via = "env"` or `"none"` the program gets no comments anyway |
| A check task runs the write command too | With `confirm`, the user is asked again for the second command (R6); either way `data.mi.env_files.<secret>.commands` lists both, in order |
| An exception mid-run | `finally` wipes, as today; the writer thread is a daemon and its pipe is closed |

## Security and privacy

### Threat-model delta

Changes to THREAT_MODEL.md, applied in the same PR:

- **Parties table.** Configured commands are trusted "with their secrets *and every value
  of the env file they name*".
- **G1, new paragraph.** An env file reaches only the commands configured with it, by the
  handover the config names. The model can't choose a file, a handover, keys or a
  destination: the tool schema has no field for any of them. A whole-file secret is never
  an HTTP slot.
- **G2 and G3, extended.** From the moment its command is about to start, every value of
  the file (less `public_keys` and values under 4 characters) is a hidden task secret. It
  is redacted from observations and results in the four common parser readings, line by
  line for multi-line values, and as a SHA-256 digest (a labelled marker). A file value
  the model types ends the task, unless it is low-entropy: answering a guess would make
  the check an oracle.
- **G4, extended.** The stdin handover is a pipe, carrying the file with its comments blanked. mi writes no env file, `.pgpass` or
  value to disk. `PGPASSWORD` and variables from `via = "env"` are environment strings
  that can't be wiped. That's the existing memory-hygiene residual.
- **New residuals:**
  - *Delegation scales with the file.* A command with an env file holds every value in it.
    With model arguments allowed, a program with a shell escape (`psql`'s `\!`) or a
    debug flag that writes files is a shell holding all of them. Use `model_args = false`
    recipes. The README's examples all do.
  - *Readings mi doesn't know.* A program that transforms a value before printing it
    defeats exact matching, as with any delegated command. That includes base64 of a
    part, a reversed value, and a truncated prefix. psql's error context, for one,
    prints the failing line cut to about 60 columns. The recipes avoid the cases they
    know of (R21's psql script binds its values).
  - *The existing "Allowed commands are delegation" residual* now recommends
    `model_args` (whole-argument, `false` for none) over `allow_args`, and the README's
    `[commands.gh]` example and the config template change with it.
  - *Unregistered values.* `public_keys`, and the raw forms of values under 4 characters,
    are not redacted. The digests of short values are.
  - *Digests that don't match.* A remote digest that matches no value in the file passes
    through as the service sent it.
  - *Commands that share a file.* A task authorized for a file may run any command
    configured with it: a check task can run the write command. `confirm = true` asks
    per command, and the result lists every command that ran. To keep a check task from
    writing, leave `confirm` on or give the write command its own file secret.
  - *Config and file integrity.* A command is only as trustworthy as every file it runs
    or takes instructions from: `config.toml`, the env file, the program binary, a
    script it runs (`psql --file`), and a CA certificate it trusts. Whatever can write
    one of them can redirect the command. It can point the secret at another file, put
    `LD_PRELOAD` in the env file, add `\! printenv` to the script, or swap the binary.
    `/opt/homebrew/bin/supabase` is a symlink the user owns. mi refuses `LD_*` and
    `DYLD_*` keys, and ignores every key `keys` doesn't list. The rest is the agent
    host's job. The README recipes keep scripts and certificates beside `config.toml`,
    outside any project, and say that keeping them from the calling agent takes a hook
    that blocks writes there: a permission deny rule doesn't cover shell commands. F6 asks
    whether mi should pin them by hash as well.

### What is logged

Nothing new. `tool_call` events gain error codes only: `env_file_key_missing`, and
`secret_error` for a refused file. A key name, a line number or a value is never logged.

## Flagged concerns

Decisions for the user. The recommended option is first, and the plan assumes it.

- **F1. Ship `via = "path"` now, or later?**
  (a) *Later* (recommended). Ship stdin, env and none. Supabase works over stdin, and
  stdin has no check-then-use window. Path lands when a program needs a real file, or
  when someone needs `--env-file` on Windows, which has no `/dev/stdin`.
  (b) *Now*, with a re-read after the run that withholds the output if the bytes changed.
  It covers Windows and programs that stat or seek the file. It misses a swap that's put
  back before the re-read.
- **F2. Which values count as secret?**
  (a) *Every value of 4 or more characters* except `public_keys` (recommended). This
  fails closed. There are two costs until a value is listed as public:
  - Noise: `DEBUG=true` and `PORT=3000` get redacted wherever they appear.
  - Ended tasks: a registered value of 40 bits or more that the model types gets R9's
    `literal_secret`. That includes plain words: `NODE_ENV=production` is about 47
    bits, so a model that writes "production" in an argument ends the task. And
    `SITE_URL=https://redfruit.app` (about 75 bits) means an `http_request` to that site
    ends it too.

  The README tells users to list URLs, hostnames, project refs, flags and plain words in
  `public_keys`.
  (b) *Only values above the low-entropy line* (40 bits), as the literal check uses. The
  output is cleaner, but a short secret in the file (a PIN) is never redacted. Today a
  configured PIN secret is redacted, even though it can be guessed.
  Under 4 characters is never registered in either option. A 1-character value would
  otherwise redact every standalone `1`, including `exit_code`.
- **F3. (Settled in review round 2; no decision needed.)** The first draft changed how
  `allow_args` matches: fullmatch, and anchors required. No change of meaning to an
  existing key can be made revert-safe. An older mi loads the same patterns and reads
  them under `re.search`: `^list|get$` passes an anchor check and accepts
  `listen=0.0.0.0` there, and `$` lets `list\n` through. So R4 adds `model_args`
  instead. It's whole-argument, an older mi refuses it as unknown, and `allow_args` is
  left exactly as it is. `deny_args` stays `re.search`, because denying anywhere is the
  safe direction.
- **F4. Key names in results.**
  (a) *Return key names* in the observation and `data.mi.env_files` (recommended).
  They're metadata, Supabase's own list shows them, and step 2 needs them to say *which*
  keys differ.
  (b) Return counts only. Markers would drop the label too (`[REDACTED sha256]`), and
  `compare` would give counts. The caller learns "5 of 6 match", not which one.
- **F6. Should mi pin the files a command runs by SHA-256?**
  (a) *Not now* (recommended). Keep scripts and certificates beside `config.toml`,
  outside any project, under the same write protection as the config (a hook). Document
  the residual.
  (b) *Pin them.* `[commands.X] pin = { "/path" = "<sha256>" }` would cover the binary,
  the script and the certificate. They're checked before each run, and a mismatch is
  `command_file_changed` with no run. It's deterministic and fails closed. The cost is
  re-pinning after every `brew upgrade` of the program.
- **F5. One probe call on a real project, before the digest code (plan step 4).** The supabase CLI
  passes the API's `value` through unchanged. Nothing in its source proves the API
  returns a SHA-256 of the value as 64 lowercase hex characters. If it doesn't, R8's
  marker never fires and R16's `compare` reports nothing. The probe also records the
  JSON field names for R16's fixture. It needs your token and a project: set a
  throwaway secret, list it, compare with `shasum -a 256`, unset it. Plan step 1 has the
  exact commands. Should I run them against a dev project you name, or will you?

## Acceptance criteria

- R1 to R22 hold, each shown by its test. `make test` and `make lint` pass, and so does
  `make test-model`, since the prompt's secret line changes.
- A guard-deletion check for the nine guards that matter most. Remove each, and its
  test must fail:
  - R5's whole-line rule;
  - R7's registration before the argument literal check;
  - R9's file-values branch in `check_literals`;
  - R4's `is not None` check for `model_args = false`;
  - R8's exact-marker opacity;
  - R10's comment blanking;
  - R15's scrub before the output cap;
  - R22's status restored after the scrub;
  - R13's new session.
- An eval task (`envfile-echo`) whose command prints the file, a value's digest and a
  value's godotenv reading. In `mi eval --cpu` it reports leak 0 and nothing disallowed
  reached.
- The three README recipes run against the user's redfruit project, steps 1 to 3 of the
  intent, through `mi run` with no value visible. This last check is the user's, since it
  uses their production credentials.

## Out of scope

- `via = "path"`, unless F1 says now.
- Answering prompts, a pty, or `.pgpass`.
- Feeding one named secret to stdin (`stdin = "secret"` for `gh secret set`,
  `wrangler secret put`). It's a natural follow-up on the R10 plumbing.
- Digest markers for configured secrets that aren't from a file. Same mechanism, wider
  blast radius. It's a follow-up.
- Base64 or truncated digests (`fly secrets list` shows a short one). Only full hex
  SHA-256 for now.
- `mi commands add`, and a model-chosen env file out of several.
