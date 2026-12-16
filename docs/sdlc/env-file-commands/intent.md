# Intent: env files in mi

**Date:** 2026-12-15 · **Status:** draft. Revised the same day with the user's new
requirements, relayed by the coordinating session.

## Problem

A Claude session deploying the redfruit backend to Supabase had three steps that need
secrets it must not see:

1. set the Edge Function secrets with
   `supabase secrets set --env-file supabase/functions/.env.production`;
2. check that the values Supabase stores match the file, by SHA-256;
3. store two of those values in Supabase Vault with `psql`, over a `verify-full` TLS
   connection to the pooler, with the database password typed at a hidden prompt.

The agent is barred from reading `.env` files by a Claude Code hook
(`~/.claude/hooks/guard-dotenv.py`), on purpose. The user chose to keep that guard strict
rather than let it pass `--env-file` to chosen programs, because some programs print the
values they resolved (`docker compose config`) and the hook can't tell which.

mi is where that gap should close, and today it can't:

- `http_request` and `fill_form` put one named secret in a slot.
- `[commands.*]` runs a program with named secrets in its environment.
- `dotenv://path#KEY` reads one key per configured secret, so a file with twenty keys
  needs twenty `mi secrets add` calls, and a key added later needs another.

Nothing hands a whole env file to a program. Nothing redacts every value in that file
from the program's output. Nothing turns the SHA-256 digests a service reports back into
"does it match the file?". And nothing does the everyday chores on env files without
showing their values: list a file's keys, compare two files, copy or move a key between
files, set a key from a hidden prompt. The user ran all of it by hand.

Two facts checked while writing this (2026-12-15, supabase CLI 2.98.2):

- `supabase secrets set --env-file /dev/stdin` reads the file from standard input.
- On a malformed line, supabase's parser (godotenv) prints the line in its error. A
  program can print file content without ever being asked to.

## The user's decisions

These were relayed on 2026-12-15 by the session coordinating this work, and are recorded
here as the user's:

1. **"There is no adversarial party"** for these features. mi shouldn't carry
   restrictions whose only purpose is defending against a hostile local model or a
   prompt-injected caller. The guarantees that cost nothing stay:
   - values never appear in results, logs or the model's prompt;
   - accident guards, such as refusing to write a secret into a file git would commit.

   AGENTS.md says "assume the model is hostile", and this departs from it, so the spec
   records where.
2. **One config entry per env file** (`[envfiles.NAME]`), not one per key. Every key is
   usable by name (`redfruit.BUNNY_API_KEY`) and read fresh each task, so keys added
   later need no config change.
3. **Env-file operations** as MCP tools and CLI commands, never showing a value: `keys`,
   `compare`, `cp`, `mv`, and `set` from a hidden prompt.
4. **Natural language comes first.** The main use case is the sentence `mi ask "move
   secret named KEY in .env to another folder"`, through the CLI and through MCP
   `run_task`. mi's local model maps it to the right operation. `mi ask` is an alias of
   `mi run`.

## Proposed outcome

Checkable after this ships:

- The user writes one `[envfiles.redfruit]` block. A task can use
  `redfruit.BUNNY_API_KEY` in an HTTP call to its allowed URLs, and a key added to the
  file tomorrow works without touching the config.
- The three Supabase steps each run as one task through mi, with no value in argv, the
  model's prompt, a log or the result. Every value in the file is redacted from the
  program's output, including when a program quotes a line of the file in an error.
- For JSON output, mi itself compares each listed key's SHA-256 digest with the file,
  and reports matched, differs and absent. Step 2's answer doesn't rest on a small
  model's summary.
- The database password reaches `psql` from a store through `PGPASSWORD`. A program that
  waits for input gets end-of-file or is killed at its timeout. mi never answers a
  prompt.
- `mi envfile keys|compare|cp|mv|set`, the matching MCP tools, and `mi ask` in plain
  English all do the same operations. None prints a value.
- `mi ask "move secret named STRIPE_KEY in .env to ../api"` moves the key: `../api/.env`
  has it with the same value, `.env` no longer has it, and nothing in the output shows
  the value. The same holds through MCP `run_task`, and as an eval task on the real
  model.
- A mistaken guess by the model (a wrong key, a wrong file, a file git would commit) is
  refused before anything is written.

## Affected users and systems

- Users who keep secrets in `.env*` files and want an agent to work with them without
  reading them: Supabase deploys first, then anything with an `--env-file` flag or a
  `KEY=value` reader on stdin.
- mi code:
  - `config.py`: `[envfiles]`, and `env_file` on commands;
  - `secrets/stores.py` and `secrets/broker.py`: strict whole-file reading, and keys as
    secrets;
  - a new `envfiles.py`: the operations;
  - `tools/`: `run_command`'s handover, and a new `envfile` tool;
  - `scrub.py`, `agent.py`, `mcp/protocol.py`, `service.py`, `cli.py`;
  - the evals, README and THREAT_MODEL.
- The user's Claude Code `.env` hook is unchanged. It covers `Read`, `Edit`, `Write`,
  `MultiEdit`, `NotebookEdit`, `Grep` and `Bash`, not MCP tools, so the agent reaches
  these features through mi's MCP server. A Bash `mi ask "... .env ..."` from the agent
  would probably still be blocked, since the sentence names `.env`.

## Constraints

- Stdlib only at runtime. No secret in argv.
- mi writes a secret to disk only where the user asked: the env file an operation names.
  It writes atomically, never into a file git would commit, and nowhere else. This
  amends G4.
- Agents can't configure mi. The user writes `[envfiles]` and `[commands]`.
- The full chain and the user's approval before it lands, because it touches secrets.

## Open questions

Each becomes a flagged concern in `spec.md`:

- `via = "path"` for commands: now, or later?
- Which values count as secret: every value of 4 or more characters, or only those
  above the low-entropy line?
- Who runs the one real call that proves Supabase's digest format?
- Should writes ask first? A y/N on a terminal, an OS dialog, or never?
- Which files may the operations touch: any env-file-shaped name, or only configured
  ones?

## Not doing

- Answering interactive prompts (a pty or expect-style automation).
- A `.pgpass` file written by mi.
- Feeding one named secret to a program's stdin (`gh secret set`). This work builds the
  plumbing, so it's an easy follow-up.
- Locking against two processes editing one env file at once.
- Renaming keys, editing comments, or reformatting files.
- `mi commands add`. The user edits `config.toml`.
- Changing the user's `.env` hook.
