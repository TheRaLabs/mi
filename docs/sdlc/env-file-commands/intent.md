# Intent: hand a whole env file to a configured command

**Date:** 2026-12-15 · **Status:** draft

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

- `http_request` and `fill_form` put one named secret in a slot (`auth`, `form`, `body`).
- `[commands.*]` runs a program with named secrets in its environment, one variable per
  secret.
- `dotenv://path#KEY` reads one key of a file per secret.

Nothing hands a whole env file to a program. Nothing registers every value in that file
with the scrubber, so a program that prints one, or a parser error that quotes a line,
reaches the model and the caller unredacted. Nothing turns the SHA-256 digests a service
reports back into an answer to "does it match the file?". The database password had no
store to come from. So the user ran all three steps by hand.

Two facts checked while writing this (2026-12-15, supabase CLI 2.98.2):

- `supabase secrets set --env-file /dev/stdin` reads the file from standard input.
- On a malformed line, supabase's parser (godotenv) prints the line in its error:
  `failed to parse env file: unexpected character "!" in variable name near "<the line>"`.
  A program can print file content without ever being asked to.

## Proposed outcome

The user configures, once, a command that takes an env file. From then on an agent can
ask mi to run it and gets a scrubbed result. Checkable:

- Steps 1 to 3 above each run as one `run_task` through mi, against a config the user
  wrote, with no secret value in argv, on disk, in the model's prompt, in a log, or in the
  result.
- Every value in the file is redacted from the command's output, in every form the
  scrubber knows, before the model or the caller sees it, including when a program quotes
  a line of the file in an error.
- A SHA-256 digest of a file value in a command's output reads as
  `[REDACTED sha256 of <secret>.<KEY>]`. For JSON output, mi itself compares each listed
  key's digest with that key's value in the file, and reports matched, differs and absent
  along with the commands that ran. Step 2's answer doesn't rest on a 2B model's summary,
  and a check that also wrote shows in the result.
- The database password reaches `psql` from a store through `PGPASSWORD`, never argv, and
  never through a password prompt. A program that asks for input gets end-of-file or is
  killed at its timeout. mi never answers a prompt.
- The model picks neither the file, nor how it's handed over, nor where the program
  connects. It picks only the command and, if the user allows any, its arguments.

## Affected users and systems

- Users who keep deploy secrets in `.env.*` files and want an agent to deploy without
  reading them: Supabase first, then anything with an `--env-file` flag or a
  `KEY=value` reader on stdin (`fly secrets import`, `docker compose`, dotenv-cli).
- mi code: `config.py` (command and secret validation), `tools/run_command.py`,
  `secrets/stores.py` and `secrets/broker.py` (reading a whole file),
  `scrub.py` (labelled digest markers), `policy.py` (literal checks for file values),
  `agent.py` (catalog and the result's `data.mi`), README, THREAT_MODEL.
- The user's Claude Code `.env` hook: unchanged, and still blocks the agent from the file.

## Constraints

- Every guarantee is deterministic code. The model is assumed hostile.
- No secret in argv. Paths aren't secret; values are.
- Stdlib only at runtime.
- G4 holds: mi's own code writes no secret to disk. That rules out a `.pgpass` temp file
  written by mi.
- Agents can't configure mi. The user writes the config, and the README tells them how.
- The full chain and the user's approval before it lands, because it touches secrets.

## Open questions

Each becomes a flagged concern in `spec.md`:

- Which handover is the default: the file's bytes on stdin (no race, POSIX only), or its
  path (works everywhere, has a check-then-use window)?
- Which values count as secret: every value of four or more characters, or only those
  above the low-entropy line?
- `allow_args` matches anywhere in an argument today (`re.search`). Arguments should be
  matched whole, without giving an existing key a meaning an older mi would read more
  loosely. (Settled in the spec: a new `model_args` key.)
- Should mi pin the files a command runs (binary, script, CA certificate) by hash, or
  is keeping them beside `config.toml`, under the same protection, enough?
- Should key names (not values) be returned to the caller?

## Not doing

- Answering interactive prompts (a pty or expect-style automation). Passwords go in the
  environment, or on stdin as the config says.
- A model-chosen file path, model-written SQL, or model-chosen connection targets.
- A `.pgpass` file written by mi (G4). `PGPASSWORD` from a store covers it.
- Feeding one named secret to a program's stdin (`gh secret set`, `wrangler secret put`).
  This work builds the stdin plumbing, so it's an easy follow-up, but it isn't the case
  here.
- Commands added from the CLI (`mi commands add`). The user edits `config.toml`.
- Changing the user's `.env` hook.
