# Changelog

Changes a user of mi can notice, newest first. Each release's notes start from its
section here.

## Unreleased

## 0.3.0 (2026-12-23)

**Before you upgrade,** three things work differently from then on:

- An agent can ask you for a new key, and proposes which URLs it may go to. Nothing is stored
  unless you type the key into the dialog, so read the URLs before you do. To turn it off:
  `[security] agent_request_secret = false`.
- mi keeps a history of where your values went, on your machine only. It holds no values, but
  it does name your keys and files, and the arguments of the commands that got a value.
- A config file that no longer parses stops mi's calls until it is fixed. `mi doctor` says
  what is wrong with it.

Everything here is from [#42](https://github.com/TheRaLabs/mi/pull/42) and
[#43](https://github.com/TheRaLabs/mi/pull/43)
([spec](docs/sdlc/ask-for-a-key/spec.md)).

### Added

- **An agent can ask for a key it doesn't have.** The MCP tool `request_secret` opens a dialog
  that names the key, says why it is wanted and which URLs it may go to. You type it, it goes
  into your OS keychain (or only into memory), and the agent uses it by name without seeing
  it. It is on by default: `[security] agent_request_secret = false` turns it off.
- **A key that stopped working is named.** When a site answers 401 or 403, the result says
  which secret it was and how to renew it (`data.mi.rejected`). `check_secret` (MCP) and
  `mi secrets test NAME --url URL` ask a site whether it still accepts a key, and
  `mi secrets rotate NAME` replaces its value.
- **`mi history`** lists where each value went: the keychain, an env file, or a command such
  as Railway's, with a fingerprint that matches wherever the same value is. For a command it
  shows the arguments, with any value in them redacted, since they say where the key was put.
  No tool an agent has through mi returns it. It is written from this version on.
- **`mi secrets remove NAME [--delete-value]`** takes a secret out of the config and, if you
  say so, the keychain, and lists where else its value went.
- **`mi commands add railway|github|vercel|cloudflare KEY`** writes the config that lets an
  agent set a key on that service, so you don't have to write it by hand. `mi commands list`
  and `mi commands remove NAME` go with it. The arguments for Vercel and Cloudflare come from
  their CLIs' published source and haven't been run against the CLIs yet, so check the first
  key you set there.
- **`mi envfile fill FILE --example EXAMPLE`** and the MCP tool `envfile_fill` ask for each
  value an example file names and yours lacks.
- **`arg_count` on a `[commands]` entry** says exactly how many arguments the model gives; 0
  means none.
- **`mi secrets add --auth header:NAME`** sets how the key is sent, where it isn't a bearer
  token, and `--hidden` keeps its value from the local model in `direct` mode too.
- **`envfile_set` takes a `reason`,** and the dialog for a command's value shows the task it
  is for. Both are marked as the agent's own words.

### Changed

- **A config change takes effect at the next call.** You no longer have to restart mi or
  reconnect your agent, except for `[runtime]` and `[server]`. A config file that no longer
  parses now stops calls with `config_error`, where a running mi used to keep the old one.
- An env file in a folder whose name holds a line break or another character that can't be
  shown is refused (`bad_path`) where mi would ask you about it, and its path is escaped in the
  dialog that asks for a value: an agent could name a folder to look like mi's own words.
- On Linux, zenity's value dialog shows `_` in a key's or file's name. It dropped them, so
  `my_app` read `myapp`.
- A config with an entry that lacks its `ref` or `path`, or with a list where a table goes, is
  named as such. It was a traceback.
- When nothing is configured for a task, the hint names `request_secret` and
  `mi commands add` first.

## 0.2.1 (2026-12-22)

### Fixed

- **`uvx mi-subagent init` now prints commands you can run next.** It said to run `mi
  secrets add`, but `uvx` installs no `mi` command, so that failed with "command not
  found". It now prints `uvx mi-subagent secrets add`, and says how to get the short
  name. An installed mi still prints `mi`. The README quickstart matches.
- **An env-file key name ending in a newline is refused at once.** `set`, `copy` and `move`
  let one past the name check. Nothing was written, but `set` first asked for the
  confirmation and the value. It is now `bad_key` before anything is asked.
  ([#40](https://github.com/TheRaLabs/mi/pull/40))

## 0.2.0 (2026-12-22)

**Before you upgrade:** if a command in your config has `allow_args`, read the first entry
under Changed. A pattern that isn't written to match the whole argument now refuses it.

### Added

- **A command can take one secret's value on stdin:** `[commands.X] stdin = "NAME"`, a
  `[secrets]` name or `ENTRY.KEY` for one key of an env file. The program gets exactly
  the value, with no `KEY=` and no newline, which is what `railway variable set KEY
  --stdin` reads. The value is redacted from what comes back.
  ([#33](https://github.com/TheRaLabs/mi/pull/33),
  [spec](docs/sdlc/push-one-secret/spec.md))
- **`confirm` asks before each run of a command,** in an OS dialog that shows the program,
  every argument, and what goes on stdin and in the environment. It is on by default with
  `stdin` or `real_home`. A dialog too long to show whole refuses the run. On Linux it
  needs zenity.
- **`real_home = true` runs a command with your own `HOME`,** so a CLI finds the login it
  already has. That gives the program every login under your home folder, so it is off
  unless you set it.
- **A command can take a value you type each run:** `[commands.X] stdin = { prompt =
  "KEY" }`. A hidden dialog says what the value is for and shows the whole command, and
  it is the run's confirmation. `mi run` and `mi ask` ask twice at the terminal instead.
  The value goes to the program exactly as typed and is redacted from what comes back.
  One under 4 characters, whole or trimmed, is refused. Cancelling, or no dialog, runs
  nothing (`needs_user`). ([spec](docs/sdlc/push-one-secret/spec.md) P2, P6)
- **`mi secrets add NAME --keychain keychain://SERVICE/ACCOUNT --store`** stores a value
  in the OS keychain and registers it in one step. It checks the config first, and the
  OS tool (`security`, `secret-tool`) asks for the value, so mi never holds it. An
  existing item is left alone unless you add `--replace`. If the config changed
  meanwhile so the block no longer fits, the value stays stored and mi prints the block
  to add by hand. (P12)
- **A `run_task` result that isn't `ok` may name the config it lacks**, in `data.missing`,
  with one closing sentence in the summary: nothing configured, a service the task names
  (Railway, GitHub, Cloudflare, Vercel, Supabase) that no command or secret reaches, or an
  env file the task names that no `[envfiles]` entry has. It never changes the status.
  (P15)

### Changed

- **`[commands.*] allow_args` matches whole arguments.** An argument is allowed only when
  one pattern matches all of it (`re.fullmatch`). Before, a match anywhere in it was enough
  (`re.search`), and Python's `$` also matches just before a final newline, so
  `^myapp-worker$` let `myapp-worker` plus a trailing newline through. Under the new rule, a
  pattern written as a prefix or a substring refuses arguments it used to accept:
  `^--format=` no longer allows `--format=json`, so write `^--format=.*`. Such a run fails
  closed. It doesn't start, and the refusal names the patterns. Every pattern in the README
  and the config template is anchored at both ends, so they keep their meaning.
  `deny_args` hasn't changed: a pattern refuses an argument it matches anywhere in.
  ([#34](https://github.com/TheRaLabs/mi/pull/34),
  [spec](docs/sdlc/allow-args-fullmatch/spec.md))

### Fixed

- **A task that mentions the Authorization header no longer wastes a step.** Asked to use
  a secret "as the Authorization header", as Claude Code tends to phrase it, the local
  model set that header itself, was refused with `bad_header`, and retried with `auth`:
  10 to 20 s lost. `http_request`'s description now says headers never take
  Authorization and to use `auth`. What the policy accepts hasn't changed.
  ([#38](https://github.com/TheRaLabs/mi/pull/38))
- **Redacting a very large secret no longer takes seconds.** A 300 KB value could use up a
  task's time limit on a busy machine; it now takes milliseconds.
  ([#36](https://github.com/TheRaLabs/mi/pull/36))

## 0.1.0 (2026-12-20)

The first public release, on PyPI as `mi-subagent`.
