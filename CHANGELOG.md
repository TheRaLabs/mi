# Changelog

Changes a user of mi can notice, newest first. Each release's notes start from its
section here.

## Unreleased

### Added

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

## 0.1.0 (2026-12-20)

The first public release, on PyPI as `mi-subagent`.
