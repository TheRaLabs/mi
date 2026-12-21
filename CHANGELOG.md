# Changelog

Changes a user of mi can notice, newest first. Each release's notes start from its
section here.

## Unreleased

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
