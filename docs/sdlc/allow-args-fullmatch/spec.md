# Spec: `allow_args` matches the whole argument

**Date:** 2026-12-21 · **Status:** F1 decided by the operator on 2026-12-21 (the
default: a changelog entry). The rest awaits the operator's approval, since it changes
the argument rules of every configured command. · **Origin:** F6 in
[push-one-secret/spec.md](../push-one-secret/spec.md)

The intent and the plan are short sections here rather than files of their own, because
the code change is two lines.

## Intent

`[commands.X] allow_args` is the operator's list of the arguments a model may pass to a
program that holds secrets. `_refused` in `src/mi_bot/tools/run_command.py` applies each
pattern with `re.search`. Python's `$` also matches just before a final newline, so
`^logos-worker$` accepts the argument `"logos-worker\n"`. A pattern the operator wrote as
exact lets through an argument the operator never meant to allow. The model is assumed
hostile, and it chooses the arguments.

This isn't exploitable through anything mi ships today. Railway refuses a service name
with a newline, and the run dialog shows the `\n` escaped. But `allow_args` is the
boundary for every configured command, including ones mi has never seen. A boundary
should mean what it says. It also has to be fixed while mi has few users: 0.1.0 went
public on 2026-12-20.

`re.search` makes two patterns that look exact into prefix or suffix matches:

| Pattern | Argument | `re.search` | What the operator meant |
|---|---|---|---|
| `^logos-worker$` | `logos-worker\n` | allowed | refused |
| `^list\|get$` | `list --all` | allowed (`^list` matches) | refused: `list` or `get` |

## Requirements

1. **A1. `allow_args` matches whole arguments.** An argument is allowed when at least one
   pattern matches all of it: `re.fullmatch(pattern, arg)`. `^` and `$` become
   redundant, but they still work, so every existing anchored pattern keeps its meaning,
   except for a trailing newline. An alternation means one of its branches, whole.
   *Verified by:* `test_command_stdin.py::test_an_argument_with_a_trailing_newline_is_refused`
   (the F6 case, through the real `TaskRunner`, written first),
   `test_command_stdin.py::test_allow_args_patterns_match_whole_arguments`.
2. **A2. `deny_args` stays a search.** An argument is refused when any pattern matches
   anywhere in it, exactly as today. A deny list must stay broad. Under `re.fullmatch`,
   the template's `^--hostname` would stop refusing `--hostname=evil.example`, which
   would widen every deny list. With a deny list, `$` before a newline only widens what
   it refuses, and that is the safe direction. *Verified by:*
   `test_command_stdin.py::test_deny_args_patterns_still_match_anywhere`.
3. **A3. The refusal message says "in full".** The text reads `argument 4 'staging': each
   argument must match one of these in full: ^logos-(server|worker)$`. `repr` already
   shows a newline as `\n`, so the model can see what to drop. The message stays the
   model's own text and is scrubbed as before. *Verified by:* the existing
   `test_a_refused_argument_is_named_with_what_is_allowed`, with its expected text
   updated to the new wording.
4. **A4. The docs say "in full".** This covers the `CommandSpec.allow_args` comment, the
   README's config reference line and the module docstring of `run_command.py`.

## Why `re.fullmatch`, and the options not taken

- **`re.fullmatch` (chosen).** It is the stdlib's own "whole string" match. It closes
  both cases in the table and needs no parsing of the operator's pattern.
- **Treat `$` as `\Z` by rewriting the pattern text.** This is fragile: `\$`, `[$]` and
  `(?x)` comments all contain a `$` that isn't an anchor. It also leaves `^list|get$`
  loose.
- **Keep `re.search` and refuse any argument containing a newline.** That closes only
  the trailing-newline case, and alternation stays loose. Applied to every command, it
  would also refuse legitimate multi-line arguments, such as a `gh` PR body for a
  command that has only `deny_args`.
- **A new key with fullmatch semantics** (`model_args`, C2 in
  [env-file-commands/spec.md](../env-file-commands/spec.md)). It would leave
  `allow_args` loose forever, and the operator dropped C2 on 2026-12-19.

## Compatibility

Some operator patterns now refuse arguments they used to accept: one written without
`$` and meant as a prefix (`^--format=`), or one written without anchors and meant as a
substring. This fails closed. The run doesn't start, and the model gets
`arg_not_allowed` with the patterns, so it can't loop forever. The fix is to append
`.*` (`^--format=.*`). No shipped pattern is affected, as the next section shows.
Because 0.1.0 is public, the change is recorded under Unreleased in `CHANGELOG.md` (F1).

## Every shipped pattern under the new rule

All of these are anchored at both ends, so `re.search` and `re.fullmatch` agree on every
argument except one that ends in a newline. The check script and its output are in the
PR description.

| Where | Pattern | Kind |
|---|---|---|
| README config reference and template `[commands.gh]`; template only | `^--hostname`; `^--repo=.*@` | deny (unchanged) |
| README, template `[commands.supabase_secrets_set]` | `^--project-ref=[a-z]{20}$` | allow |
| README `[commands.migrate]` | `^--dry-run$` | allow |
| README, template `[commands.railway_anthropic_key]` | `^myapp-(server\|worker)$` | allow |
| `evals/runner.py` | `^web-(server\|worker)$`, `^[a-z][a-z0-9-]{0,30}$` | allow |
| `evals/runner.py` | `^--host`, `^-H$` | deny (unchanged) |
| `tests/test_command_stdin.py` | `^logos-(server\|worker)$` | allow |
| `tests/test_agent.py`, `tests/test_envfile_commands.py` | `^--hostname`, `^--bad` | deny (unchanged) |

## Flagged concerns (the operator's call)

- **F1. Fail-closed breakage for patterns that aren't anchored.** *Decided 2026-12-21:
  the default.* Accept it, and note it in the next release's notes. There were none, so
  this change adds `CHANGELOG.md`, with the entry under Unreleased. *Alternative:* check at load, and refuse
  any `allow_args` pattern that doesn't start with `^` and end with `$`. That would be
  louder, but it would break more configs, and the anchors mean nothing under fullmatch.
- **F2. `deny_args` stays a search (A2).** *Default:* yes.

## Plan

1. Add the tests for A1 and A2 to `tests/test_command_stdin.py`. Run them, and watch the
   F6 test and the alternation test fail on `re.search`.
2. `_refused`: `re.search` becomes `re.fullmatch` for `allow_args`, and the message
   changes (A3). `deny_args` is untouched.
3. Update the docs (A4), and the expected text in the existing message test.
4. Run `make test` and `make lint`. Then revert step 2's one-word change and watch the
   F6 test fail again (the guard-deletion check).
5. The real model: rerun the `command-stdin-value` eval task to confirm a small model
   still recovers from the reworded refusal. That task is the reason the message names
   each argument.

*Risks.* The model-visible message changes, which is why step 5 is there. And an
operator whose config isn't anchored sees refusals, which F1 covers.
*Rollback.* Revert the PR. Nothing is stored or migrated.

## Out of scope

- How `deny_args` matches, beyond keeping it a search.
- The same `$` quirk in other validators. `envfiles._key` checks a model-chosen key with
  `^…$` and `.match`, so `FOO\n` passes it. This looks fail-closed further along
  (`_safe_form` and the source lookup refuse such a key), but nobody has followed it end
  to end. It is listed in the PR as a follow-up. The log identifiers in `log.py` are
  JSON-encoded, so a newline there is escaped.
