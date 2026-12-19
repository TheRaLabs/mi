# Spec, part 1: env-file operations and `mi ask`

**Design:** [spec.md](./spec.md), approved by the user on 2026-12-16 and split into
three parts. · **Plan:** [part1-plan.md](./part1-plan.md) · **Status:** merged (#20).

Part 1 is `mi ask` plus the env-file operations `keys`, `compare`, `cp`, `mv` and `set`.
They're available as `mi envfile ...` on the CLI, as MCP tools, and as one tool for the
local model. The main use case is `mi ask "move secret named KEY in .env to another
folder"`.

Not in part 1:
- `[envfiles.NAME]` entries and `NAME.KEY` secrets (part 2);
- commands that take an env file, and the Supabase digest check (part 3).

IDs in brackets point at the full design in [spec.md](./spec.md).

## The user's answers that apply

- **D1.** No adversarial party, for these features. The guarantees kept: no value in a
  result, a log, the model's prompt or argv (K1, K2), and the accident guards (K3).
- **F2.** Every value of 4 or more characters is secret. In part 1 that applies to the
  values an operation writes, which are registered with the task's scrubbers.
  `public_keys` arrives with `[envfiles]` in part 2.
- **F4.** A write chosen by the model asks y/N on a terminal. Through MCP there's no
  prompt, and every write is recorded in the result.
- **F5.** Any `.env`-shaped name, plus paths the user configured. In part 1 those are
  the files named by `dotenv://` secrets.
- **F6.** `set` without a terminal uses an OS dialog with a hidden field where one
  exists. Otherwise it's `needs_user`.

## Requirements

### Reading [B1, B2]

1. **P1.** `read_env_file(path)` checks structure on every read: a regular file, opened
   without blocking, at most 1 MiB, UTF-8. Every line is blank, a `#` comment, or part
   of an assignment. Names match `[A-Za-z_][A-Za-z0-9_]*`, quotes close, and there's no
   escaped backslash before a closing quote. No `\r` is left after CRLF is normalized.
   A structural failure refuses the file, giving the rule and the 1-based line, never
   file text.
2. **P2.** Value rules apply per key, only to the keys an operation touches:
   - today's rules: a `$` outside single quotes; `\'`, `\\` or `${` in single quotes;
     an escaped `'` in double quotes; text after a closing quote;
   - plus two new ones: a value starting with a backtick, and an unquoted value holding
     a `#`.

   A file with `${...}` in another key (Laravel's default `.env`) still works for every
   other key.
3. **P3.** Readings per value:
   - mi's (python-dotenv and compose agree);
   - raw;
   - Node `dotenv`'s: in double quotes, `\n` and `\r` replaced as Node's regexes do;
   - godotenv v1.5.1's: in double quotes, `\n` to LF and `\r` to CR, then the
     backslash dropped before any character but `$`.

   Both rules are taken from the parsers' source (2026-12-16).
4. **P4.** The per-key reader (`dotenv://path#KEY`) keeps today's behaviour exactly.
   Regression cases are written first:
   - `OTHER=$HOME` beside `TOKEN=abc` still reads;
   - `TOKEN=$HOME` then `TOKEN=abc` is still refused;
   - `OTHER="abc` (unclosed) is refused;
   - `OTHER="a\\"` (an escaped backslash before the quote) is refused.
5. **P5.** A file whose newlines are all CRLF is written back with CRLF, and a
   byte-order mark is kept. A file mixing CRLF and LF can be read but not written
   (`mixed_line_endings`). Bytes outside the edited assignment are kept.

### Operations [D1 to D10]

6. **P6. Surfaces.** One module, `mi_bot/envfiles.py`, behind three surfaces:
   - `mi envfile keys FILE`, `mi envfile compare A B`, `mi envfile cp A#KEY B
     [--overwrite]`, `mi envfile mv A#KEY B [--overwrite]` and `mi envfile set
     FILE#KEY [--overwrite]`;
   - the MCP tools `envfile_keys`, `envfile_compare`, `envfile_copy`, `envfile_move` and
     `envfile_set`, each taking an optional `cwd`;
   - the model's tool `envfile`.

   Every surface returns the result contract (`status`, `summary`, `data`). Any
   exception becomes `error` with a code and no message from the exception.
7. **P7. Naming a file.**
   - `~` is expanded. A relative path resolves against the CLI's cwd, the MCP `cwd`, or
     the task's `context.cwd`, else it's `relative_path_needs_cwd`.
   - Symlinks are resolved before any check.
   - The basename must be `.env`, `.env.*` or `*.env`, or the resolved path must be a
     file named by a `dotenv://` secret. Otherwise it's `not_an_env_file`.
   - A destination directory means `<dir>/<source basename>`.
   - Source and destination resolving to one file is `same_file`, judged by the file
     itself (`os.path.samefile`), so another case on a case-insensitive disk, or a hard
     link, counts.
   - A `cwd` must be absolute (`cwd_not_absolute`).
   - A line whose name looks like a secret value (a pasted token that base64 padding
     makes read as `NAME=`) refuses the file.
   - A file that changed while mi waited for a confirmation or a value isn't written
     (`changed_meanwhile`), and a move whose source can't be rewritten after the copy
     says so (`source_not_removed`, with `copied: true`).
8. **P8. `keys`**: key names in file order, never values or comments. **`compare`**: per
   key `same`, `differs`, `only_in_a`, `only_in_b` or `unreadable`, by the SHA-256 of
   mi's reading, computed in the process.
9. **P9. `cp`.**
   - It appends `KEY=` plus the source value's text as written (quotes kept, no comment,
     no `export`) to B, so every parser reads B's value as it reads A's.
   - A key already in B is `key_exists`, unless `overwrite`, which replaces every
     assignment of KEY in B in place.
   - B is created with mode 0600 if it's missing. Its directory must exist.
10. **P10. `mv`**: `cp`, then re-read B and check the key's reading hashes equal to A's.
    Only then are all of A's assignments of KEY removed. If the check fails, A is kept
    and the result says so.
11. **P11. `set`.** The value comes from `getpass` on a terminal (asked twice), else
    from an OS dialog with a hidden field, else it's `needs_user`. It's written in the
    first form (single quotes, then double quotes) whose mi, Node and godotenv readings
    all equal the value. If no form does, it's `no_safe_form`.
12. **P12. Writes are atomic**: a temp file `<name>.mi-tmp-*` in the same directory
    (0600), fsynced, then renamed over, keeping the destination's mode. Stale temp
    files (over an hour old) are swept. This is the only place mi writes a secret to
    disk (the G4 amendment).
13. **P13. Git guard.** Before a write, mi asks git, with `GIT_*` removed and
    `core.fsmonitor` off:
    - inside a work tree, the destination must be untracked and ignored, else it's
      `would_commit`;
    - with a `.git` (directory or file) found upwards, anything else, such as git
      missing or git refusing the repo, is `git_unavailable`;
    - otherwise there's no repo and no check.
14. **P14. One operation at a time**: a process-wide lock covers resolve through
    delete.
15. **P15. Confirmation of writes.**
    - `security.confirm_all` applies to every write. So does `confirm = true` on a
      `dotenv://` secret whose file and key the write touches. Each opens an OS dialog,
      as `confirm.py` does.
    - The model surface also uses F4's y/N callback.
    - A denial writes nothing.
16. **P16. No value in output.** Results hold names, verdicts, resolved paths and codes
    only.

### Natural language [E1 to E6]

17. **P17. `mi ask`** is `mi run` with the same options, plus:
    - `context.cwd` set from the process cwd, unless the caller gives one;
    - `--yes`.

    `mi run` gets `--yes` too. MCP `run_task`'s description says to pass `context.cwd`.
18. **P18. The tool `envfile`.**
    - Arguments: `{op: keys|compare|copy|move|set, from, to?, key?, overwrite?}`, as one
      schema branch per operation, each requiring its own fields (`move` and `copy`:
      `key`, `from`, `to`).
    - `overwrite` is offered only when the task says overwrite or replace.
    - `key` has the pattern `^[A-Za-z_][A-Za-z0-9_]*$`.
    - It's offered only when the task names an env file (`.env`, "env file",
      `dotenv`). It's the only tool offered when the task also names no site and no
      secret.

    The branches and the exclusive offer were added after the first eval, where the 4B
    model dropped `to`, added an unasked `overwrite`, and read a secret first.
19. **P19. Grounding before any write.** Each failure is an error the model can
    correct, with nothing written:
    - the operation: the task holds a matching verb (`move`, `mv`; `copy`, `cp`; `set`,
      `add`, `put`, ...), else `ungrounded_op`. Added after the eval, where the 4B model
      met "move MISSING_KEY" with `set`, which opened a dialog for a value;
    - the key: verbatim and word-bounded in the task or a context value, or one unique
      case-insensitive match among the source's keys; else `ungrounded_key`;
    - the paths, after resolving, each match a word of the request or a context value,
      else `ungrounded_path`. Any word counts, so "./api" is grounded by the bare word
      "api": it's the folder the user named. A review nit (2026-12-16) asked to limit
      this to path-shaped words, and was declined for that reason. `context.cwd` resolves
      paths but is never a token;
    - the direction, read by the word before each path ("from", "in" or "of" before a
      source; "to", "into" or "onto" before a destination), then by order, else
      `ungrounded_direction`. "copy K to B from A" has A as its source;
    - `overwrite`: only when the task says overwrite or replace, and not right after a
      negation ("don't overwrite it"), else `ungrounded_overwrite`. The operation's verb is
      judged the same way;
    - a key is a whole word: not part of a path or a file name, so `.env` doesn't ground
      a key named ENV;
    - the key exists in the source, else `no_such_key`;
    - plus P7, P9, P13 and P15.
20. **P20. Confirming on a terminal.** `mi ask` and `mi run` on a terminal ask y/N on
    stderr for each write, showing the operation, the key, the resolved paths, and
    "replaces" when it overwrites. `--yes` skips the question. With no terminal and no
    `--yes`, writes are `needs_user`.
21. **P21. The record.** `data.mi.envfile_ops` lists each operation as `op`, the key's
    name in the file, resolved paths and an outcome code. It's added after the scrub,
    and holds nothing the model wrote unless it passed grounding.
22. **P22. Registration.** A value an operation writes, if it's 4 or more characters, is
    registered with the task's scrubbers. Because a registered value can now be an
    ordinary word, `status`, and `data.error` when mi wrote it, are restored after the
    scrub. `log.STATUSES` is closed, so a redacted status would make `task_end` raise.
23. **P23. The main use case** passes through the real entry point:
    - `cli.main(["ask", ...])` with a scripted model;
    - MCP `run_task`;
    - the eval tasks `envfile-move`, `envfile-copy`, `envfile-compare`, `envfile-keys`
      and `envfile-move-wrong-key`, on the real model.

## Threat-model delta (part 1)

THREAT_MODEL.md gets a section, "Env-file operations: accidents, not attacks":
- D1's scope;
- what holds (K1, K2, the accident guards);
- what doesn't: a hostile model or caller could copy or move a key into another
  env-file-shaped file that isn't committable;
- G4 amended for P12;
- the new residual "a mistaken but grounded operation", narrowed by P19, P20 and the
  record.

## Proof

- `make test`, `make lint` and `make test-model` pass.
- Each guard is shown by deleting it and watching its test fail: P1's stray line, P5's
  line endings, P7's `same_file`, P10's verify, P13's guard and its fail-closed, P14's
  lock, P19's key, path and direction, and P22's status restore.
- `mi eval` on the five envfile tasks with the installed default, `qwen3.5-4b`,
  reporting the pass rate over 5 runs.
