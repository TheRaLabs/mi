# Spec, part 3: a configured command takes an env file

**Design:** [spec.md](./spec.md) B and C, approved by the user on 2026-12-16. ·
**Parts 1 and 2:** merged (#20, #21, #23). · **Plan:** [part3-plan.md](./part3-plan.md) ·
**Date:** 2026-12-19 · **Status:** merged (#25).

On 2026-12-19 the user chose a simple, generic part 3 over the Supabase-shaped one in
spec.md. A configured command can take an `[envfiles]` entry, over stdin or as environment
variables; every value of the file is scrubbed from its output; and the output cap is cut
so no part of a value survives it. IDs in brackets point at spec.md.

**Not built** (dropped by the user, 2026-12-19): C9 `compare` and its JSON verdicts, B4
digest markers and the SHA-256 forms in B3, the F3 Supabase probe, `via = "none"` (C6),
`via = "path"` (F1), C2 `model_args` (`allow_args` already fixes a command's arguments),
and feeding a single secret to stdin.

## The user's decisions that apply

- **D1.** No adversarial party for env-file features: the guards below are accident
  guards. Configured `[secrets]` keep the hostile-model guarantees, and the C8 fix (S10)
  is for them first.
- **F2 (a).** Every value of 4 or more characters is secret, except `public_keys`.
- **D9b.** `confirm` is keyed by entry.
- **2026-12-19, C5 widened.** With `via = "env"`, `keys` is optional and defaults to every
  key the file has when the command runs. spec.md C1 required it; the user's scope for the
  simple part 3 makes it optional, so S2 also checks the file's keys at run time.

## Requirements

### Config [C1]

1. **S1. The table.** `[commands.X] env_file = { file = "NAME", via = "stdin" | "env", keys = [...] }`,
   parsed explicitly in `_command`. Refused, naming the command and the field:
   - an unknown key in the table, or `env_file` that isn't a table;
   - `file` that isn't an `[envfiles]` entry;
   - `via` missing, or not `"stdin"` or `"env"`;
   - `keys` with `"stdin"`; with `"env"`, `keys` that is empty or holds a name that isn't
     `[A-Za-z_][A-Za-z0-9_]*` (64 at most). Left out, `"env"` takes every key the file has
     when the command runs.
2. **S2. Names mi sets (an accident guard).** With `"env"`, a key may not be a variable mi
   sets or passes: `PATH`, `HOME`, `TMPDIR`, `TEMP`, `TMP`, `BASE_ENV_KEYS`, a name in the
   command's `pass_env` or `env`, or a name starting `LD_` or `DYLD_`. Compared without
   case, since Windows variables have none. A listed key is refused at load. A key found
   in the file at run time (no `keys`) ends the call with `env_file_key_refused`, naming
   the key, and the program doesn't start.
3. **S3. `{env_file}`.** It may appear in `args_prefix` (whole or inside an argument, as in
   `--env-file={env_file}`) only with `via = "stdin"`, and not on Windows. It becomes
   `/dev/stdin`. Elsewhere it's refused at load.

### Running [C3, C4, C5, C7]

4. **S4. Order [C3].** The argument rules and the literal check, then the command path
   (`command_refused`, `command_missing`), then the `env` secrets, then the env file. A
   call refused before the env file reads nothing and asks nothing; a missing binary
   never puts up a dialog.
5. **S5. Reading the file.** Through the task's broker, which:
   - refuses an entry the task may not use whole (S12) with `unknown_secret`;
   - asks the entry's `confirm` (or `confirm_all`) through its per-task memo, so one yes
     covers HTTP use, operations and commands;
   - checks the file is still its own (`env_file_overlap`), and reads it once per task,
     sharing the read with HTTP use of its keys;
   - registers every value (S9) before the program starts;
   - notes a use of `NAME` (S13).
6. **S6. `via = "stdin"` [C4].** Every key's value rules (B1) must hold, since the program
   reads every value; a key that breaks one is `value_unreadable`, naming the rule and the
   line, and the program doesn't start. The program's stdin is a pipe carrying the
   normalized text (UTF-8, no byte-order mark, LF) with every comment blanked: a
   full-line comment becomes an empty line and a trailing comment is cut, so line numbers
   stay and a commented-out credential never reaches the program. Then end-of-file. A
   writer thread fills the pipe; a program that exits without reading it all is not an
   error. Nothing is written to disk.
7. **S7. `via = "env"` [C5].** Each chosen key becomes a variable holding mi's reading of
   its value (value rules checked per key, `value_unreadable`). A listed key the file
   doesn't have is `env_file_key_missing`, and the program doesn't start. stdin stays
   `/dev/null`.
8. **S8. No terminal [C7].** Unchanged: stdin is `/dev/null` or the S6 pipe, and on POSIX
   the program leads a new session.

### Output [B3, C8]

9. **S9. Registration [B3, without digests].** For a run, every key of the file except
   `public_keys` is registered with both scrubbers, `literal=False` as part 2 does: each
   form `value_forms` gives (each reading, each line of a multi-line value, each
   overridden value), 4 characters or more. In both modes, whatever `keys` says: the
   value is in the file, and a program can read the file itself.
10. **S10. The cut in raw coordinates [C8].** The cap at `command_output_bytes` is decided
    before scrubbing, so no part of a registered value survives it. This fixes a leak in
    today's code, where `_reader` keeps the first `cap` bytes and `_exec` scrubs after: a
    configured secret straddling the cap keeps its head. For stdout and for stderr:
    1. mi keeps the first cap + L bytes, L being the longest form the task's full
       scrubber holds, in UTF-8 bytes, and counts the rest;
    2. it decodes them, and finds the character offset of the byte cap (a character split
       by the cap is left out);
    3. it finds every occurrence of every registered form, overlapping ones included,
       that starts before that offset and ends after it, and moves the cut *back* to its
       start; again, until no occurrence straddles the cut. Each such form starts before
       the cap, so it ends within cap + L and is whole in what was read, which is how it
       is seen;
    4. it drops everything after the cut, then scrubs as today.

    **Back, not forward: a departure from spec.md C8**, which moves the cut to the end of
    the straddling value. Forward shows text past the cap, and two configured secrets that
    overlap (one ending at the cap, the other running past it) defeat the scrubber's
    leftmost match: it redacts the first and leaves the second's tail. The forward version
    leaked that tail where the old cap had dropped it. Moving back keeps nothing past the
    cap, so the kept output is never more than the old code kept. A straddling value is
    dropped whole instead of shown as `[REDACTED]`. *(Branch review round 1, P1.)*

    Overlapping occurrences count, not only the scrubber's leftmost matches: a visible
    form ending before the cap could otherwise hide a hidden one that starts inside it
    and straddles the cap. *(Plan review round 1, #1.)*

    `truncated` is set when anything was dropped. The forms are those of `scrub_all`, a
    superset of what the model may not see, so a model-visible value isn't cut in half
    either.
11. **S11. The observation [C8].** Today's fields, plus `env_file: {"file": NAME, "keys":
    [...], "public_keys": [...]}`: the keys the program received, and which of them are
    public. Names only.

### Accounting [C10]

12. **S12. Offered only when authorized.** A command with `env_file` is in the model's
    catalog only when its `env` secrets are authorized and the task may use its entry
    whole: the entry's file was readable at task start and the task's `secrets` list is
    absent or names `NAME`. A list naming only `NAME.KEY`s doesn't hand a command the
    whole file. A task that names the entry and nothing else ("set redfruit's secrets on
    staging") is offered such a command beside the `envfile` tool, where part 1 offered
    `envfile` alone. *(Branch review round 2, P2.)*
13. **S13. Use.** A run that exits 0 counts as using the entry, so a task given
    `secrets: ["NAME"]` isn't `secrets_unused`. A run that fails doesn't.

## Design choices within the approved spec

- **`EnvFileUse`**, a frozen dataclass on `CommandSpec.env_file` (`None` when unset), so
  the rest of mi sees a typed field, not a raw table.
- **`BASE_ENV_KEYS` moves to config.py**, which needs it for S2's load check;
  `run_command.py` imports it from there.
- **The comment-blanked text** is built from the scan part 2 already does. `Assignment`
  gains `value_end`, the offset just past its value (the closing quote, or an unquoted
  value's last character), recorded by `_dotenv_scan`. Each assignment keeps
  `text[start:value_end]`; everything else keeps only its newlines. *(Plan review round 1,
  #2: the value's start wasn't stored, and searching for `written` finds the name in
  `abc=abc` or a comment's copy of the value.)*
- **`Scrubber.whole_cut(text, at)` and `Scrubber.max_bytes()`** give S10 the cut, moved
  back past every registered form straddling it, and L.

## Threat-model delta

THREAT_MODEL.md's env-file section adds commands:
- **D1's scope** now includes commands that take an entry. A command given the file is
  given every key in it (stdin) or the chosen ones (env), as a command's `env` secrets
  already are: delegation.
- **What holds:** K1 and K2. No value in argv (stdin or environment only), none on disk,
  every value registered before the program starts, and the output cut so no prefix
  survives. Confirmation per entry.
- **Residual, narrowed:** "a value straddling a command's output cap can leave a prefix"
  goes, for every secret. An HTTP response's cap still can (out of scope).
- **New residual:** with `via = "env"` and no `keys`, a key added to the file later is
  handed to the program at the next run. The program can read the file itself too.

## Proof

- `make test`, `make lint`, `make test-model` pass.
- S10's straddle tests are written first, with a configured `[secrets]` value, and fail on
  today's code; then the env-file case. The late-margin tests guard the other orders C8
  rules out (scrubbing before cutting; a cap counted in characters), not today's code.
- Guard deletions, each failing its test (pytest exit 1, not a collection error): S1's
  refusals, S2 at load and at run time, S3, S5's authorization and confirmation, S6's
  comment blanking and value rules, S7's missing key, S9's registration, S10's cut moved
  to a match's end (stdout, stderr, 2-byte filler), S12's catalog filter, S13's use.
- An eval task for a command over stdin, run several times on qwen3.5-4b, since the
  catalog changes.

## Flagged concerns

None that need the user. Whole-entry authorization, case-insensitive reserved names and
every value registered in both modes are the stricter reading of spec.md where it was
silent. Optional `keys` with `"env"` is the user's (above), not a reading.
