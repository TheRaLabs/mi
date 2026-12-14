# Review policy: mi

Three passes, in this order. Report the findings for each pass separately.

## Pass 1: Bugs and logic

Does it do what it claims? Look for off-by-one errors, unhandled error paths, the wrong
branch taken, shared state mutated, races and resource leaks. Read the concurrency and
partial-failure paths twice: a task holds a global lock and a secret cache, so a missed
`finally` leaks both.

## Pass 2: Security

This repo exists to keep secrets out of places, so this pass gets the most time. For any
change touching `policy.py`, `scrub.py`, `secrets/`, `tools/`, `agent.py`, `runtime/` or
`mcp/`:

- Can a secret value reach a model prompt in reference mode, a result, a log line, an
  exception message, argv or the disk? Name the input that gets it there.
- Can a hostile model (assume it is one) move a secret to a destination or slot its config
  does not allow, including by redirect, encoding, DNS or a command's own flags?
- Does any listener bind beyond loopback, skip the token or Origin check, or inherit an
  environment it should not?
- Was a dependency added? The runtime is stdlib-only by policy.

## Pass 3: Conformance

Check against `docs/sdlc/v0.1/spec.md` (including its amendments), `plan.md` and
`AGENTS.md`. Look for requirements silently dropped, a test that cannot fail (the
guard-deletion test: would it still pass if the guard were removed?), conventions ignored,
and any test weakened to get green.

## Important versus Nit

**Important:** wrong, unsafe or soon to be wrong. Say what breaks and under which input.

**Nit:** style or preference. Prefix it `Nit:`, and give **at most five per review**.

## Do not report

Formatting and lint (ruff enforces them), generated files, speculation. "I could not check
X" is a gap, not a finding.

## Approval

The model that wrote the diff does not approve it. Every finding gets checked against the
code before it is applied or rebutted.
