# Spec: the three code blockers before mi-subagent 0.1.0

**Intent:** the release-readiness audit, [docs/release-readiness.md](../../release-readiness.md),
"What blocks a PyPI release" B0 to B2 (no separate intent.md) · **Plan:** [plan.md](./plan.md) ·
**Date:** 2026-12-19 · **Status:** merged (#29). Plan reviewed by Codex: REJECT (the allowed set would have overwritten
the operation record in `ctx.state`), then APPROVE after that fix and B2's narrowing to writes

The env-file features were built under D1, "no adversarial party"
([env-file-commands/spec.md](../env-file-commands/spec.md)). A public release meets
prompt-injected callers, so the audit found three things to fix first:

- **B0, a bug.** An env-file write passes the "never into a file git would commit" check
  when the destination differs only in letter case from a tracked file. On a
  case-insensitive disk it then overwrites that file, and the next commit holds the key.
- **B1, a default.** The env-file operations are open to every agent caller with an empty
  config. The user chose option (a) on 2026-12-19: **copy, move and compare are opt-in via
  config for agent callers.**
- **B2, a loop.** On the 8 GB default model (Gemma 4 E2B, tier 1), every env-file write
  succeeds, then the model repeats the call until the loop breaker reports `error`.

## Requirements

### B0: a case-only variant of a tracked name is refused

1. **R1.** `copy`, `move` and `set` refuse a destination whose name matches a file git
   tracks in that directory in any letter case, with `would_commit`, on every OS. Nothing
   is written: on a case-insensitive disk the tracked file keeps its bytes, and on a
   case-sensitive one no new file appears. *Verified by:* `test_envfiles.py`. A repository
   with `.env*` ignored and `.env.example` force-added. Copying a key to `.env.EXAMPLE` is
   `would_commit`, and so is `set` on `.env.EXAMPLE`. The tracked file is unchanged and no
   `.env.EXAMPLE` exists afterwards. This fails before the fix on Linux too, since mi then
   writes a new `.env.EXAMPLE`.
2. **R2.** The tracked check reads the name literally: `*`, `?` and `[` in a file name are
   not patterns. *Verified by:* the same pathspec (`:(literal,icase)`); not separately
   tested, since a glob in the old pathspec could only over-refuse.
3. **R3.** Guard deletion: with the old pathspec (`path.name`) back, R1's test fails.
   *Verified by:* running it once with the guard removed (plan, Proof).

### B1: copy, move and compare are opt-in for agent callers

4. **R4. The switch.** `[security] agent_envfile_ops` lists the env-file operations an
   agent caller may run, from `keys`, `compare`, `copy`, `move`, `set`. The default is
   `["keys", "set"]`. Any other value is a `ConfigError` naming the key. `mi init`'s template
   writes it with a comment. *Verified by:* `test_config.py`, and the template is parsed by
   `render_template` on every init.
5. **R5. Who is an agent caller.** Every surface a calling agent drives:
   - the MCP `envfile_*` tools, over stdio (`mi mcp`) and Streamable HTTP (`mi serve`, `/mcp`);
   - `run_task` over MCP (stdio and HTTP) and REST `POST /v1/tasks`, where the local
     model's `envfile` tool runs an operation the calling agent's request asked for.

   A person's surfaces are unchanged: `mi envfile keys|compare|cp|mv|set`, and
   `mi ask`/`mi run`, which keep their y/N on a terminal and `--yes`.
   *Verified by:* the tests in R6 to R9.
6. **R6. MCP lists only what is allowed.** `tools/list`, in both MCP eras, lists
   `envfile_X` only when `X` is in the list. With an empty config: `run_task`,
   `list_secrets`, `health`, `envfile_keys`, `envfile_set`. *Verified by:* `test_mcp.py`.
7. **R7. A call to an operation that is off** (`tools/call envfile_copy`, listed or not)
   returns `needs_user`, `data.error = "agent_op_off"`, and a summary that names the
   operation, `agent_envfile_ops` under `[security]`, and the config file. Nothing is
   read or written. *Verified by:* `test_envfile_surfaces.py`, for copy, move and compare,
   with the files unchanged and nothing logged but the code.
8. **R8. Through `run_task`.** When the local model calls `envfile` with an operation that
   is off, the task ends `needs_user` with `data.error = "agent_op_off"` and the same
   summary, before any grounding, read or write. `data.mi.envfile_ops` records
   `{"op": ..., "outcome": "agent_op_off"}`. The tool is still offered, with every
   operation, so the caller gets this answer instead of the model's next guess.
   *Verified by:* `test_envfile_surfaces.py`, the main sentence through MCP `run_task` and
   through HTTP `POST /v1/tasks`: `needs_user`, files unchanged.
9. **R9. The person's CLI.** With no config file, `mi envfile cp`, `mv` and `compare`
   work, and `mi ask "move secret named STRIPE_KEY in .env to ../api" --yes` moves the key.
   *Verified by:* the existing CLI tests, unchanged, which run with no config file.
10. **R10. Turned on, as before.** With all five listed, every agent surface behaves as it
    did before this change. *Verified by:* the existing MCP and `run_task` env-file tests,
    whose only change is a config that lists all five.
11. **R11. Fail closed.** A `Service` serves an agent unless told it serves a person
    (`caller="person"`, which only `mi run`/`mi ask` pass). A `TaskRunner` not told which
    operations are allowed takes the config's list. *Verified by:* R6 to R8 run on a
    `Service` and a `TaskRunner` built with no such argument.
12. **R12. Docs.** README (Env files, Configuration, Interfaces, "Secrets in a .env file"),
    THREAT_MODEL.md ("Env files: accidents, not attacks" and the residual risks), and the
    `run_task` tool description say what is on by default and how to turn the rest on.
    *Verified by:* reading the diff.

### B2: a repeat of a successful env-file call finishes the task

13. **R13.** When the model makes the third identical call, the first run of it succeeded,
    and it is an env-file call checked against the request, the task finishes through
    `_finished`. That means a write (`copy`, `move` or `set`, grounded by P19), or a read the
    request asks for, on the files it names: `compare` when it says compare, diff, differ,
    same or match; `keys` when it says list, show or names, or "which keys" or "what keys",
    and asks for no comparison. Each file the read names must be one the request writes,
    resolved as a write's paths are ("the .env in ../api" is `../api/.env`, not `.env`),
    and a compare's two files must differ. It finishes as a model's `finish` with `done: true` does:
    - the summary is that call's own (`moved STRIPE_KEY from ... to ...`);
    - `data.result` is that call's capped result (not merely the last one);
    - `data.mi.finished_by` is `"repeat"`;
    - the completeness checks apply. A task whose named secret was never used comes out
      `error`, "Not done: ...".

    The call still runs once. *Verified by:* `test_envfile_surfaces.py` with the fake model:
    - copy three times gives `ok` and the key in the destination once;
    - copy A, copy B, then copy A twice gives copy A's result in `data.result`, not B's;
    - `keys` three times for "List the keys in .env", and `compare` for "Which keys differ
      between .env and .env.example?", give `ok`;
    - with `secrets` naming an unused secret, the result is "Not done" with `finished_by` set.
14. **R14.** A repeated call that failed stays `error` / `repeated_call`. So does a
    repeated successful call that wasn't checked against the request: a `keys` or `compare`
    the request doesn't ask for, or any other tool (`http_request`, `fill_form`,
    `run_command`, `read_secret`). Its last result stays in `data.result`, as now.
    *Verified by:* the existing `test_repeated_failing_call_is_not_rerun_and_then_stopped`,
    and new tests with three identical successful GETs; three `keys` calls for a request
    to move a key, or for "Which keys differ between .env and .env.example?"; reads of a
    file the request doesn't name, the local `.env` for "the .env in ../api", and a compare
    of `.env` with itself (from two Codex branch reviews).
15. **R15.** Guard deletion: with the B2 branch removed, R13's test fails with
    `repeated_call`. *Verified by:* running it once with the branch removed.
16. **R16. On the real models.** `make test-model` passes. The envfile category on tier 1
    (`uv run mi eval --cpu --category envfile`, in a throwaway `MI_HOME` with the tier-1
    default installed) has no `repeated_call` on `envfile-copy`, `envfile-move` or
    `envfile-copy-entry`. The same category on the installed qwen3.5-4b still passes.
    *Verified by:* those runs, quoted in the PR.

## Design

### B0

`envfiles._check_git` asks `git ls-files --error-unmatch -- NAME`, case-sensitively, while
`check-ignore` follows `core.ignorecase`. The fix asks with pathspec magic,
`:(literal,icase)NAME`. It matches a tracked file of that name in any case, and keeps
glob characters literal. On this Mac, git 2.54: a force-added `cfg.example` matches
`:(literal,icase)cfg.EXAMPLE` with exit 0, and `cfg.other` still exits 1. The directory
prefix comes from git's own `getcwd`, which is the canonical spelling, so a directory
reached in another case is matched too. A git that rejects the magic exits 128, which is
already `git_unavailable`: fail closed.

Resolving the name on disk instead would miss a tracked file deleted from the work tree,
and the case-sensitive Linux disk, where the audit's case doesn't overwrite. Asking git
covers both and keeps one rule on every OS.

### B1

```
caller ─▶ MCP tools/list ─▶ Dispatcher: list envfile_X only if X ∈ service.envfile_ops
       ─▶ MCP tools/call envfile_X ─▶ Service.envfile: X ∉ envfile_ops → needs_user agent_op_off
       ─▶ run_task (MCP, REST) ─▶ Service.runner ─▶ TaskRunner(envfile_ops) ─▶ ctx.state
                                   └▶ EnvFileTool.run: op ∉ allowed → NeedsUser(agent_op_off)
mi run / mi ask ─▶ Service(caller="person") ─▶ every operation
mi envfile ─▶ envfiles.run_op directly ─▶ every operation (no gate there)
```

- `config.py`: `ENVFILE_OPS = ("keys", "compare", "copy", "move", "set")` and
  `SecurityConfig.agent_envfile_ops = ("keys", "set")`, each value checked.
- `Service(config, ..., caller="agent")`. `caller` is `"agent"` or `"person"`.
  `service.envfile_ops` is every operation for a person, else the config's list.
- `Dispatcher` filters `tools/list` by `service.envfile_ops`. `tools/call` of an `envfile_*`
  name still routes to `Service.envfile`, which refuses an operation that is off, so a
  client that calls an unlisted tool gets the reason instead of "unknown tool".
- `TaskRunner(..., envfile_ops=None)`: `None` means the config's list. The runner puts the
  set in `ctx.state["allowed_envfile_ops"]`, and `EnvFileTool.run` checks it first, before
  grounding. A missing key means the config's list too. `ctx.state["envfile_ops"]` stays
  the record of what ran, which becomes `data.mi.envfile_ops`.
- The gate is in the surfaces, not in `envfiles.run_op`, because `run_op` is shared with
  the person's `mi envfile`.

**A list, not a boolean.** It names exactly what turns on, the refusal says exactly what to
add, and a user can allow `compare` without `copy`. `keys` and `set` are in the default:

- **`keys`** returns key names only, which K1 already treats as non-secret. `list_secrets`
  shows an entry's names to every caller, and the model's prompt holds them.
- **`set`** writes only a value the user types into an OS dialog, which names the key and
  the file. No existing value moves. A caller that asks the user to type a secret into a
  file it can read could equally ask for it in the chat, and the user sees where it goes.

**Why the model's tool keeps every operation in its schema.** Without `copy`, a small
model asked to copy reaches for `set` or another tool, and the caller gets a confusing
failure. With it, the first call is refused deterministically, with the switch named.

### B2

`TaskRunner._loop` keeps `seen[action] = {"count", "ok"}`. The second identical call gets
`REPEATED_OK` ("reply finish now"), and the third returns `error` / `repeated_call` with
the last result. The fix keeps that observation, and adds the observation itself to `seen`.
On the third call it checks three things: `prior["ok"]`, the tool's new method
`finishes_on_repeat(args, ctx)` is true (only `EnvFileTool`: a write, or a read the
request's words ask for), and the observation has a string `summary`. If all hold, it returns
`_finished(summary, True, {"result": _cap(observation)}, ...)`.
`Outcome.finished_by = "repeat"` becomes `data.mi.finished_by`. `_finished`'s "Not done"
text names its source: "the repeated call reported", not "the local model reported".

**Why only env-file calls checked against the request.** A write that ran was first
grounded (P19): it is the operation, the key and the paths the request asked for. A read
has no such check of its own, so `finishes_on_repeat` makes one (`_read_asked`): the
request's words must ask for that read, with `_asks`'s negation handling, and a listing
must not be a comparison ("which keys differ"); each file the read names must be one the
request writes, by the same resolution as a write's paths. Either way the result states what was
done in mi's own words ("moved X from A to B", "1 differs, 1 same"). Nothing like that
holds for the rest. A web call's success says nothing about whether the task is done, and
its text is untrusted page content that must not become mi's summary. For those, "the
model kept repeating" stays an error, since the completeness checks can't tell a stuck
task from a finished one.

*How this was settled.* The first build finished on writes only, on the reasoning that an
ungrounded read the model picked wrongly would end `ok`. The coordinating session pointed
out that the brief said "a repeat of an identical call whose result was ok", after the
tier-1 eval flaked once on `envfile-compare` with "kept repeating". Traces on tier 1
(gemma-4-e2b, CPU):
- `envfile-compare`: 5 of 5 runs called compare once, then finished;
- the two command tasks, which tier 1 fails: it calls `envfile set` with catalog text in
  `from`, which grounding refuses, and repeats that failed call. That stays an error
  whatever B2 does. An earlier note here took it for a repeated successful read, which no
  trace showed.

So the risk was a design argument, not an observation. Grounding reads by the request's
words keeps the argument and covers the brief's wider wording.

**Why the third call, not the second.** The second still gets the nudge, which lets a
model in a multi-operation task go on to its next call. Finishing at the second would save
one model step (about 7 s on a Mac CPU) but take that chance away.

## Data and interface changes

- Config: `[security] agent_envfile_ops`, a list. Existing configs omit it and get
  `["keys", "set"]`.
- **Behavior change for existing installs:** after upgrading, MCP and HTTP callers lose
  `envfile_copy`, `envfile_move` and `envfile_compare`, and `run_task`'s copy, move and
  compare need the user, until the config lists them. That includes the user's own
  dogfood install.
- MCP `tools/list` depends on the config. The modern era's `ttlMs` cache is unchanged:
  the config is read at start, so a change needs a restart anyway.
- New error code `agent_op_off`, which goes in `data.error` and the log's `error_type`.
- New field `data.mi.finished_by: "repeat"`, present only when mi finished on a repeat.

## Failure modes

- **A config with a misspelled operation** (`"cp"`): `ConfigError` at load, naming
  `security.agent_envfile_ops`, so `mi mcp` doesn't start on a config that means
  something else.
- **A client with a cached tool list** from before the upgrade calls `envfile_copy`: it gets
  `needs_user` / `agent_op_off`, not a crash.
- **B0 on an old git** without `literal`/`icase` magic (pre-1.8): exit 128, so
  `git_unavailable`, and nothing is written.
- **B2 on a multi-operation request** ("copy A to X, then move B to Y"), where the model
  repeats the first: the task ends `ok` with the first operation's summary, and
  `data.mi.envfile_ops` lists only that one. This is the same risk as a model's own
  `finish` after one step, and the summary states what was done, not what was asked.

## Security and privacy

- **B0** restores THREAT_MODEL's "no write git would commit" on case-insensitive disks.
- **B1** turns D1's relaxed posture off for agents by default. With the defaults, an
  agent can't make mi copy or move a value into a file it reads, or test guesses with
  `compare`, so the parties table's "the calling agent must never receive a secret value"
  holds for env files too. Turned on, the D1 residuals in THREAT_MODEL.md apply as before,
  and the README's deny rules matter again.
- **Not covered: an agent with a shell** that can run mi's CLI (`mi envfile cp`, or
  `mi ask ... --yes` without a terminal). The CLI is the person's surface, per the user's
  instruction. An agent that can run arbitrary commands can usually `cat` the file too.
  This is THREAT_MODEL's existing residual, and the README tells users to deny those
  commands to agents they don't trust with `.env` files (flagged as F2).
- Logs gain the code `agent_op_off` only. No path, key or value.

## Flagged concerns

Each has the option the plan assumes first.

- **F1. B2's scope.** (a) *Env-file calls checked against the request*: writes, and reads
  the request asks for. A repeated web call, or a read it didn't ask for, stays an error.
  (b) *Every tool*, with a generic summary. Then three identical GETs, or a misplaced
  `keys`, end `ok`, even when the request wanted something else.
- **F2. The CLI when no person is at the terminal.** (a) *Unchanged* (the instruction:
  "the CLI used by a person stays as it is"). Document that an agent allowed to run
  `mi envfile` or `mi ask --yes` has the person's reach, and tell users to deny those
  commands as they deny `.env` reads. (b) *Gate `mi ask`/`mi run --yes` without a
  terminal too.* That gains little while `mi envfile` stays open, which the instruction
  keeps.
- **F3. The switch's shape.** (a) *A list of operations under `[security]`.* (b) *One
  boolean.* `[envfiles]` itself can't hold it, since every key there is an entry.
- **F4. When B2 finishes.** (a) *On the third identical call*, after one nudge. (b) *On
  the second.*

## Acceptance criteria

- R1 to R16 hold, each by the check it names.
- `make test`, `make lint` and `make test-model` pass, seen to pass.
- The tier-1 envfile eval and the qwen3.5-4b envfile eval are run and quoted.
- Each new guard was deleted once and its test failed.

## Out of scope

- A separate git dir (yadm, `--git-dir`), which `_check_git` can't see: the audit's
  "related gap", a follow-up.
- Unicode normalization (APFS also treats NFC and NFD names as one): env-file names are
  ASCII in practice.
- `via = "env"` without `keys` passing loader variables (security finding 3), a follow-up.
- An OS dialog before every agent write (option (b)) and `[envfiles]`-only destinations
  (option (c)): the user chose (a).
- B3 to B6, and the public-repo items.
