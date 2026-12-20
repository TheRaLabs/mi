# Intent: push one secret into a hosted service's variable store

**Date:** 2026-12-20 · **Status:** accepted

## Problem

A Claude Code session had to set `ANTHROPIC_API_KEY` in Railway production on two
services (`logos-server`, `logos-worker`). The key was in the operator's
`apps/server/.env.local` and on their clipboard. The agent may not read that file or
handle the key, so it tried mi, and mi could not do it:

1. **Nothing said what was missing.** `list_secrets` showed no env files and no commands.
   To learn which config would help, the agent had to read `mi_bot/config.py` and
   `mi_bot/tools/run_command.py`.
2. **A command can't take one bare value on stdin.** `railway variable set KEY --stdin`
   reads only the value from stdin. `env_file` with `via = "stdin"` hands over the whole
   file, and `keys` is accepted only with `via = "env"`. The workaround is a
   `/bin/sh -c 'printf %s "$KEY" | railway ...'` wrapper: fragile, and a shell in the
   trusted path. (Part 3 of the env-file work dropped "feeding a single secret to stdin"
   on 2026-12-19; this brings it back.)
3. **The CLI's login is out of reach.** mi runs a command with a fresh, empty `HOME`, so
   `railway` can't see the `~/.railway/config.json` the operator had just logged in with.
   The only way round is a separate Railway token in the keychain, registered with
   `mi secrets add`: more work than running the two commands by hand.

The operator ran `pbpaste | railway variable set ... --stdin` themselves. The mi route
should be at least as easy.

## Proposed outcome

With a few lines of config, an agent's
`run_task("set ANTHROPIC_API_KEY on Railway service logos-worker, production, from the
logos_server env file")` runs `railway variable set ANTHROPIC_API_KEY --stdin ...
--service logos-worker`, the program's stdin holds exactly the value's bytes, and the
result is `ok`. The value appears in no result, error or log line. The operator approves
each push in an OS dialog that names the program, its arguments and the key. The value
can also come from a hidden dialog the operator types or pastes into, with no env file
at all. When mi lacks the config a task needs, its result says which kind is missing.

## Affected users and systems

- Operators who configure mi, and the agents that call it over MCP, HTTP and the CLI.
- `config.py` (new `[commands]` keys), `tools/run_command.py`, `confirm.py`,
  `agent.py` (offering the command, the missing-config hint), `service.py`
  (`list_secrets`), `cli.py` (`mi run`'s prompt, `mi config`), the config template,
  README and THREAT_MODEL.
- External: whatever CLI the operator points a command at. Railway first; `gh`,
  `wrangler` and `vercel` take a value on stdin the same way and get a line in the docs.

## Constraints

- The value never appears in anything returned to the caller: the MCP result, the
  summary, errors, logs. Output stays scrubbed as it is today.
- The model still chooses only arguments. Config decides the program path, which value
  goes in, and which arguments are allowed.
- Nothing becomes reachable unless the operator edits config or approves in a dialog. No
  default command, no default env file.
- `security.agent_envfile_ops` and the egress rules stay unchanged for everything else.
- Stdlib only at runtime; no value in argv.
- This is secret egress: the whole chain, and the operator's approval of the spec before
  it lands.

## Open questions

- How a command reaches a CLI login: a per-command list of home files copied in, or a
  token route made easy. *Settled in the spec: a token. Railway rotates its refresh
  token on every refresh, so a copy of its login file would log the operator out.*
- Whether `confirm` should default on for commands that take an env-file value: only the
  new single-value kind, or the existing whole-file ones too. *Spec F2.*
- Railway's own behaviour in a fresh working directory and HOME. *Settled from its
  source: with a project token, the project comes from the token.*

## Not doing

- Commands that take more than one value on stdin, or a value plus the file.
- A filesystem sandbox for commands (they still run unconfined, as today).
- Changing how a model-chosen argument is matched (`allow_args` stays `re.search`).
- Any change to `[secrets]`, `[envfiles]`, HTTP egress or the env-file operations.
- Creating a service's token from mi: the operator makes it in the service's dashboard.
