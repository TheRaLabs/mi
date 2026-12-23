# Plan: ask for a key

One branch, one PR, one commit per row. [spec.md](./spec.md) has the requirements.

| Commit | Files | Proof |
|---|---|---|
| 1. Store writes and config edits move out of the CLI | new `keyring.py` (locks, item exists/put/delete, append a block, remove a block), `cli.py` calls it | existing `test_cli.py` store tests pass; put/delete against the fake `security` and `secret-tool` |
| 2. K0 live config | `service.py`, `agent.py` (shared lock) | `test_service_reload.py` |
| 3. K1 `request_secret` | new `asking.py`, `confirm.py`, `service.py`, `mcp/protocol.py`, `config.py` | `test_request_secret.py`, `test_mcp.py` |
| 4. K2 rejected keys, `check_secret`, `rotate` | `agent.py`, `service.py`, `cli.py` | `test_rejected.py`, with a local TLS server that answers 401 |
| 5. K3 history and remove | new `history.py`, `envfiles.py`, `tools/run_command.py`, `cli.py` | `test_history.py` |
| 6. K4 `mi commands` | new `presets.py`, `cli.py`, `agent.py` (hint) | `test_presets.py`: each block loads, and the runner refuses any other target |
| 7. K5 fill and why | `envfiles.py`, `tools/run_command.py`, `mcp/protocol.py`, `cli.py` | `test_envfile_fill.py` |
| 8. Docs | README, CHANGELOG, THREAT_MODEL, SECURITY | `test_packaging.py` |

## Risks

- **A value in argv.** macOS `security` takes a value as an argument or from a terminal. mi
  has neither, so it drives `security -i`, whose commands come on stdin, with the value in
  hex. Checked on macOS 27: no terminal needed; a line over 4096 bytes fails, so a value over
  1900 bytes is refused first; a non-ASCII value reads back as hex, so it is refused too.
- **A hostile agent asking.** It can choose the name, the URLs and the reason. The dialog
  shows all three, and the site on its own. It can't change an existing secret's
  destinations, reach another slot, or make a secret model-visible.
- **Two writers of the config.** Every write takes the existing config lock, and checks the
  file as it is at that moment.
- **Removing a block** edits the user's file by text. The result must parse to exactly the
  old config minus that block, or nothing is written.
- **A reload during a task.** The runner is replaced, not changed: the running task keeps its
  config, and the new runner waits on the same lock.
