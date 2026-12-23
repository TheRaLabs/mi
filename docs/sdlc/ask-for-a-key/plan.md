# Plan: ask for a key

One branch, one PR, one commit per row. [spec.md](./spec.md) has the requirements.

| Commit | Files | Proof |
|---|---|---|
| 1. Store writes and config edits move out of the CLI | new `keyring.py` (locks, item exists/put/delete, append a block, remove a block), `cli.py` calls it | existing `test_cli.py` store tests pass; put/delete against the fake `security` and `secret-tool` |
| 2. K0 live config | `service.py`, `agent.py` (shared lock) | `test_service_reload.py` |
| 3. K1 `request_secret` | new `asking.py`, `confirm.py`, `service.py`, `mcp/protocol.py`, `config.py` | `test_request_secret.py`, `test_mcp.py` |
| 4. K2 rejected keys, `check_secret`, `rotate` | `tools/web.py` (a receipt per exchange), `agent.py`, `service.py`, `cli.py` | `test_rejected.py`, with a local TLS server that answers 401 |
| 5. K3 history and remove | new `history.py`, `envfiles.py`, `tools/run_command.py`, `cli.py` | `test_history.py` |
| 6. K4 `mi commands` | new `presets.py`, `cli.py`, `agent.py` (hint) | `test_presets.py`: each block loads, and the runner refuses any other target |
| 7. K5 fill and why | `envfiles.py`, `service.py` (arguments and reason), `tools/run_command.py`, `mcp/protocol.py`, `cli.py` | `test_envfile_fill.py`, through `Dispatcher` |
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
  config. The service holds one task lock across runners, taken before the config is read.

## Cross-model review of this plan (Codex, 2026-12-23): REJECT, nine findings

All nine were checked against the code and held; the spec above has the fixes.

| # | Finding | Fix |
|---|---|---|
| 1 | A queued task kept a removed secret | K0.3: wait, then read the config |
| 2 | A failed append could leave a config that doesn't parse | K0.4 |
| 3 | A 401 after a redirect blamed a secret that wasn't sent there | K2.1: per exchange |
| 4 | A replaced value could be read by the local model | K1.4 `model_visible`, K1.1 |
| 5 | Two secrets on one keychain item: the dialog shows one's destinations | K1.4 `shared_item`, K3.4 |
| 6 | The config could change while the dialog is open | K1.4 `changed_meanwhile` |
| 7 | zenity and kdialog undo the escaping of an agent's reason | K5.4 |
| 8 | `service.py` was missing from commit 7 | the table |
| 9 | K1.5 allowed values the keychain tools can't hold | K1.5 |
