# Ask for a key, replace it, see where it went: spec

**Status:** draft, 2026-12-23. The operator asked for the top five asks from
[claude-code#29910](https://github.com/anthropics/claude-code/issues/29910) and nearby
threads to be found and built. What needs their approval before merge is under "Concerns".

## Where the asks come from

| # | Ask | Who asked |
|---|---|---|
| 1 | The agent asks for a named key; the user types it into a masked prompt that says what, why and where | #29910 (body, tms-remi, ayoajuwon1 phase 1), #90301 (a map of 18 open requests, all missing this), #90505, #114331 |
| 2 | Replace a key that stopped working, and test one without seeing it | #29910 (ayoajuwon1 gap 2, tms-remi) |
| 3 | A list of every write, with a fingerprint, that a non-engineer can review and revoke | #29910 (ayoajuwon1's criteria, alanlin1), offprompt's fingerprint |
| 4 | Put a key on Railway, GitHub, Vercel or Cloudflare without someone technical writing config | #29910 (ayoajuwon1 gap 1, yh928's `push_git_secrets`), #78344, openai/codex#37656; mi's own reply there names this limit |
| 5 | Fill a `.env` from `.env.example`, several keys in one go | #29910 (yh928's `manage_env`), #90505 ("four different API secrets"), #90116 |

Not built, and why: typing the value on a phone or in a cloud session (#32733, #114331)
needs a relay mi doesn't have; Doppler, AWS and GCP stores can't be proven here without
accounts, and a store nobody has called once isn't one we ship.

## Requirements

### K0. A config change takes effect without reconnecting mi

1. `Service` checks the config file (its contents) before each operation and reloads
   it when it changed. Without this, a key removed from the config stays usable in every
   running `mi mcp`, and a command just added can't be used until the agent reconnects.
2. A file that no longer parses fails closed: `needs_user`, `config_error`, with no detail
   from the file. `mi doctor` shows the detail to the user.
3. `[runtime]` and `[server]` still need a restart. A task already running keeps the config
   it started with. One that is waiting its turn doesn't: it reads the config when its turn
   comes, so it can't use a secret removed while it waited.
4. The config file is always replaced whole, so a failed write leaves the old one.

### K1. `request_secret` (MCP)

`{name, reason, urls?, auth?, keep?}`. The value is typed into an OS dialog and never
appears in the result, the log, argv or a prompt.

1. **New name.** `urls` (1 to 3) is required: https only, ASCII only, no credentials, query
   or fragment. `auth` is `bearer` (default) or `header:<Name>`. The secret is injectable in
   the `auth` slot only, and written `model_visible = false`, so `direct` mode doesn't show it
   to the local model either. `name` is lowercased, so `OPENAI_API_KEY`
   works.
2. **The dialog** names the secret, each URL with its site (`evil.io`, so
   `api.openai.com.evil.io` can't pass for OpenAI), how it is sent, where it is kept, and the
   agent's reason, quoted, escaped, marked as the agent's words. It says not to type a
   computer or account password. It shows whole or not at all (P5's rule), and never through
   kdialog. When a key is replaced it lists every URL and command the config gives the key to;
   if that is too long to show, the request is refused with the terminal command.
   **On macOS it opens short** *(amended 2026-12-24, as a command's dialog was in
   push-one-secret P5)*: the key's name, every place an agent proposes, whole, and the warning.
   When a key is replaced the places are the config's (or, for a session key, the URLs already
   approved), so the short view shows three and counts the rest. All of the text above is under Details, the agent's reason only there: it could be
   written to talk the user into typing a password. Linux and Windows show it all at once.
3. **`keep = "keychain"`** (default) stores `keychain://mi/NAME`, reads it back, then appends
   the `[secrets.NAME]` block, under the locks `mi secrets add --store` uses. An existing
   item is never replaced, and an item something else in the config would read is refused
   (`shared_item`), though it doesn't exist yet. If the block can't be added, the item just created is deleted.
   **`keep = "session"`** holds the value in this mi process's memory only, under a reference
   nothing in the config can name.
4. **Existing name.** With a `keychain://SERVICE/ACCOUNT` or session secret, the dialog asks
   for a new value and says it replaces the old one. The destinations are the config's and
   can't be changed: `urls` or `auth` that differ from them are refused (`fixed_in_config`).
   Refused as well, with the terminal command to use instead: a secret the local model may
   read (`model_visible`), and one whose keychain item another secret or a store's unlock
   reference also reads (`shared_item`), since the dialog would show only one's destinations.
   If the config file changed in any way while the dialog was open, nothing is stored
   (`changed_meanwhile`): the user approved what the dialog showed. Any other store is `needs_user`, naming the password manager to change it in; a `NAME.KEY`
   points to `envfile_set`.
5. The value must be 8 to 1900 characters of printable ASCII, whichever way it is kept (what
   the keychain tools hold exactly). It is stored trimmed (a pasted key often brings a space or a newline with it).
6. One dialog at a time (`busy`). Cancelled, timed out, or no dialog: `needs_user`; the last
   one gives the `mi secrets add ... --store` line to run in a terminal.
7. `[security] agent_request_secret = false` turns the tool off and unlists it.

### K2. A key that stopped working

1. Rejection is judged per HTTP exchange, each redirect hop its own: the site that answered,
   the secrets that very request carried, and the status. When one is answered 401 or 403,
   and no later exchange carries the secret to that site and gets a 2xx or 3xx, the result
   has `data.mi.rejected: [{"secret", "site", "status"}]`, beside what else mi observed, where
   the local model can't write. A request with a credential in its `auth` slot is refused for
   that one, not for an address in its body. A result that isn't `ok` says so in one sentence
   and names what renews the key (`request_secret`, `mi secrets rotate`, or the password
   manager it is kept in). The status never changes.
2. `check_secret` (MCP) `{name, url?}` and `mi secrets test NAME --url URL`: mi sends one GET
   with the secret, through the same policy, confirmation and address checks as a task, and
   one without it. The verdict is `rejected` (401 with it, or 403 with it and not without),
   `accepted` (2xx with it; 401, 403 or 404 without), else `unclear`. Only the verdict and the two status codes come
   back, never a body. No model runs.
3. `mi secrets rotate NAME` replaces a `keychain://` secret's value from a terminal.

### K3. `mi history` and `mi secrets remove`

1. Each time a value is stored or handed over to be kept, one line goes to
   `history.jsonl` in mi's state folder (0600): time, who asked (agent or you), what
   (`saved`, `replaced`, `set`, `copied`, `moved`, `sent`), the key's name, where, the
   outcome, and a fingerprint. Covered: K1, `secrets add --store`, `secrets rotate`, every env-file write,
   and each run of a command with `stdin` or `env_file`. For a command, "where" is its
   program and arguments, scrubbed, and whole: a cut line could hide the last one, which is
   where a hostile model would put the real target. Its line is written before the program
   has the value, as `started`, since whoever started mi can kill it during the run; how the
   run ended then replaces that.
2. The fingerprint is 8 hex digits of an HMAC-SHA256 over the value, under a random key made
   per install. So the same value matches wherever it went, under any name (`openai` in the
   keychain, `OPENAI_API_KEY` on Railway), and nobody without this machine's key can test
   guesses. None for a value under 8
   characters. An agent is given it only for a value the user just typed: for a value read
   from a file it would test guesses, which is why `envfile_compare` is off for agents.
3. A write whose history line can't be written still stands, and says so on stderr.
4. `mi secrets remove NAME` deletes the block from the config, only if the file then parses
   to the same config minus that secret; else it changes nothing and says what to do. A
   secret a command uses is refused, naming the command. `--delete-value` also deletes the
   keychain item, unless something else in the config reads it, and asks first. It lists where
   history says the value went, since mi can't take it back from there. `secrets rotate`
   lists the same. Both read the value kept now first, so a key older than the history is
   matched too, and say so when they can't.

### K4. `mi commands add SERVICE KEY`

1. Writes the `[commands]` block for one key on one service: `railway`, `github`, `vercel`,
   `cloudflare`. Default: the value is typed each run (`stdin = { prompt = KEY }`);
   `--from NAME` or `--from ENTRY.KEY` takes it from a configured secret.
2. The key, project, environment and flags are fixed in `args_prefix`. With one target
   (service, repo, worker) nothing is left to the model and any argument is refused; with
   several, the model picks one of them. A `[commands]` key, `arg_count`, says so: 0 or 1.
3. `real_home` is on (the CLI's own login), so `confirm` is as well. The path is the CLI's
   absolute path; a CLI that isn't installed is refused, and so is a script whose `node`
   won't be on the PATH mi gives a command. Login folders set in the environment
   (`XDG_CONFIG_HOME`, `GH_CONFIG_DIR`, `APPDATA`, …) go in `pass_env`.
4. For Railway, `--project` is read from `railway status --json` in the current folder when
   it isn't given. For GitHub the repository is fixed with its host, since mi runs `gh` with
   none of the shell's variables. `--skip-deploys` stays the default, as in the README; `--deploy` lifts it.
5. `--dry-run` prints the block. `mi commands list` and `mi commands remove NAME` go with it.
6. The missing-config hint (P15) names this command for the four services.

### K5. `envfile_fill` and "why" in every value dialog

1. `mi envfile fill FILE --example EXAMPLE` and MCP `envfile_fill {file, example, reason?}`:
   for each key the example has and the file lacks, in order, ask for its value and write it,
   as `set` does with all its guards. At most 20 keys. A cancel stops there. The result lists
   `set` and `still_missing`, and which missing keys have a value in the example. A blank
   value counts as missing (a copied example has them), and an empty answer skips a key.
2. The example's values are never copied for an agent, which may have written that file. On
   the CLI, `--defaults` copies them.
3. It is allowed when `set` is. An example is read by name only.
4. `envfile_set` takes a `reason`, and a command's value dialog shows the task's text, both
   quoted and marked as the agent's words. A dialog that carries an agent's words follows
   K1.2's rules: shown exactly, whole, never through kdialog. (A task can be any length: the
   dialog shows its first 200 characters, and says so.) The file's path is escaped too, since
   an agent may have named the folder. Where only kdialog is there,
   the env-file dialog is shown without the reason.

## Concerns only the operator can settle

- **F1. An agent may propose where a new secret goes.** Until now only the user's config
  could. *Default taken:* yes, with the dialog as the approval, on by default, since the
  alternative people use is pasting the key into the chat. To undo: set
  `agent_request_secret`'s default to false.
- **F2. History records a command's arguments.** mi's event log never holds task data. A list
  of writes without the service name can't be reviewed. *Default taken:* record them,
  scrubbed, in a separate file only the user reads; no MCP tool returns it.
- **F3. Config reload (K0)** makes an edit to the config live at once. A program that can edit
  that file could already run `mi` with it, so this gives it nothing new.

## Done when

- Each requirement has a test that fails when its guard is deleted.
- `request_secret` is run once for real on this Mac: over MCP stdio, the OS dialog, the real
  keychain, a real request to postman-echo.com with a throwaway value, then `rotate`,
  `history` and `remove --delete-value`. The value is in no response, log or argv.
- The GitHub block is run against the real `gh` with `--no-store`, and the Railway block
  against the real CLI's argument parser. Vercel's and Cloudflare's CLIs aren't installed
  here: their flags come from their published source, and the README says so.
- `make test`, `make lint` and `make test-model` pass.
