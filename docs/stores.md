# Where mi can read your keys from: 1Password, Bitwarden and more

mi reads a key from where you keep it: `op://` (1Password), `bw://` (Bitwarden), `kpxc://` (KeePassXC), `keychain://`
(the OS keychain), `pass://`, `dotenv://` (a file) or a store of your own. [Configuration](configuration.md) has each one's line, and
[Use 1Password or Bitwarden keys in Claude Code](1password-bitwarden.md) goes through both step by step.

## Bitwarden

Add a Bitwarden secret like any other. The field is `password`, `username`, `totp`,
`notes`, `uri` or a custom field's name:

```bash
mi secrets add github --bw bw://GitHub/password --url https://api.github.com/
mi secrets test github
```

`bw` answers only when the vault is unlocked, which means a session key in `BW_SESSION`.
The MCP server your agent starts (`mi mcp`) has no terminal to run `bw unlock` in, so
until it has a session key every `bw://` secret fails with `store_locked`. Give mi the
key in one of these ways, best first:

1. **`session_ref`.** Keep the key in another store and point
   `[stores.bitwarden] session_ref` at it. For each `bw` call, mi fetches the key and
   hands it to `bw` as `BW_SESSION` in the environment, never on the command line. mi
   wipes its copy afterwards. On macOS (`printf` is a shell builtin, so the key never
   appears in a process list):

   ```bash
   key=$(bw unlock --raw) && printf '%s\n%s\n' "$key" "$key" | security add-generic-password -U -s mi -a bw-session -w; unset key
   ```

   On Linux, `bw unlock --raw | secret-tool store --label "mi bw session" service mi account bw-session`.
   Then set:

   ```toml
   [stores.bitwarden]
   session_ref = "keychain://mi/bw-session"
   ```

   The key stays valid until `bw lock`, `bw logout` or the next `bw unlock`. After any of them, mi reports
   `store_locked`; run the command again to store a fresh key. While the key is valid,
   anyone who can read it can open your vault with bw's local data, so guard it like a
   password. `session_ref` must point at a store that needs no unlock reference of its
   own (such as `op://`, `keychain://` or `pass://`; `dotenv://` works too, but the key then
   sits in a plain-text file), not at `bw://` or at a KeePassXC database with a
   `password_ref`. With `session_ref` set, mi never falls back to a `BW_SESSION`
   it inherited.
2. **`BW_SESSION` in the MCP server's environment.** Add it to the `env` of mi's entry in
   your agent's MCP config. This is weaker. The key then sits in plain text in that file
   (for Claude Code, `~/.claude.json`), and the entry goes stale at the next `bw lock`.
3. **A shell.** `mi run` and `mi serve`, started from a terminal where you ran
   `export BW_SESSION=$(bw unlock --raw)`, inherit the key and need nothing else.

`bw` reads its local copy of the vault, so run `bw sync` after you change an item in
another Bitwarden app.

## Any other store

mi can read a secret from any store whose command prints one value. For six of them it writes the
config itself. Sign in to the tool first, then:

```bash
mi stores add vault --address https://vault.example.com
mi secrets add myapp --ref 'vault://secret/myapp#api_key' --url https://api.example.com/
mi secrets test myapp        # runs it once, and shows only how long the value is
```

| `mi stores add` | A reference | Checked how |
|---|---|---|
| `vault --address URL` | `vault://secret/myapp#api_key` (KV secrets) | fetched from a real Vault server |
| `gopass` | `gopass://web/github` (the first line) | fetched from a real gopass store |
| `aws [--region R] [--profile P]` | `aws://prod/myapp`, or `aws://prod/db#password` for one field of a JSON secret | **not against AWS**: the `aws` command was run with a stand-in for its server |
| `gcloud [--project P]` | `gcloud://api-key`, or `gcloud://db#password` for one field of a JSON secret | **not against Google Cloud**: the `gcloud` command was run with a stand-in for its server |
| `doppler --project P --config C` | `doppler://API_KEY` | **not run**: written from Doppler's docs |
| `infisical --project-id ID --env E` | `infisical:///#API_KEY`, or `infisical:///backend#API_KEY` for a folder | **not run**: written from Infisical's docs |

`mi stores add` says so when it adds one that hasn't been run against the real service. `mi secrets
test` is the check to do before you rely on it. `--name` gives a store another name, for a second
server or project, and `--dry-run` only prints the block.

**For any other tool,** write the block yourself. This one uses the login of the GitHub CLI:

```toml
[stores.command.gh]
argv = ["/opt/homebrew/bin/gh", "auth", "token", "--hostname", "{path}"]
real_home = true

[secrets.github]
ref = "gh://github.com"
allow_urls = ["https://api.github.com/"]
```

- **`{path}` and `{field}`** are filled in from `ref = "NAME://path#field"`, each inside one argument.
  No shell reads them, and neither may start with `-` where it starts an argument, since the program
  would take it for an option.
- **The value** is what the program prints, less one final newline, so a key of several lines stays
  whole. An exit code other than 0, no output, or more than 64 KiB is an error. It names the store
  and the exit code, never the program's words: run the command in a terminal to see those.
- **It can't ask you anything.** It has no input or terminal, and is stopped after `timeout_seconds`.
  Sign in to it yourself first.
- **It starts in an empty folder, without mi's environment.** An agent usually starts mi, so a
  variable or a project file it has could point the program at another server. Name the variables it
  needs in `pass_env`, and give it `real_home = true` if its login is in your home folder. That
  gives it every other login there too, as for a [command](env-files.md#commands-that-take-one-value).
- **Never put a key in `argv`:** every program on the machine can read it there.
- **mi only reads.** To change a value, change it in the store. No agent can add a store or a
  reference: `request_secret` keeps what you type in your keychain, or in memory.
- **On Windows** the program must be an `.exe`. `gcloud` is a `.cmd` file there, which mi doesn't run.

`[stores.bitwarden] session_ref` and `[stores.keepassxc] password_ref` can name such a store too.
