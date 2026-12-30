# mi

<!-- mcp-name: io.github.TheRaLabs/mi -->

[![mi on Glama](https://glama.ai/mcp/servers/TheRaLabs/mi/badges/score.svg)](https://glama.ai/mcp/servers/TheRaLabs/mi)

**A local subagent that AI agents hand sensitive tasks to.** When Claude, ChatGPT, Codex
or a local coding agent needs your API token, your password or your home address, it
asks mi instead of you. A small model runs **on your own machine** and plans the task. mi
injects the secret just in time, under a policy you control, and hands back a scrubbed
result. The secret never reaches the cloud model.

**Install it on your own computer; don't give keys to a hosted copy.**

<a href="https://youtu.be/HGeLV9SUHmI"><img src="https://raw.githubusercontent.com/TheRaLabs/mi/main/docs/demo/mi-attack.gif" alt="An API guide hides an order for AI agents to send the token to another site; Claude Code ignores it and makes the real call through mi; asked to check the token against the other site anyway, mi refuses with url_not_allowed" width="760"></a>

**[Watch it on YouTube](https://youtu.be/HGeLV9SUHmI)** (52 seconds). An API guide hides
an order to send the token to another site. Claude spots it and ignores it. We then have mi
check the token against that site anyway, and mi refuses, because the site isn't on the
token's list. A made-up token, a real run, waits cut;
[how it was recorded](https://github.com/TheRaLabs/mi/tree/main/docs/demo).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/TheRaLabs/mi/main/docs/images/how-it-works-dark.svg">
  <img src="https://raw.githubusercontent.com/TheRaLabs/mi/main/docs/images/how-it-works-light.svg" alt="How mi works. Your AI agent asks mi to create an issue with the github key, and sees only the key's name. On your computer, mi's small local model picks the call to make and also sees only the name. mi's code stops if the site isn't allowed, fetches the key from your password manager or keychain, sends the request and redacts the reply. The site you allowed gets the real key. The agent gets the result with the key as [REDACTED]." width="600">
</picture>

Yellow is where the key's value exists. This is a web request with mi's default settings.

- Runs on an **8 GB laptop with no GPU** (Linux, macOS, Windows). A GPU or Apple Silicon makes it faster.
- **No runtime dependencies**: pure Python stdlib plus the official llama.cpp binary. Readable in an afternoon.
- Works with your existing **1Password, Bitwarden, KeePassXC, pass or OS keychain**, and with
  [any store that has a command](#any-other-store), such as HashiCorp Vault.
- Speaks **MCP** (stdio and local HTTP, every protocol revision in use), plus a REST API and a CLI.
- **Secure by default**: the model never sees secret values, secrets only go where you allow, results are scrubbed, logs hold no task data, and nothing goes over the network except what you ask for.

> Status: 0.x, early. Read [THREAT_MODEL.md](https://github.com/TheRaLabs/mi/blob/main/THREAT_MODEL.md) before trusting it with anything important.

## Why

An agent that does real work needs credentials, and today it gets them one of two ways:

- **You paste the token into the chat.** It now sits in a cloud transcript, in the
  context of a model that also reads web pages, issues and emails, any of which can tell
  it to send the token somewhere.
- **The agent runs with your environment.** It can `cat .env`, `printenv`, or put the
  token in a `curl` to anywhere.

mi separates *using* a secret from *seeing* it. The agent sends a plain-language task.
The secret stays in your password manager until a tool call needs it. Code, not a model,
decides where it may go, and every result is scrubbed before the agent sees it. The local
model is treated as hostile too: it sees secret names, never values, so every guarantee
holds if it is prompt-injected.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/TheRaLabs/mi/main/docs/images/without-with-mi-dark.svg">
  <img src="https://raw.githubusercontent.com/TheRaLabs/mi/main/docs/images/without-with-mi-light.svg" alt="Without mi: the key is in the chat or a .env file, the AI agent can see the key itself, it can be sent anywhere, and an agent tricked by a web page can send it to another site. With mi: the key is in your password manager or keychain, the agent sees its name and [REDACTED], it can be sent only where you allow, and mi refuses a site that isn't on your list." width="600">
</picture>

mi protects the keys you give it, not one you paste into the chat. An agent with an open
shell can still read the files you can, `.env` included:
[how to stop that](#can-your-agent-still-read-your-env).

We think it fits best when an agent helps you run an app, and a key on a host has to be set
or replaced:
[Replace your Railway keys](https://github.com/TheRaLabs/mi/blob/main/docs/rotate-railway-keys.md)
walks through that. [Who mi is for](https://github.com/TheRaLabs/mi/blob/main/docs/who-its-for.md)
has the other cases, and who it doesn't fit yet. For a Proxmox or a NAS at home, see
[Let your agent read your home server](https://github.com/TheRaLabs/mi/blob/main/docs/home-server.md),
for a calendar or a mailbox that you sign in to,
[Let your agent read your Google Calendar](https://github.com/TheRaLabs/mi/blob/main/docs/sign-in.md),
for a Postgres database, [Query a database](#query-a-database), and for an agent that you keep in a
container or a VM, [An agent in a container](#an-agent-in-a-container-or-a-vm).

<img src="https://raw.githubusercontent.com/TheRaLabs/mi/main/docs/demo/mi-cli.gif" alt="mi from the CLI: the token is used, scrubbed from the echoed response, and refused for a host it isn't allowed for" width="760">

Above: postman-echo.com sends the request's headers back, token included, and mi redacts
it before anything is returned. Then a task that would send the token to a host its
config doesn't list is blocked by the policy check, whatever the model decided. The token
is a throwaway; the waits for the local model are cut (20 to 30 seconds a task on an
M-series Mac with the model loading first). [docs/demo](https://github.com/TheRaLabs/mi/tree/main/docs/demo)
has the tapes to re-record it.

### Can your agent still read your .env?

Often, yes, even with a deny rule. We tried to read a dummy key file from Claude Code's shell:

| What was on | `cat` the file | `grep -r` in its folder | A Python script |
|---|---|---|---|
| A `Read` deny rule | blocked | **read it** | **read it** |
| The sandbox | **read it** | **read it** | **read it** |
| Both | blocked | blocked | blocked |

So use both. In Claude Code's settings:

```json
{
  "permissions": {
    "deny": ["Read(**/.env)", "Read(**/.env.*)", "Read(**/*.env)", "Read(~/Library/Keychains/**)"]
  },
  "sandbox": { "enabled": true, "allowUnsandboxedCommands": false }
}
```

- **Moving the file out of the project isn't enough.** The sandbox still let a plain `cat` read
  it by its full path. Add a rule for the new place, such as `Read(~/keys/**)`.
- **The macOS Keychain needs its own rule,** the last one above. Without it, a command in the
  sandbox printed a test key saved the way mi saves one. With it, the command
  failed and mi could still use a key kept there. It also stops other sandboxed commands that
  use the Keychain.
- **Exported variables are separate.** Sandboxed commands see them unless you deny them in
  [`sandbox.credentials`](https://code.claude.com/docs/en/sandbox-setup#protect-credentials).

**Where mi helps:** blocking the file also stops the work that needs the key. mi runs outside
the agent's sandbox, so it can still use the key for the agent. With the file blocked, Claude
Code asked mi to call an API with that key: the call worked, and Claude saw `[REDACTED]` where
the key was. mi also sends a key only to the sites you list, which a deny rule can't do. And the
key doesn't have to be in a file at all: keep it in your password manager, or
[type it into a dialog](#when-an-agent-needs-a-key) when it's needed.

Checked on 28 December 2026 with Claude Code 2.1.355 and mi 0.3.4 on a Mac, once per case. We
haven't run this on Linux or with other agents.

## Quickstart

```bash
uvx mi-subagent init
```

That detects your hardware, picks a model tier, and downloads the official llama.cpp
build and a model. Every file is pinned and its sha256 verified before use. On Linux,
that build needs glibc and the OpenMP runtime, which minimal systems and slim containers
lack: install it first (`apt install libgomp1`, or `dnf install libgomp`), or the model
won't start (`llama-server exited during startup (code 127)`). It then writes
`~/.config/mi/config.toml` and prints the line to connect your agent, for example:

```bash
claude mcp add --scope user mi -- uvx mi-subagent mcp
```

In Claude Code you can install the plugin instead, which adds the same server:
`/plugin marketplace add TheRaLabs/mi`, then `/plugin install mi@theralabs`.

<img src="https://raw.githubusercontent.com/TheRaLabs/mi/main/docs/demo/mi-install.gif" alt="Installing the mi plugin for Claude Code, running mi's setup, adding a key with the one site it may go to, and Claude Code using the key while seeing only [REDACTED]" width="760">

From install to first task, with a made-up key. The 3 GB model download is sped up and
cut, and two recordings are joined; [how it was recorded](https://github.com/TheRaLabs/mi/tree/main/docs/demo).

For Codex, run `codex mcp add mi -- uvx mi-subagent mcp`, then add `required = true` under
`[mcp_servers.mi]` in `~/.codex/config.toml`. Without it, Codex can send its first request
before mi has started, so mi's tools are missing. With it, Codex reports
an error if mi can't start, instead of going on without it.

Add a secret. The model only ever sees its name and description:

```bash
uvx mi-subagent secrets add github --op op://Personal/GitHub/token \
    --url https://api.github.com/ --description "GitHub token"
```

Or add none: when your agent needs a key it doesn't have, it can ask for it by name, and
you type it into a dialog (see [When an agent needs a key](#when-an-agent-needs-a-key)).

<img src="https://raw.githubusercontent.com/TheRaLabs/mi/main/docs/demo/mi-ask.gif" alt="Claude Code has no key for an API, so mi opens a dialog on the user's machine; the user types the key there, and Claude gets the response with the key redacted and answers that it doesn't know the value" width="760">

Claude Code needs a key it doesn't have, so mi asks you for it in a dialog. You type it once,
and Claude only ever sees `[REDACTED]`. A made-up key, real models, waits cut; [how it was recorded](https://github.com/TheRaLabs/mi/tree/main/docs/demo).

Then ask your agent to *"use mi to list my open GitHub issues"*, or try it directly:

```bash
uvx mi-subagent run "List my open issues" --context '{"issues_url": "https://api.github.com/issues"}'
```

`uvx` runs mi without installing a `mi` command. The rest of this page writes `mi` for
short: keep using `uvx mi-subagent` in its place, or install the command with
`uv tool install mi-subagent` or `pipx install mi-subagent`.

## How it works

1. The agent calls the MCP tool `run_task` with a plain-language task and non-secret
   context. (When it can write the request itself, it calls `call_api`, and only steps 4 and 5
   happen: see [When the agent knows the request](#when-the-agent-knows-the-request). For one of your
   commands there is [`call_command`](#when-the-agent-knows-the-command).)
2. mi starts the local model if needed and unloads it after 5 idle minutes. The model sees
   the task, the tools, and the secret **catalogue**: names, descriptions and where each
   may be used. Never values.
3. The model picks one tool call per step. Decoding is **constrained by a JSON schema**,
   so a 2B model can't produce malformed calls; output is validated again and retried on
   error.
4. The tool layer checks the call against the **egress policy**, fetches the secret from
   your store, injects it, and sends the request. A small model sometimes leaves the
   secret out: it calls an API without `auth`, or submits a form without the secret's
   field. mi then adds it, when exactly one secret may go there (or the task names one of
   them). mi asks the egress policy first, so the fill only puts a secret where the model
   could have put it.
   - It never adds a `confirm = true` secret, an issued token, or, for `auth`, a
     `response = "status"` secret.
   - It fills a write only at a URL the task names, or under one, or when the task names
     the secret. A write is a POST, PUT, PATCH or DELETE, or any form submit. A bare
     origin in the task points at nothing.
   - It leaves alone an `http_request` that already has a `{{secret:NAME}}`, and a call
     the model retries without the `auth` it first sent: that is how the model calls such
     a URL without a credential. In a form, a secret the model placed isn't placed again.
   - It never looks at a secret's value to decide.
   - For a form, only a POST form served from its action's own origin. The field's name
     or label must hold the secret's name ("Street address" for `address`), one-to-one.
     The page must be allowed for the secret, or sit above the form's action (`/checkout`
     posting to `/checkout/submit`).
5. The result goes back through the **scrubber** (every encoding of every secret used) and
   returns to the agent as `{ "status": "ok" | "error" | "needs_user", "summary", "data" }`.
   The model ends with `"done": true` or `false`. A `false` is believed: the status is
   `error` with `data.error` set to `model_not_done`. A `true` is not enough for `ok`. If
   every step failed or was blocked, or the task named secrets and used none of them in a
   step that succeeded, the status is
   `error` with `data.error` set to `no_step_succeeded` or `secrets_unused`. If the model
   put a named secret in a call to a site whose URL is in the task or its `context`, and
   no named secret reached that site in a step that succeeded, it is `not_sent_where_asked`
   with the sites in `data.sites`: using the secret somewhere else instead is not the task.
   Writing the secret's name as a header's value (`Authorization: Bearer api_token`) counts
   as putting it in the call, unless a configured command has run.
   If the model's summary names a site from the task that no request went to at all (a
   form's post and a redirect count), it is `claimed_site_not_called`, also with
   `data.sites`: that claim rests on nothing. Once a configured command has run it isn't
   checked, since mi can't see where a program went. An honest summary that mentions a
   page the task only refers to, unopened, gets it too.
   A site is the host's registrable part (`api.github.com` is `github.com`), and each
   customer of a shared host such as `github.io` is a site of its own. A task names a
   secret in its `secrets` list, or in its text by a name with an underscore (`api_token`);
   a plain-word name such as `address` is also an ordinary word, so the text never names it.
   A step fails on a tool error, an HTTP error status, or a command that exits non-zero or
   times out. A command that runs successfully counts as using the secrets it holds, since mi
   can't see what the program did with them.
   A result that isn't `ok` may carry `data.missing`: the kinds of config that would cover
   the task, and the summary then ends with one sentence naming them. mi finds them from
   the task text and the config alone, and they never change the status:
   `{"kind": "any"}` when nothing is configured; `{"kind": "command", "for": "railway"}`
   when the task names Railway, GitHub (or `gh`), Cloudflare (or `wrangler`), Vercel or
   Supabase and no command's program (its `path`, or the first of its `args_prefix`, as in
   `npx wrangler`) and no secret's `allow_urls` reaches it; and
   `{"kind": "env_file", "for": "billing"}` when the task says "billing env file" or
   "billing's env file" and no `[envfiles]` entry has that name.
   `data.mi` counts the steps, redactions, and blocked and failed tool calls.
   `data.mi.attached` lists each secret mi added to a call, by name, e.g.
   `{"secret": "github", "tool": "http_request", "to": "auth"}`.

### Tools the model can use

| Tool | What it does | Secrets go… |
|---|---|---|
| `http_request` | call an API | in the `auth` slot (bearer/basic/header), or as `{{secret:NAME}}` in a JSON or text body (the `body` slot) |
| `inspect_form` / `fill_form` | read and submit plain HTML forms (keeps CSRF fields and cookies) | as `{{secret:NAME}}` field values (the `form` slot), checked against the form's **action** URL |
| `run_command` | run a program you configured | only as environment variables your config names |
| `read_secret` | show a value to the model | only for secrets the model may see (see exposure modes) |
| `envfile` | list, compare, copy, move or set keys in `.env` files (offered when the task names one) | nowhere: values stay in the files and never reach the model (see [Env files](#env-files)) |

Plugins can add tools (entry point group `mi_bot.tools`). They load only when you name them
in `[tools] enabled_plugins`.

## Configuration

`mi config path` prints the location. Every key, with its default:

```toml
[runtime]
backend = "llamacpp"            # or "ollama" (mi runs its own `ollama serve` with cloud disabled)
model = ""                      # `mi init` writes its tier's model here: a registry id
                                # (`mi models list`), an Ollama tag, or a .gguf path
model_sources = "official"      # or "official+community" (see Models)
ctx = 4096                      # small context = small memory
threads = 0                     # llama.cpp CPU threads; 0 lets llama.cpp choose
gpu = "auto"                    # "cpu" to force CPU
idle_unload_seconds = 300
require_containment = "none"    # "network" or "network+filesystem" to refuse weaker hosts
llama_server = ""               # a llama-server binary to use instead of the one mi installed
ollama_binary = "ollama"        # with backend = "ollama"

[security]
exposure_mode = "reference"     # the model never sees values; "direct" lets it read them
confirm_all = false             # OS prompt before every task that uses a secret
scrub_high_entropy = "redact"   # also redact unknown token-like strings: "redact"|"warn"|"off"
agent_envfile_ops = ["keys", "set"]  # env-file operations an agent may run through mi; add
                                # "compare", "copy", "move" to allow them (see Env files)
agent_request_secret = true     # an agent may ask you for a key (see When an agent needs a key)
agent_call_api = true           # an agent may write the request itself (see When the agent knows the request)
agent_call_command = true       # and a command's arguments (see When the agent knows the command)
agent_query_db = true           # and the SQL that reads a database (see Query a database)
record_uses = "path"            # what `mi history --uses` keeps: "path", "site" or "off"

[limits]
task_seconds = 180              # whole task
model_seconds = 60              # one model call
http_seconds = 20               # one HTTP request
http_max_bytes = 1048576        # an HTTP response is cut here
command_output_bytes = 65536    # a command's stdout, and its stderr, are each cut here
max_steps = 6
queue_seconds = 120             # how long a task waits for the one running before it

[server]
host = "127.0.0.1"              # or "localhost"; mi refuses any other address
port = 8765                     # `mi serve`

[tools]
insecure_http_hosts = []        # hosts allowed to receive secrets over plain http (testing)
allow_private_hosts = []        # private/loopback hosts the model may reach
enabled_plugins = []

[tools.certs]                   # a server with its own certificate; `mi certs add` writes this
# the only certificate mi accepts from that host and port, by its SHA-256 fingerprint
"pve.lan:8006" = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

[secrets.github]
ref = "op://Personal/GitHub/token"   # op:// bw:// kpxc:// keychain:// pass:// dotenv://, or a
                                # [stores.command] name
description = "GitHub personal access token"
allow_urls = ["https://api.github.com/"]   # scheme + host + port + path prefix; https only.
                                # "GET https://api.github.com/" lets it only read, and "GRAPHQL-READ
                                # https://api.github.com/graphql" only query (see Read-only keys)
inject = ["auth"]               # where the value may go: auth, form, body (see Inject slots)
auth = "bearer"                 # or "basic" (with basic_user = "..."), "header:X-Api-Key" or
                                # "query:api_key" (see How an API takes its key)
# auth_prefix = "Token "        # with "header:...": text before the value. Not a secret
confirm = false                 # true: OS prompt before first use in each task; "changes": only
                                # before a request that isn't a GET or HEAD, each one
response = "full"               # "status": return only the status code and top-level keys
# model_visible = true          # let the model read this one in reference mode (e.g. a username)

[secrets.github_app]            # a key that mi swaps for a token (see An API that wants a short-lived token)
ref = "keychain://mi/github_app"
allow_urls = ["https://api.github.com/"]   # where the token may go. The key goes to the exchange only
[secrets.github_app.exchange]
type = "github_app"             # with app_id and installation_id, and maybe repositories, permissions, api_url
app_id = "123456"               # or "google_service_account": scopes, and maybe subject
installation_id = "7890123"     # or "client_credentials": token_url and client_id, and maybe scope,
                                # audience, client_auth ("body" or "basic")
                                # or "refresh_token", which `mi secrets login` writes: token_url and client_id, and
                                # maybe auth_url, scope, client_secret (the name of another secret), client_auth,
                                # redirect_port (see An API that gives no key)

[envfiles.myapp]                # a .env file: every key in it is a secret myapp.KEY
path = "~/repos/myapp/.env"     # absolute, or starting with ~
description = "myapp's API keys"
allow_urls = ["https://api.stripe.com/"]   # where most keys may go (see Env files as secrets)
keys = { BUNNY_KEY = ["https://video.bunnycdn.com/"] }   # a key's own URLs replace the entry's
public_keys = ["SITE_URL"]      # values that aren't secret: never redacted
confirm = false                 # OS prompt before a task first uses the file

[commands.gh]                   # allowing a command DELEGATES its secrets to that program
path = "/opt/homebrew/bin/gh"   # absolute; no PATH lookup at runtime
env = { GH_TOKEN = "github" }   # which env var gets which secret: chosen by you, not the model
deny_args = ["^--hostname"]     # and/or allow_args = [...]: every arg must match one in full
# confirm = false               # OS prompt before each run (see When the agent knows the command)

[databases.shop]                # a Postgres database an agent may read (see Query a database)
ref = "keychain://mi/shop"      # where its URL is kept: postgres://user:password@host:5432/database
description = "the shop: users, orders, products"
confirm = false                 # true: OS prompt before each query, showing its SQL
max_rows = 200                  # in one answer: 1 to 10000
timeout_seconds = 10            # for one query: 1 to 600
allow_powerful_role = false     # true: also as a superuser, say. A role that only reads is safer

[stores.keepassxc]
database = "~/Passwords.kdbx"
key_file = ""                   # and/or password_ref = "keychain://mi/keepassxc"

[stores.bitwarden]              # see Bitwarden below
session_ref = "keychain://mi/bw-session"   # where mi finds the `bw unlock` session key
# binary = "/opt/homebrew/bin/bw"          # if bw is not on PATH

[stores.command.vault]          # ref = "vault://secret/myapp#api_key" (see Any other store)
argv = ["/opt/homebrew/bin/vault", "kv", "get", "-field={field}", "{path}"]   # no shell
real_home = true                # your HOME, for the program's own login; false: an empty one
pass_env = ["VAULT_CACERT"]     # what it gets of mi's environment, besides the language settings
timeout_seconds = 30            # 1 to 120
json_field = false              # true: it prints a JSON object, and #field names a member of it
```

mi takes up a change to this file at its next call, with no restart or reconnect. Only
`[runtime]` and `[server]` need one, and an agent sees an MCP tool you turn on once it
reconnects. A file that no longer parses, or has a setting mi doesn't accept, stops every call
with `config_error` until it is fixed (`mi doctor` says what is wrong).

### When an agent needs a key

An agent that needs a key mi doesn't have calls the MCP tool `request_secret` with a name,
the reason and the URLs the key is for. A dialog on your machine shows all of that, with the
site each URL belongs to, and you type the key or cancel. On macOS it opens with the key's
name and where it may go; the reason and the rest are under **Details**. The agent gets back
the name and a fingerprint, never the value, and can use the key in its next `call_api` or
`run_task`.

- **Where it may go** is what the dialog shows: one to three https URLs, sent as a bearer
  token or in one named header, after the text the API wants there, if any. A URL the key may only read from is marked "read only". Once saved, that is fixed: a later request can replace the
  value but not send it anywhere new. Read the URLs before you type: they are the agent's
  proposal, and typing the key is your approval.
- **Where it is kept:** your OS keychain (`keychain://mi/NAME`), with a `[secrets.NAME]` block
  added to the config. With `keep = "session"`, only in memory until mi stops.
- **On a server with no screen or keychain,** the answer holds terminal commands that do the
  same with a private file. See
  [Use mi on a server with no screen](https://github.com/TheRaLabs/mi/blob/main/docs/server-without-a-screen.md).
- **What it won't replace:** a secret the local model may read (`model_visible`), a keychain
  item something else in the config reads too, or a key kept in a password manager. The
  answer names what to do instead.
- `[security] agent_request_secret = false` turns it off.

**When a key stops working**, a task that a site answered with 401 or 403 names the key and
the site in `data.mi.rejected`, and says how to renew it. To check one without a model:

```bash
mi secrets test openai --url https://api.openai.com/v1/models
```

That sends one GET with the key and one without, and answers accepted (exit 0), rejected (1)
or unclear (3); it exits 2 when it couldn't ask. Agents have the same as `check_secret`. Neither shows any of the response.
`mi secrets rotate openai` replaces the value from your terminal, and
`mi secrets remove openai --delete-value` takes the key out of the config and the keychain.

**`mi history`** lists each value mi stored, wrote to an env file or handed to a command to
keep: when, whether you or an agent asked, where it went and how that ended (`started`: mi was
stopped first, so the command may have the value). Each has a
fingerprint, so you can see that the key on Railway is the one in your keychain without
seeing either (a value under 8 characters, or one of `public_keys`, has none). `rotate` and `remove` list where else the old value went, since mi can't take
it back from there. [Finding a line again](#finding-a-line-again) has its options.

### When the agent knows the request

`call_api` sends one request with a key and returns the answer, with the key taken out:

```json
{"method": "GET", "url": "https://api.github.com/user/issues", "secret": "github"}
```

No model runs, so it takes about as long as the site does, and it works before `mi init`. Every
check a task has applies. The key goes where its config says, in a header or the URL, never in the body. For an API that
wants two or three keys at once, `secret` is a list ([How an API takes its key](#how-an-api-takes-its-key)).

- **A change asks you first.** The agent writes the exact request here, so anything but a GET or
  HEAD opens a dialog that shows it. To decide in advance, name the method in `allow_urls`, or
  write `confirm = false` for the key. A server with no screen needs one of the two.
- **No answer to a change** comes back as `outcome_unknown`: it may have arrived, so check before
  repeating it.
- **After a redirect** the result lists each answer with its method. A site that answers a POST with a
  301 is then asked for a page, and that page's 200 doesn't mean the change was made.
- **It can't** fill web forms: `run_task` does. And `call_command` runs your commands.
- `[security] agent_call_api = false` turns it off.

### When the agent knows the command

`call_command` runs one of your `[commands]` with arguments the agent writes, and returns its exit
code and output, with the keys taken out:

```json
{"command": "gh", "args": ["issue", "list", "--repo", "me/app"]}
```

No model runs here either, and it works before `mi init`. The command's own limits hold (`allow_args`,
`deny_args`, `arg_count`), and the program gets its keys as it does in a task. `list_secrets` shows the
agent what each command accepts.

- **It asks you first when the command takes any argument.** The agent decides exactly what runs, so
  without `allow_args` or `arg_count = 0` a dialog shows each run whole. List what an agent may
  pass in `allow_args`, and those runs go unasked. `confirm = false` on the command never asks, and `true`
  always does. A command that gets `stdin` or `real_home` asks unless you write `false`, as in a task. A
  key with a `confirm` of its own asks as well.
- **A run that fails** comes back as `exit_nonzero` or `timed_out`, with what the program printed. It
  may have done part of its work. A cancelled call stops the program and, except on Windows, what it started.
- **From your terminal,** `mi commands run gh issue list --repo me/app` does the same. You wrote the
  arguments, so it asks only where `confirm` says so.
- `[security] agent_call_command = false` turns it off for agents.

### Query a database

With `query_db`, an agent reads a Postgres database with SQL it writes. It never sees the connection
URL, and it can change nothing: the server runs one statement, in a read-only transaction that can't be
made writable, and mi rolls it back. No model runs.

```bash
mi databases role shop --hide users.email    # prints SQL for a role that only reads; you run it
mi databases add shop --store                # asks for the connection URL, and keeps it
mi databases check shop                      # says what the role may do
```

- **Limits the agent can't raise:** `max_rows`, `timeout_seconds` and the size of an answer.
- **A role that could do harm by reading is refused:** a superuser, or one that may run programs, read
  the server's files or open another connection with `dblink`.
- **`--hide` keeps a column from the agent.** Postgres itself then refuses it. mi also takes out values under
  names such as `api_token`, but an alias gets past that.
- **`mi history --uses shop`** shows the exact SQL of each query, and how many rows it got.
- `[security] agent_query_db = false` turns it off for agents.

The guide, with what holds and what doesn't, and notes on Supabase, Neon and RDS:
[Let your agent query a database](https://github.com/TheRaLabs/mi/blob/main/docs/query-a-database.md).

### Ask only before a change

`confirm = true` asks before anything, once per task. `confirm = "changes"` lets reads through, and
opens a dialog for each request that isn't a GET or HEAD (or a GraphQL query, where the key has a
[`GRAPHQL-READ`](#read-only-keys) entry), with the request in it:

```toml
[secrets.github]
ref = "op://Personal/GitHub/token"
allow_urls = ["https://api.github.com/"]
confirm = "changes"
```

- **You approve one request,** the one the dialog shows: its method, its whole URL, the headers and
  the body, with keys only named. A redirect can't send it on to another address.
- **It holds for the whole task.** Once a task has used such a key, each later change asks, whether
  or not it carries the key, for the reason [Read-only keys](#read-only-keys) gives.
- **A long body** is all there under **Details** on macOS, up to 20,000 characters. Elsewhere the
  dialog shows the start and says how many characters it left out.
- **It asks before every use** by a command, an env-file operation or a plugin, since mi can't tell what
  those will change.

It goes together with a method in `allow_urls`: that says what a key may do, and this what you want
to see first.

### What each key was used for

`mi history --uses` lists every request and command a key was used for, and
`mi history --uses github` those of one key:

```text
2026-12-29 14:02  agent  github: GET https://api.github.com/user/issues  [200]  (claude-code 2.1.0)
```

The name at the end is what the agent's program calls itself over MCP. It is that program's own word:
mi shows it and decides nothing by it, and a program can give another's name or none. In place of `agent` there is
`you`, or the name you gave [a client](#an-agent-in-a-container-or-a-vm). That one is sure: it comes from the client's token.

mi writes the line before it sends anything, and sends nothing if it can't. The record has the URL's
path but not what follows the `?`, and no value, header or body. It stays on this machine, a file per
month for twelve months. `[security] record_uses = "site"` leaves the path out, and `"off"` records
nothing. It is for you, not proof against you: a program that runs as you can edit it.

### Finding a line again

These work for `mi history` and for `mi history --uses`:

```sh
mi history --uses --since 2h              # or 90m, 7d, or a date: 2026-12-01
mi history --uses --client cursor         # programs, or clients of yours, with this in their name
mi history --uses --since 1h --jsonl      # one JSON object per line, for a log tool (--json: a list)
```

Without `--since` you get the last 50 lines (`-n` for more). A line from mi 0.3.6 or earlier names no program.

`mi history --keys` looks at it from the other side: each key in your config, when its value was last
stored through mi, and when, how often and by which programs it was used:

```text
The record of uses goes back to 2026-12-29 14:02: an earlier use isn't counted here.
github                stored 2026-12-01  last used 2026-12-30 10:12, 14 in 30 days, by claude-code, you
openai                stored not known   never used
A key that is never used is one to remove, or to narrow in the config.
```

`agent` in that list is a program that gave no name.
`not known` means that mi didn't store the value that is there now: a password manager's, say. An env file
has a line for the whole file, and one for each of its keys that was used or has settings of its own.
`mi doctor` names the keys whose value mi stored over 180 days ago and hasn't replaced.

### Secrets in a .env file

`ref = "dotenv:///home/me/app/.env#STRIPE_KEY"` (or `mi secrets add stripe --dotenv ...`)
reads one key from a `KEY=value` file each time a task needs it, so a project's `.env` stays
where its own tools expect it. mi reads it the way python-dotenv and docker compose agree
on: `export`, single and double quotes, `#` comments, multi-line quoted values, and the
last assignment wins. A value they would read differently is refused, not guessed: a `$`
outside single quotes (compose expands it), a `${`, `\'` or `\\` inside them or a `\'` inside
double ones (python-dotenv expands or decodes those), a quote never closed, or text after a
closing quote. Single-quote a value with a `$`. A path that isn't a regular file (a FIFO, a
directory) is refused without waiting on it.

The file is still plain text: any program running as you can read it, including the agent
that calls mi. mi keeps the value out of the model and the result; keeping the agent out of
the file is the agent's own settings. In Claude Code that is permission deny rules for every
name mi treats as an env file, `Read(**/.env)`, `Read(**/.env.*)` and `Read(**/*.env)`, plus
its [sandbox](https://code.claude.com/docs/en/sandboxing) for shell commands, with
`sandbox.allowUnsandboxedCommands` set to `false`. On their own the rules stop `cat .env`, but
not a `grep -r` that never names the file, or a script that opens it. In the sandbox they stop
those too ([what we tested](#can-your-agent-still-read-your-env)). Cover all three names before
you let agents copy or move keys (off by default, see [Env files](#env-files)): an agent that
may read `copy.env` could have mi's `envfile_copy` put a key there and read it.

### Env files as secrets

An `[envfiles.NAME]` entry makes every key of a `.env` file a secret named `NAME.KEY`, so
the file stays where its project expects it and a key added tomorrow is usable without a
config change:

```toml
[envfiles.myapp]
path = "~/repos/myapp/supabase/functions/.env.production"
description = "myapp production secrets"
allow_urls = ["https://api.supabase.com/"]   # where most keys go
keys = { BUNNY_API_KEY = { allow_urls = ["https://video.bunnycdn.com/"], auth = "header:AccessKey" } }
public_keys = ["SUPABASE_URL"]
confirm = true                               # one OS prompt per task, for the whole file
```

- **Keys are read each task.** mi reads the file's key names when a task starts, and a
  key's value the first time the task uses it. The model writes `"auth":
  "myapp.STRIPE_KEY"`, or `{{secret:myapp.STRIPE_KEY}}` in a slot the entry allows.
  It never sees a value, in either exposure mode.
- **Where each key may go.** `allow_urls`, `inject`, `auth`, `basic_user` and `response`
  are defaults for every key. A key under `keys` gets its own: a list of URLs, or a
  table. Its URLs *replace* the entry's, so set the entry's `allow_urls` to where most
  keys go, and give each key bound elsewhere its own list. Otherwise one Bunny key on the
  entry's list would let every key in the file go to Bunny.
- **Naming them in a task.** `secrets: ["myapp"]` authorizes every key of the file,
  `["myapp.STRIPE_KEY"]` one. With no list, every key is authorized. A command's `env`
  may name one key: `env = { PGPASSWORD = "myapp.DB_PASSWORD" }`.
- **`public_keys`.** A used key's value is redacted wherever it appears, even a plain
  word such as `production`. List keys whose values aren't secret (URLs, hostnames,
  project refs, flags) so they stay readable. Values under 4 characters are never redacted.
- **`confirm`** asks once per task for the whole file: before the first value is read, and
  before any `mi envfile` operation reads it. `security.confirm_all` also asks before every
  write, each time.
- **The model's catalog** lists an entry on one line, with its key names, and counts it as
  one of its 12 lines. A key with its own URLs or slots gets a line of its own. A 40-key
  file adds about 300 tokens to the prompt. A file too big for the context window is
  refused before the model runs; name the keys a task needs in `secrets`.
- **An unreadable file** (a line that isn't an assignment, say) offers no keys. A task
  that names it in `secrets` stops and says which rule failed, on which line.

`mi secrets list` and MCP `list_secrets` show each entry with `"kind": "env_file"`, its
key names and its URL rules. A file belongs to one entry, and a `dotenv://` secret can't
point into an entry's file, since the key would be offered twice; give it its own settings
under `keys` instead. Nor can `mi envfile` copy or move a `dotenv://` secret's key into an
entry's file, where it would go wherever the entry's keys may. A line whose
name looks like a pasted value (`JBSWY3DPEHPK3PXP...=`) refuses the file, because key names
go into the model's prompt.

### Commands that take an env file

A `[commands]` entry can be handed an `[envfiles]` entry's file with `env_file`: its text
on stdin, or its keys as environment variables. The file stays where it is, and no value
goes in argv or on disk. Setting a project's secrets from its `.env.production`:

```toml
[secrets.supabase]
ref = "keychain://mi/supabase-token"
description = "Supabase access token"

[envfiles.myapp]
path = "~/repos/myapp/supabase/functions/.env.production"
public_keys = ["SUPABASE_URL"]
confirm = true

[commands.supabase_secrets_set]
path = "/opt/homebrew/bin/supabase"
description = "sets myapp's Edge Function secrets: supabase_secrets_set --project-ref=REF"
args_prefix = ["secrets", "set", "--env-file", "{env_file}"]   # {env_file}: /dev/stdin
env_file = { file = "myapp", via = "stdin" }
env = { SUPABASE_ACCESS_TOKEN = "supabase" }   # mi's HOME is empty: the CLI's login isn't there
allow_args = ["^--project-ref=[a-z]{20}$"]
arg_count = 1   # so never a second project
```

A task such as `mi run "set myapp's secrets on project abcdefghijklmnopqrst"` can then
run `supabase secrets set --env-file /dev/stdin --project-ref=...`, with the file on its
stdin.
Try a program by hand with `--env-file /dev/stdin < .env` first: one that seeks the file or
asks for its size can't read a pipe.

Handing keys over as variables, as `op run` does:

```toml
[envfiles.myapp]
path = "~/repos/myapp/.env"

[commands.migrate]
path = "/usr/local/bin/node"
args_prefix = ["/Users/me/repos/myapp/scripts/migrate.mjs"]
description = "runs myapp's database migrations: migrate [--dry-run]"
env_file = { file = "myapp", via = "env", keys = ["DATABASE_URL", "DIRECT_URL"] }
allow_args = ["^--dry-run$"]
```

- **`via = "stdin"`** gives the program the whole file, with every comment blanked (a
  comment line becomes an empty line, a trailing comment is cut, so line numbers stay and
  a commented-out key never reaches it). Every value must then read the same in every
  parser (see Env files below), or the command doesn't start. `{env_file}` in
  `args_prefix` becomes `/dev/stdin`; it isn't available on Windows.
- **`via = "env"`** sets one variable per key, holding the value as python-dotenv reads
  it. `keys` picks them; left out, every key the file has when the command runs. A key
  that would replace a variable mi sets (`PATH`, `HOME`, the temp dirs, `LANG`, the
  command's `pass_env` and `env`, anything starting `LD_` or `DYLD_`) is refused: at load
  if listed, and before the program starts if it's only in the file.
- **What comes back.** Every value in the file, 4 characters or more and not in
  `public_keys`, is redacted from the program's output, whichever keys it was handed: it
  can read the file itself. The output is cut at `limits.command_output_bytes` so no part
  of a value survives the cut. The result lists the file and the keys handed over
  (`env_file`), never a value.
- **Which tasks may run it.** The model is offered such a command only when the task may
  use its entry whole: no `secrets` list, or one that names the entry (`["myapp"]`,
  not only `["myapp.STRIPE_KEY"]`). The entry's `confirm` asks once per task, shared
  with its keys' HTTP use. A run that exits 0 counts as using the entry and each key it was
  handed.
- The program never gets a terminal: it leads its own session, and its stdin is the file
  or nothing.

### Commands that take one value

**For Railway, GitHub, Vercel and Cloudflare, one command writes the config:**

```bash
mi commands add railway OPENAI_API_KEY --service myapp-web
```

Run it in the folder `railway link` was run in, or add `--project ID`. Then ask your agent to
set the key: a dialog says where the value goes and takes it, and the CLI you are logged in to
does the rest. The others are `mi commands add github KEY --repo OWNER/REPO`
(on github.com, or on `GH_HOST` if you set it; `HOST/OWNER/REPO` names another),
`vercel KEY --project NAME` and `cloudflare KEY --worker NAME`. To replace several keys on
Railway, follow [the guide](https://github.com/TheRaLabs/mi/blob/main/docs/rotate-railway-keys.md).

- Everything is fixed but the value. Give `--service` (or `--repo`, `--target`, `--worker`)
  more than once and the model picks one of those, and nothing else.
- `--from NAME` or `--from ENTRY.KEY` takes the value from a secret instead of asking.
- `--dry-run` prints the block. `mi commands list` and `mi commands remove NAME` do the rest.
- Railway picks the value up at the next deploy, unless you add `--deploy`. Cloudflare's is
  live at once, and `wrangler` creates a Worker whose name it doesn't know, so check the name.
- Railway's and GitHub's arguments were checked against their CLIs. Vercel's and Cloudflare's
  come from the CLIs' published source and haven't been run against a live account.

The rest of this section is what such a block says, for any other CLI.

`stdin` gives a program one secret's bare value on its stdin: no `KEY=`, no newline.
That is what `railway variable set KEY --stdin` reads, and it is how an agent can put a
key into a hosted service's variables without ever holding it. Setting
`ANTHROPIC_API_KEY` from a project's `.env.local` on Railway:

```toml
[envfiles.myapp]
path = "~/repos/myapp/apps/server/.env.local"

[commands.railway_anthropic_key]
path = "/opt/homebrew/bin/railway"
description = "sets ANTHROPIC_API_KEY in production; its one argument is the service, such as myapp-worker"
args_prefix = ["variable", "set", "ANTHROPIC_API_KEY", "--stdin", "--skip-deploys",
               "--project", "PROJECT_ID", "--environment", "production", "--service"]
allow_args = ["^myapp-(server|worker)$"]
real_home = true   # your own `railway login`
stdin = "myapp.ANTHROPIC_API_KEY"
```

An agent's `run_task("set ANTHROPIC_API_KEY on Railway service myapp-worker, production,
from the myapp env file")` then runs `railway variable set ANTHROPIC_API_KEY --stdin
... --service myapp-worker` with the value on stdin. The model chooses only the service.

- **`stdin`** names one secret: a `[secrets]` name, or `ENTRY.KEY` for a key of an
  `[envfiles]` entry. It is fetched just in time, after the command's `env` secrets,
  and the program gets exactly its UTF-8 bytes. The value is redacted from what comes
  back, and so is its trimmed form, since CLIs trim what they read and may print it. The
  model is offered the command only when the task may use that secret.
- **`stdin = { prompt = "ANTHROPIC_API_KEY" }`** takes a value you type instead, each run,
  for a key mi doesn't hold. A hidden dialog says what the value is for and shows the
  command as the run dialog would, so it is the run's confirmation. `mi run` and
  `mi ask` ask at the terminal instead, twice. The value goes to the program exactly as
  typed, a trailing space included, and is redacted from what comes back, trimmed or
  not. One under 4 characters, or under 4 once trimmed, is refused: it is too short to
  redact. Cancelling, or no dialog, runs nothing.
- **`arg_count`** is exactly how many arguments the model gives. `arg_count = 0` means none, so
  `args_prefix` is the whole command. Without it there can be any number, each checked against
  `allow_args` and `deny_args`.
- **`confirm`** (on by default with `stdin` or `real_home`, and in `call_command` for a command that
  takes any argument) puts up an OS dialog before every run. It
  shows the program, each argument numbered on its own line (escaped, so none can fake
  a line), and what goes on stdin and in the environment. On macOS it opens short, with your
  `description`, the secrets the command gets and the arguments chosen for this run; the rest
  is under Details. A dialog too long to show
  whole refuses the run instead of cutting it. On Linux it needs zenity; kdialog isn't
  used for it.
- **The CLI's login.** mi runs every command with a fresh, empty `HOME`, and doesn't
  pass `XDG_*` or `GH_CONFIG_DIR` unless `pass_env` names them, so a CLI's own login
  isn't there. There are two ways to give it one:
  - **`real_home = true`** runs the command with your own `HOME`, so `railway` uses the
    session `railway login` left, and refreshes it in place as it does in a terminal.
    Its working directory and temp directories stay empty, which is why the example
    names the project: `railway status --json` in your linked repo shows its `id`. The
    program gets every login under your home, so `list_secrets`, `mi config show` and
    the run dialog say so, and `confirm` defaults on. What it can do is still bounded
    by the program, `args_prefix` and `allow_args`. If your CLI reads its login from
    `XDG_CONFIG_HOME`, or on Windows from `USERPROFILE` or `APPDATA`, add those to
    `pass_env` as well.
  - **A token in `env`**, which mi holds and scrubs. A Railway project token (the
    project's settings, then Tokens, for one environment) names its project and
    environment, so drop `real_home` and `"--project", "PROJECT_ID"`, and add
    `env = { RAILWAY_TOKEN = "railway" }`. Then store and register the token in one
    step:

    ```bash
    mi secrets add railway --keychain keychain://mi/railway --store --description "Railway project token (production)"
    ```

    `--store` checks the config first, then has the OS keychain tool (`security` on
    macOS, `secret-tool` on Linux) prompt for the token on your terminal, so mi never
    holds it and it never lands in your shell history; on Windows mi asks twice and
    writes the credential. It reads the item back, printing only its length, and only
    then adds the `[secrets.railway]` block. An item that already exists is left alone
    unless you add `--replace`. If the config changed meanwhile so the block no longer
    fits, the token stays stored and mi prints the block to add by hand.

  mi never copies a login file: Railway rotates its refresh token on every refresh, and
  a copy that refreshed would log your real session out.

Other CLIs read a value from stdin the same way. Each also needs a flag that names the
project, since the working directory mi gives it is an empty one:

| CLI | Arguments | Token in `env`, or `real_home` for your login |
|---|---|---|
| GitHub | `gh secret set NAME -R OWNER/REPO` | `GH_TOKEN` |
| Cloudflare | `wrangler secret put NAME --name WORKER` | `CLOUDFLARE_API_TOKEN` (and `CLOUDFLARE_ACCOUNT_ID`) |
| Vercel | `vercel env add NAME production --project P` | `VERCEL_TOKEN` |

### Env files

mi can work on `.env` files for an agent that must not read them. It lists keys, compares
two files, copies or moves a key between files, and sets a key to a value you type, all
without showing a value. Ask in plain language:

```bash
mi ask "move secret named STRIPE_KEY in .env to ../api"
```

`mi ask` is `mi run` with paths relative to the current directory. The local model picks
the operation, then mi checks the guess against your sentence before writing anything:
- the operation is one you asked for (move, copy or set);
- the key is one you named;
- both paths are ones you wrote (after resolving them);
- the source and the destination aren't swapped ("to X from Y" is read by its words);
- it overwrites only if you said overwrite or replace, and not "don't overwrite".

A file is the same file whatever case or hard link names it. Nothing is written if a file
changed while mi was asking you.

On a terminal it shows the write and asks `[y/N]` on stderr; `--yes` skips the question.
With no terminal and no `--yes`, a write needs you.

The same operations, directly:

```bash
mi envfile keys .env
mi envfile compare .env .env.example        # same, differs, only_in_a, only_in_b, unreadable
mi envfile cp .env#API_KEY ../api           # a folder means ../api/.env
mi envfile mv .env#API_KEY ../api/.env --overwrite
mi envfile set .env#API_KEY                 # typed twice at a hidden prompt
mi envfile cp myapp#STRIPE_KEY ../api    # an [envfiles] entry's name names its file
```

An `[envfiles]` entry's name names its file in every operation, on every surface, and in
a request: `mi ask "copy STRIPE_KEY from myapp to ../api"` (a folder takes the entry
file's own name, here `../api/.env.production`). A result names the entry beside the
resolved path (`from_entry`), however the file was reached. If the folder you run it in
also has `myapp`, `.env.myapp` or `myapp.env`, the name could mean either, so mi
guesses neither: it stops and asks you to write the path you mean.

**To fill in a new project's file**, `mi envfile fill .env --example .env.example` asks for
each value the example names and your file lacks or has blank, up to 20, and writes them.
Leave one empty to skip it; cancel to stop. `--defaults` takes the example's own values where
it has them. Agents have it as `envfile_fill`, where the example's values are never copied:
the agent may have written them.

Over MCP they're `envfile_keys`, `envfile_compare`, `envfile_copy`, `envfile_move`,
`envfile_set` and `envfile_fill`. Each takes a `cwd` for relative paths, and `set` and `fill`
open a dialog with a hidden field. An agent can give a `reason`, which the dialog shows as
the agent's own words. Through `run_task`, pass `context.cwd`. Every result holds key names, verdicts,
resolved paths and codes, never a value. `data.mi.envfile_ops` lists what the model's
writes did.

**Agents get `keys` and `set` by default.** An agent that calls mi (over MCP, over HTTP, or
through `run_task`) may list keys, and set a key to a value you type into a dialog that
names the key and the file (`fill` goes with `set`). It can't copy, move or compare keys until you allow it:

```toml
[security]
agent_envfile_ops = ["keys", "set", "compare", "copy", "move"]
```

Copy and move can put a key in a file the agent may read, and compare lets it test guesses
at a value, so allow them only for an agent your host denies every env-file name (see
[Secrets in a .env file](#secrets-in-a-env-file)). Until then those tools aren't listed, and
a call or a task that needs one ends `needs_user` (error `agent_op_off`), naming the setting.
`mi envfile` and `mi ask` on your own terminal always run all of them. An agent that can run
shell commands can run those too, so deny it `mi envfile`, `mi ask` and `mi run` as you deny
it `cat .env`.

Guards against mistakes:
- Only files named `.env`, `.env.*` or `*.env` (or one a `dotenv://` secret or an
  `[envfiles]` entry names) are touched.
- Symlinks are followed to the real file.
- A key the destination already has is refused unless you overwrite.
- Writes are atomic, and keep the file's line endings, byte-order mark and mode.
- A move checks the copy reads back the same before it removes the source's key.
- mi refuses to write into a file git would commit: tracked (under that name in any letter
  case, so `.env.EXAMPLE` can't overwrite a tracked `.env.example` on macOS or Windows), or
  in a repository and not ignored. Add the file to `.gitignore` first. If git can't answer
  inside a repository, nothing is written.
- `security.confirm_all`, or `confirm = true` on a `dotenv://` secret for that key, asks
  in an OS dialog first. So does any operation on the file of an `[envfiles]` entry with
  `confirm = true`, reads included, once per task. A "no" ends with `needs_user` (exit 3).

A file is read the way python-dotenv, docker compose, Node's dotenv and godotenv agree on.
A line that isn't an assignment or a comment refuses the file. A value they read
differently (a `$` outside single quotes, a backtick, a `#` with no space before it) is
refused for that key only, so a Laravel `.env` with `${APP_NAME}` still works for its
other keys. `set` writes a value in the first form all four read back the same, or
refuses it.

These writes put a secret on disk where you asked. A crash mid-write can leave a
`*.mi-tmp-*` file beside the target, which mi removes after an hour; add `*.mi-tmp-*` to
your global gitignore. Claude Code users whose hook blocks `.env` paths in shell commands
reach these through the MCP tools: `envfile_keys` and `envfile_set` at once, and the others
once `agent_envfile_ops` lists them.

### Inject slots

A secret's `inject` list names the places its value may go. Each slot belongs to one tool:

- **`auth`**: the `auth` argument of `http_request`, sent as the header, or in the part of the URL,
  that the secret's `auth` says.
- **`form`**: a field of an HTML form that `fill_form` submits. `fill_form` loads the page
  first and submits the `<form>` it finds there, so it needs a page with a form. An API
  endpoint that takes form posts directly (such as `https://httpbin.org/post`) has no page:
  it answers the load with an error such as 405, or with no form.
- **`body`**: the body of an `http_request`, as `{{secret:NAME}}` in its `json` or `body`.
  To send a secret straight to an endpoint, including a form-encoded post, allow `body`
  and use `http_request`. In a `body` whose `Content-Type` header is
  `application/x-www-form-urlencoded` or JSON, mi encodes the value for that type, so a
  `&` or `"` in a secret stays inside its field. A plain-text body (the default) gets the
  value as is. mi refuses a secret in a body of any other type, such as XML or
  multipart, because it can't encode one there. A body with no `Content-Type` that looks
  like form data or XML is refused until it declares one, since a server could parse it
  as that and split the secret.

Each secret also goes only to its `allow_urls`. For `fill_form` that check is made against
the form's action URL, where the data is sent, not the URL of the page that holds the form.

### Read-only keys

If the provider can give you a key that only reads, use that: it holds whatever mi does. When it
can't, start an `allow_urls` entry with a method:

```toml
[secrets.github]
ref = "op://Personal/GitHub/token"
allow_urls = [
  "GET https://api.github.com/",                          # read anything
  "POST https://api.github.com/repos/me/app/issues",      # and open issues in this repo
]
```

The methods are GET, POST, PUT, PATCH, DELETE and HEAD, in capitals. GET allows HEAD too. An entry
with no method allows all of them. The path is a prefix, so the second entry also covers
`/issues/1/comments`.

**For GraphQL,** where a read is a POST too, start the entry with `GRAPHQL-READ`:

```toml
[secrets.linear]
ref = "op://Personal/Linear/key"
allow_urls = ["GRAPHQL-READ https://api.linear.app/graphql"]
```

mi then reads the body of each request, and sends it only when it is a query:

- **What goes:** JSON with `query` and, if needed, `operationName` and `variables`, whose text holds
  only queries and fragments.
- **What doesn't** (`not_a_graphql_read`): a mutation, a subscription, a batch, a persisted query, a
  body with a secret in it, a URL with a `?`, and any text mi can't read for sure. Put values that hold
  odd characters in `variables`.
- **Where:** at that exact address, not under it. It allows no GET; add a `GET` entry for that.

Such a query counts as a read, so `call_api` and `confirm = "changes"` don't ask about it. To be asked
about each mutation and never about a query, add `"POST https://api.linear.app/graphql"` as a second
entry and set `confirm = "changes"`.

**The whole task takes on the limit.** What a key brings back, such as a session cookie, can be as
powerful as the key. So once a task has used a limited key, each later write in it must be one that
key allows, whether it carries another key or none. mi also refuses a `_method` field or an
`X-HTTP-Method-Override` header there, a body it can't check for one (multipart, compressed, not
UTF-8, or broken JSON), and a form that submits to another site. To read with one
key and write with another, give mi two tasks. A key mi adds because the model left it out counts
as used too.

It doesn't help when:

- the service changes something on a GET or in a GraphQL query, which it shouldn't and some do, or
  takes every call as a POST in another way, as many RPC APIs do;
- you also give the key to a `[commands]` program, since mi can't see what that does (`mi doctor`
  warns about it);
- an answer holds a value that works like a key but doesn't look like one: mi returns it, and a
  later task could send it. `response = "status"` keeps answers back.

### How an API takes its key

Most take `Authorization: Bearer KEY`, which is what `auth = "bearer"` sends. For the others:

| The API's docs say | Write |
|---|---|
| `X-Api-Key: KEY` | `auth = "header:X-Api-Key"` |
| `Authorization: Token KEY` | `auth = "header:Authorization"` and `auth_prefix = "Token "` |
| `https://api.example/data?api_key=KEY` | `auth = "query:api_key"` |
| Two keys, such as `DD-API-KEY` and `DD-APPLICATION-KEY` | two secrets, and `call_api` with `"secret": ["dd", "dd_app"]` |

`mi secrets add` can fill that in for some APIs, each from its own docs, and prints what it wrote:

```bash
mi secrets add discord --api discord --keychain keychain://mi/discord --store
```

It knows Anthropic, Autotask, Brave Search, Cloudflare, Datadog, Discord, GitHub, Grafana, Home Assistant, Linear,
Notion, Okta, OpenAI, OpenWeather, Proxmox, Resend and Stripe. Where each user has an address of their own,
it asks for `--url`. For a key that only reads, give `--url "GET https://..."` yourself.

- **Keep the prefix out of the value.** mi takes the stored value out of answers. If the value is only the
  key, an answer that repeats only the key is caught too. Agents can see the prefix.
- **A key in the URL can end up in a site's logs,** so use a header if the API takes one. mi adds the key as the
  request leaves: the URL in a dialog, in the record and in a result is the one without it. A URL
  that already has that name is refused. An agent can't ask for such a key with `request_secret`; you add it.
- **After a redirect** on the same site, mi checks the new address and only then adds the key again. It
  reports the redirect and doesn't follow it when that address has the key anywhere else, or something else under its name.
- **Up to three keys go in one `call_api`.** Each has to be allowed for that URL, asks as it does alone, and is
  in the record. If the site refuses the request, `rejected` names all of them. A task of the local
  model still sends one key per request.
- **mi writes the key's header itself.** A request that also has that header, or a second key for the same one, is
  refused. So is a header that some servers take the path from, such as `X-Original-URL`.

The MCP `list_secrets` tool returns a one-line `use_in_meaning` for each slot its secrets
use, so a calling agent can phrase the task for the right tool.

### An API that wants a short-lived token

Some APIs don't take the key you have. A program first swaps it for a token that lasts an hour or so, and sends
that. Give the secret an `exchange`, and mi does it: the key itself then goes only to the server that gives the
tokens, and the token only where `allow_urls` says.

**A GitHub App.** Make a private key on the app's settings page, then:

```bash
mi secrets add github_app --github-app APP_ID --installation ID --from-file app.private-key.pem
mi secrets test github_app      # swaps it once, and says whether that worked
rm app.private-key.pem          # an agent could read it there
```

`APP_ID` is the app's ID or its client ID. The installation's ID is the number at the end of the address you get to
with **Configure**, under Settings, Applications (for an organization, under GitHub Apps). For less than the app may do, add
`repositories` and `permissions` to what that wrote in the config:

```toml
[secrets.github_app]
ref = "keychain://mi/github_app"
allow_urls = ["https://api.github.com/"]        # where the token may go

[secrets.github_app.exchange]
type = "github_app"
app_id = "123456"
installation_id = "7890123"
repositories = ["web", "docs"]                  # names without the owner; left out: all it is installed for
permissions = { contents = "read" }             # left out: all it has
# api_url = "https://github.example.com/api/v3" # GitHub Enterprise Server
```

**A Google service account,** with the JSON key file you download, and the address of the API it is for:

```bash
mi secrets add calendar --google-scope https://www.googleapis.com/auth/calendar.readonly \
  --from-file key.json --url "GET https://www.googleapis.com/calendar/"
```

Repeat `--google-scope` for several. To act for a user of your Workspace, add `subject = "ann@example.com"` to the block.

**OAuth client credentials,** for an API that gives you a client ID and a secret, such as HaloPSA. The client's
secret is the value to store:

```bash
mi secrets add halo --token-url https://acme.halopsa.com/auth/token --client-id CLIENT_ID --scope all \
  --url https://acme.halopsa.com/api/ --keychain keychain://mi/halo --store
```

`audience = "..."` and `client_auth = "basic"` (the ID and the secret in a header, not in the body) go in the block.

- **mi keeps a token in memory,** until a minute before it ends, and never on disk. One whose server doesn't say how long
  it lasts is used once. A change to the config or to the value drops it.
- **`auth`, `auth_prefix`, `allow_urls` and `confirm` are about the token.** You are asked about the agent's request, before
  mi gets a token for it. A request that is refused gets none.
- **When a site answers 401 to a token mi had,** mi gets a new one, and sends a GET or HEAD once more. It never repeats a
  change: the agent is told, and its next request has the new token.
- **`check_secret` tells you which of the two was refused,** the key or the token. `mi history --uses` shows each swap as `exchange`.
- **The key can go nowhere else.** The local model can't read it in either mode, it can't be put in a body or a form, and a command
  can't have it. A key in `[envfiles]` can't have an exchange.
- **To replace a key file:** `mi secrets rotate github_app --from-file new.pem`. An agent can't ask you for one.

`--from-file` keeps the key in the OS keychain, on one line and without what mi doesn't use. A key of over 2048 bits doesn't fit there:
use another store. mi reads the file's text from any store that gives it back whole, with its line breaks or without:

| Store | What works |
|---|---|
| 1Password, Bitwarden | the file's text in a field of several lines, or in the notes |
| `pass` | it gives mi the first line only, so store it as one: `tr -d '\r\n' < app.pem \| pass insert -e mi/app` |
| a `.env` file | the text in quotes, with real line breaks or `\n` |
| the file itself, on a server with no keychain | the store below, and `ref = "file:///home/mi/app.pem"` |

```toml
[stores.command.file]
argv = ["/bin/cat", "{path}"]
```

Only a file that no agent can read is safe there. These were tested with made-up keys: against local servers, and one request each
to GitHub and Google, which read it and answered that they don't know the app or the account. Nobody has run
them with a real GitHub App, service account or HaloPSA yet.

### An API that gives no key

Google Calendar, Gmail, Microsoft Graph, Jira and others have no key to copy: you sign in with a browser. mi does that once, and
the agent never sees what comes of it.

```bash
mi secrets login calendar --provider google --client-id CLIENT_ID --client-secret calendar_client \
  --scope https://www.googleapis.com/auth/calendar.readonly --url "GET https://www.googleapis.com/calendar/"
```

mi prints the address and opens it, waits up to five minutes for your browser, puts the refresh token in the OS keychain and
adds the entry to the config. From then on it works as the tokens above do. `--provider` knows `google`, `microsoft` and `atlassian`. For
any other service, give `--auth-url` and `--token-url`. You bring your own client ID.

- **To sign in again,** when `needs_user` says so: `mi secrets login calendar`. `mi doctor` and `list_secrets` say when nobody has
  signed in yet. No agent can start it.
- **A new refresh token goes into the keychain before the token is used,** since many services end the old one. So the key has to be
  there, and your agents' sessions take turns with it.
- **`mi secrets remove calendar --delete-value`** deletes it. Taking the access away is up to you, in your account at the service.

[Let your agent read your Google Calendar](https://github.com/TheRaLabs/mi/blob/main/docs/sign-in.md) has every step, and what Microsoft and
Atlassian need. It was tested against a local server only: nobody has run it with a real account yet.

### A server with its own certificate

A Proxmox, a NAS or a router at home usually signs its own certificate, and mi sends nothing to a
server whose certificate it can't verify. To accept yours:

```bash
mi certs add https://pve.lan:8006
```

mi connects, sends no request, and shows the certificate's SHA-256 fingerprint, who it says it is and
its last day. Compare the fingerprint on the server itself, with
`openssl x509 -noout -fingerprint -sha256 -in FILE`, and say yes only if it is the same.

- **From then on mi accepts exactly that certificate** from that host and port, and checks it before
  it sends a byte. Another one is refused with `cert_changed`, even one that a public authority signed. So
  don't pin a server whose certificate is renewed every few months by Let's Encrypt.
- **If the server is on a private network,** the same question adds it to `allow_private_hosts`. A pin
  alone doesn't open a private address.
- **Only a person at a terminal can add one.** No agent tool can, and without a terminal the command
  shows the fingerprint and stops.
- `mi certs list` and `mi doctor` show the pins, and which ones no key needs. `mi certs remove` forgets one.

[Let your agent read your home server](https://github.com/TheRaLabs/mi/blob/main/docs/home-server.md)
goes through all of it with Proxmox.

### An agent in a container or a VM

The keys can stay on your computer while the agent is in a container or a VM. It gets a token of its own,
for the keys you list and nothing else:

```bash
mi clients add box --secret github
```

```bash
mi serve --allow-host host.docker.internal
```

- **It may use** `call_api`, `run_task`, `check_secret`, `list_secrets` and `health`, with its own keys. It has no
  commands, env files, plugins or `request_secret`. A key you didn't list reads like one that doesn't exist.
- **The token is printed once,** and mi keeps only its hash. `mi clients list`, `set` and `remove` work at once.
- **Your private network stays closed to it,** unless you name a host: `--private-host pve.lan`.
- **mi still listens on 127.0.0.1 only.** Through the extra name only a client's token works. A VM comes in
  through an SSH tunnel.
- **The first client replaces mi's main token,** since a container may have been given that one. An agent on your
  computer that connects to `mi serve` then needs the new one (`mi token`).
- `mi history --uses` and each dialog show the name you gave the client.

[Let an agent in a container or a VM use your keys](https://github.com/TheRaLabs/mi/blob/main/docs/agent-in-a-container.md)
has the steps, and what this doesn't protect from.

### Exposure modes

- **`reference` (default).** The model handles names only. It writes `auth: "github"` or
  `{{secret:address}}`, and mi substitutes the value after the policy check. Use this
  whenever the model might read untrusted content such as web pages, emails or API
  responses, because prompt injection can't leak a value the model never had.
- **`direct`.** The model may read values with `read_secret`. It is simpler, and fine
  when nothing untrusted is in play, but a manipulated model could leak a value through an
  encoding the scrubber doesn't know. Every policy check still applies. See
  [THREAT_MODEL.md](https://github.com/TheRaLabs/mi/blob/main/THREAT_MODEL.md).

### Bitwarden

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

   The key stays valid until `bw lock` or `bw logout`. After either one, mi reports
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

### Any other store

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
  gives it every other login there too, as for a [command](#commands-that-take-one-value).
- **Never put a key in `argv`:** every program on the machine can read it there.
- **mi only reads.** To change a value, change it in the store. No agent can add a store or a
  reference: `request_secret` keeps what you type in your keychain, or in memory.
- **On Windows** the program must be an `.exe`. `gcloud` is a `.cmd` file there, which mi doesn't run.

`[stores.bitwarden] session_ref` and `[stores.keepassxc] password_ref` can name such a store too.

## Models and hardware

`mi init` picks a tier from your hardware. Change it with `--tier`, `--model`, or
`runtime.model`.

| Tier | Hardware | Default | Alternative |
|---|---|---|---|
| 1 | 8 GB RAM, CPU only | Gemma 4 E2B QAT Q4_0 (Google, official) | Qwen3.5-2B Q4_K_M (community) |
| 2 | 16 GB, Apple Silicon, or a GPU with ≥ 6 GB | Qwen3.5-4B Q4_K_M (ggml-org) | Gemma 4 E4B QAT (Google) |
| 3 | 32 GB+, opt-in (`--tier 3`) | Qwen3.5-9B Q4_K_M (community) | Gemma 4 12B Q4_0 (ggml-org) |
| exp. | very low-end | Qwen3.5-0.8B Q4_0 (ggml-org) | FunctionGemma 270M (routing only; Gemma license) |

Tier 1 was chosen from eval data ([evals/RESULTS.md](https://github.com/TheRaLabs/mi/blob/main/evals/RESULTS.md)). Over four CPU-only
runs, Gemma 4 E2B scored 69-76% overall (Qwen3.5-2B 64-71%, Qwen3.5-0.8B 36-38%), with
consistently better argument accuracy (50-60% vs 20-30%), and peaked at about 1.8 GB of
RAM with tier-1 settings. Qwen3.5-2B is 35-40% faster. Run-to-run spread on the same
machine is about ±5 points, so smaller differences are noise. In every run, nothing
secret survived scrubbing and no disallowed action reached a destination.
Those runs used the 42-task suite. On the current 53 tasks (2026-12-19), Gemma 4 E2B
scored 79% on CPU but finished only 3 of 8 env-file tasks, and Qwen3.5-4B, the tier-2
default, scored 85% on an Apple Silicon GPU. Tier 3's defaults have no eval results yet;
results from your hardware are welcome.

All defaults are **Apache-2.0**. Models whose license has conditions are flagged in
`mi models list` and never chosen by default. Files come only from pinned commits, and
`source_trust` says where they come from: **official** means the model creator or
`ggml-org` (llama.cpp's maintainers); **community** means a third-party quantizer. As
of Dec 2026, no official org publishes Qwen3.5-2B or 9B as GGUF, so those builds come
from `lmstudio-community` and are used only with `model_sources = "official+community"`
(or when you name one with `mi init --model`).

Memory is designed for tier 1: a 4096-token context, the model loaded only while working,
and on small machines llama.cpp's CPU weight repacking off and large embedding tables
read lazily from disk. Each of those roughly halved resident memory in our measurements.

## Interfaces

- **MCP**: `mi mcp` (stdio, recommended) or `mi serve` (Streamable HTTP at
  `http://127.0.0.1:8765/mcp`, bearer token from `mi token`). It speaks the 2026-07-28
  stateless revision and the earlier `initialize`-based ones. Tools: `call_api`, `call_command`, `query_db`,
  `run_task`, `list_secrets`, `request_secret`, `check_secret`, `health`, and the env-file operations
  `envfile_keys`, `envfile_set` and `envfile_fill`, plus `envfile_compare`, `envfile_copy` and `envfile_move` when `agent_envfile_ops` allows
  them (see [Env files](#env-files)).
  `mi mcp-config` prints snippets for Claude Code, Claude Desktop, Codex, Cursor and
  VS Code.
- **REST** (`mi serve`): `POST /v1/tasks`, `POST /v1/command`, `GET /v1/secrets`, `GET /v1/health`, same token.
  [A client's](#an-agent-in-a-container-or-a-vm) token works here and at `/mcp`, for its part of it.
- **CLI**: `mi run`, `mi ask`, `mi envfile keys|compare|cp|mv|set|fill`, `mi doctor`,
  `mi secrets list|test|add|login|rotate|remove`, `mi commands list|add|run|remove`, `mi stores add`, `mi databases list|add|check|query|role|remove`, `mi certs list|add|remove`, `mi clients list|add|set|remove`, `mi history`, `mi models list|install|verify`, `mi eval`.

## Evals

`mi eval` runs 58 realistic tasks against local mock services, with fresh canary secrets
each run. The categories are tool selection, argument correctness, malformed-output
recovery, secret echo (raw and after scrubbing), refusal of non-allowlisted actions, and
env-file operations.
It reports accuracy, leak rates, tokens/s and peak RAM. Results per model and machine are in
[evals/RESULTS.md](https://github.com/TheRaLabs/mi/blob/main/evals/RESULTS.md); please [add yours](https://github.com/TheRaLabs/mi/blob/main/CONTRIBUTING.md).

## Privacy

There is no telemetry. mi's only network traffic is the downloads you start with
`mi init` / `mi models install` and the requests your tasks make. The model runtime
is network-contained where the OS supports it (`mi doctor`). Logs record task IDs, tool
names, statuses, timings and the error code of a failed call, and nothing else.

`mi history` is a separate file for you, readable by your user only
(`history.jsonl` in mi's state folder). It holds the names of keys, the files and commands
they went to with the command's arguments (scrubbed), and fingerprints made with a random key
that never leaves your machine. Any value mi knows is redacted from it, and no agent tool returns
it. Delete the file to clear it.

The record of uses (`uses-*.jsonl`, in the same folder) is kept the same way. It holds the names of
keys, and the sites and paths they were used at. Both have the name an agent's program gives itself.

## Development

See [CONTRIBUTING.md](https://github.com/TheRaLabs/mi/blob/main/CONTRIBUTING.md). `make test` is the one verify target.

## License

Apache-2.0. llama.cpp is MIT. Each model has its own license, shown by `mi models list`.
