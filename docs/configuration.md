# mi configuration: every setting

<!-- {% raw %} so that the website keeps the double braces below -->

- [Ask only before a change](#ask-only-before-a-change)
- [Open a key for a while, or turn everything off](#open-a-key-for-a-while-or-turn-everything-off)
- [Inject slots](#inject-slots)
- [Read-only keys](#read-only-keys)
- [How an API takes its key](#how-an-api-takes-its-key)
- [An API that wants a short-lived token](#an-api-that-wants-a-short-lived-token)
- [An API that gives no key](#an-api-that-gives-no-key)
- [A server with its own certificate](#a-server-with-its-own-certificate)
- [What a command may be run with](#what-a-command-may-be-run-with)
- [A command on a server](#a-command-on-a-server)
- [An agent in a container or a VM](#an-agent-in-a-container-or-a-vm)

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
scrub_high_entropy = "redact"   # also redact unknown token-like strings: "redact"|"warn"|"off". What a
                                # database answers, or an API to a request with a key, is always redacted
agent_envfile_ops = ["keys", "set"]  # env-file operations an agent may run through mi; add
                                # "compare", "copy", "move" to allow them (see Env files)
agent_request_secret = true     # an agent may ask you for a key (see When an agent needs a key)
agent_call_api = true           # an agent may write the request itself (see When the agent knows the request)
agent_call_command = true       # and a command's arguments (see When the agent knows the command)
agent_query_db = true           # and the SQL that reads a database (see Query a database)
agent_read_mail = true          # and read a mailbox, or leave a draft in it (see Read your mail)
record_uses = "path"            # what `mi history --uses` keeps: "path", "site" or "off"

[limits]
task_seconds = 180              # whole task
model_seconds = 60              # one model call
http_seconds = 20               # one HTTP request
http_max_bytes = 1048576        # an HTTP response is cut here (one that goes into a file: at 10 MB)
command_output_bytes = 65536    # a command's stdout, and its stderr, are each cut here
max_steps = 6
queue_seconds = 120             # how long a task waits for the one running before it
confirm_seconds = 60            # how long a question about a key or a change stays open, 10 to 3600. No answer is a no

[server]
host = "127.0.0.1"              # or "localhost"; mi refuses any other address
port = 8765                     # `mi serve`

[tools]
insecure_http_hosts = []        # hosts allowed to receive secrets over plain http (testing), each
                                # without a port. One on your own machine or network needs both lines
allow_private_hosts = []        # private/loopback hosts the model may reach, such as "localhost"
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
                                # before a request that isn't a GET or HEAD, each one. Left out:
                                # as "changes" in call_api, but for a method that allow_urls names
response = "full"               # "status": return only the status code and top-level keys
# scripts = true                # a script may use it through `mi with` (docs/scripts.md), and an agent may save a PDF or a picture
# locked = true                 # can't be used until you run `mi allow NAME`, and then for an hour. Also for an env file,
                                # a database, a mailbox, a command and an MCP server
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

[secrets.nas_key]               # a key for SSH: `mi secrets add nas_key --from-file FILE` keeps it
ref = "keychain://mi/nas_key"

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
# allow_lines = [...]           # in place of allow_args: the whole line must match one in full. With it,
                                # maybe deny_lines and ask_other (see What a command may be run with)
# confirm = false               # OS prompt before each run (see When the agent knows the command)

[commands.nas]                  # a command that runs on a server; `mi commands add-ssh` writes this
allow_lines = ["df -h", "systemctl status [a-z0-9][a-z0-9@.-]*"]   # left out: every run asks you
timeout_seconds = 30            # 1 to 600, for any command
[commands.nas.ssh]              # in place of path (see A command on a server)
host = "nas.lan"
user = "agent"
port = 22
host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPPhWYdSDw9qgiQz8ZoS1VjDdyGagsbeEsmYj/KFcFTg"   # the only one mi accepts
key = "nas_key"                 # the name of a secret: a private key. Or password = "nas_password"

[databases.shop]                # a Postgres database an agent may read (see Query a database)
ref = "keychain://mi/shop"      # where its URL is kept: postgres://user:password@host:5432/database
description = "the shop: users, orders, products"
confirm = false                 # true: OS prompt before each query, showing its SQL
max_rows = 200                  # in one answer: 1 to 10000
timeout_seconds = 10            # for one query: 1 to 600
allow_powerful_role = false     # true: also as a superuser, say. A role that only reads is safer

[secrets.work_password]         # an app password: with no allow_urls, it goes to the mail server only
ref = "keychain://mi/work_password"

[mail.work]                     # a mailbox an agent may read (see Read your mail); `mi mail add` writes this
host = "imap.fastmail.com"      # TLS from the start, never plain text
port = 993
user = "ann@example.com"
password = "work_password"      # the name of a secret; or sign_in = the name of a sign-in with a browser
description = "invoices and customers"
folders = ["Invoices"]          # an agent gets no other, nor its name. Left out: INBOX
since_days = 90                 # 1 to 36500
max_messages = 25               # in one answer: 1 to 100
drafts = "Drafts"               # where an agent may leave a draft; left out: nowhere
confirm = false                 # true: OS prompt before each search, each mail and each draft
senders = ["@supplier.example", "ann@example.com"]   # mails of nobody else are there. Left out: of anybody
links = false                   # true: an agent sees where a link goes, and not its domain alone
show_codes = false              # true: also mails that read like a sign-in code or a password reset

[mcp_servers.github]            # another MCP server, which your agent reaches with `mi attach github`
path = "/opt/homebrew/bin/github-mcp-server"   # absolute (see Give another MCP server its key)
args = ["stdio"]                # all of them: an agent adds none
env = { GITHUB_PERSONAL_ACCESS_TOKEN = "github" }   # which variable gets which secret
set_env = { GITHUB_TOOLSETS = "issues" }   # settings that aren't secret
pass_env = []                   # variables of the agent's that it gets too
real_home = false               # true: your HOME, and so every login in it. npx, uvx and docker need it
description = "GitHub's own server"
allow_tools = ["get_.*", "list_.*"]   # if set, a tool's whole name must match one of these
deny_tools = []                 # and none of these may match any part of it

[mcp_servers.notes]             # or one at an address (Streamable HTTP), in place of path, args and env
url = "https://mcp.example.com/mcp"
secret = "myapp.NOTES_KEY"      # its allow_urls must allow a POST there. A secret with an exchange works
                                # too. description, allow_tools and deny_tools are as above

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
reconnects. A [server that mi stands in for](mcp-servers.md) has to be connected again after you change it or its key.

**When mi can't use the file,** because it doesn't parse, can't be read or has a setting mi doesn't accept, every call
answers `config_error`, with the reason, and no key is used. That holds from the start too: `mi mcp` and `mi serve` start with such
a file, so your agent can tell you what is wrong. Once the file is right, mi works again at the next call. The agent's answer never
quotes the file, since a key can be in it in the wrong place. `mi doctor` shows you all of it.

**After an upgrade, reconnect the sessions that were open.** Each still runs the mi it began with. Once you use a setting that is new, such as a limit
for a key, an older one answers `config_error` and does nothing, since it must not ignore a limit. The setting is fine: leave it in, and reconnect or restart that session.

## Ask only before a change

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

**To have longer to answer,** set `confirm_seconds` under `[limits]`, up to an hour. The question goes when your agent cancels its call or ends, so you don't approve
something for nobody. Your agent has a time limit of its own for a call (in Codex, `tool_timeout_sec` under `[mcp_servers.mi]`).

**You get one question at a time,** also when several agents ask. The others wait in line for up to `queue_seconds`, in the order they came, and are
then told that mi is busy.

## Limit how often a key is used

```toml
[secrets.github]
ref = "op://Personal/GitHub/token"
max_changes = "20/day"          # or both: ["5/hour", "20/day"]
max_uses = "500/day"            # reads too
```

At the limit mi sends nothing, and tells the agent in how long the next one is possible. Only you can raise it, here, and it
applies at the next call. It bounds what an agent in a loop can do, or one that a page tricked.

- **`max_changes` counts what `confirm = "changes"` would ask about:** each request that isn't a read, also a later one in the same task that
  doesn't carry the key. **`max_uses`** counts each request with the key, and each that [swaps it for a token](#an-api-that-wants-a-short-lived-token). A redirect that sends the request again counts again.
- **A key that is swapped for a token** needs a `max_uses` of at least 2: asking for the token is one use, and the request is another. A token serves until it
  expires, often for an hour.
- **The period is the last 60 minutes or 24 hours,** not a calendar's.
- **All your agents share one count,** and so do you with `mi run`. Starting a new session doesn't reset it. An attempt counts even if no answer came.
- **A command that gets the key** counts as one change for each run, since mi can't see what it does.
- **A key with a limit can't be given to an [attached MCP server](mcp-servers.md) or a [mailbox](read-mail.md),** where mi can't count: mi refuses
  such a config. An env file's keys can't have one yet.
- **The count** is `caps.json` in mi's state folder: names of keys and times. If mi can't read or write it, it sends nothing with that key
  (`cap_unknown`). Delete it to begin a new count.

`mi secrets add` takes `--max-changes 20/day` and `--max-uses 500/day`. mi 0.4.0 and earlier refuse a config with either.

**It counts requests, and not what they cost.** 20 changes may be 20 comments or 20 orders. For money, set a limit at the provider too.

## Open a key for a while, or turn everything off

**First, if the service can do it, take a key that ends at the service itself:** a token that lasts an hour, or an SSH certificate. That one is of no
use to a thief either. `locked` only ends what mi does with a key. mi can [swap a key for such a token](#an-api-that-wants-a-short-lived-token) for some services.

```toml
[secrets.router]
ref = "keychain://mi/router"
allow_urls = ["https://router.lan/"]
locked = true
```

```bash
mi allow router --for 4h
```

Until you run that, no agent can use the key. mi asks you in a dialog first. Then the key works for 4 hours, in every agent that has mi, and is locked again by itself.

- **You can add `locked = true` at any time,** and it holds from the next call on. A task of `run_task` that is running keeps the settings it began with.
- **It works for more than keys:** an env file (all of its keys), a database, a mailbox, a command and an MCP server. What needs a locked key is locked with it.
- **How long:** `30m` or `4h`, at most 24 hours, and an hour if you don't say. It ends sooner when the computer starts again, or when its clock is set to another
  time. `mi lock router` ends it at once.
- **`mi allow`** alone lists what is locked, and what is open until when. Your agent sees it in `list_secrets` (but for MCP servers). When it needs a locked key, it is told
  which command you have to type.
- **A name opens all that has it:** if your MCP server and its key are both `github`, both are opened. The question names each.

### Turn everything off

```bash
mi lock --all
```

From then on mi uses nothing for any agent: no key, command, database, mailbox or MCP server, with `locked` or without. It works at once in every mi that is running,
`mi serve` and `mi with` too, and also if mi's config is broken. `mi allow --all` ends it, and asks you first. What has `locked = true` then needs its own `mi allow` again.

- **What had left isn't taken back.** A request that was on its way still arrives, and your agent gets its answer. A command that was running goes on until it ends,
  for ten minutes at most (`timeout_seconds`).
- **A program that [`mi attach`](mcp-servers.md) started has its key for as long as it runs,** so mi stops it within a few seconds. Connect it again once it is open. The
  same happens when its time is over.
- **You can still change keys** in a terminal, such as with `mi secrets rotate` and `mi envfile set`, since a key that got out has to be replaced.
- **Only mi 0.5.0 and later know this lock.** An older one doesn't, whether it was running already or starts afterwards, and goes on using your keys. So restart
  your agents once after you update, and update the plugin for Claude Code too if you have it: `claude plugin update mi@theralabs`.

### What it doesn't stop

An agent with an open shell runs as you. It can type `mi allow` too, and then the dialog asks you: say no if you didn't type it. But it can also change mi's files and its
config, or read a key where you keep it, if nothing stops it there. So this helps against an agent that makes mistakes, or that a page tricked into using mi, and not against a program that
sets out to get past mi. [Keep your agent out of your key files](keep-agents-out-of-env.md) as well.

**On a machine with no screen** there is no dialog, so mi asks at the terminal. That is weaker: a program can answer there if it has a terminal of its own.

If mi can't read which keys are open (`open.json` in its state folder), what has `locked = true` counts as locked. mi 0.4.0 and earlier refuse a config with `locked`.

## Inject slots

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

## Read-only keys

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

## How an API takes its key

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

## An API that wants a short-lived token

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
- **`check_secret` tells you which of the two was refused,** the key or the token. `mi history --uses` marks each swap with `exchange`.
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

## An API that gives no key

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
  there, and your agents' sessions take turns with it. If the keychain fails at that moment, you have to sign in again.
- **`mi secrets remove calendar --delete-value`** deletes it. Taking the access away is up to you, in your account at the service.

[Let your agent use a service you sign in to](sign-in.md) has every step, and what Microsoft and
Atlassian need. It was tested against a local server only: nobody has run it with a real account yet.

## A server with its own certificate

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

[Let your agent read your home server](home-server.md)
goes through all of it with Proxmox.

## Behind a company's proxy, or a network that inspects TLS

**mi uses no proxy.** It connects to each site itself, so that no proxy gets a request with your key in it. It ignores `HTTPS_PROXY` and the proxy in
your computer's settings. In a network where only a proxy gets out, mi can't reach a public site: it says that the host could not be
resolved, or that the connection failed, and that a proxy is set.

**A network that inspects TLS works,** once mi knows the company's own certificate. Such a network opens each connection, so every site shows a certificate
that the company signed, and mi refuses it (`cert_untrusted`). Don't pin each site. Start mi with `SSL_CERT_FILE` set to a PEM file that has the
company's certificate. In Claude Code:

```bash
claude mcp add --env SSL_CERT_FILE=/path/to/company.pem --scope user mi -- mi mcp
```

- **That file takes the place of the system's list.** If your network leaves some sites alone, it needs the public certificates too: put both into one file.
- **Python 3.13 and later takes fewer certificates.** If the error then names an extension, such as `Missing Authority Key Identifier`, your company's certificates
  lack it. Install mi with an older one: `uv tool install --python 3.12 mi-subagent`.
- **Who can read such a network's traffic can read your key,** as with every program you use there.
- `mi doctor` says when a proxy is set, and which file `SSL_CERT_FILE` names. Run it with the same settings as your agent has.

## What a command may be run with

There are two ways to say it, and a command has one of them:

- **`allow_args` looks at each argument alone.** Every one has to match a pattern in full. `arg_count` says how many there are.
- **`allow_lines` looks at all of them as one line.** That line has to match a pattern in full, so it can say which go together:

```toml
[secrets.github]
ref = "keychain://mi/github"

[commands.gh]
path = "/opt/homebrew/bin/gh"
env = { GH_TOKEN = "github" }
allow_lines = ["(issue|pr) list( --repo me/[a-z][a-z-]*)?"]     # and not `issue delete`, or `secret list`
```

The line is what the agent gave, without the program and `args_prefix`. An argument that a shell would have to quote is quoted in it, with
`'...'`, so `"list --repo me/app"` as one argument doesn't pass for three. Any character but `A-Z a-z 0-9 _ @ % + = : , . / -` is a
reason for quotes, and so is a `=` or `%` at the start.

- **`mi commands add kubectl`** writes such a list for [a Kubernetes cluster](kubernetes.md).
- **`deny_lines`** refuses a line that has a match anywhere in it, and wins. `deny_args` can stand beside both.
- **`ask_other = true`** asks you about a line that isn't listed, with all of it in the dialog. Without it such a line is refused.
- A run that `allow_lines` lists goes unasked, as with `allow_args`. `confirm = true` asks about those as well.

## A command on a server

With `[commands.NAME.ssh]` in place of `path`, the command runs on another machine: the arguments are the program there and its own.
[Let your agent look after a server](ssh.md) has every step.

- **Only the line goes there.** `env`, `stdin`, `env_file`, `args_prefix`, `pass_env`, `real_home`, `allow_args`, `deny_args` and `arg_count`
  can't go with `ssh`: the config is refused. The first word is a program's name, and no word has a newline or another control character.
- **With no `allow_lines` every run asks,** one from your own terminal too. `confirm = false` turns that off.
- **`key`** is the name of a secret that holds a private key: Ed25519, ECDSA or RSA, with no passphrase, as OpenSSH or in PEM.
  `mi secrets add NAME --from-file FILE` keeps one in the keychain, if it is in OpenSSH's own form, as `ssh-keygen` writes them. **`password`** is the name of one that holds the account's password.
- **`host_key`** is the type and the key, as `ssh-keyscan` prints them. mi accepts no other, and doesn't look in your `known_hosts`.
- **Nothing of your own SSH setup is used:** no `~/.ssh/config`, no key in `~/.ssh`, no agent that is already running.
- **It needs `ssh`** (and for a key `ssh-agent` and `ssh-add`) in `/usr/bin`, `/bin` or `/usr/local/bin`. `mi doctor` says if one is missing. Not on Windows.
- An mi older than this refuses a config that has one.

## An agent in a container or a VM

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

[Let an agent in a container or a VM use your keys](agent-in-a-container.md)
has the steps, and what this doesn't protect from.

<!-- {% endraw %} -->
