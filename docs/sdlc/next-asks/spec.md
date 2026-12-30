# What people ask of tools like this, and what mi builds next

**Date:** 2026-12-30 · **Status:** being built. The operator asked for an unattended run that finds
the gaps, builds them and merges them. Each default taken without them is under "Decisions".

## Where the asks come from

Read on 2026-12-30: five Reddit threads from the last month, and the issue lists of the two most used
open-source tools of this kind. A loud thread doesn't prove demand, so the count is given.

| # | Gap in mi | Who asks | Section |
|---|---|---|---|
| 1 | An agent that knows which command to run still needs the local model (13 to 36 s, and it can pick the wrong tool) | People already give agents keys through a command: `op run`, `kubectl`, Ansible, a restricted shell ([r/ClaudeAI](https://www.reddit.com/r/ClaudeAI/comments/1ycxbyt/), [r/selfhosted](https://www.reddit.com/r/selfhosted/comments/1yswia4/), [r/homelab](https://www.reddit.com/r/homelab/comments/1yhuckc/)); [onecli#129](https://github.com/onecli/onecli/issues/129) | C |
| 2 | mi can't talk to a server with its own certificate | r/homelab and r/selfhosted, about 60 comments each: "one read-only API token per service, and a helper that fills it in only for hosts I approved". Proxmox, OPNsense, UniFi and TrueNAS all ship with a self-signed certificate | T |
| 3 | A key limited to reading can't be used with GraphQL, where a read is a POST too | [onecli#568](https://github.com/onecli/onecli/issues/568): a "read-only" agent could change things. Linear, GitHub, Shopify and Railway have GraphQL APIs | G |
| 4 | The record says "agent", not which one, and can't be filtered | [r/AskNetsec](https://www.reddit.com/r/AskNetsec/comments/1ym6iu1/), 78 comments: "a decent way to tell in the logs what the agent did vs what the human did?" | W |
| 5 | APIs that want `Authorization: Token …`, two keys at once, or the key in the URL | The Proxmox API (`PVEAPIToken=`), Discord, Okta, Datadog, Autotask. Found by checking the APIs the threads name | A |
| 6 | An API that first swaps the key for a short-lived token | The most discussed asks at both tools: GitHub App ([onecli#192](https://github.com/onecli/onecli/issues/192), [agent-vault#255](https://github.com/Infisical/agent-vault/issues/255)), Google service account ([onecli#414](https://github.com/onecli/onecli/issues/414)), generic OAuth ([onecli#365](https://github.com/onecli/onecli/issues/365)). r/ClaudeAI: "mint a short-lived token for that one task instead of widening the standing credential" | X |
| 7 | Keys kept in Vault, Doppler, Infisical, or a cloud's own store | [agent-vault#124](https://github.com/Infisical/agent-vault/issues/124), [#249](https://github.com/Infisical/agent-vault/issues/249); one person each in two threads | S |
| 8 | The agent in a container, the keys outside | Designed before this, and now built: [validated-gaps D2](../validated-gaps/spec.md) | D2 |

| 9 | An agent can't query a database without holding its password, and "read-only" is often a setting it can switch off | Found on 2026-12-30 while the rest was being built: ten threads in a month, among them [r/devops](https://www.reddit.com/r/devops/comments/1yqvabc/) (78 comments), [r/mcp](https://www.reddit.com/r/mcp/comments/1yh4bf4/) and [r/sysadmin](https://www.reddit.com/r/sysadmin/comments/1ymc19v/) (about 32 each). They agree on: a role that only reads, limits the agent can't raise, and "the exact SQL, not its own summary" in a log | Q |

## Rules for all of it

- **R0.1** Standard library only at runtime. No new dependency.
- **R0.2** Off, or as it is today, for a config that doesn't use the new setting. An older mi refuses
  a config with a new setting, so a limit is never silently dropped.
- **R0.3** Every path that sends a key or runs a program goes through the code `http_request` and
  `run_command` use today. A new surface adds no second way to send.
- **R0.4** Each guard has a test that fails when the guard is deleted, through the real entry point
  (`Dispatcher`, `Service` or the CLI), not through the helper alone.
- **R0.5** No message, log line or dialog holds a value. Text an agent wrote is shown as the agent's.

## C. `call_command`: run a configured command with no model

`call_api`'s sibling, for `[commands]`.

1. **C1** An MCP tool `call_command` with `command` (a `[commands]` name), `args` (a list of up to 32
   texts of up to 500 characters) and `reason` (optional, 200 characters, for the dialog where the
   user types a value). `POST /v1/command` takes the same. `mi commands run NAME [--] ARGS...` is
   the same for a person, who is asked where a command's `confirm` says so.
2. **C2** It runs `RunCommand().run` with a one-call `ToolContext`: `allow_args`, `deny_args`,
   `arg_count`, the literal check, the record of uses, the history and the scrubbers hold as in a task.
   The task may use only the secrets this command is given.
3. **C3** It asks before a run when the command's `confirm` is true, or when the config is silent and the
   command either gets stdin or `real_home` (as today) or has no `allow_args` and doesn't fix
   `arg_count = 0`. So a command whose arguments the owner listed runs unasked, and one an agent may
   give anything to doesn't. `confirm = false` decides in advance.
4. **C4** `ok` when the program exits 0. Otherwise `error` with `data.error` `exit_nonzero`, or
   `timed_out`, whose summary says that it may have done part of its work. `data` holds `exit_code`,
   `stdout` and `stderr`, scrubbed whole and then cut to what `call_api` cuts to.
5. **C5** No task lock: it shares `call_api`'s limit of calls at once, and holds a place only while the
   program runs, not while a dialog is open. If the config changed while the dialog was open, nothing runs.
   A cancelled call kills the program (the whole process group) and says that it may have done part of its work.
6. **C6** `[security] agent_call_command = true` turns it off when false, as `agent_call_api` does.
7. **C7** `list_secrets` shows for each command what an agent needs to write its arguments: `args_prefix`,
   `allow_args`, `deny_args` and `arg_count`, and whether a call will ask.
8. **C8** It works before `mi init`, and `health` says so.

## T. A server with its own certificate

1. **T1** `[tools.certs]` maps `"host:port"` to `"sha256:<64 hex>"`, the fingerprint of the certificate
   the server shows. For that host and port mi accepts exactly that certificate and no other, however
   it is signed, and checks it after the handshake and **before it sends a byte** of the request.
   A public certificate for the same host is refused too: a pin replaces the check, it doesn't widen it.
2. **T2** A pin doesn't open a private address: `allow_private_hosts` still decides that.
3. **T3** `mi certs add https://pve.lan:8006` connects, sends nothing, and shows the fingerprint, who
   the certificate says it is, and its last day. It asks y/N in the terminal, says how to compare
   the fingerprint on the server itself, and writes the pin. If the host is private and not in
   `allow_private_hosts`, it says that it adds it too, in the same question. `mi certs list` and `mi certs remove`.
   With no terminal it refuses and prints the fingerprint. No agent tool can add a pin.
4. **T4** When a certificate can't be verified, `call_api`, `run_task` and `check_secret` say `cert_untrusted`
   and name the command, and when it isn't the pinned one, `cert_changed`: the server's certificate
   was renewed, or something is in between. No byte of a request reached that server, and the message says
   so. After a redirect, or an earlier step of a task, it also says what was sent before: a caller that
   is told "nothing was sent" may repeat a change that was made.
5. **T5** `mi doctor` lists the pins, and says which are for hosts no secret names.

## G. Read-only for GraphQL

1. **G1** An `allow_urls` entry may start with `GRAPHQL-READ`: `"GRAPHQL-READ https://api.linear.app/graphql"`.
   It allows a POST there whose body mi has read as a query that changes nothing, and nothing else.
   It allows no GET: write a `GET` entry for that.
2. **G2** The body counts as a read only when all of this holds, and mi refuses it with `not_a_graphql_read`
   and the reason otherwise: it is UTF-8 JSON, sent as `application/json`; an object with no name twice
   at its top level; with no member but `query`, `operationName` and `variables`; `query` is text; and
   every top-level definition in it is a `query`, `{ … }` or `fragment`. mi reads the text with a tokenizer
   of its own that knows comments, strings and block strings, and refuses what it can't read. A
   body with a `{{secret:NAME}}` in it is refused. So is a URL whose query names `query`, `operationName`,
   `variables`, `extensions` or a method, decoded and in any case: some servers read those before the body.
3. **G3** Such a request is a read for the rest of the policy too: `confirm = "changes"` and
   `call_api` don't ask, and a limited key's task may send it, but only where an entry of **that key** says
   `GRAPHQL-READ` for the URL. Anywhere else a POST stays a change, whatever its body looks like.
4. **G4** A redirect is checked again with the same rules, the one for the URL's query included.
5. **G5** `request_secret` takes the entry. Its dialog says "read only (GraphQL)".
6. **G6** The docs say what it can't do: a server whose queries have side effects, which GraphQL forbids and
   some do anyway.

*(As built.)* It is stricter than G1 and G2 in three places. The entry is for its **exact** URL, not a prefix: a wide one
(`GRAPHQL-READ https://api.example/`) would otherwise let a POST with a harmless `query` in it reach a REST endpoint that
ignores the body. **Any** query string on the URL is refused, not only one with the names in G2. And a quote or a
backslash inside a block string (but for `\"""`), a lone CR, and any character that isn't printable are refused, since
servers differ on where such a string or a comment ends. mi's own fill of a missing `auth` (`attach.py`) counts such a query as a
read for a key that says so.

## W. Which agent, and finding it again

1. **W1** Each line of the record of uses and of the history has `client`: the name and version the
   agent's program gives in MCP's `clientInfo`, printable ASCII, cut to 60 characters, `""` when it gives
   none. It is the program's own word, so the docs call it that, and nothing is decided by it.
   It travels with the call, never as state of the shared `Service`. It is scrubbed whole **before** it is
   cut to length, in both files: cut first, it could end in the start of a value that no longer matches.
2. **W2** `mi history` and `mi history --uses` take `--since` (`2h`, `7d`, or a date), `--client TEXT` and `--jsonl`
   (one JSON object per line, for a log tool; `--json` stays a list). A line written before W1 has no client and is still shown.
3. **W3** `mi history --keys` gives one line per configured key: when its value was last stored through mi, if
   mi knows, when it was last used, how often in 30 days, and by which clients. A key never used is
   named as such: it is one to remove or to narrow. It says how far back the record goes, and what
   `record_uses = "off"` or "site" leaves out.
4. **W4** `mi doctor` says which keys mi stored over 180 days ago and hasn't replaced.

## A. How an API wants its key

1. **A1** `auth_prefix = "PVEAPIToken="` puts text before the value in a `header:` auth: with
   `auth = "header:Authorization"`, `auth_prefix = "Token "` sends `Authorization: Token <value>`. Printable
   ASCII, 64 characters. It isn't a secret and is shown wherever `auth` is. Refused with `bearer`, `basic` or `query:`.
2. **A2** `auth = "query:api_key"` adds the value to the URL's query when the request leaves. The URL in a
   dialog, a message, the record, a result and a log is the one without it. A request whose URL
   already has that name is refused. The docs and `mi secrets add` say that a site may log its URLs, so a
   header is better where the API takes one. A redirect never carries it on to another path unless mi adds it again after its own check.
3. **A3** `call_api`'s `secret` also takes a list of up to three names. Each is checked, asked about and recorded
   as one alone is, and two that would use the same header or query name are refused.
4. **A4** `mi secrets add` has `--auth-prefix`, and `request_secret` takes `auth_prefix`, shown in its dialog.
5. **A5** `mi secrets add NAME --api proxmox|discord|datadog|…` fills in `allow_urls`, `auth` and the prefix for
   APIs whose own docs were read for it. It prints what it wrote.

*(As built.)* A1: a prefix is also refused for the `Cookie` header, and no `auth` may name a header that steers the request
(`Host`, `Content-Length`, …). A2: `request_secret` refuses `query:` and gives the terminal command, and a `query:` key can't have
a `GRAPHQL-READ` entry or go beside a key that has one. A redirect's address that repeats the key has it taken out and added again after the
checks, and isn't followed when it has the key elsewhere or another value under its name. A3: names that differ only in punctuation
count as the same place. A5: Proxmox also needs `--auth-prefix`, since the token's own name goes before its secret.

## X. Swap a key for a short-lived token

1. **X1** `[secrets.NAME.exchange]` says how. The stored value then goes **only** to the exchange's own URL, and
   what comes back goes only where the secret's `allow_urls` says, as its `auth` says. Such a secret is
   for the `auth` slot only and never readable by the model: `model_visible = true`, another `inject` slot, and
   a `[commands]` entry that names it are config errors.
2. **X2** `type = "client_credentials"`: `token_url`, `client_id`, optional `scope`, `audience` and
   `client_auth = "body"` or `"basic"` (RFC 6749, 4.4).
3. **X3** `type = "github_app"`: `app_id`, `installation_id`, optional `repositories` and `permissions`, which
   narrow the token when it is made. The value is the app's private key.
4. **X4** `type = "google_service_account"`: `scopes`, optional `subject`. The value is the JSON key file's
   text. mi uses only `client_email`, `private_key` and `private_key_id` from it, never its URLs.
5. **X5** RS256 is signed with Python's own integers, checked against `openssl` in the tests. mi reads
   PKCS#1 and PKCS#8 PEM, refuses an encrypted key with the command that decrypts it, and refuses keys under 2048 bits.
6. **X6** The token is kept in memory only, until a minute before it ends, for that secret as configured: a
   change to the entry drops it. A 401 with a kept token gets one new token and one more try, only for a GET or HEAD.
7. **X7** Both the stored value and the token are taken out of everything that leaves mi, and the exchange's own
   answer is never returned. A failed exchange says the status and the error code of RFC 6749, 5.2, when it is one, and nothing else.
8. **X8** The exchange request is mi's own: its URL, method and where the key goes come from the config, no caller can
   write one, and it adds nothing to what the key may do in `allow_urls`. It uses the same connection code
   (addresses, certificates, limits, deadline) and follows no redirect.
9. **X9** Replacing or removing a value through mi drops its token, and an exchange that was already on its way
   then can't put the old one back.
10. **X10** The exchange is one more use in the record. `check_secret` does the exchange, and so tells a dead key
   from a refused token.

*(As built.)* X1: an `[envfiles]` key can't have an exchange. X2: a `token_url` may have a query (`?tenant=`). X4 and X5: `mi secrets add --from-file`
stores a key file in the keychain on one line, without what mi doesn't use, and `rotate --from-file` replaces it; `request_secret` can't. X6: a token whose
server doesn't say how long it lasts isn't kept, and none is kept over a day. A 401 to a change drops the kept token, and the change isn't repeated.
X7: beside the status and the code, mi says in its own words what usually causes that answer. X10: `check_secret` always does a new exchange.

## L. Sign in with a browser, for an API that gives no key

The second most asked thing at both tools ([onecli#180](https://github.com/onecli/onecli/issues/180),
[onecli#365](https://github.com/onecli/onecli/issues/365), [agent-vault#149](https://github.com/Infisical/agent-vault/issues/149)):
Gmail, Google Calendar, Microsoft Graph, Atlassian and the like, where a person agrees in a browser. Built on X.

1. **L1** `type = "refresh_token"` in `[secrets.NAME.exchange]`, with `token_url`, `client_id`, and optional `scope`, `client_secret` (the
   name of another secret), `auth_url` and `redirect_port`. The stored value is the refresh token. X's rules hold: it goes to
   `token_url` only, and what comes back goes where `allow_urls` says.
2. **L2** `mi secrets login NAME` is for a person at a terminal: it prints the address and opens it in the browser, waits on
   127.0.0.1 for the answer, swaps the code for tokens and stores the refresh token in the OS keychain. It shows no token.
   `state` and PKCE (S256) are always used. It takes one answer, for five minutes, and then the port closes. No agent tool starts it.
3. **L3** Many servers give a new refresh token each time and end the old one. mi stores the new one **before** it uses the
   access token, so such a key has to be in the OS keychain: `mi secrets login` puts it there, and a server that sends a new
   one for a key kept elsewhere is an error that says so.
4. **L4** Each agent session is a mi process of its own, and a server may end every token when an old one is used twice. So a refresh
   is done under the keychain item's lock, which all of them share, and reads the stored value again inside it.
5. **L5** When the server refuses the refresh token, the answer is `needs_user`, and says to run `mi secrets login NAME`.
6. **L6** `mi secrets login NAME --provider google|microsoft|…` fills in the two addresses for services whose own docs were
   read for it. The person brings their own client ID: mi has none, since one shared by all users would be a secret in a public repo.
7. **L7** `mi secrets add` says when a key needs a login first, and `list_secrets` and `mi doctor` say when one is missing.

*(As built.)* L1: `client_auth` works here too, and what else a service needs in its address goes in `auth_url`'s own query. `scope` is sent at the sign-in only, since a
user may grant less. L2: the redirect is `http://127.0.0.1:PORT/callback`, and for Microsoft `http://localhost:PORT/callback`, as its portal takes no other. L2 and L6: for a name that
isn't in the config yet, `mi secrets login` adds the entry too, and only once the sign-in is stored. L3: a new refresh token that the keychain doesn't take in two seconds is lost, and
the user signs in again: held in memory, it made orders of events that nobody could oversee. L4: the refresh runs on a thread that mi waits for when a signal stops it. Beside the lock is a
note (`signins.py`) which, with the keychain, says all there is to know: that a value was sent, what came of it, whether the server gives new ones at all, and which sign-in it is of, so that a
token outlives another mi's refresh. A value whose outcome is unknown isn't sent again where the server gave a new one before, and is elsewhere (Google): the weak spot is a server's very first
new one. The note has a random key of its own for its digest: the history's belongs to one `MI_HOME`, and the keychain to the user. L6: `google`, `microsoft` and `atlassian`. L7: `mi secrets add` makes no such key, so it has nothing to say: `rotate`, `test` and `request_secret` name `mi secrets login`.

## S. Any store with a command

1. **S1** `[stores.command.NAME]` with `argv` (the first is an absolute path), and optional `pass_env`, `real_home`,
   `timeout_seconds` and `json_field` (the program prints a JSON object, and `#field` names the member that
   is the value, as AWS keeps them). A secret's `ref = "NAME://path#field"` fills `{path}` and `{field}` in `argv`. Never a shell.
2. **S2** The value is stdout without one final newline. An exit code other than 0, no output, or over 64 KiB
   is an error that names the store and the code, never the output or stderr.
3. **S3** `{path}` and `{field}` are whole or part of one argument, and can't start with `-` where they start it.
4. **S4** A store's name can't be a scheme mi has. `mi doctor` runs nothing, and says whether the program is there.
5. **S5** `mi stores add vault|doppler|infisical|aws|gcloud|gopass` writes the block. Its docs name which were run
   against the real tool. One written only from a tool's docs says so when it is added, and in the docs.

## Q. `query_db`: read a Postgres database, and change nothing

1. **Q1** `[databases.NAME]` with `ref` (where the connection URL is kept, `postgres://user:password@host:port/db?sslmode=…`),
   `description`, `confirm`, `max_rows` (200) and `timeout_seconds` (10). An agent names the database and never sees
   its URL, host or user. `[security] agent_query_db = false` turns the tool off.
2. **Q2** An MCP tool `query_db` with `database`, `sql` (one statement), `params` (a list of up to 50 texts, numbers, booleans or
   nulls, for `$1`) and `reason`. No model runs. `mi databases query NAME "SQL"` is the same for a person.
3. **Q3 It can't write, whatever the SQL says.** mi speaks Postgres's protocol itself. Each call is a connection of its own:
   mi opens a transaction with `BEGIN READ ONLY`, sets its limits in it, runs one query of its own (after which Postgres refuses to turn
   the transaction to read-write), and then sends the agent's text with the extended protocol, where the server
   refuses a text with two statements. Then it rolls back and closes. The text must begin with `SELECT`, `WITH`, `TABLE`, `VALUES`,
   `EXPLAIN` or `SHOW`, past comments and brackets, since a read-only transaction still allows `COPY … TO PROGRAM`.
4. **Q4 It refuses a role that could do harm by reading:** a superuser, or a member of `pg_execute_server_program`,
   `pg_write_server_files` or `pg_read_server_files`, or one that may run `dblink` or another function that opens a second connection. The
   answer has the SQL for a role that only reads. `allow_powerful_role = true` in the config overrides it.
5. **Q5 Limits the agent can't raise:** at most `max_rows` rows, asked for in the protocol and not in the SQL; the statement
   timeout; mi's own clock beside it, which sends Postgres a cancel; and the size limit of an HTTP answer.
   A cancelled call cancels the query.
6. **Q6** The password goes only to the server in the URL: by SCRAM-SHA-256; by MD5 or as text only inside TLS. TLS with a
   verified certificate, or one pinned in `[tools.certs]`, is needed for any host but this machine. `sslmode=disable` works for this machine only.
7. **Q7** The answer has the columns (name and type), the rows, how many, and whether there were more. It is scrubbed as an API's
   answer is: the URL and the password in any form, values under a column named like a credential, and what looks like a key.
   A Postgres error gives its SQLSTATE and message, scrubbed, since an agent needs it to fix its SQL.
8. **Q8** The record of uses gets the exact SQL, scrubbed, before it is sent, and afterwards how many rows came back. `record_uses = "site"`
   keeps only the database's name. `params` are data, so they are counted and never recorded.
9. **Q9** `mi databases add NAME` writes the entry. `mi databases check NAME` connects and says what the role may do: what makes it
   refuse (Q4), tables it may write, and columns it may read whose names look personal or secret.
   `mi databases role NAME [--hide TABLE.COLUMN]...` prints the SQL for a role that may only read, and not those columns, so that
   Postgres itself keeps them. mi runs none of it.
10. **Q10** A client (D2) has no databases in this version, nor has a `[commands]` program or the local model.

*(As built.)* Q2: a parameter list is at most 20,000 characters, as the SQL is. Q3: the rollback is a guard of its own, since Postgres
runs `EXPLAIN ANALYZE CREATE TABLE … AS` in a read-only transaction. Q4: it also refuses a role with the `REPLICATION` attribute or
in `pg_signal_backend`, a function in an untrusted language, and a `SECURITY DEFINER` function whose text names `dblink` and the like,
and it counts every role that this one could become. An agent gets the command that prints the SQL for a role, not the SQL. Q5: a lower
`statement_timeout` of the role's own is kept. Q6: `sslmode` only ever makes mi stricter, `channel_binding` works, and other settings are refused. A database's host
needs no `allow_private_hosts`: only the user names it, and to list it there would open it to `http_request`. Q8: the record also has the length of each parameter, since
`query_to_xml($1)` runs a text. Q9: `mi databases role` gives the role no password, `add --store` asks for the URL and
reads it before it is kept, and `mi certs add postgres://HOST:PORT` pins a database's certificate.

**It doesn't do:** writes, MySQL, or hiding a column by its name in the answer. An alias or a function gets past that, so
Q9 has Postgres do it.

## Order

One pull request per letter or pair, in the order C + W, T, G, A, X, S, D2. Each stands alone and can be
reverted alone. X needs A's send path, so it comes after. Q comes last. No release: publishing stays the operator's step.

## Decisions taken for the operator

| Choice | Default taken | Instead | To undo |
|---|---|---|---|
| Is `call_command` on for agents? | On, as `call_api` is. It runs only what the config lists, and an agent could already have the local model run it | Off until turned on | flip `agent_call_command`'s default |
| Ask before a direct run | C3 | Always ask, or as `run_task` does | `asks_directly` in `config.py` |
| A pin for a public host | Allowed | Private hosts only | one check in `parse` |
| `GRAPHQL-READ` as the word | It can't be taken for HTTP's own `QUERY` method | `QUERY` | rename in `config.py` before a release |
| May an agent query a database once one is configured? | Yes, unasked: it can only read, and the user added it for that | Ask each time | `confirm = true`, or the default in `config.py` |
| A key in the URL (A2) | Allowed when the config says so | Never | drop `query:` from `_AUTH` in `config.py` |

## Not built, and why

- **A time window for approvals** ("yes for the next 15 minutes"): asked for in
  [r/AgentsOfAI](https://www.reddit.com/r/AgentsOfAI/comments/1ywfuea/), where others report that broad approvals become
  rubber stamps. `allow_urls` with a method already says "never ask for this one".
- **A proxy that rewrites an agent's own traffic:** what both tools are. mi takes requests instead, so it
  can show and check each one.
