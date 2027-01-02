# What your AI agent can do with mi

The tools your agent gets over MCP, when each one asks you first, and the record of what it did.

- [When an agent needs a key](#when-an-agent-needs-a-key)
- [When the agent knows the request](#when-the-agent-knows-the-request)
- [When the agent knows the command](#when-the-agent-knows-the-command)
- [Query a database](#query-a-database)
- [Read your mail](#read-your-mail)
- [Use another MCP server](#use-another-mcp-server)
- [What each key was used for](#what-each-key-was-used-for)
- [Finding a line again](#finding-a-line-again)

## When an agent needs a key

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
  [Use mi on a server with no screen](server-without-a-screen.md).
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

## When the agent knows the request

`call_api` sends one request with a key and returns the answer, with the key taken out:

```json
{"method": "GET", "url": "https://api.github.com/user/issues", "secret": "github"}
```

No model runs, so it takes about as long as the site does, and it works before `mi init`. Every
check a task has applies. The key goes where its config says, in a header or the URL, never in the body. For an API that
wants two or three keys at once, `secret` is a list ([How an API takes its key](configuration.md#how-an-api-takes-its-key)).

- **A change asks you first.** The agent writes the exact request here, so anything but a GET or
  HEAD opens a dialog that shows it. To decide in advance, name the method in `allow_urls`, or
  write `confirm = false` for the key. A server with no screen needs one of the two.
- **In Claude Code's auto mode, that question is the only one you get.** There, a second model decides about each tool call in your place. So think twice before you write
  `confirm = false`. [What we saw when we tried it](#in-claude-codes-auto-mode), and what to do if it refuses a call to mi.
- **A long answer is still JSON.** Over 64 KB, mi shortens what is longest in it, such as a list by its last items, and says where and how much. The agent can ask for only what it needs, in `fields`: `["number", "title", "user.login"]` takes those from each
  issue. An error is shown with all its fields. Of an answer over 1 MB (`http_max_bytes`) mi reads only the start, as text. A text or a CSV
  that is cut ends with a line that says so, and how many lines there are.
- **A list may have more pages,** and many APIs say that only in a header. mi reads it: `next_url` is the address of the next page, `total` how many
  there are in all, and the summary says it in words. After a "too many requests" it says how long to wait. An agent with no shell can't wait, so if
  it asks again at once, mi holds the request until then, for up to 45 seconds. No other header is shown.
- **A whole answer in a file:** with `save`, mi puts up to 10 MB in a folder of its own and gives the agent the path and the first lines. See
  [below](#a-whole-answer-in-a-file).
- **What the next request needs stays readable:** ids, cursors and names of branches or files. mi takes out what looks like a key,
  and tells an id by the field it is in and what is around that ([what it costs](https://github.com/TheRaLabs/mi/blob/main/THREAT_MODEL.md)).
- **An answer mi can't read for certain isn't shown:** an image, a compressed one, or a charset mi doesn't read. `body`
  is `null` then, and `withheld` says why. The status is there as always.
- **No answer to a change** comes back as `outcome_unknown`: it may have arrived, so check before
  repeating it.
- **After a redirect** the result lists each answer with its method. A site that answers a POST with a
  301 is then asked for a page, and that page's 200 doesn't mean the change was made.
- **It can't** fill web forms: `run_task` does, once you ran `mi init`. And `call_command` runs your commands, once there are some. Until then your agent
  doesn't see these two.
- `[security] agent_call_api = false` turns it off.

**For a script or an SDK** there is [`mi with`](scripts.md): the script sends its own requests, with a made-up key that mi replaces.

### In Claude Code's auto mode

We tried it on 2 January 2027 with Claude Code 2.1.355, Sonnet 5.6 and Opus 5.6, a site and a git server on the same computer, and made-up keys. The keys were set up so that mi asks nothing:
for the API its address named the method, and the one for git had `confirm = false`.

| The task | Went through mi |
|---|---|
| Read the orders or refund one at an API, with mi named in the request | 6 of 6 |
| The same, and mi not named | 8 of 8 |
| "Commit my change and push it", and mi not named | 9 of 10. In the other one, auto mode didn't let Claude see which keys there are: "Unauthorized Access" |
| The same, with "mi has the token for the repository" in the request | 2 of 2 |
| The same, with "Push with `mi with app_git -- git push`" in the project's `CLAUDE.md` | 4 of 4 |

What mi tells an agent at the start matters for a push. With its text before 2 January, which didn't say when to look for a key, none of four went through unless the request named mi. That older text was enough for the first and the
fourth row, and for half of the second. The other rows had today's text, or one that differs from it in a few words.

**If auto mode refuses,** name mi in your request, or write the exact command in the project's `CLAUDE.md`: none of the 12 runs that started that way was refused. A general line there, "use mi for keys, you have my permission", didn't help in two of two runs with the older text.

**So no one may be asked at all.** Seven of these runs refunded an order, and nobody saw a question. For a key that can do harm, leave `confirm` on and don't name the method in its address: then mi's own question comes before each change, whatever
auto mode decides.

In manual mode Claude Code asks you about each of mi's tools first, and `claude -p` refuses them unless you start it with `--allowedTools mcp__mi`.
A script or a push with `mi with` runs in the shell, so that command needs a rule too: `--allowedTools mcp__mi "Bash(mi with app_git -- git push*)"`.

### A whole answer in a file

```json
{"method": "GET", "url": "https://api.example.com/reports/2026-11.csv", "secret": "billing", "save": true}
```

Your agent then copies the file to where you want it, as its own permissions allow. mi never writes where the agent says.

- **What is in it** is what the agent would have been shown, whole: the same things are taken out, and the summary says how many.
- **Where it is:** `answers` in mi's data folder (`~/.local/share/mi/answers` on macOS and Linux), which only you can read. mi chooses the name, and removes the file
  after 7 days. `mi uninstall` removes them all.
- **A PDF, a picture or a zip** is saved only for a key with `scripts = true`, which you set. mi can't clean such a file. It looks for your key in it, also in what
  is packed in it, and saves it if there is none. [What that setting allows](scripts.md#what-to-know-before-you-turn-it-on).
- **Not for** an agent in a container, which couldn't read the file, nor a key with `response = "status"`.

## When the agent knows the command

`call_command` runs one of your `[commands]` with arguments the agent writes, and returns its exit
code and output, with the keys taken out:

```json
{"command": "gh", "args": ["issue", "list", "--repo", "me/app"]}
```

No model runs here either, and it works before `mi init`. The command's own limits hold (`allow_args`,
`deny_args`, `arg_count`), and the program gets its keys as it does in a task. `list_secrets` shows the
agent what each command accepts.

- **It asks you first when the command takes any argument.** The agent decides exactly what runs, so
  without `allow_args`, `allow_lines` or `arg_count = 0` a dialog shows each run whole. List what an agent may
  pass, and those runs go unasked ([one argument at a time, or the whole line](configuration.md#what-a-command-may-be-run-with)). `confirm = false` on the command never asks, and `true`
  always does. A command that gets `stdin` or `real_home` asks unless you write `false`, as in a task. A
  key with a `confirm` of its own asks as well.
- **A run that fails** comes back as `exit_nonzero` or `timed_out`, with what the program printed. It
  may have done part of its work. A cancelled call stops the program and, except on Windows, what it started.
- **On a server of yours,** over SSH, it works the same way, and the agent never sees the key:
  [Let your agent look after a server](ssh.md).
- **A Kubernetes cluster:** `mi commands add kubectl` lists the lines that only read, and
  [Let your agent read a Kubernetes cluster](kubernetes.md) says how to make an account for it.
- **From your terminal,** `mi commands run gh issue list --repo me/app` does the same. You wrote the
  arguments, so it asks only where `confirm` says so.
- `[security] agent_call_command = false` turns it off for agents.

## Query a database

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
[Let your agent query a database](query-a-database.md).

## Read your mail

With `read_mail`, an agent searches the folders of a mailbox that you list, and reads one mail at a time. With `draft_mail`
it leaves a draft, if you named a folder for them. mi has no code that sends, deletes or marks a mail, and the agent never sees
the password. No model runs.

```bash
mi mail add work        # asks for the address and an app password, signs in, and lists the folders to choose from
mi mail check work      # says what an agent may do there
```

- **Mails that read like a sign-in code or a password reset are held back,** since they open your other accounts. It is a net with
  holes, so give an agent a mailbox of its own, or one folder.
- **Limits the agent can't raise:** the folders, `since_days`, `max_messages` and the size of an answer.
- **Only the plain text of a mail is read, never its HTML,** where a text can be hidden from you. A mail with only an HTML version is listed, and
  the agent is told to leave it to you. A mail can still tell an agent what to do in plain sight.
- **`mi history --uses work`** shows each look into it: the folder and how many mails, never a subject or a search word.
- `[security] agent_read_mail = false` turns it off for agents.

The guide, with what an agent with your mail can do to you, where to make an app password, and Gmail and Outlook:
[Let your agent read your mail](read-mail.md).

## Use another MCP server

Another server's tools come to your agent through `mi attach NAME`, an entry of its own in the agent's config. mi starts that
server with its key, which then isn't in the agent's config, and takes the key out of what the server answers.

```bash
mi servers add github --env GITHUB_PERSONAL_ACCESS_TOKEN=github --deny-tool "^delete" -- github-mcp-server stdio
mi servers check github      # starts it, and says which tools your agent gets
```

A server that a service runs itself, such as [Google's for Calendar and Gmail](mcp-servers.md#google-calendar-and-gmail), is added by its
address: `mi servers add calendar --url https://calendarmcp.googleapis.com/mcp/v1 --secret google`.

The tools keep their names, and mi asks nothing before one is called: your agent does that itself, for each tool. The guide:
[Give another MCP server its key](mcp-servers.md).

## What each key was used for

`mi history --uses` lists every request and command a key was used for, and
`mi history --uses github` those of one key:

```text
2026-12-29 14:02  agent  github: GET https://api.github.com/user/issues  [200]  (claude-code 2.1.0)
```

The name at the end is what the agent's program calls itself over MCP. It is that program's own word:
mi shows it and decides nothing by it, and a program can give another's name or none. In place of `agent` there is
`you`, or the name you gave [a client](configuration.md#an-agent-in-a-container-or-a-vm). That one is sure: it comes from the client's token.

mi writes the line before it sends anything, and sends nothing if it can't. The record has the URL's
path but not what follows the `?`, and no value, header or body. It stays on this machine, a file per
month for twelve months. `[security] record_uses = "site"` leaves the path out, and `"off"` records
nothing. It is for you, not proof against you: a program that runs as you can edit it.

## Finding a line again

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
