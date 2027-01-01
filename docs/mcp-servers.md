# Give another MCP server its key, without showing it to your agent

Your agent uses other MCP servers beside mi: GitHub's, Notion's, a database's. Their keys often sit as plain text in the
agent's own config, where the agent can read them, and which a team then can't share. With `mi attach`, that config names
mi instead:

```json
{ "mcpServers": { "github": { "command": "uvx", "args": ["mi-subagent", "attach", "github"] } } }
```

mi starts the real server with the key, passes the messages on, and takes the key out of what the server answers. You can
also say which of the server's tools the agent gets, and `mi history --uses` shows which it called.

**What was run, and what wasn't.** On 30 December 2026, on macOS, with a made-up key: two published servers that need no
account, `@modelcontextprotocol/server-everything` with `npx` and `mcp-server-time` with `uvx`, driven by a small MCP client.
What the first one sent, a picture included, came through byte for byte. Claude Code 2.1.355 used a small made-up server through
mi: it saw `[REDACTED]` in place of the key, and only the tool it was allowed. The tests ran on Linux too. mi was **not** run with a
server that needs a real account, such as GitHub's below, with `docker`, or from another agent. The GitHub
example goes by that server's own README. What was run over HTTP is said [below](#a-server-over-http). If something differs,
[tell us](https://github.com/TheRaLabs/mi/issues).

You need [mi](https://github.com/TheRaLabs/mi#quickstart), but no local model, so you can skip `mi init`.

## 1. Store the key

```bash
mi secrets add github --keychain keychain://mi/github --store
```

It asks for the key, which isn't shown. A key in 1Password or any [other store](stores.md) works too. A key that only a
server gets needs no `--url`: that says where mi itself may send it.

## 2. Add the server

After `--` comes what the agent's config has now as `command` and `args`:

```bash
mi servers add github --env GITHUB_PERSONAL_ACCESS_TOKEN=github --allow-tool "get_.*" --allow-tool "list_.*" \
    -- github-mcp-server stdio
```

- **`--env VAR=SECRET`** says which variable gets which key. It takes the key's name in mi. If you type a key there, or in
  the server's arguments, mi refuses it and says how to store it.
- **`--set VAR=TEXT`** is for settings that aren't secret.
- **`--allow-tool PATTERN`** lets the agent have only the tools whose whole name matches. `--deny-tool PATTERN` takes away
  those with a match anywhere in their name. Both are regular expressions, and you can give each several times. With
  neither, the agent gets every tool.

This writes a `[mcp_servers.github]` block into [mi's config](configuration.md), and prints the line for Claude Code, Codex,
Claude Desktop, Cursor and VS Code. mi changes no other program's config. **Take the old entry out yourself,** with the key
in it. That key was readable until now, so it is best to replace it with a new one.

## 3. See that it works

```bash
mi servers check github
```

This starts the server, lists its tools and which of them your agent gets, and stops it again.

## A server over HTTP

Many services run an MCP server themselves, at an address. There mi starts nothing. It sends each message of your agent to that
address with the key, and passes the answer on:

```bash
mi secrets add notes --keychain keychain://mi/notes --store --url "POST https://mcp.example.com/mcp"
mi servers add notes --url https://mcp.example.com/mcp --secret notes
mi servers check notes
```

- **The key goes only where its own config allows.** Its `allow_urls` must allow a POST to the server's address. `auth` says how
  it is sent, as for [any API](configuration.md#how-an-api-takes-its-key).
- **A key that mi swaps for a short-lived token works,** and so does [a sign-in](sign-in.md). mi gets a new token when the old one
  ends, also in the middle of a session. Your agent sees neither.
- **Progress arrives as it happens,** and several requests can be open at once, up to 32.
- **`confirm` asks once,** when your agent connects, with `"changes"` too: a question before each message would be one nobody reads.
- **What the site says when it refuses doesn't reach your agent.** It gets mi's own words: the status, which key it was, and what
  renews it. Only an error in MCP's own form is passed on, since a version is agreed that way.
- **An answer has to be plain UTF-8,** as MCP says. In another charset, or compressed, it could have the key in a form that mi doesn't
  find, so mi withholds it and tells your agent why.
- **If the server ends the session,** mi begins a new one, and tells your agent to try once more. mi never repeats a call itself.
- **A request may take as long as the server keeps sending something,** at least every 5 minutes. Your agent can cancel it at any time. The server has two
  minutes for the first hello.

What was run: on 30 December 2026, on macOS, with made-up keys, against small servers of our own (JSON and event streams, a sign-in whose
token ended every two seconds) and `@modelcontextprotocol/server-everything` in its HTTP mode. What that one sent came through the same as to a
client without mi, and mi went on after it was restarted. **No server that needs an account was used.**

### Google Calendar and Gmail

Google's [terms for AI tools](https://workspace.google.com/terms/ai-tools), last changed on 21 December 2026, say that an AI agent must reach
Gmail, Calendar, Drive and the rest through Google's own MCP servers. This is how to do that with mi. It follows
[Google's page](https://developers.google.com/workspace/guides/configure-mcp-servers), read on 30 December 2026. **Nobody has run it with a real
Google account yet.** Without an account, we only saw that Google's Calendar server answers the messages mi sends.

1. **Make a client of your own.** Google's page has a **Quick setup for personal use** that turns on the APIs and makes the client in one
   go: take the one for a **Desktop app**. **Use this client for an AI-powered agent** has to stay selected, or the servers refuse
   its tokens. To do it by hand, turn on both services for each product in one Google Cloud project: the **Calendar MCP API** and the
   **Google Calendar API**, the **Gmail MCP API** and the **Gmail API**.
2. **Store its client secret,** which this asks for:

   ```bash
   mi secrets add google_client --keychain keychain://mi/google_client --store
   ```

3. **Sign in once,** with your own client ID. These scopes only read:

   ```bash
   mi secrets login google --provider google --client-id 1234-abc.apps.googleusercontent.com --client-secret google_client \
       --scope https://www.googleapis.com/auth/calendar.calendarlist.readonly \
       --scope https://www.googleapis.com/auth/calendar.events.freebusy \
       --scope https://www.googleapis.com/auth/calendar.events.readonly \
       --scope https://www.googleapis.com/auth/gmail.readonly \
       --url "POST https://calendarmcp.googleapis.com/mcp/v1" --url "POST https://gmailmcp.googleapis.com/mcp/v1"
   ```

4. **Add the servers.** One sign-in does for both:

   ```bash
   mi servers add calendar --url https://calendarmcp.googleapis.com/mcp/v1 --secret google \
       --allow-tool "list_.*" --allow-tool "get_event" --allow-tool "search_events" --allow-tool "suggest_time"
   mi servers add gmail --url https://gmailmcp.googleapis.com/mcp/v1 --secret google \
       --allow-tool "list_.*" --allow-tool "get_.*" --allow-tool "search_threads"
   ```

   Then `mi servers check calendar`. Google lists its tools to anybody, so this doesn't show that a call works: ask your agent for one.

- **To change things too,** sign in again with a scope that allows it: `https://www.googleapis.com/auth/calendar.events` for events,
  `https://www.googleapis.com/auth/gmail.compose` for drafts. Allow the tools as well, such as `create_event`.
- **Google asks before a change that matters,** such as an email that goes out. The question comes to you through your agent's program, which has to
  support that (MCP calls it form elicitation), and mi passes it on. mi can't tell who answered: you, or a program that answers by
  itself. For an agent that can't ask, Google has the same address with `/mcp/v1self`, with fewer tools. Give the key that `--url` too.
- **Drive, Docs, Sheets, Slides, Chat, Tasks and contacts** have such servers as well. Google's page has their addresses and scopes.
- **A 401 or 403 to a call,** says Google's page, comes from a scope that is missing, from one of the two APIs being off, or from a client that isn't set to
  be for an agent.

## How the server runs

- **It gets its keys, its settings and little else.** None of the agent's variables reach it, but those you name with
  `--pass-env`. Its `PATH` is its own folder and the system's.
- **It starts in an empty folder,** so a file in your project can't change what runs with your key. A server that works on
  the current folder needs that folder's path as an argument.
- **Its home folder is empty too,** unless you give `--real-home`. mi does that by itself for `npx`, `uvx` and `docker`, which
  keep their downloads and settings there. A server with your home folder can read every login in it.
- **It isn't in a sandbox.** It runs as it would without mi.
- **It ends with your agent.** mi closes its input, gives it 5 seconds, asks it to end, and then kills it with all it started.
  On Windows, what the server started is killed only while the server itself still runs. If mi itself is killed (`kill -9`), the server's input
  closes, which ends any that follows the MCP standard.
- **A key with `confirm`** asks you each time the server starts, before the key is read. Some agents wait only a short time
  for a server to start, so answer soon.
- **On Windows,** `npx` is a batch file, which mi doesn't run. Give `node` and the path of `npx-cli.js` instead.

## What your agent can and can't do

- **It gets the key redacted,** in plain text and in every encoding mi knows, in the answers and in the server's log lines. mi
  leaves the rest of each message as it is. It doesn't guess here at what else could be a key, since that would break page
  cursors and pictures.
- **A tool you don't allow is never called.** It isn't in the list the agent gets, and mi stops a call to it, whatever the list
  said. `allow_tools` is about tools only: the server's resources and prompts pass.
- **A message that mi can't read for sure isn't passed on,** since the server might read it in another way.
- **A change in mi's config counts at the next call,** and for one that still waits for a token. A tool you take away is gone at once. If you change the server or its
  key, mi passes nothing more on until the agent connects again.
- **Each start and each call is recorded** before it goes on, with the server's name and the tool's, and never an argument. If mi
  can't write that, the call doesn't go on.

What mi can't stop:

- **The server itself.** A program has the key, and can send it anywhere. A server over HTTP gets the key or its token with each message.
  Only add one that you trust with it.
- **A key in another form.** One that the server splits over two messages, or changes in a way mi doesn't know, isn't found.
- **An agent with an open shell.** It runs as you do, and can read the environment of a running program. See
  [Can your agent still read your .env?](keep-agents-out-of-env.md)

## Not yet

- **A message that a server over HTTP sends unasked,** outside the answer to a request: mi opens no stream for those. So a change in its list of
  tools shows once your agent connects again.
- **Going on with an answer that broke off.** Some servers over HTTP offer that. mi says that the answer didn't come whole.
- **A program can't have a key that mi swaps for a short-lived token,** or a sign-in: it would end while the program runs. Over HTTP it works.
- **An agent in a container** has none of these servers.
