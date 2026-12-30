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
example goes by that server's own README. If something differs, [tell us](https://github.com/TheRaLabs/mi/issues).

You need [mi](../README.md#quickstart), but no local model, so you can skip `mi init`.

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
- **A change in mi's config counts at the next call.** A tool you take away is gone at once. If you change the server or its
  key, mi passes nothing more on until the agent connects again.
- **Each start and each call is recorded** before it goes on, with the server's name and the tool's, and never an argument. If mi
  can't write that, the call doesn't go on.

What mi can't stop:

- **The server itself.** It has the key, and can send it anywhere. Only add one that you trust with it.
- **A key in another form.** One that the server splits over two messages, or changes in a way mi doesn't know, isn't found.
- **An agent with an open shell.** It runs as you do, and can read the environment of a running program. See
  [Can your agent still read your .env?](keep-agents-out-of-env.md)

## Not yet

- A server over HTTP (`url` in place of `path`).
- A key that mi swaps for a short-lived token, or a sign-in. It would end while the server runs, so mi refuses it.
- An agent in a container has none of these servers.
