# Let AI agents use your API keys without seeing them

mi is a local credential broker for AI agents. When Claude Code, Codex or another agent needs an API token, a database or
a password, it asks mi. mi runs on your own computer, adds the key at the last moment, sends it only where you allow, and
hands back the answer with the key taken out. For these requests, the agent only sees the key's name.

## Start

Connect Claude Code. You need [uv](https://docs.astral.sh/uv/getting-started/installation/), which gets mi for you:

```bash
claude mcp add --scope user mi -- uvx mi-subagent mcp
```

Add your first key. This asks you for it, and keeps it in your computer's keychain:

```bash
uvx mi-subagent secrets add github --keychain keychain://mi/github --store --url "GET https://api.github.com/"
```

Then start Claude Code and ask: "use mi to list my open GitHub issues". With `GET`, the key may only read.

- **Is the key in 1Password or Bitwarden?** [It can stay there](1password-bitwarden.md).
- **Codex, Cursor or another agent:** `uvx mi-subagent mcp-config` prints what to add for each.
- **Or add no key yet.** When your agent needs one, mi opens a dialog, and you type it there.

There is no account to make. The [README](https://github.com/TheRaLabs/mi#quickstart) has the rest, such as the small
local model that one of mi's tools needs, a 3 GB download that you can skip.

## What it does

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/without-with-mi-dark.svg">
  <img src="images/without-with-mi-light.svg" alt="Without mi: the key is in the chat or a .env file, the agent sees it, and it can be sent anywhere. With mi: the key is in your password manager or keychain, the agent sees its name, and mi refuses a site that isn't on your list.">
</picture>

mi can't protect a key that your agent can already read, such as one in a file it may open. A program that you give a
key, such as another MCP server, has that key. The [threat model](https://github.com/TheRaLabs/mi/blob/main/THREAT_MODEL.md)
says what mi stops and what it doesn't.

It is free and open source, and works on macOS and Linux. Most of it works on Windows too.

## Guides

**Keys you already have around**

- [Nine ways to give an agent a key](ways-to-give-an-agent-a-key.md), compared: who can read it, and when another way is better than mi.
- [Can your agent still read your .env?](keep-agents-out-of-env.md) We tried eight agents, with and without their own settings for it.
- [Claude won't use the password you gave it?](agent-wont-take-a-password.md) It is right. What to do instead, for SSH, an API or a `.env`.
- [Find the keys your agents already have](find-leaked-keys.md), in the formats mi knows.
- [Give another MCP server its key](mcp-servers.md) without having it in the agent's config.
- [Use a .env file](env-files.md) with mi. Your agent has to be blocked from the file itself, too.
- [Replace your Railway keys](rotate-railway-keys.md) without showing them to your agent.

**Things your agent can do without the key**

- [Query a Postgres database](query-a-database.md), and change nothing.
- [Look after a server over SSH](ssh.md), one allowed line at a time.
- [Read a Kubernetes cluster](kubernetes.md), and change nothing.
- [Read your mail](read-mail.md). mi can't send, delete or move any. For Hermes Agent there are [steps of its own](hermes-agent.md).
- [Push with git](git.md), to one repository, without having the token.
- [Run a script that needs a key](scripts.md), if it uses OpenAI's, Anthropic's or Gemini's SDK or lets you change the API's address.
- [Use a service you sign in to](sign-in.md), such as Microsoft 365 or Jira. For Gmail and Google Calendar, the guide says which way to go.
- [Read your home server](home-server.md): Proxmox, a NAS or a router.

**Setting it up**

- [Use a key from 1Password or Bitwarden](1password-bitwarden.md) in Claude Code without it seeing the key.
- [Every place mi can read a key from](stores.md): those two, KeePassXC, the keychain and others.
- [An agent in a container or a VM](agent-in-a-container.md), with the keys outside.
- [A server with no screen](server-without-a-screen.md)
- [Every setting](configuration.md), and [which model runs on your computer](models.md)

**Before you trust it**

- [How it works](how-it-works.md), and [what an agent can do with it](what-an-agent-can-do.md)
- [Who it is for](who-its-for.md), and who it doesn't fit yet
- [The threat model](https://github.com/TheRaLabs/mi/blob/main/THREAT_MODEL.md): what mi stops, and what it doesn't
