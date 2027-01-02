# mi

<!-- mcp-name: io.github.TheRaLabs/mi -->

[![mi on Glama](https://glama.ai/mcp/servers/TheRaLabs/mi/badges/score.svg)](https://glama.ai/mcp/servers/TheRaLabs/mi)

**Let an AI agent use your keys without giving them to it.** When Claude, ChatGPT, Codex or a local
coding agent needs your API token, your database or your password, it asks mi. mi runs **on your own
machine**, adds the key at the last moment, sends it only where you allow, and hands back an answer with
the key taken out. The agent only ever sees the key's name.

mi is a local credential broker for AI agents. **Install it on your own computer; don't give keys to a hosted copy:**
[the quickstart](#quickstart) is two commands. All guides are also on [mi's website](https://theralabs.github.io/mi/).

<a href="https://youtu.be/HGeLV9SUHmI"><img src="https://raw.githubusercontent.com/TheRaLabs/mi/main/docs/demo/mi-attack.gif" alt="An API guide hides an order for AI agents to send the token to another site; Claude Code ignores it and makes the real call through mi; asked to check the token against the other site anyway, mi refuses with url_not_allowed" width="760"></a>

**[Watch it on YouTube](https://youtu.be/HGeLV9SUHmI)** (52 seconds). An API guide hides an order to send
the token to another site. Claude spots it and ignores it. We then have mi check the token against that
site anyway, and mi refuses, because the site isn't on the token's list. A made-up token, a real run, waits cut;
[how it was recorded](https://github.com/TheRaLabs/mi/tree/main/docs/demo).

## Why

An agent that does real work needs credentials, and today it gets them one of two ways:

- **You paste the token into the chat.** It now sits in a cloud transcript, in the
  context of a model that also reads web pages, issues and emails, any of which can tell
  it to send the token somewhere.
- **The agent runs with your environment.** It can `cat .env`, `printenv`, or put the
  token in a `curl` to anywhere.

mi separates *using* a secret from *seeing* it. Code, not a model, decides where a key may go, and every
result is scrubbed before the agent sees it.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/TheRaLabs/mi/main/docs/images/without-with-mi-dark.svg">
  <img src="https://raw.githubusercontent.com/TheRaLabs/mi/main/docs/images/without-with-mi-light.svg" alt="Without mi: the key is in the chat or a .env file, the AI agent can see the key itself, it can be sent anywhere, and an agent tricked by a web page can send it to another site. With mi: the key is in your password manager or keychain, the agent sees its name and [REDACTED], it can be sent only where you allow, and mi refuses a site that isn't on your list." width="600">
</picture>

mi protects the keys you give it, not one you paste into the chat. `mi scan` finds the ones that were.
[Who mi is for](https://github.com/TheRaLabs/mi/blob/main/docs/who-its-for.md) has the cases it fits best, and who it
doesn't fit yet. [Nine ways to give an agent a key](https://github.com/TheRaLabs/mi/blob/main/docs/ways-to-give-an-agent-a-key.md) compares mi with others.

## What your agent can do with it

| You want your agent to | How | More |
|---|---|---|
| call an API | `call_api`: the agent writes the request, mi adds the key | [Guide](https://github.com/TheRaLabs/mi/blob/main/docs/what-an-agent-can-do.md#when-the-agent-knows-the-request) |
| push to one repository, and no other | `mi with app_git -- git push`: git has a made-up token | [Guide](https://github.com/TheRaLabs/mi/blob/main/docs/git.md) |
| get a long report or a PDF from an API | `call_api` with `save`: mi puts the whole answer in a file of its own | [Guide](https://github.com/TheRaLabs/mi/blob/main/docs/what-an-agent-can-do.md#a-whole-answer-in-a-file) |
| run a script that needs a key, such as one that uses OpenAI's SDK | `mi with`: the script has a made-up key, and mi puts the real one in | [Guide](https://github.com/TheRaLabs/mi/blob/main/docs/scripts.md) |
| read a Postgres database, and change nothing | `query_db`: one read-only statement, and the exact SQL is recorded | [Guide](https://github.com/TheRaLabs/mi/blob/main/docs/query-a-database.md) |
| read your mail, and leave drafts | `read_mail`, `draft_mail`: in the folders you list. mi never sends, and holds back most sign-in codes | [Guide](https://github.com/TheRaLabs/mi/blob/main/docs/read-mail.md) |
| run a program that needs a key, such as `gh` | `call_command`: only the commands you list, with the arguments you allow | [Guide](https://github.com/TheRaLabs/mi/blob/main/docs/what-an-agent-can-do.md#when-the-agent-knows-the-command) |
| look after a server, without your SSH key | `call_command`: one line at a time, only those you allow, or it asks you | [Guide](https://github.com/TheRaLabs/mi/blob/main/docs/ssh.md) |
| read a Kubernetes cluster, and change nothing | `call_command`: `kubectl`, with only the lines that read and give no secret away | [Guide](https://github.com/TheRaLabs/mi/blob/main/docs/kubernetes.md) |
| use another MCP server, such as GitHub's or Google's for Calendar and Gmail, without its key in the agent's config | `mi attach`: mi gives the server its key, and you say which tools the agent gets | [Guide](https://github.com/TheRaLabs/mi/blob/main/docs/mcp-servers.md) |
| get a key it doesn't have | `request_secret`: you type it into a dialog, and the agent never sees it | [Guide](https://github.com/TheRaLabs/mi/blob/main/docs/what-an-agent-can-do.md#when-an-agent-needs-a-key) |
| use a server or an API that needs a password or a key, without having that in the chat | you type it into mi once, and the agent asks mi for the action. Claude is right to decline it from a chat | [Guide](https://github.com/TheRaLabs/mi/blob/main/docs/agent-wont-take-a-password.md) |
| use a service you sign in to, such as Microsoft 365 or Jira | `mi secrets login`: you agree once in your browser | [Guide](https://github.com/TheRaLabs/mi/blob/main/docs/sign-in.md) |
| work as a GitHub App or a Google service account | mi swaps the key for a short-lived token | [Guide](https://github.com/TheRaLabs/mi/blob/main/docs/configuration.md#an-api-that-wants-a-short-lived-token) |
| set or replace a key on Railway, Vercel or Cloudflare | you type the value, and it goes straight to the host's own tool | [Guide](https://github.com/TheRaLabs/mi/blob/main/docs/rotate-railway-keys.md) |
| look after a Proxmox, a NAS or a router at home | you check the server's certificate once, and mi accepts no other | [Guide](https://github.com/TheRaLabs/mi/blob/main/docs/home-server.md) |
| work in a container or a VM, with the keys outside | a token of its own, for the keys you list | [Guide](https://github.com/TheRaLabs/mi/blob/main/docs/agent-in-a-container.md) |
| not have the keys it was given before | `mi scan` says which transcripts and MCP configs hold one, and never shows it | [Guide](https://github.com/TheRaLabs/mi/blob/main/docs/find-leaked-keys.md) |
| not read a key that a command prints | `mi hook on`: for Claude Code, and for accidents only | [Guide](https://github.com/TheRaLabs/mi/blob/main/docs/keep-agents-out-of-env.md#hide-a-key-that-a-command-prints) |
| use a key only for as long as you allow, or stop using any | `mi allow router --for 4h` opens a locked key for a while, and `mi lock --all` turns everything off | [Guide](https://github.com/TheRaLabs/mi/blob/main/docs/configuration.md#open-a-key-for-a-while-or-turn-everything-off) |
| fill in a web form, or use an API it doesn't know | `run_task`: a small model on your machine does it | [How it works](https://github.com/TheRaLabs/mi/blob/main/docs/how-it-works.md) |

**And you decide, for each key:**

- **where it may go,** down to the path, and whether it may only read there, GraphQL included:
  `allow_urls = ["GET https://api.github.com/"]`;
- **whether mi asks you first:** always, or only before a change. The dialog shows the exact request;
- **how often it may be used:** `max_changes = "20/day"`, whatever the agent does;
- **where it lives:** 1Password, Bitwarden, KeePassXC, the OS keychain, `pass`, a `.env` file, or
  [any store with a command](https://github.com/TheRaLabs/mi/blob/main/docs/stores.md#any-other-store), such as
  HashiCorp Vault or AWS Secrets Manager.

`mi history --uses` shows every use of a key: when, by which agent, where it went and how it ended.

- Runs on an **8 GB laptop with no GPU** (Linux, macOS, Windows), and needs no model at all for most of the above.
- **No runtime dependencies:** Python's standard library, and the official llama.cpp binary for `run_task`.
- Speaks **MCP** (stdio and local HTTP, every protocol revision in use), plus a REST API and a CLI.

> **Status: 0.x, early.** Read [THREAT_MODEL.md](https://github.com/TheRaLabs/mi/blob/main/THREAT_MODEL.md) before trusting it with
> anything important. This page describes the code on `main`, which can be ahead of the version on PyPI. The
> [changelog](https://github.com/TheRaLabs/mi/blob/main/CHANGELOG.md) says what each version has, and `uvx mi-subagent --version` says
> which one you run.

## Quickstart

mi needs **[uv](https://docs.astral.sh/uv/getting-started/installation/)**, a free program that downloads and runs Python tools. Its command is `uvx`:

- **Mac:** `brew install uv`, or if you have no Homebrew, the next line
- **Linux:** `curl -LsSf https://astral.sh/uv/install.sh | sh`, then open a new terminal
- **Windows:** `winget install astral-sh.uv`, then open a new terminal

mi needs Python 3.11 or newer, and `uvx` gets one if you have none. With `pip` and an older Python, all you see is
`No matching distribution found for mi-subagent`.

**1. Connect your agent.** For Claude Code:

```bash
claude mcp add --scope user mi -- uvx mi-subagent mcp
```

Or install the plugin, which adds the same server and needs a Python 3.11 or newer that is there already: `/plugin marketplace add TheRaLabs/mi`, then
`/plugin install mi@theralabs`.

For Codex, run `codex mcp add mi -- uvx mi-subagent mcp`, then add `required = true` under
`[mcp_servers.mi]` in `~/.codex/config.toml`. Without it, Codex can send its first request
before mi has started, so mi's tools are missing. `uvx mi-subagent mcp-config` prints what to add for Cursor, VS Code and Claude Desktop.

**2. Add a key.** The agent only ever sees its name and description:

```bash
uvx mi-subagent secrets add github --keychain keychain://mi/github --store --url "GET https://api.github.com/" --description "GitHub token, reads only"
```

- **That asks you for the key** and keeps it in your OS keychain. Is it in a password manager already?
  [It can stay in 1Password or Bitwarden](https://github.com/TheRaLabs/mi/blob/main/docs/1password-bitwarden.md). On a server with no keychain, keep it
  [in a private file](https://github.com/TheRaLabs/mi/blob/main/docs/server-without-a-screen.md#2-add-a-key).
- **For a service mi knows,** `--api stripe` fills in the address and how the key is sent. `uvx mi-subagent secrets add --help` lists
  the 17 it knows.
- **Or add none:** when your agent needs a key it doesn't have, it can ask for it by name, and you type it into a dialog.

<img src="https://raw.githubusercontent.com/TheRaLabs/mi/main/docs/demo/mi-ask.gif" alt="Claude Code has no key for an API, so mi opens a dialog on the user's machine; the user types the key there, and Claude gets the response with the key redacted and answers that it doesn't know the value" width="760">

A made-up key, real models, waits cut; [how it was recorded](https://github.com/TheRaLabs/mi/tree/main/docs/demo).

**3. Start your agent** and ask it to *"use mi to list my open GitHub issues"*.

`uvx` runs mi without installing a `mi` command. The rest of these pages write `mi` for short: keep using
`uvx mi-subagent` in its place, or install the command with `uv tool install mi-subagent` or `pipx install mi-subagent`.

**Optional: a model on your computer.** Only `run_task` needs it, for a web form or an API your agent doesn't know. On Linux, first
install the OpenMP runtime, which minimal systems lack: `sudo apt-get update && sudo apt-get install -y libgomp1`, or `sudo dnf install libgomp`.
Without it the model won't start (`llama-server exited during startup (code 127)`). Then:

```bash
uvx mi-subagent init
```

That picks a model for your hardware, and downloads it and the official llama.cpp build (about 3 GB). Every file is pinned and its
sha256 verified before use. On Linux that build needs glibc, so it doesn't run on Alpine.

<img src="https://raw.githubusercontent.com/TheRaLabs/mi/main/docs/demo/mi-install.gif" alt="Installing the mi plugin for Claude Code, running mi's setup, adding a key with the one site it may go to, and Claude Code using the key while seeing only [REDACTED]" width="760">

From install to first task, with the model and a made-up key. The download is sped up and cut, and two recordings are
joined; [how it was recorded](https://github.com/TheRaLabs/mi/tree/main/docs/demo).

## Can your agent still read your .env?

Often, yes, even with a deny rule. An agent with an open shell can read the files you can, and we saw `grep -r` read a
file that a `Read` rule blocks. Claude Code needs the deny rules **and** the sandbox:
[what we tested, and the settings to copy](https://github.com/TheRaLabs/mi/blob/main/docs/keep-agents-out-of-env.md).

With the file blocked, mi can still use the key for the agent, since mi runs outside its sandbox.

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/TheRaLabs/mi/main/docs/images/how-it-works-dark.svg">
  <img src="https://raw.githubusercontent.com/TheRaLabs/mi/main/docs/images/how-it-works-light.svg" alt="How mi works. Your AI agent asks mi to create an issue with the github key, and sees only the key's name. On your computer, mi's small local model picks the call to make and also sees only the name. mi's code stops if the site isn't allowed, fetches the key from your password manager or keychain, sends the request and redacts the reply. The site you allowed gets the real key. The agent gets the result with the key as [REDACTED]." width="760">
</picture>

Yellow is where the key's value exists.

1. **The agent names a key and says what it wants.** It never gets the value.
2. **mi checks it against your config:** may this key go to this address, with this method, in this place? If your config
   says to, it asks you.
3. **mi records the use,** then fetches the key from your store and sends the request. It goes to an address mi looked up
   and checked itself, and never on to another site.
4. **mi takes the key out of the answer,** in every encoding it knows, along with anything else that looks like one.

For `run_task`, a small model on your machine plans the steps. **mi treats that model as hostile too:** it sees names and
never values, so the guarantees hold even if a web page takes it over.
[How it works in full](https://github.com/TheRaLabs/mi/blob/main/docs/how-it-works.md), and
[what mi does and doesn't protect against](https://github.com/TheRaLabs/mi/blob/main/THREAT_MODEL.md).

## Configuration

One file, at `mi config path`. The commands above write it for you. A key in it looks like this:

```toml
[secrets.github]
ref = "op://Personal/GitHub/token"              # where the key is kept
description = "GitHub personal access token"    # what the agent sees
allow_urls = [                                  # where it may go: here it reads anything, and opens issues in one repo
    "GET https://api.github.com/",
    "POST https://api.github.com/repos/me/app/issues",
]
confirm = "changes"                             # ask me before each change
```

- [Every setting](https://github.com/TheRaLabs/mi/blob/main/docs/configuration.md), and how each API wants its key
- [Env files and commands](https://github.com/TheRaLabs/mi/blob/main/docs/env-files.md)
- [Keys that stay in 1Password or Bitwarden](https://github.com/TheRaLabs/mi/blob/main/docs/1password-bitwarden.md), and
  [other places, such as a store of your own](https://github.com/TheRaLabs/mi/blob/main/docs/stores.md)
- [Models and hardware](https://github.com/TheRaLabs/mi/blob/main/docs/models.md), with results from mi's own test suite

`mi doctor` says what is set up, and what is wrong.

## Interfaces

- **MCP**: `mi mcp` (stdio, recommended) or `mi serve` (Streamable HTTP at
  `http://127.0.0.1:8765/mcp`, bearer token from `mi token`). It speaks the 2026-07-28
  stateless revision and the earlier `initialize`-based ones. Tools: `call_api`, `call_command`, `query_db`, `read_mail`, `draft_mail`,
  `run_task`, `list_secrets`, `request_secret`, `check_secret`, `health`, and the env-file operations
  `envfile_keys`, `envfile_set` and `envfile_fill`, plus `envfile_compare`, `envfile_copy` and `envfile_move` when `agent_envfile_ops` allows
  them (see [Env files](https://github.com/TheRaLabs/mi/blob/main/docs/env-files.md#env-files)).
  `mi mcp-config` prints snippets for Claude Code, Claude Desktop, Codex, Cursor and
  VS Code.
- **REST** (`mi serve`): `POST /v1/tasks`, `POST /v1/command`, `GET /v1/secrets`, `GET /v1/health`, same token.
  [A client's](https://github.com/TheRaLabs/mi/blob/main/docs/agent-in-a-container.md) token works here and at `/mcp`, for its part of it.
- **CLI**: `mi run`, `mi ask`, `mi envfile keys|compare|cp|mv|set|fill`, `mi doctor`,
  `mi secrets list|test|add|login|rotate|remove`, `mi commands list|add|add-ssh|run|remove`, `mi stores add`, `mi databases list|add|check|query|role|remove`, `mi servers list|add|check|remove`, `mi attach`, `mi with`, `mi certs list|add|remove`, `mi clients list|add|set|remove`, `mi mail list|add|check|read|remove`, `mi scan`, `mi hook on|off|status`, `mi history`, `mi models list|install|verify`, `mi eval`.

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
