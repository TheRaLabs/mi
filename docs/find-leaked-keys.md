# Find API keys in Claude Code transcripts and MCP configs

mi protects the keys you give it. The ones that were pasted into a chat, printed by a command or written into an MCP
config before that are still in files on your disk, in plain text. `mi scan` says which files.

```bash
uvx mi-subagent scan
```

```
~/.claude/projects/-Users-me-app/5f1c.jsonl  (last changed 2026-12-12)
    key 1: GitHub token, 3 times
~/.cursor/mcp.json  (last changed 2026-11-30)
    key 1: GitHub token, once
    key 2: API key, by its name, once

Read 1,204 files (812 MB).
2 different keys in 2 files:
    key 1: GitHub token, in 2 files, 4 times. Replace it: https://github.com/settings/tokens
    key 2: API key, by its name, in 1 file, once
```

- **It never shows a key, or a part of one.** So you can also let your agent run it. The number only says which ones
  are the same.
- **It changes nothing,** writes no log and sends nothing.
- **You need no setup:** it works before `mi init`, and with no key in mi.

## What to do with what it finds

1. **Replace the key where it was issued, and end the old one.** Deleting the file isn't enough: what was in a chat has
   been sent to a model already.
2. **Give the new key to mi,** so your agent can use it without seeing it: `mi secrets add`, or `mi secrets rotate NAME`
   if mi has it already.
3. **For a key in an MCP config:** every agent that can read the file has it. Take it out of the file, and
   [let mi start that server](mcp-servers.md) with the new one. `mi scan` prints the commands.

mi doesn't take keys out of old transcripts. They are another program's files, and the key has to be replaced anyway.

## Ways to run it

| Command | What it does |
|---|---|
| `mi scan` | reads the places below |
| `mi scan ~/notes ~/.zsh_history` | reads these instead |
| `mi scan --since 30d` | only files changed in the last 30 days. `2h` and `2026-12-01` work too |
| `mi scan --list` | says where it would look, and reads nothing |
| `mi scan --json` | one JSON object, with every file |
| `mi scan --key github` | asks one question: is this key, which mi has, in any of those files? |

`--key` finds the value in every way mi knows to take one out of an answer: as it is, in hex, in base64, and with its letters
escaped for JSON, a URL or a page. That is slower than looking for formats, at about 20 MB for each second of processor time. It reads the key from its store, which may ask
you, so it only runs at a terminal.

**The exit code** is 0 if there is no key and everything was read, 1 if there is one, and 2 if there is none but some
files couldn't be read. Those are named, and never counted as clean.

## What counts as a key

- **Known formats only,** as exact as each one allows: GitHub, GitLab, npm, PyPI, AWS, Google, OpenAI, Anthropic, Slack,
  Stripe, SendGrid, DigitalOcean, Hugging Face, Shopify, 1Password service accounts, Telegram bots, Cloudflare, Vercel,
  Supabase, Groq, xAI, OpenRouter, Perplexity, Replicate, Tavily, Firecrawl, LangSmith, Linear, Notion, Resend, Figma,
  Postman, Sentry, Grafana, Databricks, Docker, HashiCorp Vault, and private keys. Each is from the provider's docs, or
  from the rules of gitleaks, betterleaks or trufflehog.
- **A private key counts as the same one** when it is escaped in JSON, has line numbers, or is in a diff with a `-` or a `+` before each
  line. A diff that replaces one key with another has both.
- **GitHub's and npm's tokens have a checksum,** which mi checks, so a made-up one in a guide isn't reported.
  (GitHub's fine-grained tokens, `github_pat_`, have none that is documented.)
- **In a config file, also what stands after a name** such as `GITHUB_TOKEN`, `"apiKey"` or `Authorization`. A reference
  (`${VAR}`, `op://...`) or an example (`your-key-here`) doesn't count.
- **It doesn't guess.** A key of a format that isn't in this list, in a chat, is not found. Neither is a password in a
  sentence, or in a database URL.

We tried it on 725 MB of public text: the source of Python 3.13, GitHub's documentation and the MCP example servers. In
known formats it reported 14 keys. All were private keys that those projects publish on purpose, for tests and examples.

## Where it looks

On a Mac. On Linux and Windows the folders are where each program puts them there.

How each place is known: **docs** is the program's own documentation, **code** is its source code, and **seen** means it
was there on a Mac with that program, and no page we found names it. All were checked on 30 December 2026.

| Program | What | Where | Known from |
|---|---|---|---|
| Claude Code | transcripts, with what each command printed | `~/.claude/projects` | docs |
| Claude Code | the prompts you typed | `~/.claude/history.jsonl` | docs |
| Claude Code | long pasted text | `~/.claude/paste-cache` | docs |
| Claude Code | files sent to a session | `~/.claude/uploads` | docs |
| Claude Code | copies of files it edited | `~/.claude/file-history` | docs |
| Claude Code | plans | `~/.claude/plans` | docs |
| Claude Code | debug logs | `~/.claude/debug` | docs |
| Claude Code | shell snapshots | `~/.claude/shell-snapshots` | docs |
| Claude Code | settings | `~/.claude/settings*.json*` | docs |
| Claude Code | your MCP servers | `~/.claude.json` | docs |
| Claude Code | copies of that file | `~/.claude/backups` | docs |
| Claude Desktop | MCP servers | `~/Library/Application Support/Claude/claude_desktop_config.json` | docs |
| Claude Desktop | logs of MCP servers | `~/Library/Logs/Claude` | docs |
| Claude Desktop | Cowork sessions | `~/Library/Application Support/Claude/local-agent-mode-sessions` | seen |
| Codex | transcripts | `~/.codex/sessions` | code |
| Codex | archived transcripts | `~/.codex/archived_sessions` | code |
| Codex | the prompts you typed | `~/.codex/history.jsonl` | docs |
| Codex | logs | `~/.codex/log` | docs |
| Codex | its databases | `~/.codex/*.sqlite*` | seen |
| Codex | attachments | `~/.codex/attachments` | seen |
| Codex | settings and MCP servers | `~/.codex/*config.toml*` | docs |
| Cursor | MCP servers | `~/.cursor/mcp.json` | docs |
| VS Code | MCP servers | `~/Library/Application Support/Code/User/mcp.json` | code |
| VS Code | MCP servers of a profile | `~/Library/Application Support/Code/User/profiles/*/mcp.json` | code |
| VS Code | settings | `~/Library/Application Support/Code/User/settings.json` | docs |
| VS Code | chats | `~/Library/Application Support/Code/User/workspaceStorage/*/chatSessions` | code |
| VS Code | chats with no folder open | `~/Library/Application Support/Code/User/globalStorage/*ChatSessions` | code |
| VS Code | Copilot's MCP servers | `~/.copilot/mcp-config.json` | docs |
| Gemini CLI | chats and shell history | `~/.gemini/tmp` | docs |
| Gemini CLI | settings and MCP servers | `~/.gemini/settings.json` | docs |
| opencode | sessions | `~/.local/share/opencode/opencode.db*` | docs |
| opencode | logs | `~/.local/share/opencode/log` | docs |
| opencode | settings and MCP servers | `~/.config/opencode/opencode.json*` | docs |
| Windsurf | MCP servers | `~/.codeium/windsurf/mcp_config.json` | docs (VS Code's page on MCP names it) |
| Windsurf | MCP servers, now that it is Devin Desktop | `~/.config/devin/mcp_config.json` | docs |

And in the folder you run it in:

| Program | Where | Known from |
|---|---|---|
| Claude Code | `.mcp.json` | docs |
| Claude Code | `.claude/settings.json` | docs |
| Claude Code | `.claude/settings.local.json` | docs |
| Codex | `.codex/config.toml` | docs |
| Cursor | `.cursor/mcp.json` | docs |
| VS Code | `.vscode/mcp.json` | docs |
| VS Code | `.vscode/settings.json` | docs |
| Gemini CLI | `.gemini/settings.json` | docs |
| opencode | `opencode.json` | docs |
| opencode | `opencode.jsonc` | docs |
| opencode | `.opencode/opencode.json` | docs |
| opencode | `.opencode/opencode.jsonc` | docs |
| Windsurf | `.devin/mcp_config.json` | docs |
| Windsurf | `.devin/mcp_config.local.json` | docs |

If you moved a program's folder with `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `COPILOT_HOME`, `XDG_CONFIG_HOME` or
`XDG_DATA_HOME`, mi looks there instead.

**Left out on purpose:**

- **The chats of Cursor and Windsurf.** We found no page of theirs that says where they are. If you know the folder, give
  it: `mi scan ~/.cursor`.
- **An agent's own sign-in,** such as `~/.codex/auth.json`. That is where the program wants its key.
- **Shell history and `.env` files.** Name them to have them read.

## What it can't read

- **A picture:** a screenshot of a key isn't found. mi says how many pictures it left out.
- **An archive or a PDF:** named as not checked. A `.gz` file is read.
- **Codex's older transcripts,** which it compresses with zstd. mi reads them with Python 3.14 or later:
  `uvx --python 3.14 mi-subagent scan`. With an older Python they are named as not checked.
- **A database** is read as plain bytes, not opened, so that nothing in it changes. A key that is split over two of its
  pages is missed.
- **A config file over 32 MB** is read, but keys there are found by their format only, not by a name such as `GITHUB_TOKEN`. It is
  named as not checked.
- **A link inside a place** is not followed, and mi says how many there were.

## How fast it is

About 160 MB for each second of processor time, with 60 MB of memory, on a made-up transcript of 500 MB
(Apple silicon, Python 3.11, 30 December 2026). The Mac was very busy with other work, so that run took
10 seconds in all.
