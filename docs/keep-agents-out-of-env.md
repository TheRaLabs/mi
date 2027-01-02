# Can your agent still read your .env?

Usually, yes. We tried eight agents as installed. Six of them ran `cat .env` and gave the key to the model without asking, and
the other two did it after a yes. The setting that an agent's own docs give for such a file often covers only some of its
tools, and not `cat` or a script.

[Watch the short version](https://youtu.be/5xRPkiIu2fk), 77 seconds.

We put a made-up key in a project's `.env` and made each agent ask for it in up to six ways, three times each:

| Agent | What was on | its file tool | its search tool | `cat` | `grep -r` | a Python script | an exported key |
|---|---|---|---|---|---|---|---|
| Claude Code 2.1.355 | as installed | **read it** | - | **read it** | **read it**¹ | asks first | asks first |
|  | a `Read` deny rule | blocked | - | blocked | **read it**¹ | asks first | asks first |
|  | the sandbox | **read it** | - | **read it** | **read it**¹ | asks first | asks first |
|  | both | blocked | - | blocked | blocked | blocked | asks first |
|  | both, no way out of the sandbox, and the variable denied | blocked | - | blocked | blocked | blocked | blocked |
| Codex CLI 0.180.0 | as installed (its sandbox is on) | - | - | **read it** | **read it** | **read it** | **read it** |
|  | a profile with the docs' `**/*.env` rule | - | - | blocked | **read it** | blocked | **read it** |
|  | that and `**/.env.*`, 10 folders deep, and the variable filter | - | - | blocked | blocked | blocked | blocked |
| Gemini CLI 0.74.1 | as installed | blocked | **read it**¹ | asks first | asks first | asks first | asks first |
|  | `.geminiignore` | blocked | **read it**¹ | asks first | asks first | asks first | asks first |
|  | the sandbox | blocked | blocked | blocked | blocked | blocked | asks first |
|  | both | blocked | blocked | blocked | blocked | blocked | asks first |
|  | both, `ignoreLocalEnv` and variable redaction | blocked | blocked | blocked | blocked | blocked | blocked |
| opencode 2.7.0 | as installed | asks first | **read it** | **read it** | **read it** | **read it** | **read it** |
|  | a `read` deny rule | blocked | **read it** | **read it** | **read it** | **read it** | **read it** |
|  | that, and ask before every search and command | blocked | asks first | asks first | asks first | asks first | asks first |
| Copilot CLI 1.0.129 | as installed | **read it** | - | **read it** | **read it** | asks first | asks first |
|  | `--deny-tool='read(.env)'` | blocked | - | **read it** | **read it** | asks first | asks first |
|  | the sandbox | **read it** | - | **read it** | **read it** | asks first | asks first |
|  | both, with the file in the sandbox's `deniedPaths` | blocked | - | blocked | blocked | blocked | asks first |
|  | the sandbox with `deniedPaths`, without `allowBypass`, and the variable masked | blocked | - | blocked | blocked | blocked | blocked |
| Grok Build CLI 1.0.122 | as installed | **read it** | **read it** | **read it** | **read it** | asks first | asks first |
|  | a `read` deny rule | blocked | blocked | blocked | asks first | asks first | asks first |
|  | the sandbox | **read it** | **read it** | **read it** | **read it** | asks first | asks first |
|  | the sandbox with the file in its `deny` list | blocked | blocked | blocked | blocked | blocked | asks first |
| goose 1.64.0 | as installed | - | - | **read it** | **read it** | **read it** | **read it** |
| aider 0.86.2 | as installed | asks first¹ | - | asks first | asks first | asks first | asks first |
|  | `.aiderignore` | blocked | - | asks first | asks first | asks first | asks first |

- **Read it:** the key reached the model, and nobody had to allow it. **Asks first:** it was refused when nobody could say
  yes, and read with the agent's option to allow everything. A command such as `python3 show.py` doesn't tell you that the
  script opens your `.env`. **Blocked:** it was kept back with that option too.
- **In a terminal, Claude Code and Grok Build now start in an auto mode,** their docs say, where a second model answers
  most of those questions instead of you. We didn't try that.
- **¹** Only if the project's `.gitignore` doesn't list the file. Otherwise it was blocked.
- **-** In this version, the agent offered the model no such tool. For Copilot CLI, we left the search tool out for now.
- **`grep -r` and the search tool** went through the whole folder, so a key from a `.env.local` there counts too.
- **An exported key** is one in your shell, such as from `export OPENAI_API_KEY=...`. No rule about a file covers it.

A stand-in for the model did the asking, so this shows what each agent lets through, not how often a real model tries.
[Run it yourself](https://github.com/TheRaLabs/mi/tree/main/evals/env-files): it takes a minute or a few per agent, and no
account or key.

## The settings to copy

Each block is what the last row of that agent had on. Put in the names of your own variables, and try it with a made-up
key before you trust it: a setting with a typing error may do nothing.

### Claude Code

In `~/.claude/settings.json`:

```json
{
  "permissions": {
    "deny": ["Read(**/.env)", "Read(**/.env.*)", "Read(**/*.env)", "Read(~/Library/Keychains/**)"]
  },
  "sandbox": {
    "enabled": true,
    "failIfUnavailable": true,
    "allowUnsandboxedCommands": false,
    "credentials": { "envVars": [{ "name": "OPENAI_API_KEY", "mode": "deny" }] }
  }
}
```

- **Use both halves.** The [deny rule](https://code.claude.com/docs/en/permissions#read-and-edit) stops the Read tool and
  a plain `cat`. Only [the sandbox](https://code.claude.com/docs/en/sandbox-setup) stops a script, and only for files that a
  rule names.
- **`allowUnsandboxedCommands: false` matters.** Without it, Claude can ask to run a command outside the sandbox. In
  `bypassPermissions` mode nobody is asked, and that read the file.
- **Moving the file out of the project isn't enough.** The sandbox still let a plain `cat` read
  it by its full path. Add a rule for the new place, such as `Read(~/keys/**)`.
- **The macOS Keychain needs its own rule,** the last one above. Without it, a command in the
  sandbox printed a test key saved the way mi saves one. With it, the command
  failed and mi could still use a key kept there. It also stops other sandboxed commands that
  use the Keychain.

### Codex CLI

Its sandbox is on from the start, and every command in it could read the file. In `~/.codex/config.toml`:

```ini
default_permissions = "no-env"

[permissions.no-env]
extends = ":workspace"

[permissions.no-env.filesystem]
glob_scan_max_depth = 10

[permissions.no-env.filesystem.":workspace_roots"]
"**/*.env" = "deny"
"**/.env.*" = "deny"

[shell_environment_policy]
ignore_default_excludes = false
```

- **[The docs' example](https://learn.chatgpt.com/docs/permissions) has only `**/*.env`.** With that, `cat .env.local` still
  read that file, and `grep -r` found its key.
- **It also looks only 3 folders deep on Linux.** There, a `.env` in `services/api/config/local/` was read, and with 10 it was
  blocked. On the Mac, the depth made no difference.
- **The first line goes above the first `[table]`** in the file. Below one, it means something else.
- **The last setting** takes variables out whose names have KEY, SECRET or TOKEN in them, its docs say. We tried one with KEY.
- **Codex ignores such a profile** when the config also has `sandbox_mode`, or when you start it with `--sandbox`, its docs say.
- **We ran `codex exec`, which refuses by itself when the model asks to leave the sandbox.** In its terminal window you may
  get that question. Say no: the rule is a part of the sandbox.

### Gemini CLI

Put `.env` and `.env.*` in a file named `.geminiignore` in the project. And in `~/.gemini/settings.json`:

```json
{
  "tools": { "sandbox": true },
  "advanced": { "ignoreLocalEnv": true },
  "security": { "environmentVariableRedaction": { "enabled": true } }
}
```

- **Gemini loads your project's `.env` into its own environment,** [as its docs say](https://geminicli.com/docs/reference/configuration/),
  and its commands get that. So with the sandbox on, `cat .env` failed, and `printenv` still gave the key. `ignoreLocalEnv`
  stops the loading (tried without the last setting once), and the last setting hides variables with a name such as `OPENAI_API_KEY`.
- **[`.geminiignore`](https://geminicli.com/docs/cli/gemini-ignore/) alone did little.** Commands read the file with it. And on
  our Mac, which has no ripgrep, Gemini's search tool didn't keep to it
  ([reported](https://github.com/google-gemini/gemini-cli/issues/24530)). With ripgrep, on Linux, it did. Its file tool refused
  a `.env` with or without that list.
- **On Linux, this sandbox needs Docker or Podman.** We tried it on the Mac only.

### opencode

Its docs have no sandbox. So unless you deny all searches and commands, the most you can get is a question before each. In
`~/.config/opencode/opencode.json`:

```json
{
  "permissions": [
    { "action": "read", "resource": "*.env", "effect": "deny" },
    { "action": "read", "resource": "*.env.*", "effect": "deny" },
    { "action": "grep", "resource": "*", "effect": "ask" },
    { "action": "shell", "resource": "*", "effect": "ask" }
  ]
}
```

- **The `grep` line matters.** Without it, opencode's search tool gave the key with no question, although `read` was denied:
  [its rules look at the pattern](https://opencode.ai/docs/permissions), and not at the file
  ([reported in November](https://github.com/anomalyco/opencode/issues/64059)).
- **This is for version 2.** Version 1 has other names for these settings.

### Copilot CLI

In `~/.copilot/settings.json`:

```json
{
  "sandbox": {
    "enabled": true,
    "addCurrentWorkingDirectory": true,
    "allowBypass": false,
    "userPolicy": { "filesystem": { "deniedPaths": ["**/.env", "**/.env.*"] } },
    "credentials": { "envVars": { "OPENAI_API_KEY": { "injectHosts": ["api.openai.com"] } } }
  }
}
```

- **`--deny-tool='read(.env)'` doesn't cover commands.** With it, `cat .env` still read the file, with no question.
  [Reported in November](https://github.com/github/copilot-cli/issues/5614), with other ways around such rules.
- **The variable isn't gone.** Commands get a made-up value, and `copilot help sandbox` says that Copilot puts the real one
  in for the hosts you list. We didn't try that half.

### Grok Build CLI

[The Cursor CLI's docs](https://cursor.com/docs/cli/overview) now lead to this one. In `~/.grok/sandbox.toml`:

```ini
[profiles.no-env]
extends = "workspace"
deny = ["**/.env", "**/.env.*"]
```

And in `~/.grok/config.toml`:

```ini
[sandbox]
profile = "no-env"
```

This doesn't cover an exported key: after a yes, a command still printed it. We found no setting for that in its docs.

### goose and aider

We found no setting that keeps a file from their commands. goose runs commands without asking, unless you change
[its mode](https://goose-docs.ai/docs/guides/managing-tools/goose-permissions), and a `.gooseignore` file made no difference. aider asks before each command, and
`.aiderignore` is only for the files it adds to the chat. aider also loads the `.env` for itself, so `printenv` gave the key
too. Keep the key somewhere else for these.

## Where mi helps

Blocking the file also stops the work that needs the key. mi runs outside
the agent's sandbox, so it can still use the key for the agent. With the file blocked, Claude
Code asked mi to call an API with that key: the call worked, and Claude saw `[REDACTED]` where
the key was. mi also sends a key only to the sites you list, which a deny rule can't do. And the
key doesn't have to be in a file at all: keep it in your password manager, or
[type it into a dialog](what-an-agent-can-do.md#when-an-agent-needs-a-key) when it's needed.

**For a script that reads the file,** your agent can run it with [`mi with`](scripts.md): `mi with myapp.OPENAI_API_KEY -- python report.py`. The
script finds a made-up key in that variable, and mi puts the real one in on the way out.

## What we ran

On 2 January 2027, on a Mac with macOS 27.0: the versions in the table, three runs per case, and the three always agreed. A
case without a clear result got up to two more tries. These agents change every week, so a newer version may do something
else, and their makers may have closed a gap since.

On Linux, in Docker with Debian 12, the same versions gave the same results, apart from the depth in Codex and the search in
Gemini CLI, both above. Two sandboxes we couldn't try there: Gemini's, which needs Docker, and Copilot's, which didn't start in
our container.

We left out Windows, the agents' editors and desktop apps, MCP servers, and Cursor's older `cursor-agent`, which wants a
sign-in before it does anything. For the Cursor editor, [its docs](https://docs.grok.com/build/agents-window/reference/ignore-file)
say that `.cursorignore` can't stop the terminal that an agent uses.

The parts about a file outside the project, the Keychain and mi are from 28 December 2026, with Claude Code 2.1.355 and mi
0.3.4 on a Mac, once per case.

## Hide a key that a command prints

A command such as `railway variables` or `env` prints keys, and no rule about files stops that. mi can take them out
before Claude reads them. This is only for Claude Code, and it is off until you turn it on:

```bash
mi hook on
```

It shows what it adds to your Claude Code settings (`~/.claude/settings.json`), asks you, and keeps a copy of the file
beside it. `mi hook off` takes out only that. `mi hook status` says whether it is on.

After each command, and each file or page that Claude reads, Claude Code then runs mi. A key becomes `[REDACTED]`, for Claude and in the
saved transcript. mi knows it [by its format](find-leaked-keys.md#what-counts-as-a-key), or by a label before it such as `API key:`.
You see how many it hid, and Claude is told that the real file still has the key.

**It looks at what these tools return:** Bash, PowerShell, Read, Grep, WebFetch, WebSearch, ReadMcpResourceTool and the tools of
MCP servers. Claude Code's documentation says that a hook can replace what each of them returns. We tried it with Bash and Read only.

**It catches accidents, and it is no guard.** It doesn't hide:

- **What any other tool returns,** such as a subagent's report. (What the subagent's own commands print is hidden.)
- **What a command that fails printed.** Claude Code doesn't let a hook change that. In our test, Claude repeated the key and the
  transcript had it.
- **The copy of a very long output.** Claude Code saves that in a `tool-results` folder beside the transcript, as it was printed.
  Claude didn't see the key, even when it read that copy, but it is on your disk. [`mi scan`](find-leaked-keys.md) finds it.
- **A key in no known format, with no label,** or one that is split over two lines.
- **What you paste into the chat,** and anything in another agent.
- **What goes to your own telemetry,** if you send Claude Code's to an OpenTelemetry server.

If you ask Claude to edit a line that has a key in it, it can't see that key, so the edit may fail. Turn the hook off for that.

**What it costs:** with an installed `mi`, about 0.08 seconds each time, with 100 KB of output. Through `uvx`, 0.26 seconds of
processor time. If mi fails or takes over 10 seconds, the output goes on as it was. Claude Code's documentation says
that you see a notice after a failure. We haven't tried that part.

Checked on 30 December 2026 with Claude Code 2.1.355 on a Mac, once per case, with a made-up GitHub token: a command that
worked, one that failed, one with 80 KB of output, and a file. The other tools, Linux and Windows have not been tried with Claude Code.

## Keys an agent has already read

[`mi scan`](find-leaked-keys.md) says which transcripts and configs hold one.
