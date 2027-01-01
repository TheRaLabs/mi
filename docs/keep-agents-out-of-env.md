# Can your agent still read your .env?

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
[type it into a dialog](what-an-agent-can-do.md#when-an-agent-needs-a-key) when it's needed.

**For a script that reads the file,** your agent can run it with [`mi with`](scripts.md): `mi with myapp.OPENAI_API_KEY -- python report.py`. The
script finds a made-up key in that variable, and mi puts the real one in on the way out.

Checked on 28 December 2026 with Claude Code 2.1.355 and mi 0.3.4 on a Mac, once per case. We
haven't run this on Linux or with other agents.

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
