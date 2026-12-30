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

**For keys an agent has already read:** [`mi scan`](find-leaked-keys.md) says which transcripts and configs hold one.

Checked on 28 December 2026 with Claude Code 2.1.355 and mi 0.3.4 on a Mac, once per case. We
haven't run this on Linux or with other agents.
