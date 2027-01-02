# mi: Claude uses your API keys without seeing them

mi is a local credential broker for AI agents. Claude names a key and says what it wants to do with it. mi runs on your
own computer: it takes the key from your keychain or password manager, sends it only to the addresses you allowed for
it, and takes it out of the answer. Claude sees the key's name, and `[REDACTED]` where the key was.

## Install

You need [uv](https://docs.astral.sh/uv/getting-started/installation/) and Python 3.11 or newer. If you have no such
Python, `uv python install 3.13` gets one. Then, in Claude Code:

```
/plugin marketplace add TheRaLabs/mi
/plugin install mi@theralabs
```

Add a key in a terminal. This one may only read from GitHub. It asks you for the key, and keeps it in your computer's
keychain:

```bash
uvx mi-subagent secrets add github --keychain keychain://mi/github --store --url "GET https://api.github.com/"
```

Then start Claude Code again and ask: "use mi to list my open GitHub issues". You can also add no key first. When Claude needs
one, mi opens a dialog, and you type the key there.

A key can also stay in 1Password, Bitwarden, KeePassXC or `pass`. [The guides](https://theralabs.github.io/mi/) say how, and what else
Claude can do this way: read a Postgres database, look after a server over SSH, or read a Kubernetes cluster.

## What it runs, sends and keeps

- **Claude Code starts one server,** on your computer. `server.py` starts mi, at the version in `uv.lock`. The first
  time, uv downloads that version from PyPI and checks its hash.
- **mi starts other programs when they are needed:** the command of your keychain or password manager to read a key, and the
  commands that you added yourself, such as `ssh` or `kubectl`.
- **mi sends a key only to the addresses in your settings,** and only when Claude asks for it. Before a change through
  `call_api`, such as a POST, it asks you, unless you allowed that change. A program that you give a key has that key, and mi
  can't say where that program sends it.
- **It reads a key** from the place you named for it, when it is needed.
- **It keeps** your settings, and a record of each use: the key's name, where it went and when, and never the key.
  `uvx mi-subagent history --uses` shows it.
- **No telemetry,** and no account with us. The plugin changes nothing in Claude's own settings.
- **One tool, `run_task`, needs a small model on your computer.** Nothing is downloaded for it until you run
  `uvx mi-subagent init`, which gets about 3 GB from GitHub and Hugging Face. mi then runs the model with llama.cpp, and that
  tool can also open public web pages.
  Everything else works without it.

mi can't protect a key that Claude can already read, such as one in a file it may open. It is early: read the
[threat model](https://github.com/TheRaLabs/mi/blob/main/THREAT_MODEL.md) before you trust it with anything important.

## Update

The plugin runs one version of mi, which is also the plugin's version. We raise it after each release, and then
`claude plugin update mi@theralabs` gets it. Don't use a newer mi in a terminal before that: an older one refuses settings that it
doesn't know.

Something wrong? [Tell us](https://github.com/TheRaLabs/mi/issues). mi is free and open source, under Apache-2.0.
