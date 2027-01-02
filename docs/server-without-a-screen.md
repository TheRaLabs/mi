# Use mi on a server with no screen

mi normally asks you for a key, or for a yes, in a dialog. A server you reach over SSH has no
screen to show one on, and usually no keychain either. mi works there, with two differences:
you enter keys in the terminal, and anything that needs a yes is refused.

Tested on 28 December 2026 in an Ubuntu 24.04 container with no display, on a CPU only, and on 2 January 2027 in a
Python 3.12 one (Debian).

## 1. Install

You need [uv](https://docs.astral.sh/uv/getting-started/installation/), which has the command `uvx`. It gets mi, and Python if there is none.

```bash
sudo apt-get update && sudo apt-get install -y libgomp1
```

```bash
uvx mi-subagent init
```

Only `run_task`, `mi run` and `mi ask` need `init` and `libgomp1`. For all the rest you can skip both.

`uvx` installs no `mi` command. Below, `mi` stands for `uvx mi-subagent`, or run
`uv tool install mi-subagent` once to get it. `mi doctor` says what works on this machine.

## 2. Add a key

Put the key in a private file. The first line makes its folder, and the second asks for the key twice and never shows it:

```bash
mkdir -p -m 700 ~/.config/mi
mi envfile set ~/.config/mi/keys.env#GITHUB_TOKEN
```

Then tell mi where the key is, and the one site it may go to:

```bash
mi secrets add github --dotenv "dotenv://$HOME/.config/mi/keys.env#GITHUB_TOKEN" --url https://api.github.com/ --hidden
```

Check that mi can read it:

```bash
mi secrets test github
```

When an agent asks for a key it doesn't have (`request_secret`), the answer it gets holds these
commands with the names filled in. Run them yourself on the server: never give the key to the agent.

**The file is plain text.** mi makes it readable only by your user, but any program running as
that user can read it, including the agent. Block the agent from it in the agent's own
settings; [Secrets in a .env file](env-files.md#secrets-in-a-env-file) has the rules for Claude Code
and what they don't cover.

If you use [pass](https://www.passwordstore.org), `--pass pass://github/token` works too and
keeps the key encrypted, as long as gpg can unlock it without asking.

## 3. What needs a screen

These are refused with `needs_user` rather than left waiting:

- **each change with a key, unless you name it.** `call_api` asks before a POST, PUT, PATCH or DELETE, also for a key
  with no `confirm` in the config, so here an agent can only read with it. To allow a change, name its method in
  `allow_urls`, next to what is there:

  ```toml
  allow_urls = ["https://api.github.com/", "POST https://api.github.com/repos/me/app/issues"]
  ```

  `confirm = false` allows every change with that key. `list_secrets` says `"confirm": "changes"` for a key that needs one of the two;
- a secret with `confirm = true`, or any secret under `[security] confirm_all = true`, from
  `mi run` too;
- a command that asks before it runs, or takes a value you type, when an agent starts it. In
  `call_command`, one that takes any argument asks: list what it takes in `allow_args`, or write
  `confirm = false`.

A command that takes a value you type asks at the terminal when you start it with `mi run`. So does `mi allow NAME`, which
[opens a locked key for a while](configuration.md#open-a-key-for-a-while-or-turn-everything-off).

## 4. If tasks time out

A server with no GPU can be too slow for the default limits. Give the model longer in
`~/.config/mi/config.toml`:

```toml
[limits]
model_seconds = 300
task_seconds = 900
```
