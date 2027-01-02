# Use 1Password or Bitwarden keys in Claude Code without it seeing them

Your key stays in 1Password or Bitwarden. When Claude Code, Codex or Cursor needs it, the agent asks mi, which runs on your
own computer. mi reads the key with the password manager's own command, `op` or `bw`, sends it only to the addresses you
allowed, and takes it out of the answer. The agent sees the name you gave the key, and `[REDACTED]` where the key was.

**What was tried, and what wasn't.** On 2 January 2027 we ran these steps with mi 0.4.0 on a Mac, a made-up key, and two small
scripts in place of `op` and `bw`. Bitwarden's session key was in a file then, and the command that saves it in a Mac's keychain
was tried by itself. What the real `op` and `bw` do is from their makers' docs and Bitwarden's source, read the same day.
**We haven't run this with a real 1Password or Bitwarden account.** If a step differs for you,
[tell us](https://github.com/TheRaLabs/mi/issues).

## 1. Connect mi to your agent

You need [uv](https://docs.astral.sh/uv/getting-started/installation/), which gets mi for you. For Claude Code:

```bash
claude mcp add --scope user mi -- uvx mi-subagent mcp
```

For Codex, Cursor and others, `uvx mi-subagent mcp-config` prints what to add. You can skip `mi init`, since nothing here needs a model.

## 2. Tell mi where the key is

### In 1Password

1. Install [1Password's command](https://www.1password.dev/cli/get-started), `op`. In the 1Password app, open **Settings**, then **Developer**, and turn on
   **Integrate with 1Password CLI**. On Windows and Linux, [one setting comes before that](https://www.1password.dev/cli/app-integration).
2. Open the item in the app. Beside the key, open the menu and choose **Copy Secret Reference**. You get something like
   `op://Private/GitHub/credential`: a place, not the key.
3. Give mi that place, and the address the key may go to:

   ```bash
   uvx mi-subagent secrets add github --op "op://Private/GitHub/credential" --url "GET https://api.github.com/"
   uvx mi-subagent secrets test github
   ```

The second line fetches the key once and says only how long it is. With `GET`, the key may only read.

**1Password asks you before it gives mi the key.** You have 30 seconds to say yes. In a terminal, a yes lasts
[until ten minutes pass without a use](https://www.1password.dev/cli/app-integration-security). When your agent starts mi there is no terminal, and then
[people report](https://www.1password.community/developers-76/feature-request-cli-approval-for-processes-without-a-tty-ai-agents-ask-for-touch-id-on-every-command-26204)
a question at every use. The question names a program and your account, not the key. So say yes only when you just asked your agent for something that
needs one.

### In Bitwarden

1. Install [Bitwarden's command](https://bitwarden.com/help/cli/), `bw`, and sign in with `bw login`.
2. `bw` answers only with a session key, which `bw unlock` makes. Keep that one in your computer's keychain, where mi can get it. On a Mac:

   ```bash
   key=$(bw unlock --raw) && printf 'add-generic-password -U -s mi -a bw-session -w "%s"\n' "$key" | security -i; unset key
   ```

   [For Linux, and for other ways](stores.md#bitwarden), see the page on stores. Then add this to mi's settings, the file that
   `uvx mi-subagent config path` names:

   ```toml
   [stores.bitwarden]
   session_ref = "keychain://mi/bw-session"
   ```

3. Give mi the item's name and the field, and the address the key may go to:

   ```bash
   uvx mi-subagent secrets add github --bw "bw://GitHub/password" --url "GET https://api.github.com/"
   uvx mi-subagent secrets test github
   ```

- **`Bitwarden failed (exit 1)`** can mean that several items match: `bw` also looks for the word in user names, addresses and notes. Put
  the item's ID in place of its name. On a Mac with `jq`, this lists the IDs, and no password:

  ```bash
  BW_SESSION=$(security find-generic-password -s mi -a bw-session -w) \
      bw list items --search github | jq -r '.[] | .id + "  " + .name'
  ```
- **`bw` reads a copy of your vault** on this computer. After a change in another Bitwarden app, run `bw sync`.
- **`password` is for a login.** For a field that you added yourself, give its name: `bw://GitHub/api key`.
- **`Bitwarden refused the session key`** means that the vault was locked, or unlocked again, since. Do step 2's command again.
- **That session key opens your whole vault,** and a program that runs as you can read it from the keychain. If your agent has an open
  shell, use a Bitwarden account that holds only the keys it may use, or [block the keychain for it](keep-agents-out-of-env.md).

## 3. Ask your agent

"Use mi to list my open GitHub issues." Claude Code sends mi the request with the name `github`. We sent one to a site that repeats the key it
gets. This came back, with either script:

```json
{"authenticated": true, "token": "[REDACTED]"}
```

Then we asked for the same key at another site. mi refused, with `url_not_allowed`, and didn't even fetch the key.

If the key should also change things, add that address without `GET`. mi then shows you each change before it sends it with `call_api`.
[More on what a key may do](configuration.md#read-only-keys).

## What this doesn't stop

An agent with an open shell can run `op` or `bw` itself. In a terminal, 1Password's yes counts for everything in that window, so don't give it
in the one where your agent runs. In Claude Code you can also deny both commands, with
`"deny": ["Bash(op *)", "Bash(bw *)"]` under `permissions`. That stops the plain command, and not every way around it.

mi lends a key to a request. It doesn't hide a key that is also in a `.env` file or in the chat.

## When their own tools are the better choice

| You want | Better | Does the agent see the key? |
|---|---|---|
| a program that needs the key itself, such as Terraform or a test | [`op run`](https://www.1password.dev/cli/reference/commands/run), or [`bws run`](https://bitwarden.com/help/secrets-manager-cli/) from Bitwarden Secrets Manager | The program has it. `op run` hides it in what the program prints. For `bws run` we found nothing about that |
| a project's whole `.env`, from 1Password | [1Password Environments](https://www.1password.dev/environments/claude-plugin), which has a plugin for Claude Code | Its tools give the agent only names. [1Password says](https://www.1password.dev/security-for-ai) the agent can still read the file |
| Git and SSH | the SSH agent of [1Password](https://www.1password.dev/ssh/agent/security) or [Bitwarden](https://bitwarden.com/help/ssh-agent/) | No, the key stays in the app |
| an agent that looks after the vault itself | [Bitwarden's MCP server](https://github.com/bitwarden/mcp-server) | Yes, it can read passwords. Bitwarden advises a model on your own computer |

mi fits when an agent should call an API with your key, only at the addresses you chose, and not have it.

Next: [every place mi can read a key from](stores.md), and [what an agent can do with a key](what-an-agent-can-do.md).
