# How to give Claude Code an API key: nine ways, compared

Two questions decide which way fits: can the agent read the key, and what stops the key from going to another site?

- **The service has its own MCP server with a sign-in:** use that ([5](#5-sign-in-to-the-services-own-mcp-server)). There is no key to paste.
- **A program needs the key itself,** such as Terraform or your tests: let a password manager start it ([4](#4-a-password-manager-that-starts-the-program)).
- **The agent should call an API:** let something outside the agent add the key. That can be its own sandbox ([6](#6-the-agents-own-sandbox-or-its-cloud)), a proxy
  ([7](#7-a-proxy-that-adds-the-key-on-the-way-out)) or a local broker ([8](#8-a-local-broker-such-as-mi)).
- **Always:** make a key that can do little and ends soon ([9](#9-a-key-that-can-do-little-or-ends-soon)).

| Way | Who has the key then | What keeps it from another site | Setup |
|---|---|---|---|
| 1. Paste it in the chat | the agent, its model provider, a file on your disk | nothing | none |
| 2. A variable or a `.env` | the agent if it looks, and every program it starts | nothing | none |
| 3. The MCP config | the MCP server, and the agent if it looks | nothing | a line in a config |
| 4. `op run` and the like | the program you start, and the agent if it can change that program | nothing | the password manager's command |
| 5. A sign-in over MCP | the agent's own program gets a token | by MCP's rules, the token is for that one server | one sign-in |
| 6. The agent's sandbox or cloud | the agent's own program, or its cloud. Commands get a made-up value | your list of hosts | a few settings |
| 7. A proxy | the proxy, and who runs it | your list of hosts | a proxy to run or to sign up for, and its certificate |
| 8. A local broker | the broker, on your computer | your list of addresses | `uv`, one command, and one for each key |
| 9. A narrow, short-lived key | as in the way you add it to | nothing, but it can do less there | a few clicks for each key |

**We make mi, an example of number 8.** What we say about other products is from their own docs or repositories, read on 2 January 2027, with a link beside it. We tried
only 2, 6 (in Claude Code, and a part of it in Copilot CLI) and 8, each with a made-up key. So this page says what the others do, not how well.
For the key or login that Claude Code itself runs on, see [Anthropic's page](https://code.claude.com/docs/en/authentication).

## 1. Paste it in the chat

The agent has the key then, and so does the company that runs its model. Claude Code also keeps it on your disk [as plain
text](https://code.claude.com/docs/en/claude-directory#application-data), its docs say: the chat usually for 30 days, and the list of what you typed until you delete
it. Claude may also [decline to use it](agent-wont-take-a-password.md).

**Choose it** only for a key that you delete at the service right after. Did you paste one before? [Find it](find-leaked-keys.md), and replace it.

## 2. A variable or a `.env` file

```bash
read -rs NOTES_API_KEY && export NOTES_API_KEY
claude
```

The first line waits for the key and doesn't show it, so it isn't in your shell's history. Every command that the agent runs can read such a variable, unless a setting
takes it out. We [tested eight agents](keep-agents-out-of-env.md) with a key in a `.env` file: six gave it to the model without asking. In Claude Code, a deny rule
together with the sandbox stopped that. But then the agent's commands can't use the key either.

**Choose it** for a test key that can't do harm.

## 3. The MCP server's config

```json
{ "mcpServers": {
    "notes": { "command": "/path/to/notes-server", "env": { "NOTES_API_KEY": "${NOTES_API_KEY}" } } } }
```

- **With the key written out,** it is plain text in `.mcp.json` or `~/.claude.json`. Claude Code's sandbox hides some files with keys by itself, but [not the keys in
  `~/.claude.json`](https://code.claude.com/docs/en/sandbox-reference#credentials-hidden-by-default), its docs say.
- **[With `${NOTES_API_KEY}`](https://code.claude.com/docs/en/mcp#environment-variable-expansion-in-mcp-json),** you can share the file. The key is a variable in your
  shell then, so it is as in number 2.
- **For a remote server, pick a name of your own.** Claude Code [reads some names as empty
  there](https://code.claude.com/docs/en/mcp#credential-variables-that-read-as-empty), such as `ANTHROPIC_API_KEY` and `NPM_TOKEN`.
- **[`headersHelper`](https://code.claude.com/docs/en/mcp#use-dynamic-headers-for-custom-authentication)** runs a command of yours at each connection to a remote server
  and sends what it prints. So the key can stay in a password manager.
- **Codex** has [`env_vars`, `bearer_token_env_var` and `http_headers_helper`](https://learn.chatgpt.com/docs/extend/mcp) for this, and **Cursor** has
  [`${env:NAME}`](https://cursor.com/docs/mcp). (That page is on docs.grok.com now, and says Grok Build.)

The server has the key, and can send it anywhere. **Choose it** for a server that you trust and that has no sign-in.

## 4. A password manager that starts the program

```bash
op run --env-file=keys.txt -- python report.py
```

In `keys.txt` is where the key is, and not the key: `NOTES_API_KEY=op://Private/Notes/credential`.
[1Password's `op run`](https://www.1password.dev/cli/reference/commands/run) gives the program the real one, only while it runs, and hides it in what the program prints. The others work
alike: [`bws run`](https://bitwarden.com/help/secrets-manager-cli/) from Bitwarden, [`infisical secrets-manager run`](https://infisical.com/docs/cli/commands/run) and
[`doppler run`](https://docs.doppler.com/docs/cli). On those three pages we found nothing about hiding the key in the output.

- **Start the program this way, and not the agent.** After `op run -- claude`, it is as in number 2.
- **An agent that can run `op` can also ask for the key.** `op run` has `--no-masking`, which shows it.
- **An agent that can change the program can get the key too.** It can write a line that saves or sends it.

**Choose it** for a program that needs the key itself, such as Terraform or your own app, and whose code you have looked at.

## 5. Sign in to the service's own MCP server

```bash
claude mcp add --transport http notion https://mcp.notion.com/mcp
```

Then type `/mcp` in Claude Code, and sign in in your browser. Claude Code [stores the token and renews
it](https://code.claude.com/docs/en/mcp#authenticate-with-remote-mcp-servers), its docs say. They don't say where. In Codex it is
[`codex mcp login`](https://learn.chatgpt.com/docs/extend/mcp), and [Cursor's docs](https://cursor.com/docs/mcp) have it too.

[MCP's rules](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) say that a server must refuse a token that was made for another one. We
didn't check which servers do.

**Choose it** when the service has such a server, and its tools do what you need. Look at what you agree to: the agent may do all of that.

## 6. The agent's own sandbox, or its cloud

In Claude Code, in `~/.claude/settings.json`:

```json
{
  "sandbox": {
    "enabled": true,
    "failIfUnavailable": true,
    "allowUnsandboxedCommands": false,
    "network": { "tlsTerminate": {}, "allowedDomains": ["api.example.com"] },
    "credentials": { "envVars": [{ "name": "NOTES_API_KEY", "mode": "mask", "injectHosts": ["api.example.com"] }] }
  }
}
```

Set the variable before you start Claude Code, as in number 2. Commands then get [a made-up
value](https://code.claude.com/docs/en/settings-reference#sandbox-credentials-envvars) in it, and the sandbox puts the real one in when a request goes to a host in
`injectHosts`. A copy of the key in a file isn't hidden by this.

**We tried it** on 2 January 2027 with Claude Code 2.1.355 on a Mac, once. `printenv` showed a made-up value. The listed host got the real key, a second allowed host
got the made-up one. A host that wasn't allowed wasn't reached, with nobody there to say yes. **But the listed host repeated the key in its answer, and Claude saw it
there.**

- **The sandbox [isn't a security boundary](https://code.claude.com/docs/en/sandboxing),** its docs say: who can choose Claude's commands can get around it. [Hooks and
  local MCP servers](https://code.claude.com/docs/en/sandboxing#tools-and-programs-that-run-outside-the-sandbox) run outside it, so this doesn't cover them.
- **The part that opens HTTPS is** [experimental](https://code.claude.com/docs/en/settings-reference#sandbox-network-tlsterminate), they say. And a project's own
  settings can't turn this on.
- **Copilot CLI** has [the same kind of setting](https://docs.github.com/en/copilot/how-tos/cloud-and-local-sandboxes/configuring-local-sandbox-settings), also with
  `injectHosts`. It also covers local MCP servers in its sandbox, its docs say. In version 1.0.129 we saw it hide the variable, and didn't try the rest.
- **Codex CLI:** in its docs we found a setting that takes a variable out, and none that does this.
- **In the cloud,** both [Claude Code](https://code.claude.com/docs/en/cloud-environments#add-network-secrets) and
  [Codex](https://learn.chatgpt.com/docs/environments/cloud-environments) have network secrets: the key is added on the way out, for the hosts you list. Anthropic's
  page says that a session can still read the key if the API repeats it.

**Choose it** if you use one of these agents and its commands send the key over HTTPS. On a Mac, Claude Code's sandbox needs nothing else. On Linux it needs [two
packages](https://code.claude.com/docs/en/sandbox-setup#prerequisites), and on Windows WSL2.

## 7. A proxy that adds the key on the way out

The agent's requests go through another program, and that one adds the key. You run it, or a company runs it for you and then has the key. In alphabetical order:

- **[Docker Sandboxes](https://docs.docker.com/ai/sandboxes/)** run an agent in a small virtual machine and [add your key for services they know](https://docs.docker.com/ai/sandboxes/security/credentials/).
  For any other there is [`sbx secret set-custom`](https://docs.docker.com/sandboxes-cli/configuration/credentials/custom-secrets/), which its docs call experimental.
- **[Infisical Agent Vault](https://infisical.com/docs/documentation/platform/agent-vault/overview)** keeps the keys in Infisical, and you run the proxy. For a host
  that isn't listed, it [passes the request on without a key](https://infisical.com/docs/documentation/platform/agent-vault/proxies#traffic-policy) unless you change
  that. Its older, separate program on GitHub [is no longer recommended](https://github.com/Infisical/agent-vault), says its own page.
- **[iron-proxy](https://github.com/paradigmxyz/iron-proxy)** is one program with one config file, for CI, containers and AI agents. It refuses every host that isn't
  listed, and logs each request. Open source, last release on 31 December 2026.
- **[OneCLI](https://github.com/onecli/onecli)** runs in Docker on your own machine or in its makers' cloud. You can let a person approve single actions. It can take
  keys from 1Password and Bitwarden. Open source, last release on 31 December 2026.

Each of these can read the requests it adds a key to. With the last three, the agent's programs have to trust a certificate, their docs say
([Infisical](https://infisical.com/docs/documentation/platform/agent-vault/how-it-works), [iron-proxy](https://github.com/paradigmxyz/iron-proxy#1-generate-a-ca),
[OneCLI](https://onecli.sh/docs/how-it-works)). Keep the proxy where the agent can't read its files: Infisical
[advises](https://infisical.com/docs/documentation/platform/agent-vault/proxies) a container or a machine of its own.

**Choose it** for a team, for several agents, or for agents in containers and CI, when you want the keys and the record of their use in one place.

## 8. A local broker, such as mi

```bash
claude mcp add --scope user mi -- uvx mi-subagent mcp
uvx mi-subagent secrets add github --keychain keychain://mi/github --store --url "GET https://api.github.com/"
```

The agent asks mi for a request and gives only the key's name. mi adds the key on your computer and sends it only to the addresses you listed. Here that is all that the
token can read at GitHub. It takes the key out of the answer. [We tried that](1password-bitwarden.md#3-ask-your-agent) on 2 January 2027 with mi 0.4.0 on a Mac: a site
that repeats the key, and one that wasn't listed.

- **It misses a key that the site sends back changed** in a way mi doesn't know, such as in pieces.
- **An agent with an open shell can get around it.** It can read your keychain and change mi's settings. [A deny rule with the
  sandbox](keep-agents-out-of-env.md#claude-code) kept Claude Code's commands from the keychain when we tried it.
- **It is the worse choice** when a program needs the key itself (4), when a team wants central control and one record for all (7), and when the agent runs in the cloud
  (6). On Windows, its SSH commands and programs such as `npx` don't work.
- **It is early:** version 0.4, with few users so far.

**Choose it** when you work on your own computer, and your agent should call an API with your key and not have it.

## 9. A key that can do little, or ends soon

This goes with every way above. What a stolen key can do is set at the service, and no tool on your side changes that. Make a
key for each agent, so that you can end one without touching the rest.

- **GitHub:** a [fine-grained token](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens) for single
  repositories, with an end date.
- **Stripe:** a [restricted key](https://docs.stripe.com/keys/restricted-api-keys), with only the rights you pick. Stripe recommends one for AI agents. New users see it
  as a secret key.
- **AWS:** [temporary credentials](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp.html), which end after minutes or hours.

## What none of these stop

- **Misuse within the key's rights.** If the key may delete, an agent that was tricked can delete, also when it never saw the key. Number 9 helps, and so does a tool
  that asks you before a change.
- **Prompt injection itself.** A web page or an issue can tell your agent what to do. Numbers 5 to 8 make it harder to steal the key. They don't stop the agent from
  acting on that text.
- **The answers.** What the service sends back goes to the agent, and so to its model provider.
- **A key that was seen before.** Replace it at the service. Hiding it now doesn't help.

Is something here wrong, or out of date? [Tell us](https://github.com/TheRaLabs/mi/issues), also if it is about your own product.
