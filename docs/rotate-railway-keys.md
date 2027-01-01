# Replace your Railway keys without showing them to your agent

<!-- {% raw %} so that the website keeps the double braces below -->

For anyone replacing keys after [Railway's October 2026 incident](https://blog.railway.com/p/security-disclosure-wednesday-october-21st),
or for any other reason. Your agent does the running around; you type each new value into a
dialog on your own computer.

`railway variable set API_KEY=new_key` puts the new key in the command. If an agent runs it,
the key is in the agent's transcript. The CLI also reads the value from stdin
(`railway variable set API_KEY --stdin`), and that is what mi uses.

mi keeps the value away from the agent while it is being set. It can't stop an agent that has
a shell and your Railway login from reading the variable back afterwards, so step 3 of the
setup matters.

mi isn't affiliated with Railway, and it is alpha.

## Set up once

You need the [Railway CLI](https://docs.railway.com/cli), logged in, `jq`, and
[mi](https://github.com/TheRaLabs/mi#quickstart) connected to your agent.

**1. List the names, not the values.** Run this yourself, once per service, in the folder
`railway link` was run in. `jq` drops the values:

```bash
railway variable list --service myapp-web --environment production --json | jq -r 'keys[]'
```

Leave out:

- names that start with `RAILWAY_`, which Railway sets;
- **variables that refer to another one.** The list can't show which those are, so look in the
  service's Variables tab for values such as `${{shared.API_KEY}}` or `${{Postgres.DATABASE_URL}}`.
  Setting one here would replace the reference with a fixed value. Change the original instead
  (a shared variable is in Project Settings), and note which services refer to it: they need a
  deploy too;
- database passwords. Changing the variable doesn't change the password: use Regenerate, as in
  [Railway's database guide](https://railway.com/guides/rotate-database-credentials).

**2. Add a command for each key**, in the same folder. Name every service that has its own copy
of the key, and the agent can pick one of those and nothing else:

```bash
mi commands add railway OPENAI_API_KEY --service myapp-web --service myapp-worker
mi commands add railway STRIPE_SECRET_KEY --service myapp-web
```

They set the `production` environment; `--environment` names another. If you use another, use
it in every command on this page.

**3. Stop the agent from reading the values back.** `railway variable` can print them raw, and
the CLI has three other names for it. In Claude Code, add these to `permissions.deny` in
`.claude/settings.json`:

```json
["Bash(railway variable:*)", "Bash(railway variables:*)", "Bash(railway vars:*)", "Bash(railway var:*)",
 "PowerShell(railway variable:*)", "PowerShell(railway variables:*)", "PowerShell(railway vars:*)", "PowerShell(railway var:*)"]
```

The `PowerShell` lines matter on Windows, or wherever you turned Claude Code's PowerShell tool
on: [a `Bash` rule doesn't restrict that tool](https://code.claude.com/docs/en/tools-reference#bash-deny-rules-also-turn-off-the-powershell-tool).
Elsewhere they do nothing.

mi still works, since it runs the CLI itself. These rules block those four spellings and
nothing else: `railway run env` prints the values too, and so can Railway's own MCP server, which
[can pull variables](https://docs.railway.com/ai/mcp-server). Keep approving what the agent runs.

## For each key

The order is Railway's own, from
[its guide to rotating without downtime](https://railway.com/guides/rotate-environment-variables-without-downtime):
the old key stays valid until everything runs on the new one.

1. **Create the new key** at its provider. Leave the old one alone for now.
2. **Ask your agent:** "use mi to set OPENAI_API_KEY on Railway, service myapp-web". A dialog
   says where the value goes. Check that it names the right service, then paste the new key and
   choose **Set**. Nothing deploys yet. Do this for **every** service that has its own copy.
3. **Deploy every service that uses the key**, including any that get it through a reference.
   Name the environment, or the CLI uses whichever one the folder is linked to:

   ```bash
   railway redeploy --service myapp-web --environment production --yes
   railway redeploy --service myapp-worker --environment production --yes
   ```

   This runs the existing build again. If a key is read when the app is built, it needs a new
   build: add `--from-source`, which also deploys your latest commit.
4. **Check that the new key is the one in use.** Requests succeeding proves nothing yet,
   because the old key still works. Look for two things: each service's new deployment is
   active, and the provider's dashboard shows the new key being used and the old one not. Make
   each service call the provider first. If the provider doesn't show use per key, check that
   each active deployment started after you set the key.
   Read the logs yourself if your app might print a key in them.
5. **Look for other copies of the old key:** other environments, CI, a local `.env`. Search for
   the variable's name, not the key: a search for the key leaves it in your shell history.
6. **Revoke the old key** at its provider. Anything still using it stops working. Until you
   do this, though, an exposed key still works for whoever has it.

`mi history` lists each value you set through mi: when, on which service, how it ended, and a
fingerprint if it has 8 characters or more. Two runs that ended well with the same fingerprint
set the same key.

## How this was checked

On 24 December 2026, with mi 0.3.0 on a Mac: a typed value reached a real Railway service, its
fingerprint matched, and it was in none of mi's results, logs or history. Then three keys and
two services against a stand-in for Railway's CLI, with the real local model (Qwen3.5-4B):
five requests out of five set the right key on the right service, and a sixth, for a service
that wasn't listed, was refused. The second test gave the same result on 0.3.1.

The deploy, check and revoke steps weren't part of that test. They follow Railway's guides and
its CLI's help.

<!-- {% endraw %} -->
