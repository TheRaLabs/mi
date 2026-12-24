# Replace your Railway keys with an agent that never sees them

For anyone replacing keys after [Railway's October 2026 incident](https://blog.railway.com/p/security-disclosure-wednesday-october-21st),
or for any other reason. Your agent does the running around; you type each new value into a
dialog on your own computer.

`railway variable set API_KEY=new_key` puts the new key in the command. If an agent runs it,
the key is in the agent's transcript. The CLI also reads the value from stdin
(`railway variable set API_KEY --stdin`), and that is what mi uses.

mi isn't affiliated with Railway, and it is alpha.

## Set up once

You need the [Railway CLI](https://docs.railway.com/cli), logged in, and
[mi](../README.md#quickstart) connected to your agent.

**1. List the names, not the values.** Run this yourself, once per service. `jq` drops the
values:

```bash
railway variable list --service myapp-web --json | jq -r 'keys[]'
```

Skip the ones that start with `RAILWAY_`: Railway sets those.

**2. Add a command for each key**, in the folder `railway link` was run in. Name every service
that uses the key, and the agent can pick one of those and nothing else:

```bash
mi commands add railway OPENAI_API_KEY --service myapp-web --service myapp-worker
mi commands add railway STRIPE_SECRET_KEY --service myapp-web
```

They set the `production` environment; `--environment` names another.

**3. Stop the agent from reading the values back.** `railway variable list` can print them
raw. In Claude Code, add these to `permissions.deny`:

```json
["Bash(railway variable list:*)", "Bash(railway variables:*)"]
```

This covers the plain commands. An agent with a shell can find another way, such as
`railway run env`, so keep approving what it runs.

## For each key

The order is Railway's own, from
[its guide to rotating without downtime](https://railway.com/guides/rotate-environment-variables-without-downtime):
the old key stays valid until the new one works.

1. **Create the new key** at its provider. Leave the old one alone for now.
2. **Ask your agent:** "use mi to set OPENAI_API_KEY on Railway, service myapp-web". A dialog
   shows the whole command. Paste the new key there and choose **Set**. Nothing deploys yet.
3. **Repeat** for each service that uses the key.
4. **Deploy:** `railway redeploy --service myapp-web`. Your agent can run this.
5. **Check** that requests with the new key succeed. Your agent can read the logs.
6. **Revoke the old key** at its provider. Until you do, the exposed key still works.

`mi history` then lists every value you set: when, on which service, and a fingerprint. The
same fingerprint on two services means the same key is on both.

## What this doesn't cover

- **Database passwords.** Changing the variable doesn't change the password. Use Regenerate in
  the database's settings, as in
  [Railway's database guide](https://railway.com/guides/rotate-database-credentials).
- **Shared variables.** The command sets a variable on one service. If the service refers to a
  shared variable, this replaces the reference with a value of its own; change the shared one
  in Project Settings instead.
- **Creating and revoking keys.** That happens at each provider.

## How this was checked

On 24 December 2026, with mi 0.3.0 on a Mac: a typed value reached a real Railway service, its
fingerprint matched, and it was in none of mi's results, logs or history. Then three keys and
two services against a stand-in for Railway's CLI, with the real local model (Qwen3.5-4B):
five requests out of five set the right key on the right service, and a sixth, for a service
that wasn't listed, was refused.
