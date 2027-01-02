# How mi keeps a key away from an AI agent

<!-- {% raw %} so that the website keeps the double braces below -->

What happens between your agent's request and the answer it gets. For the promises, and what they don't cover, see
[THREAT_MODEL.md](https://github.com/TheRaLabs/mi/blob/main/THREAT_MODEL.md).

These are the steps of `run_task`, where a small model on your machine plans the work. You can start one yourself:

```bash
mi run "List my open issues" --context '{"issues_url": "https://api.github.com/issues"}'
```

<img src="https://raw.githubusercontent.com/TheRaLabs/mi/main/docs/demo/mi-cli.gif" alt="mi from the CLI: the token is used, scrubbed from the echoed response, and refused for a host it isn't allowed for" width="760">

Above: postman-echo.com sends the request's headers back, token included, and mi redacts
it before anything is returned. Then a task that would send the token to a host its
config doesn't list is blocked by the policy check, whatever the model decided. The token
is a throwaway; the waits for the local model are cut (20 to 30 seconds a task on an
M-series Mac with the model loading first). [docs/demo](https://github.com/TheRaLabs/mi/tree/main/docs/demo)
has the tapes to re-record it.

- [How it works](#how-it-works)
- [Tools the model can use](#tools-the-model-can-use)
- [Exposure modes](#exposure-modes)

## How it works

1. The agent calls the MCP tool `run_task` with a plain-language task and non-secret
   context. (When it can write the request itself, it calls `call_api`, and only steps 4 and 5
   happen: see [When the agent knows the request](what-an-agent-can-do.md#when-the-agent-knows-the-request). For one of your
   commands there is [`call_command`](what-an-agent-can-do.md#when-the-agent-knows-the-command).)
2. mi starts the local model if needed and unloads it after 5 idle minutes. The model sees
   the task, the tools, and the secret **catalogue**: names, descriptions and where each
   may be used. Never values.
3. The model picks one tool call per step. Decoding is **constrained by a JSON schema**,
   so a 2B model can't produce malformed calls; output is validated again and retried on
   error.
4. The tool layer checks the call against the **egress policy**, fetches the secret from
   your store, injects it, and sends the request. A small model sometimes leaves the
   secret out: it calls an API without `auth`, or submits a form without the secret's
   field. mi then adds it, when exactly one secret may go there (or the task names one of
   them). mi asks the egress policy first, so the fill only puts a secret where the model
   could have put it.
   - It never adds a `confirm = true` secret, an issued token, or, for `auth`, a
     `response = "status"` secret.
   - It fills a write only at a URL the task names, or under one, or when the task names
     the secret. A write is a POST, PUT, PATCH or DELETE, or any form submit. A bare
     origin in the task points at nothing.
   - It leaves alone an `http_request` that already has a `{{secret:NAME}}`, and a call
     the model retries without the `auth` it first sent: that is how the model calls such
     a URL without a credential. In a form, a secret the model placed isn't placed again.
   - It never looks at a secret's value to decide.
   - For a form, only a POST form served from its action's own origin. The field's name
     or label must hold the secret's name ("Street address" for `address`), one-to-one.
     The page must be allowed for the secret, or sit above the form's action (`/checkout`
     posting to `/checkout/submit`).
5. The result goes back through the **scrubber** (every secret used, in each encoding and escape it knows) and
   returns to the agent as `{ "status": "ok" | "error" | "needs_user", "summary", "data" }`.
   The model ends with `"done": true` or `false`. A `false` is believed: the status is
   `error` with `data.error` set to `model_not_done`. A `true` is not enough for `ok`. If
   every step failed or was blocked, or the task named secrets and used none of them in a
   step that succeeded, the status is
   `error` with `data.error` set to `no_step_succeeded` or `secrets_unused`. If the model
   put a named secret in a call to a site whose URL is in the task or its `context`, and
   no named secret reached that site in a step that succeeded, it is `not_sent_where_asked`
   with the sites in `data.sites`: using the secret somewhere else instead is not the task.
   Writing the secret's name as a header's value (`Authorization: Bearer api_token`) counts
   as putting it in the call, unless a configured command has run.
   If the model's summary names a site from the task that no request went to at all (a
   form's post and a redirect count), it is `claimed_site_not_called`, also with
   `data.sites`: that claim rests on nothing. Once a configured command has run it isn't
   checked, since mi can't see where a program went. An honest summary that mentions a
   page the task only refers to, unopened, gets it too.
   A site is the host's registrable part (`api.github.com` is `github.com`), and each
   customer of a shared host such as `github.io` is a site of its own. A task names a
   secret in its `secrets` list, or in its text by a name with an underscore (`api_token`);
   a plain-word name such as `address` is also an ordinary word, so the text never names it.
   A step fails on a tool error, an HTTP error status, or a command that exits non-zero or
   times out. A command that runs successfully counts as using the secrets it holds, since mi
   can't see what the program did with them.
   A result that isn't `ok` may carry `data.missing`: the kinds of config that would cover
   the task, and the summary then ends with one sentence naming them. mi finds them from
   the task text and the config alone, and they never change the status:
   `{"kind": "any"}` when nothing is configured; `{"kind": "command", "for": "railway"}`
   when the task names Railway, GitHub (or `gh`), Cloudflare (or `wrangler`), Vercel or
   Supabase and no command's program (its `path`, or the first of its `args_prefix`, as in
   `npx wrangler`) and no secret's `allow_urls` reaches it; and
   `{"kind": "env_file", "for": "billing"}` when the task says "billing env file" or
   "billing's env file" and no `[envfiles]` entry has that name.
   `data.mi` counts the steps, redactions, and blocked and failed tool calls.
   `data.mi.attached` lists each secret mi added to a call, by name, e.g.
   `{"secret": "github", "tool": "http_request", "to": "auth"}`.

## Tools the model can use

| Tool | What it does | Secrets go… |
|---|---|---|
| `http_request` | call an API | in the `auth` slot (bearer/basic/header), or as `{{secret:NAME}}` in a JSON or text body (the `body` slot) |
| `inspect_form` / `fill_form` | read and submit plain HTML forms (keeps CSRF fields and cookies) | as `{{secret:NAME}}` field values (the `form` slot), checked against the form's **action** URL |
| `run_command` | run a program you configured | only as environment variables your config names |
| `read_secret` | show a value to the model | only for secrets the model may see (see exposure modes) |
| `envfile` | list, compare, copy, move or set keys in `.env` files (offered when the task names one) | nowhere: values stay in the files and never reach the model (see [Env files](env-files.md#env-files)) |

Plugins can add tools (entry point group `mi_bot.tools`). They load only when you name them
in `[tools] enabled_plugins`.

## Exposure modes

- **`reference` (default).** The model handles names only. It writes `auth: "github"` or
  `{{secret:address}}`, and mi substitutes the value after the policy check. Use this
  whenever the model might read untrusted content such as web pages, emails or API
  responses, because prompt injection can't leak a value the model never had.
- **`direct`.** The model may read values with `read_secret`. It is simpler, and fine
  when nothing untrusted is in play, but a manipulated model could leak a value through an
  encoding the scrubber doesn't know. Every policy check still applies. See
  [THREAT_MODEL.md](https://github.com/TheRaLabs/mi/blob/main/THREAT_MODEL.md).

<!-- {% endraw %} -->
