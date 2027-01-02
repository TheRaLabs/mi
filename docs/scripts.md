# Run a script with an API key it never sees

A script reads its key from a variable, and usually that means `.env`, which your agent can read too. `mi with` runs the script with a made-up key in
that variable. The script sends its requests to mi on your own machine, and mi puts the real key in and passes them on.

```bash
mi with openai -- python report.py
```

- **The script needs no change** if it uses OpenAI's, Anthropic's or Gemini's SDK. Any other needs a setting for the address of its API.
- **Nothing to install or trust:** no proxy, and no certificate.
- **Your agent can run it too.** It can use the key as the key's settings allow, and can't read it.

## Allow it for a key

It is off until you turn it on, for each key:

```toml
[secrets.openai]
ref = "keychain://mi/openai"
allow_urls = ["POST https://api.openai.com/v1/", "GET https://api.openai.com/v1/"]
scripts = true
```

`mi secrets add` takes `--scripts`. For an env file, `scripts = true` under `[envfiles.NAME]` is for each of its keys.

`list_secrets` then tells your agent the command, as `for_scripts`, and which address the script has to send to. For your other keys it says how you turn this on.

## What the script gets

| Variable | What is in it |
|---|---|
| `MI_OPENAI_KEY` | the made-up key. It works only here, and only until the command ends |
| `MI_OPENAI_URL` | the address to use in place of `https://api.openai.com` |
| `MI_OPENAI_API` | the same with the path of the key's first `allow_urls`, so in place of `https://api.openai.com/v1` |
| `OPENAI_API_KEY`, `OPENAI_BASE_URL` | the same, for the SDK. Likewise for Anthropic (`ANTHROPIC_…`) and Gemini (`GEMINI_API_KEY`, `GOOGLE_GEMINI_BASE_URL`) |

The names follow the key's name in mi. A key of an env file is there under its own name, such as `STRIPE_KEY` for `app.STRIPE_KEY`.

A script that loads the `.env` file itself still gets the made-up key: python-dotenv leaves a variable alone that is already set, unless it is told to override it.

**For any other script,** say which variables it reads. `{key}` is the made-up key and `{url}` the address, or `{api}` with its path:

```bash
mi with stripe --env 'STRIPE_API_KEY={key}' --env 'STRIPE_API_BASE={url}' -- node invoices.js
```

**Another host with OpenAI's API,** such as OpenRouter or a proxy of your company, needs that too: mi sets `OPENAI_API_KEY` by itself only for a key
that goes to `api.openai.com`. Anywhere else, `mi with` prints which variables it set and an `--env` line to start from:

```bash
mi with openrouter --env 'OPENAI_API_KEY={key}' --env 'OPENAI_BASE_URL={url}/api/v1' -- python report.py
```

With more than one key, name them: `mi with openai notion --env 'NOTION_TOKEN={key:notion}' -- …`.

**If the address is written in the code,** change it there. mi's is the real one with another beginning:
`https://api.stripe.com/v1/charges` becomes `$MI_STRIPE_URL/v1/charges`.

## What mi does with each request

- **The key goes only where its `allow_urls` says,** with the methods it says, and its [limits](configuration.md#limit-how-often-a-key-is-used) count.
- **mi asks you before a change** unless the entry names the method, as for [`call_api`](what-an-agent-can-do.md#when-the-agent-knows-the-request). For
  a script that sends a hundred, write `POST https://…`, or `confirm = false`. The question shows
  the whole body: text as it is, and a form field by field with each file's name, type and size, and what is in it if
  that is text. Any other body, such as a picture on its own, is refused
  where you would be asked. After one no, mi refuses each later change that it would ask about. A key
  with `confirm = true` asks once before the script starts, and then before each change, also one that an entry names.
- **Each request is in the record:** `mi history --uses`.
- **The answer goes back as it came,** with your key taken out in every form mi knows. A stream of events arrives as the site sends it. Where something
  was taken out, mi says so when the script ends, and an answer that isn't a stream has the header `X-Mi-Hidden`.
- **A picture, a sound or a file goes through as it is,** unless your key is in it. mi opens compressed ones to look.
- **A refused request** gets an error that the SDKs show as any other, and it says why:

```text
mi: DELETE https://api.openai.com/v1/models/x wasn't sent: secret 'openai' may not be sent with DELETE to this URL
```

## What to know before you turn it on

- **An answer shows more than through `call_api`.** That also hides what only *looks* like a key. Here that would break pictures and signatures, so mi
  takes out your own keys and those in [a format it knows](find-leaked-keys.md). If a service hands out a *new* key in another format, the script gets it.
- **Programs that take no other address don't work,** such as `gh` or `stripe`. For those there are
  [commands](what-an-agent-can-do.md#when-the-agent-knows-the-command).
- **A next page:** an address in a `Link` or `Location` header is turned into mi's. One inside the JSON isn't: put `$MI_…_URL` in place of its beginning.
- **Not for:** AWS (its requests are signed), WebSockets, answers over 64 MB (1 MB for an error), and keys with `response = "status"`.
- **While it runs,** other programs of yours that can read the command's environment can use the key as the script can.
- To turn it off for every key: `[security] agent_call_api = false`.

Tested with the SDKs of OpenAI (3.77), Anthropic (2.25) and Google (3.12) for Python, Node's `fetch` and curl, each against a server on our own machine that answers
as those APIs do, and not with a real account. Why it is built this way is in [the spec](https://github.com/TheRaLabs/mi/blob/main/docs/sdlc/scripts/spec.md).
