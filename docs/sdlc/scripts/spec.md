# A script that needs a key

**Date:** 2026-12-31 · **Status:** being built on `claude/local-address`. The user asked for two hours of work on gaps without them; the choices made
are under "Decisions", each with its alternative. The user approves the merge: it is a new way for a key to be used.

## The problem

`call_api` is for an agent that writes its own request. Much of what a key is for is in a script that is already there, or in an SDK: a report, a
batch of prompts, a migration. Those read the key from a variable. So today the key goes into `.env`, where the agent can read it, or the script stays
unused.

**Who asks.** It was second in [what Reddit asked for](../key-caps/spec.md) in December 2026. The tools people name for it are HTTPS proxies
(onecli, Infisical's agent-vault): a script gets a made-up key, and the proxy puts the real one in. They need a certificate of their own that the
script trusts, and then they can read everything it sends. A try on 2026-12-31 showed that a plain local address does it with no certificate, for
whatever lets you change its base address. Nobody asked mi for it by name.

## What it does

```toml
[secrets.openai]
allow_urls = ["POST https://api.openai.com/v1/"]
scripts = true
```

```bash
mi with openai -- python report.py
```

1. **W1** mi opens a port on 127.0.0.1, starts the command, and closes the port when the command ends. The exit code is the command's.
2. **W2** The command gets an address and a made-up key in its environment: `MI_OPENAI_URL`, `MI_OPENAI_KEY`. For OpenAI, Anthropic and Gemini also the
   variables their SDKs read, so those need no change. A key of an env file is also there under its own name. `--env 'NAME={key}'` and
   `--env 'NAME={url}/v1'` set any other.
3. **W3** The address is the real one behind mi's: `http://127.0.0.1:PORT/api.openai.com/v1/models`. Any address that the key's `allow_urls` has works,
   and the made-up key says which key is meant.
4. **W4** Each request goes through the code `call_api` uses (tools/web.py): the method and address, the limits, the question before a change where the
   config doesn't name the method, the pinned address and certificate, the record of uses. mi takes the made-up key out and puts the real one where the
   key's config says, and nowhere else.
5. **W5** A request without the made-up key gets a 401 from mi, and nothing is sent. So does one whose `Host` isn't mi's own address, or that a web page
   sent (`Origin`).
6. **W6** What the site answers goes to the script as it came, and as it comes (a stream of events isn't held back), but for: the key in any form
   that mi knows; any key in a format that `mi scan` knows; cookies. Ids aren't judged by how random they look, as in an attached MCP server: that would break
   pictures, signatures and cursors. Where mi took something out, `X-Mi-Hidden` says how often. A stream's head has gone by then, so for one
   only the last word of the command says it.
7. **W7** An answer that mi can't read for certain (compressed, not UTF-8) is withheld, as everywhere, and so are some bytes out of its middle, which mi never
   asks for. A picture, a sound or a file passes if the key isn't in its bytes, in UTF-8 or UTF-16, nor in what it holds: gzip, deflate, bz2, xz and zip are
   opened, also in each other, and withheld if they hold more than 64 MB or something that can't be opened, such as a file behind a password.
8. **W8** `scripts` is off by default. An answer shows more here than through `call_api`, which also hides a *new* credential that a service hands out. That
   is the user's choice, for each key. `agent_call_api = false` turns this off too. Not for a key with `response = "status"`.
9. **W9** An error of mi's own is JSON as OpenAI's, Anthropic's and Stripe's SDKs read it (`error.message`), with a status from 400 to 431, or 502.
   When the command ends, mi says on stderr what it refused.
10. **W10** After one no to a change, mi refuses the command's other changes without asking: a script can send hundreds at once.
11. **W11** If the user changes the key's config or mi's security settings meanwhile, nothing more is sent.

## What it doesn't do

- **Work with a program that takes no other address.** `gh` and `stripe` do not. For those there is `[commands]`.
- **Follow an address inside an answer.** `Link` and `Location` headers are turned into mi's address; a `next` in the JSON isn't, and a script that follows
  it reaches the site with the made-up key, which is refused there.
- **Sign a request** (AWS).
- **Keep an answer from the agent.** What the script prints, the agent reads.
- **Keep other programs of yours out while it runs,** if they can read the command's environment. They can use the key as the script can, and not read it.

## Decisions

| # | Chosen | Instead of | Why | To undo |
|---|---|---|---|---|
| 1 | A plain local address | An HTTPS proxy with its own certificate | No certificate to trust, and mi sees only what is meant for it | A second way in, beside this one |
| 2 | For one command | A port that is always open | It ends with the script, and its made-up key with it | `mi serve` could have the same door |
| 3 | `scripts = true` for each key | On for every key that `call_api` may use | An upgrade shouldn't give an agent more than it had | Change one default |
| 4 | Exact values and known formats | `call_api`'s guesses | A guess in a picture or a signature breaks the script | One function |
| 5 | Body not searched for a place to put the key | `{{secret:…}}` in a body | A site that sends bodies back would be a way to test guesses | - |
