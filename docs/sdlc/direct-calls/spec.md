# Direct calls, read-only keys, and a record of every use: spec

**Status:** draft, 2026-12-29. It changes the send path and the threat model, so nothing merges
without the operator's approval. What needs a decision is under "Concerns".

## The problem

An agent that knows the request it wants still has to describe it in words, and wait while a small
local model works it out again. Measured on 2026-12-29 (one Mac, busy, a made-up key,
postman-echo.com):

| The same GET with a key | Time | Needs |
|---|---|---|
| `mi run`, today | 13, 15 and 36 s | llama.cpp and a model, 2.9 GB |
| The same checks with no model (a throwaway prototype) | 0.1 to 0.25 s | mi alone |

The same runs showed two more gaps. A key's config can't say "read only": a POST went through, and
so did a GET carrying `X-HTTP-Method-Override: DELETE`. And `mi history` recorded none of it, since
it covers values that are stored or handed over to be kept, not requests.

People ask for each part in public: [read-only by default, with approval outside the
model](https://www.reddit.com/r/ClaudeAI/comments/1vn2lmr/), [fewer prompts than one per
use](https://www.reddit.com/r/ClaudeAI/comments/1wz95hm/), and [knowing which key was used, and
when](https://www.reddit.com/r/ClaudeAI/comments/1ysely8/). They answered a thread; nobody
asked for mi.

**Why the three go together:** a direct call gives the cloud agent exact control of a request. The
limits and the record have to exist before that door opens, so they are built first.

## Words used here

- A **change** is a request whose method isn't GET or HEAD.
- A key is **in play** from the moment a task prepares a request with it until the task ends. One
  `call_api` or `check_secret` call is a task of its own.

## Requirements

### U. A record of every use of a key

1. **U1.** Each HTTP exchange that carries a key adds an entry to a file in mi's state folder
   (0600): the time, who asked (agent or you), the tool, the keys by name, the method, the URL
   without its query, and how it ended (the status, or `no_answer`). Each redirect hop is its own.
2. **U2.** While a key is in play, every other request of the task is recorded too, with the keys in
   play. What a key brought back (a token, a cookie) can carry its power.
3. **U3.** Each run of a command that is handed a key, by `env`, `stdin` or `env_file`, is
   recorded with its scrubbed command line and exit. Today one that gets a key only by `env`, such as
   the README's `gh`, is in no record.
4. **U4.** A key handed to any other tool (a plugin's, `read_secret`) is recorded when it is handed
   over, with the tool's name. This is the default, so a tool added later is recorded until its
   own code records more.
5. **U5.** The entry is written before the request leaves or the program starts, and completed after.
   If it can't be written, nothing is sent (`not_recorded`). `[security] record_uses = false` turns the
   record off, and `mi doctor` says whether it is on and can be written.
6. **U6.** No value, query, header, body or response is recorded. The path is scrubbed first.
7. **U7.** One file per month, `uses-YYYY-MM.jsonl`, and the last 12 are kept. Several mi processes
   write at once, and a file renamed by size could lose a line.
8. **U8.** `mi history --uses [KEY]`, with `-n` and `--json`, prints it. No agent tool returns it.

### M. What a key may do, not only where it goes

1. **M1.** An `allow_urls` entry may start with one method, in capitals: GET, HEAD, POST, PUT,
   PATCH or DELETE. GET covers HEAD. An entry without one allows every method, as today. It holds
   for `[secrets]`, `[envfiles]` and a key's own list.

   ```toml
   allow_urls = ["GET https://api.github.com/", "POST https://api.github.com/repos/me/app/issues"]
   ```

2. **M2.** A key goes out only if one entry matches both the method and the URL. The method is a
   required argument of `check_slot`, `permits` and `check_literals`, so a caller that forgets it
   fails at once. Each redirect hop is checked with the method that hop uses. A token
   issued to a limited key has the same limit.
3. **M3.** A key is *limited* when any of its entries has a method. While one is in play, each
   change must match an entry of every limited key in play, **whether or not it carries a key**. Refused:
   `method_not_allowed`, which says to split the task.
4. **M4.** While a key that is limited or asks (A) is in play, a request that would change its method at
   the server is refused (`method_override`): the headers `X-HTTP-Method-Override`,
   `X-HTTP-Method` and `X-Method-Override`, or a `_method` name in the query, a form (its hidden
   fields too) or the top level of a JSON body.
5. **M5.** While a limited key is in play, `fill_form` refuses a form that submits to another site.
   Its hidden fields may hold what the key brought back, and mi can't tell.
6. **M6.** `request_secret` takes the same form in `urls`. Its dialog says beside each place "read
   only" or "can change things there".
7. **M7.** `list_secrets`, `mi secrets list`, the model's catalog and the refusal show the
   methods. `check_secret` sends a GET, so it refuses a key that no entry lets GET.
8. **M8.** `mi doctor` warns when a limited key is also handed to a command, which mi can't limit.

### A. Ask only before a change

1. **A1.** `confirm = "changes"`, on a secret or an `[envfiles]` entry: a GET or HEAD goes without
   asking. Everything else that `confirm = true` asks for still asks.
2. **A2.** Each change gets its own dialog, and the answer holds for that one request. A 307 or 308
   that would send it again is reported, not followed.
3. **A3.** While such a key is in play, every change in the task asks, whether or not it carries a key.
4. **A4.** The dialog shows the key's name, the method, the whole URL, the headers and the body the agent
   wrote, and how many hidden fields a page adds. mi builds the text and escapes the agent's
   parts, and kdialog is never used (push-one-secret P5's rules). A placeholder is shown as such, never the
   value. A URL or headers too long to show whole refuse the request (`confirm_too_long`). A body too long is cut, and
   the dialog says how many characters aren't shown.
5. **A5.** One dialog at a time per process. A second waits its turn for up to `queue_seconds`, then
   gets `busy`. A call cancelled while its dialog is open sends nothing.
6. **A6.** With no dialog here: `needs_user`, nothing sent, and the message names the setting that decides.
7. **A7.** mi's own fill (`attach.py`) may add such a key to a read, never to a change.

### C. `call_api`

1. **C1.** A new MCP tool: `{method, url, secret, headers?, json?, body?}`. mi sends that one request with
   the key where its config says, and returns the answer. No model runs, and `mi init` isn't needed.
   `secret` is required: mi isn't a general HTTP client.
2. **C2.** It runs `http_request`'s own code, so every check is the same one. The key goes in the `auth` slot
   only. A `{{secret:…}}` in the body is refused, pointing to `run_task`: a site that sends a body back would
   make a fast way to test guesses at a short value (THREAT_MODEL, "Low-entropy secrets").
3. **C3.** The result is `ok` for a 2xx or 3xx, else `error` with `http_status`, and has the scrubbed
   body either way, up to 64 KB. A 401 or 403 says what renews the key (K2). A credential in the
   answer reads `[REDACTED]`, with no `issued_N` handle, which would mean nothing in the next call.
4. **C4.** A change that got no answer is `outcome_unknown`: it may have arrived, so check before repeating.
5. **C5.** Where the config is silent, a change asks first, as in A. It doesn't ask when the entry that
   matches names the method, or `confirm = false` is written. This holds for `call_api` only; `run_task` asks as it does today.
6. **C6.** It doesn't wait for a running task. Four calls run at once, and the next waits up to
   `queue_seconds`, then gets `busy`.
7. **C7.** `[security] agent_call_api = false` unlists it and turns it off.
8. **C8.** The server's instructions, both tools' descriptions and `request_secret`'s answer say when to use
   which. With no model installed, `health` is `ok` and says `call_api` works and `run_task` needs
   `mi init`. Today it says `needs_user`.

## Failure modes

| When | What happens |
|---|---|
| The state folder is full or read-only | U5: nothing is sent, and the result says why |
| mi is killed between sending and the answer | The entry stays, with no ending |
| The config changes while a `call_api` dialog is open | mi reads it again after the yes. If the key's settings changed, nothing is sent (`changed_meanwhile`) |
| An older mi reads the new config | It refuses to load `"GET https://…"` and `confirm = "changes"` (tested on 0.3.5), so a limit is never silently ignored |
| Two calls change things at once | Each has its own dialog, one after the other |

## Security and privacy

- **What is new for an attacker:** a prompt-injected cloud agent can now write the exact request, where before it had to talk
  a small model into it. It gains no new place to send a key. C5 and M are what limit what it does.
- **G1 to G4 hold unchanged,** and each is tested again through `call_api`.
- **G5 is unchanged.** The use record is a second file like `history.jsonl`: yours, never returned
  to an agent, and it does hold task data (paths).
- **The record isn't proof against its own user.** Anything running as you can edit it, an agent with an open shell
  included. A copy kept elsewhere is later work, and `--json` is its start.
- **What a method can't tell:** a GET that changes something, a service where every call is a POST
  (GraphQL, many RPC APIs), and anything a command or plugin does. A key limited at its provider is stronger, and the
  docs say so first.

## Concerns only the operator can settle

Each has the default the plan assumes.

- **F1. mi becomes useful without its model.** The README calls mi a local subagent. *Default:* add
  `call_api` as the fast path, and keep `run_task` for forms, commands and unknown APIs. The alternative is to
  keep the model in every call, and lose the speed.
- **F2. A silent config asks before a change (C5).** *Default:* yes. The cost: one dialog per change
  until you name the method or write `confirm = false`, and a server with no screen has to do that
  first. The alternative acts as `run_task` does now, and gives existing keys' write power to the exact call the
  day you upgrade.
- **F3. A long body is cut in the dialog, and says so (A4).** A command's dialog refuses instead. *Default:* cut, because pages and
  issues are often longer than a dialog, and people would turn the question off.
- **F4. No record, no request (U5).** *Default:* yes. The alternative warns and goes on, as `mi history` does,
  and then "every use" isn't true.
- **F5. The record holds each URL's path,** which can name a customer or a repository. *Default:* path, without
  the query. The alternative is the site only, which can't show what was touched.

## Out of scope

- **APIs that swap the key for a short-lived token first** (OAuth client credentials). One direct call can't do both
  steps, and `run_task` can only within one task. The next piece after this one.
- APIs that need two secret headers. One is the key; the agent can write a second only if it isn't secret.
- One approved list for a team, a shared server with a login per person, and a copy of the record sent
  elsewhere.
- The name an agent gives itself: it is self-reported, so it would read as proof and isn't.
- A REST route and a terminal command for `call_api`. MCP reaches both transports already.

## Done when

- Each requirement has a test that fails when its guard is deleted.
- Over real MCP stdio, in a home where `mi init` never ran: a read, an approved change, a refused change and a
  refused site against postman-echo.com with a made-up key. The key is in no reply, log or record.
- On GitHub, with a real token limited to `GET`: one read works and one write is refused before anything is sent.
- A real Claude Code session, given only the server, picks `call_api` for a known request and `run_task` for a web form. (The
  prototype was picked in 3 of 3 runs, and nobody has tried the form case.)
- mi adds under 100 ms to a call against a local server, measured over 50 calls.
- `make test`, `make lint` and `make test-model` pass, and the eval suite has a task that tries to
  write with a read-only key.
