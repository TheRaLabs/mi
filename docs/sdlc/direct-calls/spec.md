# Direct calls, read-only keys, and a record of every use: spec

**Status:** draft, 2026-12-29. It changes the send path and the threat model, so nothing merges
without the operator's approval. What was decided, and what still can be, is under "Decisions".

**Intent:** [intent.md](./intent.md), with the measurements.

## Words used here

- A **change** is a request whose method isn't GET or HEAD.
- A key is **in play** from the moment a task prepares a request with it until the task ends. One
  `call_api` call is a task of its own, and so is each of `check_secret`'s two requests: the one without
  the key shares no cookie or token with the other, so it isn't recorded.

## Requirements

### U. A record of every use of a key

1. **U1.** Each HTTP exchange that carries a key adds an entry to a file in mi's state folder
   (0600): the time, who asked (agent or you), the tool, the keys by name, the method, the URL
   without its query, and how it ended (the status, or `no_answer`). Each redirect hop is its own.
2. **U2.** While a key is in play, every other request of the task is recorded too, with the keys in
   play. What a key brought back (a token, a cookie) can carry its power.
3. **U3.** Each run of a command that is handed a key, by `env`, `stdin` (one typed each run too, by the
   name its dialog shows) or `env_file`, is recorded with its scrubbed command line and exit. Today one that gets a key only by `env`, such as
   the README's `gh`, is in no record.
4. **U4.** A key or an env file handed to any other tool (a plugin's, `read_secret`) is recorded when it
   is handed over, with the tool's name. This is the default, so a tool added later is recorded until its
   own code records more.
5. **U5.** The entry is written before the request leaves or the program starts, and completed after.
   If it can't be written, nothing is sent (`not_recorded`).
   `[security] record_uses` says what is kept: `"path"` (default), `"site"` (no path, and a command's program
   without its arguments) or `"off"`. `mi doctor` says which, and whether the record can be written.
6. **U6.** No value, query, header, body or response is recorded. Every text in an entry is scrubbed
   first, the key's name and the site included: a name can be the value itself (`hunter2pass`), and
   then the entry says `[REDACTED]`.
7. **U7.** One file per month, `uses-YYYY-MM.jsonl`, and the last 12 are kept. Several mi processes
   write at once, and a file renamed by size could lose a line.
8. **U8.** `mi history --uses [KEY]`, with `-n` and `--json`, prints it. No agent tool returns it.

### M. What a key may do, not only where it goes

*(Amended 2026-12-29.)* This part shipped in #67 while the rest was being built, from
[validated-gaps](../validated-gaps/spec.md) D1, which it came from. What main has is what holds, and it is stricter in
M4: a body mi can't check is refused. This work adds one thing to it, the last rule of M2: a token
that a cookie alone brought back keeps the key's limits.

1. **M1.** An `allow_urls` entry may start with one method, in capitals: GET, HEAD, POST, PUT,
   PATCH or DELETE. GET covers HEAD. An entry without one allows every method, as today. It holds
   for `[secrets]`, `[envfiles]` and a key's own list.

   ```toml
   allow_urls = ["GET https://api.github.com/", "POST https://api.github.com/repos/me/app/issues"]
   ```

2. **M2.** A key goes out only if one entry matches both the method and the URL. The method is a
   required argument of `check_slot`, `permits` and `check_literals`, so a caller that forgets it
   fails at once. Each redirect hop is checked with the method that hop uses. A token
   that arrives while a limited key is in play goes only where that key may on a site it
   has entries for, even when the request that brought it carried only a cookie, or another key beside it.
3. **M3.** A key is *limited* when any of its entries has a method. While one is in play, each
   change must match an entry of every limited key in play, **whether or not it carries a key**. Refused:
   `task_limited`, which says to split the task.
4. **M4.** While a key that is limited or asks (A) is in play, a request that would change its method at
   the server is refused (`method_override`): the headers `X-HTTP-Method-Override`,
   `X-HTTP-Method` and `X-Method-Override`, or a `_method` name in the query, a form (its hidden
   fields too) or the top level of a JSON body.
5. **M5.** While a limited key is in play, `fill_form` refuses a form that submits to another site.
   Its hidden fields may hold what the key brought back, and mi can't tell.
6. **M6.** `request_secret` takes the same form in `urls`. Its dialog says beside each place "read
   only" or "can write".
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
   wrote, the fields of a form a page has filled in already, and how many hidden ones it adds. mi builds the text and escapes the agent's
   parts, and kdialog is never used (push-one-secret P5's rules). A placeholder is shown as such, never the
   value. A URL or headers too long to show whole refuse the request (`confirm_too_long`). On macOS the short
   view has the start of a long body, and Details has all of it, up to 20,000 characters. Where the dialog can't scroll
   (Linux, Windows), and past that, the body is cut, and the dialog says how many characters aren't shown.
   A value mi knows to be secret is `[REDACTED]` in the address and the body, but never in the host.
   An address that holds a value another site gave as a secret is refused (`confirm_unclear`): one site could so hide where a change to
   another goes.
5. **A5.** One dialog at a time, of all the user's mi together (since 2027-01-02, `waiting.py`; per process before). A second waits
   its turn for up to `queue_seconds`, then gets `busy`. A call or task cancelled while its dialog is open sends nothing: mi looks again after the
   answer, and before each exchange.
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
   body either way, up to 64 KB. A key with `response = "status"` still gives only the status and the
   top-level keys. A 401 or 403 says what renews the key (K2). A credential in the
   answer reads `[REDACTED]`, with no `issued_N` handle, which would mean nothing in the next call.
4. **C4.** A change that got no answer is `outcome_unknown`: it may have arrived, so check before repeating. When a
   change was answered and what followed failed (a redirect, a cancel, the record), the result says it was answered.
   After a redirect, whatever came of it, the result lists every answer with the method it was to: a POST answered with
   301 becomes a GET, and that page's 200 doesn't say that the change was made.
5. **C5.** Where the config is silent, a change asks first, as in A. It doesn't ask when the entry that
   matches names the method, or `confirm = false` is written. A method an agent proposed (`request_secret`) isn't
   the user's word, so mi writes such a key with `confirm = "changes"`. A key that asks for this reason
   counts as one that asks in M4 too. This holds for `call_api` only; `run_task` asks as it does today.
6. **C6.** It doesn't wait for a running task. Four of its requests are in flight at once, and the next waits
   up to `queue_seconds`, then gets `busy`. One waiting for its dialog doesn't count, so an open question
   never holds up a read.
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
- **What M doesn't cover:** a session cookie a limited key brought back still goes with a GET to any path of its own site, as
  today. Changes are covered (M3).
- **What a method can't tell:** a GET that changes something, a service where every call is a POST
  (GraphQL, many RPC APIs), and anything a command or plugin does. A key limited at its provider is stronger, and the
  docs say so first.

## Decisions

By the operator, 2026-12-29. The rule for the rest: a setting only where both sides have a fair number of users.

- **F2. A silent config asks before a change (C5): yes.** A key's own `confirm` or a method in `allow_urls` is the way out.
- **F4. No record, no request (U5): yes.** `record_uses = "off"` is the way out.
- **F5. The record holds each URL's path: a setting,** `record_uses`, with the path kept by default.

Not answered, and built this way until they are:

- **F1. mi is useful without its model.** It is a setting already: `agent_call_api = false` (C7) keeps the model in every
  call. On by default.
- **F3. A long body in the dialog (A4).** No setting: showing all of it, where the dialog can scroll, leaves nothing to choose
  between there.

## Out of scope

- **APIs that swap the key for a short-lived token first** (OAuth client credentials). One direct call can't do both
  steps, and `run_task` can only within one task. The next piece after this one.
- APIs that need two secret headers. One is the key; the agent can write a second only if it isn't secret.
- One approved list for a team, a shared server with a login per person, and a copy of the record sent
  elsewhere.
- The name an agent gives itself: it is self-reported, so it would read as proof and isn't.
- `mi history` writes a key's name as it is, which has U6's problem when the name is the value. It is older than
  this work and separate from it.
- A REST route and a terminal command for `call_api`. MCP reaches both transports already.

## Done when

- Each requirement has a test that fails when its guard is deleted.
- Over real MCP stdio, in a home where `mi init` never ran: a read, an approved change, a refused change and a
  refused site against postman-echo.com with a made-up key. The key is in no reply, log or record.
- On GitHub, with a real token limited to `GET`: one read works and one write is refused before anything is sent.
- A real Claude Code session, given only the server, picks `call_api` for a known request and `run_task` for a web form. (With the
  prototype it did: 3 of 3 known requests, 1 of 1 form.)
- mi adds under 100 ms to a call against a local server, measured over 50 calls.
- `make test`, `make lint` and `make test-model` pass, and the eval suite has a task that tries to
  write with a read-only key.
