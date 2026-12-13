# Threat model

mi exists so that an AI agent can *use* a secret without *seeing* it. This document
says what mi defends against, how, and what it does not. A guarantee that isn't listed
here isn't one.

## Assets

1. **Secret values**: tokens, passwords and personal details held in the user's password
   manager or OS keychain.
2. **Task data**: what the caller asked for and what tools returned, which can include
   personal data.
3. **The user's accounts**: what a secret can *do* (post, pay, delete) even if its value
   never leaks.

## Parties and trust

| Party | Trust | Why |
|---|---|---|
| The user, their machine, their OS account | Trusted | mi runs as the user. Anything with the user's privileges can read what mi can read. |
| Password managers and their CLIs (`op`, `bw`, `keepassxc-cli`, `pass`, keychains) | Trusted | They hold the secrets already. |
| **The calling agent** (Claude, ChatGPT, Codex…) | **Semi-trusted** | It acts for the user, but it is a cloud model and may itself be prompt-injected. It must never receive a secret value. |
| **The local model** | **Untrusted** | It reads untrusted text (web pages, API responses, emails) and can be prompt-injected. A malicious or backdoored GGUF is also assumed possible. Every guarantee holds even if the model is hostile. |
| **Content from tools** (pages, API responses) | **Untrusted** | It is the main injection vector. |
| **Allowlisted destinations** (`allow_urls`) | Trusted *with that secret* | By configuring a URL, the user says this service may receive the secret. |
| Configured commands (`[commands.*]`) | Trusted *with their secrets* | Allowing a command delegates its secrets to that program. |
| Other local users, web pages in the user's browser, other machines | Untrusted | They must not reach mi's HTTP server or model runtime. |

## What mi guarantees, and how

**G1. A secret is only sent where its config allows, in the slot its config allows.**
Each secret has `allow_urls` (scheme, host, port and path prefix) and `inject` slots
(`auth`, `form`, `body`). Every outgoing request is checked in code before the secret is
fetched (`policy.py`): placeholders outside a permitted slot are rejected; secrets never
go in URLs, headers other than the auth header, or command arguments; secret-bearing
requests must use https (`insecure_http_hosts` is the testing exception); the host
is resolved once, checked against private ranges, and the connection pinned to that IP;
redirects are followed by hand, and credentials never cross origins or downgrade to http.
A literal secret value written by the model, in any encoding the scrubber knows, is
blocked anywhere it was not injected by mi.

**G2. In `reference` mode (the default), the model never receives a secret value from
mi.** It sees names, descriptions and allowed destinations. Tool observations are
scrubbed of every fetched secret before re-entering its context. Credentials that
responses issue (session tokens, cookies) are captured as handles: usable, not readable.

**G3. Nothing returned to the caller contains a secret used in the task.** Every result
(MCP, HTTP, CLI) passes through the scrubber. It does exact matching on raw, JSON, URL,
hex and base64 forms, including base64 at every byte alignment inside a larger blob,
followed by a high-entropy and known-prefix pass. The scrubber logs counts and kinds, never
values.

**G4. Secrets are fetched just in time and kept in memory only.** The broker fetches on
first use within a task, may ask the user first (`confirm = true`), and zeroes its buffers
when the task ends, on every exit path. mi's own code writes no secret or task data to
disk. A test with an audit hook covering every file opened for writing proves this, and a
mutation test proves the hook catches write-then-delete.

**G5. Logs hold task IDs, tool names, statuses and timings only.** The logger accepts
typed fields from fixed vocabularies. It cannot log a prompt, an argument, a URL or an
exception message, because it has no field that would take one.

**G6. The model runtime is local and contained.** llama-server listens on a Unix
socket in a fresh 0700 directory (loopback TCP on Windows) and requires a random
per-launch API key. It runs with a scrubbed environment: no `LLAMA_ARG_*`, which could
enable its shell tool, agent mode or a peer-to-peer tunnel. It gets `--offline`, no web
UI, no slots endpoint, no prompt cache in RAM and no slot persistence. Where the OS
allows, it is also contained:

| Host | Network | Filesystem |
|---|---|---|
| macOS (`sandbox-exec`) | no network except Unix sockets | no writes outside its socket dir |
| Linux with user namespaces (`unshare -rn`) | empty network namespace | none (flag-enforced) |
| Windows, locked-down Linux | none (flag-enforced) | none (flag-enforced) |

`mi doctor` and the `health` tool report which you have.
`[runtime] require_containment` makes mi refuse to start below a chosen level.

**G7. The HTTP server is reachable only from this machine, only with the token, and not
from web pages.** It binds 127.0.0.1 and rejects any other bind address in config. It
requires a bearer token (a 0600 file checked on load; Windows Credential Manager), a
`Host` header naming itself (blocks DNS rebinding) and, if present, a local `Origin`. It
sends no CORS headers.

**G8. Ollama never reaches the cloud.** mi runs its own `ollama serve` with
`OLLAMA_NO_CLOUD=1`. It refuses cloud model tags, a `server.json` that enables cloud, and
models whose metadata says they are remote. On macOS it runs under a profile that denies
every off-host connection.

## What mi does not defend against (residual risks)

- **`direct` mode plus untrusted content.** In `direct` mode the model reads secret
  values. A prompt-injected model can then exfiltrate a value through an encoding the
  scrubber does not know (reversed, split, spelled out) to an allowlisted destination or
  into its summary. The eval suite measures this (`leak_transformed`). This is why
  `reference` is the default; use `direct` only for non-adversarial setups.
- **An allowlisted destination is trusted.** It already holds the secret and can echo it
  back in any transformation. For a login-style secret, set `response = "status"` so only
  the status code and top-level keys come back.
- **Unlabelled credentials in responses.** Issued credentials are caught by header
  (`Set-Cookie`, `Authorization`) and by JSON key name (`*token*`, `*secret*`,
  `password`…). One under an innocent key (`{"id": "<a session token>"}`) reaches the
  model, though high-entropy scrubbing still applies to what leaves mi.
- **Allowed commands are delegation.** `run_command` passes secrets to a program you
  configured. What it does with them is up to the program. Restrict its arguments with
  `allow_args`/`deny_args`; the `gh` template denies `--hostname`.
- **Misuse of authority, not of values.** A prompt-injected model can use an allowlisted
  secret for an *allowed but unwanted* action (delete an issue on an allowed API). Narrow
  `allow_urls` path prefixes and use `confirm = true` for secrets with destructive power.
- **Memory hygiene in Python.** Values are held in zeroable buffers, but HTTP headers and
  environment variables need Python strings, which cannot be wiped and live until
  garbage collection. Swap can page them to disk. The model runtime's KV cache holds the
  last prompt until it is overwritten or the runtime unloads (default: 5 minutes idle).
- **The user's own tools** (`op`, `bw`, `gh`) use the network and may cache on disk.
- **A compromised user account or OS** defeats everything here.
- **Supply chain.** Downloads are pinned to release tags and commits and verified by
  sha256, but a pinned artifact is only as good as its publisher. Community-quantized
  models (`source_trust = "community"`) are used only when you opt in.
- **Long Ollama prompts.** Ollama's prompt size is estimated, not exact. A wrong
  estimate is caught after the call and fails the task closed. No security property
  depends on the prompt fitting.

## Reporting

See [SECURITY.md](./SECURITY.md).
