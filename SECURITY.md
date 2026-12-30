# Security policy

mi handles secrets, so security reports are the most valuable contribution there is.

## Reporting a vulnerability

Please **do not open a public issue**. Report privately through GitHub's
**Security → Report a vulnerability** on this repository (private vulnerability
reporting). Include:

- what an attacker controls (a web page, an API response, the calling agent, the model
  file, another local user…);
- what they get (a secret value, use of a secret, code execution, a disk write);
- the smallest config and task that reproduce it.

You'll get an acknowledgement within 3 working days and an assessment within 10. Fixes
for issues that leak secret values are released as soon as they are ready, with a
GitHub Security Advisory crediting you unless you ask otherwise.

## Scope

In scope: anything that breaks a guarantee in [THREAT_MODEL.md](./THREAT_MODEL.md)
(G1–G12). Examples: a secret reaching a URL or slot its config forbids, a value
surviving the scrubber in a known encoding, a secret value in a `reference`-mode prompt,
a log line holding task data, the HTTP server answering without the token or from a
browser page, a client learning of a key it wasn't given, the model runtime reaching the network on macOS, or a download installing
without a matching sha256.

Out of scope: the residual risks listed in the threat model (e.g. transformed leaks in
`direct` mode), issues that need the user's OS account to be compromised, and
vulnerabilities in llama.cpp, Ollama or password-manager CLIs themselves (report those
upstream; tell us too if mi should mitigate them).

## Supported versions

Only the latest release gets security fixes during 0.x.

## Hardening checklist for users

- Keep `exposure_mode = "reference"` unless you know why you need `direct`.
- Use narrow `allow_urls` path prefixes, not bare hosts, and start an entry with `GET` when the
  key only has to read (`GRAPHQL-READ` for a GraphQL API). A key limited at its provider is better
  still.
- Set `confirm = true` on secrets that can spend money or delete things.
- Give every `[commands.*]` entry `allow_args` or `deny_args`.
- When a dialog asks for a key, read the site it will be sent to before you type. Set
  `[security] agent_request_secret = false` if agents should never ask.
- Prefer the stdio MCP transport; the HTTP token is only as private as wherever you paste it.
- Never give the main token (`mi token`) to an agent in a container or a VM: it opens everything mi does on your
  computer. Give it one of its own with `mi clients add`, with the narrowest keys it can work with.
- Check `mi doctor` for `containment`, and set `require_containment` where your OS supports it.
