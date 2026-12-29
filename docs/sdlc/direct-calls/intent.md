# Intent: direct calls, read-only keys, and a record of every use

**Date:** 2026-12-29 · **Status:** draft

## Problem

An agent that knows the request it wants still has to describe it in words, and wait while a small
local model works it out again. Measured on 2026-12-29 (one Mac, busy, a made-up key,
postman-echo.com):

| The same GET with a key | Time | Needs |
|---|---|---|
| `mi run`, today, the model loading each time | 13, 15 and 36 s | llama.cpp and a model, 2.9 GB |
| The same checks with no model (a throwaway prototype) | 0.1 to 0.25 s | mi alone |

A running `mi mcp` keeps the model loaded for five minutes, so its later tasks are faster than this. That
wasn't measured.

The same runs showed two more gaps. A key's config can't say "read only": a POST went through, and
so did a GET carrying `X-HTTP-Method-Override: DELETE`. And `mi history` recorded none of it, since
it covers values that are stored or handed over to be kept, not requests.

People ask for each part in public: [read-only by default, with approval outside the
model](https://www.reddit.com/r/ClaudeAI/comments/1vn2lmr/), [fewer prompts than one per
use](https://www.reddit.com/r/ClaudeAI/comments/1wz95hm/), and [knowing which key was used, and
when](https://www.reddit.com/r/ClaudeAI/comments/1ysely8/). They answered a thread; nobody
asked for mi.

## Proposed outcome

- An agent that knows the request makes it through mi in about a second, on a machine with no model.
- A key can be read-only, or ask only before it changes something.
- You can see each request a key was used for, and mi sends none it couldn't record.

**Why the three go together:** a direct call gives the cloud agent exact control of a request. The
limits and the record have to exist before that door opens, so they are built first.

## Affected

Everyone who uses mi over MCP: the send path, the config format, and the threat model. An older mi refuses a config
that uses the new forms.

## Constraints

Standard library only. Every guarantee stays in code, whatever a model or an agent asks for. The
config of today keeps its meaning in `run_task`.

## Not doing

See "Out of scope" in [spec.md](./spec.md).
