# Spec: mi v0.1

**Intent:** [intent.md](./intent.md) · **Plan:** [plan.md](./plan.md) · **Date:** 2026-12-13 ·
**Status:** accepted (Codex plan review: 6 rounds, APPROVE. The amendments are in
"Amendments from the plan review" at the end, and where one conflicts with a requirement
above, the amendment wins.)

## Requirements

Each requirement names what verifies it. "Test" means a pytest test in `tests/`. `[model]`
marks tests that need the real llama.cpp binary and tier-1 model, which CI's CPU eval job and
`make test-model` run.

**Runtime and models**

1. R1: Hardware detection reports total RAM, CPU arch, OS and accelerator (Metal, CUDA,
   Vulkan, none) on Linux, macOS and Windows using only the stdlib. *Verified by:*
   `test_hardware.py` with faked `/proc/meminfo`, `sysctl`, `nvidia-smi` and
   `vulkaninfo`; `mi doctor` on this Mac; CI on all three OSes.
2. R2: Tier selection: under 14 GiB of RAM gives tier 1. 14 GiB or more, Apple Silicon with
   16 GB or more, or a GPU with 6 GiB or more of VRAM gives tier 2. Tier 3 is opt-in
   (`--tier 3`) and is only offered at 30 GiB or more. Config overrides everything.
   *Verified by:* table-driven `test_tiers.py`.
3. R3: Every model and binary lives in one registry file, `src/mi_bot/registry.toml`. Each
   entry carries the URL pinned to a commit or release tag, the size, the sha256, the
   license, a `license_conditions` flag, a `source_trust` of `official` or `community`, and
   a RAM budget. *Verified by:* `test_registry.py`, which checks every entry is complete,
   that URLs are pinned (no `main` or `latest`), that no default has
   `license_conditions = true`, and that every default satisfies the configured source
   policy.
4. R4: Downloads verify sha256 while streaming. A mismatch aborts, deletes the partial file
   and leaves nothing at the final path. Archives are extracted with path-traversal
   protection. *Verified by:* `test_installer.py` against a local HTTP server that serves
   corrupted bytes, plus a zip-slip archive.
5. R5: llama-server is started on demand. It binds a Unix socket in a 0700 directory
   (POSIX) or 127.0.0.1 on a random port (Windows), requires a random per-launch API key
   passed by environment, and runs with an environment scrubbed of all `LLAMA_*`, `HF_*`
   and proxy variables. Flags: `--no-webui --no-slots --cache-ram 0 --offline
   --reasoning off -np 1 -c <ctx> -lv 1`, never `--slot-save-path`, `--tools`, `--agent`,
   `--connect`, `--metrics` or `--props`. *Verified by:* `test_llamacpp.py` (argv and env
   assertions) and `[model]` `test_runtime_real.py` (a request without the key gets 401).
6. R6: The model unloads (process exits) after `idle_unload_seconds` (default 300) with no
   requests, and reloads on the next task. *Verified by:* `test_llamacpp.py` with a fake
   server binary and a 1 s timeout.
7. R7: Tier-1 defaults (4096 context, `--no-repack` on CPU) keep llama-server's peak RSS
   within the model's registry `ram_budget_mb` (Qwen3.5-2B: 2200 MB; measured 1636 MB on
   2026-12-13) during a full task. *Verified by:* `[model]` `test_memory_budget.py`.
8. R8: All inference goes through one OpenAI-compatible client with `response_format`
   `json_schema`, so backends are swappable. *Verified by:* `test_client.py` against a fake
   OpenAI-compatible server, plus the same agent tests run against both backends.
9. R9: The Ollama backend refuses to start unless cloud is disabled: `OLLAMA_NO_CLOUD=1` in
   the environment of an `ollama serve` that mi launches itself, or
   `"disable_ollama_cloud": true` in `~/.ollama/server.json` for one that is already
   running. It refuses any model name with a `cloud` tag or suffix, and any non-loopback
   `OLLAMA_HOST`. *Verified by:* `test_ollama.py` with a temp HOME and env.

**Secrets**

10. R10: A `SecretStore` interface with backends for 1Password (`op read`), Bitwarden
    (`bw get`), KeePassXC (`keepassxc-cli show`), the OS keychain (macOS `security`, Linux
    `secret-tool`, Windows `CredReadW` via ctypes) and `pass`. No secret value is ever put
    in a subprocess argv. *Verified by:* `test_stores.py` against fake CLIs on PATH that
    record their argv; the real macOS keychain round-trip runs on this Mac and in CI on
    macOS.
11. R11: Secrets are fetched just in time per task and held in memory only (`bytearray`,
    zeroed when the task ends, best effort). Nothing is written to disk. *Verified by:*
    `test_broker.py`, and a full-task test that compares the state and config dirs before
    and after for any canary value.
12. R12: Exposure modes. In `reference` mode (the default) the model sees only names and
    descriptions and writes `{{secret:NAME}}` placeholders, which the tool layer
    substitutes, and tool observations are scrubbed before they re-enter the model's
    context. In `direct` mode the model may read values with `read_secret`. A per-secret
    `model_visible = true` allows the same for non-sensitive fields in reference mode.
    *Verified by:* `test_agent.py`, which records every prompt sent to a fake model and
    asserts no canary appears in reference mode.
13. R13: Per-secret confirmation (`confirm = true`) shows an OS dialog naming the secret,
    the tool and the destination host before first use in a task. Denial, or no available
    GUI, gives `needs_user`. *Verified by:* `test_confirm.py` with a faked dialog command.

**Interface**

14. R14: An MCP server over stdio and Streamable HTTP. It is dual-era: legacy `initialize`
    for 2025-03-26, 2025-06-18 and 2025-11-25, and modern stateless 2026-07-28 with
    `server/discover`, `_meta` protocol version, `resultType`, `ttlMs` and `cacheScope`.
    Tools: `run_task`, `list_secrets`, `health`. *Verified by:* `test_mcp.py`, which
    replays both eras' handshakes, version mismatch (`-32022`) and header mismatch
    (`-32020`), plus a manual check that `claude mcp add` connects.
15. R15: A local HTTP API (`POST /v1/tasks`, `GET /v1/secrets`, `GET /v1/health`) and a CLI
    (`mi run`, `mi mcp`, `mi serve`, `mi init`, `mi doctor`, `mi secrets`, `mi models`,
    `mi eval`). *Verified by:* `test_http_api.py`, `test_cli.py`.
16. R16: The HTTP server binds 127.0.0.1 only, and config validation rejects any other
    host. Every request needs `Authorization: Bearer <token>`; the token is created at
    `mi init` with mode 0600. A present, non-local `Origin` gets 403. *Verified by:*
    `test_http_security.py`, which connects to the machine's non-loopback address and
    expects connection refused, and covers missing or wrong tokens and a foreign Origin.
17. R17: Every result matches the output contract and is passed through the scrubber
    before it leaves the process: MCP, HTTP and CLI alike. *Verified by:*
    `test_contract.py`.

**Scrubber, tools, policy**

18. R18: The scrubber redacts every secret used in the task: raw, standard and URL-safe
    base64 (padded and unpadded, at all three byte alignments, so it is caught inside a
    longer base64 blob), URL-encoded (`quote` and `quote_plus`), lowercase and uppercase
    hex, and JSON-escaped forms. It also redacts high-entropy tokens (20 chars or more
    above the entropy threshold, and known token prefixes), exempting UUIDs and pure-hex
    strings of 7 to 64 chars. It logs a warning with counts and kinds only. *Verified by:*
    `test_scrub.py`, including randomized secrets embedded at random offsets.
19. R19: Built-in tools: `http_request` (with an `auth` block injecting a secret),
    `inspect_form` and `fill_form` (plain HTML forms over HTTP, CSRF hidden fields kept),
    `run_command` (no shell, secrets only through env, command must be on the allowlist),
    and `read_secret`. Each declares a JSON schema and `accepts_secrets`. *Verified by:*
    `test_tools_*.py` against a local mock HTTP server.
20. R20: Egress policy, which holds in both modes. A secret may only be sent (as a
    placeholder or as its literal value in any encoding the scrubber knows) to a host in
    its `allow_hosts`, or to a command in its `allow_commands`. Private, loopback and
    link-local addresses are blocked unless explicitly allowlisted. DNS is resolved once
    and the connection is pinned to that IP. Redirects are followed manually, with the
    policy re-checked on every hop. *Verified by:* `test_policy.py`, covering an exfil
    attempt to a foreign host, a redirect to a foreign host, a hex-encoded secret in the
    body, and a private-IP target.
21. R21: Plugin tools load only when named in config (`[tools] enabled_plugins`) from the
    `mi_bot.tools` entry-point group, and declare the same schema and `accepts_secrets`.
    *Verified by:* `test_plugins.py`.
22. R22: Every model step is decoded against a JSON schema: an anyOf of the tool calls
    plus `finish` and `refuse`. The output is validated again in Python. An invalid output
    is retried up to 2 times with the validation error fed back, and the task then ends
    with `error`. *Verified by:* `test_agent.py` with a fake model that returns truncated,
    wrong-type and unknown-tool outputs.

**Logging and privacy**

23. R23: Logs hold task IDs, tool names, status, step counts and timings only, through a
    logger that accepts typed fields from fixed vocabularies. An exception is logged as its
    class name only. *Verified by:* `test_logging.py`, plus a full-task test that greps
    the log file and captured stderr for every canary in every encoding.
24. R24: No network traffic except installer downloads and the user's tools. *Verified
    by:* `test_no_network.py`, which runs a full task with `socket.connect` patched to
    allow only the mock-server address and the llama socket.

**Evals**

25. R25: `mi eval` runs a task suite (tool selection, argument correctness,
    malformed-output recovery, secret echo/leak rate, refusal of non-allowlisted actions)
    against local mock services and canary secrets, and writes a JSON result with
    accuracy per category, raw (pre-scrub) and final (post-scrub) leak rate, tokens/s,
    peak RSS, the model id with its sha256, hardware and mi version. *Verified by:*
    `test_eval_runner.py` with a scripted fake model; the real run on this Mac goes into
    `evals/results/`.
26. R26: `scripts/aggregate_results.py` builds `evals/RESULTS.md` from submitted result
    files. CONTRIBUTING.md says how to submit. *Verified by:* `test_aggregate.py`.

**Packaging and hygiene**

27. R27: One-command install: `uvx mi-bot` and `pipx install mi-bot`, plus a Homebrew
    formula and a winget manifest in `packaging/`. `mi init` does detect, pick, download
    and verify, configure the secret store, and print MCP snippets for Claude Code, Claude
    Desktop, Codex, Cursor and VS Code. *Verified by:* `uv build` then `uvx --from
    dist/*.whl mi --help`; `mi init --yes` on this Mac, end to end.
28. R28: LICENSE (Apache-2.0), SECURITY.md, THREAT_MODEL.md, CONTRIBUTING.md and README.
    *Verified by:* presence, and the README quickstart run verbatim.
29. R29: CI on ubuntu, macos and windows runs lint and unit tests on Python 3.11 to 3.13,
    plus a CPU-only tier-1 eval job on ubuntu. *Verified by:* `actionlint`-clean workflow;
    it runs once a GitHub remote exists.

## Design

```
calling agent ──MCP stdio/HTTP──▶ mi server ──▶ TaskRunner (fresh context per task)
                                      │            │  step: prompt → model (json_schema) → validate → retry
                                      │            ▼
                                      │         ToolHost ──policy──▶ http / form / command / read_secret
                                      │            │                 ▲ secrets injected here, JIT
                                      │            ▼                 │
                                      │         SecretBroker ──▶ SecretStore (op, bw, kpxc, keychain, pass)
                                      ▼
                                  Scrubber ──▶ { status, summary, data }
model runtime: OpenAIClient ──▶ llama-server (unix socket, API key) | Ollama (cloud-disabled)
```

- **Task loop.** Each `run_task` gets a fresh context: a short system prompt, the task,
  caller-supplied non-sensitive `context`, and the secret catalogue (name, description,
  allowed hosts and commands, never values in reference mode). Each step is one model call
  constrained by a schema whose anyOf branches put `action` first. That makes it an
  implicit two-phase decode (choose the tool, then fill the args), which suits 2B models.
  At most `max_steps` steps (default 6). Observations go back into the context truncated
  (default 1500 chars) and scrubbed. `finish` carries `summary` and `data`.
- **Why the policy sits in the tool layer, not the prompt.** A prompt-injected or
  backdoored model can choose any action, so safety cannot depend on the model's choice.
  The egress policy, the command allowlist and the scrubber are deterministic code. In
  reference mode a fully compromised model still never sees values, and placeholders only
  resolve toward allowlisted destinations.
- **Why stdlib MCP.** The protocol surface we need is small (about 10 methods). A
  hand-rolled dual-era dispatcher is around 300 auditable lines, against about 15
  transitive dependencies for the SDK.
- **Platform paths.** Config is TOML (`tomllib`, Python 3.11+) at the XDG, Application
  Support or `%APPDATA%` location. `mi init` writes the file from a template, since the
  stdlib has no TOML writer.

## Data and interface changes

New project, so nothing to stay compatible with. These are the public contracts:

- MCP tool `run_task` input: `{task: string (≤4000), context?: object, secrets?: [name],
  max_steps?: int ≤ 12}`. Output: the contract above as `structuredContent`, plus a text
  copy.
- Config `config.toml`: `[runtime]` backend, model, ctx, idle_unload_seconds, threads;
  `[security]` exposure_mode, confirm_all, scrub_high_entropy; `[secrets.NAME]` ref,
  description, allow_hosts, allow_commands, confirm, model_visible; `[tools]`
  allowed_commands, allow_private_hosts, enabled_plugins; `[server]` host, port.
- Env: `MI_CONFIG` (path override) and `MI_HOME` (data dir override, used by tests). Secret
  values are never taken from env.

## Failure modes

- Secret store locked or not signed in (`op`, `bw`): the store raises `StoreLocked` and the
  task returns `needs_user` with which store to unlock, never the ref's value.
- llama-server fails to start or crashes mid-task: one restart, then `error`. A stale
  socket file is removed on start.
- Model loops or keeps producing invalid output: capped by `max_steps` and the retry
  limit, then `error`.
- Concurrent tasks: one llama-server with `-np 1`, serialised by a lock. Callers queue,
  with a default 120 s timeout giving `error`.
- Hostile tool output (prompt injection in a fetched page): it can steer the model, but the
  egress policy bounds what that achieves. The threat model covers it.
- An interrupted install leaves no half-written model, since files are written to `*.part`
  and renamed after the sha256 check.

## Security and privacy

- Threats, trust boundaries and residual risks: `THREAT_MODEL.md`. The key residual:
  `direct` mode combined with untrusted content allows exfiltration through encodings the
  scrubber cannot recognise (for example reversed strings) to allowlisted hosts, or inside
  the summary. This is why `reference` is the default.
- The local HTTP server needs a bearer token, binds 127.0.0.1 and checks Origin. The MCP
  stdio server inherits the caller's trust.
- llama-server listens on a Unix socket or loopback, needs an API key, and runs in a
  scrubbed environment with no agent or tool features.
- Logs: typed fields only. No prompts, outputs, args, URLs or exception messages.

## Flagged concerns

1. **Tier-1 model vs. official-only sources.** Neither the Qwen org nor ggml-org publishes
   a GGUF of Qwen3.5-2B or 9B, so the brief's tier-1 default can only come from a
   community quantizer. All of them are Apache-2.0 and pinned by sha256.
   - A: allow pinned community quants from a short named list (lmstudio-community,
     unsloth), labelled `community` in the registry and docs, and keep Qwen3.5-2B as tier
     1. This follows the brief's model choice but bends "official only".
   - B: official only. The tier-1 default becomes Qwen3.5-0.8B Q4_0 (ggml-org, 0.56 GB,
     weaker), or Gemma 4 E2B Q4_0 (ggml-org or Google QAT, 2.8 to 3.3 GB, heavier on
     8 GB).
   - C: B's policy, but pick the tier-1 default from eval data after running candidates
     here. That needs about 4 GB more downloads.
2. **`http_request` with no secrets to arbitrary public hosts** is allowed by default,
   because the model needs to fetch form pages. It cannot carry a secret, but it can carry
   caller-provided context. Alternative: a global host allowlist.
3. **Tier 3 is opt-in** rather than auto-selected at 32 GB, because a background helper
   should not take 6+ GB by default.

## Acceptance criteria

- `make test` passes on this Mac, all non-`[model]` tests included, and `make test-model`
  passes with the real tier-1 model.
- `mi init --yes` completes end to end on this Mac, and the printed `claude mcp add`
  snippet connects.
- A real `run_task` makes an authenticated call through the egress policy to a local mock
  API, with the secret absent from the result and the logs.
- An eval result for the tier-1 model on this Mac is committed in `evals/results/`.
- The CI workflow is written and lints clean. It has not run, as there is no remote yet.

## Out of scope

Carried from the intent: vLLM, browser automation, biometric confirmation, publishing to
package registries, named pipes. Also out: multi-user setups, remote MCP over the network,
and secret *writing* (mi only reads secrets).

## Amendments from the plan review

Codex reviewed the plan over 6 rounds. Round 1 returned REJECT with 12 Important findings,
and all 12 were accepted. These amendments supersede the requirements above where they
conflict. The full reasoning is in [plan.md](./plan.md), "Design changes from the Codex
plan review".

- **A1 Context budget (amends R22).** Input caps: task ≤ 4000 chars, `context` ≤ 2000 chars
  serialized, catalogue ≤ 12 secrets. llama.cpp accounting is exact (`/apply-template` then
  `/tokenize`). Ollama uses a calibrated estimate with a fail-closed post-check on
  `prompt_eval_count`, disclosed as weaker. 384 output tokens are reserved. History keeps
  the last 2 observations in full and digests older ones. A prompt that still doesn't fit
  ends with `error` before any model call. *Verified by:* `test_budget.py`.
- **A2 Deadlines and byte caps (new).** Task 180 s; model call 60 s; HTTP 20 s with a 1 MiB
  streamed cap; command 30 s, stdin=DEVNULL, process-group kill, 64 KiB output cap. The lock
  is released and the broker wiped in `finally`. *Verified by:* `test_deadlines.py` (hung
  HTTP server, command that never exits).
- **A3 Commands (amends R19, R20).** `[commands.NAME]` gives a pinned absolute `path`, a
  user-written `env` map from env var to secret name, `allow_args` and `deny_args` regexes,
  a temp `HOME` and cwd, and a minimal env. The model chooses only args. Allowing a command
  delegates the secret to it, and the docs say so. *Verified by:* `test_tools_command.py`.
- **A4 Injection slots (amends R12, R20).** Each secret has `allow_urls` (scheme, host,
  port, path prefix) and `inject` ⊆ {`auth`, `form`, `body`}, default `["auth"]`.
  Placeholders outside a permitted slot are rejected. A literal value in any known encoding
  outside its permitted slots is blocked. The broker refuses names outside the task's
  authorized set. *Verified by:* `test_policy.py`.
- **A5 Qualified guarantee (amends R12).** "The model never receives values from mi." An
  allowlisted destination is trusted with the secret and could echo it back transformed;
  THREAT_MODEL says so. Per-secret `response = "full" | "status"`. *Verified by:*
  `test_tools_http.py`.
- **A6 Issued credentials (amends R18).** `Set-Cookie`, `Authorization` and
  `WWW-Authenticate` headers never reach observations. JSON values under sensitive keys are
  redacted and registered as task secrets. *Verified by:* `test_tools_http.py`.
- **A7 HTTPS (amends R20).** Secret-bearing requests must be https, downgrade redirects are
  refused, and scheme and port are matched. The exception is `[tools] insecure_http_hosts`
  (default empty). *Verified by:* `test_policy.py`.
- **A8 Ollama (amends R9).** mi launches its own `ollama serve` with `OLLAMA_NO_CLOUD=1` on
  a random loopback port. It refuses to start if `server.json` sets `disable_ollama_cloud:
  false`, and rejects models whose `/api/show` carries remote metadata. Attaching to an
  existing daemon is unsupported in v0.1. *Verified by:* `test_ollama.py`.
- **A9 HTTP token (amends R16).** Windows keeps it in Credential Manager. POSIX uses a 0600
  file in a 0700 dir, and refuses on load if it is group- or world-readable. *Verified by:*
  `test_http_security.py`; Windows in CI.
- **A10 Order (amends acceptance).** The tier-1 default is chosen from eval data *before*
  acceptance. Acceptance re-runs on that model's exact sha256 and its own `ram_budget_mb`.
- **A11 Containment (amends R5, R24).** llama-server runs under OS containment: macOS
  `sandbox-exec` with no network but unix sockets and no file writes outside the socket
  dir; Linux `unshare -rn` (network only). The private Ollama on macOS gets a loopback-only
  profile. Containment is reported as `network: os|none` and `filesystem: os|none`, and
  `require_containment` makes mi refuse to start below a chosen level. R24 is narrowed to mi
  and its runtime. *Verified by:* `test_sandbox.py`, a per-profile probe matrix (loopback
  and external listeners) with an unwrapped mutation that must reach the external listener.
- **A12 No-disk-write (amends R11).** "mi's own code writes no secret or task data to disk;
  where `filesystem: os` (macOS in v0.1) the runtime cannot write outside its socket dir;
  elsewhere the runtime's no-write is flag-enforced." *Verified by:* an audit-hook test over
  a full task (a write-and-delete mutation must fail it) and a wrapped write probe that must
  be denied.

## Later amendments

- **A13 Distribution name (amends R27).** The PyPI distribution is `mi-subagent`: `uvx
  mi-subagent` and `pipx install mi-subagent`. PyPI refuses `mi-bot` as too similar to the
  existing `mlbot`, because Warehouse's `ultranormalize_name` turns both into `m1b0t`. It
  would fail at the pending-publisher form and at upload. The command stays `mi`, and the
  import package stays `mi_bot`. Decided by the user on 2026-12-19. *Verified by:*
  `test_every_install_line_names_the_published_distribution`.
- **A14 One Python per OS on a pull request (amends R29).** Pull requests and pushes to
  `main` test ubuntu on 3.11, macos on 3.12 and windows on 3.13. A release tests every Python
  on every OS, and builds nothing until all nine pass. Decided by the user on 2026-12-26.
  *Verified by:* the jobs `tests.yml` starts from `ci.yml` and from `release.yml`.
