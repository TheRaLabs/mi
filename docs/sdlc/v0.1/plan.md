# Plan: mi v0.1, a local sensitive-data subagent

**Status:** approved 2026-12-13

**Spec:** `docs/sdlc/v0.1/spec.md` · **Intent:** `docs/sdlc/v0.1/intent.md` · **Date:** 2026-12-13
**Cross-model gate:** Codex reviewed intent, spec and plan over 6 rounds. Round 1 REJECT (12
Important). Each finding was fixed in the design, backed by a measurement on this Mac, or
explicitly disclosed as a weaker guarantee. Round 6: **APPROVE**.

## Context

You asked for an open-source subagent that any AI agent can hand sensitive tasks to, with a
small local LLM so that secrets never reach a cloud model. We settled on Python (stdlib-only
runtime), full v0.1 scope, the name `mi` (PyPI `mi-bot`, since `mi` is taken), and real model
downloads for testing. Research facts the plan depends on, checked on 2026-12-13:

- llama.cpp stable **v1.1.1 = build b12977**. Per-platform assets have GitHub sha256
  digests. The macOS arm64 build was downloaded and verified.
- Measured with real Qwen3.5-2B Q4_K_M on CPU, `-c 4096`: schema-constrained tool calls are
  correct on the first try (it also refused an exfiltration request), at about 52 tok/s. **The
  default CPU weight repack doubles RSS (2.75 GB); `--no-repack` gives 1.64 GB at the same
  speed**, so tier 1 uses `--no-repack`.
- llama-server reads `LLAMA_ARG_*` env vars, including tool exec and a P2P `--connect`
  tunnel, so it must be launched with a scrubbed environment.
- MCP's newest revision, **2026-07-28**, is stateless (`server/discover`, `_meta` version,
  no `initialize`). Clients in use still send legacy `initialize`, so the server is dual-era.
- Ollama's cloud kill switches (`OLLAMA_NO_CLOUD=1`, `disable_ollama_cloud` in
  `~/.ollama/server.json`) are confirmed in its FAQ.
- **No official org publishes a GGUF for Qwen3.5-2B or 9B.** This is flagged concern 1
  below.

## Decisions I need (defaults I'll take if you approve as written)

1. **Tier-1 model source.** *Default:* the registry supports `official` and `community`
   trust. Policy `official` (the default) is honoured literally. Tier 1 ships **Qwen3.5-2B
   from lmstudio-community, pinned by commit and sha256, labelled `community`**, and it is
   used only when config sets `model_sources = "official+community"`, which `mi init`
   offers with an explicit notice. Under the pure `official` policy, tier 1 falls back to
   Gemma 4 E2B (Google QAT Q4_0, Apache-2.0). Before the default is final I'd run the eval
   on 2B and on the official candidates, which needs about **3.9 GB more downloads**
   (Gemma 4 E2B QAT 3.35 GB, Qwen3.5-0.8B 0.56 GB). The default then follows the data.
   Approving this plan approves those downloads.
2. Default exposure mode is `reference`. `direct` is documented with its trade-off.
3. Secret-free `http_request` to public hosts is allowed, since the model needs to fetch
   form pages. Private and loopback hosts are blocked unless allowlisted.
4. Tier 3 (Qwen3.5-9B) is opt-in, not auto-selected at 32 GB.
5. The repo stays local (no GitHub remote, no publishing). Artifacts and scaffolding are
   committed on `main`; the build is on branch `feat/v0.1`, merged to `main` only after
   your approval, since it handles secrets.

## Design changes from the Codex plan review (round 1: REJECT, 12 Important, all accepted)

Step 1 writes these into `spec.md`. Each one becomes a requirement with a test.

1. **Context budget.** Input caps: task ≤ 4000 chars, `context` ≤ 2000 chars serialized, and
   a catalogue of ≤ 12 secrets (more needs the caller's `secrets` list). Token accounting
   is exact for llama.cpp: render the full message list with llama-server `/apply-template`,
   then count it with `/tokenize` (both verified on b12977). llama-server also rejects an
   oversize prompt with an error rather than truncating. **For Ollama the budget is
   explicitly weaker** (rounds 2 and 3: its Go templates can add arbitrary text): a
   calibrated estimate, made of UTF-8 bytes plus a per-model framing overhead measured at
   load from two probe prompts (1 and 3 messages, a linear fit, ×1.5 margin + 64). A
   fail-closed post-check ends the task with `error` when Ollama's reported
   `prompt_eval_count` exceeds the estimate or `prompt_eval_count + max_tokens ≥ num_ctx`
   (possible silent truncation). Overflow affects accuracy, not secrecy: no security
   property depends on the system prompt surviving. The docs and `health` say "context
   budget: exact (llama.cpp) / estimated (ollama)". The response grammar is not part of the
   context. Each call reserves 384 output tokens. History compaction keeps the last 2 observations in full
   and cuts older steps to a one-line digest (`step 1: http_request GET api.github.com → 200`).
   If the prompt still doesn't fit, the task ends with `error` "input too large" before any
   model call.
2. **Deadlines and byte caps.** The whole task has a deadline (default 180 s). Each call has
   its own: model 60 s, HTTP connect/read 20 s with a 1 MiB streamed read cap, command 30 s
   with stdin=DEVNULL, a killed process group and a 64 KiB output cap. The lock is released
   and the broker wiped in `finally`, which a test proves with a hung HTTP server and a
   command that never exits.
3. **Commands are delegation, so config binds them.** Each `[commands.NAME]` has an absolute
   `path` pinned at config time (no PATH lookup at runtime), an `env` map written by the user
   (e.g. `GH_TOKEN = "github"`; the model never picks env var names), optional `allow_args`
   regexes that every arg must match, and `deny_args` (shipped template for `gh`: `--hostname`
   and `GH_HOST`/`GH_ENTERPRISE_TOKEN` never passed). The run gets a temp `HOME`, a temp cwd,
   and a minimal env with no inherited credentials. The docs say plainly that allowing a
   command delegates the secret to that program.
4. **Injection slots, not hosts.** A secret has `allow_urls` (scheme + host + port + path
   prefix) and `inject` slots: `auth` (Authorization bearer/basic or a configured header
   name; the default), `form` (`fill_form` field values), and `body` (opt-in). Placeholders
   outside a permitted slot are rejected. The literal-value scan blocks any task secret, in
   any known encoding, that appears outside its permitted slots. The broker refuses any name
   outside the task's authorized `secrets` set.
5. **Qualified guarantee plus status-only release.** Reference mode is restated as "the model
   never receives values *from mi*; an allowlisted destination already holds the secret and
   could echo it back transformed". Destinations are trusted by definition, and this is said
   in THREAT_MODEL. Per-secret `response = "full" | "status"`: `status` returns only the
   status code and top-level JSON keys to the model and the caller.
6. **Issued credentials.** `Set-Cookie`, `Authorization` and `WWW-Authenticate` headers never
   reach observations. JSON values under sensitive keys (`*token*`, `*secret*`, `password`,
   `api_key`, `cookie`, `session*`, `*_key`, `otp`, `code_verifier`) are redacted and
   registered as task secrets, so the scrubber and the egress scan cover them too. The
   residual (an unlabelled credential under an innocent key) is documented.
7. **HTTPS only for secret-bearing requests.** `allow_urls` must be https. An https→http
   downgrade redirect is refused. Scheme and port are part of the match. Plain http is
   allowed only for hosts in `[tools] insecure_http_hosts` (default empty; tests and evals
   set it for 127.0.0.1).
8. **Ollama: mi runs its own daemon.** mi launches a private `ollama serve` with
   `OLLAMA_NO_CLOUD=1` and `OLLAMA_HOST=127.0.0.1:<random>`, using the user's installed
   Ollama and models. It refuses to start if `~/.ollama/server.json` sets
   `disable_ollama_cloud: false` explicitly. Before the first prompt it checks the model with
   `/api/show` and rejects any carrying remote-model metadata (`remote_host`,
   `remote_model`). Attaching to an already-running daemon is not supported in v0.1 (its
   effective state can't be verified), and the docs say so.
9. **Windows token.** The HTTP bearer token lives in Windows Credential Manager (ctypes
   `CredWriteW`/`CredReadW`, DPAPI per-user), not in a file. On POSIX it is a 0600 file in a
   0700 dir, checked on every load (refuses if group- or world-readable).
10. **Order.** The candidate evals run before acceptance. Once the default is set, the clean
    `mi init`, the real MCP task and the memory test are re-run against that exact model
    sha256 and its own registry `ram_budget_mb`.
11. **Child-process network: enforced by the OS, not sampled.** llama-server (and a private
    `ollama serve`) runs inside an OS containment wrapper. On macOS that is `sandbox-exec`
    with `(deny network*)`, allowing only unix sockets. Measured on b12977: CPU and Metal
    work, zero inet sockets. On Linux it is `unshare -rn` (a fresh net namespace with only
    `lo`; llama-server then listens on a unix socket in a dir shared with mi) when
    unprivileged user namespaces are available. Elsewhere (Windows, locked-down Linux) the
    guarantee is **explicitly weaker**: flag-enforced only (`--offline`, no
    tools/agent/connect, scrubbed `LLAMA_*` env). Containment is reported as **two separate
    fields**, `network: os | none` and `filesystem: os | none`, in `mi doctor` and `health`.
    `[runtime] require_containment = "none" | "network" | "network+filesystem"` makes mi
    refuse to start below the chosen level (default `"none"`, so Windows works).
    **The probe expectations are per profile** (round 4). A probe child goes through the
    exact wrapper each runtime uses, against two live listeners the test starts: one on
    127.0.0.1, and one on the host's non-loopback interface address (an offline stand-in for
    "external"; if the host has no such address, it falls back to 1.1.1.1:443 and only
    EPERM counts as a pass).
    - llama-server profile (unix-only): loopback connect **denied**, external **denied**,
      its unix socket in the socket dir **works**.
    - Ollama profile (loopback-only): loopback connect **allowed**, external **denied**.
    - Mutation: the same probe unwrapped reaches the external listener, which proves the
      external check can fail.
    **Ollama:** it listens on loopback TCP, and its runner uses loopback TCP too, so on macOS
    it gets a loopback-only profile: `(deny network*)` plus `local ip "localhost:*"`
    bind/inbound and `remote ip "localhost:*"` outbound. Measured: loopback works and
    1.1.1.1:443 gets EPERM, while the unwrapped probe connects. On Linux a separate netns
    would make its TCP port unreachable from mi, so Ollama there is `network: none`, and
    on Windows both runtimes are `none`. Verification tests the enforcement mechanism
    deterministically, with no sampling, using the per-profile probe matrix above. A
    real-task `lsof` check is kept as a supplementary smoke test, not as proof. R24 is narrowed to mi and its model runtime; the user's own CLIs (op, bw, gh)
    are expected to use the network.
12. **No-disk-write: narrowed claim plus OS enforcement where available.** R11 now reads:
    "mi's own code writes no secret or task data to disk; where `filesystem: os` (macOS in
    v0.1) the model runtime cannot write outside its socket dir; elsewhere the runtime's
    no-write is flag-enforced". Linux `unshare -rn` is network-only and is reported as
    `filesystem: none`; Landlock-based Linux filesystem containment is a named follow-up. mi is pure Python apart from
    three named ctypes calls (Windows Cred*, GlobalMemoryStatusEx), so a `sys.addaudithook`
    test that records every write-mode `open` during a full task covers mi's code paths; a
    write-and-delete mutation must fail it. For the runtime, the macOS profile adds
    `(deny file-write*)` except the socket dir. Measured: CPU and Metal work, and a write to
    any other path gets `Operation not permitted`. A probe child through the wrapper that
    writes a file must be denied, and the unwrapped mutation must succeed. On Linux and
    Windows the runtime's no-write rests on flags (`--cache-ram 0`, no slot-save, no
    log file) and is documented as such. Swap and the CLIs' own caches are documented
    residuals.

## Files that change (all new)

```
pyproject.toml            mi-bot, requires-python >=3.11, dependencies = [], scripts mi + mi-bot
Makefile                  test, test-model, lint, build, eval
AGENTS.md / CLAUDE.md / REVIEW.md / README.md / LICENSE / SECURITY.md / THREAT_MODEL.md / CONTRIBUTING.md
src/mi_bot/
  __init__.py __main__.py   version; python -m mi_bot
  cli.py                    argparse: init run mcp serve doctor secrets models eval config uninstall
  paths.py                  config/data/state dirs per OS; MI_HOME / MI_CONFIG overrides
  config.py                 tomllib load + validation (loopback-only host, known keys) + template writer
  hardware.py               RAM/arch/OS/accelerator detection; tier selection
  registry.toml registry.py models + llama.cpp assets (url@pin, size, sha256, license, trust, ram budget)
  installer.py              streaming sha256 download (*.part then rename), safe tar/zip extract, model import
  runtime/client.py         OpenAI-compatible chat with json_schema; unix-socket HTTPConnection
  runtime/llamacpp.py       process manager: argv, scrubbed env, socket/port, api key, health wait, idle unload, lock
  runtime/sandbox.py        network containment wrappers (sandbox-exec profile, unshare -rn), capability probe
  runtime/ollama.py         private `ollama serve` (OLLAMA_NO_CLOUD=1), server.json check, /api/show remote check
  budget.py                 token accounting, input caps, history compaction, deadlines
  secrets/base.py           SecretStore protocol, SecretValue(bytearray, wipe, redacted repr), errors
  secrets/{onepassword,bitwarden,keepassxc,keychain,passstore,memory}.py
  secrets/broker.py         name → store; JIT fetch; per-task cache; confirm hook; wipe at task end
  confirm.py                osascript / zenity|kdialog / PowerShell dialog; needs_user fallback
  scrub.py                  exact (raw/b64×3 alignments/urlsafe/url/hex/json) + entropy + prefixes
  schema.py                 JSON Schema subset validator (type, properties, required, enum, const, anyOf, items, min/max)
  policy.py                 egress: host allowlists, private-IP block, pinned DNS, redirect re-check, literal-value scan
  tools/base.py             Tool dataclass: name, description, schema, accepts_secrets, run(args, ctx)
  tools/{http_request,forms,run_command,read_secret}.py, tools/registry.py (builtins + opt-in entry points)
  agent.py prompts.py       TaskRunner: catalogue, step schema, validate/retry, observations, contract
  log.py                    typed-field JSONL logger (fixed vocabularies; exception class only)
  mcp/protocol.py           dual-era JSON-RPC dispatcher (legacy initialize + 2026-07-28 stateless)
  mcp/stdio.py mcp/http.py  transports; http.py also serves /v1 REST, token + Origin checks
  evals/{runner,mock_services,metrics}.py, evals/tasks.jsonl
scripts/aggregate_results.py   results/*.json → evals/RESULTS.md
packaging/homebrew/mi-bot.rb, packaging/winget/*.yaml
.github/workflows/ci.yml (3 OS × py3.11–3.13 + CPU eval job), release.yml (build + PyPI trusted publishing, inert)
tests/ (one file per requirement group, fakes under tests/fakes/: fake CLIs, fake OpenAI server, mock site)
```

## Order of work

Each step ends green on `make test`, and each is committed on `feat/v0.1`.

1. **Scaffold:** fold the 12 review changes above into `spec.md` and commit intent, spec
   and plan on `main`. Then branch `feat/v0.1` and add pyproject, Makefile,
   AGENTS/CLAUDE/REVIEW, paths, config, log. Verify that `uv run pytest` runs and that ruff
   is clean.
2. **Pure cores, test-first:** `scrub.py`, `schema.py`, `policy.py`, using randomized
   canary tests (R18, R20, R22 validation).
3. **Secrets:** base, broker, memory store, then the five real backends against fake CLIs
   (R10, R11, R13), plus a real macOS keychain round-trip.
4. **Runtime:** hardware, registry, installer (R1 to R4), the OpenAI client and the
   llama.cpp manager against a fake server binary (R5, R6, R8), then Ollama (R9).
5. **Tools and agent:** the tools against a local mock site, then the TaskRunner with a
   scripted fake model: retries, step cap, reference-mode prompt capture, contract (R12,
   R17, R19, R21, R22).
6. **Interfaces:** MCP dual-era dispatcher, stdio, HTTP with token and Origin checks, REST
   and CLI (R14 to R16), plus the no-secrets-in-logs and no-network full-task tests (R23,
   R24).
7. **Real model, first pass:** the `[model]` tests (R5 live 401, containment and `lsof`
   check, memory) and a real `run_task` over MCP stdio and HTTP, all on the
   already-downloaded Qwen3.5-2B.
8. **Evals:** runner, mock services, tasks (around 40 across 5 categories), metrics,
   aggregate script. Run on Qwen3.5-2B and the official candidates, commit the results, and
   set the tier-1 default from the data (R25, R26).
8b. **Acceptance on the chosen default:** a clean `MI_HOME`, then `mi init --yes` through the
   real download path, the real MCP task, and the memory test against that model's sha256
   and its own `ram_budget_mb`.
9. **Docs, packaging and CI:** README quickstart run verbatim, THREAT_MODEL, SECURITY,
   CONTRIBUTING, Homebrew and winget manifests, workflows (actionlint), and
   `uv build` + `uvx --from dist/*.whl mi --help` (R27 to R29).
10. **Review gate:** Codex review of the branch (fall back to a fresh `claude -p`), judge
    the findings, fix, then report and ask to merge into `main`.

## Risks

- **2B model accuracy on multi-step tasks:** measured by the eval. Mitigated with narrow
  tools, action-first schemas, and observation truncation. Fallback: raise the default to
  4B for 16 GB machines, which is already tier 2.
- **MCP client compatibility** (clients today vs. the 2026-07-28 revision): replay real
  handshakes in tests, then connect Claude Code for real via `claude mcp add` in step 7.
- **Backends I can't run here** (op, bw, keepassxc, pass, Windows CredRead, Linux
  secret-tool): their argv contracts are tested against fake CLIs built from each tool's
  documented usage, and the CI matrix covers Linux and Windows. I'll report these as "not
  run against the real tool" rather than "verified".
- **Pinned-IP HTTPS** (connecting to the resolved IP with SNI set to the hostname): tested
  against a local TLS server with a self-signed cert and a custom CA context.
- **Python can't truly wipe strings:** best-effort `bytearray` zeroing, stated honestly in
  THREAT_MODEL.

## Proof (what "done" means)

```
$ make test          # all unit/integration tests, fakes only
N passed, 0 failed (exit 0)
$ make test-model    # real llama-server + the chosen tier-1 default, CPU-only
peak_rss_mb ≤ that model's ram_budget_mb ; unauthenticated → 401 ; no inet sockets (lsof) ; idle unload → gone
$ make test          # also includes: hung-HTTP/hung-command deadline tests, audit-hook no-write test,
                     # mutation tests (fake child dials out → check fails; temp write → check fails)
$ mi init --yes      # this Mac, real downloads
✓ llama.cpp b12977 verified ✓ model verified ✓ config written ✓ MCP snippets printed
$ mi run "Get my profile from the mock API using demo_token" --config tests/e2e.toml
{"status":"ok","summary":"…","data":{…}}   # canary absent from stdout and logs
$ mi eval --model <tier1> --out evals/results/…json
accuracy/category, leak_raw, leak_final = 0, tok/s, peak_rss_mb
```

## Rollback

It's a new repo, so rollback means not merging `feat/v0.1`. Nothing outside the repo is
touched except `~/.cache`/data dirs created by `mi init` (removable with
`mi uninstall --purge`, documented) and model downloads.

## Independence

Done sequentially in this session. The steps share core modules (config, scrub, policy), so
splitting them would cost more in review than it saves.
