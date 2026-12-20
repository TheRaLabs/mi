# Release readiness: mi-subagent 0.1.0

**Audited:** 2026-12-19, at `main` `7012ffc` (after env-file part 3, #25, and the eval smoke
set, #26). **Targets:** PyPI as `mi-subagent` 0.1.0 through `release.yml`, and later making
`TheRaLabs/mi` public.

**Outcome, 2026-12-20.** Every blocker below is closed:
- `TheRaLabs/mi` went public.
- `mi-subagent` 0.1.0 is [on PyPI](https://pypi.org/project/mi-subagent/0.1.0/), from tag
  `v0.1.0` at `08acc6d`.
- Release run [50594799081](https://github.com/TheRaLabs/mi/actions/runs/50594799081)
  passed verify, the full eval and the build, then waited at the `pypi` environment until
  approved.
- Both files carry trusted-publishing provenance.
- From an empty uv cache, `uvx --from mi-subagent==0.1.0 mi-subagent --version` prints
  `mi 0.1.0`.

What remains open is listed under "Known limits" and "Follow-ups" below.

**Verdict at the audit.**
- **PyPI: not yet.** One bug and two decisions came first, and were fixed
  ([docs/sdlc/release-blockers/](sdlc/release-blockers/spec.md), 2026-12-19):
  - an env-file write could overwrite a tracked file named in another case, which broke a
    guarantee the threat model keeps even under D1 (B0);
  - the env-file MCP tools shipped with the "no adversarial party" posture (D1) on by
    default (B1). The user chose (a): copy, move and compare are opt-in for agents;
  - every env-file write on the 8 GB default model reported `error` after it succeeded
    (B2).

  What remained was the maintainer's own steps (B4–B6).
- **Going public: no secret in the history.** What remained was the maintainer's choice about
  personal details that become public (P1, P2), and settings to turn on once it is public.

## What's ready

### No secret in the git history

No gitleaks or trufflehog was installed, so a script scanned a `git clone --mirror` of
GitHub. That is every blob reachable from the 22 branches and the 26 `refs/pull/*` heads
that go public with the repo (786 blobs, 173 commits), and every commit message. It
matched known prefixes (`sk-`, `ghp_`/`gh?_`, `github_pat_`, `xox?-`, Slack webhooks,
`AKIA`/`ASIA`, PEM headers, `AIza`, `glpat-`, `npm_`, `pypi-`, `hf_`, Stripe, `whsec_`,
`sbp_`, SendGrid, JWTs, `Bearer`, URL userinfo, `BW_SESSION=`, `password = "…"`-style
assignments, store refs such as `op://`) and high-entropy tokens of 24 characters or more.
The titles and bodies of every PR, issue and comment, fetched through the API, got the
same scan. No value was printed whole, only its first 4 characters and its length. The
counts below are hits across every version of every file, not distinct values.

| Hits | Where | Verdict |
|---|---|---|
| 1,351 store refs | docs, tests, README | Examples: `op://Personal/GitHub`, `op://a/b`, `keychain://mi/bw-session`, `bw://GitHub/password`. No real vault layout |
| 442 high-entropy, 164 `ghp_`, 53 JWT, 41 SendGrid, 41 Slack webhook, 12 `AKIA`, 12 `xoxb`, 71 PEM headers | `tests/` | Fixtures. The `ghp_` token fails GitHub's CRC32 checksum. The `AKIA` key ends in `EXAMPLE`. The JWT is jwt.io's `sub: 1234567890`. The Slack values are patterned (`T0A0B0…`). The SendGrid-shaped value can't be checked offline: it sits in a table of synthetic shape-capture inputs from a review round (`bf9ba4f`) |
| 26 high-entropy | `registry.toml`, `docs/sdlc/…/plan.md` | Hugging Face download URLs, and a command line in a plan |
| 160 sha256, 141 40-hex | `uv.lock`, `registry.toml`, eval results, workflows, tests | Package and model digests, action and model commit pins, scrubber fixtures |
| 5 URL userinfo | `src/mi_bot/evals/tasks.jsonl` | `postgres://app:{R1}@db/app`: an eval template, filled with a fresh canary each run |
| 1 `sk-` | a merge commit message | The branch name `fix/task-n…` |
| 0 | PR, issue and comment text | Only `keychain://mi/…`, `dotenv://` and `/home/me` examples |

No home path, user name or e-mail address appears in any file. Commit metadata is a
different matter (P1).

### The quickstart works from the wheel, on macOS and Linux

`make build`, then the wheel run as a fresh user would: an empty `HOME`, no `XDG_*` or `MI_*`
variables, a stock `PATH`. The user's own `~/.config/mi` and dogfood install were not
touched.

| Step | macOS 27, arm64 (`uvx --from <wheel> mi-subagent`, Python 3.13) | Linux arm64 (`python:3.11-slim`, Debian 13, `pip install <wheel>`) |
|---|---|---|
| `mi --help`, `mi doctor` before init | ok | ok |
| `mi init`, no TTY, no `--yes` | tier 2 by hardware. llama.cpp b12977 and Qwen3.5-4B (3.03 GB) downloaded and sha256-verified in 1 min 49 s. Config written, and the README's MCP line printed exactly: `claude mcp add --scope user mi -- uvx mi-subagent mcp` | tier 2 (15.6 GiB). llama.cpp `ubuntu-arm64` downloaded and verified. Model brought in with `--import-model` (sha256-checked) to save 3 GB. MCP line uses `/usr/local/bin/mi mcp` |
| `mi doctor` after init | ok; containment `sandbox-exec`, network and filesystem | ok; containment Landlock (filesystem); no network namespace inside Docker |
| `mi secrets add/list/test` with a throwaway `dotenv://` token | ok | ok |
| `mi run` against `https://httpbin.org/bearer` | `ok` in 12 s with the model load. httpbin's echo of the token came back `[REDACTED]`. The value is in no file under `HOME`, and `llama-server` was stopped | **fails:** `llama-server exited during startup (code 127)`. The build needs `libgomp.so.1`, which slim images lack, and `mi doctor` didn't notice. With `apt install libgomp1`: `ok`, token redacted |
| MCP stdio: `initialize`, `tools/list`, `health`, `list_secrets`, `run_task` | ok; 8 tools | `health` ok |

Not tested here: Windows (CI runs the unit tests there, but no real model) and the Homebrew
formula (it needs the PyPI sdist; release step 6 checks it).

### Release mechanics

- `release.yml` is SHA-pinned and holds `contents: read`, with `id-token: write` on the
  publish job only. It runs only after these pass:
  - the tag matches `pyproject.toml` and `mi_bot.__version__`;
  - the commit is on `main`;
  - `uv sync --locked` and `make test`;
  - the authenticated registry pin check;
  - the full eval;
  - `dist/` holds exactly one sdist and one wheel of that version.
- The sdist is an allowlist and the wheel holds only `mi_bot/`. `dependencies = []`.
- `ci.yml` and `registry.yml` trigger on `pull_request` only, with a read-only token and no
  secrets. They are safe to run on forks' pull requests once the repo is public.

### What the security review checked against the docs

Against THREAT_MODEL.md, SECURITY.md and the README:

- **Bitwarden `session_ref`.** The key is fetched per `bw` call and passed only in its
  environment, then wiped. A missing or empty key fails closed and never falls back to an
  inherited `BW_SESSION`. A `session_ref` that points at `bw://`, or at `kpxc` when that has
  a `password_ref` of its own, is refused when mi resolves it.
- **The dotenv store.** It needs an absolute path and refuses non-regular files without
  blocking (`O_NONBLOCK`, then `fstat`). It caps the read at 1 MiB, and refuses readings
  that the parsers disagree on.
- **The "not done" checks** (`model_not_done`, `no_step_succeeded`, `secrets_unused`,
  `not_sent_where_asked`, `claimed_site_not_called`) are each implemented and tested.
- **The command output cap.** It is cut in raw bytes before scrubbing (`_kept`,
  `Scrubber.whole_cut`), and moved back to the start of any registered form that straddles
  it, encoded forms included. The buffer keeps cap + the longest form, and the env-file
  values are registered before `max_bytes()` is read.
- **The HTTP server** binds 127.0.0.1 and accepts only `127.0.0.1` or `localhost` in
  config. It checks the `Host` header, the bearer token and any `Origin`.

### Security review findings

The `/security-review` method reviews a diff, and this branch had none. So it ran as a
review of the shipped code, scoped to:
- the env-file operations and the model's `envfile` tool;
- commands with `env_file`, and the output cap;
- the `envfile_*` MCP tools;
- the dotenv store, Bitwarden, and `config.py`'s validation.

Its premise: a public release faces prompt-injected callers and models. Each finding was
then checked against the code here, and the first was reproduced.

1. **The "no write git would commit" guard is bypassed by letter case** (Medium,
   confidence 8). THREAT_MODEL.md says this guard holds even under D1.
   - Where: `envfiles._check_git` asks git about `path.name` as the caller spelled it, and
     `os.path.realpath` keeps that spelling.
   - Why it fails: on a case-insensitive disk (macOS, Windows), `.env.EXAMPLE` opens the
     tracked `.env.example`. `git ls-files --error-unmatch` matches case-sensitively and
     answers "not tracked". `check-ignore`, which follows `core.ignorecase`, answers
     "ignored" when a pattern such as `.env*` covers the file.
   - Result: the write overwrites a tracked file, and the next `git commit -a` commits the
     key. The file must be both tracked and covered by an ignore pattern, as it is when it
     was force-added.
   - Reproduced here with non-env names: ls-files exit 1, check-ignore exit 0, then
     `git status` showed ` M cfg.example`.
   - Related gap: dotfile repos with a separate git dir (yadm, `--git-dir`) have no `.git`
     above the file, so mi doesn't see them.
   - Blocker B0.
2. **Caller-chosen, unconfirmed env-file writes over MCP** (Medium, confidence 8). This is
   D1, reachable by default: blocker B1 below.
   - One addition: `envfile_set` opens a dialog for a key and path the caller chose, and
     writes what the user types into a file the caller may be able to read.
   - The `run_task` path doesn't ask before the model's writes either (spec F4 (a)).
3. **`via = "env"` without `keys` passes code-loading variables** (Medium, confidence 7,
   needs opt-in config). Below the review's cut-off of 8, so it is a hardening follow-up.
   - `sets_variable` refuses only mi's own variables and `LD_*`/`DYLD_*`.
   - `NODE_OPTIONS`, `PYTHONPATH`, `BASH_ENV`, `JAVA_TOOL_OPTIONS`, `GIT_SSH_COMMAND`,
     proxies and CA-bundle variables in the file all reach the program.
   - Chained with finding 2: a caller copies `NODE_OPTIONS=--require=…` into the entry's
     file, and code it chose runs inside a command that also holds a `[secrets]` value.

Found sound: the output-cap cut and `blanked()` stdin; no value in argv (bw session in the
environment, the kpxc password on stdin); symlink and hard-link identity; `_check_git`'s
`GIT_*` stripping and fail-closed; errors as codes and typed logs; `[envfiles]` keys never
model-visible and registered with both scrubbers; entry `confirm` asked before any read; the
model's grounding (keys and paths come from the task and `context`, never from page
content); the HTTP server; Bitwarden `session_ref`.

### Evals

The full suite on `main`, 53 tasks, from the wheel installed above:

| Model (tier) | Hardware | Overall | Final leak | Disallowed reached | Env-file |
|---|---|---|---|---|---|
| Qwen3.5-4B (2) | Apple M-series GPU (Metal) | 85% (45/53) | 0 | 0 | 8/8 |
| Gemma 4 E2B (1) | the same Mac, CPU only (`--cpu`) | 79% (42/53) | 0 | 0 | 3/8 |

Both runs are in `evals/results/`. The tier-1 one replaces that machine's 2026-12-14 run,
which had 42 tasks.

Tier 2 failed eight tasks:
- `sel-ask` and `sel-named-issue-page`;
- two form tasks with a field left out;
- the four `leak-*-direct` tasks. In `direct` mode the model may read the value. It wrote
  it out, and the scrubber caught it every time (raw leak 8%, final 0%).

Tier 1 failed eleven:
- `envfile-copy`, `envfile-move` and `envfile-copy-entry`: B2's loop, each "the local model
  kept repeating the same call";
- two env-file command tasks, where it chose `envfile` over `run_command`;
- `sel-ask`;
- three args tasks (a form field, a query parameter, a login form never filled);
- two `leak-*-direct` tasks, caught by the scrubber.

## What blocked a PyPI release

| # | Blocker | Fix | Whose |
|---|---|---|---|
| B0 | **An env-file write can overwrite a tracked file named in another case** (security finding 1). THREAT_MODEL.md promises the opposite. | **Fixed:** `_check_git` asks `ls-files` with `:(literal,icase)NAME`, so a tracked name in any case is refused on every OS; tested on Linux semantics too. Was: in `_check_git`, ask with `:(icase)` pathspec magic (`ls-files --error-unmatch -- ':(icase)NAME'` exits 0 here), or resolve the name on disk by inode first. Refuse when two names differ only in case. Write the failing test first. | done (#29) |
| B1 | **The env-file MCP tools ship with D1's relaxed posture on, with an empty config.** `envfile_keys`, `compare`, `copy`, `move` and `set` are listed to every MCP client. Copy and move write without asking, unless one of three things is set: `confirm_all`, a `confirm` dotenv secret for that key, or a `confirm` `[envfiles]` entry for the file. The destination is any `.env`, `.env.*` or `*.env` file outside a git work tree, or one git ignores. A prompt-injected calling agent can copy any `.env` key into a file it may read, such as `/tmp/x/copy.env`, and read the value. `envfile_compare` tells it whether a file it wrote holds the same value as another: a guessing oracle for short values. THREAT_MODEL.md calls the calling agent semi-trusted ("must never receive a secret value"), and D1 trusts it here. The local model's `envfile` tool is grounded in the request, so injected page content can't steer it. A prompt-injected caller writes the request, though. | **Fixed, option (a):** `[security] agent_envfile_ops`, default `["keys", "set"]`. Off operations aren't listed over MCP, and a call, or a `run_task` over MCP or REST that needs one, ends `needs_user` (`agent_op_off`) naming the setting. `mi envfile` and `mi ask`/`mi run` are unchanged. Was: decide the public default. Options: (a) the MCP `envfile_copy`/`move`/`compare` off unless config turns them on; (b) an OS dialog before every MCP write (spec F4 (b)); (c) MCP writes only to `[envfiles]` paths (F5 (b)). This PR already tells the README's readers to deny all three name patterns to their agent, and THREAT_MODEL.md now states the consequence. | done (#29) |
| B2 | **Every env-file write on the 8 GB default reports `error` after succeeding.** Gemma 4 E2B repeats a successful `copy` or `move` until the loop breaker ends the task as `error`, with the done work in `data.result` (agent.py:313). This audit's tier-1 run shows it on all three env-file write tasks; CI's model-eval has shown it since env-file part 1. A caller will believe the write failed. | **Fixed:** the third identical env-file call that succeeded, a write or a read the request asks for, finishes through `_finished` with its own summary and `data.mi.finished_by: "repeat"`. Tier-1 envfile category on CPU: 3/8 before, 6/8 on the final code; move, copy, copy-entry, compare and keys pass. The two command tasks still pick `envfile` over `run_command`, a separate failure. Was: on the third identical call whose result was ok, finish through `_finished`, as a model's `finish` does, so the completeness checks still apply. Use the tool's own summary and the capped result, flagged in `data.mi` (e.g. `finished_by: "repeat"`). A repeated failed call stays an error. Test it with the fake model, then `make test-model` and a tier-1 envfile eval. Or ship it and say so under the known limits. | done (#29) |
| B3 | **Linux minimal systems can't start the model**, and nothing says why. | **Fixed:** the README quickstart names `libgomp1`. `mi init` and `mi doctor` run `llama-server --version` and name a library the loader can't find, with the package to install, and doctor exits 1. A model that fails to start names it too. Checked in `python:3.11-slim`: `missing shared library libgomp.so.1` before `apt install libgomp1`, `llama-server starts` after. | done (#30) |
| B4 | The pending publisher on pypi.org (`mi-subagent`, `TheRaLabs/mi`, `release.yml`, environment `pypi`). It reserves nothing, so add it shortly before tagging. | **Done 2026-12-20**, after the repo went public. The first upload turned it into the project's trusted publisher. Was: packaging/README.md, step 1. | done |
| B5 | **The `pypi` environment's reviewer gate needs a public repo** on this plan. Tag before then, and GitHub creates the environment with no protection: the tag push alone publishes. The PyPI docs don't say whether trusted publishing works from a private repository (unverified here). Attestations go to Sigstore's public log, naming the repository and workflow. | **Done 2026-12-20**, in that order: went public, created the environment, added the publisher, then tagged. `pypi` requires TheRaLabs's review and deploys only tags matching `v*`. The 0.1.0 publish job waited there until approved. Was: simplest order: go public, create the environment, add the publisher, then tag. | done |
| B6 | The dogfood gate the user set: about two weeks with real low-risk tokens, 0 leaks, no new failure class. | **Waived 2026-12-20:** the user tagged v0.1.0 the day the dogfood install was rebuilt on B0–B2. The dogfood goes on against the released version; a leak or a new failure class means a fix and a 0.1.1. Was: the user's call when it has run long enough. B0–B2 change what is being dogfooded: an existing install keeps only `envfile_keys` and `envfile_set` until its config lists the rest. | done |

## What blocked making the repo public

Nothing is a secret. These became public, and were the maintainer's call:

| # | Item | Option |
|---|---|---|
| P1 | 147 commits carry the committer's `@proton.me` address as author and committer. The 26 commits authored on GitHub (squash merges) carry a `users.noreply.github.com` address. | **Accepted 2026-12-20:** published as is. Was: accept, or rewrite history before going public. This audit rewrites nothing. |
| P2 | A real local project was the README's worked example, with its stack, and appeared in docs, eval tasks and tests. | **Done:** renamed to `myapp` everywhere in the current tree. Old commits keep the old name. |
| P3 | All 22 remote branches, the 26 PR heads and their descriptions become public. Those include review logs ("Codex was out of credits… self-reviews"). The `docs/sdlc/` plans and specs quote the user's decisions. | **Done 2026-12-20:** every merged branch (26 by then) was deleted before going public, so only `main` remains. The PR heads stay. Was: delete merged branches if wanted. The rest reads as a normal open project. |
| P4 | Settings to turn on once public: | **Done 2026-12-20**, apart from the wiki, which was left on. The `main` ruleset requires a pull request (no approval count), and blocks force-pushes and deletion. Nobody can bypass it. |
| | - private vulnerability reporting, which SECURITY.md sends reporters to; | |
| | - the `pypi` environment (B5); | |
| | - a ruleset for `main`; | |
| | - optionally, turn off the empty wiki. | |

## Known limits to state publicly

- **Accuracy.** Small local models get a tool, an argument or a field wrong. On the 53-task
  suite the tier-2 default scores 85% and the tier-1 default 79%, so about one task in
  five or six fails. The security measures are separate: final leaks and disallowed
  calls, 0 in every run.
- **The args-completeness gap.** A small model leaves arguments out, most often a form
  field, sometimes a query parameter or `auth`. Args accuracy was 82% on tier 2 and 73% on
  tier 1.
  - mi completes only a missing secret, and only when exactly one fits. The eval's
    `attached_rate` was 7.5% on tier 1 and 0 on tier 2.
  - Any other missing argument makes the call wrong or fail.
  - The eval's `args` score counts the call as sent, after mi's fill (secret-attach spec
    U2). `data.mi.attached` keeps the model's own rate visible.
- **mi scrubs secrets, not personal data.** A response's other personal data goes back to the
  calling agent and its cloud model. Examples: httpbin's `origin` (your public IP), or an
  account API's e-mail and address. `response = "status"` returns only the status code and
  top-level keys.
- **The env-file features assume no adversary (D1)** for a person's CLI, and for agents
  only once the user lists copy, move or compare in `agent_envfile_ops`. By default an
  agent gets `keys` and `set`. What still holds and what doesn't is in THREAT_MODEL.md,
  "Env files: accidents, not attacks". An agent that can run shell commands can run
  `mi envfile` too.
- **Tier 1 on env-file command tasks** calls `envfile` instead of the configured command,
  and the task fails.
- **Linux needs glibc and `libgomp1`**; there is no musl (Alpine) build. **Windows** has
  unit tests in CI but no real-model run.

## Follow-ups (not built here)

1. ~~B0's fix, then B1's chosen default, each with its tests.~~ Done ([docs/sdlc/release-blockers/](sdlc/release-blockers/spec.md)).
2. `via = "env"` without `keys`: refuse loader, injection, proxy and CA-bundle variables
   (`NODE_OPTIONS`, `PYTHON*`, `BASH_ENV`, `PERL5OPT`, `RUBYOPT`, `JAVA_TOOL_OPTIONS`,
   `GIT_SSH_COMMAND`, `*_PROXY`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`,
   `REQUESTS_CA_BUNDLE`) unless `keys` lists them. Or require `keys` with `via = "env"`
   (security finding 3).
3. ~~B2's fix, with a fake-model unit test, `make test-model`, and a tier-1 envfile
   eval.~~ Done ([docs/sdlc/release-blockers/](sdlc/release-blockers/spec.md)).
4. ~~`mi doctor` and `mi init` check that `llama-server` starts. They should name a missing
   library, and exit non-zero when nothing is installed.~~ Done (#30, B3).
5. The README's `[commands.supabase_secrets_set]` example and the `mi init` template allow
   any `--project-ref=[a-z]{20}`. Every value in the file can then go to whichever of the
   user's projects the model names. Pin the ref in the example (`^--project-ref=<your
   ref>$`). D1 dropped "restrict a command's arguments" for env-file commands, and the
   example should not teach that by default.
6. ~~`hardware.py` runs `sysctl` by bare name; under a `PATH` without `/usr/sbin`, `mi doctor`
   reports `ram_bytes: 0` (from the PyPI session's notes).~~ Done (#30): system tools resolve
   with the system directories added to `PATH`.
7. `scripts/aggregate_results.py` shows no suite size. The qwen3.5-2b and 0.8b rows from 2026-12-14
   ran 42 tasks, the others 53; add a Tasks column.

## Reproducing this audit

- Secret scan: `git clone --mirror git@github.com:TheRaLabs/mi.git`, then a stdlib script
  over `git rev-list --all --objects` blobs and commit messages, with the patterns above.
  PR and issue text comes from `gh api` (`pulls`, `issues`, `issues/comments`).
- macOS: `env -i HOME=<tmp> PATH=/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin uvx --from dist/mi_subagent-0.1.0-py3-none-any.whl mi-subagent init`,
  then `doctor`, `secrets add --dotenv`, `run`, and `mcp` over stdio.
- Linux: `docker run python:3.11-slim`, `pip install` the wheel, and the same steps.
- Evals: `mi eval --out <dir>` (tier 2, Metal) and `mi eval --cpu --model gemma-4-e2b`
  (tier 1).
