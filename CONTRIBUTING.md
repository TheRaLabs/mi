# Contributing to mi

Thanks for helping. mi is small on purpose, so a few rules keep it that way.

## Ground rules

- **No runtime dependencies.** `dependencies = []` in `pyproject.toml` is a feature: whoever
  audits mi reads mi and Python's own library, and nobody else's code. Dev tools go in
  `[dependency-groups] dev`.
- **Safety lives in code, not prompts.** Assume the model is hostile. A new tool or
  feature must keep every guarantee in [THREAT_MODEL.md](./THREAT_MODEL.md), checked by
  deterministic code and a test.
- **A test that cannot fail is worse than none.** When you add a guard, show its test
  fails with the guard removed (say so in the PR).
- **Never log values.** Use `mi_bot.log.EventLog`, which accepts only typed fields.

## Development

```bash
uv sync                 # Python 3.11+, creates .venv with pytest and ruff
make test               # lint + every test that doesn't need a real model, on up to 6 processes (a minute or two)
make test-model         # real llama.cpp + model: needs `mi init`, or
                        #   MI_LLAMA_SERVER=/path/llama-server MI_TEST_MODEL=/path/model.gguf
                        #   (fails, not skips, when it finds neither)
make fmt                # ruff format + autofix
```

Healthy `make test` output ends with `N passed, M skipped`. The skips are
tests for another OS's containment (Landlock off Linux) and the real macOS-Keychain round
trip (run it with `MI_TEST_KEYCHAIN=1`), and what `query_db` does on a real Postgres (run it with
`MI_TEST_POSTGRES`, as `tests/test_postgres_real.py` says, after any change to `postgres.py`, `querying.py`
or `dbroles.py`), and what `read_mail` does on a real mail server (`MI_TEST_IMAP`, as `tests/test_mail_real.py` says, after a
change to `mail.py` or `mailing.py`). To debug one test, run it alone: `uv run pytest tests/test_x.py -k name`.

## Submitting eval results (the model registry runs on these)

Registry defaults are chosen from eval data, so results from more hardware help everyone.

```bash
mi init --model <id> --yes          # or: mi models install <id>
mi eval --cpu --out evals/results/  # tier-1 conditions; drop --cpu to use your GPU
python scripts/aggregate_results.py evals/results --out evals/RESULTS.md
```

Open a PR with the new `evals/results/*.json` and the regenerated `evals/RESULTS.md`.

Submit a full run, not `mi eval --smoke`: that is the 13-task subset CI runs on every pull
request, and `aggregate_results.py` leaves it out of the table. It leaves out a shard
(`mi eval --shard I/N`) too; CI rejoins its shards with `scripts/merge_eval_shards.py`.
The result file records the model's sha256 (`registry_match` must be true for a
registry model), your hardware, the llama.cpp build and the containment level. Don't
edit result files by hand.

## Adding a model to the registry

1. Check the license. Defaults must be **Apache-2.0 or MIT**. A model with any other
   license can be listed with `license_conditions = true`, but never as a default
   (`tests/test_registry.py` enforces this).
2. Use an **official** GGUF if one exists (the model creator's org, or `ggml-org`, the
   llama.cpp maintainers). Otherwise a well-known quantizer, marked
   `source_trust = "community"`.
3. Confirm the pinned llama.cpp build supports the architecture: load the GGUF with
   `llama-server` from the pinned build and run `mi eval` on it.
4. Pin it: the repository **commit** (never `main`) and the file's sha256 from the
   Hugging Face API, then `uv run python scripts/pin_registry.py --check`.
5. Add eval results, and propose a tier change only with numbers.

## Adding a tool

Tools implement `mi_bot.tools.base.Tool`: a `name`, a `description`, a JSON `schema`
built per task, `accepts_secrets`, and `run(args, ctx)`. Third-party tools ship as
packages with an entry point in the `mi_bot.tools` group. Users enable them by name in
`[tools] enabled_plugins`; installing a package is not enough. A tool that accepts secrets
must get them only through `ctx.broker` after `ctx.policy` checks, and must return
observations through `ctx.scrub_hidden`.

## Pull requests

Small and focused. Describe what the change guarantees and how you tested it. Changes to
`policy.py`, `scrub.py`, `secrets/`, `tools/`, `runtime/` or `mcp/` get a security review;
see [REVIEW.md](./REVIEW.md).
