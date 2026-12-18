# Plan: the secret reaches the call it belongs to

**Spec:** [spec.md](./spec.md) · **Date:** 2026-12-17

## Files

| File | Change |
|---|---|
| `src/mi_bot/tools/attach.py` (new) | `auth_for(ctx, args)`, `form_fills(ctx, form, fields, page_url)` and `field_hints(...)`: the R1 and R2 rules. They read the policy, the config and `ctx.state` (`named`, `task_urls`, `sent_with_auth`) |
| `src/mi_bot/policy.py` | `permits(name, slot, url) -> bool`, the non-raising form of `check_slot` |
| `src/mi_bot/tools/base.py` | `ToolContext.attached`, the record a tool appends to |
| `src/mi_bot/tools/http_request.py`, `tools/forms.py` | R0: `auth` right after `url`. Call `attach` before `web.prepare`, and send the completed args. In `fill_form`, the `unknown_field` error says where a misplaced secret goes |
| `src/mi_bot/agent.py` | `ctx.state["named"]`; `data.mi.attached` from `ctx.attached`; `Trace.attached` per step |
| `src/mi_bot/tools/web.py` | R6: `broken_placeholder`, checked in `prepare` over the URL, body, headers and GET form values |
| `src/mi_bot/prompts.py` | The R4 rule |
| `src/mi_bot/evals/runner.py` | `check_args` on the sent call, and `attached` per task (R5) |
| `tests/fakes/mock_site.py` | A form page whose field is labelled "Street address" |
| `tests/test_agent.py`, `test_policy.py`, `test_eval_runner.py` | The tests below |
| `README.md`, `THREAT_MODEL.md` | `data.mi.attached`, the fill, and the threat-model note |

## Order

Each step starts by writing its failing tests and watching them fail. `make test` passes
at the end of every step.

1. **Baseline.** Done: run on main with Qwen3.5-4B. The findings are in the spec.
2. **R0, the schema order**, with `test_schema.py`. Then **`permits`**, with
   `test_policy.py`.
3. **R1** through `TaskRunner.run` with the scripted model. The real entry point checks:
   - the site saw `Bearer <token>`;
   - `data.mi.attached`;
   - no leak.
4. **R2** the same way, with the new mock page.
5. **R3 and R5**: the contract field, `Trace.attached` and the runner's scoring.
6. **R4**, the prompt. Then `make test-model` and the two eval categories again, compared
   with step 1. If the prompt change makes no difference on its own, keep only what
   helps.
7. **Docs.**
8. **Prove the guards.** Delete each one in turn and watch a test fail:
   - the one-candidate rule;
   - `permits`;
   - the `confirm` skip;
   - the one-to-one form match;
   - the GET-form skip;
   - the same-origin page check;
   - the header the model set itself.

## Risks

- **A wrong fill.** A field whose label holds the secret's name but means something else
  ("Billing address" with an `address` secret). It goes only to the form action the
  secret is allowed for, so the cost is wrong data, not a leak. The one-to-one rule
  narrows it.
- **The prompt budget.** The new rule adds about 40 tokens. The budget tests catch an
  overrun at tier 1.
- **Eval comparability.** U2's choice changes what `args` means. `attached` keeps the
  model's own rate readable.

## Proof

- `make test` passes, and I have seen it pass.
- `make test-model` passes.
- The two eval categories, before and after, with the numbers in the PR.
- Every guard deletion in step 8 fails a test.

## Rollback

Revert the commit. Nothing persists: no config key, no stored state.
