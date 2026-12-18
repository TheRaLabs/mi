# Spec: the secret reaches the call it belongs to

**Intent:** [intent.md](./intent.md) · **Date:** 2026-12-17 · **Status:** built with the
recommended answer to U1–U3. Merging waits for the user, since this changes when a
secret is sent.

## What the baseline showed

Run on main with the installed Qwen3.5-4B (tier 2) on 2026-12-17:

| Category | Overall |
|---|---|
| args | 7/11 |
| tool selection | 8/11 |

Printing the model's actual calls showed three problems:

- **Bodies were missing, because of the schema.** In `http_request`'s schema, `auth` came
  after `headers`, `json` and `body`. llama.cpp's grammar allows optional properties only
  in the declared order, so a model that wrote `auth` first could no longer write `json`.
  It created an issue with no body, then tried PATCH and PUT, then reported success. That
  explains three failures: `args-post-json`, `sel-issue` and `sel-named-issue-page`.
  Moving `auth` right after `url` fixed `args-post-json` and `sel-issue`; with it,
  `sel-named-issue-page` sent the right body and was then stopped by the
  `claimed_site_not_called` check, which is out of scope here.
- **Field names were guessed.** The model wrote `"address": "{{secret:address}}"`,
  naming the field after the secret. The form's field is `street`, labelled "Street
  address". It recovered on the next step from the `unknown_field` error.
- **A search went as POST with a JSON body** instead of `GET ?q=`.

The 2026-12-14 tier-1 run (Gemma 4 E2B) also left `auth` out altogether. That model
isn't installed here.

## Design

Three parts. The user chose option (c), prompt plus a fill in code, and the baseline
added a schema fix:

0. **The schema lets the model write everything.** `http_request` declares `auth` right
   after `url`.
1. **The prompt asks for it more plainly.** Phrase the auth rule as an instruction rather than a
   restriction. Add one rule for form fields and one for searches. Measure before and
   after on the real model.
2. **mi fills what is left out, when only one answer fits.** This is in code, inside the
   tool, after the model's call and before any check runs. It adds only what the egress
   policy would already accept from the model at that URL, so it never widens where a
   secret may go.

The schema and the fill are the guarantee, and the prompt is the hint. A call the model
got right is never changed.

## Requirements

**R0. Schema order.** In `http_request`'s schema, `auth` comes right after `url`, before
`headers`, `json` and `body`. The reason is in a comment beside it.
*Verified by:* `test_schema.py` checks the order. `args-post-json` and `sel-issue` pass
on the real model.

**R1. `http_request` auth.** When the call has no `auth`, and no `Authorization` header in
any case, mi sets `auth` to the one candidate, if there is exactly one. A candidate is a
secret that is:

- configured in `[secrets]` (never an `issued_*` handle);
- authorized for this task;
- has `auth` in `inject`;
- not `confirm = true` (U1);
- accepted by the policy for this URL (`check_slot` passes).

If several fit, the one the task names wins (`_named_in_task`, the rule `secrets_unused`
uses). If none or several are named, nothing is filled.
*Verified by:* `test_agent.py`:
- filled, and the site sees the token;
- not filled for a URL outside `allow_urls`;
- not filled for two unnamed candidates, filled for the named one;
- not filled for a `confirm` secret;
- the model's own `auth` is kept.

**R2. `fill_form` fields.** Only for a POST form. A field is eligible when:

- it is text-like (`text`, `password`, `email`, `tel`, `search`, `url`, `textarea`);
- the model gave it no value, or a blank one;
- the page gave it no value.

A secret is a candidate when:

- it is configured and authorized;
- it has `form` in `inject`;
- it is not `confirm` (U1);
- it is accepted by the policy for the form's **action**;
- the model hasn't already placed it in a field.

A secret matches a field when every word of its name (split on `_`) is among the words
of the field's name and label. mi fills a field with `{{secret:NAME}}` only when the
match is one-to-one: the secret matches one eligible field, and that field matches one
secret. Every existing check then runs as if the model had written it.

There is one more case. The model may give a field name the form doesn't have, whose
whole value is `{{secret:NAME}}` (the baseline's `"address": "{{secret:address}}"`). mi
moves that value to the field the secret matches one-to-one. The model chose the secret;
mi only corrects the field's name. Any other unknown field is still an `unknown_field`
error.

*Verified by:* `test_agent.py`:
- filled, and the site receives the value;
- a field named after the secret is moved to the matching field;
- not filled when two secrets match one field;
- not filled on a GET form;
- not filled when the field's words don't contain the secret's name;
- a field the model filled is kept.

**R3. Callers can see it.** The contract carries `data.mi.attached`, a list of `{"secret",
"tool", "to"}` where `to` is `"auth"` or `"field:<name>"`. Names only, never values. It is
present only when mi attached something.
*Verified by:* the R1 and R2 tests, and the leak assertion every agent test runs.

**R4. The prompt.**
- The auth rule says to add `"auth": NAME` whenever the URL starts with that secret's
  allowed URL.
- A new rule says to give a secret's field `{{secret:NAME}}` in `fill_form`.
- A new rule says to read or search with GET, with search terms in the URL's query.
- The prompt stays within the tier-1 budget.

*Verified by:* `test_privacy.py` and the budget tests pass unchanged, and the real-model
eval is run before and after.

**R5. The eval scores what was sent** (U2). `check_args` compares the call as mi sent
it: the model's args plus what mi attached. Each task result records `attached`, so the
model's own rate can still be read.
*Verified by:* `test_eval_runner.py`.

## Security

- **Where a secret may go is unchanged.** A candidate must pass the same `check_slot` the
  model's own choice would face, at the same URL or form action. The literal check, the
  scrubber, response modes and the broker's confirm all run as before.
- **The model sees nothing new.** It names no value, and the fill happens after its step.
- **A hostile model gains nothing.** It could already add `auth` or `{{secret:NAME}}`
  there. The fill only removes the need to remember to.
- **What does change:** a call the model made without a credential can now carry one, to
  a destination the user already allowed for it. THREAT_MODEL's "an allowlisted
  destination is trusted" now covers that case too, with the advice to keep `allow_urls`
  to API prefixes rather than sites that host other people's content. A secret with
  `response = "status"` also limits the reply of a call mi authenticated.
- **`confirm` secrets are never filled** (U1), so a secret with destructive power still
  needs the model to ask for it.

## Decisions for the user

Each was built with the recommended answer. Changing one is a small follow-up.

- **U1. Fill `confirm = true` secrets?**
  - (a) No (recommended): a destructive secret stays one the model must ask for.
  - (b) Yes: the confirm dialog still guards each use.
- **U2. What the eval's `args` scores.**
  - (a) The call as sent, recording `attached` per task (recommended): it measures what
    users get.
  - (b) The model's own args only: keeps the numbers comparable with the 2026-12-14 rows.
- **U3. A per-secret switch to turn the fill off.**
  - (a) None (recommended): the fill sends nothing the model couldn't send.
  - (b) `attach = false` under `[secrets.NAME]`.
