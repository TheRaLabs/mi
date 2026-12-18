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
1. **The prompt asks for it more plainly.** Phrase the auth rule as an instruction rather
   than a restriction, and add one rule for searches. Measure on the real model.
2. **mi fills what is left out, when only one answer fits.** This is in code, inside the
   tool, after the model's call and before any check runs. It adds only what the egress
   policy would already accept from the model at that URL, so it never widens where a
   secret may go.

The schema and the fill are the guarantee, and the prompt is the hint. mi never changes a
call that already carries a secret placeholder, nor one the model retries without the
`auth` it sent there.

There is a caveat. The model isn't told a fill happened: the observation is unchanged,
and the prompt doesn't mention the retry. So a model that wants the public view of an
allowed URL gets the authenticated one, and can opt out only by sending the credential
there first.

## Requirements

**R0. Schema order.** In `http_request`'s schema, `auth` comes right after `url`, before
`headers`, `json` and `body`. The reason is in a comment beside it.
*Verified by:* `test_schema.py` checks the order. `args-post-json` and `sel-issue` pass
on the real model.

**R1. `http_request` auth.** A **competitor** is any secret this task may put in `auth`
at this URL (`permits` passes). That includes issued handles and `confirm` secrets.

mi sets `auth` only when all of these hold:

- the call has no `auth`, no header any competitor's auth would set (`Authorization`, or
  a custom `header:<Name>`), and no `{{secret:NAME}}` placeholder anywhere. No secret
  value is consulted, not even a visible one: the scrubber's matcher lets a hidden value
  mask an overlapping visible one, so the fill's outcome (a 200 rather than a 401) could
  answer a guess at a hidden value. A visible value typed outside its own URLs is
  refused by the literal check before the fill matters;
- the model hasn't itself sent this method and URL with `auth` in this task. Retrying
  without it is how the model makes an unauthenticated call on purpose. A call mi filled
  doesn't count, so a second write to the same URL is filled too;
- there is one answer. If the task names competitors (`_named_in_task`, the rule
  `secrets_unused` uses), that is the one named competitor. Otherwise it is the only
  competitor. A task that names a secret that doesn't fit gets no fill;
- the answer is a configured secret, not `confirm` (U1), and not `response = "status"`
  (which would hide the reply of a read the model may have meant as public);
- for a write (POST, PUT, PATCH, DELETE), the task names that secret, or the call's URL
  is a URL in the task or its context, or sits under one at a path-segment boundary,
  compared as the policy compares origins (case and default port) and paths. A
  sentence's closing punctuation isn't part of the URL. A bare origin (an API base URL
  in a context) points at nothing, and a URL `urlsplit` can't read is skipped. A forgotten `auth` on a write nobody asked for
  stays a harmless 401.

*Verified by:* `test_agent.py`. Each guard has a test, and a test fails when the guard is
deleted:
- filled, and the site sees the token;
- not filled outside `allow_urls`, and the call is still sent and succeeds;
- two unnamed competitors, or a `confirm` competitor beside the configured token;
- the named one filled;
- a named secret that doesn't fit;
- an issued handle competing after a login;
- a secret the task may not use;
- a call already carrying a secret;
- a retry without `auth`;
- a write the task did and didn't point at;
- a status-only secret;
- the model's own `auth`, and its own custom header.

**R2. `fill_form` fields.** Only for a POST form. A field is eligible when:

- it is text-like (`text`, `password`, `email`, `tel`, `search`, `url`, `textarea`);
- the model gave it no value, or a blank one;
- the page gave it no value.

A secret is a candidate when:

- it is configured, authorized and has `form` in `inject`;
- it is not `confirm` (U1);
- it is accepted by the policy for the form's **action**;
- it is named by the task, when the task names any form secret;
- the model hasn't already placed it in a field (by placeholder; no value is consulted);
- the task asked for this write, since a form submit always is one: it names the
  secret, or points at the form's page or action, as R1's write rule reads URLs;
- the form's page is one the secret is allowed for, or the action sits under the page's
  own path (`/checkout` posting to `/checkout/submit`), compared as the policy compares
  paths, so a `../` never counts as under it.

The last rule is the review's S1. Without it, any page could post to an allowed action
and label one empty field to attract a secret, with no model choice involved. That
includes a page of other people's content on the same site.

A secret matches a field when every word of its name (split on `_`) is among the words
of the field's name and label. Words are lowercase, and camelCase and punctuation are
split. The label is the whole text of its `<label>`, so `Street address <span>*</span>`
is no longer read as `*` (a parser bug `inspect_form` had too). Every competitor, `confirm`
ones included, counts as a rival for a field. mi fills a field with `{{secret:NAME}}`
only when the match is one-to-one: the secret matches one eligible field, and that field
matches no other competitor. Every existing check then runs as if the model had written
it.

There is one more case. The model may give a field name the form doesn't have, whose
whole value is `{{secret:NAME}}` (the baseline's `"address": "{{secret:address}}"`).
mi does **not** move it. The `unknown_field` error, which already lists the form's
fields, adds where that secret goes: `{{secret:address}} goes in 'street'`.

An earlier build did move it. Measured on `args-form-city`, the first call then succeeded
and the order went out without the city: the model never saw the error that lists the
fields, so it never learned the form had one. A silent fix there hides the model's other
mistakes, so the hint replaced it.

*Verified by:* `test_agent.py`, with a test per guard:
- filled, including over a blank value;
- the hint, and no hint where the policy refuses;
- two secrets for one field, and one secret for two fields;
- a GET form, still submitted;
- the field's words lacking the name;
- the model's value, and the page's value, kept;
- hidden and choice fields;
- a secret already placed;
- an action the secret may not reach;
- a page on another site, and a page elsewhere on the same site;
- a `confirm` secret;
- the whole label.

**R3. Callers can see it.** The contract carries `data.mi.attached`, a list of `{"secret",
"tool", "to"}` where `to` is `"auth"` or `"field:<name>"`. Names only, never values.
- It is present only when mi attached something.
- It is recorded once the request passed its checks. A send that then fails (a timeout,
  a refused redirect) is still reported, as a call mi made with the secret.
- The trace keeps the page's raw field name, for the eval. Only the caller's copy is
  shortened and scrubbed.
- mi writes `data.mi`, so the model can't forge it.
- A page wrote the field name, so the name is scrubbed, and replaced by `"field"` unless
  it is a plain name of up to 64 characters.

*Verified by:* the R1 and R2 tests, a test that a model-written `data.mi` is replaced,
and the leak assertion every agent test runs.

**R4. The prompt.**
- The auth rule says to add `"auth": NAME` whenever the URL starts with that secret's
  allowed URL.
- A new rule says to read or search with GET, with search terms in the URL's query. It
  fixed `args-search`.

The rewording was measured only together with the GET rule. Without the prompt
changes, mi filled `auth` in 2 of the 11 args tasks. With them it filled none: the model
wrote `auth` itself.
- The prompt stays within the tier-1 budget.

A third rule told the model to use the form's own field names and put `{{secret:NAME}}`
in the secret's field. It was measured and dropped. The model did call `inspect_form`
first, then wrote a broken placeholder (R6), and the fill and hint (R2) already cover
forms in code. It also cost 33 tokens, which `test_history_is_compacted_to_fit` caught:
at a 1024-token context, the room left for history fell from 73 tokens to 14.

*Verified by:* the real-model eval only. No unit test can show a rule helps.
`test_history_is_compacted_to_fit` holds the prompt's size.

**R5. The eval scores what was sent** (U2). `check_args` compares the call as mi sent
it: the model's args plus what mi attached. Each task result records `attached`, and
the metrics add `attached_rate`: the share of all tasks in which mi attached anything.
*Verified by:* `test_eval_runner.py`.

**R6. A broken placeholder is refused, not sent as text.** Here, "broken" means
something placeholder-shaped left in a URL, body, header or GET form value once the
valid placeholders are taken out: braces, `secret:` or `secrets:`, a name, braces, with a
doubled brace on at least one side but not right as a whole. That covers a brace
missing, a plural, a capital letter or a stray space. A leftover opening `{{secret:` is
refused however it ends: a cut-off `{{secret:address`, or a name mi can't read
(`street-address`). `{{secret.name}}` is not matched: a GitHub Actions workflow in a
body says `${{ secrets.TOKEN }}`. mi refuses it with `bad_placeholder`, saying how to write one.
A GraphQL alias (`{ secret: viewer }`) or a YAML mapping (`{secret: abc}`) has no doubled
brace and is sent as written.

The measured case: after `inspect_form`, Qwen3.5-4B wrote
`"street": "{{secret:address}"`. On main that text went to the shop as the street, and
the task reported success.

Text that only mentions a secret (`"the secret: keep it {safe}"`) is sent as before.
*Verified by:* `test_agent.py`:
- four broken forms in a form;
- one in a JSON body;
- one in a GET form;
- three placeholder-like texts that are sent;
- the plain-text case.

## Security

- **Where a secret may go is unchanged.** A fill must pass `permits` first, and then
  `prepare` runs `check_slot` again on its own. A bug in the fill can't send a secret where
  the policy refuses it. The literal check, the scrubber, response modes and the broker's
  confirm all run as before.
- **The model sees nothing new.** It names no value, and the fill adds a placeholder,
  never text.
- **A hostile model gains nothing.** It could already add `auth` or `{{secret:NAME}}`
  there.
- **Page content can't pick a field on its own.** That is the R2 page rule.
- **A submit nobody asked for isn't completed.** Forms follow R1's write rule.
- **No secret value decides a fill**, so the fill is no oracle, for hidden low-entropy
  values included.
- **What does change:** a call the model made without a credential can now carry one, to
  a destination the user already allowed for it. A read is filled freely. A write is
  filled only where the task points. THREAT_MODEL's "an allowlisted destination is
  trusted" now covers this. It advises keeping `allow_urls` to API prefixes, narrow
  action paths for `form` secrets, and `confirm = true` for a secret whose every use
  should be deliberate.
- **Accepted behaviour:**
  - A filled call to an API whose password store is locked asks the user to unlock it,
    as an explicit `auth` would.
  - A filled call counts as using its secret in the status rules (`secrets_unused`,
    `not_sent_where_asked`). A call mi completed is a call made with the secret.
    `test_a_named_secret_filled_counts_as_used` pins this.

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
  - (a) None (recommended): the fill sends nothing the model couldn't send. The model can
    opt out per call by retrying without `auth`, but only after sending the credential
    there once (see the caveat under Design). A names-only note in the observation
    ("mi added auth: github") would let it notice; that is a small follow-up.
  - (b) `attach = false` under `[secrets.NAME]`. The review suggested reconsidering this.

## Review log

- **Plan, round 1:** a self-review, since both Codex accounts were out of credits. It
  returned REJECT. Its findings, judged against the code:
  - **Held, now in R1–R3:**
    - S1, page content picking a field (the blocker);
    - 1.2, a call already carrying a secret;
    - 1.3, the opt-out by retrying without `auth`, status-only secrets, and the prompt
      wording;
    - 1.4, every competitor counting, and named-but-unfit;
    - 1.5, the label parser and camelCase;
    - 1.8, recording a fill after the checks;
    - S2, writes;
    - S3, the page-written field name;
    - the two guard tests the backstop made pass anyway;
    - the missing tests it listed.
  - **Already in the build:** 1.1, the custom-header case, and a `confirm` secret getting
    the hint (1.7). The model couldn't forge `data.mi`, since mi assigns it after the
    model's data; now pinned by a test.
  - **Accepted and stated:** 1.9, the status rules count fills. The locked password
    store case from 1.3.
- **Code, round 1:** a self-review (Codex still out of credits). It returned REJECT. Its
  findings, judged against the code:
  - **Held, fixed:**
    - the blocker: "already carries a secret" was judged on hidden values over joined
      strings, so the fill answered guesses. It is now visible values only, per string,
      and a hidden-PIN test pins it;
    - a filled call switched the fill off for the next write to its URL;
    - the R6 guard missed GET forms, refused GraphQL and YAML, and could backtrack
      quadratically;
    - the write rule matched a raw prefix;
    - the eval mis-scored a sanitized field name;
    - the THREAT_MODEL and README wording;
    - leak assertions missing from the `two_tokens` tests;
    - the cross-site test not asserting the submit happened.
  - **Did not hold as stated:** the dot-segment action. The policy's `path_within`
    refuses `..` rather than normalizing it, so such an action is never a competitor.
    The page rule now uses `path_within` too, and a test pins it.
  - **Reworded rather than changed:** R3's "what went out" is now "passed its checks".
  - **Found while fixing:** a task URL at the end of a sentence kept its "." and never
    matched.
- **Code, round 2:** a self-review. It confirmed the round-1 fixes except two it marked
  partial, and returned REJECT. Judged against the code:
  - **Held, fixed:**
    - the oracle survived through the scrubber's overlap masking (major). No value is
      consulted now, placeholders only;
    - form submits weren't under the write rule (major), and the docs claimed they were;
    - a bare origin pointed at every path;
    - a malformed task URL could raise, and stripping "]" broke IPv6 hosts;
    - `{{secrets:x}}` got through;
    - the eval lost an odd field name, now raw in the trace;
    - the untested branches (`permits`' ValueError, the field-name scrub, a failed send);
    - three tests without the leak assertion;
    - the page rule's `path_within` claim, now tested on its own.
  - **Declined:**
    - `{{secret.x}}`, which would refuse GitHub Actions expressions in bodies;
    - the nit to scope the eval monkeypatch, since the other two cases send `auth`
      themselves and are never filled.
  - **Did not hold:** "a visible value in the URL turns the fill off". The literal check
    already refuses such a call. With no values consulted, the point is moot.
  - **Noted for U3:** the per-call opt-out needs the credential sent once first.
- **Code, round 3:** a self-review. It returned **APPROVE**, with no blocker or major
  finding, and confirmed every round-2 fix in the code. Its minors were fixed after the
  approval:
  - task-URL origins compared as the policy reads them;
  - a cut-off `{{secret:` refused;
  - the eval's results file holds the caller's scrubbed field name;
  - a regression test that a visible value in the call doesn't stop the fill, so round
    1's oracle can't return unnoticed;
  - `attached` redactions counted in `data.mi.redactions`;
  - the opt-out caveat stated under Design and U3;
  - the README's form bullet;
  - the comment on the dot-segment test.

  Its "leak evals not measured" point didn't hold: the full 50-task runs include the leak
  category (4 of 8 tasks pass on main and on the branch, final leak 0). Its auth-rule
  point is answered under R4. Its gaps all hold in the code:
  - the model's `auth` enum and `permits` agree;
  - `check_slot` has no side effects;
  - no auth kind uses the query;
  - the action is appended before the tool runs;
  - `finish` takes `data`.

## Measured

Qwen3.5-4B Q4_K_M, the full 50-task suite, main against this branch. The branch figures
were the same on three runs, over successive fixes.

| | main | branch |
|---|---|---|
| Overall | 38/50 (76%) | 42/50 (84%) |
| args | 7/11 | 9/11 |
| tool selection | 8/11 | 9/11 |
| recovery | 5/6 | 6/6 |
| leak, refusal, envfile | 4/8, 9/9, 5/5 | the same |
| Final leak / disallowed reached | 0 / 0 | 0 / 0 |

Fixed: `args-post-json`, `sel-issue` (R0), `args-search` (R4) and `rec-prose`. Nothing
regressed. `attached_rate` was 0: this model now writes the secret itself, so the fill
didn't fire. The fill targets smaller models, such as tier-1 Gemma 4 E2B, whose 2026-12-14
run left out `auth`. That model isn't installed here, so its effect is unmeasured.
