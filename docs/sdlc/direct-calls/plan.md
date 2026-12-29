# Plan: direct calls, read-only keys, and a record of every use

**Intent:** [intent.md](./intent.md) · **Spec:** [spec.md](./spec.md) · **Date:** 2026-12-29 · **Status:** approved to build, 2026-12-29; merging waits for the operator

One branch, one PR, one commit per row, in this order: the record and the limits exist before the
tool that needs them. `make test` passes after each row. It ships as 0.4.0, since an older mi refuses
the new config forms.

| Commit | Files | Proof |
|---|---|---|
| 1. The record (U) | new `uses.py`; `tools/web.py` (`send`), `tools/base.py`, `tools/run_command.py`, `secrets/broker.py`, `agent.py`, `checking.py`, `service.py`, `config.py`, `cli.py` | new `test_uses.py`, with the local TLS server of `test_rejected.py` |
| 2. Methods in `allow_urls` (M1, M2, M6, M7) | `policy.py`, `config.py`, `tools/web.py`, `tools/attach.py`, `tools/http_request.py`, `tools/run_command.py`, `asking.py`, `checking.py`, `agent.py`, `prompts.py`, `cli.py` | new `test_methods.py`; `test_policy.py` and `test_config.py` extended |
| 3. The limit holds for the task (M2's tokens, M3, M4, M5, M8) | new `tools/changes.py`, called from `web.prepare`, `web.send` and `web.observe`; `tools/forms.py`, `cli.py` (doctor) | `test_methods.py`, through `run_task` with a scripted model |
| 4. Ask before a change, and stop when cancelled (A) | `tools/changes.py`, `tools/web.py`, `tools/base.py`, `agent.py`, `checking.py`, `confirm.py`, `dialog.js`, `config.py`, `secrets/broker.py`, `envfiles.py`, `tools/attach.py`, `service.py` (one dialog at a time), `cli.py` (`--confirm changes`) | new `test_changes.py`, with a stub dialog; `test_confirm.py` for the text |
| 5. `call_api` (C) | new `calling.py`; `service.py`, `mcp/protocol.py`, `asking.py` (what to use a new key with), `config.py` | new `test_call_api.py`, through `Dispatcher` and real stdio |
| 6. Eval and docs | `evals/` (a task that tries to write with a read-only key), README, CHANGELOG, THREAT_MODEL, SECURITY | `mi eval --smoke`, `test_packaging.py` |
| 7. The live proofs in the spec's "Done when" | no code | the output, in the PR |

**As built, 2026-12-29:** rows 2 and 3 landed in main as #67, from another session, while this was being
built. This branch was cut again from there and keeps that version. `tools/changes.py` holds only the
question (A), `policy.limited` and `policy.in_play` hold what a task has used, and the token rule of M2 is a fix on top.

## How it fits together

- **`uses.py`** holds `Uses(folder, by, detail)`. `start(...)` writes the first line and returns a handle; `handle.end(outcome)`
  writes the second, to the same month's file. Reading joins them by id, as `history.py` does for a command's run.
  `ToolContext` gets a **required** `uses` field. Only `agent.py` and `checking.py` build one, so
  nothing can forget it. `TaskRunner` defaults to one that keeps entries in memory, for tests; a test checks that `Service` passes the real one.
- **Where it is called:** `web.send`, around each `net.exchange`; `run_command`, where `_recorder("started")` is today, but for
  `env` keys too; and both of the broker's ways to hand something over, `get` and `env_file`, for any tool not in `{call_api, http_request, inspect_form, fill_form, check_secret,
  run_command}`, so an unknown tool is recorded by default (U4).
- **`policy.UrlRule`** gets `method: str | None`, and `parse` reads the entry. `UrlRule.url` is the entry without its method, for the
  code that needs an address. `allow_urls` stays a tuple of the strings as written, so what the user sees is what they wrote.
- **`tools/changes.py`** holds the task-wide rules in one place: the keys in play (`ctx.state["in_play"]`), M3, M4 and A2 to A4. `web.prepare`
  calls it after its own checks and **before** any key is fetched; `web.send` calls it before each redirect hop.
- **Cancelling:** `ToolContext` gets a required `cancel` event, the one `run_task` has today. `changes.py` looks at it after a dialog's
  answer, and `web.send` before each exchange. `protocol._call_tool` registers one for `call_api` as it does for `run_task`.
- **`calling.py`** is `checking.py`'s sibling: it checks the arguments, builds a one-request `ToolContext`, runs `HttpRequest().run` and
  shapes the result. It gives `changes.py` the C5 rule by passing `silent_asks=True`.

## Every reader of what changes

This is the likeliest way to get it wrong: a setting that one caller still reads the old way.

**`allow_urls`** (an entry may now start with a method):

| Reader | Needs |
|---|---|
| `policy.check_slot`, `check_literals` | match by method and URL. `run_command` calls `check_literals` for arguments, where there is no request: it passes `method=None` with its `url=None`, and nothing is tolerated there, as today |
| `policy.check_slot`'s message, `prompts.secret_usage`, `service.list_secrets`, `_envfile_item`, `cli secrets list` | the entry as written |
| `config.validate_url_prefix` | split off the method, then today's checks |
| `config.EnvFileSpec.own_line`, `tools/base.Catalog.for_slot` | nothing: they compare or count |
| `web._register_issued`, `web.observe`, `InspectForm.run` (a token's scope) | `origin()` of the URL part; the token keeps the entry, method included. With a limited key in play, the scope is that key's entries, never the empty one that means the whole site today |
| `web.send` (each hop) | the hop's method |
| `attach._competitors`, `_page_ok`, `http_request.run` | pass the method: the request's own, and POST for a form |
| `checking._check` (the default URL) | the URL part, and only if GET is allowed |
| `asking._url`, `_where`, `_same_form`, `_host`, `_by_hand` | accept, show and compare the method |
| `agent._missing` (sites from the config) | the URL part |

**`confirm`** (`None`, `false`, `true` or `"changes"`; today `false` is the default, so unset and written can't be told apart):

| Reader | Needs |
|---|---|
| `config._section` | a check of its own for `SecretSpec` and `EnvFileSpec`; `CommandSpec` stays true or false |
| `broker.get` | for `"changes"`, no question when the tool is one of mi's web tools: `changes.py` asks. Any other tool asks, as with `true` |
| `broker.env_file`, `envfiles._ask_entries`, `envfiles._confirm` | `"changes"` asks, as `true` does |
| `attach._fillable` | `"changes"` may be filled for a read (A7) |
| `service.list_secrets`, `_envfile_item`, `cli secrets list` | show `"changes"` rather than `true` |
| `evals/runner.py` | sets `false`; stays |

**`confirm.os_confirm`** keeps kdialog away from `run_command` only. It has to keep it away from the
change dialog too, and `dialog.js` has to drop that dialog's last line as it does "Allow this run?".

## Risks

- **A reader is missed.** Two guards: a test puts a method on *every* URL in the fixtures of `test_policy.py`, `test_agent.py` and `test_rejected.py` and expects
  the same results, and `method` has no default value anywhere.
- **The limit is walked around.** Tests go through `run_task`, not the policy alone: a direct write, a write after a redirect, by cookie (one
  named `sid=alice` too), by issued token, by a hidden form field to another site (GET and POST), by `_method`
  and each override header, by fill, and by a typed literal.
- **The dialog hides something.** Agent text goes through `confirm._escaped` and `_lines`. Tests cover a body that fakes mi's own lines, a right-to-left URL, and the count
  of what is cut.
- **The record slows calls or grows.** Two short appends per exchange. Measured in the 50-call proof.
- **Small models do worse.** The catalog's lines get longer with methods. `make test-model` and the eval suite are compared with 0.3.5's results before the PR.
- **A cancel is ignored.** Tests cancel while the stub dialog is open and then answer yes, for `call_api` and for `run_task`: nothing may reach the
  local server.
- **Real dialogs in tests.** Every test passes a stub. The one real dialog is in step 7, by hand, on this Mac.

## Proof

```
$ make test                      # split across parallel runs while working; whole before the PR
All checks passed!  …  N passed
$ make lint                      # All checks passed!
$ make test-model                # 5 passed
$ uv run mi eval --cpu --smoke   # exit 0
```

Then the live ones from the spec: stdio with no model installed, GitHub with a `GET` key, Claude Code
picking the tool, and 50 timed calls. For each guard, the commit's message says which test failed when the guard was taken out.

## Rollback

Revert the PR. A config that uses the new forms then stops mi with a message naming the line, which is the safe way to fail; the
CHANGELOG says what to change back. The `uses-*.jsonl` files are left and read by nothing.

## Not split into parallel sessions

Commits 1 to 5 all touch `web.py` or `service.py`. The docs could be written beside them, but they describe what the code ends up doing.

## Cross-model review of the spec and this plan (Codex, 2026-12-29): REJECT, seven findings

All seven were checked against the code and held. Both documents above have the fixes.

| # | Finding | Fix |
|---|---|---|
| 1 | `run_command` also calls `check_literals`, so commit 2 would break every command | the readers' table, commit 2 |
| 2 | `check_secret` makes two contexts, so its second request couldn't be "in play" | "Words used here": two tasks |
| 3 | A plugin can take a whole env file through `broker.env_file`, past the record | U4 |
| 4 | C3 promised a body that `response = "status"` withholds | C3 |
| 5 | Nothing looked at a cancel between the yes and the send | A5, "Cancelling" |
| 6 | A key's name can be its value, and U1 wrote names as they are | U6 |
| 7 | No intent.md for a change to the send path | added |

**Second round, on the fixes, in two parts.** Security: APPROVE, no findings. Logic: REJECT, one finding, which held: a token that a
cookie-only request brought back would have worked on the whole site, outside a limited key's entries. Fixed in M2 and the readers' table.
The test: a key limited to `GET …/v1/`, a session cookie, a token fetched with only the cookie, and a GET to `/admin` that must be refused.

## Reviews of the diff, 2026-12-29

Codex reviewed an earlier version of the diff (security: four findings; logic: five). One was a fault main's own version of the
limits didn't have, and one it had already fixed; the other seven were fixed here. Both Codex accounts then ran out of credits, so the
final version was reviewed by a fresh Claude with no tools, a **self-review**, in two parts. Both parts rejected it, and every finding held.

| Found by the self-review | Where the test is |
|---|---|
| A newline in a placeholder put a key in a JSON body, past `inject`. In every release up to 0.3.5 | `test_review_findings.py`, as are the rest |
| A yes to one change counted for later commands and whole env files | |
| A typed form value with a newline looked like another field in the dialog | |
| A body mi can't check hid a method override in the header or the query | |
| After a change was answered with a redirect, an error could say nothing was sent | |
| A lookalike host was shown as it looks | |
| `mi doctor` missed an unwritable file; an old file that can't be deleted stopped a request | |
| A Mac with no screen counted as the user's no; a count of redactions was low | |

Thirteen more rounds followed, seven of them self-reviews and six by Codex, each on the fixes and then the whole diff. The second found six faults: a change that was never
sent reported as "may have arrived", an agent's proposed method counting as the user's word, a form's visible fields called hidden, and
three smaller ones. The third found four: the terminal command for a new key left out the question, a change answered with something mi
couldn't read, a value the model may read in the dialog's arguments, and a typed value that could claim to be the page's. The
fourth found two: a value with an accent and a newline was still in the dialog, and a change whose next page failed read as a failed change.
The fifth found one: after two redirects, only the first answer was told, so a change that was made and one that wasn't read alike. The
result now lists each answer with its method. The sixth found that this covered only the endings that fail: a POST that a redirect
turned into a GET read as "ok, answered 200". Every ending is covered now, and tested as a table. The seventh found a
session in a form's address, which the dialog showed as it was. The eighth found that taking it out let one site hide part of
another's address, that a key the model may read came back in part, and one cut in two by the download limit.
The ninth was Codex's again, and found three: a key written with escapes and cut by that limit, a typed value missing from the record,
and a cancel that came while the use was being recorded. The tenth, also Codex's, found two: a key with escapes in JSON mi can't parse,
and a status that had come and was lost when the body didn't. The eleventh found a key that ends as it begins, cut at the limit, and an
answer that ends early. Its third finding, that `inspect_form` is unrecorded, was wrong: a comment said such a tool gets no broker, and
it does. The comment is fixed, and two tests show the record. The twelfth found a session too
short to look like one, whose page's token escaped the key's limits, and forms read from a page that was cut. The thirteenth found that reading only its whole
forms could be tricked, so a cut page's forms aren't read at all, and that a key such as `201` hid the status mi goes by. The fourteenth,
by Codex on 743e4be, approved it with no findings.

Five of the faults were run against 0.3.5 and are there too: a key put in a body by an odd placeholder, the start of a key at the
download limit, a whole key with escapes in JSON mi can't parse, and two that show part of a key the local model may read.

The lesson for the next one: two of these were in tests that passed for another reason (a second fault in the same input, a
suite that swallowed the exception). A test of a refusal should check which refusal it was.
