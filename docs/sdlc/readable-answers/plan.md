# Answers an agent can go on from

**Date:** 2026-12-31 · **Asked for by the user** ("Fix both now"). No spec: this says what was measured, what changes and what
it costs. It loosens a guess in the scrubber, so the user approves the merge.

## What was wrong (measured through `mi mcp`, with a local server that answers as each API does)

1. **mi hid what a thing is called.** In all eleven API shapes tried, something the next request needs came back as `[REDACTED]`: ids
   (Stripe, Google Drive, Microsoft Graph, cuid, ULID, nanoid), Jira's issue keys, S3's file names, branch names, and each
   `nextPageToken` or `next_cursor`. The answer still said `ok`. `scrub_high_entropy = "off"` didn't help: `web.py` hides them before
   the scrubber does.
2. **An answer over 64 KB was cut in the middle,** so its JSON couldn't be read. GitHub's default page of 30 issues is about 130 KB.

## What changes

| # | Change | Where |
|---|---|---|
| R1 | A text of words and numbers, with at most one short piece that is neither, is a name: `gh-165192-getpass-echo-char-vmin` | `scrub._name_like` |
| R2 | A value in a field that names an id or a cursor stays (`id`, `userId`, `node_id`, `next_cursor`, `nextPageToken`), or one of Stripe's objects that the field names (`"charge": "ch_…"`), and so does the same value elsewhere in that answer, such as in a link | `ids.py`, `Scrubber.learn` |
| R3 | The same in JSON that is still text, its start alone too: a command's output, or another MCP server's answer. Not in any other text, where nobody can tell what is around an id | `ids._in_json` |
| R4 | `key` alone, or `issue_key` and its like, shows what reads as a ticket or a file (`PROJ-123`, `reports/a.csv`) and nothing else | `web.redact_issued` |
| L1 | `call_api` takes `fields`, such as `["number", "user.login"]`, and returns only those | `picking.py` |
| L2 | A longer answer is still JSON, whatever its shape: what is longest in it is cut, as whole items or the end of a text, and the answer says where | `picking.py` |

## What must not change

- A value mi holds, or one that came under a credential's name, is hidden wherever it is, in an `id` too.
- Known key formats and JWTs are hidden in an `id` too. So is what is under `session`, `token` and their like: `{"session": {"id": …}}`. And a value
  that also stands in such a place is no id anywhere.
- Of random keys with no label, mi catches as many as before (the table in THREAT_MODEL.md, measured again).
- Picking and cutting come after the scrub, never before: half a value would match nothing.

## What it costs

A service that gives out a new key in a field called `id`, in no format mi knows, now shows it to the agent. THREAT_MODEL.md says so.

## Proof

`tests/test_readable_ids.py` and `tests/test_long_answers.py` go through the dispatcher, and each guard is deleted once to see a test
fail. Then the real answers of five public GitHub pages, `make test`, and a review by the other model.

## What the first review found

Codex was out of credits, so a fresh Claude with no tools reviewed it, and rejected it. All eight findings held and were reproduced as failing
tests first. The three that mattered: the first version took the nearest field's name from the text before a value, so it didn't see that an `id` was
inside a `session`; it didn't look where the value ends; and it took anything that begins as Stripe's ids do (`prod_…`) for one. `ids.py`, which reads
the JSON, replaces all of that. A second review found it too trusting: a line of a log that begins with `[` passed for JSON, a reset link's `?id=` for an
id, and `{"api_key": {"id": …}}` wasn't known to open something. Each is a test now. A third found that only two levels were searched for the list to cut, that a
reset link can have any path, and that `key` still showed an app password. So links and `key` have narrower rules now, and one function cuts any shape. A fourth found
that `key` still showed short codes, that a value called a token in one text was an id beside it, a crash on an empty list under a very long name, and a test of mine
that couldn't fail. A fifth: a small field before two long ones was all that was left of an answer. (It also said that two columns of one name get past the rule for tables, which
a test shows they don't.) A sixth: a key can be the name of a field too, as in `{"sessions": {"<token>": …}}`. A seventh: file names with a
date in them were still hidden under `key`. (It repeated the claim about two columns, and its exact input is a test now, which passes.) An eighth: a label counted only
where the key begins right behind it, and `API key: **KEY**` has something in between.

Then a search did what reading had not: random documents with one secret in many places, whose maker knows if any of them calls it a credential
(`tests/test_readable_ids_search.py`). In its first minute it found that `call_api` hid a credential's field that is JSON in a text before looking into it. Of 8,354 documents that both
versions were given at the end, 7,194 call something a credential: `main` shows 33 of those, and this one none. In 1,159 of the other 1,160, which only have a plain id, that is readable now and
wasn't before. As a line of a log it shows 2, both of them passphrases of words. The ninth review approved. A change after it lost the padding of a key (`KEY==`), and the search, taught to make such keys, found three more
of that kind: so ids and keys are compared without what can stand around them, and all that a label speaks of is no id. A last review
of that found keys with a `~` in them, which the search makes now too. And that `auth=`, `reset=` or `?invite=` in front of a key counted for less
than `token=` does. And that a session's `sid` and `Authorization: Token KEY` did. After that no more forms
were listed: near any word for a credential, in a sentence, nothing that looks random is an id.
And the words are tested as a grid: each name for a credential, in six spellings and eight places. `main` hid all 3,504,
and this showed 680 when it was first run, none of which a review had named.
While testing it, a text of 40,000 characters was found that took it 9 seconds, and that is a test now too.
