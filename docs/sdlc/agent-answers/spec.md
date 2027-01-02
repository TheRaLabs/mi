# What an agent needs to know of an answer, and a file for a long one

**Date:** 2027-01-02 · **Status:** in work, for the coordinator to merge. Two new ways in which something of a site's reaches an agent, so they are
written down before the code. The messages that change with them (part 3 of the task) need no design and are in the changelog.

## The problem, measured

106 runs of Claude Code with mi on 54 tasks against made-up APIs (2027-01-02). Two of the faults were the worst:

- **mi drops every header of an answer.** A list whose next page is only in `Link`, as GitHub, GitLab, Shopify, Okta and Sentry do it: 6 of 6 runs said "25
  refunds" where there were 83. After a 429, a run said "it didn't say how long to wait", and it had.
- **An answer that is a file has nowhere to go.** A CSV of 125 KB or a PDF: 0 of 14 got it, and 13 of them told the user to put the key in a shell.

## H. What the headers say

`data` gets, beside `status`, only what is there, each parsed and of one kind:

| Field | From | What it is |
|---|---|---|
| `next_url` | `Link` with `rel=next` (not Sentry's with `results="false"`), read against the address that answered | a whole address, up to the 2,000 letters that `call_api` takes |
| `next_page` | `X-Next-Page`, if it isn't empty, `0`, `null`, `none` or `false` | a number |
| `next_cursor` | `X-Next-Cursor`, `Next-Cursor`, `X-MS-ContinuationToken`, `x-ms-continuation` | one word of ASCII, up to 1,000 letters |
| `total` | `X-Total-Count`, `X-Total`, `Total-Count`, `X-WP-Total`, or the end of `Content-Range: items 0-24/83` | a number |
| `retry_after_seconds` | `Retry-After`, as seconds or a date | a number |
| `rate_limit` | `RateLimit`, `RateLimit-…`, `X-RateLimit-…` and `X-Rate-Limit-…`: `remaining`, and the reset as `resets_in_seconds` | numbers |

- **H1** Only these. No other header is shown, and nothing says that there was one. A number has at most 12 digits. A reset is seconds from now, or from 1970 (over 10^8), or
  milliseconds from 1970 (over 10^11), or a date; one over a year away is none.
- **H2** Of the three ways to a next page the first that can be used is given. If there is one and none can be used, the field is `null` and the summary says that there are more pages.
- **H3** The summary says in words that there are more pages and how to get the next one; how many there are in all, if the answer is a list with fewer; and after a 429, a 503, or a
  403 with nothing remaining how long to wait, or after a 429 that the site doesn't say. These are mi's own words. What the site wrote is never in them, only in its field.
- **H3a** An agent with no shell can't wait, and gave up. So after a wait of 45 seconds or less mi holds the next request with the same keys to the same site until then, if it is sent before, and the
  summary says so. It is held before anything is asked, fetched or sent, a cancelled call ends at once, and it happens once for each such answer. Not for longer: some clients end a call after 60 seconds.
- **H4** `http_request` in a task has the same fields, since both read an answer with `web.observe`. An address over 500 letters is `null` there: its model sees 1,500 letters of an answer.

**What keeps a key out of them**

- **H5** A header's text is the site's, as the body is, and goes the same way: the values of mi's out, then what a credential's name or its looks give away. The
  address in `Link` is scrubbed as one text, whole. Before that the header is looked through as it came, before anything is cut out of it: a value with a `<`, `>` or `#` in it ends an address there, and nobody
  knows half a value. (The random search found this one, in the first version.) With a value in it there is no `next_url`. Numbers are taken from a header only if no value of mi's is in its text, in any form, so that no
  number is worked out from one.
- **H6** A key that mi puts in the URL is taken out of its own place in the header first: sites repeat the whole query there. mi puts it in again itself. If it stands anywhere else, H5 holds, and the
  summary says so.
- **H7** A cursor in `next_url` looks as random as a key. So the value of a part of its query counts as an id if the part's name is one of a page (`after`, `page_info`, `marker`: a list, and
  `ids.names_a_page`), and the value, once decoded, is one piece with nothing in it that has a name of its own. Known key formats are none, and neither is what the
  body calls a credential. And only if the same text, or a good part of it, stands nowhere else in the answer, however that is read (`cursors.py`; a good part is 12 letters, and in JSON only texts of 20 and more are looked at, as no shorter one is taken for a key). There are three exceptions: in the address of a page in a body that mi read as JSON, with a page's name in
  `Link`, and as the whole of a cursor's own header. (An `id` of the body is readable already, by the rule of readable-answers R2.) An answer that is cut off or can't be read lends this to nothing, nor do headers over 30,000 letters. And the whole address is looked through once more as it
  reads with its escapes read: with one letter of it escaped, a credential is two short texts (the second review). The same text is then readable elsewhere in that answer: the agent has it by then.
- **H8** If something in it is hidden all the same, the summary says that the address can't be used as it is.
- **H9** With `response = "status"` the agent gets `retry_after_seconds` and `rate_limit`, which are about the request, and nothing about what is in the answer.

**What an agent gains:** nothing it can send. `next_url` is checked like any address it writes, and if the key may not go there, the summary says to put its query on the address
that was asked (GitHub names `/repositories/ID/…` in the next page of `/repos/o/r/…`).

## S. `save: true`

`call_api(…, save: true)` puts the answer in a file, and returns its path, size and first lines in place of the body. mi runs outside the agent's sandbox, so this must not
become a way to write where the agent can't.

- **S1** The agent says only *that*. mi chooses the folder (`answers` in its data folder, 0700), the name (`answer-` and 12 random hex digits) and the ending, from a short list by the
  answer's type. No ending that a system runs or a browser opens as a page: HTML is saved as the text mi reads of it.
- **S2** The file is new (`O_EXCL`), 0600, and never executable. mi opens the folder once, as a folder and no link, looks at whose it is, and makes, lists and removes files through that handle. On
  Windows, which has no such handle, it looks for a link first. It removes only plain files with a name of its own making.
- **S3** **What is in it is what `body` would have been,** whole: the same object, after the same scrubbing and `fields`, before the cut. There is no second way through the
  scrubber, and nothing is cut before it, so no key is split. JSON is written as JSON with lines (without, where they would be most of it), text as UTF-8, and a page as its title and its text. The summary says how many values were taken out.
- **S4** At most 10 MB, whatever `http_max_bytes` is. Of an answer over that the agent gets the start, as without `save`, and nothing is saved: half a table looks like a whole one. So too for a 206.
- **S5** An answer that isn't text (`decoding.Unreadable`, and its type isn't one of text) is saved only if every key of the request has `scripts = true`, and passes the check of `mi with`
  (scripts W7: no key in its bytes or in what mi can unpack). The owner of such a key has accepted that a script gets these bytes. Nothing of it is in the result. For any other key the message names the setting and says that only the user can set it.
- **S6** Files are removed after 7 days, and the oldest first when they are over 200 MB in all, but none younger than an hour: if that isn't enough, nothing more is saved. By each save, and when an MCP
  server starts. `mi uninstall` removes them.
- **S7** Only for an answer under 400. An error is shown as always. If the file can't be written, what there is of it is removed, and the answer comes as without `save`, with the reason in the summary: a
  change that was made isn't lost.
- **S8** Not with `response = "status"`, and not for a client (`mi clients add`: an agent in a container), which can't read the file: both are refused before anything is sent.
- **S9** Without `save`, a message about a long answer or one that isn't text says that `save` exists, where it would work and repeating the request changes nothing.
- **S10** A text that is cut in `body` ends at a whole line, if there is one, and a last line says what is missing: `... (cut by mi: lines 1 to 1,358 of 2,601)`.
- **S11** The path is mi's own text, so it isn't scrubbed: with a user name that is also a stored value it would be of no use, and the agent knows its own home folder. The first lines are those of the file, up to 1,500 letters.

**What an agent gains:** the rest of an answer that it could have asked for in parts, and files of a known kind in one folder of mi's. For a key with `scripts`, no more than `mi with` gives.
**What changes for the user:** task data is on the disk, which G4 of THREAT_MODEL.md says never happens. It will say: only when an agent asks for it, in this folder, for 7 days, readable for
whatever runs as the user. That may hold a credential that a service just gave out in a format mi doesn't know, if the key has `scripts`.

## Decisions

| # | Chosen | Instead of | Why | To undo |
|---|---|---|---|---|
| 1 | A few fields | All headers, or a list the agent chooses | Headers hold cookies, trace ids and echoes of the request | Add a row |
| 2 | mi's own folder; the agent copies the file | The agent's folder after a question to the user | The agent's own sandbox and permissions stay what decides where it may write | A second way, beside this |
| 3 | The body as scrubbed | The bytes as they came, for text too | `call_api` promises to hide what only looks like a key | For a key with `scripts`, one branch |
| 4 | The data folder | The state folder | The state folder has the token of mi's HTTP server: nobody should have to let an agent read there | One line in `paths.py` |
| 5 | A bare `/graphql` address in `request_secret` may only read (GRAPHQL-READ, which exists since next-asks G) | Also `POST`, with a question before each change | The least a key needs, and the dialog says "read only". An agent that has to make changes writes `POST` in front | One line in `asking.py` |

## Proof

`tests/test_answer_headers.py` and `tests/test_saved_answers.py`, each guard deleted once to see a test fail; `tests/test_answer_ways_search.py`, where a made-up hostile site repeats the key at random in
headers, across the scrubber's blocks and in files, written before the first review; then the same agents on the same tasks, before and after.

## What the review of this spec found

Codex was out of credits, so a fresh Claude with no tools read it, and rejected it. Ten of its twelve findings held, and are in the text above: the names of H7 were a list of what is forbidden and are now one of what is
allowed; the folder was only checked for writing, and not for removing; sizes, times and half files weren't said; the first way to a next page was given even if it couldn't be used. Two didn't: clients
don't share the folder, since none may save, and hiding a cursor elsewhere in an answer that shows it hides nothing.

## What the reviews of the code found

Each finding was checked against the code, and has a test that failed first. The random search was there before the first review, and had found one fault: a key with a `>` in it was cut in two when `Link` was parsed.

1. **First (rejected):** a PDF over the limit was saved as if it were whole, with most of a key at its end. A page number lost the zero that a numeric key began with. A header of 60,000 `?` took for ever, where the key goes in the URL.
   `null` was an internal error, some JSON was written as an empty page, and indentation could make a small answer a huge file. A cursor that the body has too was lost. Two assertions couldn't fail.
2. **Second (rejected):** a credential with one letter of it escaped passed as a cursor. Azure's `X-MS-ContinuationToken` has `token` in its name, so each real one was hidden: the test had used a short one.
3. **Third (rejected):** `Link` itself can call the same text an `access_token` in another of its addresses, and a page can in a tag that mi doesn't read. A model in a folder that mi may not look into took the whole list of tools with it.
   One didn't hold: a short code that the body calls an `otp` could come again as a number of a header. mi doesn't keep a code that short, since each later "1" would be one, and shows it under any other name in the body too.
4. **Fourth (rejected):** three more places in `Link` where the same text can be called a token. So mi no longer looks for what calls it one: a cursor is an id only if it stands nowhere else in the headers. An env file was given the
   wrong section for `scripts`, and an `X-Next-Page` that is no number was passed over in silence.
5. **Fifth (rejected):** the same for the body: a CSV has its `access_token` in the first line and the token forty rows below. The rule of the fourth holds for all of the answer now.
6. **Sixth (rejected):** the exceptions to that rule were too wide: a page that begins with `{}` passed for JSON, `reset?id=` for the address of a page, and a letter written as `&#116;` hid the other place. Now they are narrow, and each text is
   looked through in every way in which it can be read. A request with no key lost its cursor, and a refused call used up the wait.
7. **Seventh (rejected):** one hole was left: a body that is one JSON text, and no object, has no field and was looked at by nobody. A test has twenty shapes of a body now, each with the cursor in it.
8. **Eighth:** approved. Its two small findings are in: no offer of `save` after a redirect that wasn't followed or a 206.

Then each guard was taken out once in a copy (`-x`, only the tests near it). Nine that no test missed got a test of their own, or were of no use and went. Two for a file that is cut off stand behind each other: with both out, the test fails.
