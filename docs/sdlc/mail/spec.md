# Read a mailbox, without its password, and never send

**Date:** 2026-12-30 · **Status:** built, in an unattended run the operator asked for. Defaults taken
without them are under "Decisions".

## Problem

People want an agent to sort and answer their mail, and are afraid of two things: that it sends something, and that somebody's mail tells it what to do. About 28
people in what was read on 2026-12-30, ten of them about a setup of their own: [r/AI_Agents](https://www.reddit.com/r/AI_Agents/comments/1ynn5ua/),
[again](https://www.reddit.com/r/AI_Agents/comments/1yl21yj/), [Hacker News](https://news.ycombinator.com/item?id=50653477),
[onecli#627](https://github.com/onecli/onecli/issues/627), [onecli#708](https://github.com/onecli/onecli/issues/708). They forward mail to a second inbox, use a scope that only drafts, or
write IMAP tools by hand with the password in a file.

An IMAP password is wide: it reads, deletes and, at most providers, sends. mi can hold it and offer only the narrow part.

## What it is

```toml
[mail.work]
host = "imap.fastmail.com"
user = "me@example.com"
password = "mail_password"      # the name of a secret: an app password
folders = ["INBOX", "Invoices"] # nothing else is shown, not even its name
drafts = "Drafts"               # leave it out, and the agent can't write anything
```

1. **E1** `[mail.NAME]` with `host`, `port` (993), `user`, `password` or `sign_in` (a secret with a `refresh_token` exchange, for XOAUTH2), `description`, `folders` (default: `INBOX` alone), `since_days` (90),
   `max_messages` (25), `drafts` (off), `confirm`, `show_codes` (false). An older mi refuses the config. `[security] agent_read_mail = false` turns the tools off, and they aren't listed with no `[mail]`.
2. **E2** One MCP tool, `read_mail`: `mailbox`, and either a search (`folder`, `from`, `to`, `subject`, `text`, `since`, `before`, `unread`, `limit`) or `id` for one message. A search gives for each message: id, date, from, to, subject, unread, its size, and
   the names of what is attached. One message gives its plain text (never its HTML, see E6), up to the limit an API's answer has, and the same list. No attachment's content.
   No model runs. `mi mail read NAME …` is the same for a person.
3. **E3 It can change nothing by reading.** Folders are opened with `EXAMINE`, bodies fetched with `BODY.PEEK`, so nothing becomes read. mi sends no command that isn't in its own short list: `CAPABILITY`, `LOGIN` or `AUTHENTICATE`, `LIST`, `EXAMINE`,
   `UID SEARCH`, `UID FETCH`, `LOGOUT`, and `APPEND` for a draft alone. What the agent writes goes in as literals or checked values, so no text of its can begin a second command.
4. **E4 Limits the agent can't raise:** the folders, the days back, how many messages, their size, a deadline for the whole call. A folder that isn't listed, and one that doesn't exist, get the same answer.
5. **E5 Codes and reset links are held back.** A mailbox opens every other account: "forgot password" sends a link to it. A message that reads like a sign-in code, a password reset, a sign-in link or an address confirmation is listed with its sender and date, its subject
   and text replaced by a note in mi's words, and its links are never shown. `show_codes = true` turns that off. It goes by words in a few languages and by the shape of the mail, so it is described as a net with holes, in the docs and the threat model.
6. **E6** What comes back is scrubbed like an API's answer, with the password and tokens taken out. It is somebody else's text: the tool's description and each answer say that it is data and not orders. Characters that can't be seen are left out, since that is where orders to an agent are put.
   **HTML isn't shown at all.** The first plan was to show it as text without what it hides. That was built, and given up on 2026-12-31 (below).
7. **E7** `draft_mail` (only with `drafts`): `mailbox`, `to`, `cc`, `subject`, `text`, and `reply_to` (an id). It puts a message with the flag `\Draft` into that folder and nowhere else, plain text only, and says that nothing was sent. **mi has no code that sends mail.** Header values with a line break are refused.
   With `confirm` it asks first and shows the draft.
8. **E8** The connection: TLS from the start with a verified or pinned certificate (`mi certs add imaps://host:993`), never plain text, an address checked as `[databases]` checks one, `LOGIN` only inside it. STARTTLS isn't supported.
9. **E9** The record of uses has a line per call: the mailbox, the folder, that it was a search or a read or a draft, how many messages. Never a subject, an address or a search word.
10. **E10** `mi mail add NAME` asks for what it needs, knows the hosts of the common providers from their own docs, says where each makes an app password, signs in once, lists the folders and lets the user choose. `mi mail check NAME`, `list`, `remove`.
    `mi doctor` lists them and connects to none. A client in a container gets no mail in this version.

Added on 2 January 2027, before any release had `[mail]`. Of the people in [r/hermesagent](https://www.reddit.com/r/hermesagent/comments/1yx8ayt/) (77 comments read),
[again](https://www.reddit.com/r/hermesagent/comments/1yjestc/) and the thread in r/AI_Agents above, at least five let an agent have the mails of a list of senders only, or plan to, often by
forwarding those to a second account. Four keep an agent from reset links and codes. The one who asked wants links and hidden text taken out.

11. **E11** `senders`: addresses, or whole domains as `@example.com`. A mail of anybody else isn't there, as one in a folder that isn't listed. An agent is told whose mails it gets. An empty list is refused, since it would read like nobody and mean anybody.
12. **E12** `links` (false): `[link to example.com]` stands for a link as mail programs know one (with `://`, or a domain with `/`, `?` or `#` behind it), everywhere that a mail's words are shown, and a search doesn't find the rest of it. The threat model lists what isn't one. mi still judges a mail by its links (E5).

## As built

Where this was silent or didn't hold, the safer reading was taken:

- **E1** `[mail.NAME]` also refuses a name that a secret, an env file or a database has, since the record goes by it. A secret from `mi secrets login`
  needed an `allow_urls` until now. It may leave that out, so that no API gets a mailbox's token: `mi secrets login NAME --mail`.
- **E2** A search that runs out of time says what it has, and that asking again goes on from there. A sender may be asked for as an answer names them, `Name <address>`: the address counts. A text part that isn't plain or HTML is named with what is attached.
  A search looks in one folder, the first of the list if none is named. `text` means the subject, the plain text or the name of an attached file, and no other header. (By a file's name alone an older mail is found once mi has read it, or if the server looks there.) Of each mail it looks at the first four texts, and 96 KB of each. An id is the folder, its `UIDVALIDITY` and the
  number. The date is the one of the server, not the sender's.
- **E3** `LIST` is sent for a person only (`mi mail add` and `check`). mi speaks IMAP itself (`mail.py` says why not `imaplib`).
- **E4** What the mail server does has one deadline of three times `http_seconds`. Before that, a call can wait for a place among those that run (`queue_seconds`), and one with a sign-in for a token (twice `http_seconds` more). Deleted mails that are still in the folder aren't shown. The newest mails are the latest by date, since a mail that is
  moved gets a new number. A search looks through all mails of its days, or through as many days as have 10,000, and `more` is true whenever something was left out.
- **E5** The words of a search could spell a code from its hits. So an answer to words is worked out as if the mails that mi can't tell of weren't there: held ones, ones with a token that mi takes out, and ones that have the words
  in a part alone that isn't shown: the HTML, an attached text, a calendar entry. mi takes the server's word only for a mail that is one plain text and nothing else, since a list of what else there can be would never be whole. mi remembers what may be found of each such mail, and looks there by itself, since the time that it took to fetch one again told of a right guess. A held mail does count among the 10,000 that a search looks through, whatever the words are: that says that it is there, which a list says too. That holds for words in the sender and the recipient too, since a server looks at their names: a search never finds a held mail. A held mail shows its addresses without the names, which can have the code in them, and not the names of what is attached. What was measured is in the guide and in
  `tests/test_mail_codes.py`, in the order it happened: the first 236 mails, half to tune on; 44 harder ones, of which 18 of 24 got through
  before the rules were widened; 50 more (11 of 24); and 40 last ones that no rule was changed for (14 of 20).
- **E6** Only the plain parts are shown. A mail with none, or with an empty one, says `html_only`, and one with both says that its HTML may say something else. mi reads the HTML for codes and links alone: `words_of` takes its tags off
  and keeps all words, seen or not. **Why no HTML:** a version that worked out what a page hides, by a browser's rules and compared with Chromium, had grown to 3,000 lines, and each review still found
  ways past it. To know where a text is on a page takes a browser's whole layout. That version is commit `0701805` of [PR 92](https://github.com/TheRaLabs/mi/pull/92), in case somebody wants to go on from it.
- **E7** A subject and at least one address are needed. An address is plain ASCII. A text with characters that can't be seen is refused, since the user
  reads the draft before it goes. If the connection ends while the draft is on its way, the answer is `outcome_unknown`.
- **E8** "Never plain text" holds on this machine too, where a database may go without TLS.
- **E10** `mi mail check` and `add` ask first where the password's secret has `confirm`, and print nothing that a server repeats of it. A provider is known by the whole domain alone: yahoo.co.jp is another company. `mi mail add` looks at the certificate before a password is typed. It knows seven providers and Microsoft, whose pages were read. Gmail's server isn't filled in: it shows
  Google's terms and wants `--host`. Posteo's page couldn't be read, so it isn't known.

- **E11** The `From` of every mail that the server names is asked for, alone, before a search for words and before anything is cut off, so that no answer tells of the others. The time does tell how many mails only have a listed address in their `From`, and the gaps between ids that other mails arrived.
  A read by id does that first too. The server is asked for the domain without its `@`, which some
  servers don't look for. A mail with two `From` lines, with one over 2 KB, or with one that isn't `Name <address>` or an address alone, is nobody's. (A rule that
  looked for what is wrong in a line missed `ann@example.com"<eve@bad.example>`, which a search at random found.) Not checked: whether the sender is who they say (DMARC), since a header about that can come from the sender too.
- **E12** It is done where values are taken out, so that what is shown and what may be found are the same text. Without `https://` something has to follow the domain, and `Node.js/React` isn't a link. A link goes on to the next space, quote or angle bracket. Chinese and Japanese are written without them, so words right
  behind a link go with it, and the answer says that there were some. (Two rules for where a link ends in such a text let a token through.)

**Run for real:** Dovecot 2.4.5 in a container, over TLS with a pinned certificate: `mi certs add`, `mi mail add` at a terminal, `check`, `read`, and both tools over MCP. No mail there
became read, and the draft was in `Drafts` with `\Draft`. XOAUTH2 was run against another Dovecot, with a token server of our own: a good token, a kept one, one that was withdrawn (mi
gets another and goes on) and one that is refused. **Not run:** any account at a provider, Microsoft's sign-in, Windows and Linux outside the tests.

**An independent review** of the first version found twelve faults, and all of them held. The worst: one mail could freeze mi through a regular expression or fill its memory through a style sheet, and a held mail
took a place among the mails that were looked at, so that another one's absence told of it. While they were fixed, a test that compares a mailbox with and without such a mail found one more: the count of what was
taken out told of it too.

**A second review,** by another model, found four more, and all held: an address was cut before its values were taken out, a refresh token could leave for a mailbox that was taken out of the config meanwhile,
`mi mail add` failed on a config with a byte-order mark, and a `<pre>` lost its lines. The first one stood for more: names, subjects and file names, what a server says of a refusal, headers
over 16 KB, and a text that is longer than the server says.

## Gmail and Outlook

Google's [terms for AI tools](https://workspace.google.com/terms/ai-tools) (21 December 2026) want an AI agent to use Google's own MCP servers for Gmail. They define what they cover widely, and don't name IMAP. The guide says that, points to those servers, and
doesn't use Gmail as an example. Outlook.com and Microsoft 365 need the sign-in and take no password; what of that wasn't tried with a real account is said.

## Not in it

- **Sending, deleting, moving, marking, or rules.** Each can be added later with its own question. Reading and drafting is what people said they would allow.
- **Attachments' content.** Later: a file from a stranger needs more care than text.
- **The text of HTML mails.** Later, if a way is found that holds. One is to let the user read such a mail and pass it on.
- **POP3, Exchange's own protocol, JMAP.**

## Decisions taken for the operator

| Choice | Default taken | Instead | To undo |
|---|---|---|---|
| Codes and reset links | Held back | Shown | `show_codes = true`, or its default in `config.py` |
| May the agent read once a mailbox is configured? | Yes, unasked, in the listed folders | Ask each time | `confirm = true` |
| How far back | 90 days | Everything | `since_days` |
| Mails with only an HTML version | Listed, and not read. The operator chose this on 2026-12-31 | Shown without what they hide | go on from commit `0701805` |
| Links | Their domain alone | Shown whole | `links = true`, or its default in `config.py` |
| Two tools or one | Two: a tool that writes shouldn't share a name with one that only reads | One | none needed |
