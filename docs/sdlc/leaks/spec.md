# Find keys that agents already have, and hide the ones a command prints

**Date:** 2026-12-30 · **Status:** built, in an unattended run the operator asked for. Defaults taken
without them are under "Decisions".

## Problem

mi protects the keys given to it. The keys that were pasted, printed or written into a config before that are still in
files on disk, in plain text, and nobody knows which. Read on 2026-12-30:

- 19 people in five Reddit threads, two on Hacker News and four issues. One searched their own transcripts and
  [found 71 keys](https://www.reddit.com/r/ClaudeCode/comments/1yfyk61/).
- [1,105 public repositories](https://news.ycombinator.com/item?id=50407882) with a real key in an agent's config file, and
  [19 of 459 MCP configs](https://www.reddit.com/r/ClaudeAI/comments/1y9r91r/).
- For the second part, 17 more in the trackers: [openclaw#5995](https://github.com/openclaw/openclaw/issues/5995),
  [codex#25585](https://github.com/openai/codex/issues/25585), [claude-code#44868](https://github.com/anthropics/claude-code/issues/44868),
  [claude-code#80153](https://github.com/anthropics/claude-code/issues/80153).

Today they use `grep` or gitleaks, which don't know where agents keep things, print the key again (into the next transcript, if an agent runs
them), and call every example a leak.

## Part 1: `mi scan`

1. **L1** `mi scan [PATH...]` reads files and says which hold a key: the file, what kind of key, how many different ones, how often, and when the file
   last changed. **It never prints a key or a part of one**, on the terminal, in `--json` or in an error, so an agent may run it. The same key gets the same number in one
   run ("key 3, a GitHub token, in 4 files"), and that number says nothing about it.
2. **L2** With no PATH it looks where agents keep things for this user: transcripts, prompt history, pasted text and MCP configs of Claude Code, Claude Desktop, Codex, Cursor,
   VS Code, Gemini CLI, opencode and Windsurf, and `.mcp.json` and the like in the current folder. Each place is from that program's own docs or seen on disk, and
   the docs list which is which. `--list` prints the places and reads none.
3. **L3** What counts as a key: known formats only, as exact as each allows (alphabet, length, and the **checksum** GitHub's and npm's have), private-key blocks, and in a config file also the value under a name
   such as `GITHUB_TOKEN` or a header `Authorization`, unless it is a reference (`${VAR}`, `op://`) or an example (`your-key-here`, `EXAMPLE`, one letter repeated). It doesn't guess
   from randomness: a transcript is full of ids and hashes. A key escaped once or twice in JSON is found.
4. **L4** `mi scan --key NAME` asks one question: is this key, which mi holds, in any of those files? In every form the scrubber knows. The value is read from its store, so that
   store may ask the user. Only at a terminal.
5. **L5** `--since 30d` skips files that are older. It reads in pieces, so a file of any size takes little memory, shows how far it is on a terminal, and does at least 100 MB a
   second on an ordinary laptop. A file it can't read is named, and counts as not checked, never as clean. It follows no link out of the places it was given.
6. **L6** Exit code 0: nothing found and everything read. 1: found. 2: something couldn't be read.
7. **L7** What to do is said once, at the end: replace the key at its provider, since deleting the file doesn't take back what was sent to a model, then `mi secrets rotate` or `mi secrets add`. For a
   key in an MCP config, also what puts it behind mi. For the kinds that have one, the provider's page where a key is replaced, checked to exist.
8. **L8** It changes nothing: no file is edited, deleted or moved, no log has a path or a kind, and nothing leaves the machine. It isn't an MCP tool.

**(As built, 2026-12-30.)** `keyshapes.py` has the formats, `agentfiles.py` the places, `scanning.py` the reading and `scancli.py` the
command. L1 to L8 hold, with these choices:

- **L2:** the chats of Cursor and Windsurf aren't among the places: no page of theirs says where they are, and neither program is on the
  Mac this was built on. The guide says so, and how to name the folder. Added: the logs of Claude Desktop's MCP servers, Claude Code's
  copies of files it edited, and Codex's and opencode's databases, read as plain bytes.
- **L3:** GitHub's fine-grained tokens have no documented checksum, so only their form is checked. An AWS key counts when its secret
  is there: the id alone is no secret. By its name in a config file, a value is given as "token, by its name" and not with the name as
  written, since that is somebody else's text. A value there needs a digit or a sign in it.
- **L5:** Codex packs its older transcripts with zstd, which Python reads from 3.14 on. With an older one they are named as not checked, with the
  command that reads them. Archives and PDFs are named too. Pictures are only counted, or no run would ever end with 0. Measured: 500 MB in 3.0 s of
  processor time and 60 MB of memory. By the clock it took 10 to 13 s, on a Mac with a load of 475, so 100 MB a second by the
  clock was **not** seen, and is what the processor time suggests for an idle one.
- **L6:** a key found and a file that couldn't be read is 1, and both are said.

## Part 2: hide a key that a command prints (Claude Code, off until turned on)

As designed in [validated-gaps D3](../validated-gaps/spec.md): R3.1 to R3.5 hold.

1. **H1** `mi hook on` prints what goes into Claude Code's settings and, after a yes at the terminal, writes it to the **user's** settings, keeping a copy of the file beside it and everything else in it as it was. `mi hook off` takes out exactly
   that. `mi hook status`. mi never turns it on by itself.
2. **H2** `mi hook claude-code` is what Claude Code runs after a tool. It uses L3's known formats and private-key blocks, and labelled values with `labelled_key`. It reads no store and no config of mi's that has a secret. It ends within 200 ms for an
   answer of 100 KB, Python's own start included, or its cost is said in the docs.
3. **H3** What it doesn't cover is in its own output of `on` and in the docs: a command that fails, if Claude Code still doesn't pass those through a hook (check with the version installed), a key in no known form, other agents. It is described as catching accidents.

**(As built, 2026-12-30.)** `hooking.py` is the hook and `hookcli.py` the commands. Tried with Claude Code 2.1.355, with a made-up GitHub token and one run per
case:

| Case | Claude's answer | The transcript | Beside it |
|---|---|---|---|
| a command that works | `[REDACTED]` | no key | |
| the same with no hook | the key | the key, 3 times | |
| a command that fails | **the key** | **the key, 3 times** | |
| 80 KB of output | `[REDACTED]` | no key | **the key, in `tool-results`** |
| a file, with Read | `[REDACTED]` | no key | |

- **H1:** `off` needs a terminal too, or an agent could turn the hook off by asking mi. Settings that aren't plain JSON, have a name twice, or
  change while the question is open are left alone.
- **H2:** 0.06 to 0.08 s of processor time for 100 KB with an installed `mi`, Python's start included. That needed an entry point of its own
  (`start.py`), since `cli.py` alone takes 0.15 s to import. Through `uvx` it is 0.26 s, over the 200 ms, and both the guide and `on` say so.
- **Added:** Claude is told that `[REDACTED]` is mi's and not in the file. Without that it said the file really had that word, and could have
  written it over the key. With it, it checked, and said the file has something else there.
- **Not done:** telling the user when a *failing* command printed a key (a second hook, on `PostToolUseFailure`, could say so though it can't hide it).

**(After an independent review, 2026-12-30.)** It rejected the first version with seven findings. All seven held, each now with a test:

- **A text made to be slow could get a key past the hook,** which has 10 seconds: a run of backslashes after a private key's first line took the square of its length.
  Every repeat in `keyshapes.py` now has a limit, and a test holds new patterns to that. The hook had the same fault in the
  pattern for labels it takes from `scrub.py` (`<token><token>...`). It now limits that one itself. **`scrub.py` still has it.**
- **A place that nobody may look into** counted as not there. It is named, and so is a config file too big to go by names (32 MB).
- **A private key in a diff** was missed after a `-`, and counted as another key after a `+`.
- **Settings that aren't UTF-8** stopped `mi uninstall`. **`on`** said it was on where `disableAllHooks` was set.
- **MCP tools and WebFetch** went past the hook, and the threat model said otherwise. They are now covered, by what Claude Code's documentation says, and not tried. All three texts
  name the tools.

## Not in it

- **Taking keys out of old transcripts.** Editing another program's files can break them, and the key has to be replaced anyway.
- **Asking providers whether a found key still works.** That would send somebody's key somewhere they didn't say.
- **Blocking a pasted prompt (D4).** Weak demand: one person says Claude itself already warns.

## Decisions taken for the operator

| Choice | Default taken | Instead | To undo |
|---|---|---|---|
| May an agent run `mi scan`? | Yes: it shows no value. Which files hold keys is something it could find by itself | Terminal only | one check in the CLI |
| Shell history (`~/.zsh_history`) | Not looked at by default, `mi scan ~/.zsh_history` does | Add it | the list of places |
| The hook | Off until `mi hook on` | On with the plugin | none needed |
