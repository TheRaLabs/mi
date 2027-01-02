# Access to a key that ends by itself, and one command that turns every key off

**Date:** 2027-01-02 · **Status:** being built on `claude/timed-access`. The user asked for it to go on without them; the choices made are
under "Decisions", each with its alternative. It only ever narrows what an agent can do.

## The problem

A key in mi works at any hour, for as long as it is in the config. Nobody is at the router at three in the morning but the agent's key is.
And when something looks wrong there is no one thing to do: the user has to quit every agent, or edit the config entry by entry.

**Who built it themselves**, December 2026: [SSH certificates for 4 hours, and a router that is off until it is switched on for 4](https://www.reddit.com/r/homelab/comments/1yvfygf/),
[an approval with a timer, and a kill switch](https://www.reddit.com/r/selfhosted/comments/1yswia4/comment/19urzjgvj528w/),
[keys in tiers, unlocked for a while](https://www.reddit.com/r/devops/comments/1ywf81n/), [a free tool with timed approvals](https://www.reddit.com/r/mcp/comments/1yuyvld/).
None of them asked for mi, so this is a lead and not proof.

**The case against it.** A token that the provider itself ends after an hour is stronger: it ends for a thief too. The docs say so first. And
an agent with an open shell runs as the user, and can undo anything here, as it can edit the config.

## What it does

```toml
[secrets.router]
locked = true        # can't be used until you run `mi allow router`, and then for an hour
```

```bash
mi allow router --for 4h     # asks you, in a dialog
mi lock --all                # everything off, at once, in every mi that is running
```

1. **T1 `locked = true`** is a setting of a secret, an env file (all of it), a database, a mailbox, a command and an MCP server. What has it
   can't be used while it isn't open. Neither can what needs it: a command whose key is locked, a mailbox whose password is, a sign-in whose
   `client_secret` is.
2. **T2 `mi allow NAME… --for 4h`** opens it: `30m` or `4h`, from one minute to 24 hours, and an hour when left out. It ends by itself: at its time,
   when the computer starts again, and when its clock is set to another time. So whatever is done to the clock, it is never open for more than a
   minute longer than was said. A second `mi allow` for the same name puts its end in the place of the first one's.
   *The rule:* `open.json` has for each: the time it was opened, for how many seconds, when the computer had started, which is that time less the
   seconds since (a clock that goes on during sleep: `CLOCK_BOOTTIME` on Linux), and the system's own name for that start (Linux's `boot_id`, macOS's `kern.bootsessionuuid`,
   Windows's count of starts). It is open while that name is the same, the start of the computer, worked out again in the same way, is the same to
   within 60 seconds, and fewer seconds have passed than were given. A restart changes the name, since two can be seconds apart, and a changed clock moves the start.
   Where the system has no such name, the start may differ by 2 seconds and not 60: no restart is that fast. More than 24 hours in the file is an error (T9).
3. **T3 `mi lock NAME…`** ends it early. Locking never asks anything.
4. **T4 `mi lock --all`** turns off everything that mi has for an agent, with `locked` or without, until `mi allow --all`. It works with a config
   that can't be read, and needs no other file or lock. After `mi allow --all` nothing that has `locked = true` is open: each needs its own `mi allow`.
5. **T5 `mi allow`** alone lists what is locked, and what is open until when.
6. **T6 Only the user opens.** `mi allow` asks in the OS dialog that mi's other questions have. It names what will be open and for how long, and says to
   refuse if it wasn't the reader who typed the command. No answer is a no. Where no dialog can be shown (a server, SSH), it asks at the
   terminal, and refuses where there is none. There is no MCP tool and no HTTP address for it.
7. **T7 One rule, asked first and last.** `Uses.may` decides, for every caller.
   - *First:* before a question is asked or a value is read, so that nobody is asked about what it would refuse.
   - *Last:* in `Uses.start`, since no key leaves mi without a line in the record of uses (G11), and again after whatever wait comes between that line and the moment it
     leaves: a request once its server is there and before it gets a byte of it, with a key or without, at each hop of a redirect; a program right before it starts; a query
     once mi has signed in; an env file before it is written.
   Below is every path, and what stops it.
8. **T8 In the middle of a run,** the next request isn't sent. One is on its way from its first byte on. What is, isn't taken back: its answer still comes, and a command
   that runs goes on to its end (`timeout_seconds`, at most ten minutes). A program that `mi attach` started has the key for as long as it runs. So mi stops it within seconds
   when its time is over or everything is locked, whether the agent reads what it is sent or not: asked with SIGTERM, and killed a second later. Then the agent is told.
9. **T9 An error counts as locked.** Which keys are open is a file of its own in mi's state folder (`open.json`, 0600): names and times. If it can't
   be read, isn't what mi wrote, or others can read it, what has `locked = true` is locked. The lock of all is another file, `locked`, whose being there is all
   it says. If mi can't tell whether it is there, everything is locked.
10. **T10 An agent hears** `needs_user` with `locked`: what is locked, and the exact command that the user types. A client (G12) hears no name that isn't its own.
11. **T11** `list_secrets` says of each entry that it has (MCP servers aren't in it) `locked`, or `open_until`. `health` and `mi doctor` say when everything is locked, and `mi doctor` what is locked and open.
12. **T12** An mi without this refuses a config with `locked`, as any setting it doesn't know.

### Every path that uses a key

Found from the code: each caller of `SecretBroker.get` and `env_file`, of a store's `fetch`, and of `Uses.start`.

| Path | What stops it |
|---|---|
| `call_api`; `http_request`, `inspect_form`, `fill_form` of a task; each redirect; a later request of a task that has used the key and doesn't carry it; one with no key, when everything is locked | `web.prepare` first, `Uses.start`, and last `web._send` (`leaving`) |
| `check_secret` | the same |
| a swap for a token (app, service account, client credentials, refresh token), and a sign-in of `mi secrets login` | the broker first, `Uses.start`, and last `exchange._send` (`leaving`, before its note says that the value went). A token that mi has already is sent as the key's, so the row above stops it |
| `mi with` | before the command starts, then as `call_api`, for each request |
| `mi attach`, a program; `mi servers check` | at its start, at each request of the agent's, and once a second |
| `mi attach`, a server at an address | the same for each message, and as `call_api` |
| `call_command`, `run_command`, a command over SSH; a key by `env`, by `stdin` or as an env file; one that gets no key at all | `RunCommand.run` first, then `_recorded` right before the program starts, and after the wait for a place (`check_unchanged`) |
| `query_db`, `mi databases check` | before the dialog, `Uses.start`, once the server is there and before it is told anything, and last once signed in |
| `read_mail`, `draft_mail`, `mi mail check` | before the dialog, `Uses.start`, before and after signing in, and last before a draft leaves |
| a plugin, `read_secret` (direct mode) | the broker |
| `envfile_keys`, `_set`, `_fill`, `_copy`, `_move`, `_compare`, and the same of a task, on the file of a locked entry or the one a locked `dotenv://` secret names | `_ask_entries`, which every one of them passes before it reads a file, and again after each question, before it reads a value or writes |
| `mi serve`, and a client of it | the same operations, so the same checks |
| `run_task`, `request_secret`, when everything is locked | at once: no model is started, and no dialog opens |

**Not a use,** so not stopped: what the user does to a key in a terminal (`mi secrets add`, `rotate`, `remove`, `test` with no URL, `mi scan --key`, `mi envfile`). Whoever locks
everything because a key got out has to be able to replace it.

## What it doesn't do

- **Stop a program that runs as you.** It can write `open.json`, take `locked` away or edit the config. `mi allow` asks in a dialog so that an
  agent which merely runs the command gets nowhere; one that sets out to get past mi does.
- **End a key at its provider,** as a short-lived token does.
- **Reach an mi that is older.** One that was running before the update knows neither file, so agents have to be restarted once after it.
- **Keep an agent out of a file.** An env file is plain text, and `locked` is about mi's use of it.

## Decisions

| # | Chosen | Instead of | Why | To undo |
|---|---|---|---|---|
| 1 | A restart or a changed clock ends it | It goes on until its time | After either, no clock can say how long it was. Ending early costs one command | One function |
| 2 | The lock of all is a file that is there or not | A field in `open.json` | It has to work when that file is broken, its lock is held or the config can't be read | One function |
| 3 | `mi lock NAME` is for what has `locked = true`, and says so for anything else | Any key could be locked by hand | Every key would then depend on reading one more file | Add a list to `open.json` |
| 4 | An attached program is stopped when its time is over | It runs on, and mi passes nothing to it | It holds the key, and can use it without being asked | One condition |
| 5 | A running command isn't stopped | Kill it | Half a deploy is worse than a whole one, and it ends within ten minutes | One condition |
| 6 | With no dialog, a terminal is asked | Refuse there | The people who asked run servers over SSH | One condition |
| 7 | A name opens all that is locked by that name | `mi allow commands.github` | A server and its key are often both `github`. The question names each | Add the longer form |
| 8 | An env file is locked whole | Key by key | Commands and copies take whole files | A setting of a key |
| 9 | The user's `mi envfile` isn't locked | It is | See "Not a use" | One argument |
| 10 | `locked = true` that is new in the config holds from the next call on, as every change there does. A task that is running (at most `task_seconds`) keeps the config it began with | Read the config before each request of a task | One rule for all settings. `mi lock --all` stops a task too, and so does `mi lock NAME` for what was `locked` before | One condition |
| 11 | No setting for the longest or the usual time | `[limits] allow_hours` | Nobody asked | Add it |

## Left out

Keys that open at set hours, an approval for each agent apart, `mi secrets add --locked`, a record of who opened what. Each is its own request.

## Order, and proof

`locking.py` (the two files and the rule) → `config.py` → `uses.py` and the paths in the table's order → `lockcli.py` → what `list_secrets`, `health` and `mi doctor` say → docs.

- A test for each of T1 to T12 and for each row of the table, through the dispatcher or the command line, with a local server, and each check taken out
  once to see a test fail.
- For real, with a stand-in for the dialog on `PATH`: two `mi mcp`, `mi with` in a loop, `mi attach` with a program and `mi serve` at once, over MCP
  against a local server, with `mi lock --all` in the middle.
