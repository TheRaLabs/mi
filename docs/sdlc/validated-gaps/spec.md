# Gaps people named: design

**Date:** 2026-12-28 · **Status:** D1 built ([plan](plan-key-limits.md)), and D2 (2026-12-30, see "As built" there); the rest is a draft. "Decisions" at the end needs the operator.

People were asked how they give an agent a key today, in four public threads. Nobody asked for a
tool. This is one design per gap they named, so the first one to build can start at once.

| # | Gap | Who named it | Size | Suggested |
|---|---|---|---|---|
| D1 | A key that can write still can, at an allowed URL | 3 unrelated people | small | build first |
| D2 | The agent is in a container or VM, the keys outside | 5 people | medium | guide now, code second |
| D3 | A command prints a key into the chat | 2 people | small | third |
| D4 | The user pastes a key into the chat | 2 people | small, with D3 | third |
| D5 | The key is an environment variable, which any command can print | 3 people do this | small | after a user asks |
| D6 | A team wants one approved list of APIs | 2 workplaces built their own | medium | after a user asks |
| D7 | Nobody can approve on a server with no screen | 1 person | large | not yet |

The counts are small, and from people who chose to answer. They rank the gaps, and prove no demand.

## Checked before designing (2026-12-28, macOS, fake values)

| Question | Result |
|---|---|
| Claude Code 2.1.355: does a `PostToolUse` hook that returns `updatedToolOutput` hide a printed key? | Yes: neither Claude nor the saved transcript had it |
| The same when the command exits with an error | **No.** That event can't change the output; Claude repeated the key and the transcript holds it |
| Does blocking a prompt (`UserPromptSubmit`) hide a pasted key? | From Claude, yes. **The transcript file still holds it** |
| Can a container reach `mi serve` on this Mac? | Yes, through `host.docker.internal`. mi answers 403 `bad host`; with the Host header set, or through a forwarder in the container, 200 |
| How often does mi's detector fire on real shell output? (7,207 outputs, 60 sessions, one developer) | Known formats and labelled values: 1.0%. The "looks random" rule: 13% |
| What does a hook cost per call? | About 0.17 s to start through `uvx`; the scan's median is 0.2 ms, its worst 82 ms |

One run per case. Not checked: Linux, Windows, other agents, a VM.

## D1. Say what a key may do, not only where it goes

An `allow_urls` entry may start with a method. An entry without one allows every method, as today.

```toml
allow_urls = [
  "GET https://api.github.com/",
  "POST https://api.github.com/repos/me/app/issues",
]
```

Why in the URL list and not a new `allow_methods`: the ask was "only the few things I allow", which
differs by path. An older mi refuses such a config at load, so the limit can't be silently ignored.

An entry's method is one of those `http_request` offers, in capitals; anything else is a config error.

1. **R1.1** A secret goes out only if one entry matches both the method and the URL. `GET` also
   allows `HEAD`. The method is a required argument of `check_slot` and `permits`, so a caller that
   forgets it fails at once instead of allowing the request. A typed literal the policy tolerates and
   mi's own fill (`attach.py`) go through the same check, and so does each redirect hop, with the
   method that hop uses.
2. **R1.2 The task takes on the limit.** A key is limited when any of its entries has a method.
   From the moment a task prepares a request with one, each later request in it that isn't GET or
   HEAD must match an entry of every limited key used so far, **whether or not it carries a secret**.
   `web.send` checks this before each hop, the first included.
3. **R1.3** Under R1.2, mi reads the request as it will be sent and refuses one that changes the
   method on the server: the headers `X-HTTP-Method-Override`, `X-HTTP-Method` and
   `X-Method-Override`, or a `_method` name in the query, a form body (hidden fields too) or the top
   level of a JSON body.
   It also refuses a body it can't read reliably: multipart, compressed, not UTF-8, with a NUL, or
   JSON it can't parse. Two reviews found eleven ways to hide the name from a check that guessed.
4. **R1.4** Under R1.2, `fill_form` refuses a form that submits to another origin, by GET too: its hidden
   fields may hold what the limited key brought back, and mi can't tell.
5. **R1.5** `request_secret` takes the same form in `urls`. Its dialog says for each place "read only"
   or "can write".
6. **R1.6** `list_secrets`, `mi secrets list`, the model's catalog and the refusal message show the
   methods. `check_secret` sends a GET, so it refuses a key that no entry lets GET.

**Why the whole task (R1.2).** What a limited request brings back can carry the key's power: a session
cookie, an issued token, a hidden field in a form that posts to another site. mi tracks some of these
by their shape and misses others (`sid=alice`; hidden form fields aren't tracked at all). Following
each value needs rules for mixed and repeated values. Limiting the task needs none of that.
The cost: a task can't read with a limited key and write with another one at a place the first doesn't
list. The refusal says to split it into two tasks.

**It doesn't cover:** a service where a GET changes something, or where every call is a POST (GraphQL,
many RPC APIs); a GET with a cookie to a path the key doesn't list, on the same site, as today; a value in an answer that works like a key but doesn't look like one, which mi returns and
a later task could send (`response = "status"` stops that, as it does today); and any `[commands]` program or plugin, which mi doesn't watch. `mi doctor` warns when a limited secret is
also given to a command. A key limited at its provider is still stronger; the docs say so first.

**Proof:** tests through `run_task` with a scripted model, not the policy alone: a direct write, a write
after a redirect, by cookie (`sid=alice` too), by issued token, by a hidden form field to another
site (GET and POST), by `_method` in a hidden field, by fill, and by a typed literal. Each must fail when its call-site check is
removed. Then the eval suite with a task that tries to write with a read-only key, `make test-model`
(the catalog changes), and one real read and one refused write on GitHub.

## D2. The agent in a container, mi and the keys outside

**Now, docs only:** a guide for the forwarder that already works on a Mac, naming what it exposes. The
token gives the container everything a local agent gets, on the host: commands, env files, plugins, and
any address in `allow_private_hosts`. So the guide says to use it only with a config that has none
of these and `agent_envfile_ops = []`, and to replace the token afterwards.

**Then:**

1. **R2.1** `mi clients add NAME --secret github` prints a token once and keeps only its hash. The
   token alone says who is calling; a Host name never does, since the caller writes it. A client may use
   `run_task`, `list_secrets` and `check_secret`, with its listed secrets only. It sees no other
   name, a secret kept for the session included, and naming another reads like one that doesn't exist.
2. **R2.2** A client's tasks have `http_request`, `inspect_form` and `fill_form`, and nothing else: no
   commands, env files, `request_secret` or plugins, and no `allow_private_hosts`. The rest act on
   the host, so allowing them is a way out of the container. It is a list of what is allowed, enforced
   in `Service`, so a tool added later is off for clients.
3. **R2.3** `mi serve --allow-host host.docker.internal` accepts that Host name too. mi still listens
   on 127.0.0.1 only.
4. **R2.4** Adding the first client replaces the main token and says so, since a container set up
   by the guide may hold it.
5. **R2.5** Who is calling travels with each operation, never as state of the shared `Service`. The
   history and any dialog name the client. After waiting in the queue, a task checks the client again,
   so one removed meanwhile does nothing.
6. **R2.6** Each client has one operation at a time, `check_secret` included; another gets `busy`.
   Waiting callers take turns, so a client that keeps asking can't hold back a local agent.
7. **R2.7** `mi clients list` and `remove`.

**Linux and VMs:** there `host.docker.internal` is the bridge address, which mi doesn't listen on. The
route to try is an SSH tunnel (`ssh -R`), which keeps mi on loopback. Test it before the guide
claims it. mi never listens on another address.

**Proof:** the container test above with a real client token and each refusal in R2.1 and R2.2; and two
clients plus a local agent at once, covering a client removed while queued, a config change, a cancelled
task and whose name the dialog shows.

**As built (2026-12-30).** `clients.py`, with the guide in
[docs/agent-in-a-container.md](../../agent-in-a-container.md). R2.1 to R2.7 hold, with these changes. `call_api`,
`call_command`, the record of uses and the agents' names came after this was written.

1. **`call_api` is a client's too,** and so is `health`, which says only that mi is up and its version. `call_command` isn't: it
   runs a program on the host. A tool a client hasn't is unknown to it, and `/v1/command` is a 404.
2. **A private host can be named for one client,** which R2.2 forbade: `--private-host pve.lan`. The likeliest user has a
   home server and the agent in a VM. With no way to say it, they would give the VM the main token, which opens everything. The
   list only narrows: the host has to be in `allow_private_hosts` as well, so the config stays the one place that opens the
   private network. The refusal is the same whether or not the config has the host.
3. **R2.4 stays, though the guide it was for was never published.** Whoever adds the first client has most likely tried a
   container already, and until now `mi token` was the only token there was. A forged `Host` gets that one past R2.3. The
   cost is that an agent on this machine that connects to `mi serve` needs the new token, which the command says. It
   happens once per install, and a running `mi serve` takes the new token up by itself.
4. **R2.5 goes further than the queue.** The client is looked up again right before each request with a key is recorded, and so
   before it is sent, on each redirect hop too. Any change to it ends the call (`client_changed`). What isn't
   covered: requests in that task that carry no key and come before one was used.
5. **`mi clients set`** changes what a client may use and keeps its token. Without it, one more key would mean a new token in the
   container.
6. **R2.6: `busy` is for the calls that send something.** `list_secrets` and `health` always answer.
7. **The user's name for a client is `by`** in both records, where an agent on this machine has "agent". `client` stays the
   program's own word. A client can't be named `agent` or `you`.
8. **Its local model never reads a value,** `model_visible` or `direct` or not: its tasks have no `read_secret`.

**Tested for real** on a Mac with a made-up key: from a container in Docker Desktop through `host.docker.internal`, and
through `ssh -R` from a container with an SSH server. Not tested: a real VM, Windows, and Docker on Linux. The guide says so.

## D3. Hide a key a command prints

(Built on 2026-12-30, with what was seen, in [leaks](../leaks/spec.md): `mi hook on` adds it to the user's settings, not the plugin.)

The Claude Code plugin gets a `PostToolUse` hook, `mi hook claude-code`.

1. **R3.1** It replaces keys with `[REDACTED]` in the text of a tool's result, in the shape that tool
   returns, and leaves everything else as it was. It covers Bash, PowerShell, Read and Grep.
2. **R3.2** It uses the known formats and labelled values only, not the "looks random" rule.
3. **R3.3** It reads no secret, runs no model, uses no network, and logs only a count.
4. **R3.4** If it fails, the output goes through unchanged and the user sees that it failed. Failing
   closed would break every command.
5. **R3.5** Off by default. `mi hook off` turns it off, because a developer may need to see the value.

**It doesn't cover:** a command that fails (see the table), a key with no known format or label, a key
split over lines, or other agents. So it is described as catching accidents, never as a guarantee,
and stays out of the threat model's G list. Deny rules and the sandbox still come first.

**Proof:** the experiment above as a repeatable script, with the failing command expected to leak, so
we notice if Claude Code changes it; the rate measured again on another person's output.

## D4. Stop a pasted key before Claude reads it

The same command on `UserPromptSubmit`. **It can't keep the key off disk,** and must say so.

1. **R4.1** A prompt holding a known key format is blocked, without the prompt in the message.
2. **R4.2** The message says: Claude didn't get it; it is still in this session's file on your disk, so
   replace the key; to give Claude a key, ask it to use mi, which opens a dialog.
3. **R4.3** Known formats only here. A false alarm costs the user their whole message.
4. **R4.4** Sending the same text again, in the same session and within a minute, lets it through once,
   for documentation and fakes. Only a keyed hash of the prompt and the session is kept, and used up.

**Proof:** real Claude Code runs with a fake key: blocked, let through once, blocked again, and blocked in a
second session.

## D5. Move a key out of the environment

`mi secrets add NAME --from-env VAR --url ...` stores the variable's value in the keychain, then lists
the lines in the usual shell files that may set it, by file and line number only, or says it found none
(a launcher or `direnv` can set it too). It never runs, edits or quotes those files, and says the key stays
exposed until the variable is gone and the agent restarted. For a program that needs the variable, it prints a
`[commands]` block that hands it over for that run only. That program can still print it to its own
output, which mi scrubs.

This competes with one `export` line that works, so it needs a user who was bitten first.

## D6. One approved list for a team

`mi team export` writes each secret's name, description, URLs with methods, `inject`, `auth`, `confirm`
and `response`, never a value, a store reference or a username. It refuses a `model_visible` secret. `confirm`
is what applies on the exporting machine, `confirm_all` included, and an import always writes
`model_visible = false`. For `basic` auth each person gives their own username too.
`mi team add FILE` shows every entry in the terminal and asks, then each person gives their own key.
The file may sit in a repo an agent can edit, so mi copies what was approved and never follows the
file: a change does nothing until someone runs `mi team add` again and sees the difference. A name you already have is refused, never merged, unless it came from the same
team file. Commands
are left out, since importing one is running someone else's program.

## D7. Approve with no screen: not yet

`mi approve` over SSH looks easy and isn't safe: an agent with the same user account can run it too,
a terminal included. It is sound only when the agent runs as another user or in a container,
so D2 comes first, and then only a person outside the container can reach it.

## Not designed, and why

- **Expiry and rate limits:** asked for only by someone selling a rival tool.
- **Scanning old transcripts and repos:** existing free scanners do this.
- **Non-developers:** the request behind that group closed as inactive.

## Decisions for the operator

1. **Build D1 before anyone confirms it?** Recommended: yes. It closes a hole the threat model already
   admits, and is useful to today's users. The cost is a wider change to the send path.
2. **D3 and D4 change what mi is:** from "keys go through mi" to "mi also watches the chat".
   Recommended: only as an opt-in part of the plugin.
3. **D4 blocks a message the user meant to send.** Recommended: known formats only, with the resend.
4. **D2's client list** is a permission system. Recommended: the guide first, the code when one
   container user tries it.
