# Gaps people named: design

**Date:** 2026-12-28 · **Status:** draft, nothing built. "Decisions" at the end needs the operator.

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

1. **R1.1** A secret goes out only if one entry matches both the method and the URL. `GET` also
   allows `HEAD`. The method is a required argument of `check_slot` and `permits`, so a caller that
   forgets it fails at once instead of allowing the request.
2. **R1.2** It is checked again on each redirect hop, with the method that hop will use.
3. **R1.3** What a limited request gets back is no stronger than the key: an issued handle and a
   credential cookie carry the methods and paths of the secret that produced them. The cookie jar
   sends cookies on every request to an origin, so it must ask the policy too. Today it doesn't.
4. **R1.4** A literal value the policy tolerates, and mi's own fill (`attach.py`), follow the same rule.
5. **R1.5** With a limited secret, mi refuses headers that change the method on the server
   (`X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`) and a `_method` field in the
   query or body.
6. **R1.6** `request_secret` takes the same form in `urls`. Its dialog says for each place "read only"
   or "can change things there".
7. **R1.7** `list_secrets`, `mi secrets list`, the model's catalog and the refusal message show the
   methods. `check_secret` sends a GET, so it refuses a key that no entry lets GET.

**It doesn't cover:** a service where a GET changes something, or where every call is a POST (GraphQL,
many RPC APIs), and any `[commands]` program, which gets the bare value. `mi doctor` warns when a
limited secret is also given to a command. A key limited at its provider is still stronger; the docs
say so first.

**Proof:** a policy test for each of R1.1 to R1.5 that fails when its check is removed; the eval suite
with a task that tries to write with a read-only key; one real read and one refused write on GitHub.

## D2. The agent in a container, mi and the keys outside

**Now, docs only:** a guide for the forwarder that already works on a Mac, naming what it exposes. The
token gives the container everything a local agent gets, commands and env files included, and
those act on the host. So the guide says to use it only with a config that has neither.

**Then:**

1. **R2.1** `mi clients add NAME --secret github` prints a token once and keeps only its hash. A
   client may use `run_task`, `list_secrets` and `check_secret`, with its listed secrets only. It
   sees no other name, and naming another reads like a name that doesn't exist.
2. **R2.2** A client can't run `[commands]`, use the `envfile_*` tools or task tools that do the same,
   or call `request_secret`. They act on the host, so allowing them is a way out of the container.
   Enforced in `Service`, not by hiding tools.
3. **R2.3** `mi serve --allow-host host.docker.internal` accepts that Host name and no other. mi
   still listens on 127.0.0.1 only. The main token is refused under an added name.
4. **R2.4** A dialog a client causes names the client.
5. **R2.5** `mi clients list` and `remove`; a removed one is refused at its next request.
6. **R2.6** One client can't starve the rest: one queued task per client.

**Linux and VMs:** there `host.docker.internal` is the bridge address, which mi doesn't listen on. The
route to try is an SSH tunnel (`ssh -R`), which keeps mi on loopback. Test it before the guide
claims it. mi never listens on another address.

**Proof:** the container test above against a real client token, with each refusal in R2.1 to R2.3.

## D3. Hide a key a command prints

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
4. **R4.4** Sending the same text again within a minute lets it through, for documentation and fakes. Only
   a keyed hash of the prompt is kept for that.

**Proof:** a real `claude -p` run with a fake key, blocked and then let through.

## D5. Move a key out of the environment

`mi secrets add NAME --from-env VAR --url ...` stores the variable's value in the keychain, then says
which shell file sets it, by name and line. It never edits that file, and says the key stays exposed until
the line is gone and the agent restarted. For a program that needs the variable, it prints a
`[commands]` block that hands it over for that run only. That program can still print it to its own
output, which mi scrubs.

This competes with one `export` line that works, so it needs a user who was bitten first.

## D6. One approved list for a team

`mi team export` writes names, URLs with methods and descriptions, never a value or a store reference.
`mi team add FILE` shows every entry in the terminal and asks, then each person gives their own key.
The file may sit in a repo an agent can edit, so mi copies what was approved and never follows the
file: a change does nothing until someone runs `mi team add` again and sees the difference. Commands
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
