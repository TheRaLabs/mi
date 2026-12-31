# Another MCP server, with a key that mi holds

**Date:** 2026-12-30 · **Status:** being built, in an unattended run the operator asked for. Defaults taken
without them are under "Decisions".

## Problem

An agent uses other MCP servers beside mi: GitHub's, Notion's, a database's. Their keys sit in plain text in
the agent's own config (`.mcp.json`, `~/.claude.json`, `config.toml`), where the agent can read them, and where
a team can't commit the file. This was the most asked thing in the trackers read on 2026-12-30:

- a file that can be shared, with no key in it, for servers over HTTP too
  ([claude-code#28942](https://github.com/anthropics/claude-code/issues/28942), 20 reactions);
- a key from 1Password or the keychain in place of the text
  ([claude-code#23642](https://github.com/anthropics/claude-code/issues/23642), 26;
  [opencode#12710](https://github.com/anomalyco/opencode/issues/12710), 18;
  [claude-code#73582](https://github.com/anthropics/claude-code/issues/73582), 14;
  [openclaw#76493](https://github.com/openclaw/openclaw/issues/76493), 8;
  [codex#24401](https://github.com/openai/codex/issues/24401), 11).

Today people wrap the server in `op run` or `sh -c "$(op read …)"`. That gives the server its key too, but
nothing takes the key out of what the server answers, limits which of its tools the agent gets, or
records what was called.

## What it is

`mi attach NAME` is an MCP server over stdio that the agent's config names in place of the real one. It starts
or calls the real one with the key, and passes the messages on.

```json
{ "mcpServers": { "github": { "command": "uvx", "args": ["mi-subagent", "attach", "github"] } } }
```

## Part 1: a server that is a program

1. **M1** `[mcp_servers.NAME]` with `path` (absolute), `args` (fixed), `env` (variable to secret name, as a command's), `set_env`
   (variable to plain text, for settings that aren't secret), `pass_env`, `real_home`, `description`, `allow_tools` and
   `deny_tools`. NAME follows the rule for a command's. An older mi refuses a config that has one.
2. **M2** The program gets what a `[commands]` program gets and nothing else of mi's environment: `PATH` is its own
   folder and the system's, the working folder is a new empty one (a project's `.npmrc` or `node_modules` must
   not decide what runs with the key), and `HOME` is an empty one unless `real_home = true`. No shell. It gets a process group of its own.
   `set_env` can't name a variable that `env` or mi sets.
3. **M3** Keys come from the broker, once, at the start. `confirm` on a key asks at the start, before anything is fetched, and
   a no ends `mi attach` with an MCP error that says so, not with silence. A key with an `exchange` is a config error here, as it is for a
   command: the token would end while the server runs. What `mi doctor` says about a limited key that a command gets, it says here too.
4. **M4** Messages pass one by one. From the server, each is read as JSON, and every key this server was given is
   taken out of its texts and names, in every form the scrubber knows. A message with none in it goes on **byte for byte** as it
   came: numbers and order mustn't change. The rule that takes out what only looks like a key is off here,
   since it would break page cursors and pictures. A line that isn't JSON doesn't reach the agent; it goes to stderr, scrubbed.
   stderr is passed on line by line, scrubbed.
5. **M5** `allow_tools` and `deny_tools` are patterns with the meaning of `allow_args` and `deny_args`. A tool that isn't allowed is left out
   of `tools/list`, and a `tools/call` for it is answered by mi and never reaches the server, whatever the list said. In a batch
   too. A request that mi can't read (no JSON, a name that isn't text, a member twice) isn't passed on.
6. **M6** The record of uses gets a line for the start, with the keys, and one for each `tools/call`: the server's name and
   the tool's, never an argument. No record, no call, as everywhere. `mi history --uses` shows them. `client` is
   what the agent said in `initialize`.
7. **M7** When the agent closes stdin, mi closes the server's, gives it 5 seconds, and kills its process group. When the server ends,
   what it wrote is passed on first, then mi ends with its exit code. SIGTERM and Ctrl-C do the same. Nothing is left running.
   A message has no size limit of its own below 64 MB, and a slow reader slows the writer and fills no memory.
8. **M8** `mi servers add NAME [--env VAR=SECRET]... [--set VAR=TEXT]... [--allow-tool PATTERN]... -- PROGRAM ARGS...` finds the program's absolute path,
   writes the block, and prints the line for each agent `mi mcp-config` knows. It refuses a key typed as text: something in `--set` or
   ARGS that looks like one gets the command that stores it instead. `mi servers list`, `check NAME` (starts it, says hello, lists its tools and which
   the agent gets, then stops it) and `remove`.
9. **M9** `mi doctor` lists them and says when a program is gone. It starts none.
10. **M10** It works before `mi init`: no model is involved. A client in a container (`mi clients`) gets none of this.

**(As built.)** What the list above left open, or said in another way:

- **M3** The server starts at the agent's first message, not before. That message says who the agent is, which the record of the
  start has, and an agent that says nothing opens no dialog. The error is the answer to the first thing the agent asks, and then
  `mi attach` ends with exit code 1.
- **M4** A key of several lines is also taken out line by line, since stderr goes on by lines. An answer keeps the id the agent gave
  it, even if a key is that number: without it the agent would wait for good.
- **M5** "Can't read" is wide on purpose, since the server's parser isn't mi's. Not passed on: a member twice in any object; a member of the
  message or of a call's `params` that is a known name in other letters (Go reads `Method` as `method`) or isn't plain ASCII;
  a method or tool name with odd characters; a carriage return inside a message (Python's text streams end a line there, and
  would find another message after it); an encoding other than UTF-8; `NaN`; an id that is neither text nor a number.
- **M5** A batch goes on whole or not at all, because mi passes on only bytes that it was given. Each request in it gets the error.
- **M5** The config is read again at each request. The rules for the tools are those it has then. If anything else of the server's entry or of
  its keys changed, or the file can't be read, no request goes on until the agent connects again.
- **M6** A call's line ends as `answered`, `error`, `cancelled` or `no_answer`. A server with no key is recorded too.
- **M7** After the 5 seconds comes SIGTERM and, a second later, SIGKILL: `docker run` ends its container only on the first. A signal to
  mi is passed on as SIGTERM at once, and a second one doesn't wait, since agents that send signals kill mi soon after.
  When the server ends, each request it hadn't answered gets an error with its exit code. A message of the server over 64 MB ends the
  server: nobody could answer that request any more.
- **M7** Two gaps. On Windows what the server started is killed only while the server itself still runs. And if mi itself gets SIGKILL, nobody is left to kill
  the server: its input closes, which ends one that follows the standard.
- **M8** Also `--deny-tool`, `--pass-env`, `--real-home`, `--description` and `--dry-run`. On Windows `npx` is a batch file, so it is refused as it
  is for a command; `node` with the path of `npx-cli.js` works in its place.

## Part 2: a server over HTTP

1. **H1** `[mcp_servers.NAME]` with `url` and `secret` in place of `path`, `args` and `env`. The key goes as its own config says (`auth`, `auth_prefix`,
   `exchange`), and only if its `allow_urls` allows a POST to `url`. So a sign-in or a short-lived token works here.
2. **H2** It speaks MCP's Streamable HTTP to the server: one POST per message; an answer that is JSON or an event stream, passed on event by
   event as it arrives; `Mcp-Session-Id` and `MCP-Protocol-Version` as the standard says; a DELETE at the end when there is a session. It opens no GET stream in this
   version, so a message the server sends unasked doesn't arrive, and the docs say so.
3. **H3** Everything goes through the code that sends every other request: addresses, certificates, pins, limits, no redirect.
4. **H4** M4 to M10 hold. An error from the site becomes a JSON-RPC error with mi's own words and the status, never the site's page.
5. **H5** `mi servers add NAME --url URL --secret KEY`.

**(As built.)** What the list above left open, or said in another way:

- **H1** The check of `allow_urls` is made when the agent connects, before anybody is asked, and again with each message. `mi servers add` and `mi doctor` make it
  too. A config where it fails still loads: one wrong server mustn't stop all of mi. A key with `response = "status"` is refused, since it keeps answers back.
- **H1** `confirm = "changes"` asks once at the start, as `true` does. The key is read from its store once and held for the session, and read again after a 401 or
  403. A sign-in is read each time, since another mi may replace it.
- **H2** Every message has a thread and a connection of its own: 32 requests at most, and 32 of what asks nothing. The thread that reads the agent waits for none of them. Each message
  waits for the `initialize` and the `initialized` before it, so that order holds, and no other.
- **H2** What others wait for, and what nobody would cancel, has a time by which it is over, however the server drips: 120 seconds for `initialize`, `http_seconds` for the rest and for
  each step of a session begun again. A request has only the limit on silence below: the agent cancels it.
- **H2** A cancel ends the connection at once, and a server before 2026-07-28 is told as well. A request that still waits for its token then doesn't leave.
- **H2** A 404 to a session means that the server ended it, and the standard has the client begin a new one. mi does, with the agent's own `initialize`. It doesn't send the message
  again: what the server knew is gone, and a call isn't mi's to repeat. The agent is told to try once more.
- **H2** The revision of 2026-07-28 works as well: a request that names it gets the headers it wants (`Mcp-Method`, `Mcp-Name`, and `Mcp-Param-*` for a tool that asks for them), and a
  cancel only ends the connection. A tool whose `x-mcp-header` breaks the rules isn't taken out of the list, as that text wants: its odd header is left out.
- **H2** A stream that broke off isn't resumed (`Last-Event-ID`), which needs the GET that this version doesn't have. The DELETE at the end is left out when the
  key's `allow_urls` doesn't allow it, or when it would need a new token.
- **H2** Part 1 has no limit on silence, since a program that ends is seen to end. A connection can die unseen, so here it is 5 minutes without a byte, as Node's `fetch` has.
- **H3** `net.exchange` can hand on an answer as it comes. `web.Live` is what sets such a request apart, and it can't be made without its lines in the record.
- **H4** An error in MCP's own form is passed on when it is for that very request, since a version can't be agreed on without it. Not with a 401 or 403.
- **H4** An answer that isn't plain UTF-8 is withheld with the reason: another charset or a content encoding in its head, a byte that isn't UTF-8, or a letter that spoils a key (as
  `call_api` does). A mark that says UTF-8 is taken off. A program's line on stderr is left out for the last of these.
- **H3** A message is checked against the config again after each wait, as `call_api` does, and it isn't sent if the token that its key was swapped for is part of its own text.
- **M6** The lines of a server over HTTP, its start's too, are written once mi has the key and its token, and before the message leaves: what an agent calls itself, or a tool, may have either
  in it, and mi can't take out what it doesn't know. The first swap for a token is recorded before that token is there, so its line has no agent's name. What was given up before mi
  had the key has no line.
- **H2** "Parameters with type `number` are not permitted" in headers, says the revision of 2026-07-28, so 1.5 gets none. An integer that JSON writes as 42.0 goes as `42`.
- **H2** A store that is still being asked doesn't keep mi once the agent has left.
- **M6** Each message carries the key, so each has a line, not only a `tools/call`.

## Not in it

- **A dialog before a tool that changes something.** The agents that people named here ask that themselves, per tool. `allow_tools` is what they lack.
- **A sandbox for the server.** It runs as it would without mi, with a smaller environment. The docs say so: it has the key.
- **Moving keys out of an existing config by itself.** `mi servers add` prints what to put there; mi edits no other program's file.

## What it doesn't protect

A server is given the key, so it can send it anywhere, as a `[commands]` program can. A value it splits over two messages, or changes
in a way the scrubber doesn't know, isn't found. An agent with an open shell on the same account can read a running program's environment;
[keep-agents-out-of-env.md](../../keep-agents-out-of-env.md) is about that. THREAT_MODEL.md says all three.

## Decisions taken for the operator

| Choice | Default taken | Instead | To undo |
|---|---|---|---|
| Is a server offered by `mi mcp` itself? | No: each is its own entry in the agent's config, so its tools keep their names, and the agent's own permissions per server hold | One mi with every server's tools in it | none needed |
| Guessing at keys in answers | Off for attached servers | As in mi's own tools | the scrubber's mode in `attaching.py` |
| `real_home` | Off, and `mi servers add` writes `true` for `npx`, `uvx` and `docker`, which need it | Always on | the list in the CLI |
