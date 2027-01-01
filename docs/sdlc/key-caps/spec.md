# How often a key may be used

**Date:** 2026-12-31 · **Status:** being built on `claude/key-caps`. The user asked for it to go on without them; the choices made
are under "Decisions", each with its alternative. The user approves the merge, since it changes the send path.

## The problem

A key that may write can write without end. An agent in a loop, or one that a page tricked, can open 500 issues or send 500 mails,
each of them allowed. `confirm = "changes"` asks about every one, and people stop reading what they are asked twenty times.

**Who asks.** Five threads of December 2026: [approvals](https://www.reddit.com/r/AI_Agents/comments/1yxtxel/),
[limits per run](https://www.reddit.com/r/AI_Agents/comments/1yvpyb4/), [spending](https://www.reddit.com/r/AI_Agents/comments/1ym2d2y/),
[which actions to approve](https://www.reddit.com/r/aiagents/comments/1yqz6rf/), [runaway emails](https://www.reddit.com/r/LangChain/comments/1yns4c6/).
They agree on three things: the agent can't raise the limit; it is counted outside the run, since a restart sets a run's own counter back to
zero; and changes are counted apart from reads. Several of them sell such a tool, and nobody asked for mi, so this is a lead and not proof.
[validated-gaps](../validated-gaps/spec.md) had left rate limits out because only a rival's seller had asked.

## What it does

```toml
[secrets.github]
max_changes = "20/day"      # or a list: ["5/hour", "20/day"]
max_uses = "500/day"        # reads too
```

1. **C1** Each is `N/hour` or `N/day`, with N from 1 to 10,000, or a list of the two. The period is the last 60 minutes or 24 hours, and not a
   calendar's, so there is no midnight at which twice as many are allowed.
2. **C2** `max_changes` counts each request that isn't a read, as mi judges it for `confirm = "changes"`: a POST that a `GRAPHQL-READ` entry allows is a
   read. As there, once a task has used the key, each later change in it counts, whether or not it carries the key. `max_uses` counts each request that
   carries the key, and the one that swaps it for a token too. A redirect that sends the request again counts again.
3. **C3** At the limit nothing is sent. The answer is `needs_user` with `cap_reached`, which limit it was, and in how many minutes the next is
   possible. Only the user can raise it, in the config, and it applies at the next call.
4. **C4** It is counted before the request leaves, under a lock that all mi processes share: every agent session is a mi of its own. Two at
   once never both take the last place. What was counted stays counted, also when no answer came.
5. **C5** The limit is looked at before a dialog opens too, so nobody is asked about what it would refuse. (Two that ask at once for the last place both get
   their dialog, and one of them is refused after it.)
6. **C6** The count is a file of its own in mi's state folder (`caps.json`, 0600): names of keys and times, nothing else. `record_uses = "off"` doesn't
   turn it off. If it can't be read or written, nothing with such a key is sent (`cap_unknown`).
7. **C7** A command that gets the key counts as a change each time it runs, since mi doesn't see what it does. So does each handover to a plugin.
8. **C8** A key with a limit can't be given to an MCP server (`[mcp_servers]`) or a mailbox (`[mail]`): a config error, rather than a limit that isn't one.
9. **C9** `list_secrets` shows the limits and what is left, so an agent can plan. `mi secrets add` takes `--max-changes` and `--max-uses`.
10. **C10** An mi without this refuses a config that has it, as it does any setting it doesn't know.

## What it doesn't do

- **Stop a program that runs as you.** It can delete the count, as it can edit the config.
- **Know what a change costs.** 20 changes may be 20 comments or 20 orders. For money, set a limit at the provider too.
- **Limit an env file's keys, databases or mailboxes.** The last two can't change anything.
- **Notice that two requests are the same.** It bounds a loop and doesn't end it.

## Decisions

| # | Chosen | Instead of | Why | To undo |
|---|---|---|---|---|
| 1 | Refuse at the limit | Ask the user about each one after it | The ask was for a hard stop, and a dialog at each step is what people click away | Add it later as a setting |
| 2 | The last 24 hours | A calendar day | No double allowance around midnight, and no time zones | One function |
| 3 | An attempt counts | Giving it back when no answer came | mi can't know whether it arrived | One line |
| 4 | One count for all: agents, clients, you | One for each agent | The harm is the key's, whoever does it | A field in the file |
| 5 | Off by default | 100 changes a day for each key | It would break what works today | - |

## Proof

Through the dispatcher, with a local server: each of C1 to C8, two processes that race for the last place, and each guard deleted once to see
a test fail.
