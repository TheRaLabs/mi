# Who mi is for

Our current view, from public requests and incidents. Nobody outside the project has
confirmed it yet, so read the order as a bet. If you are in one of these groups, or should
be, [open an issue](https://github.com/TheRaLabs/mi/issues): that is how this page gets fixed.

Last checked: 2 January 2027. Group 5 needs mi 0.4.0 or later, and group 6 needs 0.5.0.

## 1. You run an app on a host, and an agent helps you operate it

**The moment:** a key on Railway, Vercel, Cloudflare or GitHub Actions has to be set or
replaced. The agent can find the dead key, but the new one belongs in the host's settings,
so you leave the session or paste it into the chat.

**Why this group is first:** the need is dated and concrete.

- On 21 October 2026 Railway [told every customer](https://blog.railway.com/p/security-disclosure-wednesday-october-21st)
  to replace all the keys stored there. It put the workspaces that may have been exposed at
  [no more than 1.85%, about 100,000](https://blog.railway.com/p/preliminary-report-october-security-incident).
- Someone asked for exactly this step in
  [claude-code issue 29910](https://github.com/anthropics/claude-code/issues/29910#issuecomment-7097569450):
  a masked value, sent over stdin to the host's own CLI.

**What mi does:** `mi commands add` writes the command, the agent runs it, you type the value
into a dialog. See [Replace your Railway keys](rotate-railway-keys.md).

**What's missing:** you still create and revoke the key at its provider. Only the Railway
command has been run against a live account.

## 2. Your agent needs a key it doesn't have, mid-task

**The moment:** the task stops at "I need your API key", and the chat box is the only place
to put it.

**Evidence:** [issue 29910](https://github.com/anthropics/claude-code/issues/29910) is still
open with more than 50 reactions, and
[issue 90301](https://github.com/anthropics/claude-code/issues/90301) lists 18 open requests
around the same gap.

**What mi does:** the agent calls `request_secret`, and you type the key into a dialog that
shows where it may go. See [When an agent needs a key](what-an-agent-can-do.md#when-an-agent-needs-a-key).

**What's missing:** mi has to be installed before that moment, and many small tools now do
something close to this.

## 3. People who don't write code use an agent in your repo

**The moment:** everything works until the project needs environment variables.

**Evidence:** issue 29910 was opened by an engineering lead whose non-technical colleagues
use Claude Code daily. In [issue 90116](https://github.com/anthropics/claude-code/issues/90116),
a designer could not run the site for want of three values.

**What mi does:** `envfile_fill` reads `.env.example` and asks for the missing values in a
dialog. See [Env files](env-files.md#env-files).

**What's missing:** someone technical has to set mi up on each computer, and mi can't pass a
value from one person to another.

## 4. Your secrets live in KeePassXC or pass

**The moment:** you want an agent to use a secret without moving it to a cloud vault.

**Evidence:** people ask for it [on Hacker News](https://news.ycombinator.com/item?id=47517931)
and in [other agents](https://github.com/NousResearch/hermes-agent/issues/108338).

**What mi does:** it reads both, next to 1Password, Bitwarden and the OS keychain.

**What's missing:** this is the smallest group. Some of them want an agent to sign in to
websites, and mi only fills plain HTML forms.

## 5. You run a server at home, and an agent looks after it

**The moment:** the agent could say why a VM is down or a disk is full, but the way in is a token for the
whole Proxmox, or root over SSH.

**Evidence:** two threads from December 2026, with about 60 comments each,
[in r/homelab](https://www.reddit.com/r/homelab/comments/1yhuckc/) and
[in r/selfhosted](https://www.reddit.com/r/selfhosted/comments/1yswia4/). Many there give an agent no access at
all. Of those who do, several describe the same setup: read-only access, a token for each service, and
something in between that adds the token, so the agent never has it.

**What mi does:** two ways in, and the agent sees the key of neither.

- For a server with an API: a key that can only read, sent to the one server you approved, whose own certificate you
  check once. See [Let your agent read your home server](home-server.md).
- Over SSH: one command at a time, as an account that may do little. The lines you listed run, and any other is refused or
  asks you. See [Let your agent look after a server](ssh.md).

**What's missing:** neither guide has been run on a real Proxmox or NAS. The one for SSH was followed against a Debian server in a
container. mi has no terminal session, no copying of files and no jump host.

## 6. You want an agent to go through your mail

**The moment:** a to-do list out of your inbox would save you an hour, but the inbox also has the password reset links of everything else you own, and anybody can write to it.

**Evidence:** three threads from December 2026, with about 150 comments: [in r/hermesagent](https://www.reddit.com/r/hermesagent/comments/1yx8ayt/),
[again](https://www.reddit.com/r/hermesagent/comments/1yjestc/), and [in r/AI_Agents](https://www.reddit.com/r/AI_Agents/comments/1ynn5ua/). Several people there built the same thing
themselves: an agent that reads and drafts, can't send, and never gets mails about passwords. Most of the others forward some mails to a second account.

**What mi does:** your agent reads the folders and senders you list, as plain text, with no links to open, and can leave a draft. See [Read your mail](read-mail.md) and, for Hermes Agent, [these steps](hermes-agent.md).

**What's missing:** nobody has run it with an account at a mail provider yet. Outlook takes no password, and mi's sign-in for it is untried. Some sign-in codes get past mi's net.

## Who it doesn't fit yet

- **You work from a phone or a cloud session.** The dialog opens on the computer running mi.
- **You want secrets removed from old transcripts.** `mi scan` says [which files hold one](find-leaked-keys.md) and where to
  replace it, but removes nothing. mi can't help with a key you paste into the chat.
- **Your agent has an open shell and you won't restrict it.** It can read what you can read.
  [THREAT_MODEL.md](https://github.com/TheRaLabs/mi/blob/main/THREAT_MODEL.md) says what mi does and doesn't stop.

## What would change this order

- Someone in a group sets mi up and keeps using it, or tries it and stops. Either counts for
  more than any thread above.
- A coding agent ships its own masked prompt. That would mostly close group 2, and leave
  group 1, where the key has to reach a host.
