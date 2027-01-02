# Let Hermes Agent read your mail, and do nothing else with it

You want [Hermes Agent](https://github.com/NousResearch/hermes-agent) to sort your mail or make a to-do list of it. You don't want it to send something, to find the
password reset links in there, or to follow an order that somebody mailed you. This sets up:

- **Only the folders and the senders you choose.** You don't have to forward mails to a second account.
- **Read and draft, in code and not in a prompt.** mi has no command that sends, deletes or moves a mail, so nothing in a mail can talk Hermes into one.
- **Plain text,** without HTML, without characters you can't see, and with `[link to example.com]` in place of a link.
- **A Hermes profile of its own** that has three tools, to list the mailboxes, read and draft: no terminal, no web, no messages to anybody.

**What was run, and what wasn't.** Every step here was run on 2 January 2027 with Hermes Agent 1.1.3 (its official image), a real mail server (Dovecot) with made-up mails, and a script in the
place of the model. Hermes counted three tools for the profile. Asked for a terminal, for a file and for mi's other tools, it refused. The model was sent neither the password, nor a mail of
another sender, nor where a link went. **Not run:** an account at a mail provider, a real model, and Hermes' gateway for Telegram and others.

The steps are for Hermes on your computer or server itself. Where it runs in Docker, mi has to be in that container too, and its config on a folder that stays.

## 1. Add the mailbox to mi

```bash
uv tool install mi-subagent
```

```bash
mi mail add work --sender @supplier.example --description "invoices"
```

It asks for your address and an app password, signs in once, and shows you the folders to choose from.
[Read your mail](read-mail.md) says where your provider makes such a password, what mi holds back, and what gets past it.
Leave out `--sender` for mails from anybody.

For Outlook you need a sign-in with your browser, and Google wants AI agents to use its own servers for Gmail: see [Gmail and Outlook](read-mail.md#gmail-and-outlook).

## 2. Make a profile that only reads mail

```bash
hermes profile create mail
```

```bash
hermes -p mail mcp add mi --command "$(command -v mi)" --args mcp
```

Hermes shows mi's tools and asks which ones to turn on. Take any for now: the next lines say it exactly. Put them into `~/.hermes/profiles/mail/config.yaml`, where
`mcp_servers` is there already:

```yaml
mcp_servers:
  mi:
    command: /home/you/.local/bin/mi     # as `hermes mcp add` wrote it
    args: [mcp]
    enabled: true
    tools:
      include: [list_secrets, read_mail, draft_mail]
platform_toolsets:
  cli: [mi]
```

`include` leaves out mi's other tools, and `platform_toolsets` leaves out Hermes' own. Where you talk to this profile through Telegram or another app, that app needs a line too,
such as `telegram: [mi]`. We didn't run that one, so ask the profile which tools it has before you trust it.

Then see what the profile has. It should say that 3 tools are kept:

```bash
hermes -p mail mcp test mi
```

A new profile takes over the model of the one you made it from, and `hermes -p mail setup` gives it another. Whatever it reads goes to the company that runs that model, unless it is a local one.

## 3. Ask

```bash
hermes -p mail chat -q "Which invoices came this week, and which are due before Friday?"
```

Afterwards `mi history --uses work` says how often it looked, and in which folder.

## What this doesn't stop

- **A mail can still mislead the reader.** Hermes marks what a tool returns as data, and mi says so too, and a model can fall for an order all the same. It has nothing to act with here. But **its
  answer can carry that order on:** don't let an agent that controls your home or sends messages read its to-do list by itself. Read it yourself first.
- **Another Hermes profile with a terminal** runs as the same user. On a server with no keychain, mi's password file is one that this user can read. Run that other
  profile as another user, or in a container.
- **A sign-in code in odd words** gets past mi's net, in 14 of 20 mails that we wrote to get past it. Listing the senders helps most.
- **Somebody can forge a sender.** [What that means](read-mail.md#only-some-senders)
