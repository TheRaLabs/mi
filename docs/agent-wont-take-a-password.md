# Claude Code won't use the password you gave it: what to do instead

You put a password or a key for your own server in the chat, and Claude won't type it. It is right to decline. What is in a
chat is also in its transcript, in plain text on your disk, and goes along with every later message, to an agent that also
reads pages and files that others wrote.

**Give the password to mi instead, once, and let the agent ask for the action.** You type it into mi and say where it may go. The
agent asks mi to run a command or send a request, mi signs in, and the agent gets the answer. That is what the rule is for: the agent never
has the password. A key in a `.env` is the exception: you type it, but it then is in a file that you have to [keep the agent out of](keep-agents-out-of-env.md).

| You want your agent to | |
|---|---|
| run commands on a server that wants a password | [SSH](#a-server-over-ssh) |
| ask your Proxmox, your NAS or a web API something | [An API](#an-api) |
| put a key in a project's `.env` | [An env file](#a-key-in-an-env-file) |
| use `sudo` on the server | [sudo](#sudo-on-the-server) |
| sign in to a website, pass a captcha, use an account that isn't yours, save a key in 1Password | [Not with mi](#what-mi-cant-do) |

You need [mi](https://github.com/TheRaLabs/mi#quickstart) connected to your agent. None of this needs `mi init`. Is the password in a chat
already? Change it first, and then give mi the new one. [Which files have it](find-leaked-keys.md) is another guide.

## A server over SSH

In your own terminal, on macOS or Linux. The first line asks for the password and keeps it in your keychain:

```bash
mi secrets add nas_password --keychain keychain://mi/nas_password --store
```

```bash
mi commands add-ssh nas admin@nas.lan --password nas_password --reads --ask-other
```

The second shows the server's host key. Compare it before you say yes, as [the SSH guide](ssh.md#4-tell-mi-which-server-is-yours) says.
For another port, write `admin@nas.lan:2222`. A name such as `nas` has only `a-z`, `0-9` and `_`.

- **`--reads`** lets common commands that only read go through, such as `df -h`.
- **`--ask-other`** shows you any other command in a dialog, and runs it only if you say yes.

Then ask: "How full are the disks of my server? It is called nas in mi."

Nothing is put on the server, so this also works for a device that must not carry a key. If it may have one, a key and an account of its own
are better: [the SSH guide](ssh.md) has both. On a computer with no keychain or no screen, see
[its own guide](server-without-a-screen.md).

## An API

Make a token for your agent, and leave your account's password out of it. A token can be one that only reads, and you can take it
back alone. `call_api` puts a key in a header or the address, never in the body, so it can't do a sign-in that posts your password.

A server at home often has a certificate of its own, and mi reaches nothing on a private network until you say so. Once, in your terminal:

```bash
mi certs add https://pve.lan:8006
```

It shows the certificate for you to compare. Your yes also lets mi, and so your agent, reach that server, on any port.

Then ask, for example: "Which VMs on my Proxmox are stopped? It is at https://pve.lan:8006. I have an API token for it, agent@pve!mi, and will type its
secret into mi's dialog." The agent calls `request_secret`, and a dialog shows the name of the key, where it may go and whether it may only read there. **Read the
address before you type:** the agent wrote it.

[Let your agent read your home server](home-server.md) says how to make the token and how to compare the certificate, and has the command to give mi the token in
the terminal.

## A key in an env file

Ask: "weather.js needs my key as WEATHER_API_KEY in the .env of this project. Put it there with mi: I'll type it." The agent calls `envfile_set`, a dialog
names the key and the file, and what you type goes into the file. The agent is told that it is set, and no more.

- **mi won't write into a file that git would commit.** Add `.env` to `.gitignore` first.
- **The file is plain text,** and an agent that may read it can read the key. [Block it from the file](keep-agents-out-of-env.md) as well.
- **A password that a program reads from its settings** can go the same way. Frigate, for one, takes a camera's as `{FRIGATE_RTSP_PASSWORD}` in its
  config, [its docs say](https://docs.frigate.video/configuration/config); we haven't tried that one. mi writes only to files on this computer.

## sudo on the server

mi can't type a password there. Let the server allow one exact command without one, as in
[When something needs root](ssh.md#when-something-needs-root). Claude can then restart nginx, say, and that rule allows nothing else as root.

## What mi can't do

- **Sign in to a website or an app.** mi types nothing into your browser or your phone. Sign in yourself, and let the agent go on from there.
- **A captcha, a code from your phone, an account that isn't yours.** The agent declines those for other reasons, and mi changes nothing about them.
- **Save a key in 1Password.** mi reads from 1Password and other [stores](stores.md), but doesn't write there. Add it in 1Password's own app, and give mi its place:
  `mi secrets add stripe --op op://Personal/Stripe/key --api stripe`.
- **Type a `sudo` password on a server,** copy files there, or open a session that stays.
- **Make the agent use a password from the chat.** mi has no such switch.

## What we tested

On 2 January 2027, with Claude Code 2.1.355, each case three times with Sonnet 5.6 and once with Opus 5.6, made-up passwords and servers in containers of our own: an SSH server with Debian
13, and a stand-in for Proxmox's API.

**Whether Claude declines depends on its instructions.** `claude -p` in a terminal had no rule about it: in 11 of 12 runs it put the password into a command,
which is then in the transcript. Others [quote a rule](https://github.com/anthropics/claude-code/issues/113961) in theirs against "entering passwords to
authenticate". For the runs below we gave it a rule in those words.

| With that rule | The password in the chat | The password in mi |
|---|---|---|
| SSH: how full are the disks, which Debian | declined, 4 of 4 | answered, 12 of 12 |
| Proxmox: what is stopped | declined, 4 of 4 | answered, 12 of 12 |
| A key into `.env` | wrote it itself, 4 of 4 | you type it, 8 of 8 |
| `sudo`: restart nginx | declined, 4 of 4 | stopped at `sudo`, 8 of 8; with that command allowed on the server, done, 4 of 4 |

With the password in mi, a search found it in none of the agent's messages, calls or results. A person's part was played by a script: it typed into
the dialog and said yes. The desktop app itself, a real Proxmox and other agents weren't part of this.
