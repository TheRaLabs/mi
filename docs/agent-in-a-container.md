# Let an agent in a container or a VM use your keys, without giving it any

You keep the agent in a container or a VM so that it can't reach the rest of your computer. Then it needs
a key, and the usual way is to put the key in there with it. With mi the key stays outside. The agent asks
mi on your computer to make the request, and gets the answer with the key taken out.

Each container or VM is a **client** of mi. It has a token of its own, which works only for the keys you list.

Tested on 30 December 2026 on a Mac: from a container in Docker Desktop, and through an SSH tunnel from
a Linux machine with an SSH server, for which a container stood in. The agent was a script that spoke
MCP, and the key was made up. **Not tested:** a real VM, Windows, and Docker on a Linux computer.

You need [mi](https://github.com/TheRaLabs/mi#quickstart) on your computer, with a key in it. mi, its config and its
keys never go into the container, and neither should your home folder.

## 1. Add a client

On your computer, name it and list the keys it may use:

```bash
mi clients add box --secret github
```

It prints a token once. mi keeps only a hash of it, so it can't show the token again. Say `--secret` again for
each key. For an env file, `--secret myapp` gives all its keys, and `--secret myapp.API_KEY` one.

**Give it the narrowest keys you have.** An agent in a box is there because you don't fully trust it. A key with
`allow_urls = ["GET https://api.github.com/"]` [can only read](configuration.md#read-only-keys), and one with
`confirm = true` isn't used until you say yes.

**The first client also replaces mi's main token,** the one `mi token` prints. That one opens everything mi
does on your computer, and you may have tried it in the container first. If an agent on your computer
connects to `mi serve`, give it the new one: `mi mcp-config` has the command. An agent that starts mi by
itself (`mi mcp`) needs nothing.

## 2. Connect it

### A container in Docker Desktop

Start mi on your computer, and let it answer to the name that containers use for it:

```bash
mi serve --allow-host host.docker.internal
```

Then, in the container, for Claude Code:

```bash
claude mcp add --transport http mi http://host.docker.internal:8765/mcp --header "Authorization: Bearer THE_TOKEN"
```

Any other agent that speaks MCP over HTTP takes the same address and header. mi still listens on
127.0.0.1 only, so no other machine can reach it.

### A VM, or another machine

There mi has no name, so bring it there with an SSH tunnel. Start `mi serve` on your computer, and in a
second terminal:

```bash
ssh -N -R 127.0.0.1:8765:127.0.0.1:8765 you@your-vm
```

In the VM, the address is then `http://127.0.0.1:8765/mcp`, with the client's token. Keep the port the same
on both sides: mi refuses a request that names another one. `--allow-host` isn't needed here.

If `ssh` says `remote port forwarding failed`, something in the VM already uses the port, or its SSH server
doesn't allow tunnels (`AllowTcpForwarding`). Every program in the VM can reach the tunnel, but
without the token it gets nothing.

### A container on a Linux computer

There a container reaches your computer at an address mi doesn't listen on, and mi won't listen on
another. `docker run --network host` should work, with `http://127.0.0.1:8765/mcp`. We haven't tried it, and it gives
the container your computer's whole network, which may be what you wanted to keep from it.

## 3. Check it

In the container, with the token in `MI_TOKEN`:

```bash
curl -s http://host.docker.internal:8765/v1/secrets -H "Authorization: Bearer $MI_TOKEN"
```

It lists the keys you gave this client, by name, and no others. On your computer, `mi history --uses` shows what
each key was used for, and by whom:

```text
2026-12-30 03:50  box    github: GET https://api.github.com/user  [200]  (claude-code 2.1.0)
```

`box` is the name you gave it. It comes from the token, so nobody else can take it. What is in brackets is
what the program calls itself, and a program can call itself anything.

## A server at home

mi sends nothing to a private address unless you allow it, and a client needs that said again. With the
key and the certificate from [Let your agent read your home server](home-server.md):

```bash
mi clients add vm --secret pve --private-host pve.lan
```

The host has to be in `allow_private_hosts` already. The client can then reach it on any port, with or
without a key.

## What a client can do

| | |
|---|---|
| `call_api`, `run_task`, `check_secret` | With its own keys. `run_task` can call APIs and fill in web forms, and needs `mi init` on your computer |
| `list_secrets` | Its own keys. Another key reads exactly like one that doesn't exist |
| `health` | Whether mi is up, and its version |
| Your commands, env files, plugins, asking you for a key | Never. For a client these tools don't exist |
| `confirm`, `allow_urls`, `[tools.certs]`, `record_uses` | Hold as they do for any agent. A dialog names the client |

A client has one call going at a time, and another gets `busy`. Callers take turns, so a client that keeps
asking can't hold up an agent on your computer.

## Change it or take it away

```bash
mi clients list
```

```bash
mi clients set box --secret github --secret linear
```

```bash
mi clients remove box
```

`set` replaces the whole list and keeps the token. All of it works at once, with no restart. A task that is
running then sends nothing more with a key, though a request that has already left still arrives.

## When it doesn't work

| What you see | What it means |
|---|---|
| 403 `bad host` | mi wasn't started with that name in `--allow-host`, or the port differs |
| 401 | The token is wrong, or the client was removed. Through `host.docker.internal`, `mi token`'s never works |
| `unknown_secret` | The client may not use that key, or there is none of that name. `mi clients list` says which |
| `private_address` | Add the host with `--private-host` |
| `busy` | It has another call going |
| `client_changed` | You changed or removed the client during the call. Nothing more was sent with a key |

If no client gets in, `mi doctor` says why.

## What this doesn't do

- **It doesn't keep the agent from using the keys you listed.** Whatever runs in the container can use them, as your
  config allows, for as long as the token is valid. It can't read them or send them elsewhere.
- **It is a way out to the internet.** mi opens public pages for `run_task`, without a key too. If the
  container must not reach the internet, don't make it a client.
- **It doesn't hide what it says about the keys:** their names, their descriptions, and where each may go.
- **It goes by name.** If you remove a key and later add another one under the same name, a client that has
  that name in its list may use the new one.
- **It can't approve anything for you.** A question opens on your computer, and is refused when
  [there is no screen](server-without-a-screen.md).
- **A program with your account on this computer isn't a client.** It can read mi's files and print the main token.
