# Let your agent look after a server, without giving it your SSH key

Your agent asks mi to run a command on the server. mi signs in with a key the agent never sees, runs that one line
if you allowed it, and gives back what the server printed. A line you didn't allow is refused, or asks you first.

You need [mi](https://github.com/TheRaLabs/mi#quickstart) connected to your agent, on Linux or macOS with OpenSSH's own `ssh`. The server needs an
SSH server and a Unix shell. The commands below are for Debian or Ubuntu with systemd.

**What was tried:** every step here, against a Debian 13 server in a container, and steps 3 to 5 with a password against Dropbear, which many
routers have. No systemd ran in there, so nobody has seen what `systemctl` and `journalctl` show of a real service through mi yet, nor
used this on a real NAS. If a step differs on yours, [tell us](https://github.com/TheRaLabs/mi/issues).

- [1. An account that may do little](#1-an-account-that-may-do-little)
- [2. A key for that account](#2-a-key-for-that-account)
- [3. Give the key to mi](#3-give-the-key-to-mi)
- [4. Tell mi which server is yours](#4-tell-mi-which-server-is-yours)
- [5. Try it](#5-try-it)
- [Say what it may run](#say-what-it-may-run)
- [When something needs root](#when-something-needs-root)
- [When it stops working](#when-it-stops-working)
- [What this doesn't do](#what-this-doesnt-do)

## 1. An account that may do little

What an allowed command can do on the server, the agent can do. So don't use root, or your own account. On the server:

```bash
sudo useradd --create-home --shell /bin/bash agent
```

It has no password, so nobody signs in with one. To let it read the logs of services too:

```bash
sudo usermod -aG systemd-journal agent
```

Don't add it to the group `docker` for a look at your containers: whoever may use Docker can become root.

## 2. A key for that account

On your computer, make a key for this alone. It has no passphrase, since nobody would be there to type it:

```bash
ssh-keygen -t ed25519 -N "" -C "mi" -f ~/.ssh/mi_nas
```

```bash
cat ~/.ssh/mi_nas.pub
```

On the server, put the line it prints in place of `ssh-ed25519 AAAA... mi`:

```bash
sudo mkdir -p -m 700 /home/agent/.ssh
```

```bash
echo 'restrict ssh-ed25519 AAAA... mi' | sudo tee /home/agent/.ssh/authorized_keys
```

```bash
sudo chown -R agent:agent /home/agent/.ssh
```

`restrict` means that this key only runs commands. It opens no tunnel into your network.

## 3. Give the key to mi

```bash
mi secrets add nas_key --from-file ~/.ssh/mi_nas
```

```bash
rm ~/.ssh/mi_nas
```

The key is now in your OS keychain. Delete the file: whatever runs as you, an agent too, could read it. On a computer with no
keychain, or for an RSA key of over 2048 bits, keep it in
[another store](configuration.md#an-api-that-wants-a-short-lived-token): the table there says how each one keeps a key.

**With a password instead,** if the server takes nothing else:
`mi secrets add nas_password --keychain keychain://mi/nas_password --store`, and `--password nas_password` in the next step.

## 4. Tell mi which server is yours

```bash
mi commands add-ssh nas agent@nas.lan --key nas_key --reads
```

mi asks the server for its host key and shows the fingerprint. **Compare it before you say yes,** or you may give the way in
to something that only pretends to be your server. On the server itself, at its own screen or in your provider's console:

```bash
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

If you have signed in to it from this computer before, `ssh-keygen -l -F nas.lan` shows what you accepted then. From now on
mi accepts that key and no other, and sends nothing to a server that shows another.

`--reads` allows a short list of common commands that only read: `uptime`, `df -h`, `free -h`, `uname -a`, `systemctl status NAME`,
`systemctl --failed`, `systemctl list-units --type=service`, `journalctl -u NAME -n N --no-pager` and `docker ps`. Leave it out, and
mi asks you before every run.

## 5. Try it

```bash
mi commands run nas uptime
```

Then ask your agent, for example: "Use mi's `call_command` with `nas` to see whether nginx is running, and why not." What it sends:

```json
{"command": "nas", "args": ["systemctl", "status", "nginx"]}
```

No model runs for that, so it works before `mi init`. `mi history --uses nas_key` lists each run, with the exact line.

## Say what it may run

`mi config path` says where the config is. This is what steps 3 and 4 wrote, with other lines in it:

```toml
[secrets.nas_key]
ref = "keychain://mi/nas_key"

[commands.nas]
description = "the NAS in the cupboard"
allow_lines = [
    "df -h",
    "systemctl status [a-z0-9][a-z0-9@.-]*",
    "du -sh /srv/[a-z0-9][a-z0-9-]*",
]
ask_other = true      # ask me about any other line, instead of refusing it

[commands.nas.ssh]
host = "nas.lan"
user = "agent"
host_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPPhWYdSDw9qgiQz8ZoS1VjDdyGagsbeEsmYj/KFcFTg"
key = "nas_key"
```

- **A pattern has to match the whole line,** and mi quotes each word that needs it before it looks. `df -h; id` can't get
  through as one word: it is sent as `'df -h; id'`, and the server looks for a program of that name.
- **Start a name with `[a-z0-9]`,** as above. `[a-z0-9-]+` would also let an option through, such as `-x`.
- **`.*` allows what you didn't think of.** So does a program that runs others, such as `sh`, `env`, `find` or `docker exec`.
- **`deny_lines`** refuses a line with a match anywhere in it, whatever `allow_lines` says.
- **With no `allow_lines`,** each run opens a dialog with the exact line and the server. `confirm = false` turns that off: do it
  only where the account can do no harm.

## When something needs root

mi can't type a password on the server, and shouldn't have to. Let the server decide, for one exact command:

```bash
echo 'agent ALL=(root) NOPASSWD: /usr/bin/systemctl restart nginx' | sudo install -m 440 /dev/stdin /etc/sudoers.d/agent
```

```bash
sudo visudo -c
```

`visudo -c` has to say `parsed OK` for each file, since a mistake there can lock you out of `sudo`. Then add the line
`"sudo -n systemctl restart nginx"` to `allow_lines`, or leave it to `ask_other`. No `*` in such a rule: it matches more than it seems to.

**If the agent needs one thing only,** don't let the key do more. In `authorized_keys`, in place of `restrict`:

```text
command="/usr/local/bin/status",restrict ssh-ed25519 AAAA... mi
```

The server then runs that program whatever it is asked for. This holds even if somebody gets the key.

**On your own computer,** `sudo` works another way. mi asks you for the password each time, in a dialog with the exact command:

```bash
mi commands add sudo --program /usr/bin/apt-get --allow "install (nginx|curl)" --allow update
```

- The password goes to `sudo` and is kept nowhere. An earlier `sudo` in a terminal doesn't count.
- `--allow` is a pattern for all the arguments together. Name them exactly: `apt-get` with an option of the agent's choice can run anything as root.
- mi refuses a program that you could change without a password, or put another in place of, as those of Homebrew: an agent that runs as you could
  do that too. So every folder on the way to it has to be root's as well.
- If `sudo` asks no password for that program (`NOPASSWD`), don't use this. `sudo` wouldn't read what you type, and the program would get it.

## When it stops working

| mi says | What it means | What to do |
|---|---|---|
| `host_key_changed` | The server showed another host key. It was set up again, or something is in between. It was sent no key and no password | Compare as in step 4, then `mi commands add-ssh nas agent@nas.lan` shows the new key and asks |
| `login_refused` | The server didn't take the key or the password | Look at `authorized_keys`, and who may read it: `sudo journalctl -u ssh -n 20` on the server says why. "Account is locked" there: `sudo usermod -p '*' agent` |
| `unreachable` | No server at that address and port | Is it on? Is this computer in the same network, or on its VPN? |
| `line_not_allowed` | No pattern matches the line, which is in the answer as mi judged it | Add a pattern, or `ask_other = true` |
| `timed_out` | It ran longer than `timeout_seconds` (30, up to 600). It may still be running there | Look before you run it again |
| `not_unix` | The server says that it runs Windows, or is a router with a command line of its own. It was sent no command | There is no way around it: see [below](#what-this-doesnt-do) |
| `ssh_failed` | The connection broke, or `ssh` gave up | `ssh -v agent@nas.lan` in a terminal says more |
| `exit_nonzero` | The program itself failed. `systemctl status` ends with 3 for a service that is stopped | Read `stdout` and `stderr` |

## What this doesn't do

- **It doesn't know what a command does.** Your list decides, and the rights of the account.
- **It doesn't keep secrets on the server from the agent.** What a command prints comes back. mi takes out the values it knows and
  what looks like a key, but not a name, an address or a short password in a log.
- **It doesn't stop a program on the server.** When mi stops waiting, or you cancel, the program may go on there.
- **It doesn't keep an agent with an open shell from `ssh` itself.** If you have keys in `~/.ssh` or in an agent, it can use them.
- **It reads none of your `~/.ssh/config`,** so no alias, jump host or proxy from there works. An agent that can write that file could
  otherwise have `ssh` run a program of its own.
- **No terminal, no copying of files, no tunnels.** A program that wants a terminal, such as `top`, doesn't work. `top -bn1` does.
- **Not to Windows, and not from it.** The shell there reads quotes in another way, so an agent's words could become more than words. The
  same goes for a router with a command line of its own. mi refuses a server that says it runs Windows, MikroTik or Cisco software, but it can't know
  every such device: don't point it at one.
- **mi's local model can't use it.** Only `call_command` runs a line on a server, not `run_task`.
- **A greeting that the server shows before a sign-in** is at the start of `stderr`.
