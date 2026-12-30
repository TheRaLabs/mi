# Run a command on a server over SSH, with a key the agent can't read

**Date:** 2026-12-30 · **Status:** built, in an unattended run the operator asked for; not reviewed or released yet. Defaults taken
without them are under "Decisions".

## Problem

People let an agent look after a server by giving it their SSH key, often root's. It was the need most people named in what was
read on 2026-12-30: about 32 of them, in three Reddit threads ([r/ClaudeAI](https://www.reddit.com/r/ClaudeAI/comments/1ye1k3n/),
[r/homelab](https://www.reddit.com/r/homelab/comments/1yhuckc/), [r/selfhosted](https://www.reddit.com/r/selfhosted/comments/1yswia4/)),
two on Hacker News ([1](https://news.ycombinator.com/item?id=50970919), [2](https://news.ycombinator.com/item?id=50895210)) and issues such as
[claude-code#104601](https://github.com/anthropics/claude-code/issues/104601) and [onecli#417](https://github.com/onecli/onecli/issues/417).
What they build by hand: a restricted shell, a forced command, a broker, a list of commands that only read, with a question before any other.

mi's `[commands]` could run `ssh`, but can't give it the key, and what an agent writes after the host is parsed by a shell on the server.

## Checked before designing (2026-12-30, OpenSSH 10.3 on macOS, sshd in a container, made-up key and password)

| Question | Answer |
|---|---|
| Can a key reach `ssh` without being on disk? | Yes: `ssh-agent -D -a SOCKET` in a private folder, and `ssh-add -` with the key on stdin |
| A password? | Yes: `SSH_ASKPASS` with `SSH_ASKPASS_REQUIRE=force`, a script that prints a variable of its own. The variable doesn't reach the server |
| Does an argument in single quotes stay one word there? | Yes: `echo 'a b; id' '$HOME'` printed `a b; id $HOME` |
| Is another host key refused? | Yes, with a known-hosts file of one line and `StrictHostKeyChecking=yes` |
| Does the remote program stop when `ssh` is killed? | **No.** It goes on. So mi has to say that it may still be running |

## What it is

An entry of `[commands]` that runs on another machine. The agent uses `call_command`, as for any other:
`{"command": "nas", "args": ["systemctl", "status", "nginx"]}`.

```toml
[commands.nas]
description = "the NAS in the cupboard"
allow_lines = ["df -h", "systemctl status [a-z0-9][a-z0-9@.-]*", "journalctl -u [a-z0-9][a-z0-9@.-]* -n [0-9]{1,3}"]
[commands.nas.ssh]
host = "nas.lan"
user = "agent"
host_key = "ssh-ed25519 AAAA…"   # what `mi commands add-ssh` read and you compared
key = "nas_key"                  # the name of a secret; or: password = "nas_password"
```

1. **S1** `ssh` takes the place of `path`, and has `host`, `user`, `port` (22), `host_key` (one line: type and key), and `key` or `password`, each the name of a
   secret. `env`, `env_file`, `stdin`, `args_prefix`, `pass_env`, `real_home`, `allow_args`, `deny_args` and `arg_count` can't go with it: a config error says so. An older mi refuses the config.
2. **S2** `args` is the remote command, one word each: the program, then its arguments. mi quotes every word for a POSIX shell, so on the server each stays one word: no `;`, `|`, `$( )`,
   glob or redirect the agent writes has a meaning there. A word with a control character is refused. Words are at least one, and the first isn't empty and doesn't start with `-`.
3. **S3** `allow_lines` are patterns for the whole line **as it is sent**, quotes included, and one must match it in full. With no `allow_lines`, every run asks first, with
   the line and the host in the dialog. `confirm = false` decides in advance, as for other commands, and `ask_other = true` runs what `allow_lines` lists unasked and asks for the rest. `deny_lines` is a search, and wins.
4. **S4** `ssh` runs with no config file of the user's or the system's (`-F none`), a known-hosts file with `host_key` alone, strict checking, no forwarding of agent, ports or X11, no local command, no
   multiplexing, no terminal, and only the kind of sign-in the entry has. `host` and `user` can't start with `-` or hold what `ssh` gives a meaning.
5. **S5** A key goes to an `ssh-agent` of mi's own, on `ssh-add`'s stdin. Its socket is in a folder only the user can open, the key's life in it is the run's timeout and a few seconds, and it is stopped when the run ends,
   however it ends. A key with a passphrase is refused with what to do. A password goes through a script in the run's folder that prints a variable: neither the script nor any other file has the value.
   Both are values like others: registered with the scrubber before anything starts, recorded in the record of uses with the host and the exact line, never in an argument.
6. **S6** Output, exit code, timeout, cut points and cancel are as for any command. The program on the server isn't stopped when mi stops waiting, so a timeout or a cancel says that it may still be running there. `ssh`'s own failure
   (exit 255) is told apart as far as it can be: `host_key_changed`, `login_refused`, `unreachable`, else `ssh_failed`, each in mi's own words.
7. **S7** `mi commands add-ssh NAME USER@HOST[:PORT] --key SECRET | --password SECRET [--allow-line PATTERN]... [--reads]` reads the host's key, shows its SHA256 fingerprint and how to compare it on the server itself, asks y/N in the
   terminal, and writes the entry. `--reads` writes a short list of common commands that only read (disk, memory, uptime, a service's status and log, containers listed), each a narrow pattern. With no terminal it refuses. No agent tool can do this.
   `mi secrets add NAME --from-file ~/.ssh/id_ed25519` stores the key, as for a GitHub App's.
8. **S8** `list_secrets` shows `runs_on` (the host's name in the config), `allow_lines` and whether a run asks. `mi doctor` checks that `ssh` is there and that names resolve to secrets; it connects to nothing.
9. **S9** The secret itself needs no `allow_urls`, and one that has them can still be used here only because the config names it here. A client in a container gets no commands, so none of these.
10. **S10** Linux and macOS. On Windows `ssh-agent` is a service of the system, so a `key` entry is refused there with the reason.

11. **S11** `allow_lines`, `deny_lines` and `ask_other` work for a command with a `path` too. The line is then what the agent gave, each argument quoted the same way and joined
    by spaces, without the program and `args_prefix`. They can stand beside `deny_args`, but not beside `allow_args` or `arg_count`: one way to say what is allowed. A direct run that
    `allow_lines` lists goes unasked, as with `allow_args`. The reason: `allow_args` judges each argument alone, so it can't say `get pods` and not `get secrets`.

### As built

- **S2, the quoting.** (As built.) Not `shlex.quote`, which is for a POSIX shell. Run in nine shells, it let words `\'` and `;echo HACKED;` become syntax in fish, where a backslash
  counts between single quotes, and `!foo` failed in tcsh. mi puts `'`, `\` and `!` outside the quotes, each behind a backslash, which all of them read alike. A word that begins
  with `=` (zsh) or `%` (old fish) is quoted too. A first word with a `=` is refused, since a shell takes it for a variable's assignment.
- **S2, other shells.** (As built.) No quoting holds for a shell that isn't a Unix one (Windows, a router). `add-ssh` refuses a server whose
  software is Windows', MikroTik's or Cisco's by its own name: `ssh-keyscan` prints that on `stderr` up to OpenSSH 9 and on `stdout` since. Each run looks too (`not_unix`), so a config written by
  hand is covered: `ssh` runs a `LocalCommand` of mi's after it has signed in and before it sends the line, and that waits until mi has read the server's software in `ssh`'s log.
- **S3, a person's run.** (As built.) With no `allow_lines`, `mi commands run` asks as well, though for a program here it doesn't: an agent with a shell could run it. `ask_other` needs
  `allow_lines`, and can't stand with `confirm = false`. Letters that run right to left are escaped in the dialog, or two words would seem to have swapped places.
- **S4** (As built.) also turns off the user's own keys (`IdentityFile=none`): with `-F none` alone `ssh` still offers `~/.ssh/id_*`, from the home folder that the system has for the user and not from `HOME`.
- **S5, the agent.** (As built.) `ssh-agent` is started by a shell that waits on a pipe from mi, so it ends also when mi is killed outright. The run's folder is in `/tmp`, whatever `TMPDIR` says: a socket's
  path has at most 103 bytes on macOS. The askpass script prints nothing in a shell whose `printf` is another program, since the password would be its argument. Tried back to OpenSSH 8.2.
- **S6, telling failures apart.** (As built.) `ssh` writes its own words to a pipe (`-E`), apart from the program's `stderr`, so a program can't be mistaken for it. A lost connection is the one thing it says
  on `stderr`. At the log level where it says enough (`DEBUG1`, for the server's software), it also passes on the server's greeting, which is then at the start of `stderr`.
- **S6, stopping.** (As built.) When mi itself is told to stop, it now ends every run first. Before, a program that `call_command` had started went on.
- **S7** (As built.) also replaces a pinned key: `add-ssh NAME USER@HOST` with nothing else, for a command that is there. What a `sudo` run may do is said with `allow_lines`: `--allow` is a pattern for all arguments.
- **The local model** isn't offered a command with `ssh`, and `run_command` refuses one: nobody has measured what a small model writes for a shell.
- **`sudo`.** (As built.) mi may kill `sudo` but not what it started, so a run past its time says that the program may still be running. A program that the user could change is refused,
  and so is one with a folder or a link on the way to it that they could: whoever may write a folder can rename what is in it, unless it has the sticky bit. With a
  `NOPASSWD` rule `sudo` doesn't read the password and the program gets it on its stdin: the guide says not to use it there.

## `sudo` on this machine

`mi commands add sudo --program /usr/bin/apt-get --allow "…"` writes a command that runs `sudo` for **one** program, and asks the user for the password in mi's dialog on each run, with the exact command in it. The password is never stored. `sudo -k`
first, so that no earlier one counts. The docs say when a `NOPASSWD` rule for one exact command is the better answer, also for a server above.

## Not in it

- **An interactive session, port forwarding, or copying files.** Each needs limits of its own.
- **Certificates of an SSH CA, hardware keys, jump hosts.** Later, if somebody asks.
- **Knowing what a command does.** `allow_lines` is the owner's list. mi doesn't judge that `systemctl status` only reads.

## What it doesn't protect

What an allowed command can do on the server, it can do. A program that takes a file name can read the files its user may read, so the account on the server should be one that may do little: the guide says how to make it.

## Decisions taken for the operator

| Choice | Default taken | Instead | To undo |
|---|---|---|---|
| A tool of its own | No, `call_command` | `run_on_server` | none needed |
| Runs that no line lists | Refused when there are `allow_lines`, asked when there are none | Always ask | `ask_other = true`, or its default in `config.py` |
| The user's own `~/.ssh/config` | Not read: an agent that can write there could add a `ProxyCommand` that gets the password | Read it | the `-F none` in the argument list |
