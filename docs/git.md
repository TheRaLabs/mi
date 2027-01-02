# Let Claude Code push to GitHub without giving it your token

Your agent runs `git push`. git talks to mi on your own computer, with a made-up token. mi puts the real one in and passes the push on, to the one repository that
you named. The agent never has the token, and nothing it does with git can send it anywhere else.

```bash
mi with app_git -- git push
```

It works for `git clone`, `pull` and `fetch` too, with GitHub, GitLab, Bitbucket and a server of your own. git needs no change, and neither does your repository.

## 1. Make a token for that repository

On GitHub, make a [fine-grained token](https://github.com/settings/personal-access-tokens/new): under **Repository access**, choose **Only select repositories** and
pick the one. Under **Permissions**, give **Contents** read and write. To change files in `.github/workflows` it needs **Workflows** too.

On GitLab, that is a project access token with `write_repository`. On Bitbucket, a repository access token with write access.

## 2. Give it to mi

```bash
mi secrets add app_git --keychain keychain://mi/app_git --store --git https://github.com/OWNER/REPO
```

It asks you for the token and keeps it in your keychain. `--git` takes the address in any form that you copy it, also `git@github.com:OWNER/REPO.git`. Give it again for
another repository that the same token is for. For a server that wants your user name with a token, add `--git-user NAME`.

This is what it writes:

```toml
[secrets.app_git]
ref = "keychain://mi/app_git"
allow_urls = ["https://github.com/OWNER/REPO.git/"]
inject = ["auth"]
auth = "basic"
basic_user = "x-access-token"
confirm = false  # mi can't show you what is in a push
scripts = true
```

## 3. Push

In the repository, you or your agent:

```bash
mi with app_git -- git push
```

- **Your remote can stay as it is,** `https://github.com/OWNER/REPO` or `git@github.com:OWNER/REPO`, with or without `.git`. For this one command, git goes to mi in place of that address. If git
  didn't ask mi for anything, mi says so.
- **Your agent usually finds the command by itself,** in mi's `list_secrets`. In Claude Code's auto mode it did so in 9 of 10 runs, when it was only told "commit my change and push it" ([how we tried it](what-an-agent-can-do.md#in-claude-codes-auto-mode)).
  To be surer, write "Push with `mi with app_git -- git push`" in your `CLAUDE.md`. The key has `confirm = false`, so in auto mode it can push without anyone being asked, with that line or without it.
- **Each push is in the record:** `mi history --uses`.

## What the agent can still do

- **Push what it likes to that repository,** a force push too. mi can't show you what is in a push, since git packs it, so it doesn't ask you about one. Protect your branches
  on the server: on GitHub, a [ruleset](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets) for
  `main` that asks for a pull request. To bound how often, add `--max-changes 20/day`. A push counts as one or two changes, and a clone or a pull as up to three.
- **Push without mi, if you are signed in.** An agent that runs as you can use your SSH key, what `gh auth login` left, and the passwords that git keeps in your keychain. This guide
  helps where it has none of them, such as [in a container](agent-in-a-container.md), or where your settings keep it from them.

## What doesn't work

- **More than 64 MB at once.** Make the first push of a big repository yourself.
- **Git LFS.** We haven't tried it, and its files go to other addresses, so expect it to fail.
- **A remote with your user name in it,** as Bitbucket gives it (`https://NAME@bitbucket.org/…`), or **one over SSH on a port of its own** (`ssh://git@git.example.com:2222/…`). Set it
  to the repository's plain https address first: `git remote set-url origin https://…`.
- **A server of your own that doesn't take `.git` at the end of a repository's address.** mi always asks with it, as GitHub, GitLab, Bitbucket, Gitea and Forgejo take it.
- **Git before 2.31** (March 2021) doesn't know the settings that send it to mi.
- **Repositories whose names begin alike,** such as `app` and `app-two`: inside `mi with app_git`, git can't reach `app-two`.

## What we tested

On 2 January 2027 we pushed a branch of mi itself to GitHub this way, and fetched and cloned from there, with git 2.54 on a Mac and a token from `gh`. The remote was a `git@github.com:…` one.

mi's own tests run on macOS, Linux and Windows, with git's own server program (`git http-backend`) and a made-up token: a push with each way to write the remote, one of 3 MB, a clone, a
pull, a token that the server refuses, and a script that tries to send the token to another repository.

**We haven't tried GitLab or Bitbucket.** Their user names and permissions above are from their docs, read the same day.

Next: [run a script with a key it never sees](scripts.md), and [read-only keys for an API](configuration.md#read-only-keys).
