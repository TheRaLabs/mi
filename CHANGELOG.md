# Changelog

Changes a user of mi can notice, newest first. Each release's notes start from its
section here.

## Unreleased

## 0.5.0 (2027-01-02)

**Before you upgrade:**

- **On a Mac, a key longer than 128 characters may be stored without its end,** such as one of OpenAI's for a project. That's so if you typed or pasted it in the terminal, for
  `mi secrets add --store` or `mi secrets rotate`, with mi 0.4.0 or earlier. A key that you gave mi in a dialog is whole. After the upgrade, `mi secrets test NAME` says if a key may have been cut, and how to store it again.
  On any system, a key pasted into the terminal in two lines was kept without its second line, and mi can't tell that afterwards: if a site refuses a key, store it again.
- **Restart your agents once after the update,** and `mi serve` if you run it, and update the plugin for Claude Code, which has a mi of its own: `claude plugin update mi@theralabs`, then check that it says 0.5.0. Otherwise a mi 0.4.0
  goes on beside the new one. It knows nothing of `mi lock --all` and goes on using your keys, also if it is started later. It doesn't wait for its turn to ask you something, and both may change the config at the same moment.
- **Your agent sees more of an answer.** mi took ids, names under `key` such as Jira's PROJ-123, and the token of the next page for keys, and hid them. Now it shows them. So a service that
  hands out a new key in a field called `id`, `uid`, `cursor` or `next_token`, in no format mi knows, shows it to your agent too. Keys that mi holds stay hidden. Under Fixed, "What an agent needs for its next request" has the rest.
- **Some requests are refused that went out before.** mi reads `_` in a header's name as `-` now, as many servers do:
  - a header that is there twice, such as `Accept` and `accept`, or `X-Foo` and `X_Foo`;
  - a header that mi sets or refuses itself, in that spelling: `Accept_Encoding`, `Transfer_Encoding`, `If_Range`. `Request-Range` is refused in any;
  - any `Content_…` header: write `Content-Type`.
- **A change that asks you first is refused if a dialog can't show it as the server will read it:** its body is compressed, in another charset than UTF-8, or a form with a field in base64 or quoted-printable.
- **An answer is withheld if it is some bytes out of the middle of a longer one,** since a part of a key looks like none.
- **A key that may only make some changes can send a file now,** in a form. Its URLs and methods hold as before.
- **An agent can have an answer written to your disk,** where mi kept none before: it asks for that with `save`. What mi hides from the agent is not in the file. Your own data is. It's in mi's own folder, where only your user account can read it, and so any program that you run, and mi
  removes it after 7 days. `response = "status"` for a key rules it out, and then the agent sees no answer of that key at all.
- **An agent doesn't see `run_task` before `mi init` has set up the model,** nor `call_command` before you have a command.
- **A key that an agent asks you for with a GraphQL address may only read,** unless the agent puts `POST` in front. The keys that you have stay as they are.
- **A question closes when the agent that asked has left or cancelled,** so a late yes does nothing. `mi mcp` ends about five seconds after its input is closed: a script that pipes requests into it
  has to keep the input open for a call that takes longer.
- **A key typed in the terminal is asked for by mi on a Mac,** as `Value for NAME (not shown)` and `Again`, where macOS's own tool asked before. That matters to a script that answers the question.
  A key pasted in two lines is refused.
- **`list_secrets` says `"confirm": "changes"`** for a key where it said `false`, if mi asks you before a change with it. mi asked before too, and only the answer is new.
- **The plugin for Claude Code needs a Python 3.11 or newer that is there already.**
- **Once you use what is new, mi 0.4.0 can't read your config.** Before you go back to it, take out `[mail]`, `locked`, `scripts`, `max_changes`, `max_uses`, `confirm_seconds`, `agent_read_mail`, each server
  under `[mcp_servers]` that has a `url`, and a sign-in that you made with `mi secrets login --mail`.
  Your locks and limits are gone then: a key that was locked can be used at once. If one has to stay shut, take the key out of mi's config too.

### Added

- **The guides are a website too:** https://theralabs.github.io/mi/. A guide says there when it needs something that isn't released yet.
- **A guide for 1Password and Bitwarden:** [use a key that stays there](https://github.com/TheRaLabs/mi/blob/main/docs/1password-bitwarden.md) from Claude
  Code, Codex or Cursor, and when their own tools are the better choice. It needs nothing new. Not tried with a real account at either.
- **A script can use a key without having it:** `mi with openai -- python report.py`. The script gets a made-up key and an address on your own machine,
  and mi puts the real key in and passes the request on. There is no proxy to set up, and no certificate.
  - OpenAI's, Anthropic's and Gemini's SDKs find both by themselves. For any other script, `--env 'NAME={key}'` and `--env 'NAME={url}'` say where it
    looks.
  - Each key needs `scripts = true`, which only you can set. What the key may do is what its settings say, as with `call_api`.
  - An answer shows more here than through `call_api`, which also hides what only looks like a key:
    [the guide](https://github.com/TheRaLabs/mi/blob/main/docs/scripts.md#what-to-know-before-you-turn-it-on) says what that means. mi 0.4.0 and
    earlier refuse a config with `scripts`.
- **A key that may only make some changes can send a file now,** in a form as browsers, curl and the usual HTTP libraries write one. mi couldn't tell
  whether such a form asks the server for another method, so it refused them all. It still refuses one that is written in an odd way.
- **A question can stay open longer than a minute:** `confirm_seconds` under `[limits]`, up to an hour, for when you aren't at your desk. Over MCP, it closes when your
  agent cancels its call. A question about a key or a change no longer uses up a task's own time, so a late yes still counts.
- **You can limit how often a key is used:** `max_changes = "20/day"`, `max_uses = "500/day"`, or per hour. At the limit nothing is sent, and only
  you can raise it. All your agents share the count, and a new session doesn't reset it, so an agent in a loop can't make the same change 500 times.
  - `mi secrets add` takes `--max-changes` and `--max-uses`, and `list_secrets` tells an agent what is left.
  - [The guide](https://github.com/TheRaLabs/mi/blob/main/docs/configuration.md#limit-how-often-a-key-is-used) says what counts.
    mi 0.4.0 and earlier refuse a config with a limit.
- **A key can be locked until you need it, and everything can be turned off at once.** With `locked = true`, a key can't be used until you run
  `mi allow NAME --for 4h`. mi asks you in a dialog, and after that time the key is locked again by itself. It works for env files, databases, mailboxes, commands and MCP servers too.
  - `mi lock --all` turns off everything mi does for your agents, in every mi that is running, until `mi allow --all`. An MCP server that mi started is stopped. What had already
    left isn't taken back.
  - No agent has a tool for either. `list_secrets` tells it what is locked, and `mi allow` tells you.
  - [The guide](https://github.com/TheRaLabs/mi/blob/main/docs/configuration.md#open-a-key-for-a-while-or-turn-everything-off) says what it doesn't stop, such as an agent
    with an open shell that changes mi's files. mi 0.4.0 and earlier refuse a config with `locked`. Restart your agents once after the update: an older mi that runs on doesn't know the lock.
- **Git can push with a token it never has, to one repository only:** `mi secrets add app_git --git https://github.com/OWNER/REPO`, then `mi with app_git -- git push`. Clone, fetch
  and pull work too, with your remote as it is. mi can't show you what is in a push, so it doesn't ask about one: [the guide](https://github.com/TheRaLabs/mi/blob/main/docs/git.md)
  says what to set on the server.
- **`call_api` can return only a part of a JSON answer:** `fields`, such as `["number", "user.login"]`, taken from each item of a list.
- **`call_api` tells your agent when a list has more pages,** also where an API says so only in a header, as GitHub, Shopify and Okta do: `next_url`, and `total` if the API counts them. Before,
  an agent took the first 25 for all there were. After a 429 it says how long to wait, and if your agent asks again at once, mi holds the request until then, for up to 45 seconds.
- **`call_api` can put a whole answer in a file:** `save`, for a long CSV or JSON, up to 10 MB. mi chooses the folder and the name, and removes the file after 7 days. A PDF or a picture is
  saved only for a key with `scripts = true`. [The guide](https://github.com/TheRaLabs/mi/blob/main/docs/what-an-agent-can-do.md#a-whole-answer-in-a-file) says what is in it.
- **`mi attach` works for MCP servers over HTTP too,** and not only for programs: `mi servers add NAME --url URL --secret SECRET`. Your agent never has the key.
  - The key goes only where its `allow_urls` says. It may be a sign-in, or a key that mi swaps for a token, and mi gets a new one when that ends.
  - So your agent can use
    [Google's own servers for Calendar and Gmail](https://github.com/TheRaLabs/mi/blob/main/docs/mcp-servers.md#google-calendar-and-gmail),
    as Google's terms ask of an AI agent. Not tested with a real Google account.
  - An answer that is compressed, or in another charset than UTF-8, is withheld, and your agent is told why: a key in it could get past mi.
  - The guide says more: [A server over HTTP](https://github.com/TheRaLabs/mi/blob/main/docs/mcp-servers.md#a-server-over-http).
    mi 0.4.0 and earlier refuse a config where a server in `[mcp_servers]` has `url`.
- **An agent can read your mail without its password, and never send any.** You name a mailbox and its folders under `[mail]`, or let
  `mi mail add NAME` ask: it signs in once and shows you the folders to choose from.
  - The new MCP tool `read_mail` searches one folder, or gives the text of one mail. Nothing in the mailbox changes, and no mail becomes read.
  - `draft_mail` leaves a plain text draft in the folder that you name with `drafts`. mi has no code that sends.
  - Mails that read like a sign-in code, a password reset or a confirmation link are held back, since they open your other accounts. It is
    a net with holes: read [the guide](https://github.com/TheRaLabs/mi/blob/main/docs/read-mail.md) before you give an agent your main mailbox. `show_codes = true`
    turns it off.
  - Only the plain text of a mail is read, without invisible characters. mi doesn't read its HTML, where a text can be hidden from you. A mail with
    only an HTML version is listed, with `html_only`, and its text stays with you.
  - **You can name the senders:** with `senders = ["@supplier.com", "ann@example.com"]` an agent gets nobody else's mails. No need to forward
    mails to a second account. It goes by what a mail says, and anybody can write a false sender into one if your provider lets that pass.
  - A link shows its domain only, as `[link to example.com]`, since what follows can open an account. You open it in your mail program. `links = true` shows it all.
  - An agent can't raise the limits: the folders, the senders, the days back (90) and the number of mails in one answer (25).
  - An agent can use a mailbox as soon as you add one. `confirm = true` asks you before each use, and `[security] agent_read_mail = false` turns
    both tools off. An agent in a container has no mail.
  - `mi mail check`, `read`, `list` and `remove` are for you. `mi certs add imaps://HOST:993` pins a mail server's certificate.
  - [A guide for Hermes Agent](https://github.com/TheRaLabs/mi/blob/main/docs/hermes-agent.md): a profile that reads your mail and can do nothing else.
  - Tested with a real mail server on our own machine, and with no account at any provider. Outlook needs a sign-in with a browser
    (`mi secrets login NAME --mail`), which nobody has tried there yet.
  - mi 0.4.0 and earlier refuse a config that has `[mail]`.
- **`mi scan` finds keys that are already in the files your agents keep:** transcripts, prompt history, pasted text and MCP
  configs of Claude Code, Claude Desktop, Codex, Cursor, VS Code, Gemini CLI, opencode and Windsurf.
  - It says which file, what kind of key, how often, and where to replace it. It never shows a key or a part of one, so
    your agent may run it too. It changes nothing and sends nothing.
  - It knows the formats of 41 kinds of key, and checks the checksum in GitHub's and npm's tokens, so an example in a guide
    isn't reported. In a config file it also goes by names such as `GITHUB_TOKEN`.
  - `mi scan --key NAME` asks whether one key that mi has is in any of those files, in any form.
  - A file it can't read is named, and never counted as clean. Codex compresses its older transcripts with zstd, which
    needs Python 3.14 to read: `uvx --python 3.14 mi-subagent scan`.
  - The new guide, [Find the keys your agents already have](https://github.com/TheRaLabs/mi/blob/main/docs/find-leaked-keys.md),
    lists every place it looks, and what it leaves out.
- **`mi hook on` hides a key that a command prints from Claude Code,** and from its transcript. It is off until you turn it on: it shows what goes into your Claude Code settings,
  asks, and keeps a copy. `mi hook off` takes it out again.
  - It knows a key by its format, or by a label before it. It catches accidents, and it is no guard.
  - It can't hide what a command that fails printed, since Claude Code doesn't let a hook change that. The
    [guide](https://github.com/TheRaLabs/mi/blob/main/docs/keep-agents-out-of-env.md#hide-a-key-that-a-command-prints) has the rest.

### Changed

- **A GraphQL address that an agent asks a key for may only read,** unless the agent puts `POST` in front. The dialog says "read only, GraphQL", and a query no longer asks you whether a
  change is all right.
- **An agent sees `run_task` only once `mi init` has set up the model,** and `call_command` only once you have a command. Claude Code hears of it at its
  next call; an agent over HTTP, or one with MCP's newest version, when it asks for the list again.
- **`list_secrets` says how to let a script use a key,** and which address a script has to send to: agents told people to put the key in a shell, or sent the made-up key to the real site.
  `mi with` also gives a script `MI_NAME_API`, which has the path of the key's first allowed URL, and `{api}` in `--env`.
- **A long text or CSV that mi cuts ends with a line that says so,** and how many lines there are.
- **A refused header says why,** such as `Range`, and what to do in its place.
- **The plugin for Claude Code runs one version of mi, and checks the hash of what it downloads.** Before, it ran whichever version `uvx` had or found.
  The plugin's version is mi's now, so it goes from 1.0.0 to 0.5.0.
  - It gets a new mi when you update it: `claude plugin update mi@theralabs`.
  - It needs a Python 3.11 or newer that is there already. `uv python install 3.13` gets one.

### Fixed

- **The command in the guide that keeps Bitwarden's session key in a Mac's keychain** asked you for a value instead of taking the key from `bw`, when you
  ran it in a terminal. [The new one](https://theralabs.github.io/mi/stores.html#bitwarden) takes it.
- **On a machine with no screen, mi says what it refuses and how to allow it.** `list_secrets` says `"confirm": "changes"` where nothing is set, since
  `call_api` asks before a change then too. A refusal gives the entry for `allow_urls` that lets that one method through, and `mi secrets add`
  tells you when you add a key.
- **A refused key comes with a command that replaces it,** with the file, the key and `--overwrite` in it, where no dialog can be shown.
- **A server on `localhost` is found when it listens on one of its two addresses only.** mi tries each address that it may reach. It sends the
  request once.
- **A key for a plain `http` address** gets both settings it needs, ready to paste. Before, the second came up only at the first call.
- **`health` says when the local model can't start,** and a task says what to install (`libgomp1`).
- **A key pasted in two lines is refused** by `mi envfile set` and wherever else mi asks at the terminal, and no longer stored without its second line. mi
  says how many characters it took, and when there is a space at either end. With `--store` on Linux, `secret-tool` asks, and still takes one line: mi says so
  first.
- **A key longer than 128 characters was cut on a Mac,** such as one of OpenAI's for a project, when you stored it with `mi secrets add --store` or
  `mi secrets rotate`. macOS's own tool asked for it, and keeps no more. mi asks now, and keeps up to 3,700 characters, or says that a key is too long. Did a site refuse your key? `mi secrets test NAME` says if it may have been cut, and how to store it again.
- **`mi with` says which variables it set** when the key goes to a host whose SDK it doesn't know, such as OpenRouter, with an `--env` line to start from.
- **A server at home that mi refuses** (`private_address`) comes with the command that allows it, `mi certs add`. And after a password is stored, mi names
  `mi commands add-ssh`, which uses it for SSH.
- **`mi with` no longer leaves its command running** when it is told to stop just as that starts.
- **A task that runs out of time** names the limits to raise: `model_seconds` and `task_seconds`.
- Smaller: a mistyped key in `mi with` gets an answer for a person, `mi secrets list` and `mi scan` say when there is nothing, `--dotenv PATH` without `dotenv://`
  is given back with it, and an address that isn't allowed says that only you can allow it.
- **An agent didn't know that mi can hold your server's password.** When Claude declined to type one from the chat and nothing was set up in mi, it told you only
  that. mi now gives it the two commands for you to run, and `mi certs add` for a server on your own network, where it guessed at a setting.
  - A new guide says what to do when an agent won't use a password you gave it: https://theralabs.github.io/mi/agent-wont-take-a-password.html.
- **A question about a change could show something else than the server reads,** if the request said that its body is compressed or in another charset than UTF-8.
  Such a change is refused now where you would be asked.
- **A server could be asked for a part of an answer in two ways that mi didn't know,** the `Request-Range` header and one written `If_Range`, and a part of an echoed key is
  one mi can't recognise. Both are refused now, and an answer that is some bytes out of the middle isn't shown.
- **A header that is there twice, or is written with `_` for `-`, can mean something else to a server than to mi.** mi reads both spellings as one now, and refuses what it refused with `-`, and any `Content_…`.
- **What an agent needs for its next request came back as `[REDACTED]`,** in an answer that said `ok`. mi took ids and names for keys: those of
  Stripe, Google Drive, Microsoft Graph and most databases, Jira's issue keys, S3's file names, many branch names, and the token or
  cursor of the next page. Every earlier release has this, and no setting helped. They are readable now, and keys are found as before.
  - The price: a service that hands out a new key in a field called `id`, `uid`, `cursor` or `next_token`, in no format mi knows, now shows it to your agent. Keys that mi holds, known
    formats, and anything under `session`, `token` and their like stay hidden, in an `id` too.
    [The threat model](https://github.com/TheRaLabs/mi/blob/main/THREAT_MODEL.md) has the rest.
- **An API's answer over 64 KB was cut in the middle,** so an agent couldn't read its JSON. GitHub's page of 30 issues is about twice that. Now whole
  items are left out, or the end of a long text, and mi says where and how much.
- **A key after two labels in a row came through:** `token: API key: k3j9x0abq7ze`. mi took the second label for the value of the first, and
  went on behind it. Every earlier release has this. It matters for a key in no format mi knows, since the others are found without a label.
- **A sign-in could end with `mi can't wait on port (any)`,** when another program had the port that mi picked. mi takes another one now.
- **What an agent had asked went on after the agent had left.** You could still say yes to its question, and the change was made with nobody there.
  Now its question closes, and nothing more is sent for it. The same holds for `mi attach`, and for a client of `mi serve` that hangs up.
  - With a slow site, `mi mcp` stayed for up to three minutes. It now ends about five seconds after its agent.
  - When an agent cancels a request that is already under way, mi hangs up at once. For a change it says that it may have arrived or not.
- **A question could stay on the screen after its mi had ended,** if mi was told to end at a bad moment, such as just as the question opened. It closes
  with its mi now, whenever that is.
- **Two agents could ask you something at the same moment,** one dialog over the other, so that a click meant for one could answer the other. Each
  session has a mi of its own, and they didn't know of each other. Now you get one question at a time, in the order they came. The others wait
  up to `queue_seconds`, and a question whose agent gave up leaves the line.
  - Tested with a stand-in for the dialogs. Nobody has watched two real ones take turns yet.
  - An older mi that still runs doesn't wait, and has its own lock on the config file. Reconnect or restart the sessions that were open when you upgraded.
- **A setting that is new in mi looked like a mistake to a session that was still open from before the upgrade:** `unknown key(s)`, until you fix the
  file. That could make you take your own limit out again. From this release on, mi says which version the session runs, and to reconnect or restart it.
  It still does nothing until then: it never ignores a setting it doesn't know.
- **On Windows, `mi secrets add` could fail with "permission denied"** while an open session was just reading the config. It waits for that moment now.
- **With `MI_HOME` set, mi still needed to write in your home folder** to change its config, and it left an empty file there for each config it ever
  changed. That lock is now a small hidden file beside the config, which goes again in a moment. The locks of keychain items stay where they
  were, since all your mi share one keychain.
- **With a DNS server that doesn't answer, a request ignored its time limit,** and a cancel too. It now ends after `http_seconds`, and says what is wrong.
- **Behind a company's proxy, mi only said that the host could not be resolved.** It now says that a proxy is set and that mi uses none, and so does `mi doctor`.
  Where the network inspects TLS, mi no longer leaves you with pinning each site: it names `SSL_CERT_FILE`, which takes the company's own certificate once for all
  ([the guide](https://github.com/TheRaLabs/mi/blob/main/docs/configuration.md#behind-a-companys-proxy-or-a-network-that-inspects-tls)).
- **`mi attach` could go on after its agent had left,** if the agent had stopped reading what mi told it before. It ends now, except on Windows, which
  doesn't say that a pipe was closed.

## 0.4.0 (2026-12-30)

**Before you upgrade:**

- **This fixes eleven security faults,** the first eleven under Fixed. Eight of them are in every earlier release, and 0.3.6 has the other three.
- **An agent can now run your `[commands]` with arguments it writes itself,** with `call_command`. A
  command that takes any argument asks you first, even if it never did in a task. To turn it off:
  `[security] agent_call_command = false`.
- **mi refuses your config if a key's `auth` names a header that steers the request,** such as `header:Host` or
  `header:X-Original-URL`. The error names the key and the header.

### Added

- **Another MCP server can have its key without your agent seeing it.** Your agent's config names `mi attach github` in place of
  the server. mi starts the server with the key from your store, and takes the key out of all it says.
  - `mi servers add NAME --env VAR=SECRET -- PROGRAM ARGS` adds one and prints the line for your agent. `mi servers check NAME`
    starts it and lists its tools. `mi servers list` and `remove` go with them, and `mi doctor` says when a server's program is
    gone.
  - `--allow-tool` and `--deny-tool` say which of its tools the agent gets. A call to any other never reaches the server.
  - `mi history --uses` shows each start and each tool that was called, and never an argument.
  - It works before `mi init`. An agent in a container has none of these servers.
  - The server has the key, and mi doesn't put it in a sandbox: only add one that you trust with it.
  - The new guide is
    [Give another MCP server its key](https://github.com/TheRaLabs/mi/blob/main/docs/mcp-servers.md).
    mi 0.3.6 and earlier refuse a config that has `[mcp_servers]`.
- **An agent can run commands on your server over SSH, without your key.** `mi commands add-ssh nas agent@nas.lan --key nas_key --reads` shows the
  server's host key, asks you at the terminal, and adds a command that the agent runs with `call_command`.
  - What the agent writes is one line, with each word quoted so that no shell on the server reads more into it. Lines that match
    `allow_lines` run, and others are refused or, with `ask_other = true`, ask you. With no `allow_lines`, each run opens a dialog with the exact line.
  - The key goes to an `ssh-agent` of that run alone, and a password through a variable. Neither is ever in a file or an argument. A server that
    shows another host key gets neither.
  - `mi secrets add NAME --from-file FILE` keeps a private key for SSH in the keychain.
  - The new guide, [Let your agent look after a server](https://github.com/TheRaLabs/mi/blob/main/docs/ssh.md), also says how to make an account
    that may do little.
  - From Linux and macOS, to servers with a Unix shell. One that says it runs Windows, MikroTik or Cisco software is sent no command. Tested against OpenSSH servers in containers, and no real NAS or Proxmox.
  - The local model isn't offered these commands. mi 0.3.6 and earlier refuse a config that has one.
- **An agent can read a Kubernetes cluster and change nothing in it.** `mi commands add kubectl SECRET` adds `kubectl` with the lines that only read: `get`,
  `describe`, `logs`, `events`, `top` and a few more. Secrets, ConfigMaps, `exec` and what prints environment variables, such as `-o yaml` or `describe pod`, aren't among
  them. Logs, events and annotations are shown as they are. `--namespace` limits it to some namespaces.
  - `kubectl` gets the kubeconfig on its stdin, so the agent never has it. `mi secrets add NAME --from-file FILE` keeps one in the keychain, and refuses one that
    signs in with a program or names other files.
  - The guide, [Let your agent read a Kubernetes cluster](https://github.com/TheRaLabs/mi/blob/main/docs/kubernetes.md), starts with an account in the cluster that can
    only read, which is the real limit. Tested on k3s, and not on EKS, GKE or AKS.
- **`allow_lines` for any command** judges all its arguments as one line, which `allow_args` can't: `["(issue|pr) list( --repo me/[a-z][a-z-]*)?"]`. `deny_lines` and
  `ask_other` go with it.
- **`mi commands add sudo --program /usr/bin/apt-get --allow "install nginx"`** lets an agent ask for one program as root. You type your password into a dialog
  that shows the exact command, each time, and mi keeps it nowhere.
- **mi can use an API that gives no key,** such as Microsoft Graph, Jira or Google Calendar: `mi secrets login NAME` signs you in
  with your browser, once. The refresh token goes into the OS keychain, and your agent never sees it or the tokens mi gets with it.
  - `--provider google`, `microsoft` or `atlassian` fills in the addresses. Any other service that follows OAuth 2.0 works
    with `--auth-url` and `--token-url`. You make the app at the service yourself, and give its client ID.
  - Many services give a new refresh token each time. mi stores it before it goes on, and several mi on one machine take turns, since using
    an old one twice can end the sign-in.
  - When it has ended, the answer is `needs_user` with the command to run. `mi doctor` and `list_secrets` say when nobody has signed in yet.
  - The new guide, [Let your agent use a service you sign in to](https://github.com/TheRaLabs/mi/blob/main/docs/sign-in.md), has every step.
    For Google, read its note first: Google's terms say that an AI agent must use Google's own MCP servers, with one exception.
  - Tested against a local server only, and with no real account at any of the three.
  - mi 0.3.6 and earlier refuse a config that has one.
- **An agent can query a Postgres database without its password, and change nothing in it.** You name the
  database under `[databases]`. The agent writes one SQL statement for the new MCP tool `query_db`, and mi runs it
  in a read-only transaction that the agent can't make writable, then rolls it back.
  - `mi databases role NAME --hide TABLE.COLUMN` prints the SQL for a role that may only read, and not those columns.
    `mi databases add NAME --store` keeps the connection URL in your keychain, and `mi databases check NAME` says what
    its role may do.
  - An answer has at most `max_rows` rows, and a query runs for at most `timeout_seconds`. The agent can raise neither.
  - mi refuses a role that could do harm by reading: a superuser, or one that may run programs, read the server's
    files, use replication or call `dblink`. `allow_powerful_role = true` accepts it.
  - `mi history --uses` shows the exact SQL and how many rows came back.
  - The connection needs TLS with a verified or pinned certificate, except to this machine. `mi certs add postgres://HOST:5432` pins one.
  - An agent can use a database as soon as you add one. `confirm = true` asks you before each query, and
    `[security] agent_query_db = false` turns the tool off. An agent in a container has no databases.
  - The new guide is
    [Let your agent query a database](https://github.com/TheRaLabs/mi/blob/main/docs/query-a-database.md).
    An earlier mi refuses a config that has `[databases]`.
- **An agent in a container or a VM can use your keys while they stay on your computer.**
  `mi clients add box --secret github` gives it a token of its own, for the keys you list.
  - With it an agent can use `call_api`, `run_task`, `check_secret`, `list_secrets` and `health`. For it there are
    no commands, env files, plugins or `request_secret`, and a key you didn't list reads like one that doesn't exist.
  - `mi serve --allow-host host.docker.internal` lets a container reach mi by that name. mi still listens
    on 127.0.0.1 only, and through such a name only a client's token works.
  - A client can't reach your private network unless you name a host for it with `--private-host`.
  - The first client you add replaces mi's main token, since a container may have been given that one. An
    agent on your computer that connects to `mi serve` then needs the new one from `mi token`.
  - Each client has one call going at a time. The records and the dialogs show the name you gave it.
  - The new guide is
    [Let an agent in a container or a VM use your keys](https://github.com/TheRaLabs/mi/blob/main/docs/agent-in-a-container.md).
- **A key can now be limited to reading with GraphQL,** where a read is a POST like everything else.
  Start an `allow_urls` entry with `GRAPHQL-READ`: `"GRAPHQL-READ https://api.linear.app/graphql"`. mi
  reads each request's body and sends only queries. A mutation is refused, and so is a body or a URL
  that could hide one.
  - A query sent this way counts as a read, so `call_api` and `confirm = "changes"` don't ask about it.
  - The entry is for that exact address, and allows no GET.
  - It can't help with a server whose queries change something. A key limited at its provider is
    still safer.
  - `request_secret` takes such an entry too, and its dialog says "read only, GraphQL".
  - mi 0.3.6 and earlier refuse a config that has one.
- **mi can use a key with a server that has its own certificate,** such as a Proxmox or a NAS at home.
  `mi certs add https://pve.lan:8006` shows the certificate's fingerprint for you to compare, and pins it
  once you say yes at the terminal. mi then accepts that certificate from that host and port and no
  other, and checks it before it sends anything. `mi certs list` and `mi certs remove` go with it, and
  `mi doctor` lists the pins. The new guide,
  [Let your agent read your home server](https://github.com/TheRaLabs/mi/blob/main/docs/home-server.md),
  uses Proxmox as the example. An earlier mi refuses a config that has `[tools.certs]`.
- **`mi secrets add` names that command** when a URL looks like a server on your own network.
- **`call_command`: an agent that knows which of your commands to run, and how, runs it directly.** No
  model runs, so it takes as long as the program does, and it works before `mi init`. Your
  `allow_args`, `deny_args` and `arg_count` hold. A dialog shows the run first unless `allow_args` or
  `arg_count = 0` limits the arguments, or `confirm = false` is written. Over HTTP it is
  `POST /v1/command`.
- **`mi commands run NAME ARGS...`** does the same from your terminal.
- **`list_secrets` shows what each command accepts,** and whether `call_command` will ask.
- **The records say which agent.** Each line of `mi history` and `mi history --uses` now has the name and
  version the agent's program gives over MCP, such as `claude-code 2.1.0`. It is that program's own
  word: mi decides nothing by it. Over `mi serve`, an older client gets an `Mcp-Session-Id` for this, which
  it sends back by itself.
- **`mi history` and `mi history --uses` take `--since`** (`90m`, `2h`, `7d` or a date) **and `--client`**
  (part of a program's name). With `--since` you get every line since then, not only the last 50. **`--jsonl`** prints one
  JSON object per line, for a log tool; `--json` prints a list, as before.
- **`mi history --keys`** has a line for each configured key: when its value was last stored through mi, and
  when, how often and by which programs it was used. A key that is never used is one to remove or to narrow.
- **`mi doctor` names the keys whose value mi stored over 180 days ago** and hasn't replaced. It is a
  note: the exit code doesn't change.
- **mi can read a secret from any store that has a command.** `[stores.command.NAME]` says which program
  prints the value, and `ref = "NAME://path#field"` names one. The program gets no shell, no input, none
  of mi's environment but what `pass_env` names, and your home folder only with `real_home = true`.
  - `mi stores add vault|doppler|infisical|aws|gcloud|gopass` writes the block. HashiCorp Vault and gopass
    were tested with the real thing. The other four were not yet, and mi says so when you add one.
  - mi 0.3.6 and earlier refuse a config whose secrets use such a store.
- **More ways to send a key,** for APIs that don't take a bearer token or a plain header:
  - `auth_prefix = "Token "` puts text before the key in a header, as Proxmox, Discord and Okta want it. Store
    only the key as the value, and an answer that repeats only the key is redacted too.
  - `auth = "query:api_key"` puts the key in the URL, for an API that takes it nowhere else. mi adds it as the
    request leaves, and shows and records the URL without it. The site may still log it, so prefer a header.
  - `call_api` takes a list of up to three names as `secret`, for an API that wants several keys at once,
    such as Datadog. Each key is checked, asked about and recorded as it is alone.
  - `request_secret` takes `auth_prefix`, and its dialog shows it.
  - mi 0.3.6 and earlier refuse a config that has the first two.
- **`mi secrets add NAME --api proxmox`** fills in the URL and how the key is sent, from the API's own docs. It knows
  17 services, from Anthropic to Stripe: `mi secrets add --help` lists them. `--auth-prefix` sets the prefix by hand.
- **`list_secrets` and `mi secrets list` say how a key is sent** when that isn't as a bearer token.
- **mi can swap a key for a short-lived token,** for APIs that don't take the key itself: a GitHub App, a Google service
  account, and OAuth client credentials, as HaloPSA has. The secret gets a `[secrets.NAME.exchange]`. The key then goes only to the
  server that gives the tokens, and the token only where `allow_urls` says.
  - `mi secrets add NAME --github-app APP_ID --installation ID --from-file app.pem` stores the key file in the keychain and
    writes the config. `--google-scope` does the same for a service account's JSON file, and `--token-url` with `--client-id` is for an
    OAuth client.
  - A token is kept in memory only, until a minute before it ends. A GET or HEAD that is answered with 401 is sent once more with a new one.
  - `mi secrets test` and `check_secret` do the swap, and say whether it was the key or the token that was refused.
  - `mi secrets rotate NAME --from-file FILE` replaces a key file.
  - Tested with made-up keys only: GitHub and Google read the request and said that they don't know the app or the account.
  - mi 0.3.6 and earlier refuse a config that has an `exchange`.

### Changed

- **A certificate mi can't verify is now reported as such:** `cert_untrusted`, or `cert_changed` for a
  pinned server, with `needs_user` and what to do. It was `network` and the name of a Python error. In
  `run_task` it now ends the task, and the summary says what the task had sent before.
- **Callers of one mi now take turns in the order they came,** for a task, a direct call or a dialog. One that asked
  again at once could get ahead of one that had waited.
- **A running `mi serve` notices a new main token,** with no restart.
- **A cancelled task stops the command it is running,** and so does Ctrl-C on `mi run`. The program used
  to run to its end. `mi history` says `cancelled`.
- **A request that writes the header its key goes in is refused.** It was sent with the key in its place, or, where the
  name was spelled in another case, with both.
- **`auth = "header:Host"`, and other headers that steer the request itself, are now config errors.** A key in one
  of them never worked. `request_secret` refuses a few more, such as `Cookie` and `X-Forwarded-Host`.
- **An answer that mi can't read for certain isn't shown.** `body` is then `null` and `withheld` says why: a charset mi doesn't
  read, many bytes that aren't valid in the charset the site names, a compressed answer, or no text at all, such as an image. Such an answer
  used to come back as broken letters. The status is given as before.
- **More forms of a value are taken out of answers:** percent-encoded with lowercase letters, as JavaScript encodes it,
  and in a URL inside another URL.
- **`mi doctor` exits 1 for a key or a command that can't work:** its store's tool isn't there, its file is missing, or the
  program of a `[commands]` entry doesn't exist. It says which, and it warns of a config or a key file that other users may read or change.
- **A config named with `--config` or `MI_CONFIG` has to exist** for a command that only reads it. A typo used to look like an empty config.
- `mi envfile set` no longer writes an empty value when you only press Enter.
- `mi databases add --ref dotenv://...` refuses a URL that mi can't use, as `--store` does.
- `list_secrets` shows `allow_lines`, `deny_lines` and what happens to `other_lines`, where a command has them.

### Fixed

- **Security: an agent could get a key back in another charset.** It asked for the answer in UTF-16, with a header or in the URL, and
  a site that repeats the key then gave it in letters that mi didn't recognise. mi now reads an answer in its own charset, and refuses the
  header `Accept-Charset`. Every earlier release has this.
- **Security: a key came back if a site or a program escaped some of its letters:** `aB+c%2Fd` for `aB+c/d`, `\u0026` or `&amp;` for `&`, `\/` for `/`,
  or a doubled quote. mi now reads such escapes, also those of one format inside another, in what it returns, records and checks. A place where a long key
  may be broken, such as `<wbr>`, no longer hides it either. It matters for a key with characters such as `&`, `/`, `<` or `=`. Every earlier release has this.
- **Security: a key came back in pieces if reading the answer cut it.** An Azure SAS token (`sv=...&sig=...`) that a site repeated by itself was read as the
  fields of a form, and a key with `<`, `>` or a quote in it could end a tag of a page that escapes nothing. No piece was recognised. mi now keeps a value whole while
  it reads an answer. Every earlier release has this.
- **Security: a key came back if a site wrote it all in capitals or all in small letters.** For a key whose letter case means
  nothing, such as a UUID or a hex key, that is still the key. mi now takes it out if it has at least 8 characters and
  a digit. Every earlier release has this.
- **Security: a key stored with a space or a line break at its end came back without it.** Servers and programs drop those, and mi looked for
  the whole value only. Every earlier release has this.
- **Security: a command stopped by its `timeout_seconds` could leave the start of a key in its output,** when it
  was stopped while it printed one. What is left of the key is now taken out. Every earlier release has this.
- **Security: an agent could reach another path than the one a key is limited to,** on a server that takes
  the path from a header such as `X-Original-URL` or `X-Forwarded-Prefix`. mi now refuses those headers in every
  request. Every earlier release has this. It matters if one of your keys has a path or a method in `allow_urls`.
- **Security: a site could keep mi busy for minutes,** with one letter repeated, with thousands of names that look like keys, or with thousands of tokens and a page written to match
  them. Everyone else's tasks waited. The time mi takes now grows with the length of the answers, and not with how many values are in them, and it counts as the task's own time
  (`task_seconds`). Names that are redacted to the same text
  are now `[REDACTED]#2`, `[REDACTED]#3` and so on. A page of tags such as `<token>` did the same, and nothing could stop that once it had begun. So did a form
  whose fields all have one long label. Every earlier release has this.
- **Security: the dialog before a change showed the part of a URL after `#`, which is never sent.** An agent could use that to make a request look like another one:
  `?to=mallory#&to=ann`. mi now drops it before it checks, shows, records and sends a URL. 0.3.6 has this.
- **Security: a key you removed was still used by a call that was waiting.** `call_api` waited for its turn, and then sent the request with
  the config it began with. It now looks at the config again after each wait, as `call_command` does. 0.3.6 has this.
- **Security: a mistake in the config could put a key in your agent's log.** mi quoted the faulty part of the file on stderr, which the program that starts mi may keep, and a key in the
  wrong place could be that part. mi now says there where the fault is, and shows all of it only at a terminal. 0.3.6 has this.
- **A change that failed could be reported as done.** Some servers send `103 Early Hints` or `102 Processing` before the real answer, and mi took that for the answer.
- **A redirect to something that is no address** (`http://[x/`) is now an answer like any other. It ended the call with an internal error.
- **An answer with half a letter in its JSON no longer leaves the agent waiting.** A site can write `"\ud800"`, half of a
  pair that makes one letter. mi couldn't write that out, so it sent no reply at all. It is a `?` now.
- **A mistake in the config no longer makes mi vanish from your agent.** `mi mcp` and `mi serve` start all the same. Each call uses no key and
  answers `config_error` with the reason, and mi works again once the file is right. The reason never quotes the file.
- **One line in place of a Python traceback** when the port of `mi serve` is taken, the config can't be read, or the disk is full or
  read-only. A call that couldn't be recorded says so, and not `internal error`.
- A config saved with a byte-order mark, as some Windows editors do, is read. The mark stays when mi changes the file.
- `mi secrets test` takes a key of an env file by its name, `myapp.STRIPE_KEY`. It also finds a key that no request can carry, such as one with a line break.
- **Messages that sent you the wrong way:**
  - `mi secrets add` with no place for the key gives the whole command for your keychain, or for a private file where there is none.
    So does `mi databases add --store`.
  - A name that is taken, or that nothing can have, is said in words and not as a TOML error.
  - A key mi doesn't have comes with the next step for the agent: `list_secrets`, and `request_secret` or `envfile_set` where they are on.
  - `permission denied` from a database says that naming the columns may work. `SELECT *` fails that way when one column is hidden.
  - `mi token` and `mi --help` no longer send you to `mi init`, which downloads 3 GB. `mi serve` makes the token.
  - Reasons are in words (`permission denied`, `nothing answers at that port`) and not names of Python classes.
- **On Windows, a command that is stopped ends with what it started.** mi ended only the program itself. Many are a small
  launcher, such as `uvx.exe` or the `python.exe` of a virtual environment, and the real program went on.
- **Names that Kubernetes makes up, such as `web-75b55878f5-x2pkp`, came back as `[REDACTED]`.** mi took nine in ten pod names for a key. They stay readable now, in
  any answer. A key after a label such as `password:`, and any value mi knows, is taken out as before.
- **A program that mi had started for an agent went on when mi itself was told to stop,** with the keys it had been given. Now it ends with mi.
- **mi said that a program was stopped when it couldn't stop it,** such as one that `sudo` had started. The result now says that it may still be running.

## 0.3.6 (2026-12-29)

**Before you upgrade:**

- **This fixes a security fault that every earlier release has,** the first one under Fixed.
- **0.3.5 was never published on PyPI,** so coming from 0.3.4 you also get the changes listed under it.
- **mi now keeps a record of each request and command a key is used for,** on your machine only, for
  twelve months. It has each URL's path, but no key, body or anything after the `?`. If mi can't
  write it, it sends nothing. To keep less, set `[security] record_uses = "site"` or `"off"`.
- **An agent can now write a request itself,** with `call_api`. The key still goes only where its
  `allow_urls` says. To turn it off: `[security] agent_call_api = false`.

### Added

- **You can now say what a key may do, not only where it goes.** Start an `allow_urls` entry with a
  method: `"GET https://api.github.com/"` lets the key read there and nothing else. Add
  `"POST https://api.github.com/repos/me/app/issues"` and it can open issues in that one repo too.
  An entry with no method allows every method, as before.
  - Once a task has used such a key, every write in that task must be one the key allows, even with
    another key or none. A task that reads with one key and writes with another has to be split.
  - It isn't enough for GraphQL and other APIs where reads are POSTs, or for a key you also give to a
    `[commands]` program; `mi doctor` warns about the second. A key limited at its provider is
    still safer.
  - mi 0.3.5 and earlier refuse a config that has such an entry.
- **An agent can ask for a read-only key.** `request_secret` takes the same entries.
- **`call_api`: an agent that knows the request it wants can have mi send it with a key.** No model
  runs, so it takes about as long as the site does, and it works before `mi init`. A request that
  changes something opens a dialog first, unless the key's config says otherwise.
  `[security] agent_call_api = false` turns it off.
- **`confirm = "changes"`** asks before each request that isn't a GET or HEAD, and shows it. Reads go
  through unasked. `mi secrets add` has `--confirm-changes`. An earlier mi refuses a config with it.
- **`mi history --uses`** lists each request and command a key was used for. mi writes the line first,
  and sends nothing if it can't. `[security] record_uses` keeps the path (`"path"`, the default), only
  the site (`"site"`) or nothing (`"off"`). `mi doctor` says whether it can be written.

### Changed

- **The dialog that asks for a key says what mi may do with it at each address:** "read only" or
  "can write".
- **A task cancelled while a dialog is open sends nothing,** even if you then allow it.
- **`health` is `ok` on a machine with no model,** and says that `run_task` still needs `mi init`.

### Fixed

- **Security: a local model could put a key in a JSON body where its `inject` doesn't allow one.** A
  newline or another odd space inside the braces (`{{ newline secret:github}}`) got past the check, when the
  same request also carried that key in its header. The key still went only to a site its `allow_urls`
  lists, but a site can show what it is sent, as an issue's title for example. Every release up to
  0.3.5 has this. If your key can write somewhere that others can read, update.
- **On a Mac or Windows machine with no one at the screen (over ssh, say), a question that can't be
  shown is no longer reported as your "no".** The result now says that no dialog can be shown.
- **A header or a URL that HTTP can't carry is refused with the reason** (`bad_header`, `bad_url`), where
  the request used to fail with only the name of a Python error.
- **A token that a limited key's session cookie brought back is now limited too.** It used to work on
  the key's whole site, reads outside its `allow_urls` included.
- **A long result no longer ends with the start of a value the local model may read**
  (`model_visible = true`). It was cut before that value was taken out. Nor does an answer cut at
  `http_max_bytes` end with the start of any key, or one that repeats such a value show part of it.
- **`inspect_form` and `fill_form` refuse a page over `http_max_bytes`** (`page_too_long`). They used to
  read what they had of it, which could end in the start of a key, or in half a form.
- **A key repeated in JSON that mi can't parse is taken out however it is escaped.** With letters
  written as `\u006f`, or a quote beside an accented letter, it could come back.

## 0.3.5 (2026-12-28)

Never published on PyPI: these changes came out with 0.3.6.

### Added

- **A guide for
  [servers with no screen](https://github.com/TheRaLabs/mi/blob/main/docs/server-without-a-screen.md):**
  how to add keys there, and what mi refuses without a dialog.
- **`mi secrets add --dotenv` warns when there is no key at that place yet,** and prints the
  command that puts one there. The secret is still added.

### Fixed

- **Adding a key works on a machine with no keychain.** When `request_secret` or
  `mi secrets add --store` finds no keychain, or one that doesn't answer, mi now gives commands
  that keep the key in a private file. Before, the command it gave needed the same keychain.
- **`mi doctor` and `mi init` no longer call a Linux keychain available when no keyring answers.**
- **A missing folder comes with the command that creates it,** in `mi envfile` and the
  `envfile_*` tools.
- **The README's advice for keeping Claude Code out of `.env` files was incomplete.** Deny rules
  alone don't stop a `grep -r` or a script. It now gives settings that do, with a rule for the
  macOS Keychain, which needs its own. The Railway guide's rules now cover PowerShell too.

## 0.3.4 (2026-12-26)

### Added

- **Claude Code users can install mi as a plugin,** which adds the same MCP server:
  `/plugin marketplace add TheRaLabs/mi`, then `/plugin install mi@theralabs`. It comes from
  this repository, so it works with earlier releases too.

### Fixed

- **A task is no longer `ok` when the secret went to a different site than the one you named.**
  If the local model wrote the secret's name in a header to the site in your task
  (`Authorization: Bearer echo_token`), was refused, and then used the secret at another site
  it may go to, mi answered `ok`. It now answers `error` with `not_sent_where_asked`. No
  secret was sent anywhere its config doesn't allow.

## 0.3.3 (2026-12-24)

### Added

- **mi can be listed in the official MCP registry,** as `io.github.TheRaLabs/mi`. Each
  release adds its version there, so clients and directories that read the registry can find it.

### Fixed

- **The message for a missing setup names a command you have.** If you run mi with `uvx`,
  which installs no `mi` command, it now says to run `uvx mi-subagent init`.
- **The Codex setup now has Codex wait for mi.** `mi init`, `mi mcp-config` and the README say
  to add `required = true` under `[mcp_servers.mi]` in `~/.codex/config.toml`. Without it,
  Codex could send its first request before mi had started, so mi's tools were missing. If you
  already use mi with Codex, add that line yourself. Codex then reports an error if mi can't
  start, instead of going on without it.

## 0.3.2 (2026-12-24)

### Changed

- **The dialog for a key an agent asks for opens short on macOS,** as a command's does since
  0.3.1. It names the key, shows every place an agent wants to send it, and warns you not to
  type a computer or account password. How the key is sent, where it is kept and the agent's
  reason are under **Details**. When you replace a key, the short view shows the first three
  places your config lists and counts the rest. On Linux and Windows the dialog still shows it
  all at once.

## 0.3.1 (2026-12-24)

### Changed

- **A command's dialog opens short on macOS,** whether it takes a value or asks to allow a
  run. It says what the command is for, which secrets it gets and the arguments chosen for
  this run. **Details** expands to the whole command, as the dialog showed it before. What you
  type is not autocorrected. On Linux and Windows the dialog still shows it all at once.
- **Every macOS dialog that takes a key is the same new window,** with the Show button beside
  the field. Those that ask for a new key or an env file's value show all they did before.
- **`mi commands add` puts the environment in the command's description,** so that dialog says
  "on Railway production". A command added before says it once you edit its `description`.

## 0.3.0 (2026-12-23)

**Before you upgrade,** these work differently from then on:

- **An agent can ask you for a new key,** and proposes which URLs it may go to. Nothing is
  stored unless you type the key into the dialog, so read the URLs before you do: after that,
  tasks can send it there without asking you again, unless you set `confirm = true` on it. A
  key saved to the keychain also adds a `[secrets.NAME]` block to your config. An agent can
  ask you to replace a key in your keychain or in memory too, which can't change where that
  key may go. To turn both off: `[security] agent_request_secret = false`.
- **An agent can ask you to fill in an env file** (`envfile_fill`) wherever it may already set
  a key in one, which is the default. `agent_envfile_ops` without `"set"` turns both off.
- **mi keeps a history,** on your machine only, of the values it stores, writes to an env file,
  or gives a command on stdin or from an env file. It names your keys and files and has those
  commands' arguments, but not the values: any mi knows are redacted. Delete `history.jsonl`
  in mi's state folder to clear it.
- **Config edits go live at the next call,** except for `[runtime]` and `[server]`. A file that
  no longer parses, or has a setting mi doesn't accept, stops mi's calls until it is fixed;
  `mi doctor` says what is wrong with it.

Almost everything here is from [#42](https://github.com/TheRaLabs/mi/pull/42) and
[#43](https://github.com/TheRaLabs/mi/pull/43)
([spec](docs/sdlc/ask-for-a-key/spec.md)).

### Added

- **An agent can ask for a key it doesn't have.** The MCP tool `request_secret` opens a dialog
  that names the key, says why it is wanted and which URLs it may go to. You type it, it goes
  into your OS keychain (or only into memory), and the agent uses it by name without seeing
  it: it gets a fingerprint back, as it now does from `envfile_set`. It is on by default:
  `[security] agent_request_secret = false` turns it off.
- **The dialog you type a value into has a Show button** on macOS, to check what you typed. It
  opens hidden each time. On Linux and Windows the value stays hidden.
- **A key that stopped working is named.** When a site answers 401 or 403,
  `data.mi.rejected` says which secret it was, and a result that isn't `ok` also says how to
  renew it. `check_secret` (MCP) and `mi secrets test NAME --url URL` ask a site whether it
  still accepts a key, and `mi secrets rotate NAME` replaces the value of one kept in your OS
  keychain.
- **`mi history`** lists each value mi stored, wrote to an env file, or gave a command such as
  Railway's on stdin or from an env file, and each secret you remove. It shows the newest 50
  lines, says when there are more, and takes `-n`. A
  fingerprint shows where the same value is (one under 8 characters, or of a `public_keys`
  name, has none). For a command it shows the arguments, with any value mi knows redacted,
  since they say where the key was put. **It doesn't list values sent in web requests or
  forms, or the secrets a command gets through its `env`,** so a missing line doesn't prove
  that a value never went somewhere. No tool an agent has through mi returns it. It is written
  from this version on.
- **`mi secrets remove NAME [--delete-value]`** takes a secret out of the config and, if you
  say so, the keychain, and lists the other places the history has for its value.
- **`mi commands add railway|github|vercel|cloudflare KEY`** writes the config that lets an
  agent set a key on that service, so you don't have to write it by hand. `mi commands list`
  and `mi commands remove NAME` go with it. The service's CLI runs with your own home folder,
  so it has the logins there, and mi asks you before each run. The arguments for Vercel and
  Cloudflare come from their CLIs' published source and haven't been run against the CLIs
  yet, so check the first key you set there.
- **`mi envfile fill FILE --example EXAMPLE`** and the MCP tool `envfile_fill` ask for each
  value an example file names and yours lacks or has blank, up to 20 a run.
- **`arg_count` on a `[commands]` entry** says exactly how many arguments the model gives; 0
  means none.
- **`mi secrets add --auth header:NAME`** sets how the key is sent, where it isn't a bearer
  token, and `--hidden` keeps its value from the local model in `direct` mode too.
- **`envfile_set` takes a `reason`,** and the dialog for a command's value shows the task it
  is for. Both are marked as the agent's own words.

### Changed

- **A config change takes effect at the next call.** You no longer have to restart mi or
  reconnect your agent, except for `[runtime]` and `[server]`, and for an agent to see an MCP
  tool you turn on. A config file that no longer parses, or has a setting mi doesn't accept,
  now stops calls with `config_error`, where a running mi used to keep the old one.
- An env file whose path is too long for a dialog, or holds a line break or another character
  one can't show, is refused (`bad_path`) where mi would ask you about it, and its path is
  escaped in the dialog that asks for a value: an agent could name a folder to look like mi's
  own words. A backslash counts, except on Windows.
- On Linux, zenity's value dialog shows `_` in a key's or file's name. It dropped them, so
  `my_app` read `myapp`.
- A config with an entry that lacks its `ref` or `path`, or with a list where a table goes, is
  named as such. It was a traceback.
- When nothing is configured for a task, the hint names `request_secret` and
  `mi commands add` first.

## 0.2.1 (2026-12-22)

### Fixed

- **`uvx mi-subagent init` now prints commands you can run next.** It said to run `mi
  secrets add`, but `uvx` installs no `mi` command, so that failed with "command not
  found". It now prints `uvx mi-subagent secrets add`, and says how to get the short
  name. An installed mi still prints `mi`. The README quickstart matches.
- **An env-file key name ending in a newline is refused at once.** `set`, `copy` and `move`
  let one past the name check. Nothing was written, but `set` first asked for the
  confirmation and the value. It is now `bad_key` before anything is asked.
  ([#40](https://github.com/TheRaLabs/mi/pull/40))

## 0.2.0 (2026-12-22)

**Before you upgrade:** if a command in your config has `allow_args`, read the first entry
under Changed. A pattern that isn't written to match the whole argument now refuses it.

### Added

- **A command can take one secret's value on stdin:** `[commands.X] stdin = "NAME"`, a
  `[secrets]` name or `ENTRY.KEY` for one key of an env file. The program gets exactly
  the value, with no `KEY=` and no newline, which is what `railway variable set KEY
  --stdin` reads. The value is redacted from what comes back.
  ([#33](https://github.com/TheRaLabs/mi/pull/33),
  [spec](docs/sdlc/push-one-secret/spec.md))
- **`confirm` asks before each run of a command,** in an OS dialog that shows the program,
  every argument, and what goes on stdin and in the environment. It is on by default with
  `stdin` or `real_home`. A dialog too long to show whole refuses the run. On Linux it
  needs zenity.
- **`real_home = true` runs a command with your own `HOME`,** so a CLI finds the login it
  already has. That gives the program every login under your home folder, so it is off
  unless you set it.
- **A command can take a value you type each run:** `[commands.X] stdin = { prompt =
  "KEY" }`. A hidden dialog says what the value is for and shows the whole command, and
  it is the run's confirmation. `mi run` and `mi ask` ask twice at the terminal instead.
  The value goes to the program exactly as typed and is redacted from what comes back.
  One under 4 characters, whole or trimmed, is refused. Cancelling, or no dialog, runs
  nothing (`needs_user`). ([spec](docs/sdlc/push-one-secret/spec.md) P2, P6)
- **`mi secrets add NAME --keychain keychain://SERVICE/ACCOUNT --store`** stores a value
  in the OS keychain and registers it in one step. It checks the config first, and the
  OS tool (`security`, `secret-tool`) asks for the value, so mi never holds it. An
  existing item is left alone unless you add `--replace`. If the config changed
  meanwhile so the block no longer fits, the value stays stored and mi prints the block
  to add by hand. (P12)
- **A `run_task` result that isn't `ok` may name the config it lacks**, in `data.missing`,
  with one closing sentence in the summary: nothing configured, a service the task names
  (Railway, GitHub, Cloudflare, Vercel, Supabase) that no command or secret reaches, or an
  env file the task names that no `[envfiles]` entry has. It never changes the status.
  (P15)

### Changed

- **`[commands.*] allow_args` matches whole arguments.** An argument is allowed only when
  one pattern matches all of it (`re.fullmatch`). Before, a match anywhere in it was enough
  (`re.search`), and Python's `$` also matches just before a final newline, so
  `^myapp-worker$` let `myapp-worker` plus a trailing newline through. Under the new rule, a
  pattern written as a prefix or a substring refuses arguments it used to accept:
  `^--format=` no longer allows `--format=json`, so write `^--format=.*`. Such a run fails
  closed. It doesn't start, and the refusal names the patterns. Every pattern in the README
  and the config template is anchored at both ends, so they keep their meaning.
  `deny_args` hasn't changed: a pattern refuses an argument it matches anywhere in.
  ([#34](https://github.com/TheRaLabs/mi/pull/34),
  [spec](docs/sdlc/allow-args-fullmatch/spec.md))

### Fixed

- **A task that mentions the Authorization header no longer wastes a step.** Asked to use
  a secret "as the Authorization header", as Claude Code tends to phrase it, the local
  model set that header itself, was refused with `bad_header`, and retried with `auth`:
  10 to 20 s lost. `http_request`'s description now says headers never take
  Authorization and to use `auth`. What the policy accepts hasn't changed.
  ([#38](https://github.com/TheRaLabs/mi/pull/38))
- **Redacting a very large secret no longer takes seconds.** A 300 KB value could use up a
  task's time limit on a busy machine; it now takes milliseconds.
  ([#36](https://github.com/TheRaLabs/mi/pull/36))

## 0.1.0 (2026-12-20)

The first public release, on PyPI as `mi-subagent`.
