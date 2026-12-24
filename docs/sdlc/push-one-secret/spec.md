# Spec: push one secret into a hosted service's variable store

**Intent:** [intent.md](./intent.md) · **Date:** 2026-12-20 · **Status:** accepted by the
operator on 2026-12-20, with the flagged concerns' defaults; F1 reversed by the operator
the same day (see "Changed after approval")

A configured command can take one value on stdin: a secret mi holds, or a value the
operator types into a hidden dialog. It can ask before each run. It reaches its CLI's
account through the operator's own CLI login (`real_home`), or through a token that mi
holds, with setup down to one command. When mi lacks the
config a task needs, the result says which kind. IDs: **P** for requirements, **F** for
flagged concerns. IDs in brackets point at
[part3-spec.md](../env-file-commands/part3-spec.md), which this extends.

## Shipping order

Two pull requests, each complete on its own:

- **PR 1** (the smallest change that works): P1, P3 to P5, P7 to P11, P13, P14, P16.
  A value from an env file or a `[secrets]` store, `confirm`, the surfaces, and the
  Railway example on the operator's CLI login. This covers everything under "Done when".
- **PR 2**: P2 and P6 (the typed value), P12 (`mi secrets add --store`), and P15 (the
  missing-config hint).

## Requirements

### Config

1. **P1. `stdin` names one secret.** `[commands.X] stdin = "NAME"` gives the program the
   value of one secret on stdin. `NAME` is checked the way `env`'s values are: a
   `[secrets]` name, or `ENTRY.KEY` for an `[envfiles]` entry (`KEY` is read at run
   time). The load is refused, naming the command and the field, for:
   - a list (one value only: "name one secret");
   - an empty string, or an unknown secret;
   - `stdin` together with `env_file = { via = "stdin" }`, since both would be the
     program's stdin.

   `stdin` with `via = "env"` is allowed. *Verified by:* `test_config.py`, one test per
   refusal.
2. **P2. `stdin = { prompt = "LABEL" }` takes a typed value** (PR 2). `LABEL` is the key
   the value goes to, as the dialog shows it, and must be a variable name
   (`[A-Za-z_][A-Za-z0-9_]{0,63}`). Any other key in the table is refused. *Verified
   by:* `test_config.py`.
3. **P3. `confirm` on a command.** A boolean. If it is left out, it is `true` when
   `stdin` names a secret and `false` otherwise, so every existing command behaves as
   today. With `stdin = { prompt }`, the value dialog is the confirmation, and `confirm`
   adds no second dialog. *Verified by:* `test_config.py` (the defaults), and P5's
   tests.

### Running

4. **P4. Order [extends S4].** A call goes through these steps, and a refusal at any step
   stops it there:
   1. the argument rules and the literal check (unchanged);
   2. the program path: `command_refused`, `command_missing` (unchanged);
   3. the run dialog (P5), or the value dialog (P6). A denial ends the task
      `needs_user` (`confirmation_denied`), as a secret's denied confirmation does;
   4. the `env` secrets (unchanged);
   5. the `stdin` secret, fetched through the task's broker as an `env` secret is. The
      broker checks authorization, asks the secret's own `confirm`, registers the value
      with both scrubbers, and applies an env-file key's value rules
      (`value_unreadable`);
   6. the `env_file` (unchanged);
   7. the program starts.

   *Verified by:* tests showing each refusal stops what follows. A disallowed argument
   starts no dialog and no program. A denied dialog fetches no secret and starts no
   program.
5. **P5. The run dialog.** With `confirm`, an OS dialog (Allow or Deny, Deny the
   default, 60 seconds) comes up before each run. mi builds its text from config and the
   checked arguments:
   - the command's name and the program's path;
   - every argument on its own line, numbered, between single quotes. Control and
     other non-printing characters, backslashes and quotes are escaped, so a newline in
     an argument shows as `\n`. mi splits any line longer than 60 characters, and a
     continuation line carries no number, so it can't pass for another argument;
   - what goes on stdin, such as "the value of logos_server.ANTHROPIC_API_KEY";
   - the variables mi sets from secrets, by name, such as "RAILWAY_TOKEN from
     railway_token", and an env file the program is handed (`env_file`), by entry name.

   The text reaches the OS through argv or the environment, as today's dialogs do.
   Nothing is cut: the dialog shows the whole invocation or the run doesn't happen. If
   the text is longer than 1,500 characters or 40 lines, the call is refused before any
   dialog (`confirm_too_long`), naming the limit, and the operator can tighten the
   command's `allow_args`. Lines of 60 characters or fewer are short enough that no
   backend has to wrap or elide them. Each run asks again: a yes is not remembered. With no dialog
   available, the task ends `needs_user`. *Verified by:* tests on the text with a
   newline and a quote; one over-long argument and many short ones are each refused
   before any dialog; a denied run starts nothing; two runs ask twice.
   *(Design review round 1: a dialog that cut arguments would approve ones it never
   showed.)*

   **It shows exactly that text, on a backend that can.** A command's dialogs (this one
   and P6's) use only backends that show mi's text as built:
   - `osascript` (an argv item) and Windows (an environment variable): verbatim;
   - `zenity --question --no-markup --default-cancel`: verbatim (`gtk_label_set_text`),
     with Deny the default as on macOS and Windows (branch review round 1);
   - `zenity --entry`, for P6: backslashes and underscores are doubled, since it runs
     `g_strcompress` and then reads `_` as a mnemonic.

   `kdialog` is never used for a command's dialogs. It decodes `\\` and `\n`
   (`Utils::parseString`), and its message box elides wide lines in the middle
   (`KSqueezedTextLabel`). Where it is the only dialog, the task ends `needs_user`,
   saying to install zenity or set the command's `confirm = false`. Secret and env-file
   confirmations keep using it, as today: their text holds no model-chosen argument.

   *Verified by:* backend tests. Each takes the argv mi passes to the dialog tool and runs
   a port of that tool's decoder over it, `g_strcompress` and mnemonics for
   `zenity --entry`. The result must equal the built text for an argument holding a
   newline, a literal `\n`, a backslash and an underscore. A test shows no line over 60
   characters for a 1,400-character argument. With only `kdialog` on the PATH, a run
   starts nothing. Each guard, deleted, fails its test. One real dialog with a long
   argument is checked by eye on macOS. *(Design review rounds 2 and 3: kdialog turned an
   escaped `\n` back into a line break, and elides wide lines.)*
   **On macOS it opens short** *(amended 2026-12-24: the operator found the whole list
   confusing at first sight)*. P5's and P6's dialogs show the title, the first clause of the
   command's `description`, the secrets the program gets, by name, and every argument the
   model chose. The whole text above is under Details, one click away. The rule is that the
   short view may leave out of the command only what config fixed, never what the model chose,
   which is indented and in a fixed width so it can't pass for a line of mi's. "Whole or not
   at all" still holds for the text under Details. In P5's, Return and Escape deny; in P6's,
   Return sets the value and Escape cancels. `display
   dialog` takes three buttons at most and can't expand, so mi draws its own
   (`dialog.js`, run by `osascript`). zenity and Windows show the whole text at once, as
   before. *Verified by:* `test_confirm.py`: the short view with a newline, quotes, an empty,
   a 900-character and thirty arguments holds each one whole; the real dialog, driven by its
   own buttons and keys, opens short, expands to exactly the text and takes a give-up as a no.
6. **P6. The typed value** (PR 2). With `stdin = { prompt = "LABEL" }`, step 3 is a
   hidden-entry dialog: "Type the value for LABEL", then the program and its arguments
   as P5 shows them, then "(hidden as you type)".
   - The dialog shows its text exactly, on every backend, as P5 says.
   - On `mi run` or `mi ask` with a terminal, the same text goes to stderr and the value
     is typed twice at a hidden prompt. Two that differ start nothing
     (`prompts_differ`).
   - Cancel or a time-out ends the task `needs_user` (`cancelled`). No dialog ends it
     `needs_user` (`no_prompt`). A value under 4 characters, or one that is under 4
     once trimmed of whitespace, starts nothing (`value_too_short`). The scrubber can't
     redact one that short (F2 of the env-file work), so it could come back in the
     program's output. *(Design review rounds 1 and 5.)*
   - The value is passed exactly as typed (F5). It is registered as P7 says, with
     `literal=False` as `envfile set` does, before the program starts, and dropped when
     the task ends.

   *Verified by:* tests with an injected prompt: the program's stdin hash; cancelled,
   empty, short and mismatched values start nothing; a value typed with a trailing space,
   echoed back trimmed by the program, is redacted from the observation and the result.
7. **P7. Exactly the value's bytes [extends S6].** The program's stdin is a pipe holding
   the value's UTF-8 encoding, then end-of-file. The value is mi's reading of an env-file
   key (what `env` would hand over), the store's value for a `[secrets]` secret, or the
   typed text. Nothing else goes in: no `KEY=` and no added newline. The pipe is filled
   by the writer thread S6 uses, in one write, and nothing touches the disk.

   **What gets redacted.** Before the program starts, mi registers the value with both
   scrubbers, and also its trimmed form: whitespace removed at both ends. Every partly
   trimmed form contains it, so redacting it covers them all. CLIs trim what they read
   (Railway strips trailing newlines, wrangler all trailing whitespace), and a program
   that echoes the trimmed value must have that form redacted too. The trimmed form is
   registered the way its value is:
   - a `[secrets]` value's with `literal=True`, as the value itself is, so a short one
     is still redacted, as a short secret is today;
   - an env-file or typed value's with `literal=False`, so it never feeds the literal
     check. An env-file value or trimmed form under 4 characters is passed but, as for
     every env-file value under F2, is not treated as secret, so it isn't redacted.
     A typed value that short is refused (P6).

   *(Design review rounds 5 and 6.)*

   *Verified by:* the fake railway (below). The SHA-256 of its stdin equals the SHA-256
   of the bare value. Its `echo-trimmed` mode prints the value trimmed. For an env-file
   value and a `[secrets]` value that each carry surrounding spaces, the trimmed form is
   redacted from the observation and the result. So is a `[secrets]` value `" abc "`,
   trimmed to 3 characters.
8. **P8. The observation [extends S11].** Today's fields, plus `stdin`: the secret's name,
   or `"typed"`. Names only. *Verified by:* the fake railway test.

### Offering the command, and accounting

9. **P9. Offered when its secrets are [extends S12].** The model is offered a command
   only when its `env` secrets and its `stdin` secret are authorized for the task, and
   its `env_file` entry is too, as today. A task can name an `[envfiles]` entry whose
   key a command takes by `stdin` or `env`. Such a task is offered `run_command` beside
   `envfile`. Today it is narrowed to `envfile` alone, which would hide the command.
   *Verified by:* the "Done when" task through `TaskRunner.run`, and a test that a
   `secrets` list without the stdin secret hides the command.
10. **P10. Use [extends S13].** A run that exits 0 counts as using its `stdin` secret, so
    a task given `secrets: ["logos_server"]` is not `secrets_unused`. A run that fails
    does not count. A typed value is not a configured secret and counts as nothing.
    *Verified by:* tests on both.

### Reaching the CLI's account

11. **P11. Through the CLI's own login, or a token.** *(Amended: see "Changed after
    approval".)* A command reaches its service's account one of two ways:
    - **`real_home = true`**: the program runs with `HOME` set to the operator's own
      home directory, so the CLI finds the login it already has (`railway login`) and
      refreshes it in place, under its own lock, as it does in a terminal. Nothing is
      copied. Its working directory and temp directories stay fresh and empty, and
      `confirm` defaults on, as with `stdin`.
    - **A token** held as a `[secrets]` secret and given to the program in `env`, as
      `RAILWAY_TOKEN`, `GH_TOKEN`, `CLOUDFLARE_API_TOKEN` or `VERCEL_TOKEN`.

    Every command without `real_home` keeps a fresh, empty `HOME`. With it or without,
    `XDG_*` and `GH_CONFIG_DIR` are not passed through unless `pass_env` names them.
    *Verified by:* tests that the program sees the operator's `HOME` with `real_home` and
    a temporary one without it, that `XDG_CONFIG_HOME` and `GH_CONFIG_DIR` in mi's own
    environment don't reach it either way, and that `confirm` defaults on.
12. **P12. `mi secrets add NAME --keychain REF --store`** (PR 2) takes the value in the
    same step that registers it, so setup is one command. In this order, stopping at the
    first refusal:
    1. **Check before storing anything.** The reference must be `keychain://`, there must
       be a terminal, and the config with the new `[secrets.NAME]` block must parse (a
       name already in use is refused here). If not, nothing is stored and nothing is
       written.
    2. **Refuse to replace.** If the keychain item already exists, the command stops
       without changing it, unless `--replace` is given.
    3. **Store.**
       - *macOS and Linux:* mi runs the OS keychain tool on the operator's terminal:
         `security add-generic-password -s SERVICE -a ACCOUNT -w` (with `-U` only under
         `--replace`) or `secret-tool store`. The tool prompts for the value itself, so
         mi never holds it, and argv never carries it.
       - *Windows:* mi prompts twice with getpass and writes the value with
         `wincred.write`.
    4. **Check it reads back.** mi fetches the value once. It prints the length only, as
       `mi secrets test` does.
    5. **Register.** mi reads the config file again, as it is now, and checks it with
       the new block appended. If it passes, mi appends the block and leaves the rest of
       the file as it found it, so an edit made while the prompt was open is kept. If
       the check or the write fails (say the name came into use meanwhile), the value
       stays stored: mi says where (the reference) and prints the block to add by
       hand. *(Design review round 7: writing from the first read would discard an edit
       made during the prompt.)*

    *Verified by:* `test_cli.py` with the keychain tool faked:
    - its argv never holds the value;
    - a duplicate name, or an invalid block, never calls the tool;
    - an existing item without `--replace` is left unchanged and the tool's store is never
      called;
    - a failed store or read-back writes no config;
    - a config edit made while the faked prompt is open is kept, with the block after
      it; a name added meanwhile is refused, with the block printed.

    *(Design review round 4: storing before checking could replace a working token and
    then fail to register.)*

### Surfaces

13. **P13. `list_secrets` shows what each command is handed.** Each command gains:
    - `env` (variable to secret name);
    - `stdin` (the secret's name, or `{"prompt": LABEL}`);
    - `real_home` (whether it runs with the operator's own home and logins);
    - `confirm` (as resolved).

    Its `secrets` include the `stdin` secret. With no secret, env file or command
    configured, the summary says so and names `mi config template` and `mi config path`.
    *Verified by:* `test_mcp.py`.
14. **P14. `mi config show` and `mi config template`.**
    - `mi config show` prints the file as today, then one comment line per command that
      sets secrets, takes stdin or has `real_home`: `# railway_anthropic_key gets:
      your HOME; stdin logos_server.ANTHROPIC_API_KEY; confirm yes`.
    - `mi config template` (new) prints the commented template `mi init` writes, so an
      operator or agent can find the examples when the config predates them.

    *Verified by:* `test_cli.py`.
15. **P15. Say what's missing** (PR 2). When a `run_task` result is not `ok`, mi adds
    `data.missing`: a list of the config kinds that would cover the task. The summary
    then ends with one sentence naming them. Each kind is found deterministically, from
    the task text and the config:
    - no `[secrets]`, `[envfiles]` or `[commands]` at all: `{"kind": "any"}`;
    - a service the task names, from a fixed table (Railway, GitHub, Cloudflare or
      wrangler, Vercel, Supabase), that no command's program and no secret's
      `allow_urls` reaches: `{"kind": "command", "for": "railway"}`, with the sentence
      "no command or secret reaches Railway; see the [commands] examples in
      `mi config template`";
    - "NAME env file" or "NAME's env file" in the task, where `NAME` is shaped like an
      entry name but no entry has it: `{"kind": "env_file", "for": "NAME"}`.

    The hint never changes the status. The only things it repeats from the task are a
    service from mi's table and an entry-shaped name. *Verified by:* a test for each
    kind; an `ok` result gets none; a task naming a service that a secret reaches gets
    none.
16. **P16. The Railway example.** The config template and the README gain the example
    below, next to `gh` and `supabase`. The README adds a line each for
    `gh secret set NAME -R OWNER/REPO`, `wrangler secret put NAME --name WORKER` and
    `vercel env add NAME ENV --project P`. Each reads the value from stdin the same way,
    and each needs those flags in a fresh working directory. *Verified by:*
    `render_template` still parses, and a test parses the example uncommented.

```toml
# [commands.railway_anthropic_key]
# path = "/opt/homebrew/bin/railway"
# description = "sets ANTHROPIC_API_KEY in production; its one argument is the service, such as myapp-worker"
# args_prefix = ["variable", "set", "ANTHROPIC_API_KEY", "--stdin", "--skip-deploys",
#                "--project", "PROJECT_ID", "--environment", "production", "--service"]
# allow_args = ["^myapp-(server|worker)$"]
# real_home = true                          # runs with your own `railway login`
# stdin = "myapp.ANTHROPIC_API_KEY"         # or { prompt = "ANTHROPIC_API_KEY" }: you type it
# confirm = true                            # the default with stdin or real_home
```

`PROJECT_ID` is in `railway status --json` from the linked repository. mi runs the program
in a fresh directory that `railway link` never linked, so the project must be named. The
template and README also give the token route: a project token in
`env = { RAILWAY_TOKEN = "railway" }` names the project itself, so `--project` goes, and
in PR 1 it is stored with `security add-generic-password -s mi -a railway -w`, then
`mi secrets add railway --keychain keychain://mi/railway`.

## Found while building PR 1

Changes the approved text didn't have, each with the evidence for it:

- **A refused argument is named, for every command.** `arg_not_allowed` used to say only
  "an argument is not allowed". With it, qwen3.5-4b failed the eval task 3 of 3: it kept
  the key in every retry and never tried the service alone. Now one message lists every
  refused argument and why, either "the command already passes it, so leave it out" (it
  is in `args_prefix`) or "must match one of" the `allow_args` patterns. The text is the
  model's own and is scrubbed like any observation. With it, the task passes 3 of 3.
- **zenity's confirmation defaults to Deny for every dialog** (`--default-cancel`), as
  osascript and Windows already did (branch review round 1).
- **The example's description** says the command takes one argument, the service, which
  saves the model a step.
- **The eval checks the outcome, not the first call.** The 4B model's first call still
  carries the key, and it recovers after the refusal. The task passes only if the service
  got exactly the value, with the token, and no other service got anything.

## Found while building PR 2

Small decisions the approved text left open, each with its reason:

- **A prompt with `confirm = false` is refused at load.** The value dialog asks before
  each run whatever `confirm` says, so a config saying otherwise would be wrong about
  what happens. Left out, or `true`, it loads.
- **`--store` needs `keychain://SERVICE/ACCOUNT`.** With no account, `security
  find-generic-password -s SERVICE` returns whichever item it finds first, so the
  existence check and the read-back could each see a different item than the one stored.
- **Where the default value dialog is set.** `TaskRunner` takes `prompt_command=None`,
  which asks no one (`no_prompt`), so a test that forgets to inject one can't open a
  real dialog. `Service` passes the OS dialog for MCP and HTTP, and `mi run` and `mi ask`
  pass the terminal prompt.
- **The existence check.** macOS lists the item's attributes only. libsecret and Windows
  have no such call, so there the existing value is read and dropped unseen.
- **P15 counts `[envfiles]` entries' `allow_urls` too** (the entry's, and a key's own),
  since each key is a secret `NAME.KEY`. And "NAME env file" skips plain words that only
  say which file ("the", "this", "a new", "the same"): each is shaped like an entry name,
  and "the env file" would otherwise name an entry called `the`.
- **P15 repeats a name only as written, and never one that is part of a value** (review
  rounds 1 to 3, 7 and 8). `NAME` is the whole word before "env file", never lowercased,
  and it is dropped if it occurs inside any registered value, compared after NFKC
  normalization and case-folding (`Scrubber.within`). Rounds 1 to 3 and 7 to 8 each found
  another way a value can be written in the task so that searching the task for it
  missed it (another case, overlapping matches, a word-final sigma), leaving a part of
  it as the name. Checking the name against the values instead covers every way.
- **`--store`'s existence check fails closed** (review round 1). An error from the
  keychain tool is not "no such item": libsecret's `secret-tool lookup` exits 1 either
  way, and only an error writes to stderr. An item with an empty value exists.
- **One `--store` per item at a time** (review round 4). The existence check comes before
  the prompt, so two setups of one item could both find it absent. A lock per item, held
  from the check to the read-back, refuses a second mi setup at once; the OS drops it
  when the process ends. The locks live in mi's default state folder, found from the
  passwd entry (or `LOCALAPPDATA`), not from `MI_HOME` or `XDG_STATE_HOME`: the keychain
  is the user's, so every mi install shares them (round 5). An item another program creates during the prompt is left
  alone without `--replace` on macOS (`security` won't add one that exists) and Windows
  (mi looks again before writing). libsecret's `secret-tool store` replaces it, which
  stays a residual for a non-mi writer racing the prompt.
- **The last config check and the append hold the config's lock** (review round 9).
  Two setups of one name for different items hold different item locks, and both could
  pass the check before either appended, leaving a config that won't load. The lock is
  held for moments, so a second setup waits for it rather than being refused. Every
  config writer takes it (round 10): a plain `mi secrets add`, which now appends rather
  than rewriting from a stale read, and `mi init`.
- **Not checked on Windows:** the value dialog (`Get-Credential`'s message) and
  `--store`'s `wincred` path are tested with fakes only; there is no Windows machine
  here. CI's Windows runner covers the code paths the fakes reach.

## Changed after approval

**The login: the operator's own CLI login, not a token (F1 reversed, 2026-12-20).** The
pre-merge probe failed with `Invalid RAILWAY_TOKEN`. Railway CLI 5.71 prints that only
when the API answers "project token not found" (`client.rs`), so the token made was not
a project token. Rather than make another, the operator chose the CLI's existing login.

- **The real `HOME`, not the writable link F1 described.** The program sees exactly the
  home it sees in a terminal, so F1's worry, a CLI keeping its lock or its refresh
  outside the one linked directory, doesn't arise. Railway serializes refreshes behind a
  lock file under `~/.railway/`, so a run beside the operator's own `railway` is two
  terminals, not a copy.
- **The cost F1 named stands.** The program runs with the operator's whole session, and
  can read anything under their home. What the model can make it do doesn't change:
  config fixes the program and every argument before the service, the service must match
  `allow_args`, and the dialog says the program gets the operator's home.
- **The example gains `--project PROJECT_ID`.** A project token names its project; a
  login doesn't, and mi's working directory is never linked.
- **The merge gate.** The project-token probe is dropped. The operator's real run, through
  this branch's mi, gates the merge instead.

## Design

**`stdin` beside `env`, not a third `via`.** A command already maps variables to secrets
with `env = { VAR = "secret" }`, where a secret may be an env-file key `ENTRY.KEY`.
`stdin = "secret"` is the same idea for the program's stdin. It takes one name, so "more
than one key" can't be written. It reuses `env`'s validation and the broker's fetch,
confirmation and registration. It also works for a keychain secret, not only an env-file
key. The alternative, `env_file = { via = "stdin", keys = ["ONE"] }`, would give `keys` a
different meaning under `stdin` (a bare value rather than the file), and it wouldn't
reach `[secrets]`.

**The login: a token, not files from the home directory.** *(Superseded by "Changed
after approval": the operator chose `real_home`. Kept for the reasoning against a copy.)*
The request offered two
routes: make named home files visible read-only, or make the token route easy. Reading
Railway's source settled it (railwayapp/cli 5.90.6, `src/client.rs`, `ensure_valid_token`):
- **A read-only or private copy logs the operator out.** The code says the server
  "rotates (and reuse-detects) the refresh token on every refresh". A consumed token
  then makes it revoke the whole grant, which the code calls "a hard logout". The CLI
  refreshes inside ordinary commands, before each API call, once the access token has
  expired. So a copy that refreshed during a run consumes the refresh token that the
  operator's real file still holds. The operator's next `railway` command logs them out.
  The research report found the same pattern in Vercel and in `gh` from 2.108; I
  checked only Railway myself.
- **A writable link** to the CLI's own directory (`~/.railway`, holding its lock) would
  avoid that, but it has two costs. It hands the program the operator's whole account
  session, read and write. And it is correct only if each CLI keeps its login, its lock
  and its refresh in that one directory, which mi can't check. That stays an option for
  the operator (F1).
- **A token** is a `[secrets]` secret. mi fetches it just in time, scrubs it from all
  output, can confirm it, and shows it in `list_secrets`. A Railway project token is
  scoped to one project and one environment, and it names the project. So the
  `args_prefix` in the request works unchanged, `--environment production` included,
  with no `--project` (`controllers/project.rs`, `resolve_service_context`). Every CLI
  here takes a token in a variable. The cost is a token made once in the service's
  dashboard; P12 makes storing and registering it one command.

Railway, checked with an empty `HOME` (railway 5.71.0, 2026-12-20):
- The login comes only from `HOME`: it reports `Unauthorized. Please login with railway
  login`.
- It refuses an empty stdin before anything else (`Empty value provided via stdin`).
- It writes update-check files under `$HOME/.railway/`, which here is the throwaway
  directory.

From its source:
- It trims trailing `\n` and `\r` from the value, and P7 adds none.
- Without a token, it would look up the linked project by walking up from the working
  directory, which for mi is a fresh temporary one.
- A non-terminal run never replaces the running binary.

**Confirmation per run, not per task.** The broker's `ask` remembers a yes for the
task. That is right for a secret used across steps. A push is the operation itself, and
two services are two pushes, so the command's dialog asks every run. It goes through the
runner's `confirm` callable, which the surfaces and tests already inject. It passes tool
`run_command`, and `confirm.message` gets a `run_command` branch that builds P5's text.
One injection point means a test can't open a real dialog by forgetting a second one.

**The typed value** goes through a new `prompt_command` callable on the runner, the way
`envfile set` uses `prompt_value`. It is the OS hidden dialog by default; on a terminal,
the CLI passes getpass. The dialog code is `os_secret_prompt`, unchanged.

**`--store` lets the OS tool take the value** on macOS and Linux, so mi's process never
holds it. This changes the intent's "Not doing" item (no writing to the keychain from
mi): it is the narrowest way to get setup to one command.

**The missing-config hint** reads only the task text and the config, after the outcome
is decided, so it can't change what ran or the status. Its table maps a word (`railway`,
`github`, `gh`, `cloudflare`, `wrangler`, `vercel`, `supabase`) to program names and API
sites. A service counts as reached when a command's program has one of those names, or a
secret's `allow_urls` is on one of those sites.

## Data and interface changes

- Config: `[commands.X]` gains `stdin` and `confirm`. Both are optional; a config
  without them loads and behaves as before.
- `run_command`'s observation gains `stdin`, a name only.
- `list_secrets`: command items gain `env`, `stdin`, `confirm`.
- `run_task`'s result may gain `data.missing` when it isn't `ok` (PR 2).
- CLI:
  - `mi config template` is new;
  - `mi config show` appends comment lines;
  - `mi secrets add` gains `--store` (PR 2).
- New error codes: `confirm_too_long`, `value_too_short`, plus `prompts_differ` and
  `no_prompt` for commands.

## Failure modes

- **The token is wrong or expired.** The program's own error comes back as its stderr,
  scrubbed. The run is `exit_code` non-zero and doesn't count as a use.
- **The program reads only part of its stdin, or none.** As S6: a broken pipe is not an
  error.
- **The program reads stdin late or in pieces.** Vercel keeps only the first chunk it
  reads within 500 ms. P7 writes the value in one write as soon as the program starts.
- **The dialog can't be shown** (headless Linux, no GUI session): `needs_user`, and
  nothing runs.
- **A pasted value carries a trailing space.** It is passed as typed (F5). Railway trims
  only newlines; wrangler trims all trailing whitespace.

## Security and privacy

- **What the model controls** is unchanged: which configured command runs, and its
  arguments, checked by `allow_args`, `deny_args` and the literal check. The program,
  the value on stdin and the token come from config.
- **The value** reaches only the program's stdin. It never goes in argv, the disk, a log
  line or the dialog, and it goes in the environment only if config also puts it in
  `env`. It is registered with both scrubbers before the program starts, in every form
  `value_forms` gives for an env-file key.
- **The dialog** shows the model-chosen arguments after they passed the rules. They are
  escaped so no control character can fake a line, and they travel through argv or the
  environment, so nothing is spliced into a script.
- **Logs** gain a `confirm` event for each run dialog (tool `run_command`, status
  only), through `EventLog`'s typed fields.
- **The token** is delegated to the configured program, as `env` secrets are today, and
  it is scrubbed from what comes back. A project token limits the damage of a bad run
  to one environment of one project.
- **`real_home`** delegates every login under the operator's home to that one program.
  Only the operator turns it on, per command, and it is shown in `list_secrets`,
  `mi config show` and each run dialog. The bound is config's, not a credential's: the
  program, its fixed arguments and `allow_args`.
- **THREAT_MODEL.md** gains two points:
  - a command's `stdin` secret is delegation, like its `env`;
  - the run dialog's guarantee.

## Flagged concerns

These are your decisions. Each has my default, which the spec follows unless you say
otherwise.

- **F1. How a command reaches its account.** *Decided by the operator after the probe:
  the CLI's own login, through `real_home` (see "Changed after approval").* The default
  was a token (Design gives the
  reasons). I ruled out the read-only copy you proposed, because Railway's refresh
  rotation would log you out. The alternative is a writable link to the CLI's own
  directory (`home_dirs = ["~/.railway"]`):
  - it needs no setup beyond config;
  - it hands over the whole account session;
  - it depends on each CLI keeping its lock in that directory.
- **F2. Which commands get `confirm` on by default.** Default: only those whose `stdin`
  names a secret (new). Commands that take a whole env file (`env_file`) keep today's
  default, off: turning theirs on would put a new dialog in front of existing configs.
- **F3. The template says `myapp-(server|worker)`, not `logos-(server|worker)`.** The
  template ships in the public package, and #31 renamed the last private project name
  out of it. Your own config can use `^logos-(server|worker)$`.
- **F4. Two PRs**, as in "Shipping order", rather than one.
- **F5. A typed value is passed exactly as typed**, including a trailing space. The
  alternative is to strip whitespace at either end. That suits an API key, but it would
  change a value that really does end in a space.
- **F6. A gap that predates this change, not fixed here.** *Fixed since, in
  [#34](https://github.com/TheRaLabs/mi/pull/34): `allow_args` now matches whole
  arguments ([allow-args-fullmatch/spec.md](../allow-args-fullmatch/spec.md)).*
  `allow_args` used `re.search`,
  so `^logos-worker$` also accepted `logos-worker\n`: `$` matches before a final newline.
  This change doesn't make it worse: Railway would reject that service name, and P5
  shows the `\n`. Matching whole arguments would change the egress rules for every
  command, which the intent excludes. I'd propose it as its own change.

## Acceptance criteria

- **The "Done when" task.** The config is a few lines: an `[envfiles]` entry, plus the
  `[commands]` example pointed at a fake `railway` with a fake token. Then
  `run_task("set ANTHROPIC_API_KEY on Railway service logos-worker, production, from
  the logos_server env file")` runs the command and reports `ok`. The fake writes its
  argv and the SHA-256 of its stdin to a file:
  - the hash equals the SHA-256 of the bare value;
  - argv ends `--service logos-worker`;
  - `RAILWAY_TOKEN` was set.

  This is proven through `TaskRunner.run` with the scripted model, and once through the
  real local model over MCP.
- **No leak.** A canary value in the env file appears in no MCP response and no log
  line from that run (grep). Nor does the token.
- **Refusals come first.** A disallowed argument, such as another service or
  `--environment staging`, is refused before any dialog and before the program starts.
- **Guards and suite.** Every new guard has a test that fails when the guard is deleted.
  `make test`, `make lint` and `make test-model` pass.
- **`real_home`.** The same task with `real_home` instead of a token: the fake sees the
  operator's `HOME` (a test sets it), `RAILWAY_TOKEN` unset, and the same hash.
- **One real run, before PR 1 merges.** The operator runs the configured command, with
  `real_home`, against Railway once through this branch's mi, and approves its dialog.
  It touches production, so it is the operator's.

## Out of scope

Carried over from the intent:
- more than one value on stdin;
- a filesystem sandbox for commands;
- how `allow_args` matches (F6);
- any change to `[secrets]`, `[envfiles]`, HTTP egress or the env-file operations.

Added here:
- handing a program single files or directories from the operator's home: `real_home`
  hands over the whole home or none of it;
- creating a service's token from mi.
