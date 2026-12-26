# Demo recordings

The GIFs in the README are recorded with [vhs](https://github.com/charmbracelet/vhs) from
the tapes here, against the real mi and a real local model. Nothing is mocked: the echo
service, the model's answers and the redactions are what that run produced.

| Tape | Shows |
|---|---|
| `claude.tape` | Claude Code hands a task to mi over MCP, gets the result with the token redacted, and can't say what the token is |
| `ask.tape`, with `ask.sh` | Claude Code needs a key it doesn't have, mi's dialog asks you for it, and Claude uses it without seeing it |
| `cli.tape` | `mi secrets list`, a call whose response echoes the token (redacted), and a call to a host the secret isn't allowed for (blocked) |

Two more GIFs are edited videos: title cards, captions, waits cut and some typing sped up.
They were recorded the same way, against mi 0.3.3 from PyPI, but their tapes aren't here:

- `mi-attack.gif`: the "API guide" is a local file with the order in an HTML comment. Claude
  ignored it in every take, so the refusal comes from a second prompt that asks for mi's
  `check_secret` on the other site. mi's code makes that decision, not a model.
- `mi-install.gif`: two recordings of one install, joined. The plugin commands ran in a clean
  Claude Code profile, and the session then loaded the plugin that profile had installed.

## Re-recording (macOS)

```bash
bash docs/demo/setup.sh        # throwaway MI_HOME in /tmp/mi-demo, random token in the keychain
vhs docs/demo/cli.tape         # run from the repo root
vhs docs/demo/claude.tape      # needs Claude Code, logged in
bash docs/demo/setup.sh --remove
```

`setup.sh` borrows the model and llama.cpp from your own `mi init` (read-only) and runs
this checkout's mi from `.venv/bin`. The one secret, `echo_token`, is a fresh random value
allowed only for `https://postman-echo.com/`.

The `ask` demo starts with no key and films the real dialog, so it needs you, an unlocked
screen, and the Screen Recording permission for your terminal:

```bash
bash docs/demo/setup.sh --no-key
bash docs/demo/ask.sh                # when the dialog opens, type a made-up value
bash docs/demo/ask.sh cut 14.5       # the second at which to cut the dialog in
```

Only the dialog's window is captured. The value goes to postman-echo.com and into the
keychain as `mi/demo_api_key` (or what Claude calls it), which the next `setup.sh`, or `--remove`, deletes. Never type
a real key.

Before the first `claude.tape` or `ask.tape`, run plain `claude` once in `/tmp/mi-demo/project` and
trust the folder. The tape runs Claude Code with only the demo mi connected, in
`--restricted` mode (no shell tools, no user settings or hooks), with mi's `run_task`,
`list_secrets` and `request_secret` allowed up front so no permission prompt stops the take, and with an
appended instruction to keep answers to two or three sentences so each fits on one screen.
`env.sh` has the exact flags, and drops the variables an enclosing Claude Code session
exports.

The time the models take is cut from the recording (`Hide` ... `Show`). On an M-series Mac
a `mi run` takes about 20 to 30 seconds, the model load included. Over MCP the model stays
loaded between tasks. Outputs vary from run to run: check the recording before committing
it. On a busy Mac the model can hit mi's time limits: add `[limits]` with a higher
`task_seconds` and `model_seconds` to `/tmp/mi-demo/config/config.toml` for the take.

The `.mp4` files vhs writes beside the GIFs are for social posts and are not committed.
