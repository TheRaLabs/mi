# Demo recordings

The GIFs in the README are recorded with [vhs](https://github.com/charmbracelet/vhs) from
the tapes here, against the real mi and a real local model. Nothing is mocked: the echo
service, the model's answers and the redactions are what that run produced.

| Tape | Shows |
|---|---|
| `claude.tape` | Claude Code hands a task to mi over MCP, gets the result with the token redacted, and can't say what the token is |
| `cli.tape` | `mi secrets list`, a call whose response echoes the token (redacted), and a call to a host the secret isn't allowed for (blocked) |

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

Before the first `claude.tape`, run plain `claude` once in `/tmp/mi-demo/project` and
trust the folder. The tape runs Claude Code with only the demo mi connected, in
`--restricted` mode (no shell tools, no user settings or hooks), with mi's `run_task` and
`list_secrets` allowed up front so no permission prompt stops the take, and with an
appended instruction to keep answers to two or three sentences so each fits on one screen.
`env.sh` has the exact flags, and drops the variables an enclosing Claude Code session
exports.

The time the models take is cut from the recording (`Hide` ... `Show`). On an M-series Mac
a `mi run` takes about 20 to 30 seconds, the model load included. Over MCP the model stays
loaded between tasks. Outputs vary from run to run: check the recording before committing
it.

The `.mp4` files vhs writes beside the GIFs are for social posts and are not committed.
