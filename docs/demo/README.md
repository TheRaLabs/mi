# Demo recordings

The GIFs in the README are recorded with [vhs](https://github.com/charmbracelet/vhs) from
the tapes here, against the real mi and a real local model. Nothing is mocked: the echo
service, the model's answers and the redactions are what that run produced.

| Tape | Shows |
|---|---|
| `cli.tape` | `mi secrets list`, a call whose response echoes the token (redacted), and a call to a host the secret isn't allowed for (blocked) |

## Re-recording (macOS)

```bash
bash docs/demo/setup.sh        # throwaway MI_HOME in /tmp/mi-demo, random token in the keychain
vhs docs/demo/cli.tape         # run from the repo root
bash docs/demo/setup.sh --remove
```

`setup.sh` borrows the model and llama.cpp from your own `mi init` (read-only) and runs
this checkout's mi from `.venv/bin`. The one secret, `echo_token`, is a fresh random value
allowed only for `https://postman-echo.com/`.

The time the local model takes is cut from the recording (`Hide` ... `Show`). On an
M-series Mac a task takes about 20 to 30 seconds when the model must load first. Over MCP
the model stays loaded between tasks. Outputs vary from run to run: check the recording
before committing it.

The `.mp4` files vhs writes beside the GIFs are for social posts and are not committed.
