"""A stand-in for `railway variable set KEY --stdin ...`, for commands that take one value
on stdin (docs/sdlc/push-one-secret/spec.md).

    fake_railway.py --out PATH [--mode record|echo|echo-trimmed|fail] <railway's args>...

Writes {"argv", "stdin_sha256", "stdin_bytes", "token_set", "xdg", "home", "home_is_temp",
"cwd_is_temp", "tmpdir_is_temp"} to PATH, so a test can check what the program received
without the value passing through its output. `echo` prints stdin and $RAILWAY_TOKEN back, `echo-trimmed` prints stdin with its
surrounding whitespace removed, as railway and wrangler trim what they read: both prove
the scrubber catches a program that repeats its input.
"""

import hashlib
import json
import os
import sys

sys.stdout.reconfigure(newline="\n")
args = sys.argv[1:]
assert args[:1] == ["--out"], "the first argument is --out PATH"
out, args = args[1], args[2:]
mode = "record"
if args[:1] == ["--mode"]:
    mode, args = args[1], args[2:]
data = sys.stdin.buffer.read()
with open(out, "w", encoding="utf-8") as fh:
    json.dump(
        {
            "argv": args,
            "stdin_sha256": hashlib.sha256(data).hexdigest(),
            "stdin_bytes": len(data),
            "token_set": bool(os.environ.get("RAILWAY_TOKEN")),
            "xdg": {k: v for k, v in os.environ.items() if k.startswith("XDG_")},
            "gh_config_dir": os.environ.get("GH_CONFIG_DIR"),
            "home": os.environ.get("HOME"),
            "home_is_temp": "mi-cmd-" in os.environ.get("HOME", ""),
            "cwd_is_temp": "mi-cmd-" in os.getcwd(),
            "tmpdir_is_temp": "mi-cmd-" in os.environ.get("TMPDIR", ""),
            "env_names": sorted(os.environ),  # names only
        },
        fh,
    )
value = data.decode("utf-8", "replace")
if mode == "echo":
    print(f"value: {value}")
    print(f"token: {os.environ.get('RAILWAY_TOKEN')}")
elif mode == "echo-trimmed":
    print(f"value: {value.strip()}")
elif mode == "fail":
    print("Unauthorized. Please login with `railway login`", file=sys.stderr)
    sys.exit(1)
key = args[2] if len(args) > 2 else "?"
service = args[args.index("--service") + 1] if "--service" in args[:-1] else "?"
print(f"Set {key} on {service}")
