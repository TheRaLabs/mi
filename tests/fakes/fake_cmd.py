"""A command for run_command tests: prints its args, whether TOKEN is set, optionally the
token itself (to prove the scrubber catches a program that echoes its credential)."""

import os
import sys
import time

args = sys.argv[1:]
if args[:1] == ["straddle"]:
    # straddle <stdout|stderr> <offset> <ascii|utf8-2> <copies> [<VAR>[:<skip>]...]: `copies`
    # copies of $TOKEN first (earlier redactions), filler up to byte `offset`, then the
    # variables' values run together ($TOKEN by default; VAR:4 drops its first 4 characters,
    # so two values can overlap), then more filler. For the output cap (C8).
    stream = getattr(sys, args[1]).buffer
    offset, copies = int(args[2]), int(args[4])
    filler = {"ascii": b"a", "utf8-2": "\u00e9".encode()}[args[3]]
    names = args[5:] or ["TOKEN"]
    token = os.environ["TOKEN"].encode()
    head = (token + b" ") * copies
    pad = offset - len(head)
    assert pad >= 0 and pad % len(filler) == 0, "the filler can't reach that offset"
    tail = "".join(os.environ[n.partition(":")[0]][int(n.partition(":")[2] or 0) :] for n in names)
    tail = tail.encode()
    stream.write(head + filler * (pad // len(filler)) + tail + filler * 500)
    stream.flush()
    sys.exit(0)
if args[:1] == ["sleep"]:
    time.sleep(60)
if args[:1] == ["spam"]:
    sys.stdout.write("y" * (1024 * 1024))
    sys.exit(0)
print("args:", " ".join(args))
print("token_set:", bool(os.environ.get("TOKEN")))
print("home_is_temp:", os.environ.get("HOME", "").find("mi-cmd-") >= 0)
if args[:1] == ["leak"]:
    print("token:", os.environ.get("TOKEN"))
if args[:1] == ["fail"]:
    sys.exit(3)
