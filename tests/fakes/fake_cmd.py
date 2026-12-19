"""A command for run_command tests: prints its args, whether TOKEN is set, optionally the
token itself (to prove the scrubber catches a program that echoes its credential)."""

import os
import sys
import time

sys.stdout.reconfigure(newline="\n")  # LF on every OS, so a test can compare output exactly
args = sys.argv[1:]
# ----------------------------------------------- env-file commands (part3-spec.md)
if args[:1] == ["mark"]:  # mark <path> <mode...>: a file that proves the program started
    open(args[1], "w").close()
    args = args[2:]
if args[:1] == ["stdin-is"]:  # stdin-is <sha256>: whether stdin is exactly that text
    import hashlib

    data = sys.stdin.buffer.read()
    print(
        "stdin_matches:", hashlib.sha256(data).hexdigest() == args[1], "lines:", data.count(b"\n")
    )
    sys.exit(0)
if args[:1] == ["stdin-line"]:  # stdin-line <n>: only the nth line of stdin, from 1
    print(sys.stdin.read().split("\n")[int(args[1]) - 1])
    sys.exit(0)
if args[:1] == ["stdin-echo"]:
    sys.stdout.write(sys.stdin.read())
    sys.exit(0)
if args[:1] == ["cat"]:  # cat <path>: print a file, /dev/stdin included
    with open(args[1], encoding="utf-8") as fh:
        sys.stdout.write(fh.read())
    sys.exit(0)
if args[:1] == ["vars"]:  # vars <NAME>...: each variable's value
    for name in args[1:]:
        print(f"{name}={os.environ.get(name, '<unset>')}")
    sys.exit(0)
if args[:1] == ["session"]:  # POSIX: leads its own session, can't open a terminal
    print("leader:", os.getsid(0) == os.getpid())
    try:
        open("/dev/tty").close()
        print("tty: opened")
    except OSError:
        print("tty: refused")
    print("stdin_bytes:", len(sys.stdin.buffer.read()))
    sys.exit(0)
if args[:1] == ["ls"]:  # what the program's working and temp directories hold
    print("cwd:", sorted(os.listdir(".")), "tmp:", sorted(os.listdir(os.environ["TMPDIR"])))
    sys.exit(0)
if args[:1] == ["exit"]:  # exits without reading stdin
    print("bye")
    sys.exit(0)
if args[:1] == ["straddle"]:
    # straddle <stdout|stderr> <offset> <ascii|space|utf8-2> <copies> [<VAR>[:<skip>]...]: `copies`
    # copies of $TOKEN first (earlier redactions), filler up to byte `offset`, then the
    # variables' values run together ($TOKEN by default; VAR:4 drops its first 4 characters,
    # so two values can overlap), then more filler. For the output cap (C8).
    stream = getattr(sys, args[1]).buffer
    offset, copies = int(args[2]), int(args[4])
    filler = {"ascii": b"a", "space": b" ", "utf8-2": "\u00e9".encode()}[args[3]]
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
