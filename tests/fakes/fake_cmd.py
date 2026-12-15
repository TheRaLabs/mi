"""A command for run_command tests: prints its args, whether TOKEN is set, optionally the
token itself (to prove the scrubber catches a program that echoes its credential)."""

import os
import sys
import time

args = sys.argv[1:]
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
