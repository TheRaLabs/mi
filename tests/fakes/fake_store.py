"""A secret store's program, for tests: `fake_store.py FOLDER ARGS...` does what
FOLDER/plan.json says, and adds what it was given to FOLDER/runs.jsonl."""

import json
import os
import subprocess
import sys
import time

folder, args = sys.argv[1], sys.argv[2:]
with open(os.path.join(folder, "plan.json"), encoding="utf-8") as fh:
    plan = json.load(fh)
run = {
    "args": args,
    "env": dict(os.environ),
    "cwd": os.getcwd(),
    "there": os.listdir("."),
    "stdin": sys.stdin.read(),
    "pid": os.getpid(),
    "leader": os.name != "posix" or os.getsid(0) == os.getpid(),
}
with open(os.path.join(folder, "runs.jsonl"), "a", encoding="utf-8") as fh:
    fh.write(json.dumps(run) + "\n")
sys.stderr.write(plan.get("err", ""))
sys.stdout.buffer.write(bytes.fromhex(plan["out"]))
sys.stdout.flush()
while plan.get("floods"):
    sys.stdout.buffer.write(b"x" * 4096)
if plan.get("waits"):  # with a child of its own, which holds the pipe as well
    beat = "import sys, time\nfor _ in range(600):\n open(sys.argv[1], 'a').write('.')\n time.sleep(0.1)"
    subprocess.Popen([sys.executable, "-I", "-c", beat, os.path.join(folder, "beat")])
    time.sleep(60)
sys.exit(plan.get("code", 0))
