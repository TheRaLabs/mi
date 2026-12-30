"""`ssh`, `ssh-agent` and `ssh-add`, faked: for what a real one can't show a test. Each run is a line in
FAKE_SSH_LOG, with its arguments and all of its environment, and what files there were.

`ssh` asks its askpass program as a real one does, says FAKE_SAYS in its own log and ends with FAKE_ENDS."""

import json
import os
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
name, args = sys.argv[1], sys.argv[2:]
says = json.load(open(os.path.join(sys.argv[0] + ".json")))
seen = {"name": name, "args": args, "env": dict(os.environ), "files": {}}
for folder, _, files in os.walk(os.environ["HOME"]):
    for file in files:
        path = os.path.join(folder, file)
        if os.path.isfile(path):  # not a pipe
            seen["files"][file] = open(path).read()
            seen.setdefault("modes", {})[file] = oct(os.stat(path).st_mode & 0o777)
seen["folder"] = oct(os.stat(os.environ["HOME"]).st_mode & 0o777)
if name == "ssh" and "SSH_ASKPASS" in os.environ:
    asked = subprocess.run([os.environ["SSH_ASKPASS"], "bob's password: "], capture_output=True)
    seen["password"] = asked.stdout.decode()
with open(says["log"], "a") as log:
    log.write(json.dumps(seen) + "\n")
if name == "ssh-agent":
    server = socket.socket(socket.AF_UNIX)
    server.bind(args[args.index("-a") + 1])
    server.listen(8)
    time.sleep(600)  # until mi stops it
if name == "ssh-add" and "adding" in says:
    open(says["adding"], "w").close()
    while os.path.exists(says["adding"]):
        time.sleep(0.01)
if name == "ssh":
    with open(args[args.index("-E") + 1], "a") as own:
        own.write(says.get("says", ""))
    sys.stdout.write(says.get("prints", ""))
    sys.exit(says.get("ends", 0))
