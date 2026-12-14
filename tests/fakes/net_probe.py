"""Tries one thing and prints "ok" or the errno. Run inside and outside containment.

net_probe.py tcp <host> <port>
net_probe.py unix <path>
net_probe.py write <path>      (create or overwrite)
net_probe.py append|truncate|unlink|mkdir|bind <path>
"""

import os
import socket
import sys


def main() -> None:
    kind = sys.argv[1]
    try:
        if kind == "tcp":
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(3)
            s.connect((sys.argv[2], int(sys.argv[3])))
            s.close()
        elif kind == "unix":
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(3)
            s.connect(sys.argv[2])
            s.close()
        elif kind == "write":
            with open(sys.argv[2], "w") as fh:
                fh.write("canary")
        elif kind == "append":
            with open(sys.argv[2], "a") as fh:
                fh.write("canary")
        elif kind == "truncate":
            os.truncate(sys.argv[2], 0)
        elif kind == "unlink":
            os.unlink(sys.argv[2])
        elif kind == "mkdir":
            os.mkdir(sys.argv[2])
        elif kind == "bind":
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.bind(sys.argv[2])
            s.close()
        print("ok")
    except OSError as exc:
        print(f"errno={exc.errno}")


if __name__ == "__main__":
    main()
