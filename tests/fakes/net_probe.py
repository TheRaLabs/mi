"""Tries one thing and prints "ok" or the errno. Run inside and outside containment.

net_probe.py tcp <host> <port>
net_probe.py unix <path>
net_probe.py write <path>
"""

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
        print("ok")
    except OSError as exc:
        print(f"errno={exc.errno}")


if __name__ == "__main__":
    main()
