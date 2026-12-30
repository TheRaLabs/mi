"""A stand-in for the OS keychain tools, for `mi secrets add --store` (push-one-secret P12).

    fake_keychain.py security|secret-tool <the tool's args>...

Items live in a JSON file named by FAKE_KEYCHAIN_DB, as {"SERVICE/ACCOUNT": value}. Where
the real tool prompts on the terminal for the value, this one takes what the operator
types from FAKE_KEYCHAIN_TYPED, so mi never sees it. While that prompt is open it appends
FAKE_KEYCHAIN_EDIT_TEXT to the file FAKE_KEYCHAIN_EDIT, as an editor open beside it would,
and stores FAKE_KEYCHAIN_RACE as the item, as another setup finishing first would.
FAKE_KEYCHAIN_FAIL names what fails: "store" (the tool exits 1 and stores nothing),
"read" (every read after a store finds nothing) or "check" (every lookup errors, as with
no D-Bus session or a locked keychain, rather than finding nothing). Each call's argv is appended to
FAKE_KEYCHAIN_LOG, one JSON list a line.

With FAKE_KEYCHAIN_STDIN set, mi hands the value over itself (keyring.put): `secret-tool
store` reads it from stdin, and `security -i` reads whole commands there, as the real tools
do. A command read that way is not argv, so it isn't logged as one.
"""

import json
import os
import shlex
import sys

tool, args = sys.argv[1], sys.argv[2:]
db_path = os.environ["FAKE_KEYCHAIN_DB"]
with open(os.environ["FAKE_KEYCHAIN_LOG"], "a", encoding="utf-8") as fh:
    fh.write(json.dumps([tool, *args]) + "\n")
items = json.load(open(db_path, encoding="utf-8")) if os.path.exists(db_path) else {}
fail = os.environ.get("FAKE_KEYCHAIN_FAIL", "")


if tool == "security" and args == ["-i"]:
    line = sys.stdin.buffer.readline(4096).decode()
    assert line.endswith("\n"), "the real tool reads at most 4096 bytes a line"
    args = shlex.split(line)


def after(flag: str) -> str:
    return args[args.index(flag) + 1]


def prompt(key: str) -> str:
    """The tool's own hidden prompt: the operator types, and meanwhile an editor saves or
    another setup stores the same item."""
    edit = os.environ.get("FAKE_KEYCHAIN_EDIT")
    if edit:
        with open(edit, "a", encoding="utf-8") as fh:
            fh.write(os.environ["FAKE_KEYCHAIN_EDIT_TEXT"])
    if os.environ.get("FAKE_KEYCHAIN_STDIN") and tool == "secret-tool":
        return sys.stdin.read()
    if "FAKE_KEYCHAIN_RACE" in os.environ:
        items[key] = os.environ["FAKE_KEYCHAIN_RACE"]
        with open(db_path, "w", encoding="utf-8") as fh:
            json.dump(items, fh)
    return os.environ["FAKE_KEYCHAIN_TYPED"]


def store(key: str, value: str) -> None:
    items[key] = value
    with open(db_path, "w", encoding="utf-8") as fh:
        json.dump(items, fh)
    if fail == "read":
        open(db_path + ".unreadable", "w").close()


unreadable = os.path.exists(db_path + ".unreadable")

if tool == "security":
    key = f"{after('-s')}/{after('-a') if '-a' in args else ''}"
    if args[0] == "find-generic-password":
        if fail == "check":
            print("security: SecKeychainSearchCopyNext: User interaction is not allowed.",
                  file=sys.stderr)  # fmt: skip
            sys.exit(51)
        if key not in items or unreadable:
            print("security: SecKeychainSearchCopyNext: The specified item could not be found "
                  "in the keychain.", file=sys.stderr)  # fmt: skip
            sys.exit(44)
        if "-w" in args:
            print(items[key])
        else:  # attributes only, as the real tool prints them: never the value
            print(f'keychain: "/fake/login.keychain-db"\n    "svce"<blob>="{after("-s")}"')
        sys.exit(0)
    if args[0] == "add-generic-password":
        if "-X" in args:
            value = bytes.fromhex(after("-X")).decode()
        elif sys.argv[2:] == ["-i"]:  # as it is, on stdin: never in the tool's own arguments
            value = after("-w")
        else:
            assert args[-1] == "-w", "the value is prompted for: -w comes last, with no value"
            value = prompt(key)  # the real tool asks first, then creates the item
        if key in items and "-U" not in args:
            print("security: SecKeychainItemCreateFromContent: The specified item already "
                  "exists in the keychain.", file=sys.stderr)  # fmt: skip
            sys.exit(45)
        if fail == "store":
            sys.exit(1)
        store(key, value)
        sys.exit(0)
    if args[0] == "delete-generic-password":
        if key not in items:
            sys.exit(44)
        del items[key]
        with open(db_path, "w", encoding="utf-8") as fh:
            json.dump(items, fh)
        sys.exit(0)
elif tool == "secret-tool":
    key = f"{after('service')}/{after('account')}"
    if args[0] == "lookup":
        if fail == "check":  # an error says so on stderr; not finding the item doesn't
            print("secret-tool: Cannot autolaunch D-Bus without X11 $DISPLAY", file=sys.stderr)
            sys.exit(1)
        if key not in items or unreadable:
            sys.exit(1)
        sys.stdout.write(items[key])
        sys.exit(0)
    if args[0] == "clear":
        del items[key]
        with open(db_path, "w", encoding="utf-8") as fh:
            json.dump(items, fh)
        sys.exit(0)
    if args[0] == "store":  # replaces an item with the same attributes, as libsecret does
        value = prompt(key)
        if fail == "store":
            sys.exit(1)
        store(key, value)
        sys.exit(0)
print(f"fake_keychain: unexpected call {tool} {args}", file=sys.stderr)
sys.exit(2)
