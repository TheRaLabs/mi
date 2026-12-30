"""mi itself, as a program, with a file in place of the OS keychain: for tests that need two of them,
or one to be killed. With a file `locked` beside KEYS.json, nothing can be stored. Unlike the faked keychain tools it runs on every OS, so mi's locks do too.

    mi_with_keys.py KEYS.json LOCK_DIR <mi's own arguments>...
"""

import json
import os
import sys
import time
from pathlib import Path

from mi_bot import cli, keyring
from mi_bot.secrets.base import SecretNotFound, SecretValue, StoreLocked
from mi_bot.secrets.stores import KeychainStore

keys, locks = Path(sys.argv[1]), Path(sys.argv[2])


def patiently(do):
    """Windows refuses to open a file that is being replaced, and to replace one that is open."""
    for _ in range(200):
        try:
            return do()
        except PermissionError:
            time.sleep(0.01)
    return do()


def items():
    return json.loads(patiently(lambda: keys.read_text(encoding="utf-8")))


def fetch(self, ref):
    try:
        return SecretValue(items()[ref.partition("://")[2]])
    except KeyError:
        raise SecretNotFound("no such keychain item") from None


def put(store, service, account, value, *, label, replace):
    if keys.with_name("locked").exists():  # the test makes it, and takes it away
        raise StoreLocked("the keychain is locked")
    new = keys.with_suffix(
        f".{os.getpid()}"
    )  # whole, as a keychain does it: others read it any time
    new.write_text(json.dumps(items() | {f"{service}/{account}": value}), encoding="utf-8")
    patiently(lambda: os.replace(new, keys))


KeychainStore.fetch, keyring.put = fetch, put
KeychainStore.available = lambda self: True
keyring.has = lambda store, service, account: f"{service}/{account}" in items()
keyring.lock_dir = lambda: locks

if __name__ == "__main__":
    sys.exit(cli.main(sys.argv[3:]))
