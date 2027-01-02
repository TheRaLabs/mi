"""The bearer token for mi's local HTTP server.

POSIX: a 0600 file in the 0700 state dir, and loading refuses a token readable by
group or others. Windows: Credential Manager (DPAPI, per user), because POSIX modes
mean nothing there. The stdio MCP transport needs no token: it inherits the trust of the
process that launched it.

This is the main token, which opens everything. A client's opens part of it (clients.py).
"""

from __future__ import annotations

import hmac
import os
import secrets
import stat
import sys
import tempfile

from mi_bot.paths import Paths, ensure_private_dir

WIN_TARGET = "mi/http-token"


class TokenError(Exception):
    pass


def _none_yet() -> str:
    from mi_bot.launch import mi_shell

    return f"no HTTP token yet: `{mi_shell()} serve` makes one when it first starts. Nothing else needs it"


def load_token(paths: Paths, create: bool = False) -> str:
    if sys.platform == "win32":
        from mi_bot.secrets import wincred

        token = wincred.read(WIN_TARGET)
        if token is None:
            if not create:
                raise TokenError(_none_yet())
            token = secrets.token_urlsafe(32)
            wincred.write(WIN_TARGET, token)
        return token
    path = paths.token_file
    if not path.exists():
        if not create:
            raise TokenError(_none_yet())
        ensure_private_dir(path.parent)
        token = secrets.token_urlsafe(32)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(token)
        return token
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        raise TokenError(f"{path} is readable by other users (mode {oct(mode)}); chmod 600 it")
    return path.read_text().strip()


def replace_token(paths: Paths) -> bool:
    """A new main token in place of the one there is; False when there is none yet."""
    token = secrets.token_urlsafe(32)
    if sys.platform == "win32":
        from mi_bot.secrets import wincred

        if wincred.read(WIN_TARGET) is None:
            return False
        wincred.write(WIN_TARGET, token)
        return True
    if not paths.token_file.exists():
        return False
    fd, new = tempfile.mkstemp(dir=paths.token_file.parent)  # 0600
    with os.fdopen(fd, "w") as fh:
        fh.write(token)
    os.replace(new, paths.token_file)
    return True


def check(header: str | None, token: str) -> bool:
    if not header or not header.startswith("Bearer "):
        return False
    return hmac.compare_digest(header[7:].strip().encode(), token.encode())
