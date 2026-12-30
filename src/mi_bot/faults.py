"""What went wrong, in words for whoever reads them. A Python class's name says nothing to most
people, and an exception's own text can quote a path, an argument or what was sent, so neither is shown."""

from __future__ import annotations

import os

from mi_bot.secrets.base import SecretError


class Told(OSError):
    """An OSError whose text is mi's own, and says it all."""


def why(exc: BaseException) -> str:
    """The reason, to put between brackets or after a colon. Never a value, and never a path but
    in mi's own words (`Told`)."""
    import http.client
    import socket
    import ssl
    import subprocess

    if isinstance(exc, SecretError | Told):
        return str(exc)
    for kind, said in (
        (ssl.SSLCertVerificationError, "its certificate can't be verified"),
        (ssl.SSLError, "the encrypted connection failed"),
        (socket.gaierror, "its name can't be found"),
        (ConnectionRefusedError, "nothing answers at that port"),
        ((TimeoutError, subprocess.TimeoutExpired), "no answer in time"),
        (http.client.HTTPException, "the answer isn't HTTP that mi can read"),
        (ConnectionError, "the connection was cut"),
        (UnicodeError, "it isn't UTF-8 text"),
        (PermissionError, "permission denied"),
        (FileNotFoundError, "it isn't there"),
        (IsADirectoryError, "it is a folder"),
    ):
        if isinstance(exc, kind):
            return said
    if isinstance(exc, OSError) and exc.errno:  # the system's own fixed text: it names no file
        text = os.strerror(exc.errno)
        return text[:1].lower() + text[1:]
    return "the system gave no reason" if isinstance(exc, OSError) else type(exc).__name__  # a bug


def unwritten(file: object, exc: OSError) -> str:
    """That a file couldn't be written. A lock's own words name the folder of the locks instead."""
    return str(exc) if isinstance(exc, Told) else f"{file} can't be written ({why(exc)})"
