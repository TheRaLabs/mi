"""A port that nothing listens on, and that stays so while other tests run beside this one."""

import random
import socket


def unused() -> int:
    """Below what Linux (32768), macOS and Windows (49152) give to whoever asks for any port. One of
    those, once it is free again, is soon another test's."""
    while True:
        port = random.randrange(20_000, 30_000)
        with socket.socket() as probe:
            try:
                probe.bind(("127.0.0.1", port))
            except OSError:
                continue
        return port
