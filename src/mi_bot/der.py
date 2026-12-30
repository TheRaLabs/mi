"""DER, the way certificates and private keys are written down. Only what mi reads of them."""

from __future__ import annotations


def elements(data: bytes) -> list[tuple[int, bytes]]:
    """What a DER value holds, each as (tag, content). ValueError or IndexError for one that is
    cut short, or has a length of no size, which only BER allows."""
    found, at = [], 0
    while at < len(data):
        tag, size, at = data[at], data[at + 1], at + 2
        if size > 0x7F:  # the length is in the next `size` bytes
            digits = data[at : at + (size & 0x7F)]
            if not digits:
                raise ValueError("no length")
            at, size = at + len(digits), int.from_bytes(digits, "big")
        if at + size > len(data):
            raise ValueError("cut short")
        found.append((tag, data[at : at + size]))
        at += size
    return found
