"""RS256, for the short text a GitHub App or a Google service account signs with its private key
(docs/sdlc/next-asks/spec.md X5). Python's standard library has no RSA and mi takes no dependency,
so this is PKCS#1 v1.5 with SHA-256 (RFC 8017, 8.2.1) in Python's own integers, and no more.

Python's integers don't take the same time for every key, so a program that can time many
signatures could learn something of it. mi signs about once an hour, a text that nobody else chooses.
"""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass

from mi_bot.der import elements

MIN_BITS, MAX_BITS = 2048, 8192  # over it, one signature takes seconds
_PEM = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----", re.S)
_RSA = bytes.fromhex("2a864886f70d010101")  # 1.2.840.113549.1.1.1
_CURVE = bytes.fromhex("2a8648ce3d0201")  # 1.2.840.10045.2.1
_SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")  # what goes before the digest


class BadKey(Exception):
    """Why mi can't sign with a key. The message holds nothing of the key."""


@dataclass(frozen=True, repr=False)
class Key:
    n: int
    e: int
    p: int
    q: int
    dp: int
    dq: int
    qinv: int
    der: bytes

    @property
    def one_line(self) -> str:
        """The key as PEM without its line breaks, which not every store keeps. `load` reads it."""
        body = base64.b64encode(self.der).decode()
        return f"-----BEGIN RSA PRIVATE KEY-----{body}-----END RSA PRIVATE KEY-----"


def load(text: str) -> Key:
    """An RSA private key in PEM, PKCS#1 or PKCS#8. Its line breaks may be gone, or written as \\n:
    that is what is left of them in many a store, and in JSON inside of JSON."""
    try:
        return _numbers(_der(text))
    except (ValueError, IndexError):  # their text may quote what they couldn't read
        raise BadKey("it is damaged, or a part of it is missing") from None


def _der(text: str) -> bytes:
    blocks = _PEM.findall(text.replace("\\r", "").replace("\\n", "\n"))
    label, body = next((b for b in blocks if b[0].endswith("PRIVATE KEY")), ("", ""))
    if not label:
        raise BadKey("it isn't a whole private key, from -----BEGIN to -----END")
    if "ENCRYPTED" in label or "ENCRYPTED" in body:
        raise BadKey("it is encrypted. Decrypt it with `openssl rsa -in KEY.pem -out PLAIN.pem`, and "
                     "store what that writes")  # fmt: skip
    if label == "EC PRIVATE KEY":
        raise BadKey("it is an elliptic curve key, and this needs an RSA one")
    if label not in ("RSA PRIVATE KEY", "PRIVATE KEY"):
        raise BadKey("it is a private key of another kind, and this needs an RSA one in PEM")
    der = base64.b64decode("".join(body.split()), validate=True)
    if label == "RSA PRIVATE KEY":
        return der
    (_, whole), *_ = elements(der)  # PKCS#8 wraps the same key (RFC 5958, 2)
    _, (_, algorithm), (_, key), *_ = elements(whole)
    kind = elements(algorithm)[0][1]
    if kind != _RSA:
        curve = "an elliptic curve key" if kind == _CURVE else "a private key of another kind"
        raise BadKey(f"it is {curve}, and this needs an RSA one")
    return key


def _numbers(der: bytes) -> Key:
    ((_, whole),) = elements(der)
    numbers = [
        int.from_bytes(part, "big", signed=True) for tag, part in elements(whole) if tag == 2
    ]
    version, n, e, _, p, q, dp, dq, qinv = numbers
    # a signature is then always under n. Whatever else is wrong with a key, `sign` notices
    if version != 0 or min(e, p, q) < 2 or p * q != n:
        raise ValueError("no RSA key of two primes")
    if n.bit_length() < MIN_BITS:
        raise BadKey(f"it has {n.bit_length()} bits, and under {MIN_BITS} is too weak to use")
    if n.bit_length() > MAX_BITS:
        raise BadKey(f"it has {n.bit_length()} bits, and mi signs with at most {MAX_BITS}")
    return Key(n, e, p, q, dp, dq, qinv, der)


def _padded(key: Key, message: bytes) -> int:
    size = (key.n.bit_length() + 7) // 8
    digest = _SHA256 + hashlib.sha256(message).digest()
    return int.from_bytes(b"\0\1" + b"\xff" * (size - len(digest) - 3) + b"\0" + digest, "big")


def signed(key: Key, message: bytes, signature: bytes) -> bool:
    """Whether the key made this signature."""
    if len(signature) != (key.n.bit_length() + 7) // 8:  # cheap: a token can hold thousands
        return False
    return pow(int.from_bytes(signature, "big"), key.e, key.n) == _padded(key, message)


def sign(key: Key, message: bytes) -> bytes:
    size, number = (key.n.bit_length() + 7) // 8, _padded(key, message)
    # modulo each prime, which is about four times as fast as modulo their product (5.1.2)
    a, b = pow(number, key.dp, key.p), pow(number, key.dq, key.q)
    made = b + key.q * ((a - b) * key.qinv % key.p)
    # One wrong step in only one of the two, by a damaged key or a bit that flipped, and
    # whoever gets the signature can work out the key from it
    if pow(made, key.e, key.n) != number:
        raise BadKey("it is damaged: what it signs doesn't match its public half")
    return made.to_bytes(size, "big")
