"""RS256 in Python's own integers (docs/sdlc/next-asks/spec.md X5). openssl makes the keys and
judges each signature."""

import base64
import dataclasses
import random
import shutil
import subprocess

import pytest

from mi_bot import rs256
from mi_bot.rs256 import BadKey

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl CLI")


def openssl(*args, stdin=None):
    done = subprocess.run(
        ["openssl", *map(str, args)], input=stdin, capture_output=True, check=False
    )
    assert done.returncode == 0, done.stderr
    return done.stdout


@pytest.fixture(scope="module")
def folder(tmp_path_factory):
    return tmp_path_factory.mktemp("keys")


@pytest.fixture(scope="module")
def make(folder):
    """A key of that size, in PKCS#8: every openssl writes that with genpkey."""
    made = {}

    def _make(bits=2048):
        if bits not in made:
            made[bits] = folder / f"{bits}.pem"
            openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", f"rsa_keygen_bits:{bits}",
                    "-out", made[bits])  # fmt: skip
        return made[bits]

    return _make


def pkcs1(file) -> str:
    """The same key as GitHub writes it. openssl 3 has a flag for that, and LibreSSL needs none."""
    for more in (["-traditional"], []):
        done = subprocess.run(["openssl", "rsa", "-in", str(file), *more], capture_output=True, text=True,
                              check=False)  # fmt: skip
        if done.returncode == 0 and "BEGIN RSA PRIVATE KEY" in done.stdout:
            return done.stdout
    raise AssertionError(done.stderr)


def agrees(folder, file, signature: bytes, message: bytes) -> bool:
    public, signed = folder / "public.pem", folder / "signed"
    public.write_bytes(openssl("rsa", "-in", file, "-pubout"))
    signed.write_bytes(signature)
    said = openssl("dgst", "-sha256", "-verify", public, "-signature", signed, stdin=message)
    return b"Verified OK" in said


@pytest.mark.parametrize("bits", [2048, 3072, 4096])
def test_openssl_takes_each_signature(folder, make, bits):
    file = make(bits)
    for text in (file.read_text(), pkcs1(file)):
        key = rs256.load(text)
        for message in (b"", b"a.b", random.randbytes(5000)):
            signature = rs256.sign(key, message)
            assert len(signature) == bits // 8
            assert agrees(folder, file, signature, message)


@pytest.mark.parametrize("change", [
    lambda t: t.replace("\n", "\r\n"), lambda t: t.replace("\n", ""), lambda t: t.replace("\n", " "),
    lambda t: t.replace("\n", "\\n"), lambda t: t.replace("\n", "\\r\\n"),
    lambda t: f"Bag Attributes\n  friendlyName: x\n{t}", lambda t: rs256.load(t).one_line,
])  # fmt: skip
def test_a_store_may_have_changed_its_line_breaks(make, change):
    text = make().read_text()
    for form in (text, pkcs1(make())):
        assert rs256.load(change(form)) == rs256.load(text)


def test_one_line_is_what_every_store_can_hold(make):
    line = rs256.load(make().read_text()).one_line
    assert line.isascii() and line.isprintable()
    assert len(line) < 1700  # keyring.MAX_VALUE is 1900


def test_an_encrypted_key_names_the_command_that_works(folder, make):
    """The command of the message, run on both kinds of encrypted key, gives one mi can use."""
    old, new = folder / "old.pem", folder / "new.pem"
    old.write_bytes(openssl("rsa", "-in", make(), "-aes128", "-passout", "pass:x"))
    new.write_bytes(openssl("pkcs8", "-topk8", "-in", make(), "-passout", "pass:x"))
    for file in (old, new):
        with pytest.raises(BadKey, match="openssl rsa -in KEY.pem -out PLAIN.pem"):
            rs256.load(file.read_text())
        openssl("rsa", "-in", file, "-out", folder / "plain.pem", "-passin", "pass:x")
        rs256.load((folder / "plain.pem").read_text())


def test_a_weak_key_is_refused(folder):
    weak = folder / "1024.pem"
    openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:1024", "-out", weak)
    with pytest.raises(BadKey, match="1024 bits, and under 2048"):
        rs256.load(weak.read_text())


def test_a_curve_key_is_named(folder):
    old, new = folder / "ec.pem", folder / "ec8.pem"
    openssl("ecparam", "-name", "prime256v1", "-genkey", "-out", old)  # its parameters come first
    new.write_bytes(openssl("pkcs8", "-topk8", "-nocrypt", "-in", old))
    for file in (old, new):
        with pytest.raises(BadKey, match="elliptic curve"):
            rs256.load(file.read_text())


def body_of(text: str) -> bytes:
    return base64.b64decode("".join(text.split("-----")[2].split()))


def pem(der: bytes, label="RSA PRIVATE KEY") -> str:
    return f"-----BEGIN {label}-----\n{base64.b64encode(der).decode()}\n-----END {label}-----\n"


def test_what_isnt_a_key_says_so_and_shows_nothing_of_it(make):
    text = make().read_text()
    der = body_of(text)
    broken = [
        "", "hunter2-the-password", text.split("\n")[0], text[:900], text.replace("PRIVATE", "PUBLIC"),
        pem(b""), pem(b"\x30"), pem(b"\x30\x80\x02\x01\x00\x00\x00"), pem(der[:-7], "PRIVATE KEY"),
        pem(b"\x30\x84\xff\xff\xff\xff\x00"), pem(der), text.replace("M", "\u00e9", 1), text.replace("M", "*"),
        text.replace(" PRIVATE KEY", " OPENSSH PRIVATE KEY"), pem(b"\x30\x03\x02\x01\x00"),
    ]  # fmt: skip
    for case in broken:
        with pytest.raises(BadKey) as caught:
            rs256.load(case)
        said = str(caught.value)
        assert len(said) < 200 and "hunter2" not in said
        assert not any(line in said for line in text.split("\n")[1:-2])
        assert caught.value.__cause__ is None
    assert "BEGIN" not in repr(rs256.load(text)) and str(rs256.load(text).p) not in repr(
        rs256.load(text)
    )


@pytest.mark.parametrize("part", ["dp", "dq", "qinv", "e"])
def test_a_wrong_signature_never_leaves(make, part):
    """With one half right and the other wrong, a signature gives the key away."""
    key = rs256.load(make().read_text())
    with pytest.raises(BadKey, match="damaged"):
        rs256.sign(dataclasses.replace(key, **{part: getattr(key, part) ^ 4}), b"a.b")
    with pytest.raises(BadKey, match="damaged"):
        rs256.load(pem(_with(key, p=key.p + 2)))


def _with(key, **changed) -> bytes:
    """PKCS#1 with other numbers in it."""
    k = dataclasses.replace(key, **changed)

    def tlv(tag, body):
        size = len(body)
        head = bytes([size]) if size < 128 else b"\x82" + size.to_bytes(2, "big")
        return bytes([tag]) + head + body

    numbers = (0, k.n, k.e, 3, k.p, k.q, k.dp, k.dq, k.qinv)
    parts = [tlv(2, n.to_bytes(n.bit_length() // 8 + 1, "big")) for n in numbers]
    return tlv(0x30, b"".join(parts))
