"""A form with files (multipart/form-data), sent with a key that may only make some changes: mi has to know
that no field of it asks the server for another method."""

import time

import pytest

from mi_bot.tools.web import _OVERRIDE, _multipart_names

KIND = "multipart/form-data; boundary=XyZ"


def part(name='name="a"', text=b"1", more=""):
    return (
        f"--XyZ\r\nContent-Disposition: form-data; {name}{more}\r\n\r\n".encode() + text + b"\r\n"
    )


END = b"--XyZ--\r\n"
FILE = '; filename="a b.bin"\r\nContent-Type: application/octet-stream'


@pytest.mark.parametrize("body, names", [
    (part() + END, ["a"]),
    (END, []),  # what Node writes for a form with nothing in it
    (part() + b"--XyZ--", ["a"]),
    (part() + part('name="file"', bytes(range(256)) * 9, FILE) + END, ["a", "file"]),
    (part('name="f"', b"", '; filename="\u00e9.txt"; filename*=utf-8\'\'%C3%A9.txt') + END, ["f"]),
    (part('name="_method"', b"DELETE") + END, ["_method"]),
    (part('name="pr\u00e9nom"') + END, ["pr\u00e9nom"]),
    (part('name="a"', b'\r\nContent-Disposition: form-data; name="_method"\r\n\r\nDELETE') + END, ["a"]),
])  # fmt: skip
def test_the_names_of_an_ordinary_form(body, names):
    assert _multipart_names(KIND, body) == names
    assert _multipart_names('Multipart/Form-Data;boundary="XyZ"', body) == names


@pytest.mark.parametrize("body", [
    b"", END + b"x", b"x" + part() + END, part(),
    part("name=_method") + END, part("name='_method'") + END, part('name="\\_method"') + END,
    part('name="%5Fmethod"') + END, part("name*=utf-8''%5Fmethod") + END,
    part('name="a"; name="_method"') + END, part('filename="x"; name="_method"') + END,
    part('name="a"\r\nContent-Disposition: form-data; name="_method"') + END,
    part('name="a"\r\n\tx; name="_method"') + END, part('name="a"\r\nX-Other: 1') + END,
    part('name="a"', b"1\n--XyZ\nContent-Disposition: form-data; name=\"_method\"\n\nDELETE") + END,  # LF alone
    part('name="a"', b"1--XyZ") + END, part('name="a"', b"1\r\n--XyZ \r\n") + END,
    part('name="a"', b"1\r\n--XyZ--\r\n") + END,  # an end before the end
    part()[:-2] + END, part().replace(b"\r\n", b"\n") + END.replace(b"\r\n", b"\n"),
    part('name="a\xff"').replace("\xff".encode(), b"\xff") + END, part("").replace(b"; \r", b"\r") + END,
])  # fmt: skip
def test_any_other_way_to_write_one_is_not_guessed_at(body):
    assert _multipart_names(KIND, body) is None


@pytest.mark.parametrize("kind", [
    "multipart/form-data", "multipart/mixed; boundary=XyZ", "multipart/form-data; boundary=XyZ; boundary=Q",
    "multipart/form-data; charset=utf-7; boundary=XyZ", "multipart/form-data; boundary=", "multipart/form-data; boundary=X Z",
    "multipart/form-data, multipart/form-data; boundary=XyZ",
])  # fmt: skip
def test_nor_is_an_odd_type(kind):
    assert _multipart_names(kind, part() + END) is None


def test_a_name_that_asks_for_another_method_is_still_known():
    for name in ("_method", "[_method]", "_METHOD", "x-http-method-override"):
        (found,) = _multipart_names(KIND, part(f'name="{name}"') + END)
        assert _OVERRIDE.match(found.lower())


def test_a_long_form_takes_no_time():
    began = time.monotonic()
    for body in (
        part() * 50_000 + END,
        part('name="a"\r\nContent-Type: ' + "a" * 3_000_000),
        part('name="' + "a" * 3_000_000),
        b"--XyZ" * 500_000,
    ):
        _multipart_names(KIND, body)
    assert time.monotonic() - began < 3
