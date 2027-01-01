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


def test_what_rack_2_reads_another_way():
    """It takes the last `; name=` on the line, in quotes or not. Seen with rack 2.2.20, which made a DELETE of the first."""
    for head in (
        'name="a; name=_method"',
        'name="a;name=_method"',
        'name="a"; filename="x; name=_method"',
        'name="a=b"',
        'name="a;"',
    ):
        assert _multipart_names(KIND, part(head, b"DELETE") + END) is None
    for kind in (
        "a/b; name=_method;",
        "text/plain; x=; name=_method",
        "a/b c",
        "Content-Disposition: x; name=_method",
        "text",
    ):
        assert _multipart_names(
            KIND, part('name="a"', b"1", f"\r\nContent-Type: {kind}") + END
        ) is None or kind.startswith("text/plain; x=")
    for kind in (
        "image/png",
        "text/plain; charset=utf-8",
        'text/plain;charset="utf-8"',
        "application/vnd.a+json",
    ):
        assert _multipart_names(
            KIND, part('name="a b[c].d-e"', b"1", f"\r\nContent-Type: {kind}") + END
        ) == ["a b[c].d-e"]


@pytest.mark.parametrize("odd", ["\0", "\t", "\x0b", "\x1f", "\x7f", "\u0085"])
def test_a_control_character_in_a_name_is_not_guessed_at(odd):
    """PHP ends a name at a NUL, so it would read another one than a question shows. In a file's text it's fine."""
    for name in (f"amount{odd}x", f"{odd}amount", f"amount{odd}"):
        assert _multipart_names(KIND, part(f'name="{name}"') + END) is None
        assert _multipart_names(KIND, part('name="a"', b"1", f'; filename="{name}"') + END) is None
    assert _multipart_names(KIND, part('name="a"', f"1{odd}2".encode(), FILE) + END) == ["a"]


def test_the_line_before_a_boundary_is_one_of_its_own():
    assert (
        _multipart_names(
            KIND,
            b'--XyZ\r\nContent-Disposition: form-data; name="a"\r\n\r\n' + part('name="b"') + END,
        )
        is None
    )
    assert _multipart_names(KIND, part('name="a"', b"") + part('name="b"') + END) == ["a", "b"]


def test_a_file_s_second_name_is_in_utf_8():
    for charset in ("idna", "undefined", "utf-7", "iso-8859-1", "nothing"):
        assert (
            _multipart_names(
                KIND, part('name="a"', b"1", f"; filename=\"a\"; filename*={charset}''%41") + END
            )
            is None
        )


def test_what_php_reads_another_way():
    """It ends a boundary at a comma, and a part's line at each semicolon; the last `name` counts."""
    two = (b'--x,y\r\nContent-Disposition: form-data; name="a"\r\n\r\n1\r\n--x\r\nContent-Disposition: form-data; name="_method"'
           b"\r\n\r\nDELETE\r\n--x--\r\n--x,y--\r\n")  # fmt: skip
    for boundary in ("x,y", '"x,y"', "x;y", "x'y", "x y", "x:y", "x=y"):
        assert (
            _multipart_names(
                f"multipart/form-data; boundary={boundary}",
                two.replace(b"x,y", boundary.strip('"').encode()),
            )
            is None
        )
    for more in (
        '; filename*=x;name="_method"',
        "; filename*=utf-8''x;name=_method",
        "; filename*=x",
        "\r\nContent-Type: multipart/mixed; boundary=q",
        "\r\nContent-Type:  multipart/mixed; boundary=q",
    ):
        assert _multipart_names(KIND, part('name="a"', b"1", more) + END) is None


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
