"""How a key file of several lines comes out of each store (README, "An API that wants a short-lived
token"): whole, or as an error that says what is wrong."""

import os
import shutil
import sys

import pytest
from test_exchange import account, pem  # noqa: F401 - a new key, as openssl writes it

from fakes import FakeCLI
from mi_bot import exchange, rs256
from mi_bot.secrets.command import CommandStore
from mi_bot.secrets.stores import DotenvStore, OnePasswordStore, PassStore

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl CLI")


def google(text):
    return exchange._service_account(text)[1]


@pytest.mark.parametrize("ending", ["\n", "\r\n"])
@pytest.mark.parametrize("written", [
    lambda text: f'"{text}"', lambda text: f"'{text}'", lambda text: '"' + text.replace("\n", "\\n") + '"',
    lambda text: text.replace("\n", ""), lambda text: '"' + text.replace("\n", " ") + '"',
])  # fmt: skip
def test_a_dotenv_file(tmp_path, pem, written, ending):  # noqa: F811
    file = tmp_path / "keys.env"
    lines = f"A=1\nAPP_KEY={written(pem.read_text())}\nB=2\n"
    file.write_bytes(lines.replace("\n", ending).encode())
    got = DotenvStore().fetch(f"dotenv://{file}#APP_KEY").reveal()
    assert rs256.load(got) == rs256.load(pem.read_text())


def test_a_google_file_in_a_dotenv_file(tmp_path, pem):  # noqa: F811
    file = tmp_path / "keys.env"
    file.write_text(f"KEY='{account(pem)}'\n")
    assert google(DotenvStore().fetch(f"dotenv://{file}#KEY").reveal()) == rs256.load(
        pem.read_text()
    )


def test_a_file_through_a_command_store(tmp_path, pem):  # noqa: F811
    """The README's /bin/cat, with a program that every OS has."""
    show = tmp_path / "show.py"
    show.write_text("import sys\nsys.stdout.buffer.write(open(sys.argv[1], 'rb').read())\n")
    store = CommandStore("file", (sys.executable, str(show), "{path}"))
    assert rs256.load(store.fetch(f"file://{pem}").reveal()) == rs256.load(pem.read_text())
    json_file = tmp_path / "key.json"
    json_file.write_text(account(pem))
    assert google(store.fetch(f"file://{json_file}").reveal()) == rs256.load(pem.read_text())


@pytest.mark.skipif(os.name != "posix", reason="POSIX fake CLI")
def test_op_gives_it_whole_and_pass_only_its_first_line(tmp_path, pem):  # noqa: F811
    text = pem.read_text()
    op = FakeCLI(tmp_path, "op", default={"stdout": text})
    got = OnePasswordStore(str(op.path)).fetch("op://Private/App/key").reveal()
    assert rs256.load(got) == rs256.load(text)
    whole = FakeCLI(tmp_path, "pass", default={"stdout": text})
    with pytest.raises(rs256.BadKey, match="from -----BEGIN to -----END"):
        rs256.load(PassStore(str(whole.path)).fetch("pass://mi/app").reveal())
    whole.set([], {"stdout": text.replace("\n", "")})
    assert rs256.load(PassStore(str(whole.path)).fetch("pass://mi/app").reveal()) == rs256.load(
        text
    )
