import hashlib
import http.server
import io
import os
import tarfile
import threading
import zipfile

import pytest

from mi_bot import installer
from mi_bot.installer import ChecksumMismatch, InstallError
from mi_bot.paths import get_paths
from mi_bot.registry import Asset, Model

# The name each OS's release ships. Windows has no exec bit: its stat derives one from .exe.
SERVER = "llama-server.exe" if os.name == "nt" else "llama-server"


@pytest.fixture
def file_server(tmp_path):
    root = tmp_path / "www"
    root.mkdir()

    class Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *a, **kw):
            super().__init__(*a, directory=str(root), **kw)

        def log_message(self, *a):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    ).start()
    yield root, f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_download_verifies_and_renames(file_server, tmp_path):
    root, base = file_server
    (root / "m.gguf").write_bytes(b"model-bytes")
    dest = tmp_path / "out" / "m.gguf"
    installer.download(f"{base}/m.gguf", dest, sha(b"model-bytes"), 11, allow_http_localhost=True)
    assert dest.read_bytes() == b"model-bytes"
    assert not list(dest.parent.glob("*.part"))


def test_checksum_mismatch_aborts_and_leaves_nothing(file_server, tmp_path):
    root, base = file_server
    (root / "m.gguf").write_bytes(b"tampered-bytes")
    dest = tmp_path / "out" / "m.gguf"
    with pytest.raises(ChecksumMismatch):
        installer.download(
            f"{base}/m.gguf", dest, sha(b"model-bytes"), None, allow_http_localhost=True
        )
    assert not dest.exists()
    assert not list(dest.parent.glob("*"))  # the partial file is gone too


def test_size_mismatch_aborts(file_server, tmp_path):
    root, base = file_server
    (root / "m.gguf").write_bytes(b"model-bytes")
    dest = tmp_path / "m.gguf"
    with pytest.raises(ChecksumMismatch):
        installer.download(
            f"{base}/m.gguf", dest, sha(b"model-bytes"), 5, allow_http_localhost=True
        )
    assert not dest.exists()


def test_existing_file_is_not_overwritten_by_bad_download(file_server, tmp_path):
    root, base = file_server
    (root / "m.gguf").write_bytes(b"evil")
    dest = tmp_path / "m.gguf"
    dest.write_bytes(b"good")
    with pytest.raises(ChecksumMismatch):
        installer.download(f"{base}/m.gguf", dest, sha(b"good"), None, allow_http_localhost=True)
    assert dest.read_bytes() == b"good"


def test_plain_http_refused_except_local_tests():
    with pytest.raises(InstallError):
        installer.download("http://example.com/x", installer.Path("/tmp/never"), "0" * 64)


def test_import_file_checks_hash(tmp_path):
    src = tmp_path / "src.gguf"
    src.write_bytes(b"abc")
    with pytest.raises(ChecksumMismatch):
        installer.import_file(src, tmp_path / "dst.gguf", sha(b"xyz"))
    assert not (tmp_path / "dst.gguf").exists()
    installer.import_file(src, tmp_path / "dst.gguf", sha(b"abc"))
    assert (tmp_path / "dst.gguf").read_bytes() == b"abc"


def test_zip_slip_refused(tmp_path):
    archive = tmp_path / "evil.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("../escape.txt", "x")
    with pytest.raises(InstallError):
        installer.extract(archive, tmp_path / "out")
    assert not (tmp_path / "escape.txt").exists()


def test_tar_escapes_refused(tmp_path):
    archive = tmp_path / "evil.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        info = tarfile.TarInfo("../escape.txt")
        info.size = 1
        tf.addfile(info, io.BytesIO(b"x"))
    with pytest.raises(InstallError):
        installer.extract(archive, tmp_path / "out")
    link_archive = tmp_path / "link.tar.gz"
    with tarfile.open(link_archive, "w:gz") as tf:
        link = tarfile.TarInfo("bin/llama-server")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        tf.addfile(link)
    with pytest.raises((InstallError, tarfile.TarError)):
        installer.extract(link_archive, tmp_path / "out2")


def make_llama_archive(path):
    with tarfile.open(path, "w:gz") as tf:
        data = b"#!/bin/sh\necho fake\n"
        info = tarfile.TarInfo(f"llama-b1/{SERVER}")
        info.size = len(data)
        info.mode = 0o644
        tf.addfile(info, io.BytesIO(data))
    return path.read_bytes()


def test_install_llama_and_model_end_to_end(file_server):
    root, base = file_server
    data = make_llama_archive(root / "llama.tar.gz")
    paths = get_paths()
    asset = Asset("test-asset", f"{base}/llama.tar.gz", len(data), sha(data))
    server = installer.install_llama(paths, asset, "b1", allow_http_localhost=True)
    assert server.name == SERVER and server.stat().st_mode & 0o100
    (root / "m.gguf").write_bytes(b"weights")
    model = Model(
        "m", "M", "qwen35", 1.0, "Q4_K_M", "o/r", "0" * 40, "m.gguf", f"{base}/m.gguf", 7,
        sha(b"weights"), "Apache-2.0", False, "official", "o", "o/r", 100, False, 4096, False,
    )  # fmt: skip
    installer.install_model(paths, model, allow_http_localhost=True)
    assert installer.verify_installed(paths) == [("m", True)]
    manifest = installer.read_manifest(paths)
    assert manifest["llama"]["server"] == str(server)
    (paths.models_dir / "m.gguf").write_bytes(b"corrupted")
    assert installer.verify_installed(paths) == [("m", False)]
