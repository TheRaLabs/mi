"""Download, verify, extract. Nothing reaches its final path before its sha256 matches.

Downloads stream into `<name>.part` while hashing; a size or hash mismatch deletes the
partial file and raises. Only then is the file renamed into place, so an interrupted
or tampered download can never be mistaken for an installed one.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import tarfile
import time
import urllib.request
import zipfile
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

from mi_bot.paths import Paths
from mi_bot.registry import Asset, Model

CHUNK = 1024 * 1024
Progress = Callable[[int, int], None]


class InstallError(Exception):
    pass


class ChecksumMismatch(InstallError):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def download(
    url: str,
    dest: Path,
    sha256: str,
    size: int | None = None,
    *,
    progress: Progress | None = None,
    allow_http_localhost: bool = False,
) -> Path:
    parts = urlsplit(url)
    local = parts.hostname in ("127.0.0.1", "localhost")
    if parts.scheme != "https" and not (allow_http_localhost and local):
        raise InstallError("downloads must use https")
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_name(dest.name + f".{os.getpid()}.part")
    digest, done = hashlib.sha256(), 0
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "mi-installer/0.1"})
        with urllib.request.urlopen(request, timeout=60) as resp, part.open("wb") as out:
            while chunk := resp.read(CHUNK):
                out.write(chunk)
                digest.update(chunk)
                done += len(chunk)
                if size is not None and done > size:
                    raise ChecksumMismatch(f"{dest.name}: more bytes than the registry says")
                if progress:
                    progress(done, size or 0)
        if size is not None and done != size:
            raise ChecksumMismatch(f"{dest.name}: expected {size} bytes, got {done}")
        actual = digest.hexdigest()
        if actual != sha256.lower():
            raise ChecksumMismatch(
                f"{dest.name}: sha256 mismatch (expected {sha256}, got {actual})"
            )
        os.replace(part, dest)
        return dest
    finally:
        part.unlink(missing_ok=True)


def import_file(src: Path, dest: Path, sha256: str) -> Path:
    """Install a file that is already on disk (air-gapped installs, re-use of a download)."""
    actual = sha256_file(src)
    if actual != sha256.lower():
        raise ChecksumMismatch(f"{src.name}: sha256 mismatch (expected {sha256}, got {actual})")
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_name(dest.name + f".{os.getpid()}.part")
    try:
        shutil.copyfile(src, part)
        if sha256_file(part) != sha256.lower():
            raise ChecksumMismatch(f"{src.name}: changed while copying")
        os.replace(part, dest)
    finally:
        part.unlink(missing_ok=True)
    return dest


def _safe_member(name: str) -> bool:
    path = PurePosixPath(name.replace("\\", "/"))
    return not path.is_absolute() and ".." not in path.parts and ":" not in name


def extract(archive: Path, dest_dir: Path) -> None:
    dest_dir.mkdir(parents=True, exist_ok=True)
    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive) as zf:
            for info in zf.infolist():
                if not _safe_member(info.filename):
                    raise InstallError(f"refusing unsafe archive member {info.filename!r}")
            zf.extractall(dest_dir)  # noqa: S202 - every member validated above
        return
    with tarfile.open(archive, "r:gz") as tf:
        for member in tf.getmembers():
            if not _safe_member(member.name):
                raise InstallError(f"refusing unsafe archive member {member.name!r}")
        tf.extractall(dest_dir, filter="data")  # also blocks links escaping dest_dir


def find_server(root: Path) -> Path | None:
    for name in ("llama-server", "llama-server.exe"):
        for path in sorted(root.rglob(name)):
            if path.is_file():
                return path
    return None


# --------------------------------------------------------------------------- manifest


def read_manifest(paths: Paths) -> dict:
    try:
        return json.loads(paths.installed_manifest.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"llama": None, "models": {}}


def write_manifest(paths: Paths, manifest: dict) -> None:
    paths.data_dir.mkdir(parents=True, exist_ok=True)
    tmp = paths.installed_manifest.with_suffix(".tmp")
    tmp.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    os.replace(tmp, paths.installed_manifest)


def install_llama(
    paths: Paths, asset: Asset, build: str, *, progress: Progress | None = None, **kw
) -> Path:
    target = paths.bin_dir / f"llama-{build}-{asset.key}"
    server = find_server(target) if target.exists() else None
    manifest = read_manifest(paths)
    if server is None or (manifest.get("llama") or {}).get("sha256") != asset.sha256:
        filename = PurePosixPath(urlsplit(asset.url).path).name
        archive = download(
            asset.url, paths.bin_dir / filename, asset.sha256, asset.size, progress=progress, **kw
        )
        staging = target.with_name(target.name + ".staging")
        shutil.rmtree(staging, ignore_errors=True)
        extract(archive, staging)
        archive.unlink()
        shutil.rmtree(target, ignore_errors=True)
        os.replace(staging, target)
        server = find_server(target)
        if server is None:
            raise InstallError("the llama.cpp archive does not contain llama-server")
        if os.name == "posix":
            server.chmod(server.stat().st_mode | stat.S_IXUSR)
    manifest["llama"] = {
        "build": build,
        "asset": asset.key,
        "sha256": asset.sha256,
        "server": str(server),
        "installed_at": int(time.time()),
    }
    write_manifest(paths, manifest)
    return server


def install_model(
    paths: Paths,
    model: Model,
    *,
    source: Path | None = None,
    progress: Progress | None = None,
    **kw,
) -> Path:
    dest = paths.models_dir / model.file
    if dest.exists() and sha256_file(dest) == model.sha256:
        pass
    elif source is not None:
        import_file(source, dest, model.sha256)
    else:
        download(model.url, dest, model.sha256, model.size, progress=progress, **kw)
    manifest = read_manifest(paths)
    manifest.setdefault("models", {})[model.id] = {"path": str(dest), "sha256": model.sha256}
    write_manifest(paths, manifest)
    return dest


def verify_installed(paths: Paths) -> list[tuple[str, bool]]:
    results = []
    manifest = read_manifest(paths)
    for model_id, info in manifest.get("models", {}).items():
        path = Path(info["path"])
        results.append((model_id, path.exists() and sha256_file(path) == info["sha256"]))
    return results
