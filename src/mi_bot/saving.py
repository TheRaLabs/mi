"""A whole answer in a file, for `call_api` with `save` (docs/sdlc/agent-answers/spec.md S). mi runs outside the
agent's sandbox, so the agent says only that it wants one: the folder, the name and the ending are mi's, and the file is
new, private and nothing that runs. What is in it has been through the scrubber, or the check of `mi with`."""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import secrets
import stat
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mi_bot import faults
from mi_bot.paths import Paths

MOST = 10 * 1024 * 1024  # bytes of one answer
MOST_IN_ALL = 200 * 1024 * 1024
DAYS = 7
YOUNG = 3600  # seconds. One that an agent was told of just now stays
MOST_START = 1500  # letters of it that the agent is shown
_NAME = re.compile(r"answer-[0-9a-f]{12}\.[a-z0-9]{2,4}")
# By the type a site says. Nothing that a system runs, or that a browser opens as a page with scripts in it
_ENDINGS = {
    "application/pdf": "pdf", "application/zip": "zip", "application/gzip": "gz", "application/json": "json", "text/csv": "csv",
    "text/tab-separated-values": "tsv", "text/markdown": "md", "image/png": "png", "image/jpeg": "jpg", "image/gif": "gif",
    "image/webp": "webp", "audio/mpeg": "mp3", "audio/wav": "wav", "audio/ogg": "ogg", "video/mp4": "mp4",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "xlsx",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "docx",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": "pptx",
}  # fmt: skip


class NotSaved(Exception):
    """Why there is no file, for the agent. Never anything of the answer's."""


@dataclass(frozen=True)
class Saved:
    path: str
    size: int
    lines: int | None = None  # of a text
    starts: str | None = None
    hidden: int = 0  # values that were taken out

    def told(self) -> dict[str, Any]:
        text = {"lines": self.lines, "starts": self.starts} if self.lines is not None else {}
        return {"path": self.path, "bytes": self.size, **text}


def text(paths: Paths, body: Any, kind: str, most_hidden: int) -> Saved:
    """What the agent would have been shown, all of it. `most_hidden`: how many values mi took out of it at most, since a site
    can write [REDACTED] too."""
    # a page, as mi reads one
    if (
        isinstance(body, dict)
        and "html" in kind
        and "json" not in kind
        and body.keys() == {"title", "text"}
    ):
        body = f"{body['title']}\n\n{body['text']}"
    if isinstance(body, str):
        said, ending = body, _ENDINGS.get(kind, "txt")
        ending = ending if ending in ("csv", "tsv", "md") else "txt"
    else:
        said, ending = _with_lines(body), "json"
    # half a letter, which JSON can name, has no bytes
    written = said.encode("utf-8", "replace")
    path = _written(paths, written, ending)
    start = said[:MOST_START]
    if len(said) > MOST_START and "\n" in start:
        start = start[: start.rindex("\n") + 1]
    return Saved(
        path, len(written), lines_of(said), start, min(said.count("[REDACTED"), most_hidden)
    )


def _with_lines(body: Any) -> str:
    """JSON that can be looked at in parts. Without its lines where they would be most of it: each number in 200 lists
    stands behind 200 spaces."""
    try:
        whole, out, size = json.dumps(body, ensure_ascii=False, default=str), io.StringIO(), 0
        for piece in json.JSONEncoder(ensure_ascii=False, indent=1, default=str).iterencode(body):
            size += out.write(piece)
            if size > 2 * len(whole) + 1000:
                return whole
        return out.getvalue()
    except RecursionError:
        raise NotSaved("it is nested too deep") from None


def data(paths: Paths, body: bytes, kind: str) -> Saved:
    """A file that has been looked through for keys (answering.Cleaner)."""
    return Saved(_written(paths, body, _ENDINGS.get(kind, "bin")), len(body))


def lines_of(said: str) -> int:
    return said.count("\n") + (not said.endswith("\n")) if said else 0


def tidy(paths: Paths) -> None:
    """Remove what is too old. An error is no news here: the next save says what is wrong."""
    with contextlib.suppress(OSError, NotSaved):
        if paths.answers_dir.is_dir():
            with _folder(paths.answers_dir) as folder:
                folder.make_room(0)


def _written(paths: Paths, data: bytes, ending: str) -> str:
    where = paths.answers_dir
    try:
        where.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(FileExistsError):
            where.mkdir(mode=0o700)
        with _folder(where) as folder:
            if not folder.make_room(len(data)):
                raise NotSaved(
                    "mi keeps 200 MB of answers, and the folder is full of ones from the last hour"
                )
            name = f"answer-{secrets.token_hex(6)}.{ending}"
            folder.write(name, data)
    except OSError as exc:
        raise NotSaved(
            f"mi can't write in its own folder for answers ({faults.why(exc)})"
        ) from None
    return str(where.absolute() / name)


class _Folder:
    """mi's folder, held open. `at`: its handle, through which each name is looked up, so that the folder can't be another one
    meanwhile. None on Windows, which has no such thing."""

    def __init__(self, where: Path, at: int | None):
        self._where, self._at = where, at

    def _place(self, name: str) -> dict[str, Any]:
        return (
            {"path": name, "dir_fd": self._at}
            if self._at is not None
            else {"path": self._where / name}
        )

    def write(self, name: str, data: bytes) -> None:
        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_BINARY", 0)
        )
        place = self._place(name)
        fd = os.open(place.pop("path"), flags, 0o600, **place)
        try:
            with open(fd, "wb") as file:
                file.write(data)
        except BaseException:  # half of it would look like all of it
            self.remove(name)
            raise

    def remove(self, name: str) -> None:
        with contextlib.suppress(OSError):
            os.unlink(**self._place(name))

    def make_room(self, size: int) -> bool:
        """Remove the old ones, and then as many of the others, oldest first, as `size` bytes more need."""
        now, kept = time.time(), []
        for name in os.listdir(self._at if self._at is not None else self._where):
            if not _NAME.fullmatch(name):
                continue
            with contextlib.suppress(OSError):
                about = os.stat(**self._place(name), follow_symlinks=False)
                if not stat.S_ISREG(about.st_mode):
                    continue
                if now - about.st_mtime > DAYS * 24 * 3600:
                    self.remove(name)
                else:
                    kept.append((about.st_mtime, about.st_size, name))
        total = size + sum(each[1] for each in kept)
        for at, its, name in sorted(kept):
            if total <= MOST_IN_ALL or now - at < YOUNG:
                break
            self.remove(name)
            total -= its
        return total <= MOST_IN_ALL


@contextlib.contextmanager
def _folder(where: Path) -> Iterator[_Folder]:
    """The folder, if it is one of this user's and no link to another."""
    if os.name != "posix":
        if where.is_symlink() or getattr(where, "is_junction", lambda: False)():
            raise NotSaved("mi's folder for answers is a link to another one")
        yield _Folder(where, None)
        return
    try:
        at = os.open(where, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        if where.is_symlink():
            raise NotSaved("mi's folder for answers is a link to another one") from None
        raise exc
    try:
        about = os.fstat(at)
        if about.st_uid != os.getuid():
            raise NotSaved("mi's folder for answers is another user's")
        if stat.S_IMODE(about.st_mode) != 0o700:
            os.fchmod(at, 0o700)
        yield _Folder(where, at)
    finally:
        os.close(at)
