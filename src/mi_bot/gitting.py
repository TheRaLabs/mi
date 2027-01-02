"""`mi with NAME -- git push`: git over HTTPS with a token it never has (docs/git.md).

git needs no change and no credential helper: a few settings in its environment (git 2.31, 2021) have it talk to
mi's address in place of the repository's, with the made-up key. mi puts the real one in and sends that on, as for any
script (standin.py). So a token reaches only the repositories that its entry names, whatever git is told.

Nothing here decides what may be sent."""

from __future__ import annotations

import base64
import re
from collections.abc import Iterable
from urllib.parse import urlsplit

from mi_bot.policy import UrlRule

# The user name that goes with a token, from its makers' docs (read on 2027-01-02). GitHub and GitLab take any
USERS = {"bitbucket.org": "x-token-auth"}
USUAL = "x-access-token"  # GitHub's own, for an app's token
_SSH = re.compile(r"(?:ssh://)?git@([A-Za-z0-9.-]+)[:/](.+)")
_SSH_PORT = re.compile(r"ssh://[^/]*:[0-9]+/.*")


class NotARepository(ValueError):
    """The message says what to give."""


def address(given: str) -> str:
    """The entry of `allow_urls` for one repository, from its address in any way that people copy it."""
    if _SSH_PORT.fullmatch(given.strip()):  # where its https is, nobody can tell from that
        raise NotARepository(
            "mi pushes over https: give --git the repository's https address, and set the remote to that"
        )
    if found := _SSH.fullmatch(given.strip()):
        given = f"https://{found[1]}/{found[2]}"
    try:
        parts = urlsplit(given.strip())
        host, port = parts.hostname, parts.port
    except ValueError:
        host = None
    if (
        not host
        or parts.scheme not in ("https", "http")
        or parts.password is not None  # a name alone is how Bitbucket gives it to copy
        or parts.query
        or parts.fragment
    ):
        raise NotARepository(
            "--git takes a repository's address, such as https://github.com/OWNER/REPO"
        )
    path = parts.path.strip("/").removesuffix(".git")
    # one name is an owner, or on some servers a group: a token for all that is in it is more than a push needs
    if "/" not in path or not re.fullmatch(r"[A-Za-z0-9._~/-]+", path) or ".." in path:
        raise NotARepository(
            "--git takes one repository, such as https://github.com/OWNER/REPO. Give --git again for another"
        )
    host = f"[{host}]" if ":" in host else host
    return f"{parts.scheme}://{host}{f':{port}' if port else ''}/{path}.git/"


def user(entry: str) -> str:
    return USERS.get(urlsplit(entry).hostname or "", USUAL)


def repositories(rules: Iterable[UrlRule]) -> list[UrlRule]:
    """Those of a key's addresses that are one repository each."""
    return [rule for rule in rules if rule.path.rstrip("/").endswith(".git")]


def settings(base: str, place: str, rule: UrlRule, key: str) -> list[tuple[str, str]]:
    """What has git use mi for one repository. `base`: mi's address, `place`: the host as it is written there."""
    path = rule.path.rstrip("/")
    mine, short = f"{base}/{place}{path}", path.removesuffix(".git")
    # however the remote is written: git takes the longest that fits
    host = f"[{rule.host}]" if ":" in rule.host else rule.host
    ways = [
        f"{rule.scheme}://{place}",
        f"{rule.scheme}://{host}:{rule.port}",
        f"git@{host}:",
        f"ssh://git@{host}",
    ]
    written = [
        way + (each[1:] if way.endswith(":") else each)
        for way in dict.fromkeys(ways)
        for each in (path, short)
    ]
    basic = base64.b64encode(f"{USUAL}:{key}".encode()).decode()
    return [
        # the second for a push: a user's own `pushInsteadOf` would win over the first
        *(
            (f"url.{mine}.{how}", each)
            for how in ("insteadOf", "pushInsteadOf")
            for each in written
        ),
        (f"http.{mine}.extraHeader", f"Authorization: Basic {basic}"),
        # if the server says no, no other password is looked for. git goes by the host alone here
        (f"credential.{base}.helper", ""),
    ]


def talks(command: list[str]) -> bool:
    """Whether this is git, doing something that needs the repository's server."""
    if re.split(r"[/\\]", command[0])[-1].lower() not in ("git", "git.exe"):
        return False
    words = iter(command[1:])
    for word in words:
        if word in ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env"):
            next(words, None)  # its value
        elif not word.startswith("-"):
            return word in ("push", "pull", "fetch", "clone", "ls-remote")
    return False


def variables(pairs: list[tuple[str, str]], env: dict[str, str]) -> dict[str, str]:
    """These settings as git reads them from its environment, after those that are there."""
    there = env.get("GIT_CONFIG_COUNT", "")
    first = int(there) if re.fullmatch(r"[0-9]{1,4}", there) else 0
    given = {"GIT_CONFIG_COUNT": str(first + len(pairs)),
             # nor is the user asked for a password, which would go to mi's address
             "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": ""}  # fmt: skip
    for n, (name, value) in enumerate(pairs, first):
        given |= {f"GIT_CONFIG_KEY_{n}": name, f"GIT_CONFIG_VALUE_{n}": value}
    return given
