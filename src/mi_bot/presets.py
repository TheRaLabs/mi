"""`mi commands add SERVICE KEY`: the [commands] block that puts one key on one hosted
service, for someone who won't write TOML (docs/sdlc/ask-for-a-key/spec.md K4).

A preset fixes everything the program is told in `args_prefix`: the key, the project, the
environment, the flags. With one target nothing is left to the model; with several it picks
one of them. The value never passes through the block: it is typed each run, or taken from
a secret the config names.

Railway's and GitHub's arguments were checked against the CLIs themselves, Vercel's and
Cloudflare's against their published source.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
from collections.abc import Callable
from dataclasses import dataclass

from mi_bot.config import ENV_NAME_RE
from mi_bot.keyring import toml

TIMEOUT = 120  # a deploy may follow the write (Cloudflare's always does)
# Where a CLI may keep its login instead of a folder under HOME: passed on when set here.
LOGIN_DIRS = ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "GH_CONFIG_DIR", "USERPROFILE", "APPDATA",
              "LOCALAPPDATA")  # fmt: skip


class PresetError(Exception):
    """The block can't be made. The message says what to give."""


@dataclass(frozen=True)
class Preset:
    label: str
    program: str
    target: str  # the CLI option that names the target, and what it is called
    argv: Callable[[str, dict], list[str]]  # (key, options) -> args, up to the target
    note: str = ""
    cli: str = ""  # whose CLI it is, where that isn't the label


def _railway(key: str, o: dict) -> list[str]:
    project = o["project"] or _ask_cli(
        "railway", ["status", "--json"], lambda out: json.loads(out)["id"],
        "give --project ID, or run this in a folder where `railway status` shows the project",
    )  # fmt: skip
    return ["variable", "set", key, "--stdin", *([] if o["deploy"] else ["--skip-deploys"]),
            "--project", project, "--environment", o["environment"] or "production",
            "--service"]  # fmt: skip


def _github(key: str, o: dict) -> list[str]:
    where = ["--env", o["environment"]] if o["environment"] else []
    return ["secret", "set", key, *where, "--repo"]


def _vercel(key: str, o: dict) -> list[str]:
    if not o["project"]:
        raise PresetError("give --project NAME, the Vercel project")
    team = ["--scope", o["scope"]] if o["scope"] else []
    return ["env", "add", key, "--force", "--yes", "--project", o["project"], *team]


def _cloudflare(key: str, o: dict) -> list[str]:
    where = ["--env", o["environment"]] if o["environment"] else []
    return ["secret", "put", key, *where, "--name"]


PRESETS = {
    "railway": Preset(
        "Railway", "railway", "service", _railway,
        "the service picks it up at its next deploy (--deploy makes each run deploy)",
    ),
    "github": Preset("GitHub Actions", "gh", "repo", _github, cli="GitHub"),
    "vercel": Preset(
        "Vercel", "vercel", "target", _vercel,
        "deployments made after it have the new value",
    ),
    "cloudflare": Preset(
        "Cloudflare", "wrangler", "worker", _cloudflare,
        "it is live at once. wrangler creates a Worker whose name it doesn't know, so check "
        "the name",
    ),
}  # fmt: skip


def block(service: str, key: str, targets: list[str], options: dict, *, source: str = "",
          name: str = "") -> tuple[str, str]:  # fmt: skip
    """(command name, its [commands] block)."""
    preset = PRESETS[service]
    if not ENV_NAME_RE.match(key):
        raise PresetError(f"{key!r} isn't a variable name, such as OPENAI_API_KEY")
    path = shutil.which(preset.program)
    if path is None:
        raise PresetError(f"{preset.program} isn't installed (or not on PATH): install "
                          f"the {preset.cli or preset.label} CLI and log in to it first")  # fmt: skip
    if needs_node(path):
        raise PresetError(f"{path} needs node, which isn't beside it: mi runs a command with "
                          "only its own folder and the system's on PATH")  # fmt: skip
    if not targets and service == "github":
        targets = [_ask_cli("gh", ["repo", "view", "--json", "url"],
                            lambda out: json.loads(out)["url"].removeprefix("https://"),
                            "give --repo OWNER/REPO, or run this in the repository")]  # fmt: skip
    if service == "github":  # mi runs gh without this shell's variables, so the host is said
        host = os.environ.get("GH_HOST") or "github.com"
        targets = [t if t.count("/") != 1 else f"{host}/{t}" for t in targets]
    if not targets and service == "vercel":
        targets = ["production"]
    if not targets:
        raise PresetError(f"give --{preset.target} NAME")
    for value in [*targets, *(v for v in options.values() if isinstance(v, str) and v)]:
        if not value.isprintable() or value != value.strip() or value.startswith("-"):
            raise PresetError(f"{value!r} isn't a name {preset.program} would take")
    prefix = preset.argv(key, options)
    targets = list(dict.fromkeys(targets))
    if len(targets) == 1:
        prefix, limit = [*prefix, targets[0]], {"arg_count": 0}
        told = f"on {targets[0]}. It takes no arguments"
    else:
        limit = {"allow_args": [f"^({'|'.join(map(re.escape, targets))})$"], "arg_count": 1}
        told = f"on one {preset.target}. Its one argument is the {preset.target}: " + (
            " or ".join(targets)
        )
    where = next((v for o, v in zip(prefix, prefix[1:], strict=False)
                  if o in ("--environment", "--env")), "")  # fmt: skip
    on = f"{preset.label} {where}".strip()  # a dialog's short view shows this
    name = name or re.sub(r"[^a-z0-9_]", "_", f"{service}_{key}".lower())[:32]
    raw = {
        "path": path, "description": f"sets {key} on {on}, {told}", "args_prefix": prefix,
        **limit, "real_home": True, "timeout_seconds": TIMEOUT,
    }  # fmt: skip
    if elsewhere := [name for name in LOGIN_DIRS if os.environ.get(name)]:
        raw["pass_env"] = elsewhere
    value = toml(source) if source else f"{{ prompt = {toml(key)} }}"
    lines = [f"\n[commands.{name}]", *(f"{k} = {toml(v)}" for k, v in raw.items())]
    return name, "\n".join([*lines, f"stdin = {value}"]) + "\n"


SUDO = "/usr/bin:/bin:/usr/local/bin:/run/wrappers/bin"  # not PATH: it gets the user's password


def sudo_block(program: str, allow: list[str], name: str = "") -> tuple[str, str]:
    """A command that runs one program as root (docs/sdlc/ssh/spec.md), and its name. The password is
    typed into mi's dialog on each run and kept nowhere. -k: one that was typed in a terminal lately
    doesn't count, and this one won't later."""
    sudo = shutil.which("sudo", path=SUDO)
    if sudo is None:
        raise PresetError("sudo isn't installed here")
    if not os.path.isabs(program) or not os.path.isfile(program):
        raise PresetError(
            f"{program!r} isn't the absolute path of a program, such as /usr/bin/apt-get"
        )
    if not allow:
        raise PresetError("give --allow PATTERN: what root may run it with, as a pattern for all the "
                          "arguments together, such as 'install (nginx|curl)'")  # fmt: skip
    if os.geteuid() != 0 and (place := yours(program)):
        raise PresetError(f"you can change {place} without a password, and so can an agent that runs as you: "
                          f"root would then run whatever it put in place of {program}. Use a program that "
                          "belongs to root, and so does every folder on the way to it")  # fmt: skip
    base = os.path.basename(program)
    name = name or re.sub(r"[^a-z0-9_]", "_", f"sudo_{base}".lower())[:32]
    raw = {
        "path": sudo, "description": f"runs {base} as root here. It asks the user for their password each time",
        "args_prefix": ["-k", "-S", "-p", "", "--", program], "allow_lines": allow, "timeout_seconds": 300,
    }  # fmt: skip
    lines = [f"\n[commands.{name}]", *(f"{k} = {toml(v)}" for k, v in raw.items())]
    return name, "\n".join([*lines, f"stdin = {{ prompt = {toml('SUDO_PASSWORD')} }}"]) + "\n"


def yours(program: str) -> str:
    """The first place on the way to a program that this user could change, so that it leads to another
    program; "" if there is none. Every folder counts, and every link with the folder it is in: who may write
    a folder can rename what is in it, whoever that belongs to."""
    me, here, links = os.geteuid(), "/", 0
    todo = program.split("/")
    while todo:
        name = todo.pop(0)
        if name in ("", "."):
            continue
        if name == "..":  # `here` has no link in it, so this is its folder
            here = os.path.dirname(here)
            continue
        folder, path = os.stat(here), os.path.join(here, name)
        entry = os.lstat(path)
        # with the sticky bit, as /tmp has, only the owner of a thing or of the folder may rename it
        renames = os.access(here, os.W_OK) and (
            not folder.st_mode & stat.S_ISVTX or entry.st_uid == me
        )
        if folder.st_uid == me or renames:  # an owner can always give themselves the right
            return path
        if stat.S_ISLNK(entry.st_mode):
            links += 1
            target = os.readlink(path)
            if links > 40:
                return path
            here = "/" if target.startswith("/") else here
            todo = [*target.split("/"), *todo]
            continue
        here = path
    return here if os.stat(here).st_uid == me or os.access(here, os.W_OK) else ""


def needs_node(path: str) -> bool:
    """A CLI from npm is a script that node runs, and wouldn't start without it."""
    try:
        with open(path, "rb") as f:
            script = f.read(512)
    except OSError:
        return False
    found = shutil.which("node", path=os.pathsep.join([os.path.dirname(path), os.defpath]))
    return script.startswith(b"#!") and b"node" in script and found is None


def _ask_cli(program: str, args: list[str], read: Callable[[str], str], otherwise: str) -> str:
    """One read-only question to the service's own CLI, such as which project this folder is
    linked to."""
    try:
        out = subprocess.run(  # noqa: S603
            [shutil.which(program) or program, *args], capture_output=True, text=True, timeout=30,
            stdin=subprocess.DEVNULL, check=True,
        ).stdout  # fmt: skip
        found = read(out)
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        raise PresetError(otherwise) from None
    if not isinstance(found, str) or not found:
        raise PresetError(otherwise)
    return found
