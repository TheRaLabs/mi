"""`mi commands add kubectl` (docs/kubernetes.md): a command that reads a Kubernetes cluster and can't
change it. kubectl gets its kubeconfig on stdin, so an agent never has the file.

What the cluster lets the account do is the real limit. The lines here are the second one, and leave out
what an account that only reads could still give away: `-o yaml`, `describe` of a pod and an old
revision of a deployment all print the values of environment variables. `rollout history` prints command
lines that somebody recorded (`--record`), which can have one in them."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from typing import Any

from mi_bot import faults
from mi_bot.keyring import toml

TIMEOUT = 30
NAME = "[a-z0-9][a-z0-9.-]*"  # never an option, a path or another server
LABELS = "[A-Za-z0-9][A-Za-z0-9._/=,-]*"
# What has pods in it: `describe` would print their environment
_ROLLED = "deploy(ments?)?|sts|statefulsets?|ds|daemonsets?"
_WORK = f"{_ROLLED}|po|pods?|rs|replicasets?|jobs?|cj|cronjobs?"
_PLAIN = ("svc|services?|ep|endpoints|ing|ingress(es)?|netpol|networkpolic(y|ies)|hpa|"
          "pvc|persistentvolumeclaims?|quota|resourcequotas?|pdb")  # fmt: skip
# Not in any namespace, so not for an agent that is to see only some
_WIDE = "no|nodes?|ns|namespaces?|pv|persistentvolumes?|sc|storageclass(es)?"


def reads(namespaces: list[str]) -> list[str]:
    """The lines an agent may run, as `allow_lines` patterns: what to read, and then options in any order.
    With `namespaces`, a line has to name one, and can name no other."""
    plain, wide = (_PLAIN, "") if namespaces else (f"{_PLAIN}|{_WIDE}", f"|{_WIDE}")
    one = f"-n ({'|'.join(map(re.escape, namespaces)) or NAME})"
    every = [] if namespaces else ["-A"]
    named = f"(?=.* {one}( |$))" if namespaces else ""
    kinds = f"({_WORK}|{_PLAIN}|ev|events?{wide})"

    def line(start: str, *options: str) -> str:
        return f"{named}{start}( {one}{''.join(f'| {option}' for option in options)})*"

    lines = [
        # sorted by these two only: sorted by a value, the order would tell something of it
        line(f"get {kinds}(,{kinds})*([ /]{NAME})?", *every, "-o (wide|name)", "--show-labels", f"-l {LABELS}",
             r"--sort-by=(\.metadata\.creationTimestamp|\.lastTimestamp)"),
        line(f"describe ({plain})([ /]{NAME})?"),
        line(f"logs (({_WORK})/)?{NAME}", f"-c {NAME}", "--tail=[0-9]{1,5}", "--since=[0-9]{1,4}[smh]",
             "--previous", "--timestamps", "--all-containers"),
        line("events", *every, f"--for=({_WORK}|{_PLAIN})/{NAME}", "--types=(Normal|Warning)"),
        line(f"top (po|pods?)( {NAME})?", *every, "--containers", "--sort-by=(cpu|memory)"),
        # it waits for the end of a rollout, unless it is told not to
        "(?=.* --watch=false( |$))" + line(f"rollout status ({_ROLLED})[ /]{NAME}", "--watch=false"),
        line("auth can-i --list"),
        "api-resources( --namespaced=(true|false))?",
        "version",
    ]  # fmt: skip
    return lines if namespaces else [*lines, f"top (no|nodes?)( {NAME})?( --sort-by=(cpu|memory))?"]


class KubeError(ValueError):
    """What is wrong with what the user gave, in words for them."""


class NoKubectl(KubeError):
    """kubectl itself is what is wrong."""


def _ran(path: str, *args: str, text: str = "") -> subprocess.CompletedProcess:
    """kubectl as mi runs it for an agent: an empty home, and nothing of the user's environment."""
    try:
        return subprocess.run(
            [path, *args], input=text.encode(), capture_output=True, timeout=TIMEOUT, check=False,
            env={"PATH": os.pathsep.join([os.path.dirname(path), os.defpath]), "HOME": "/nonexistent"},
        )  # fmt: skip
    except subprocess.TimeoutExpired:
        raise NoKubectl(f"{path} didn't answer") from None
    except OSError as exc:
        raise NoKubectl(f"{path} can't be run ({faults.why(exc)})") from None


def kubectl() -> str:
    path = shutil.which("kubectl")
    if path is None:
        raise NoKubectl("kubectl isn't installed (or not on PATH)")
    if _ran(path, "version", "--client").returncode:
        raise NoKubectl(f"{path} doesn't work with an empty home and without your environment, which is how mi runs it. "
                        "If it is a shim, as those of asdf and mise are, put the folder of the real kubectl first on "
                        "PATH and run this again")  # fmt: skip
    return path


def _on_unix() -> None:
    if sys.platform == "win32":
        raise NoKubectl("kubectl gets its kubeconfig from /dev/stdin here, and Windows has none")


def block(secret: str, namespaces: list[str], more: list[str], name: str = "") -> tuple[str, str]:
    """(command name, its [commands] block)."""
    _on_unix()
    if odd := [n for n in namespaces if not re.fullmatch("[a-z0-9]([a-z0-9-]*[a-z0-9])?", n)]:
        raise KubeError(f"{odd[0]!r} isn't the name of a namespace")
    where = (
        f"in {', '.join(namespaces)}" if namespaces else "in every namespace its account may see"
    )
    name = name or "kubectl"
    # what the user added may change something, and the agent is told what is so
    does = "It also runs lines the user added" if more else "It changes nothing"
    raw = {
        "path": kubectl(),
        "description": f"reads a Kubernetes cluster, {where}: get, describe, logs, events, top, rollout status. {does}",
        "args_prefix": ["--kubeconfig", "/dev/stdin", "--request-timeout=20s"],
        "stdin": secret, "timeout_seconds": 60,
        "confirm": False,  # allow_lines says what needs no question, and a value on stdin would ask
    }  # fmt: skip
    lines = [f"\n[commands.{name}]", *(f"{k} = {toml(v)}" for k, v in raw.items())]
    lines += ["allow_lines = [", *(f"    {toml(x)}," for x in [*reads(namespaces), *more]), "]"]
    return name, "\n".join(lines) + "\n"


# ------------------------------------------------------------------ a kubeconfig from a file

_ONE_LINE = '{"apiVersion":"v1","kind":"Config",'
_CLUSTER = {
    "server",
    "certificate-authority-data",
    "tls-server-name",
    "proxy-url",
    "disable-compression",
}
_USER = {"token", "client-certificate-data", "client-key-data"}
_FILES = {"certificate-authority", "client-certificate", "client-key", "tokenFile"}


def is_kubeconfig(text: str) -> bool:
    return bool(re.search(r"""^[\s{,]*["']?kind["']?\s*:\s*["']?Config\b|["']kind["']\s*:\s*["']Config["']""", text, re.M))  # fmt: skip


def is_one_line(text: str) -> bool:
    return text.startswith(_ONE_LINE)


def one_line(text: str, file: str) -> str:
    """A kubeconfig's current context only, as one line of JSON, which kubectl reads as well. kubectl
    itself reads the text, since Python has no YAML; it signs in to nothing for that. It gets the text and
    not `file`, which may be a pipe that is read by now."""
    _on_unix()
    done = _ran(kubectl(), "--kubeconfig", "/dev/stdin", "config", "view", "--raw", "--minify", "-o", "json", text=text)  # fmt: skip
    if done.returncode:  # its own words may quote the file
        raise KubeError("kubectl can't read it, or it names no current context. `kubectl --kubeconfig "
                        f"{file} config view --minify` says which")  # fmt: skip
    try:
        data = json.loads(done.stdout)
        (cluster,), (user,) = ([x[kind] for x in data[f"{kind}s"]] for kind in ("cluster", "user"))
        (context,) = (x["context"] for x in data["contexts"])
        server = cluster["server"]
        for part in (cluster, user):
            part.pop("extensions", None)  # a note of the tool that wrote it, such as minikube
    except (ValueError, KeyError, TypeError):
        raise KubeError("its current context has no cluster or no user") from None
    _check(cluster, user, server)
    kept = {k: v for k, v in context.items() if k == "namespace"} | {"cluster": "c", "user": "u"}
    whole = {
        "apiVersion": "v1", "kind": "Config", "current-context": "c",
        "contexts": [{"name": "c", "context": kept}], "clusters": [{"name": "c", "cluster": cluster}],
        "users": [{"name": "u", "user": user}],
    }  # fmt: skip
    return json.dumps(whole, separators=(",", ":"))


def _check(cluster: dict[str, Any], user: dict[str, Any], server: str) -> None:
    given = {k for part in (cluster, user) for k, v in part.items() if v}
    if given & {"exec", "auth-provider"}:
        raise KubeError("it signs in with a program on this computer, as those of EKS, GKE and AKS do, and mi gives kubectl "
                        "nothing to do that with. Make an account in the cluster for the agent: docs/kubernetes.md says how")  # fmt: skip
    if files := sorted(given & _FILES):
        raise KubeError(f"it names a file ({files[0]}), and mi keeps what is in this one only. "
                        "`kubectl config view --raw --minify --flatten` prints it with the files in it")  # fmt: skip
    if "insecure-skip-tls-verify" in given or not server.startswith("https://"):
        raise KubeError(
            "it doesn't have kubectl check whose server it is, so the token could go to another"
        )
    if odd := sorted(given - _CLUSTER - _USER):
        raise KubeError(f"it has a setting that mi doesn't know: {odd[0]}")
    if not given & {"token", "client-key-data"}:
        raise KubeError("it has no token and no client key to sign in with")
