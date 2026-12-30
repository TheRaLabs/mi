"""`mi stores add TOOL`: the [stores.command] block that lets mi read secrets with a tool's own
command (docs/sdlc/next-asks/spec.md S5), for someone who won't write TOML.

What decides where the tool looks (its server, project or account) is written into the block
from this shell, since mi runs the tool without this shell's variables. Only the variables a
tool finds its login with are handed on, by name.

`proven` says how each was checked: a real fetch, through the block this writes, from the
real service. For the others `mi stores add` says that nobody has seen that yet.
"""

from __future__ import annotations

import os
import shutil
from collections.abc import Callable
from dataclasses import dataclass

from mi_bot.keyring import toml
from mi_bot.presets import PresetError, needs_node

# Where a tool may keep its login instead of a folder under HOME, or find the keyring it is in.
LOGIN_VARS = ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS",
              "USERPROFILE", "APPDATA", "LOCALAPPDATA")  # fmt: skip


@dataclass(frozen=True)
class StorePreset:
    label: str
    argv: Callable[[dict], list[str]]
    example: str  # a reference, after NAME://
    env: tuple[str, ...]  # its own login variables
    json_field: bool = False
    proven: bool = False


def _flag(name: str, value: str | None) -> list[str]:
    return [f"{name}={value}"] if value else []


def _vault(o: dict) -> list[str]:
    address = o["address"] or os.environ.get("VAULT_ADDR")
    if not address:  # vault would ask 127.0.0.1
        raise PresetError("give --address URL, the Vault server (or set VAULT_ADDR)")
    namespace = _flag("-namespace", o["namespace"] or os.environ.get("VAULT_NAMESPACE"))
    return ["kv", "get", f"-address={address}", *namespace, "-field={field}", "{path}"]


def _doppler(o: dict) -> list[str]:
    # a service token (DOPPLER_TOKEN) belongs to one config, so it needs neither
    if not (o["project"] and o["config"]) and not os.environ.get("DOPPLER_TOKEN"):
        raise PresetError("give --project and --config, as `doppler secrets` takes them")
    return ["secrets", "get", "--plain", "--silent", "--no-check-version",
            *_flag("--project", o["project"]), *_flag("--config", o["config"]), "{path}"]  # fmt: skip


def _infisical(o: dict) -> list[str]:
    if not (o["project_id"] and o["env"]):  # its own default for --env is dev
        raise PresetError("give --project-id and --env, such as --env prod")
    domain = _flag("--domain", o["domain"] or os.environ.get("INFISICAL_DOMAIN"))
    return ["secrets", "get", "--plain", "--silent", *domain, f"--projectId={o['project_id']}",
            f"--env={o['env']}", "--path={path}", "{field}"]  # fmt: skip


def _aws(o: dict) -> list[str]:
    region = o["region"] or os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION")
    profile = o["profile"] or os.environ.get("AWS_PROFILE")
    # join() fails for a secret stored as bytes. SecretString alone would print "None", exit 0,
    # and mi would send that as the key
    return ["secretsmanager", "get-secret-value", *_flag("--region", region),
            *_flag("--profile", profile), "--query", "join('', [SecretString])", "--output", "text",
            "--secret-id", "{path}"]  # fmt: skip


def _gcloud(o: dict) -> list[str]:
    return ["secrets", "versions", "access", "latest", "--quiet", *_flag("--project", o["project"]),
            "--secret={path}"]  # fmt: skip


STORES = {
    "vault": StorePreset(
        "HashiCorp Vault", _vault, "secret/myapp#api_key",
        ("VAULT_TOKEN", "VAULT_CACERT", "VAULT_CAPATH", "VAULT_CLIENT_CERT", "VAULT_CLIENT_KEY",
         "VAULT_TLS_SERVER_NAME"),
        proven=True,
    ),
    "doppler": StorePreset(
        "Doppler", _doppler, "API_KEY", ("DOPPLER_TOKEN", "DOPPLER_CONFIG_DIR"),
    ),
    "infisical": StorePreset(
        "Infisical", _infisical, "/#API_KEY",
        ("INFISICAL_TOKEN", "INFISICAL_UNIVERSAL_AUTH_ACCESS_TOKEN"),
    ),
    "aws": StorePreset(
        "AWS Secrets Manager", _aws, "prod/myapp#api_key",
        ("AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_ACCESS_KEY_ID",
         "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_CA_BUNDLE"),
        json_field=True,
    ),
    "gcloud": StorePreset(
        "Google Secret Manager", _gcloud, "myapp-api-key",
        ("CLOUDSDK_CONFIG", "CLOUDSDK_ACTIVE_CONFIG_NAME", "CLOUDSDK_PYTHON"),
        json_field=True,
    ),
    "gopass": StorePreset(
        "gopass", lambda o: ["show", "--password", "--nosync", "{path}"], "web/github",
        ("GNUPGHOME", "PASSWORD_STORE_DIR", "GOPASS_HOMEDIR"),
        proven=True,
    ),
}  # fmt: skip


def block(tool: str, name: str, options: dict[str, str | None]) -> str:
    """The [stores.command.NAME] block."""
    preset = STORES[tool]
    path = shutil.which(tool)
    if path is None:
        raise PresetError(f"{tool} isn't installed (or not on PATH): install {preset.label}'s "
                          "command-line tool and sign in to it first")  # fmt: skip
    if needs_node(path):
        raise PresetError(f"{path} needs node, which isn't beside it: mi runs a store's program "
                          "with only its own folder and the system's on PATH")  # fmt: skip
    for value in filter(None, options.values()):
        if not value.isprintable() or value != value.strip():
            raise PresetError(f"{value!r} isn't a value {tool} would take")
    raw = {"argv": [path, *preset.argv(options)], "real_home": True}
    if preset.json_field:
        raw["json_field"] = True
    if here := [var for var in (*preset.env, *LOGIN_VARS) if os.environ.get(var)]:
        raw["pass_env"] = here
    lines = [f"\n[stores.command.{name}]", *(f"{k} = {toml(v)}" for k, v in raw.items())]
    return "\n".join(lines) + "\n"
