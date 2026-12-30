"""`mi secrets add NAME --api API`: how each of these APIs takes its key (docs/sdlc/next-asks/spec.md
A5), for someone who won't look it up. A table of facts and no code for any one API.

Each line is from the API's own docs, at `docs`, read on 2026-12-30. An API whose docs nobody
read isn't here: a wrong line would send a key in a place its owner doesn't expect.
"""

from __future__ import annotations

from dataclasses import dataclass

from mi_bot.presets import PresetError


@dataclass(frozen=True)
class ApiPreset:
    what: str  # what the key is, for its description
    docs: str
    url: str = ""  # its address. "" where each user has their own, and then `example`
    auth: str = "bearer"
    prefix: str = ""
    example: str = ""
    # a prefix that has something of the user's in it: what theirs looks like
    prefix_example: str = ""
    # what each request needs besides the key. Agents and the local model see it too
    needs: str = ""
    also: str = ""  # and what only the user has to know: whole sentences


APIS = {
    "anthropic": ApiPreset(
        "Anthropic API key", "https://platform.claude.com/docs/en/api/overview", "https://api.anthropic.com/",
        needs="an anthropic-version header",
    ),
    "autotask": ApiPreset(
        "Autotask API user's secret",
        "https://autotask.net/help/developerhelp/Content/APIs/REST/General_Topics/REST_Security_Auth.htm",
        auth="header:Secret", example="https://webservices3.autotask.net/atservicesrest/",
        needs="a UserName header and the integration code",
        also="Add the integration code as a second key, with --api "
        "autotask-code, and give call_api both names.",
    ),
    "autotask-code": ApiPreset(
        "Autotask integration code",
        "https://autotask.net/help/developerhelp/Content/APIs/REST/General_Topics/REST_Security_Auth.htm",
        auth="header:ApiIntegrationCode", example="https://webservices3.autotask.net/atservicesrest/",
        needs="a UserName header and the API user's secret",
    ),
    "brave": ApiPreset(
        "Brave Search API key", "https://api-dashboard.search.brave.com/documentation/guides/authentication",
        "https://api.search.brave.com/", auth="header:X-Subscription-Token",
    ),
    "cloudflare": ApiPreset(
        "Cloudflare API token", "https://developers.cloudflare.com/fundamentals/api/how-to/make-api-calls/",
        "https://api.cloudflare.com/client/v4/",
    ),
    "datadog": ApiPreset(
        "Datadog API key", "https://docs.datadoghq.com/api/latest/", auth="header:DD-API-KEY",
        example="https://api.datadoghq.com/", needs="an application key too, to read data",
        also="Add the application key as a second key, with --api datadog-app, and give call_api both "
        "names.",
    ),
    "datadog-app": ApiPreset(
        "Datadog application key", "https://docs.datadoghq.com/api/latest/",
        auth="header:DD-APPLICATION-KEY", example="https://api.datadoghq.com/",
        needs="the API key too",
    ),
    "discord": ApiPreset(
        "Discord bot token", "https://docs.discord.com/developers/reference", "https://discord.com/api/",
        auth="header:Authorization", prefix="Bot ",
        needs="a User-Agent header such as DiscordBot (https://example.com, 1.0)",
    ),
    "github": ApiPreset(
        "GitHub token", "https://docs.github.com/en/rest/authentication/authenticating-to-the-rest-api",
        "https://api.github.com/",
    ),
    "grafana": ApiPreset(
        "Grafana service account token", "https://grafana.com/docs/grafana/latest/developer-resources/api-reference/http-api/"
        "authentication/", example="https://grafana.example.com/api/",
    ),
    "home-assistant": ApiPreset(
        "Home Assistant access token", "https://contributors.home-assistant.io/core/internals/rest-api/",
        example="https://homeassistant.lan:8123/api/",
    ),
    "linear": ApiPreset(
        "Linear personal API key", "https://linear.app/developers/graphql", "https://api.linear.app/graphql",
        auth="header:Authorization",
        also="An OAuth token goes another way: --auth bearer. For a key that only reads, use "
        "--url 'GRAPHQL-READ https://api.linear.app/graphql'.",
    ),
    "notion": ApiPreset(
        "Notion token", "https://developers.notion.com/reference/authentication", "https://api.notion.com/",
        needs="a Notion-Version header",
    ),
    "okta": ApiPreset(
        "Okta API token", "https://developer.okta.com/docs/reference/core-okta-api/", auth="header:Authorization",
        prefix="SSWS ", example="https://acme.okta.com/api/v1/",
    ),
    "openai": ApiPreset(
        "OpenAI API key", "https://developers.openai.com/api/reference/overview", "https://api.openai.com/",
    ),
    "openweather": ApiPreset(
        "OpenWeather API key", "https://openweathermap.org/current", "https://api.openweathermap.org/",
        auth="query:appid",
    ),
    "proxmox": ApiPreset(
        "Secret of a Proxmox VE API token", "https://pve.proxmox.com/wiki/Proxmox_VE_API", auth="header:Authorization",
        example="https://pve.lan:8006/api2/json/", prefix_example="PVEAPIToken=agent@pve!mi=",
        also="The key is only the part after the last =: the token's secret.",
    ),
    "resend": ApiPreset(
        "Resend API key", "https://resend.com/docs/api-reference/introduction", "https://api.resend.com/",
    ),
    "stripe": ApiPreset(
        "Stripe API key", "https://docs.stripe.com/api/authentication", "https://api.stripe.com/",
    ),
}  # fmt: skip


def fill(args) -> ApiPreset:
    """Put what the table says into the arguments of `mi secrets add`. What the user wrote stays,
    but for how the key is sent, which is the one thing the table is for."""
    preset = APIS[args.api]
    if args.auth or (args.auth_prefix and not preset.prefix_example):
        raise PresetError(f"--api {args.api} says how the key is sent: leave out --auth and "
                          "--auth-prefix, or leave out --api")  # fmt: skip
    if preset.prefix_example and not args.auth_prefix:
        raise PresetError(f"--api {args.api} needs the token's own name, which goes before the key: "
                          f"give it with --auth-prefix, such as '{preset.prefix_example}'")  # fmt: skip
    if not (args.url or preset.url):
        raise PresetError(f"--api {args.api} needs your own address: give it with --url, such as "
                          f"{preset.example}, or 'GET {preset.example}' for a key that only reads")  # fmt: skip
    args.url = args.url or [preset.url]
    args.auth, args.auth_prefix = preset.auth, args.auth_prefix or preset.prefix
    needs = f"; each request needs {preset.needs}" if preset.needs else ""
    args.description = args.description or preset.what + needs
    return preset
