"""Made-up keys in the formats of real ones, built when a test runs: written out in this repo, a
secret scanner would report each of them."""

import base64
import random
import string
import zlib

LETTERS = string.ascii_letters + string.digits
SMALL = string.ascii_lowercase + string.digits
HEX = "0123456789abcdef"
URL = LETTERS + "-_"
BASE62 = string.digits + string.ascii_uppercase + string.ascii_lowercase


def some(rng: random.Random, n: int, letters: str = LETTERS) -> str:
    return "".join(rng.choice(letters) for _ in range(n))


def checksummed(prefix: str, body: str) -> str:
    """A GitHub or npm token with the right last six letters."""
    number, end = zlib.crc32(body.encode()), ""
    for _ in range(6):
        number, digit = divmod(number, 62)
        end = BASE62[digit] + end
    return prefix + body + end


def github(rng: random.Random, prefix: str = "ghp_") -> str:
    return checksummed(prefix, some(rng, 30))


def pem(rng: random.Random, kind: str = "", size: int = 1200) -> str:
    text = base64.b64encode(rng.randbytes(size)).decode()
    lines = [text[i : i + 64] for i in range(0, len(text), 64)]
    head = f"{kind + ' ' if kind else ''}PRIVATE KEY"
    return "\n".join([f"-----BEGIN {head}-----", *lines, f"-----END {head}-----"]) + "\n"


def aws_secret(rng: random.Random) -> str:
    """40 letters of base64 with a small one, a capital and a digit, as nearly all have."""
    return some(rng, 37, LETTERS + "+/") + "aZ7"


def one_of_each(rng: random.Random) -> dict[str, list[str]]:
    """kind -> made-up keys of it, one for each of its formats."""
    t3 = "T3Blbk" + "FJ"
    return {
        "GitHub token": [
            *(github(rng, f"gh{letter}_") for letter in "pousr"),
            "github" + "_pat_" + some(rng, 22) + "_" + some(rng, 59),
            "ghs_" + ".".join(some(rng, n, URL) + "a" for n in (35, 200, 60)),
        ],
        "GitLab token": [
            *(f"{prefix}-" + some(rng, 20) for prefix in ("glpat", "gldt", "glrt", "glft", "glsoat")),
            "glpat-" + some(rng, 40) + "." + some(rng, 9, SMALL),
            "glrt-t1_" + some(rng, 40) + "." + some(rng, 9, SMALL),
            "glptt-" + some(rng, 40, HEX),
            "gloas-" + some(rng, 64),
            "glagent-" + some(rng, 50),
        ],
        "npm token": [checksummed("npm_", some(rng, 30))],
        "PyPI token": ["pypi-" + "AgEIcHlwaS5vcmc" + some(rng, 150, URL)],
        "Google API key": ["AIza" + some(rng, 35, URL), "AQ." + "Ab8RN6" + some(rng, 44, URL)],
        "OpenAI API key": [
            "sk-" + some(rng, 20) + t3 + some(rng, 20),
            *(f"sk-{what}-" + some(rng, n, URL) + t3 + some(rng, n, URL)
              for what, n in (("proj", 74), ("svcacct", 58), ("admin", 20))),
        ],
        "Anthropic API key": [f"sk-ant-{w}-" + some(rng, 93, URL) + "AA" for w in ("api03", "admin01")],
        "Claude sign-in token": [f"sk-ant-{w}-" + some(rng, 95, URL) for w in ("oat01", "ort01")],
        "OpenRouter API key": ["sk-or-v1-" + some(rng, 64, HEX)],
        "Slack token": [
            "xoxb-" + some(rng, 12, string.digits) + "-" + some(rng, 12, string.digits) + "-" + some(rng, 24),
            "xoxb-" + some(rng, 9, string.digits) + "-" + some(rng, 24),
            "xoxp-" + "-".join(some(rng, 12, string.digits) for _ in range(3)) + "-" + some(rng, 32, HEX),
            "xoxe-1-" + some(rng, 146),
            "xapp-1-A" + some(rng, 10, "0123456789ABCDEF") + "-" + some(rng, 13, string.digits) + "-" + some(rng, 64, HEX),
        ],
        "Slack webhook": ["https://hooks.slack" + ".com/services/T" + some(rng, 10) + "/B" + some(rng, 10) + "/" + some(rng, 24)],
        "Stripe live key": [f"{p}_live_" + some(rng, n) for p, n in (("sk", 24), ("rk", 99))],
        "Stripe test key": [f"{p}_test_" + some(rng, n) for p, n in (("sk", 99), ("rk", 24))],
        "SendGrid API key": ["SG." + some(rng, 22, URL) + "." + some(rng, 43, URL)],
        "DigitalOcean token": [f"do{x}_v1_" + some(rng, 64, HEX) for x in "por"],
        "Hugging Face token": ["hf_" + some(rng, 34), "api_org_" + some(rng, 34)],
        "Shopify token": [f"shp{x}_" + some(rng, 32, HEX) for x in ("at", "ca", "pa", "ss")],
        "1Password service account token": ["ops_" + "eyJ" + some(rng, 600)],
        "Telegram bot token": [some(rng, 10, "123456789") + ":AA" + some(rng, 33, URL)],
        "Cloudflare token": [f"cf{x}t_" + some(rng, 40) + some(rng, 8, HEX) for x in "ua"],
        "Vercel token": [f"vc{x}_" + some(rng, 56) for x in "pkari"],
        "Supabase key": ["sbp_" + some(rng, 40, HEX), "sb_secret_" + some(rng, 31, URL)],
        "Groq API key": ["gsk_" + some(rng, 52)],
        "xAI API key": ["xai-" + some(rng, 80)],
        "Perplexity API key": ["pplx-" + some(rng, 48)],
        "Replicate token": ["r8_" + some(rng, 37)],
        "Tavily API key": ["tvly-" + some(rng, 32), "tvly-" + "dev" + some(rng, 3) + "-" + some(rng, 42)],
        "Firecrawl API key": ["fc-" + some(rng, 32, HEX)],
        "LangSmith key": [f"lsv2_{x}_" + some(rng, 32, HEX) + "_" + some(rng, 10, HEX) for x in ("pt", "sk")],
        "Linear API key": ["lin_api_" + some(rng, 40)],
        "Notion token": ["ntn_" + some(rng, 11, string.digits) + some(rng, 35)],
        "Resend API key": ["re_" + some(rng, 8, "abcdefghkmnp23456") + "_" + some(rng, 24, "ABCDEFGHJKabcdefghkmnp23456")],
        "Figma token": ["figd_" + some(rng, 40, URL)],
        "Postman API key": ["PMAK-" + some(rng, 24, HEX) + "-" + some(rng, 34, HEX)],
        "Sentry token": ["sntryu_" + some(rng, 64, HEX)],
        "Grafana token": ["glsa_" + some(rng, 32) + "_" + some(rng, 8, HEX)],
        "Databricks token": ["dapi" + some(rng, 32, HEX), "dapi" + some(rng, 32, HEX) + "-2"],
        "Docker token": ["dckr_pat_" + some(rng, 27, URL), "dckr_oat_" + some(rng, 32, URL)],
        "HashiCorp Vault token": ["hvs." + some(rng, 95, URL)],
        "private key": [pem(rng), pem(rng, "RSA"), pem(rng, "OPENSSH", 400), pem(rng, "EC", 121), pem(rng, "", 48)],
    }  # fmt: skip
