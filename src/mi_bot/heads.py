"""What mi tells of the headers of an answer (docs/sdlc/agent-answers/spec.md H): whether there is a next page, how
many there are in all, and how long to wait. No other header is shown. What is in one is the site's text, as the body is,
so a number is only taken where none of the user's values is, and an address or a cursor goes through the scrubber."""

from __future__ import annotations

import math
import re
from collections.abc import Callable
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any

from mi_bot.net import HttpResult

MOST_URL = 2000  # as `call_api` takes one
MOST_SAID = 1000  # letters of any header but `Link`. Nothing that mi reads in one is longer, and a long one can take for ever
LONGEST = 366 * 24 * 3600  # seconds to wait. What says more is no time
_LINK = re.compile(r"""<([^<>]*)>((?:[^<"]|"[^"]*")*)""")
# one thing that it says of a link
_SAID = re.compile(r""";\s*([\w*-]+)\s*=\s*(?:"([^"]*)"|([^\s;,"]+))""")
_RANGE = re.compile(r"(?!bytes\b)[\w-]*\s*(?:[0-9]+-[0-9]+|\*)/([0-9]{1,12})", re.I)
_WORD = re.compile(r"[!-~]{1,1000}")
_BEFORE = re.compile(r"""([\w\[\]$.-]+)="?\Z""", re.ASCII)  # the name that a value has
_PIECE = re.compile(
    r"[\w+/\-~.=]{12,}", re.ASCII
)  # of a text, that could be a part of a credential
_TOTALS = ("x-total-count", "x-total", "total-count", "x-wp-total")
CURSORS = ("x-next-cursor", "next-cursor", "x-ms-continuationtoken", "x-ms-continuation")
_LEFT = ("x-ratelimit-remaining", "x-rate-limit-remaining", "ratelimit-remaining")
_RESETS = ("x-ratelimit-reset-after", "x-ratelimit-reset", "x-rate-limit-reset", "ratelimit-reset")


def links(result: HttpResult) -> str:
    """Its `Link` headers as one text."""
    return ", ".join(value for name, value in result.headers if name.lower() == "link")


def stands_elsewhere(
    result: HttpResult,
    lines: str,
    value: str,
    read: Callable[[str], str],
    begins: Callable[[str], bool],
) -> bool:
    """Whether `value`, which begins a page, or a good part of it, is in the headers in any other place too: a token by its own
    header, in another link's address behind a `#`, in what is said of a link. What calls it a credential there can be written in
    any way, so mi doesn't look for that. `lines`: the links. `read`: takes the escapes out. `begins`: whether that is a name of a page's."""
    texts, lines, at = [], read(lines), 0
    while (found := lines.find(value, at)) >= 0:
        name = _BEFORE.search(lines[max(0, found - 64) : found])
        if name and begins(name[1]):  # leave it out, and look at what is left
            texts.append(lines[at:found])
        else:
            texts.append(lines[at : found + len(value)])
        at = found + len(value)
    texts.append(lines[at:])
    texts += [text for name, said in result.headers
              if name.lower() != "link" and not ((text := read(said.strip())) == value and name.lower() in CURSORS)]  # fmt: skip
    return any(piece in value or value in piece for text in texts for piece in _PIECE.findall(text))


def next_link(lines: str, whole: bool) -> str | None:
    """The address of the next page in `lines`, as the site wrote it, or "". None: there is one, and mi can't give it.
    `whole`: no value of the user's is in `lines`. One with a `>` in it would be cut there, and nobody knows a half of it."""
    if not (whole and lines.isascii()):
        return None if re.search(r"\bnext\b", lines, re.I) else ""
    for target, more in _LINK.findall(lines):
        said: dict[str, str] = {}
        for name, quoted, plain in _SAID.findall(more):
            said.setdefault(name.lower(), (quoted or plain).lower())
        if "next" in said.get("rel", "").split():
            # Sentry's always has one, and says so where there is nothing in it
            return "" if said.get("results") == "false" else target.strip()
    return ""


def _first(result: HttpResult, names: tuple[str, ...], holds: Callable[[str], bool]) -> str | None:
    """The first of these headers, "" if there is none, and None if a value of the user's is in it, or if it is no such thing."""
    said = next((text for name in names if (text := result.header(name))), "").strip()
    return said if len(said) <= MOST_SAID and said.isascii() and not holds(said) else None


def numbers(result: HttpResult, holds: Callable[[str], bool], *, content: bool) -> dict[str, Any]:
    """What they say in numbers. `holds`: whether a value of the user's is in a text, so that none is worked out
    from one. `content`: also what is about the answer, and not only about when to ask again."""

    def first(names: tuple[str, ...]) -> str:
        return _first(result, names, holds) or ""

    out: dict[str, Any] = {}
    if content:
        total = _count(first(_TOTALS))
        if total is None and (match := _RANGE.fullmatch(first(("content-range",)))):
            total = int(match[1])
        if total is not None:
            out["total"] = total
    now = _moment(first(("date",))) or datetime.now(UTC)  # its own clock, if it says what that is
    if (wait := _seconds(first(("retry-after",)), now)) is not None:
        out["retry_after_seconds"] = wait
    both = first(
        ("ratelimit",)
    )  # RFC's drafts: `limit=100, remaining=5, reset=30`, and then `"default";r=5;t=30`
    left, reset = first(_LEFT), first(_RESETS)
    if (match := re.search(r"\b(?:remaining|r)=([0-9]{1,12})\b", both)) and not left:
        left = match[1]
    if (match := re.search(r"\b(?:reset|t)=([0-9]{1,12})\b", both)) and not reset:
        reset = match[1]
    limit = {"remaining": _count(left), "resets_in_seconds": _seconds(reset, now)}
    if limit := {name: number for name, number in limit.items() if number is not None}:
        out["rate_limit"] = limit
    return out


def next_by_hand(result: HttpResult, holds: Callable[[str], bool]) -> list[dict[str, Any]]:
    """The next page where the site names it by its number or by a cursor, in that order. None: there is one, in letters that
    mi doesn't pass on."""
    page, said = _first(result, ("x-next-page",), holds), _first(result, CURSORS, holds)
    found = []
    if page is None or page.lower() not in ("", "0", "null", "none", "false"):
        found.append({"next_page": _count(page or "")})
    if said != "":
        found.append({"next_cursor": said if said and _WORD.fullmatch(said) else None})
    return found


def _count(text: str) -> int | None:
    return int(text) if re.fullmatch(r"[0-9]{1,12}", text) else None


def _moment(text: str) -> datetime | None:
    """A date as HTTP writes it, or ISO 8601."""
    for read in (parsedate_to_datetime, datetime.fromisoformat):
        try:
            at = read(text)
            return at if at.tzinfo else at.replace(tzinfo=UTC)
        except (ValueError, TypeError, IndexError, OverflowError):
            continue
    return None


def _seconds(text: str, now: datetime) -> int | None:
    """How long from now: a site says it in seconds, or as a moment, in seconds or milliseconds since 1970 too."""
    if re.fullmatch(r"[0-9]{1,13}(?:\.[0-9]{1,9})?", text):
        left = float(text)
        if left > 1e11:
            left /= 1000
        if left > 1e8:
            left -= now.timestamp()
    elif (at := _moment(text)) is not None:
        left = (at - now).total_seconds()
    else:
        return None
    return max(0, math.ceil(left)) if left <= LONGEST else None


# ------------------------------------------------------------------------- in words


def pages(answer: dict[str, Any], here: int | None, allowed: Callable[[str], bool]) -> str:
    """The sentence on the pages that `answer` is not all of. In mi's own words: what the site said is in its field. It is
    scrubbed already. `here`: how many items it has, if it is a list. `allowed`: whether its key may go to an address."""
    said, more = "", ""
    lost = [name for name in ("next_url", "next_page", "next_cursor")
            if name in answer and (answer[name] is None or "[REDACTED" in str(answer[name]))]  # fmt: skip
    if isinstance(total := answer.get("total"), int) and here is not None and here < total:
        said = f". The site counts {total:,} in all, and this answer has {here:,}"
    if lost:
        more = ("mi can't show where the next one is, since something in that may be a key, or is nothing that mi can send. Ask "
                "for more in one page, or use the page parameters in the API's docs")  # fmt: skip
    elif url := answer.get("next_url"):
        more = (
            "for the next one, call this again with next_url as the url"
            if allowed(url)
            else "the key may not go to next_url, so for the next one put what that has after its ? on the url you used"
        )
    elif "next_page" in answer:
        more = "the next one has the number in next_page"
    elif "next_cursor" in answer:
        more = "the API's docs say where next_cursor goes, which the next one begins at"
    return said + (f". There are more pages: {more}" if more else "")


def wait(answer: dict[str, Any]) -> int | None:
    """Seconds until a site that refuses for now takes a request again. None: it doesn't refuse, or doesn't say."""
    status, limit = answer.get("status"), answer.get("rate_limit", {})
    if status not in (429, 503) and not (status == 403 and limit.get("remaining") == 0):
        return None
    seconds = answer.get("retry_after_seconds", limit.get("resets_in_seconds"))
    return seconds if isinstance(seconds, int) else None


def waiting(answer: dict[str, Any], held: bool) -> str:
    """How long to wait after an answer that refuses for now. `held`: mi waits itself if it is asked again at once."""
    status, seconds = answer.get("status"), wait(answer)
    why = {429: ": too many requests", 403: ". That is all for now with this key"}.get(status, "")
    if seconds is None:
        return f"{why}. It didn't say how long to wait" if status == 429 else ""
    if not seconds:
        return f"{why}. Send it again"
    now = ". Or send it again now: mi holds it until then" if held else ""
    return f"{why}. Wait {seconds:,} seconds, then send it again{now}"
