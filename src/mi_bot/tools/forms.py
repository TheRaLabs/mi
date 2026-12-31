"""inspect_form and fill_form: plain HTML forms over HTTP (no JavaScript).

The secret check uses the form's *action* URL (where the data actually goes), not the
page URL. Hidden inputs (CSRF tokens) are carried over but never shown to the model, and
the page's cookies live in the task's cookie jar. Forms that would put a secret in a GET
query string are refused, since URLs end up in server logs.
"""

from __future__ import annotations

import contextlib
import html.parser
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode, urljoin

from mi_bot import decoding
from mi_bot.policy import PolicyError
from mi_bot.tools import attach, web
from mi_bot.tools.base import Catalog, Tool, ToolContext, ToolError

MAX_FORMS = 5
MAX_FIELDS = 40
# A label that fields with one id share is given to each. A longer one is given whole once, and then
# only its start: a page may have it once, and thousands of such fields
MAX_SHARED, SHARED_START = 200, 60

# Added when fill_form's URL is not a page with a form. Most often it is an API endpoint
# that takes form posts directly: it answers the page load with 405, or with no form.
NOT_A_FORM_PAGE = (
    "fill_form needs an HTML page with a form: it loads the page, then submits the form it "
    "finds there. To send a secret straight to an endpoint, use http_request with "
    '{{secret:NAME}} in the body; the secret must allow that with inject = ["body"].'
)


@dataclass
class Form:
    action: str
    method: str
    id: str = ""
    name: str = ""
    fields: list[dict[str, Any]] = field(default_factory=list)


class _FormParser(web.PageParser):
    def __init__(self, base_url: str, tick: Callable[[], None]):
        super().__init__(tick)
        self.base = base_url
        self.forms: list[Form] = []
        self._labels: dict[str, list[str]] = {}
        self._label_for: str | None = None
        self._select: dict | None = None
        self._textarea: dict | None = None  # its text is its value
        self._textarea_raw = False
        self._open: Form | None = None  # fields belong only to the form they sit inside

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "form":
            action = a.get("action") or self.base
            with contextlib.suppress(ValueError):  # http://[x/: it is refused when it is used
                action = urljoin(self.base, action)
            method = (a.get("method") or "GET").upper()
            self._open = Form(action, method, a.get("id", ""), a.get("name", ""))
            self.forms.append(self._open)
        elif tag == "label":
            self._label_for = a.get("for")
        elif self._open is not None and tag in ("input", "textarea", "select") and a.get("name"):
            kind = a.get("type", "text").lower() if tag == "input" else tag
            if kind in ("submit", "button", "image", "reset", "file"):
                return
            entry = {"name": a["name"], "type": kind, "value": a.get("value", ""), "text": [],
                     "required": "required" in a, "id": a.get("id", ""),
                     "checked": "checked" in a}  # fmt: skip
            if tag == "select":
                entry["options"] = []
                self._select = entry
            if tag == "textarea":
                self._textarea = entry
                self._textarea_raw = "textarea" not in getattr(self, "RCDATA_CONTENT_ELEMENTS", ())
                if self._textarea_raw:
                    # Older patch releases parse markup inside a textarea as tags (a
                    # "</form>" in its text would end the form): read it raw instead.
                    self.set_cdata_mode("textarea")
            self._open.fields.append(entry)
        elif tag == "option" and self._select is not None:
            self._select["options"].append(a.get("value", ""))
            if "selected" in a:
                self._select["value"] = a.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form":
            self._open = None
        if tag == "select":
            self._select = None
        if tag == "textarea":
            self._end_textarea()
        if tag == "label":
            self._label_for = None

    def _end_textarea(self):
        if self._textarea is not None:
            text = "".join(self._textarea["text"])
            if self._textarea_raw:
                text = html.unescape(text)
            # HTML drops a single newline right after <textarea>
            self._textarea["value"] = text[1:] if text.startswith("\n") else text
            self._textarea = None

    def handle_data(self, data):
        if self._textarea is not None:
            self._textarea["text"].append(data)
        if self._label_for and data.strip():
            # all of the label's text: "Street address <span>*</span>" is not just "*"
            self._labels.setdefault(self._label_for, []).append(data.strip())

    def close(self):
        super().close()
        self._end_textarea()
        labels = {name: " ".join(parts) for name, parts in self._labels.items()}
        for form in self.forms:
            for f in form.fields:
                f["label"] = labels.get(f["id"], "")
                if len(f["label"]) > MAX_SHARED:  # a page may have it once, and thousands of fields
                    labels[f["id"]] = f["label"][:SHARED_START]


def parse_forms(
    html_text: str, base_url: str, tick: Callable[[], None] = lambda: None
) -> list[Form]:
    parser = _FormParser(base_url, tick)
    parser.feed(html_text)
    parser.close()
    return parser.forms


def _fetch_forms(ctx: ToolContext, url: str) -> tuple[list[Form], bool, str]:
    """The page's forms, whether it was fetched with session cookies, and its final URL."""
    req = web.prepare(ctx, "inspect_form", "GET", url)
    result = web.send(ctx, req)
    if result.status >= 400:
        raise ToolError("http_error", f"the page answered HTTP {result.status}")
    if result.truncated:  # half a page can hold half a form, or the start of a key in a label
        raise ToolError(
            "page_too_long",
            f"the page is over {ctx.config.limits.http_max_bytes:,} bytes, and mi reads forms only "
            "from a whole one; the user can raise http_max_bytes under [limits]",
        )
    try:
        text = decoding.of(result, ctx.scrub_all)
    except decoding.Unreadable as exc:
        raise ToolError("page_unreadable", f"mi can't read the page: {exc}") from None
    text, whole = web.uncut(ctx, text, web.IN_HTML, html.unescape)
    forms = [
        Form(**whole(vars(form))) for form in parse_forms(text, result.url, ctx.scrub_all.tick)
    ]
    return forms, result.sent_cookies, result.url


def _pick(forms: list[Form], which: Any) -> Form:
    if not forms:
        raise ToolError("no_form", "the page has no form")
    if isinstance(which, int) and 0 <= which < len(forms):
        return forms[which]
    if isinstance(which, str):
        for form in forms:
            if which in (form.id, form.name):
                return form
    if which in (None, 0):
        return forms[0]
    raise ToolError("no_form", f"no such form; the page has {len(forms)}")


class InspectForm(Tool):
    name = "inspect_form"
    description = "Read the forms on a web page: field names, types and labels."
    accepts_secrets = False

    def schema(self, catalog: Catalog) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {"url": {"type": "string", "maxLength": 2000}},
            "required": ["url"],
            "additionalProperties": False,
        }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        forms, credentialed, final_url = _fetch_forms(ctx, args["url"])
        out = []
        for i, form in enumerate(forms[:MAX_FORMS]):
            fields = [
                {
                    k: f[k]
                    for k in ("name", "type", "label", "required", "options")
                    if f.get(k) not in (None, "", False)
                }
                for f in form.fields[:MAX_FIELDS]
                if f["type"] != "hidden"
            ]
            out.append({"form": i, "id": form.id, "method": form.method,
                        "action_host": web.origin(form.action)[1], "fields": fields})  # fmt: skip
        observation = ctx.scrub_hidden.scrub({"forms": out})
        if credentialed:  # a page behind the session can show keys (e.g. as <option> values)
            # scope handles to where the page (and the cookie) really came from, not to
            # the URL the model asked for: a redirect must not move a credential's origin
            with web.finding(ctx):
                observation = web.capture_by_shape(ctx, final_url, observation, ())
        return observation


class FillForm(Tool):
    name = "fill_form"
    description = (
        "Fill and submit a form on a web page. Args: url, optional form (index or id), "
        "fields (name -> value). Use {{secret:NAME}} as a value where allowed."
    )
    accepts_secrets = True

    def schema(self, catalog: Catalog) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "url": {"type": "string", "maxLength": 2000},
                "form": {"type": ["integer", "string"]},
                "fields": {
                    "type": "object",
                    "additionalProperties": {"type": "string", "maxLength": 2000},
                },
            },
            "required": ["url", "fields"],
            "additionalProperties": False,
        }

    def run(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        try:
            forms, _, page_url = _fetch_forms(ctx, args["url"])
            if not forms:
                raise ToolError("no_form", "the page has no form")
        except ToolError as exc:
            if exc.code not in ("http_error", "no_form"):
                raise
            raise ToolError(exc.code, f"{exc}. {NOT_A_FORM_PAGE}") from None
        form = _pick(forms, args.get("form"))
        if ctx.policy.limited and web.origin(form.action) != web.origin(page_url):
            # its hidden fields may hold what a limited secret brought back
            raise PolicyError(
                "form_elsewhere",
                "this form submits to another site, and this task used "
                f"{', '.join(map(repr, sorted(ctx.policy.limited)))}, which limits what it may do",
            )
        known = {f["name"] for f in form.fields}
        unknown = sorted(set(args["fields"]) - known)
        if unknown:
            hints = attach.field_hints(ctx, form, args["fields"], page_url)
            raise ToolError(
                "unknown_field",
                f"the form has no field(s) {unknown}; it has {sorted(known)}"
                + "".join(f"; {h}" for h in hints),
            )
        # the model's fields, plus a secret's field it left out, when only one fits
        fields, fills = attach.form_fills(ctx, form, args["fields"], page_url)
        data: dict[str, str] = {}
        for f in form.fields:
            if f["type"] in ("checkbox", "radio") and not f["checked"]:
                continue
            data[f["name"]] = f["value"]
        # what a person at the page would see filled in already, for the dialog before a change
        seen = {f["name"] for f in form.fields if f["type"] != "hidden"} - set(fields)
        preset = {name: value for name, value in data.items() if name in seen}
        data.update(fields)
        has_secret = any(web.placeholders(v) for v in fields.values())
        if form.method == "GET":
            if has_secret:
                raise ToolError(
                    "secret_in_url", "this form submits by GET; secrets cannot go in URLs"
                )
            url = re.split("[?#]", form.action, maxsplit=1)[0] + "?" + urlencode(data)
            # literal-check what the model wrote, not the page's own hidden values
            req = web.prepare(
                ctx, self.name, "GET", url,
                literal_parts=[(v, "url") for v in fields.values()], form=data, typed=fields, preset=preset,
            )  # fmt: skip
        else:
            # Checks run on the field values as written (placeholders intact); the body is
            # rendered once, after the checks, with each value substituted then encoded.
            req = web.prepare(
                ctx, self.name, "POST", form.action,
                body_text="\n".join(fields.values()),  # what the model wrote; not page values
                body_slot="form", content_type="application/x-www-form-urlencoded",
                literal_parts=[(v, "form") for v in fields.values()], form=data, typed=fields, preset=preset,
                # substitute only in what the model wrote; a page's own values are sent as-is
                render=lambda values: urlencode(
                    {k: web.substitute(v, values) if k in fields else v
                     for k, v in data.items()}
                ).encode(),
            )  # fmt: skip
        ctx.attached.extend(fills)  # recorded once the request passed its checks
        result = web.send(ctx, req)
        obs = web.observe(ctx, result, status_only=web.response_status_only(ctx, req), req=req)
        obs["submitted_to"] = web.origin(form.action)[1]
        obs["fields_sent"] = sorted(data)
        return obs
