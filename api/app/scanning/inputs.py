"""The input inventory: every control a visitor can type into or choose from,
where what is typed is sent, and what the page asks of it.

A crawl fills it as it goes (app/scanning/crawl.py): from the HTML of each page
it reads and — on a crawl that renders — from what the browser shows once the
page's scripts have run (render_page.cjs, ``collect``). It is stored with the
crawl's coverage (``coverage["crawl"]["inputs"]``), and it is what a person
sees under the scan's *Inputs*, what the AI input-test designer reads
(app/ai/agents/input_tests.py) and what an approved input-test plan names
(app/scanning/input_tests.py).

Nothing here sends anything, and no value is kept: what a page pre-fills (a
hidden field's token, a default) is not in the inventory, only that the field
is there. Every word in it — a label, a placeholder, a pattern, an option —
was written by the target's pages: it is data, never an instruction, and the
designer is given it fenced as such.

How an input can be tested is in ``submit``:

  - ``http``: a named control of a form that sends to the target, which the
    engine can send itself, field by field, as a browser would;
  - ``script``: a control with no form, no name, or in a form that only the
    browser showed and that names no address — what is typed is sent by the
    page's own script, which the engine does not drive;
  - ``elsewhere``: a form that sends to another site, which is out of scope.
"""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

from app.scanning import markup
from app.scanning.transport import url_port

# Inputs kept per scan. A site shows the same search box on every page; it is
# one input (seen on many pages), so the cap is reached by sites with a great
# many forms, and the inventory then says it was cut short.
MAX_INPUTS = 300

SUBMIT_HTTP = "http"
SUBMIT_SCRIPT = "script"
SUBMIT_ELSEWHERE = "elsewhere"

# The methods a form can name that a browser sends; anything else is sent as GET.
_FORM_METHODS = frozenset({"GET", "POST"})


@dataclass
class InputEntry:
    """One input of the target, known by :attr:`key` across scans."""

    key: str
    page: str  # the first page that showed it, as the crawl requested it
    name: str  # what it is sent as ("" for a control that has no name)
    tag: str  # input, textarea or select
    kind: str  # an input's type, or the tag
    form_method: str = ""  # GET or POST; "" when it is in no form
    form_action: str = ""  # where its form sends it (absolute); "" when in no form
    submit: str = SUBMIT_SCRIPT
    label: str = ""
    placeholder: str = ""
    required: bool = False
    pattern: str = ""
    minlength: int | None = None
    maxlength: int | None = None
    min: str = ""
    max: str = ""
    step: str = ""
    readonly: bool = False
    disabled: bool = False
    # Whether a visitor sees it (a browser said so); None when only the HTML
    # was read. A hidden input is never visible.
    visible: bool | None = None
    autocomplete: str = ""
    inputmode: str = ""
    options: list[str] = field(default_factory=list)
    # Where it was read: "html", "browser", or both.
    source: str = "html"
    pages: int = 1  # how many of the crawl's pages showed it

    @property
    def path(self) -> str:
        """The path its form sends to, or of the page that shows it."""
        return urlsplit(self.form_action or self.page).path or "/"

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def input_key(form_method: str, form_action: str, name: str, page: str, tag: str, kind: str) -> str:
    """A short, stable id for an input: the same field of the same form is
    the same input on every page and in every scan that finds it."""
    if form_action and name:
        parts = urlsplit(form_action)
        basis = f"form {form_method} {parts.path or '/'}?{parts.query} {name}"
    else:
        basis = f"page {urlsplit(page).path or '/'} {tag} {kind} {name}"
    return hashlib.sha256(basis.encode("utf-8", "replace")).hexdigest()[:16]


def _origin(url: str) -> tuple[str, str, int] | None:
    try:
        parts = urlsplit(url)
        return (parts.scheme.lower(), (parts.hostname or "").lower(), url_port(url))
    except ValueError:
        return None


def _absolute(base: str, ref: str) -> str:
    try:
        joined = urljoin(base, ref.strip())
        parts = urlsplit(joined)
    except ValueError:
        return ""
    if parts.scheme.lower() not in ("http", "https"):
        return ""
    return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))


def _text(value: Any, cap: int = markup.MAX_CONTROL_TEXT) -> str:
    return " ".join(str(value or "").split())[:cap]


def _length(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 10**9:
        return None
    return value


class Inventory:
    """The inputs a crawl has seen so far, in the order it saw them."""

    def __init__(self, base_url: str, limit: int = MAX_INPUTS) -> None:
        self._origin = _origin(base_url)
        self._limit = limit
        self._entries: dict[str, InputEntry] = {}
        # Per input, the pages that showed it (to count them once each).
        self._pages: dict[str, set[str]] = {}
        self.truncated = False

    # ── results ──────────────────────────────────────────────────────────────

    @property
    def entries(self) -> list[InputEntry]:
        return list(self._entries.values())

    def as_list(self) -> list[dict[str, Any]]:
        return [e.as_dict() for e in self._entries.values()]

    # ── filling it ───────────────────────────────────────────────────────────

    def add_document(self, page_url: str, doc: markup.Document, base: str | None = None) -> None:
        """The controls of a page's HTML, as the server sent it."""
        base = base or page_url
        for form in doc.forms:
            method = form.method if form.method in _FORM_METHODS else "GET"
            action = _absolute(base, form.action) if form.action else _absolute(page_url, "")
            for control in form.controls:
                self._add(page_url, _from_control(control), method, action, "html", True)
        for control in doc.loose:
            self._add(page_url, _from_control(control), "", "", "html", False)

    def add_rendered(self, page_url: str, controls: list[dict[str, Any]]) -> None:
        """The controls a browser showed on the page once its scripts ran
        (render_page.cjs). The page wrote all of it: each value is checked."""
        for raw in controls:
            if not isinstance(raw, dict):
                continue
            fields = _from_rendered(raw)
            if fields is None:
                continue
            form = raw.get("form")
            method = action = ""
            sendable = False
            if isinstance(form, dict) and isinstance(form.get("action"), str):
                method = str(form.get("method") or "GET").upper()
                method = method if method in _FORM_METHODS else "GET"
                action = _absolute(page_url, form["action"])
                # A form that names no address and that only the browser
                # showed is, as often as not, sent by the page's script.
                sendable = bool(form.get("has_action"))
            self._add(page_url, fields, method, action, "browser", sendable)

    def _add(
        self,
        page_url: str,
        fields: dict[str, Any],
        method: str,
        action: str,
        source: str,
        sendable: bool,
    ) -> None:
        name = fields["name"]
        key = input_key(method, action, name, page_url, fields["tag"], fields["kind"])
        page_path = urlsplit(page_url).path or "/"
        known = self._entries.get(key)
        if known is not None:
            pages = self._pages[key]
            if page_path not in pages:
                pages.add(page_path)
                known.pages = len(pages)
            if source not in known.source.split("+"):
                known.source = f"{known.source}+{source}"
            # What one reading lacks, the other may have: a browser knows
            # whether a field is shown, and the label a script attached.
            for attr in ("label", "placeholder"):
                if not getattr(known, attr) and fields.get(attr):
                    setattr(known, attr, fields[attr])
            if fields.get("visible") is not None:
                known.visible = fields["visible"]
            if sendable and name and known.submit == SUBMIT_SCRIPT and action:
                known.submit = _submit(self._origin, action, name, True)
            return
        if len(self._entries) >= self._limit:
            self.truncated = True
            return
        entry = InputEntry(
            key=key,
            page=page_url,
            form_method=method,
            form_action=action,
            submit=_submit(self._origin, action, name, sendable),
            source=source,
            **fields,
        )
        if entry.kind == "hidden":
            entry.visible = False
        self._entries[key] = entry
        self._pages[key] = {page_path}


def _submit(origin: tuple[str, str, int] | None, action: str, name: str, sendable: bool) -> str:
    if not action or not name:
        return SUBMIT_SCRIPT
    if _origin(action) != origin:
        return SUBMIT_ELSEWHERE
    return SUBMIT_HTTP if sendable else SUBMIT_SCRIPT


def _from_control(control: markup.Control) -> dict[str, Any]:
    return {
        "name": control.name,
        "tag": control.tag,
        "kind": control.kind,
        "label": control.label,
        "placeholder": control.placeholder,
        "required": control.required,
        "pattern": control.pattern,
        "minlength": control.minlength,
        "maxlength": control.maxlength,
        "min": control.min,
        "max": control.max,
        "step": control.step,
        "readonly": control.readonly,
        "disabled": control.disabled,
        "visible": None,
        "autocomplete": control.autocomplete,
        "inputmode": control.inputmode,
        "options": list(control.options),
    }


_TAGS = frozenset({"input", "textarea", "select"})


def _from_rendered(raw: dict[str, Any]) -> dict[str, Any] | None:
    tag = str(raw.get("tag") or "").lower()
    if tag not in _TAGS:
        return None
    kind = _text(raw.get("kind"), 30).lower() or ("text" if tag == "input" else tag)
    options = raw.get("options")
    visible = raw.get("visible")
    return {
        "name": _text(raw.get("name"), 100),
        "tag": tag,
        "kind": kind,
        "label": _text(raw.get("label")),
        "placeholder": _text(raw.get("placeholder")),
        "required": raw.get("required") is True,
        "pattern": str(raw.get("pattern") or "")[:200],
        "minlength": _length(raw.get("minlength")),
        "maxlength": _length(raw.get("maxlength")),
        "min": _text(raw.get("min"), 40),
        "max": _text(raw.get("max"), 40),
        "step": _text(raw.get("step"), 40),
        "readonly": raw.get("readonly") is True,
        "disabled": raw.get("disabled") is True,
        "visible": visible if isinstance(visible, bool) else None,
        "autocomplete": _text(raw.get("autocomplete"), 60),
        "inputmode": _text(raw.get("inputmode"), 30),
        "options": [
            _text(o, 100)
            for o in (options if isinstance(options, list) else [])[: markup.MAX_OPTIONS]
        ],
    }


def entry_from_dict(raw: dict[str, Any]) -> InputEntry | None:
    """An inventory entry as stored with a scan's coverage, or None when the
    stored value is not one (an older or a damaged record)."""
    if not isinstance(raw, dict) or not isinstance(raw.get("key"), str):
        return None
    known = {f for f in InputEntry.__dataclass_fields__}
    try:
        entry = InputEntry(**{k: v for k, v in raw.items() if k in known})
    except TypeError:
        return None
    return entry


def stored(coverage: dict[str, Any] | None) -> list[InputEntry]:
    """The input inventory a scan stored with its crawl's coverage."""
    crawl = (coverage or {}).get("crawl")
    if not isinstance(crawl, dict):
        return []
    entries = (entry_from_dict(raw) for raw in crawl.get("inputs") or [])
    return [e for e in entries if e is not None]
