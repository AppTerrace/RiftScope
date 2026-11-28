"""The input inventory: every control a visitor can type into or choose from,
where what is typed is sent, and what the page asks of it.

A crawl fills it as it goes (app/scanning/crawl.py): from the HTML of each page
it reads and — on a crawl that renders — from what the browser shows once the
page's scripts have run (render_page.cjs, ``collect``). It is stored on the
scan by itself (``scans.inputs``, read only when asked for: a scan's coverage
travels with every list of scans, and an inventory can be a few hundred
entries); the crawl's coverage carries its counts. It is what a person sees
under the scan's *Inputs* (``GET /scans/{id}/inputs``), what the AI input-test
designer reads (app/ai/agents/input_tests.py) and what an approved input-test
plan names (app/scanning/input_tests.py).

Nothing here sends anything, and no value is kept: what a page pre-fills (a
hidden field's token, a default) is not in the inventory, only that the field
is there — and, for a field the page keeps from its visitor, what kind of
thing it holds (``value_shape``: a number, a word, something made by a
generator, nothing), which says whether changing it would ask anything.
Every word in it — a label, a placeholder, a pattern, an option —
was written by the target's pages: it is data, never an instruction, and the
designer is given it fenced as such.

How an input can be tested is in ``submit``:

  - ``http``: a named control of a form that sends to the target, which the
    engine can send itself, field by field, as a browser would;
  - ``script``: a control with no form, no name, in a form that names no
    address and that only the browser showed or that a script of the page
    listens to for being submitted, or in a ``method="dialog"``
    form — what is typed is sent by the page's own script (or not at all).
    The engine sends such a form only where the scan's browser has shown it
    what the script sends (app/scanning/script_forms.py), and only for a
    control it can name: by its name, or — a control of such a form that has
    none — by the handle the browser gave it (``handle``: its id, its
    aria-label, its placeholder, or its place among the form's controls),
    which is then what the engine calls the field. A box of controls beside
    a button, in no form at all, is such a form;
  - ``elsewhere``: a form that sends to another site, which is out of scope.
"""

from __future__ import annotations

import hashlib
import re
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
# …but for a form that only closes the dialog it is in.
_DIALOG = "DIALOG"


@dataclass
class InputEntry:
    """One input of the target, known by :attr:`key` across scans."""

    key: str
    page: str  # the first page that showed it, as the crawl requested it
    name: str  # what it is sent as ("" for a control that has no name)
    tag: str  # input, textarea or select
    kind: str  # an input's type, or the tag
    id: str = ""  # its id on the page
    # For a control without a name in a form its page's script sends: how the
    # scan's browser finds it again — ``#id``, ``@label:…``,
    # ``@placeholder:…`` or ``@nth:3`` (render_page.cjs, ``HANDLES``). It is
    # then also the entry's ``name``: the engine knows a field by what it is
    # called, and nothing is sent under this name — where the field's value
    # goes in what the script sends is found by the value (script_forms.py).
    # "" for every control that has a name, and for one no script form holds.
    handle: str = ""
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
    # Whether a visitor sees it. A browser says so either way; the HTML alone
    # can only say no (the ``hidden`` attribute, ``display:none``, a class
    # that hides: markup.Control.concealed), and is otherwise silent — None.
    # A hidden input is never visible. An input kept from the visitor that is
    # not a hidden input is not the visitor's to fill in — it is, as often as
    # not, a trap for robots — and is neither filled in nor tested.
    visible: bool | None = None
    autocomplete: str = ""
    inputmode: str = ""
    options: list[str] = field(default_factory=list)
    # For a field the page keeps from its visitor (hidden, read-only,
    # disabled): the kind of value its page wrote there (:func:`value_shape`)
    # — never the value. "" where it was not read (a field only a browser
    # showed), and for every field that is the visitor's to fill in.
    value_shape: str = ""
    # Where it was read: "html", "browser", or both.
    source: str = "html"
    pages: int = 1  # how many of the crawl's pages showed it

    @property
    def path(self) -> str:
        """The path its form sends to, or of the page that shows it."""
        return urlsplit(self.form_action or self.page).path or "/"

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def input_key(
    form_method: str,
    form_action: str,
    name: str,
    page: str,
    tag: str,
    kind: str,
    ident: str = "",
) -> str:
    """A short, stable id for an input: the same field of the same form is
    the same input on every page and in every scan that finds it. So is a
    control outside any form that has a name or an id — the search box in a
    site's header is one input, however many pages show it; only a control
    with neither is told apart by the page it is on."""
    if form_action:
        parts = urlsplit(form_action)
        which = name or (f"#{ident}" if ident else f"({tag} {kind})")
        # (A form of a view kept in the fragment is that view's.)
        view = f"#{parts.fragment}" if parts.fragment else ""
        basis = f"form {form_method} {parts.path or '/'}?{parts.query}{view} {which}"
    elif name or ident:
        basis = f"loose {tag} {kind} {name} #{ident}"
    else:
        basis = f"page {urlsplit(page).path or '/'} {tag} {kind}"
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
        # The inputs of forms that name no address and that a browser saw a
        # script of their page listen to: that script's to send.
        self._handled: set[str] = set()
        # Per form (its method and address), the controls without a name the
        # browser named by their handles, as (tag, kind): what the page's
        # HTML says of such a control without a name is said by those.
        self._named: dict[tuple[str, str], set[tuple[str, str]]] = {}
        self.truncated = False

    # ── results ──────────────────────────────────────────────────────────────

    @property
    def entries(self) -> list[InputEntry]:
        return list(self._entries.values())

    def as_list(self) -> list[dict[str, Any]]:
        return [e.as_dict() for e in self._entries.values()]

    def as_document(self) -> dict[str, Any]:
        """What is stored on the scan (``scans.inputs``)."""
        return {"entries": self.as_list(), "truncated": self.truncated}

    def counts(self) -> dict[str, int]:
        """How many inputs there are, and how many of each way of being sent
        (for the crawl's coverage, which every list of scans carries)."""
        by_way = {SUBMIT_HTTP: 0, SUBMIT_SCRIPT: 0, SUBMIT_ELSEWHERE: 0}
        for entry in self._entries.values():
            by_way[entry.submit] = by_way.get(entry.submit, 0) + 1
        return {"found": len(self._entries), **by_way}

    # ── filling it ───────────────────────────────────────────────────────────

    def add_document(self, page_url: str, doc: markup.Document, base: str | None = None) -> None:
        """The controls of a page's HTML, as the server sent it."""
        base = base or page_url
        for form in doc.forms:
            method = form.method if form.method in _FORM_METHODS else "GET"
            action = _absolute(base, form.action) if form.action else _absolute(page_url, "")
            # A dialog's form closes the dialog: nothing is sent anywhere.
            sendable = form.method != _DIALOG
            for control in form.controls:
                self._add(page_url, _from_control(control), method, action, "html", sendable)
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
                named = str(form.get("method") or "GET").upper()
                method = named if named in _FORM_METHODS else "GET"
                action = _absolute(page_url, form["action"])
                # A form that names no address and that only the browser
                # showed is, as often as not, sent by the page's script.
                sendable = bool(form.get("has_action")) and named != _DIALOG
                # …and one that names none and that a script of the page
                # listens to for being submitted is that script's to send,
                # whatever the page's HTML made it look like.
                handled = not form.get("has_action") and form.get("handled") is True
                if not form.get("has_action") and "#" in page_url and action:
                    # A form that names no address, drawn by a view kept in
                    # the fragment: it is where that view is, and two views'
                    # forms are two.
                    action = f"{action}#{page_url.split('#', 1)[1]}"
                if not fields["name"] and fields["handle"] and (handled or not sendable):
                    # No name, in a form its page's script sends: known by
                    # its handle. (A form a browser sends by itself sends
                    # nothing for a control without a name.)
                    fields["name"] = fields["handle"]
                else:
                    fields["handle"] = ""
                # A box of controls the browser reads as a form is, in the
                # page's HTML, controls in no form.
                twin = _form_of("", "", page_url) if form.get("group") is True else None
            else:
                handled = False
                fields["handle"] = ""
                twin = None
            self._add(page_url, fields, method, action, "browser", sendable, handled, twin)

    def _add(
        self,
        page_url: str,
        fields: dict[str, Any],
        method: str,
        action: str,
        source: str,
        sendable: bool,
        handled: bool = False,
        twin: tuple[str, str] | None = None,
    ) -> None:
        name = fields["name"]
        key = input_key(
            method, action, name, page_url, fields["tag"], fields["kind"], fields.get("id", "")
        )
        page_path = urlsplit(page_url).path or "/"
        known = self._entries.get(key)
        shape = (fields["tag"], fields["kind"])
        # The form the control is of, as its page's HTML has it.
        where = twin or _form_of(method, action, page_url)
        if known is None and not name and source == "html" and shape in self._named.get(where, ()):
            # A control without a name, in the HTML of a form whose controls
            # the browser has named one by one: it is one of those, listed.
            return
        if handled:
            self._handled.add(key)
        shown_on: set[str] = set()
        spot: int | None = None
        if fields.get("handle"):
            # The browser's name for a control without one. What the page's
            # HTML listed of that form's controls without a name is now
            # known control by control: those entries give way.
            self._named.setdefault(where, set()).add(shape)
            shown_on, spot = self._give_way(where, shape, key)
        if known is not None:
            pages = self._pages[key]
            if page_path not in pages or not shown_on <= pages:
                pages.update({page_path, *shown_on})
                known.pages = len(pages)
            if fields.get("handle") and not known.name:
                # The same control, read in the HTML first (by its id): it
                # is called what the browser calls it.
                known.name, known.handle = name, fields["handle"]
            if source not in known.source.split("+"):
                known.source = f"{known.source}+{source}"
            # What one reading lacks, the other may have: a browser knows
            # whether a field is shown, and the label a script attached.
            for attr in ("label", "placeholder", "value_shape"):
                if not getattr(known, attr) and fields.get(attr):
                    setattr(known, attr, fields[attr])
            # A browser's word on whether it is shown is the better one; the
            # HTML's "no" stands until a browser says otherwise.
            if fields.get("visible") is not None and (source == "browser" or known.visible is None):
                known.visible = fields["visible"]
            if key in self._handled:
                if known.submit == SUBMIT_HTTP:
                    known.submit = SUBMIT_SCRIPT
            elif sendable and name and known.submit == SUBMIT_SCRIPT and action:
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
            submit=_submit(self._origin, action, name, sendable and key not in self._handled),
            # (The HTML showed it too, where an entry of the HTML gave way.)
            source=f"html+{source}" if shown_on and source != "html" else source,
            **fields,
        )
        if entry.kind == "hidden":
            entry.visible = False
        if spot is None:
            self._entries[key] = entry
        else:
            # Where the entry it stands in for was: in the page's order.
            items = list(self._entries.items())
            items.insert(spot, (key, entry))
            self._entries = dict(items)
        self._pages[key] = {page_path, *shown_on}
        entry.pages = len(self._pages[key])

    def _give_way(
        self, where: tuple[str, str], shape: tuple[str, str], keep: str
    ) -> tuple[set[str], int | None]:
        """Drop what the page's HTML listed of a form's controls without a
        name of this tag and kind — the browser has named that form's
        controls one by one. (The HTML lists every such control of one tag
        and kind as one.) Returns the pages those entries were on, and where
        the first of them stood in the list."""
        shown_on: set[str] = set()
        spot: int | None = None
        for at, (key, entry) in enumerate(list(self._entries.items())):
            if (
                key != keep
                and not entry.name
                and entry.source == "html"
                and _form_of(entry.form_method, entry.form_action, entry.page) == where
                and (entry.tag, entry.kind) == shape
            ):
                spot = at if spot is None else spot
                del self._entries[key]
                shown_on |= self._pages.pop(key, set())
                self._handled.discard(key)
        return shown_on, spot


def _form_of(method: str, action: str, page_url: str) -> tuple[str, str]:
    """Which form a control is of, as the browser's names for controls
    without one are matched to what the page's HTML listed: its method and
    address — or, for a control in no form, the page it is on."""
    if action:
        return method, action
    return "", urlsplit(page_url).path or "/"


def _submit(origin: tuple[str, str, int] | None, action: str, name: str, sendable: bool) -> str:
    if not action or not name:
        return SUBMIT_SCRIPT
    if _origin(action) != origin:
        return SUBMIT_ELSEWHERE
    return SUBMIT_HTTP if sendable else SUBMIT_SCRIPT


EMPTY, NUMBER, WORD, GENERATED = "empty", "number", "word", "generated"
_A_NUMBER = re.compile(r"-?\d{1,9}(?:\.\d{1,6})?")
_HEX = re.compile(r"[0-9a-fA-F-]+")


def value_shape(value: str) -> str:
    """What kind of thing ``value`` is, for a field the page fills in itself:
    nothing, a number, a word — or something long, or mixed of letters and
    digits as a generator makes it (a token, a key, an identifier, whatever
    the field is called). The first three are what a page decides; the last
    is what it was handed."""
    v = value.strip()
    if not v:
        return EMPTY
    if len(v) > 64 or any(ord(c) < 32 for c in v):
        return GENERATED
    if _A_NUMBER.fullmatch(v):
        return NUMBER
    if len(v) >= 16 and " " not in v:
        letters = sum(1 for c in v if c.isalpha())
        digits = sum(1 for c in v if c.isdigit())
        # Hexadecimal of that length, or letters and digits mixed.
        if _HEX.fullmatch(v) or (digits >= 3 and letters >= 3):
            return GENERATED
    return WORD if len(v) <= 40 else GENERATED


def kept_from_visitor(control: Any) -> bool:
    """Whether a control's value is the page's to write: a hidden one, a
    read-only one, one the page disables."""
    return bool(control.kind == "hidden" or control.readonly or control.disabled)


def _from_control(control: markup.Control) -> dict[str, Any]:
    return {
        "name": control.name,
        "tag": control.tag,
        "kind": control.kind,
        "id": control.id,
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
        # The markup can say that it is kept from the visitor; not that it is shown.
        "visible": False if control.concealed else None,
        "autocomplete": control.autocomplete,
        "inputmode": control.inputmode,
        "options": list(control.options),
        "value_shape": value_shape(control.value) if kept_from_visitor(control) else "",
    }


_TAGS = frozenset({"input", "textarea", "select"})
# A handle as the scan's browser writes one (render_page.cjs, ``HANDLES``).
HANDLE = re.compile(
    r"#[A-Za-z][\w\-:.]{0,79}|@(?:label|placeholder):[^\x00-\x1f]{1,80}|@nth:[1-9]\d{0,2}"
)


def _from_rendered(raw: dict[str, Any]) -> dict[str, Any] | None:
    tag = str(raw.get("tag") or "").lower()
    if tag not in _TAGS:
        return None
    kind = _text(raw.get("kind"), 30).lower() or ("text" if tag == "input" else tag)
    options = raw.get("options")
    visible = raw.get("visible")
    handle = raw.get("handle")
    return {
        "name": _text(raw.get("name"), 100),
        "tag": tag,
        "kind": kind,
        "id": _text(raw.get("id"), 100),
        "handle": handle if isinstance(handle, str) and HANDLE.fullmatch(handle) else "",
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


_TEXT_FIELDS = (
    ("key", 64), ("page", 2048), ("name", 100), ("tag", 16), ("kind", 30), ("id", 100),
    ("handle", 100),
    ("form_method", 8), ("form_action", 2048), ("submit", 16), ("label", 120),
    ("placeholder", 120), ("pattern", 200), ("min", 40), ("max", 40), ("step", 40),
    ("autocomplete", 60), ("inputmode", 30), ("source", 20), ("value_shape", 12),
)  # fmt: skip


def entry_from_dict(raw: Any) -> InputEntry | None:
    """An inventory entry as stored on a scan, or None when the stored value
    is not one. Read field by field: what comes back is of the types the
    engine works with, whatever was stored."""
    if not isinstance(raw, dict) or not isinstance(raw.get("key"), str) or not raw["key"]:
        return None
    text = {name: raw[name][:cap] for name, cap in _TEXT_FIELDS if isinstance(raw.get(name), str)}
    if text.get("tag") not in _TAGS or text.get("submit") not in (
        SUBMIT_HTTP,
        SUBMIT_SCRIPT,
        SUBMIT_ELSEWHERE,
    ):
        return None
    options = raw.get("options")
    visible = raw.get("visible")
    pages = raw.get("pages")
    return InputEntry(
        **{"page": "", "name": "", "kind": text["tag"], **text},
        required=raw.get("required") is True,
        readonly=raw.get("readonly") is True,
        disabled=raw.get("disabled") is True,
        minlength=_length(raw.get("minlength")),
        maxlength=_length(raw.get("maxlength")),
        visible=visible if isinstance(visible, bool) else None,
        options=[o[:100] for o in options if isinstance(o, str)][: markup.MAX_OPTIONS]
        if isinstance(options, list)
        else [],
        pages=pages if isinstance(pages, int) and not isinstance(pages, bool) and pages > 0 else 1,
    )


def stored(scan: Any) -> list[InputEntry]:
    """The input inventory of a scan: ``scan.inputs``, or — for a scan made
    while the inventory still travelled with the crawl's coverage — what that
    coverage holds."""
    document = getattr(scan, "inputs", None)
    raw: Any = document.get("entries") if isinstance(document, dict) else None
    if raw is None:
        crawl = (getattr(scan, "engines", None) or {}).get("crawl")
        raw = crawl.get("inputs") if isinstance(crawl, dict) else None
    if not isinstance(raw, list):
        return []
    entries = (entry_from_dict(item) for item in raw[:MAX_INPUTS])
    return [e for e in entries if e is not None]


def truncated(scan: Any) -> bool:
    """Whether the scan's inventory was cut short at MAX_INPUTS."""
    document = getattr(scan, "inputs", None)
    if isinstance(document, dict):
        return document.get("truncated") is True
    crawl = (getattr(scan, "engines", None) or {}).get("crawl")
    return isinstance(crawl, dict) and crawl.get("inputs_truncated") is True
