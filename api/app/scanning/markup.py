"""Read an HTML page the way the checks and the crawl need it: which resources
it loads, which links it offers, which forms it has. Standard library only, and
lenient — a scanner sees a lot of broken markup and must never choke on it.

Nothing here fetches anything; it only describes a body already received.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser

# Bodies are already capped by the transport; this bounds the work on one page.
# A page is read to about a megabyte (checks.MAX_PAGE_BYTES), and ordinary
# markup has a tag every dozen bytes or so: enough for all of such a page, so
# that the scripts and links at its end are seen.
MAX_TAGS = 80_000
_PIECE = 64 * 1024


@dataclass(frozen=True)
class Resource:
    """Something the page loads, or posts to: ``<script src>``, ``<link href>``,
    ``<img src>``, ``<iframe src>``, ``<form action>`` …"""

    tag: str
    url: str
    attrs: dict[str, str] = field(default_factory=dict, compare=False)

    @property
    def is_stylesheet(self) -> bool:
        return self.tag == "link" and "stylesheet" in self.attrs.get("rel", "").lower().split()


# Text read from a control or a label is kept to this many characters: enough
# to say what a field is for, and a page cannot make an inventory large.
MAX_CONTROL_TEXT = 120
# A select's options kept, in page order.
MAX_OPTIONS = 20


@dataclass
class Control:
    """One control a visitor types into or chooses from, with what the page
    asks of it (app/scanning/inputs.py makes the scan's inventory of them).

    The constraints are the page's own — HTML's ``required``, ``pattern``,
    ``minlength``/``maxlength``, ``min``/``max``/``step`` — as written; they
    say what the browser refuses, not what the server does."""

    name: str
    kind: str  # an input's type ("text" when it gives none), or the tag
    tag: str = "input"
    id: str = ""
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
    autocomplete: str = ""
    inputmode: str = ""
    options: list[str] = field(default_factory=list)


@dataclass
class Form:
    action: str
    method: str  # upper-case; GET when the form names none
    fields: list[str] = field(default_factory=list)
    # Whether it asks for a password (an <input type="password">).
    password: bool = False
    # How its fields are sent ("multipart/form-data" for one that sends a
    # file), lower-cased; "" when the form does not say.
    enctype: str = ""
    # Its named controls in page order, as (name, kind, value): the kind is an
    # input's type ("text" when it gives none) or the tag of another control
    # ("select", "textarea", "button"); the value is the one the page wrote
    # (a select's first option). Read by the destructive checks, which send a
    # form the way a browser would, hidden fields included.
    inputs: list[tuple[str, str, str]] = field(default_factory=list)
    # The same controls with what the page asks of each (buttons left out),
    # and those without a name as well: what the scan's input inventory reads.
    controls: list[Control] = field(default_factory=list)


@dataclass
class Document:
    links: list[str] = field(default_factory=list)  # <a href>, <area href>
    forms: list[Form] = field(default_factory=list)
    resources: list[Resource] = field(default_factory=list)
    base_href: str = ""
    # <meta http-equiv="…" content="…">, by the lower-cased http-equiv name:
    # what the page says in place of a response header.
    http_equiv: dict[str, str] = field(default_factory=dict)
    # Controls outside any form: a page whose script sends what is typed.
    loose: list[Control] = field(default_factory=list)


# tag -> the attribute that names what it loads
_RESOURCE_ATTR = {
    "script": "src",
    "link": "href",
    "img": "src",
    "iframe": "src",
    "frame": "src",
    "embed": "src",
    "object": "data",
    "audio": "src",
    "video": "src",
    "source": "src",
}
_FIELD_TAGS = frozenset({"input", "select", "textarea", "button"})
# Inputs that are buttons: pressed, not typed into.
_BUTTON_KINDS = frozenset({"submit", "button", "reset", "image"})
# Controls kept per page, in and out of forms together.
MAX_CONTROLS = 300


def _text(value: str, cap: int = MAX_CONTROL_TEXT) -> str:
    return " ".join(value.split())[:cap]


def _length(value: str) -> int | None:
    value = value.strip()
    if not value.isdigit() or len(value) > 9:
        return None
    return int(value)


def _control(tag: str, kind: str, a: dict[str, str]) -> Control:
    return Control(
        name=a.get("name", "")[:100],
        kind=kind[:30],
        tag=tag,
        id=a.get("id", "")[:100],
        label=_text(a.get("aria-label", "") or a.get("title", "")),
        placeholder=_text(a.get("placeholder", "")),
        required="required" in a,
        pattern=a.get("pattern", "")[:200],
        minlength=_length(a.get("minlength", "")),
        maxlength=_length(a.get("maxlength", "")),
        min=a.get("min", "")[:40],
        max=a.get("max", "")[:40],
        step=a.get("step", "")[:40],
        readonly="readonly" in a,
        disabled="disabled" in a,
        autocomplete=a.get("autocomplete", "")[:60],
        inputmode=a.get("inputmode", "")[:30],
    )


class _Reader(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.doc = Document()
        self._form: Form | None = None
        # The select whose first option is still to come: where it is in its
        # form's inputs.
        self._select: tuple[Form, int] | None = None
        # The select whose options are being read (all of them, for its
        # control), wherever it is.
        self._options: Control | None = None
        # A <label> being read: what it is for, its text so far, and the
        # controls inside it (a label that wraps its control names no id).
        self._label: tuple[str, list[str], list[Control]] | None = None
        self._label_for: dict[str, str] = {}
        self._controls = 0
        self._seen = 0

    @property
    def full(self) -> bool:
        """Whether the tag allowance is spent: nothing further is taken in."""
        return self._seen > MAX_TAGS

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._seen += 1
        if self._seen > MAX_TAGS:
            return
        a = {k.lower(): (v or "").strip() for k, v in attrs}
        if tag in ("a", "area"):
            if a.get("href"):
                self.doc.links.append(a["href"])
        elif tag == "base":
            if a.get("href") and not self.doc.base_href:
                self.doc.base_href = a["href"]
        elif tag == "form":
            self._form = Form(
                action=a.get("action", ""),
                method=(a.get("method") or "GET").upper(),
                enctype=a.get("enctype", "").lower(),
            )
            self.doc.forms.append(self._form)
            if a.get("action"):
                self.doc.resources.append(Resource("form", a["action"], a))
        elif tag == "meta":
            if a.get("http-equiv") and a.get("content"):
                self.doc.http_equiv.setdefault(a["http-equiv"].lower(), a["content"])
        elif tag == "label":
            self._label = (a.get("for", ""), [], [])
        elif tag in _FIELD_TAGS:
            kind = (a.get("type", "").lower() or "text") if tag == "input" else tag
            if self._form is not None:
                if a.get("name"):
                    self._form.fields.append(a["name"])
                    self._form.inputs.append((a["name"], kind, a.get("value", "")))
                    if tag == "select":
                        self._select = (self._form, len(self._form.inputs) - 1)
                if kind == "password":
                    self._form.password = True
            if tag != "button" and kind not in _BUTTON_KINDS and self._controls < MAX_CONTROLS:
                self._controls += 1
                control = _control(tag, kind, a)
                (self._form.controls if self._form is not None else self.doc.loose).append(control)
                if tag == "select":
                    self._options = control
                if self._label is not None and not self._label[0]:
                    self._label[2].append(control)
        elif tag == "option":
            if self._select is not None and "value" in a:
                form, at = self._select
                name, kind, _ = form.inputs[at]
                form.inputs[at] = (name, kind, a["value"])
                self._select = None
            if self._options is not None and len(self._options.options) < MAX_OPTIONS:
                # An option without a value is sent as its text, which is not
                # read here: it is listed as it would be sent, as far as known.
                self._options.options.append(a.get("value", "")[:100])
        if tag in _RESOURCE_ATTR and a.get(_RESOURCE_ATTR[tag]):
            self.doc.resources.append(Resource(tag, a[_RESOURCE_ATTR[tag]], a))

    def handle_data(self, data: str) -> None:
        if self._label is not None and sum(len(t) for t in self._label[1]) < MAX_CONTROL_TEXT:
            self._label[1].append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._form = None
            self._select = None
        elif tag == "select":
            self._select = None
            self._options = None
        elif tag == "label" and self._label is not None:
            target, pieces, inside = self._label
            text = _text(" ".join(pieces))
            if text:
                if target:
                    self._label_for.setdefault(target, text)
                for control in inside:
                    control.label = control.label or text
            self._label = None

    def name_controls(self) -> None:
        """Give each control the text of the label that names it by id."""
        if not self._label_for:
            return
        for form in self.doc.forms:
            for control in form.controls:
                if not control.label and control.id in self._label_for:
                    control.label = self._label_for[control.id]
        for control in self.doc.loose:
            if not control.label and control.id in self._label_for:
                control.label = self._label_for[control.id]


def parse(html: str) -> Document:
    """The links, forms and loaded resources of an HTML body. Never raises: a
    page that cannot be parsed to the end yields what was read before the break."""
    reader = _Reader()
    try:
        # In pieces, so that reading stops where the tag allowance does: a
        # megabyte of nothing but tags is not read to its end to be ignored.
        for start in range(0, len(html), _PIECE):
            reader.feed(html[start : start + _PIECE])
            if reader.full:
                break
        else:
            reader.close()
    except Exception:  # noqa: BLE001, S110 — hostile or broken markup is expected input
        pass
    reader.name_controls()
    return reader.doc


def looks_like_html(content_type: str, body: str) -> bool:
    """Whether a response is an HTML document (by its type, or — when the server
    sent none — by how it starts)."""
    ctype = content_type.lower()
    if ctype:
        return "html" in ctype
    head = body[:256].lower()
    return "<html" in head or "<!doctype html" in head
