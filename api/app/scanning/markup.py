"""Read an HTML page the way the checks and the crawl need it: which resources
it loads, which links it offers, which forms it has. Standard library only, and
lenient — a scanner sees a lot of broken markup and must never choke on it.

Nothing here fetches anything; it only describes a body already received.
"""

from __future__ import annotations

import re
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
# The options kept for what a list sends (its first, and those the page marks
# selected), and how much of the text of one that names no value.
_MAX_CHOICES = 50
_MAX_CHOICE_TEXT = 1000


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
    # The page keeps it from its visitor without making it a hidden input: the
    # ``hidden`` attribute, ``display:none``, a class that hides — on the
    # control or on what it sits in. A visitor leaves such a field as it is,
    # and a field made to catch robots is often exactly this. Read off the
    # markup alone: a style sheet's say is known only to a browser.
    concealed: bool = False
    # What the page has in it now — what a browser sends when the visitor
    # changes nothing: an input's value as written (not trimmed), a textarea's
    # text, the option a list shows as chosen (its first, when the page marks
    # none); for a box or a radio button, the value it is sent with and
    # whether the page ticks it. ``selected`` holds every option the page
    # marks, for a list that takes several (``multiple``). None of this goes
    # into a scan's inventory: it is read where a form is sent back as its
    # page has it (app/scanning/input_tests.py).
    value: str = ""
    checked: bool = False
    multiple: bool = False
    selected: list[str] = field(default_factory=list)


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
    # (name, value) of the button a browser sends the form with when none is
    # pressed — its first submit button that has a name, a <button> included.
    submitter: tuple[str, str] | None = None
    # Whether its end tag was read: a form the page was cut off in may have
    # more fields than were seen …
    closed: bool = False
    # … and whether something in it was not taken in: a control past the
    # allowance, a list or a text area the page ended inside.
    cut: bool = False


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
    # Whether the document was read to its end (its body or html end tag) …
    ended: bool = False
    # … and whether something of it was not taken in: an allowance of this
    # module spent, markup that broke the parser, a list or a text area the
    # page ended inside. What such a page's forms hold is then not known in
    # full.
    cut: bool = False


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


# Elements that have no content, and so no end tag to wait for.
_VOID = frozenset(
    {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param",
     "source", "track", "wbr"}
)  # fmt: skip
# How deep the open elements are followed (for what conceals its content).
_MAX_OPEN = 256
_HIDING_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?![.\d])|"
    r"(?:left|top|text-indent|margin-left)\s*:\s*-\d{3,}",
    re.I,
)
_HIDING_CLASSES = frozenset(
    {"hidden", "d-none", "hide", "is-hidden", "u-hidden", "invisible", "visually-hidden",
     "sr-only", "screen-reader-text", "offscreen", "hp", "hp-field"}
)  # fmt: skip
# A class that shows the element again at some width ("hidden md:block",
# "d-none d-md-block"): hidden on a phone is not hidden.
_SHOWN_AT_A_WIDTH = re.compile(
    r"^(?:(?:sm|md|lg|xl|2xl):(?:block|flex|grid|inline|inline-block|inline-flex|table)"
    r"|d-(?:sm|md|lg|xl|xxl)-(?!none)[a-z-]+)$"
)


def _conceals(a: dict[str, str]) -> bool:
    """Whether an element with these attributes is kept from the visitor, by
    what its own markup says."""
    if "hidden" in a or a.get("aria-hidden", "").lower() == "true":
        return True
    if _HIDING_STYLE.search(a.get("style", "")[:500]):
        return True
    classes = a.get("class", "")[:500].lower().split()
    if any("honeypot" in c for c in classes):
        return True
    return bool(_HIDING_CLASSES.intersection(classes)) and not any(
        _SHOWN_AT_A_WIDTH.match(c) for c in classes
    )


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
        checked="checked" in a,
        multiple="multiple" in a,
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
        # The option whose text is being read: one that names no value is
        # sent as its text.
        self._option_text: tuple[Control, int] | None = None
        # The elements open at this point, each with whether it conceals what
        # is in it (see :func:`_conceals`).
        self._open: list[tuple[str, bool]] = []
        # The options of the list being read that say what it sends: its
        # first, and each one the page marks selected — as [selected, value
        # (None: its text, which follows), the pieces of that text].
        self._choices: list[list] = []
        self._choice: list | None = None  # the one whose text is being read
        # The text area being read, and its text so far.
        self._area: tuple[Control, list[str]] | None = None
        self._controls = 0
        self._seen = 0

    @property
    def full(self) -> bool:
        """Whether the tag allowance is spent: nothing further is taken in."""
        return self._seen > MAX_TAGS

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self._area is not None:
            self._area[1].append(self.get_starttag_text() or f"<{tag}/>")
            return
        super().handle_startendtag(tag, attrs)

    def handle_comment(self, data: str) -> None:
        if self._area is not None:
            self._area[1].append(f"<!--{data}-->")

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._seen += 1
        if self._seen > MAX_TAGS:
            self.doc.cut = True
            return
        if self._area is not None:
            # What is in a text area is text, markup and all — to a browser,
            # and to a parser that knows as much. One that does not hands the
            # tags over here: they are put back as they were written.
            self._area[1].append(self.get_starttag_text() or f"<{tag}>")
            return
        a = {k.lower(): (v or "").strip() for k, v in attrs}
        conceals = _conceals(a)
        concealed = conceals or any(hides for _tag, hides in self._open)
        if tag not in _VOID and len(self._open) < _MAX_OPEN:
            self._open.append((tag, conceals))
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
            if tag == "select":
                self._close_select()  # one left open: a list is not inside a list
            if self._form is not None:
                if a.get("name"):
                    self._form.fields.append(a["name"])
                    self._form.inputs.append((a["name"], kind, a.get("value", "")))
                    if tag == "select":
                        self._select = (self._form, len(self._form.inputs) - 1)
                if kind == "password":
                    self._form.password = True
                submits = (
                    a.get("type", "submit").lower() == "submit"
                    if tag == "button"
                    else kind in ("submit", "image")
                )
                if submits and a.get("name") and self._form.submitter is None:
                    self._form.submitter = (a["name"], a.get("value", ""))
            if tag != "button" and kind not in _BUTTON_KINDS:
                if self._controls >= MAX_CONTROLS:
                    self.doc.cut = True
                    if self._form is not None:
                        self._form.cut = True
                else:
                    self._controls += 1
                    control = _control(tag, kind, a)
                    control.concealed = concealed and kind != "hidden"
                    if tag == "input":
                        # As written: a browser sends the spaces around it too.
                        written = (v or "" for k, v in attrs if k.lower() == "value")
                        control.value = next(written, "")
                    (self._form.controls if self._form is not None else self.doc.loose).append(
                        control
                    )
                    if tag == "select":
                        self._options = control
                    elif tag == "textarea":
                        self._area = (control, [])
                    if self._label is not None and not self._label[0]:
                        self._label[2].append(control)
        elif tag == "option":
            if self._select is not None and "value" in a:
                form, at = self._select
                name, kind, _ = form.inputs[at]
                form.inputs[at] = (name, kind, a["value"])
                self._select = None
            self._option_text = None
            self._choice = None
            # What the list sends is its first option, or the one the page
            # marks — whichever of its options that is, however many it has.
            if (
                self._options is not None
                and (not self._choices or "selected" in a)
                and len(self._choices) < _MAX_CHOICES
            ):
                # A browser sends nothing for an option the page disables.
                value = "" if "disabled" in a else a.get("value")
                self._choices.append(["selected" in a, value, []])
                if value is None:
                    self._choice = self._choices[-1]
            if self._options is not None and len(self._options.options) < MAX_OPTIONS:
                self._options.options.append(a.get("value", "")[:100])
                if "value" not in a:
                    # Sent as its text, which follows.
                    self._option_text = (self._options, len(self._options.options) - 1)
        if tag in _RESOURCE_ATTR and a.get(_RESOURCE_ATTR[tag]):
            self.doc.resources.append(Resource(tag, a[_RESOURCE_ATTR[tag]], a))

    def handle_data(self, data: str) -> None:
        if self._area is not None:
            self._area[1].append(data)
            return
        if self._choice is not None and sum(len(p) for p in self._choice[2]) < _MAX_CHOICE_TEXT:
            self._choice[2].append(data)
        if self._option_text is not None:
            control, at = self._option_text
            control.options[at] = _text(f"{control.options[at]} {data}", 100)
            return
        # A label's text, not the choices of a list written inside it.
        if (
            self._label is not None
            and self._options is None
            and sum(len(t) for t in self._label[1]) < MAX_CONTROL_TEXT
        ):
            self._label[1].append(data)

    def handle_endtag(self, tag: str) -> None:
        if self._area is not None and tag != "textarea":
            self._area[1].append(f"</{tag}>")
            return
        # Closed, and with it whatever was left open inside it.
        for at in range(len(self._open) - 1, -1, -1):
            if self._open[at][0] == tag:
                del self._open[at:]
                break
        if tag == "form":
            if self._form is not None:
                self._form.closed = True
            self._form = None
            self._close_select()
        elif tag == "option":
            self._option_text = None
            self._choice = None
        elif tag == "select":
            self._close_select()
        elif tag == "textarea":
            self._close_area()
        elif tag in ("body", "html"):
            self.doc.ended = True
        elif tag == "label" and self._label is not None:
            target, pieces, inside = self._label
            text = _text(" ".join(pieces))
            if text:
                if target:
                    self._label_for.setdefault(target, text)
                for control in inside:
                    control.label = control.label or text
            self._label = None

    def _close_select(self) -> None:
        """The list being read is done: what it sends is now known."""
        control = self._options
        if control is not None and self._choices:
            values = [
                (chosen, _text("".join(pieces), _MAX_CHOICE_TEXT) if value is None else value)
                for chosen, value, pieces in self._choices
            ]
            control.selected = [value for chosen, value in values if chosen]
            if control.multiple:
                control.value = control.selected[0] if control.selected else ""
            else:
                # The last one marked, as a browser has it; else the first.
                control.value = control.selected[-1] if control.selected else values[0][1]
                control.selected = [control.value]
        self._select = None
        self._options = None
        self._option_text = None
        self._choices = []
        self._choice = None

    def _close_area(self) -> None:
        if self._area is not None:
            control, pieces = self._area
            text = "".join(pieces)
            # A line break right after the start tag is not part of the text.
            control.value = text[1:] if text.startswith("\n") else text
            self._area = None

    def finish(self) -> None:
        """The document is at its end: a list or a text area still open was
        not read whole."""
        if self._options is not None or self._area is not None:
            self.doc.cut = True
            if self._form is not None:
                self._form.cut = True
        self._close_select()
        self._close_area()
        self.name_controls()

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
    except Exception:  # noqa: BLE001 — hostile or broken markup is expected input
        reader.doc.cut = True
    reader.finish()
    return reader.doc


def looks_like_html(content_type: str, body: str) -> bool:
    """Whether a response is an HTML document (by its type, or — when the server
    sent none — by how it starts)."""
    ctype = content_type.lower()
    if ctype:
        return "html" in ctype
    head = body[:256].lower()
    return "<html" in head or "<!doctype html" in head
