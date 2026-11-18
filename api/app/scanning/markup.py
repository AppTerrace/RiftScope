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


@dataclass
class Document:
    links: list[str] = field(default_factory=list)  # <a href>, <area href>
    forms: list[Form] = field(default_factory=list)
    resources: list[Resource] = field(default_factory=list)
    base_href: str = ""
    # <meta http-equiv="…" content="…">, by the lower-cased http-equiv name:
    # what the page says in place of a response header.
    http_equiv: dict[str, str] = field(default_factory=dict)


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


class _Reader(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.doc = Document()
        self._form: Form | None = None
        # The select whose first option is still to come: where it is in its
        # form's inputs.
        self._select: tuple[Form, int] | None = None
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
        elif tag in _FIELD_TAGS and self._form is not None:
            kind = (a.get("type", "").lower() or "text") if tag == "input" else tag
            if a.get("name"):
                self._form.fields.append(a["name"])
                self._form.inputs.append((a["name"], kind, a.get("value", "")))
                if tag == "select":
                    self._select = (self._form, len(self._form.inputs) - 1)
            if kind == "password":
                self._form.password = True
        elif tag == "option" and self._select is not None and "value" in a:
            form, at = self._select
            name, kind, _ = form.inputs[at]
            form.inputs[at] = (name, kind, a["value"])
            self._select = None
        if tag in _RESOURCE_ATTR and a.get(_RESOURCE_ATTR[tag]):
            self.doc.resources.append(Resource(tag, a[_RESOURCE_ATTR[tag]], a))

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._form = None
            self._select = None
        elif tag == "select":
            self._select = None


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
    return reader.doc


def looks_like_html(content_type: str, body: str) -> bool:
    """Whether a response is an HTML document (by its type, or — when the server
    sent none — by how it starts)."""
    ctype = content_type.lower()
    if ctype:
        return "html" in ctype
    head = body[:256].lower()
    return "<html" in head or "<!doctype html" in head
