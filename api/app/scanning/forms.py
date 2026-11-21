"""A form as its page has it, and as a browser sends it.

What the checks that send forms share — the input tests
(app/scanning/input_tests.py) and the destructive classes
(app/scanning/attacks.py): which of a form's controls a browser sends and
with what — the value the page wrote, the box it ticked, the option it shows
as chosen, the text in a text area — and what goes with the request: the
cookies its page set, the page it is sent from, the site it is sent from,
the page's encoding.

Sent any other way, a form is not the form. An application that guards its
forms against requests forged from other sites refuses one that names no
``Origin`` before it reads a field; one that hides a field to catch robots
discards whatever fills it in; and a form sent with every box ticked and
every list at its first option changes more than the field a check is about.

Nothing here sends anything, and nothing makes up a value: what goes into a
field its page leaves empty is the business of the check that sends it.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from urllib.parse import urlencode, urlsplit, urlunsplit

from app.scanning import markup
from app.scanning.transport import ScopedResponse, body_encoding

FORM_TYPE = "application/x-www-form-urlencoded"
# The controls that are ticked or chosen, not typed into.
CHOICES = frozenset({"checkbox", "radio"})


@dataclass
class Item:
    """One control of a form as its page has it now."""

    control: markup.Control
    # What a browser sends for it as the page stands — one value, or each
    # option chosen in a list that takes several — and whether it sends
    # anything at all: not for a box that is not ticked, nor for such a list
    # with nothing chosen.
    values: list[str]
    on: bool = True


def lines(text: str) -> str:
    """A text area's text as a browser sends it: its line breaks as CR LF."""
    return text.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\r\n")


def items(form: markup.Form) -> list[Item]:
    """The controls of ``form`` a browser sends, in page order, each as the
    page has it now. Not one without a name, nor one the page disables — a
    browser sends nothing for those — nor a file, which is not sent as a
    field. The button a form is sent with is ``form.submitter``."""
    out: list[Item] = []
    for c in form.controls:
        if not c.name or c.disabled or c.kind == "file":
            continue
        if c.kind in CHOICES:
            out.append(Item(c, [c.value or "on"], c.checked))
        elif c.tag == "select" and c.multiple:
            out.append(Item(c, list(c.selected), bool(c.selected)))
        elif c.tag == "textarea":
            out.append(Item(c, [lines(c.value)]))
        else:
            out.append(Item(c, [c.value]))
    return out


# What a box is called that a visitor ticks to be let through at all: the
# page's terms, in the languages a refusal is read in.
_CONSENT = re.compile(
    r"agree|accept|terms|consent|privacy|polic[yi]|gdpr|\btos\b|setuju|syarat|ketentuan|"
    r"conditions|akzeptier|zustimm|acepto|aceito|accepte|acuerdo",
    re.I,
)


def consent(control: markup.Control) -> bool:
    """Whether a box is the consent to its page's terms: the one box a
    visitor ticks who wants the form taken at all."""
    return _CONSENT.search(f"{control.name} {control.id} {control.label}") is not None


def pages_own(control: markup.Control, conceal: frozenset[str] = frozenset()) -> bool:
    """Whether a field is the page's, not its visitor's, to fill in: a hidden
    one, a read-only one, one the page keeps from its visitor (``conceal``
    names those a browser showed to be kept back, beside what the markup
    says). A visitor leaves it as it is — and a field made to catch robots is
    exactly this."""
    return (
        control.kind == "hidden" or control.concealed or control.readonly or control.name in conceal
    )


def header_safe(value: str) -> bool:
    return bool(value) and all(32 < ord(c) < 127 for c in value)


def cookie_pairs(resp: ScopedResponse | None) -> dict[str, str]:
    """The cookies an answer set, by name."""
    pairs: dict[str, str] = {}
    if resp is None:
        return pairs
    for line in resp.headers.get("set-cookie", "").split("\n")[:50]:
        name, sep, value = line.split(";", 1)[0].strip().partition("=")
        if sep and name and header_safe(name) and all(32 < ord(c) < 127 for c in value):
            pairs[name] = value
    return pairs


def sent_from(page: str, *, post: bool) -> dict[str, str]:
    """The headers that say where a request comes from, as a browser writes
    them for one made from ``page``: the page (``Referer``) and — with a
    request that changes something — its site (``Origin``). Without them an
    application that guards against requests forged from other sites refuses
    the request before it reads it. Empty for an address that cannot be
    written as a header."""
    try:
        parts = urlsplit(page)
        scheme = parts.scheme.lower()
        host = parts.hostname or ""
        if ":" in host:
            host = f"[{host}]"
        # Without the port a scheme implies, and without a user name: as a
        # browser writes the site a request comes from.
        if parts.port and parts.port != {"http": 80, "https": 443}.get(scheme):
            host = f"{host}:{parts.port}"
        site = f"{scheme}://{host}"
        referer = urlunsplit((scheme, host, parts.path or "/", parts.query, ""))
    except ValueError:
        return {}
    if scheme not in ("http", "https") or not host:
        return {}
    headers: dict[str, str] = {}
    if header_safe(referer):
        headers["Referer"] = referer
    if post and header_safe(site):
        headers["Origin"] = site
    return headers


def browser_headers(
    page: str,
    cookies: Mapping[str, str] | None = None,
    *,
    post: bool,
    content_type: str = FORM_TYPE,
) -> dict[str, str]:
    """The headers a browser sends with a form on ``page``: how its fields
    are written (with a POST), the cookies its page set, and where the
    request comes from (:func:`sent_from`)."""
    headers: dict[str, str] = {}
    if post:
        headers["Content-Type"] = content_type
    if cookies:
        headers["Cookie"] = "; ".join(f"{name}={value}" for name, value in cookies.items())
    headers.update(sent_from(page, post=post))
    return headers


def page_charset(resp: ScopedResponse | None) -> str:
    """The encoding a browser sends a form on this page in: the page's own
    (the one its body was read with), UTF-8 for a page in any of Unicode's."""
    if resp is None:
        return "utf-8"
    name = body_encoding(resp.headers)
    return "utf-8" if name.startswith(("utf", "ascii")) else name


def encoded(fields: Iterable[tuple[str, str]], charset: str = "utf-8") -> str:
    """The fields as a browser writes them: in the encoding of the form's
    page, a character that encoding lacks as a numeric reference."""
    return urlencode(list(fields), encoding=charset, errors="xmlcharrefreplace")
