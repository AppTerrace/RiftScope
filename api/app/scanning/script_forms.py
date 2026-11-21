"""A form its page's script sends: what the request looks like, and how to
send it again with one field changed.

A single-page application's form has no address a browser would send it to:
a script takes the fields, builds a request — JSON, as often as not — and
sends that. The input tests (app/scanning/input_tests.py) send a form as a
browser would, and for such a form there is nothing to send.

So the scan's browser is asked once (app/scanning/render.py, ``capture``):
it fills the form with values the engine made, submits it, and hands back
the request the page's script *would* have sent — which is stopped there and
never leaves the browser. From then on the engine sends it itself, through
the scan's one client: once as captured, and once per test with one field
changed. What is here is the reading of that request and the rewriting of
its body; nothing in this module sends anything.

Where each field went is found by value, not by name: the engine typed a
value of its own into every field, and the place in the body that holds that
value is that field's place — whatever the script called it, and however
deep it put it. A field whose value is nowhere in the body (the script left
it out, or changed it on the way) cannot be tested, and is said so.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

# Methods a captured request may have: what a form's script sends to change
# something. (A GET is a link, and is the crawl's.)
METHODS = frozenset({"POST", "PUT", "PATCH"})
JSON, FORM = "json", "form"
# The most of a captured body that is read: a form's fields, not an upload.
MAX_BODY = 64_000
# Headers of the captured request that are sent again: what the page's own
# script added, which the application may ask for (a token it read from the
# page, the marker of a scripted request). Never the cookie — the session is
# the scan's to send — nor what belongs to the connection.
_KEPT_HEADERS = frozenset(
    {
        "accept",
        "authorization",
        "content-type",
        "x-requested-with",
        "x-csrf-token",
        "x-csrftoken",
        "x-xsrf-token",
        "csrf-token",
        "x-api-key",
    }
)

Path = tuple[Any, ...]  # keys and indexes from the body's root to a value


@dataclass
class Captured:
    """The request a form's script made when the form was submitted."""

    method: str
    url: str
    encoding: str  # JSON or FORM
    # The body as it was sent: a JSON document, or the pairs of a form body.
    template: Any
    headers: dict[str, str] = field(default_factory=dict)
    # Where each field's value is in the body, by the field's name.
    places: dict[str, Path] = field(default_factory=dict)

    @property
    def content_type(self) -> str:
        return "application/json" if self.encoding == JSON else "application/x-www-form-urlencoded"


def read(request: Any, origin: str) -> tuple[Captured | None, str]:
    """A captured request as the engine will send it again, or None and why
    it cannot. ``request`` is what the browser handed back (a dict: method,
    url, headers, body); ``origin`` the target's own, which is the only
    place a captured request is ever sent."""
    if not isinstance(request, dict):
        return None, "its script sent nothing when the form was submitted"
    method = str(request.get("method") or "").upper()
    url = str(request.get("url") or "")
    if method not in METHODS:
        return None, f"its script sends it by {method or 'no method'}, which is not tested"
    parts = urlsplit(url)
    if f"{parts.scheme}://{parts.netloc}".lower() != origin.lower():
        return None, "its script sends it to another site"
    body = request.get("body")
    if not isinstance(body, str) or not body.strip():
        return None, "its script sent a request without a body"
    if len(body) > MAX_BODY:
        return None, "its script sent more than a form's fields"
    headers = {
        str(k).lower(): str(v)
        for k, v in (request.get("headers") or {}).items()
        if isinstance(k, str) and isinstance(v, str) and k.lower() in _KEPT_HEADERS
    }
    kind = headers.get("content-type", "").split(";", 1)[0].strip().lower()
    template: Any
    if kind == "application/json" or (not kind and body.lstrip()[:1] in "{["):
        try:
            template = json.loads(body)
        except ValueError:
            return None, "its script sent a body that is not the JSON it says it is"
        if not isinstance(template, (dict, list)):
            return None, "its script sent a single value, not a form's fields"
        encoding = JSON
    elif kind in ("application/x-www-form-urlencoded", ""):
        template = parse_qsl(body, keep_blank_values=True)
        if not template:
            return None, "its script sent a body with no fields in it"
        encoding = FORM
    else:
        return None, f"its script sends it as {kind[:60]}, which is not tested"
    headers.pop("content-type", None)
    return Captured(method, url.split("#", 1)[0], encoding, template, headers), ""


def _same(held: Any, typed: str) -> bool:
    """Whether a value of the body is what was typed into a field: the text
    itself, or the number or the yes/no a script made of it."""
    if isinstance(held, bool):
        return typed.strip().lower() in (("true", "on", "1", "yes") if held else ("false", "0"))
    if isinstance(held, (int, float)):
        try:
            return Decimal(typed.strip()) == Decimal(str(held))
        except InvalidOperation:
            return False
    return isinstance(held, str) and held == typed


def _walk(value: Any, at: Path = ()) -> list[tuple[Path, Any]]:
    """Every value of a JSON document that is not itself a container."""
    if isinstance(value, dict):
        return [found for k, v in value.items() for found in _walk(v, (*at, k))]
    if isinstance(value, list):
        return [found for i, v in enumerate(value[:200]) for found in _walk(v, (*at, i))]
    return [(at, value)]


def place(captured: Captured, typed: dict[str, str]) -> list[str]:
    """Find where each field went: ``typed`` is what was put into each field
    before the form was submitted, by name. Fills ``captured.places`` and
    returns the names that were not found.

    A field is found by its value; where two fields were given the same
    value (two boxes left unticked), by its name as well."""
    lost: list[str] = []
    if captured.encoding == JSON:
        leaves = _walk(captured.template)
    else:
        leaves = [((i,), v) for i, (_k, v) in enumerate(captured.template)]

    def name_of(path: Path) -> str:
        if captured.encoding == FORM:
            return str(captured.template[path[0]][0])
        return str(next((p for p in reversed(path) if isinstance(p, str)), ""))

    taken: set[Path] = set()
    for name, value in typed.items():
        holding = [path for path, held in leaves if path not in taken and _same(held, value)]
        named = [path for path in holding if name_of(path).lower() == name.lower()]
        chosen = named[0] if named else (holding[0] if len(holding) == 1 else None)
        if chosen is None:
            lost.append(name)
            continue
        taken.add(chosen)
        captured.places[name] = chosen
    return lost


def _as_held(held: Any, value: str) -> Any:
    """``value`` as the script would have sent it where it sent ``held``: a
    number where it sent a number and the value is one, a yes or no where it
    sent one — and otherwise the text, which is what a field holds. (A text
    where the application expects a number is itself worth sending.)"""
    if isinstance(held, bool):
        low = value.strip().lower()
        if low in ("true", "on", "1", "yes"):
            return True
        if low in ("false", "off", "0", "no", ""):
            return False
        return value
    if isinstance(held, (int, float)):
        try:
            number = Decimal(value.strip())
        except InvalidOperation:
            return value
        if number.is_finite() and abs(number) < Decimal(10) ** 15:
            return int(number) if number == number.to_integral_value() else float(number)
        return value  # past what a script's number holds: sent as written
    return value


def _put(document: Any, path: Path, value: Any) -> Any:
    """A copy of ``document`` with ``value`` at ``path``."""
    if not path:
        return value
    head, rest = path[0], path[1:]
    if isinstance(document, dict):
        return {k: (_put(v, rest, value) if k == head else v) for k, v in document.items()}
    if isinstance(document, list):
        return [(_put(v, rest, value) if i == head else v) for i, v in enumerate(document)]
    return document


def _get(document: Any, path: Path) -> Any:
    for step in path:
        document = document[step]
    return document


def body(captured: Captured, fields: list[tuple[str, str]]) -> bytes:
    """The captured body with each of ``fields`` in its place. A field the
    body has a place for and ``fields`` does not name is taken out of the
    body — what a browser does with a box that is not ticked. Fields the
    body has no place for are not added: the script did not send them."""
    values: dict[str, list[str]] = {}
    for name, value in fields:
        values.setdefault(name, []).append(value)
    if captured.encoding == FORM:
        pairs: list[tuple[str, str]] = []
        index_of = {path[0]: name for name, path in captured.places.items()}
        for i, (key, held) in enumerate(captured.template):
            field_name = index_of.get(i)
            if field_name is None:
                pairs.append((key, held))
            else:
                pairs.extend((key, v) for v in values.get(field_name, ()))
        return urlencode(pairs).encode()
    document = captured.template
    # Taken out last, so that the places of the others still hold.
    gone = [path for name, path in captured.places.items() if name not in values]
    for name, path in captured.places.items():
        if name not in values:
            continue
        given = values[name]
        held = _get(captured.template, path)
        new: Any = (
            [_as_held(held, v) for v in given] if len(given) > 1 else _as_held(held, given[0])
        )
        document = _put(document, path, new)
    for path in sorted(gone, key=len, reverse=True):
        document = _drop(document, path)
    return json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode()


def _drop(document: Any, path: Path) -> Any:
    """A copy of ``document`` without what is at ``path`` (an item of a list
    becomes null: the others keep their places)."""
    head, rest = path[0], path[1:]
    if isinstance(document, dict):
        if not rest:
            return {k: v for k, v in document.items() if k != head}
        return {k: (_drop(v, rest) if k == head else v) for k, v in document.items()}
    if isinstance(document, list):
        return [
            (None if not rest else _drop(v, rest)) if i == head else v
            for i, v in enumerate(document)
        ]
    return document
