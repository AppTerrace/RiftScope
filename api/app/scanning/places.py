"""One list of places: every spot of the target a value can be put in.

A tester does not think in "links", "forms" and "functions". They think of
*places*: this query parameter, that field of a JSON body, the id in this
path, a header the application reads, a cookie it set. What can be tried at a
place does not depend on how the place was found.

The scan found them in five ways, and each way had its own type and its own
request builder — a parameter of a page (``attacks.Point``), a parameter of a
function (``api_attacks.ApiPoint``), a field of a function's body
(``api_attacks.BodyPoint``), the names a crawl saw on a page, the calls the
browser saw. A test written for one kind did not reach the others: the
read-only probes asked about query parameters and nothing else, so a value
that an application takes from its path, from ``Referer`` or from a cookie
was never asked about.

Here they are one thing:

``Place``
    Where a value goes (:attr:`Place.kind`: a query parameter, a form field,
    a JSON field, a path segment, a request header, a cookie, a multipart
    field), under what name, at which address, by which method; a value it is
    known to take (``sample``); what is sent beside it; where it was learned
    (``source``); and whether sending it changes something on the target.
    ``send`` puts one value there and sends the request through the scan's
    client — the one door, so scope, the excluded paths, the budget, the rate
    and the non-destructive rule are what they are for every other request.

    A place answers to what the injection routines ask of a point
    (``value``, ``send``, ``name``, ``path``, ``where()``): what tests a form
    field tests a header.

``Places``
    The places of one run, each kept once (by method, kind of page, kind of
    place and name), up to a cap. A run fills it from what it has: the pages
    of the crawl, the forms on them, the calls the browser saw, the approved
    functions. What is stored with the scan (``scans.places``) is its
    *shape*: no value of a parameter, a field or a cookie is kept, only what
    kind of thing was seen there — as the input inventory keeps none.

Nothing here decides what is sent to a place: a place says where, a test says
what, and the gate, the plan and the two keys say whether.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit

from app.scanning import forms
from app.scanning.crawl import path_template
from app.scanning.transport import (
    EgressDenied,
    NonDestructiveViolation,
    RequestFailed,
)

if TYPE_CHECKING:
    from app.scanning.transport import ScopedHttpClient, ScopedResponse

# ── kinds: where in a request the value goes ─────────────────────────────────
QUERY = "query"
FORM = "form"  # a field of a body sent as application/x-www-form-urlencoded
JSON = "json"  # a field of a JSON body, named by its path in the document
PATH = "path"  # a segment of the address's path, named by its position
HEADER = "header"
COOKIE = "cookie"
MULTIPART = "multipart"  # a text field of a multipart/form-data body
# A body as a whole, sent under the media type it was seen or stated with: a
# document whose fields are not known one by one (an XML body). The value put
# there is the whole document.
BODY = "body"

KINDS = (QUERY, FORM, JSON, PATH, HEADER, COOKIE, MULTIPART, BODY)
LABEL = {
    BODY: "request body",
    QUERY: "query parameter",
    FORM: "form field",
    JSON: "JSON field",
    PATH: "path segment",
    HEADER: "request header",
    COOKIE: "cookie",
    MULTIPART: "multipart field",
}
# The kinds the read-only probes did not reach before there were places.
BEYOND_THE_QUERY = frozenset({PATH, HEADER, COOKIE})

# ── sources: how the place was learned ───────────────────────────────────────
CRAWL = "crawl"  # an address the crawl read, or a link or a form on it
BROWSER = "browser"  # a call the scan's browser saw a page's script make
FUNCTION = "function"  # an approved function of the Function Catalog
SCRIPT = "script"  # an address read out of a script file
ANSWER = "answer"  # something an answer of the target held (a cookie it set)

# How many places one run keeps. A site shows the same search box on every
# page: it is one place. The cap is met by sites with a great many forms and
# functions, and the list then says it was cut short.
MAX_PLACES = 800

_WRITES = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_FORM_TYPE = {"Content-Type": "application/x-www-form-urlencoded"}
_JSON_TYPE = {"Content-Type": "application/json"}
_BOUNDARY = "----riftscope7MA4YWxkTrZu0gW"

# The request headers an application is most often found reading: where the
# visitor came from, the address a proxy says they have, what they browse with.
PROBED_HEADERS = ("Referer", "X-Forwarded-For", "User-Agent")

# A cookie that is the session, or guards it: written into, the application
# signs the visitor out or refuses the request before it reads anything else.
_SESSION_COOKIE = re.compile(
    r"sess|sid$|^sid|auth|token|jwt|csrf|xsrf|remember|login|^connect\.|^__host-|^__secure-",
    re.I,
)
# A path segment that holds a value rather than names a kind of page: a
# number, a UUID, a long hexadecimal or mixed id…
_VALUE_SEGMENT = re.compile(
    r"^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{12,}"
    r"|(?=[^/]*\d)(?=[^/]*[A-Za-z])[A-Za-z0-9_-]{10,})$",
    re.I,
)
# …or names a file the application looks up (``/download/report.pdf``): not
# what the page itself is made of.
_FILE_SEGMENT = re.compile(
    r"^[^/]+\.(?:pdf|txt|csv|log|xml|json|ya?ml|md|docx?|xlsx?|zip|bak)$", re.I
)
_STATIC = re.compile(
    r"\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|mp[34]|webm)$", re.I
)
# Path segments a place is made of, per address.
MAX_PATH_PLACES_PER_URL = 2


@dataclass(frozen=True)
class Request:
    """One request as it goes to the client: what ``Place.request`` builds."""

    method: str
    url: str
    headers: dict[str, str]
    body: bytes | None = None


@dataclass(frozen=True)
class Place:
    """One spot a value can be put in."""

    method: str  # GET, POST, …
    # The address. For a query parameter, without its query (``fields`` bring
    # it); for every other kind, as it is asked when nothing is under test.
    url: str
    kind: str  # one of KINDS
    # What the value goes under: a parameter's, field's, header's or cookie's
    # name; for a JSON field its path in the document ("user.address.city",
    # "items.0.qty"); for a path segment its position ("#2": the third).
    name: str
    # A value the place is known to take: what the address, the page or the
    # specification had there. In memory only — never stored (see ``shape``).
    sample: str = ""
    # What is sent beside it, as it is sent when nothing is under test: every
    # parameter of the query, every field of the form, every cookie.
    fields: tuple[tuple[str, str], ...] = ()
    # For a JSON field: the whole document, as text.
    body: str = ""
    source: str = CRAWL
    # The page it was found on: what a browser names as where the request
    # comes from. And the encoding a form on that page is sent in.
    page: str = ""
    charset: str = "utf-8"
    # A ``Cookie`` header that goes with the request (the cookies its page
    # came with: an anonymous scan keeps no session of its own).
    cookie: str = ""
    # Whether sending it changes something on the target. Never for a GET
    # that names no action; always for a POST, PUT, PATCH or DELETE unless a
    # person marked the function as one that only reads.
    changes_state: bool = False
    # The approved function it belongs to, where it does.
    function_id: str = ""
    # What a person said the place is for, where one did ("prompt": the text
    # a function that takes a prompt reads it from). Not stored.
    purpose: str = ""

    # ── what the injection routines ask of a point ───────────────────────────

    @property
    def value(self) -> str:
        return self.sample

    @property
    def path(self) -> str:
        return urlsplit(self.url).path or "/"

    def where(self) -> str:
        """Where it is, as a finding's evidence names it."""
        if self.kind in (QUERY, FORM):
            return f"{self.method} {self.path}"
        return f"{self.method} {self.path} ({LABEL[self.kind]})"

    @property
    def shown_name(self) -> str:
        """Its name as a finding shows it: a segment by what it holds."""
        if self.kind == PATH:
            return f"path segment {int(self.name[1:]) + 1}"
        return self.name

    @property
    def key(self) -> tuple[str, str, str, str]:
        """What makes it one place: ``/orders/17`` and ``/orders/18`` are the
        same kind of page, and their id the same place."""
        return (self.method, path_template(self.path), self.kind, self.name)

    # ── sending ──────────────────────────────────────────────────────────────

    def request(self, value: str) -> Request:
        """The request that puts ``value`` at this place and everything else
        as it is sent unattacked."""
        post = self.method != "GET"
        headers: dict[str, str] = {"Cookie": self.cookie} if self.cookie else {}
        if self.page:
            headers.update(forms.sent_from(self.page, post=post))
        if self.kind in (QUERY, FORM):
            sent = forms.encoded(
                [(n, value if n == self.name else v) for n, v in self.fields], self.charset
            )
            if self.kind == QUERY:
                return Request(self.method, f"{self.url}?{sent}", headers)
            return Request(self.method, self.url, {**_FORM_TYPE, **headers}, sent.encode())
        if self.kind == JSON:
            document = _put(json.loads(self.body or "{}"), _json_path(self.name), value)
            return Request(
                self.method,
                self.url,
                {**_JSON_TYPE, **headers},
                json.dumps(document, separators=(",", ":")).encode(),
            )
        if self.kind == MULTIPART:
            return Request(
                self.method,
                self.url,
                {"Content-Type": f"multipart/form-data; boundary={_BOUNDARY}", **headers},
                _multipart([(n, value if n == self.name else v) for n, v in self.fields]),
            )
        if self.kind == BODY:
            # The whole document, under the media type the place is named by.
            return Request(
                self.method,
                self.url,
                {"Content-Type": self.name, **headers},
                value.encode("utf-8", "replace"),
            )
        if self.kind == PATH:
            return Request(self.method, _with_segment(self.url, int(self.name[1:]), value), headers)
        if self.kind == HEADER:
            return Request(self.method, self.url, {**headers, self.name: self._header(value)})
        if self.kind == COOKIE:
            pairs = [(n, value if n == self.name else v) for n, v in self.fields]
            sent = "; ".join(f"{n}={_cookie_value(v)}" for n, v in pairs)
            return Request(self.method, self.url, {**headers, "Cookie": sent})
        raise ValueError(f"no such kind of place: {self.kind}")

    def _header(self, value: str) -> str:
        # A header is one line. And a scan says who it is in its User-Agent
        # whatever it writes behind that: an operator who lets the scan
        # through by that name goes on letting it through.
        value = re.sub(r"[\r\n\x00]+", " ", value)
        if self.name.lower() == "user-agent" and self.sample and not value.startswith(self.sample):
            return f"{self.sample} {value}"
        return value

    def send(
        self, client: ScopedHttpClient, value: str, *, anonymous: bool = False
    ) -> ScopedResponse | None:
        """Put ``value`` there and send it: the answer, or None when the
        request was refused (scope, an excluded path, the non-destructive
        rule) or went unanswered. A halt and a spent budget are not caught."""
        try:
            asked = self.request(value)
            return client.request(
                asked.method, asked.url, asked.headers or None, body=asked.body, anonymous=anonymous
            )
        except (EgressDenied, RequestFailed, NonDestructiveViolation, ValueError):
            return None

    # ── storing ──────────────────────────────────────────────────────────────

    def shape(self, masked: Any = None) -> dict[str, Any]:
        """What is kept of it with the scan: where it is and what kind of
        value was seen there — never the value, never a field's or a cookie's
        value beside it, never a body."""
        mask = masked or (lambda text: text)
        return {
            "method": self.method,
            "path": mask(path_template(self.path)),
            "kind": self.kind,
            "name": mask(self.shown_name),
            "holds": value_shape(self.sample),
            "source": self.source,
            "changes_state": self.changes_state,
            **({"function_id": self.function_id} if self.function_id else {}),
        }


# ── values and documents ─────────────────────────────────────────────────────


def value_shape(value: str) -> str:
    """The kind of thing a value is — what is kept of it."""
    if value == "":
        return "nothing"
    if re.fullmatch(r"-?\d+", value):
        return "a whole number"
    if re.fullmatch(r"-?\d+\.\d+", value):
        return "a number"
    if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", value, re.I):
        return "a UUID"
    if re.fullmatch(r"(?:true|false)", value, re.I):
        return "true or false"
    if re.match(r"^(?:[a-z][a-z0-9+.-]*:)?//", value, re.I):
        return "an address"
    if "@" in value and re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value):
        return "an e-mail address"
    if re.search(r"[/\\]|\.[A-Za-z0-9]{2,5}$", value):
        return "a path or a file name"
    if len(value) >= 20 and re.fullmatch(r"[A-Za-z0-9+/=_.-]+", value):
        return "something made by a generator"
    return "a word" if re.fullmatch(r"\S+", value) else "text"


def _json_path(name: str) -> tuple[str | int, ...]:
    return tuple(int(part) if part.isdigit() else part for part in name.split(".") if part != "")


def _put(document: Any, path: tuple[str | int, ...], value: Any) -> Any:
    """``document`` with ``value`` at ``path``; the rest as it was."""
    if not path:
        return value
    head, rest = path[0], path[1:]
    if isinstance(document, list) and isinstance(head, int) and 0 <= head < len(document):
        return [*document[:head], _put(document[head], rest, value), *document[head + 1 :]]
    if isinstance(document, dict):
        key = str(head)
        return {**document, key: _put(document.get(key), rest, value)}
    return document


def _leaves(document: Any, at: tuple[str, ...] = (), depth: int = 0) -> Iterator[tuple[str, Any]]:
    """The fields of a JSON document that hold a value, by their path."""
    if depth > 6:
        return
    if isinstance(document, dict):
        for key, held in document.items():
            if isinstance(key, str) and key and "." not in key and not key.isdigit():
                yield from _leaves(held, (*at, key), depth + 1)
    elif isinstance(document, list):
        # The first of a list stands for all of them.
        if document:
            yield from _leaves(document[0], (*at, "0"), depth + 1)
    elif at:
        yield ".".join(at), document


def _multipart(fields: list[tuple[str, str]]) -> bytes:
    parts = []
    for name, value in fields:
        safe = name.replace('"', "%22").replace("\r", "").replace("\n", "")
        parts.append(
            f'--{_BOUNDARY}\r\nContent-Disposition: form-data; name="{safe}"\r\n\r\n{value}\r\n'
        )
    return ("".join(parts) + f"--{_BOUNDARY}--\r\n").encode("utf-8", "replace")


def _cookie_value(value: str) -> str:
    # As it would stand in a Cookie header: what cannot, percent-encoded.
    return quote(value, safe="!#$&'()*+-./:<=>?@[]^_`{|}~")


def _segments(url: str) -> list[str]:
    return [s for s in (urlsplit(url).path or "/").split("/")[1:]]


def _with_segment(url: str, index: int, value: str) -> str:
    parts = urlsplit(url)
    segments = (parts.path or "/").split("/")[1:]
    if not 0 <= index < len(segments):
        raise ValueError("no such path segment")
    segments[index] = quote(value, safe="")
    return urlunsplit((parts.scheme, parts.netloc, "/" + "/".join(segments), parts.query, ""))


def _plain(url: str) -> str:
    """``url`` without its fragment."""
    return url.split("#", 1)[0]


# ── builders: places out of what a run has ───────────────────────────────────


def of_address(
    url: str, *, source: str = CRAWL, page: str = "", cookie: str = "", names: Iterable[str] = ()
) -> list[Place]:
    """The query parameters of one address: those it carries, and ``names``
    it is known to take (a GET form's fields, a crawl's) with nothing in
    them yet."""
    try:
        parts = urlsplit(url)
        own = parse_qsl(parts.query, keep_blank_values=True)
    except ValueError:
        return []
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return []
    fields = list(own)
    have = {n for n, _ in fields}
    for name in names:
        if name and name not in have:
            have.add(name)
            fields.append((name, ""))
    bare = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))
    return [
        Place(
            "GET", bare, QUERY, name, value, tuple(fields), source=source, page=page, cookie=cookie
        )
        for name, value in dict(fields).items()
    ]


def of_path(url: str, *, source: str = CRAWL, page: str = "") -> list[Place]:
    """The segments of an address's path that hold a value: an id, a file
    the application looks up. The last ones first; a few an address."""
    plain = _plain(url)
    segments = _segments(plain)
    if not segments or _STATIC.search(segments[-1] or ""):
        return []
    found: list[Place] = []
    for index in range(len(segments) - 1, -1, -1):
        segment = segments[index]
        if not segment:
            continue
        last = index == len(segments) - 1
        if _VALUE_SEGMENT.match(segment) or (last and _FILE_SEGMENT.match(segment)):
            found.append(Place("GET", plain, PATH, f"#{index}", segment, source=source, page=page))
        if len(found) >= MAX_PATH_PLACES_PER_URL:
            break
    return found


def of_headers(url: str, *, user_agent: str = "", source: str = CRAWL) -> list[Place]:
    """The request headers an application is most often found reading, as
    places of one address."""
    plain = _plain(url)
    samples = {"Referer": plain, "X-Forwarded-For": "", "User-Agent": user_agent}
    return [
        Place("GET", plain, HEADER, name, samples[name], source=source) for name in PROBED_HEADERS
    ]


def cookie_pairs(set_cookie: str) -> list[tuple[str, str]]:
    """The cookies an answer set, by name: as ``attacks._cookies`` reads them."""
    pairs: list[tuple[str, str]] = []
    for line in (set_cookie or "").split("\n"):
        pair = line.split(";", 1)[0].strip()
        if "=" in pair and all(32 < ord(c) < 127 for c in pair):
            name, value = pair.split("=", 1)
            if name and name not in {n for n, _ in pairs}:
                pairs.append((name, value))
    return pairs


def of_cookies(url: str, set_cookie: str, *, session_names: Iterable[str] = ()) -> list[Place]:
    """The cookies an answer of ``url`` set that are not the session, as
    places of that address: each sent back with the others as they were."""
    pairs = cookie_pairs(set_cookie)
    if not pairs:
        return []
    mine = {name.lower() for name in session_names}
    plain = _plain(url)
    return [
        Place("GET", plain, COOKIE, name, value, tuple(pairs), source=ANSWER)
        for name, value in pairs
        if name.lower() not in mine and not _SESSION_COOKIE.search(name)
    ]


def of_json(
    method: str,
    url: str,
    document: Any,
    *,
    source: str = BROWSER,
    page: str = "",
    changes_state: bool | None = None,
    function_id: str = "",
    most: int = 12,
) -> list[Place]:
    """The fields of a JSON body that hold text or a number, as places of
    the request that sends it."""
    if not isinstance(document, (dict, list)):
        return []
    body = json.dumps(document, separators=(",", ":"))
    writes = method.upper() in _WRITES if changes_state is None else changes_state
    found: list[Place] = []
    for name, held in _leaves(document):
        if isinstance(held, bool) or held is None or not isinstance(held, (str, int, float)):
            continue
        found.append(
            Place(
                method.upper(),
                _plain(url),
                JSON,
                name,
                str(held),
                body=body,
                source=source,
                page=page,
                changes_state=writes,
                function_id=function_id,
            )
        )
        if len(found) >= most:
            break
    return found


def of_function(fn: Any, base_url: str, sample: Any) -> list[Place]:
    """The parameters of an approved function that is read (GET): each
    placeholder of its path — as the segment it stands in, with a value of
    its kind in it — and each query parameter its specification names.
    ``sample(name)`` gives a value of the kind a parameter of that name takes
    (``api_attacks.sample``). A function that writes has none here: what it
    takes is in its body, and sending one changes something."""
    if fn.method != "GET":
        return []
    filled = fn.url(base_url)
    plain = filled.split("?", 1)[0]
    found: list[Place] = []
    base_segments = len([s for s in urlsplit(base_url.rstrip("/")).path.split("/")[1:] if s])
    for index, segment in enumerate(fn.path.strip("/").split("/")):
        if segment.startswith("{") and segment.endswith("}"):
            found.append(
                Place(
                    "GET",
                    plain,
                    PATH,
                    f"#{base_segments + index}",
                    sample(segment[1:-1]),
                    source=FUNCTION,
                    function_id=fn.function_id,
                )
            )
    for place in of_address(filled, source=FUNCTION):
        found.append(replace(place, function_id=fn.function_id))
    return found


def of_body(method: str, url: str, content_type: str, body: str, *, page: str = "") -> list[Place]:
    """The fields of a body a page's script was seen to send — a JSON
    document, or a form — as places of that request. Sending one does what
    the script's request does: these are never a read-only scan's."""
    kind = content_type.split(";", 1)[0].strip().lower()
    if kind == "application/json":
        try:
            document = json.loads(body)
        except ValueError:
            return []
        return of_json(method, url, document, source=BROWSER, page=page)
    if kind == "application/x-www-form-urlencoded":
        try:
            fields = parse_qsl(body, keep_blank_values=True)
        except ValueError:
            return []
        return [
            Place(
                method.upper(),
                _plain(url),
                FORM,
                name,
                value,
                tuple(fields),
                source=BROWSER,
                page=page,
                changes_state=True,
            )
            for name, value in dict(fields).items()
        ][:12]
    return []


# The media types a body is sent whole under.
_XML_MEDIA = re.compile(r"^(?:application|text)/(?:[\w.+-]*\+)?xml$")
_JSON_MEDIA = re.compile(r"^application/(?:[\w.+-]*\+)?json$")


def is_xml(content_type: str) -> bool:
    """Whether a content type says the body is an XML document."""
    return bool(_XML_MEDIA.match(content_type.split(";", 1)[0].strip().lower()))


def is_json(content_type: str) -> bool:
    return bool(_JSON_MEDIA.match(content_type.split(";", 1)[0].strip().lower()))


def of_whole_body(
    method: str,
    url: str,
    content_type: str,
    body: str = "",
    *,
    source: str = BROWSER,
    page: str = "",
    function_id: str = "",
) -> list[Place]:
    """A body as one place: an XML document, or a JSON object — what a test
    that changes the document itself is sent to, not one of its fields.
    Sending it does what the request does: never a read-only scan's. None for
    any other kind of body, and none for a method that sends no body."""
    kind = content_type.split(";", 1)[0].strip().lower()
    if method.upper() not in ("POST", "PUT", "PATCH") or not (is_xml(kind) or is_json(kind)):
        return []
    if is_json(kind):
        try:
            if not isinstance(json.loads(body), dict):
                return []
        except ValueError:
            return []
    return [
        Place(
            method.upper(),
            _plain(url),
            BODY,
            kind,
            body,
            source=source,
            page=page,
            changes_state=True,
            function_id=function_id,
        )
    ]


def of_point(point: Any, *, source: str = CRAWL) -> Place:
    """An ``attacks.Point`` — a parameter of a page or a field of its form —
    as a place. It sends, byte for byte, what the point sends."""
    get = point.method == "GET"
    return Place(
        point.method,
        point.url,
        QUERY if get else FORM,
        point.name,
        point.value,
        tuple(point.fields),
        source=source,
        page=point.page,
        charset=point.charset,
        cookie=point.cookie,
        changes_state=not get,
    )


# ── the list of one run ──────────────────────────────────────────────────────


class Places:
    """The places of one run, each kept once."""

    def __init__(self, most: int = MAX_PLACES) -> None:
        self._most = most
        self._kept: dict[tuple[str, str, str, str], Place] = {}
        self.left_out = 0  # past the cap

    def add(self, place: Place) -> bool:
        """Keep ``place`` unless it is already here. A place first seen with
        nothing in it takes the value a later sighting has."""
        held = self._kept.get(place.key)
        if held is not None:
            if not held.sample and place.sample:
                self._kept[place.key] = replace(held, sample=place.sample, fields=place.fields)
            return False
        if len(self._kept) >= self._most:
            self.left_out += 1
            return False
        self._kept[place.key] = place
        return True

    def extend(self, places: Iterable[Place]) -> int:
        return sum(1 for place in places if self.add(place))

    def __iter__(self) -> Iterator[Place]:
        return iter(self._kept.values())

    def __len__(self) -> int:
        return len(self._kept)

    def of_kind(self, *kinds: str) -> list[Place]:
        return [p for p in self._kept.values() if p.kind in kinds]

    def counts(self) -> dict[str, int]:
        """How many of each kind: what a scan's coverage carries."""
        out: dict[str, int] = {}
        for place in self._kept.values():
            out[place.kind] = out.get(place.kind, 0) + 1
        return out

    def document(self, masked: Any = None) -> dict[str, Any] | None:
        """What a scan stores of its places: their shape. None when it has none."""
        if not self._kept:
            return None
        return {
            "places": [p.shape(masked) for p in self._kept.values()],
            "by_kind": self.counts(),
            "left_out": self.left_out,
        }


def count(document: Any) -> int:
    """How many places a stored document holds."""
    places = document.get("places") if isinstance(document, dict) else None
    return len(places) if isinstance(places, list) else 0
