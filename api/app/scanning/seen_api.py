"""The application's own API, as the scan's browser saw its scripts call it.

An application drawn in the browser has no pages to read its functions from:
its scripts ask its API for what they show. A scan that renders pages
(app/scanning/render.py) sees those requests go by, and here their shape is
kept — so that a person can send them to the target's Function Catalog,
approve the ones that are functions, and have the attack classes that work on
functions run against an API that has no description.

  - What is kept of a request: its method, its path and the names of its
    query parameters. The scan's own secrets are masked in the path. Not
    kept: any value of a parameter, any body, any header, anything of an
    answer — and not whether the scan was signed in when the call was made.
    A browser sends its session with every request to an origin, to what is
    public as much as to what is not; a function said to be "for signed-in
    users" on that ground alone was reported as open to everyone when it was
    meant to be (the first run against a sound application did exactly
    that). Who a function is for is the person's to say, in the catalog.
  - A request that would change something (POST, PUT, …) is never sent by
    the scan's browser; that the script tried it is kept all the same, as a
    function whose body is unknown.
  - Nothing here sends a request, and nothing here is tested. The calls wait
    on the scan until a person imports them (``POST /scans/{id}/seen-api/
    import``), and each function then waits in the catalog until a person
    approves it: the scan proposes, a person approves, the engine sends.

The document kept is a recording (HAR 1.2) without its values, read by the
parser a person's own recording is read by (app/specs/parsers.py, parse_har):
``/orders/17`` and ``/orders/18`` are one function there.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

# How many different calls one scan keeps.
MAX_CALLS = 400
# The kinds of request a script makes for data (a page it navigates to, an
# image, a stylesheet are not calls to an API).
SCRIPT_KINDS = frozenset({"fetch", "xhr", "eventsource"})
_WRITES = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_MAX_URL = 2048


def shape(method: str, url: str) -> tuple[str, str] | None:
    """A request as it is kept: its method, and its address with the names
    of its query parameters and none of their values. None for what is not
    an HTTP request with a path."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.netloc or len(url) > _MAX_URL:
        return None
    names = list(dict.fromkeys(pair.split("=", 1)[0] for pair in parts.query.split("&") if pair))
    query = "&".join(f"{name}=" for name in names if name)
    address = f"{parts.scheme}://{parts.netloc}{parts.path or '/'}"
    return method.upper(), address + (f"?{query}" if query else "")


def _is_transport(address: str) -> bool:
    """Whether a call is the polling of a real-time connection and not a
    function: Engine.IO's (Socket.IO's transport), which names itself by the
    two parameters every one of its requests carries."""
    names = {pair.split("=", 1)[0] for pair in urlsplit(address).query.split("&")}
    return {"EIO", "transport"} <= names


class Seen:
    """The calls of one run, each kept once."""

    def __init__(self, same_origin: Callable[[str], bool]) -> None:
        self._same_origin = same_origin
        self.calls: dict[tuple[str, str], None] = {}
        self.left_out = 0  # past MAX_CALLS

    def add(self, method: str, url: str, kind: str = "fetch") -> None:
        """A request the page's script made (or, of a write, tried to)."""
        if kind not in SCRIPT_KINDS and method.upper() not in _WRITES:
            return
        if not self._same_origin(url):
            return
        kept = shape(method, url)
        if kept is None or kept in self.calls or _is_transport(kept[1]):
            return
        if len(self.calls) >= MAX_CALLS:
            self.left_out += 1
            return
        self.calls[kept] = None


def document(seen: Seen, *, masked: Callable[[str], str]) -> dict[str, Any] | None:
    """What a scan stores of the calls it saw: a recording without values or
    headers, the scan's own secrets masked. None when it saw none."""
    if not seen.calls:
        return None
    entries = [
        {"request": {"method": method, "url": masked(url), "headers": []}}
        for method, url in seen.calls
    ]
    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "RiftScope", "comment": "calls the scan's browser saw; no values"},
            "entries": entries,
        },
        "left_out": seen.left_out,
    }


# A segment of a path that names an object: a number, a UUID, a long id.
_OBJECT = re.compile(
    r"^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,})$", re.I
)
# How many of the calls a run saw are asked about in that same run.
MAX_READ_IN_THE_RUN = 40


def read_functions(seen: Seen, base_url: str) -> list[dict[str, Any]]:
    """The calls the browser saw that only read (GET), as functions — in the
    shape a plan's scoped endpoints have (``api_attacks.functions_of``):
    ``/orders/17`` and ``/orders/18`` are one function, ``/orders/{id}``,
    and a function's parameters are the names its query carried.

    For the checks of the same run that ask as an account alone and send
    nothing but GET (the object-access check): a call a page's own script
    made while the scan watched is one the scan may make again. Nothing here
    is a function of the catalog, and none becomes one: that takes a person
    (``POST /scans/{id}/seen-api/import``). A call that writes is not in it."""
    prefix = urlsplit(base_url).path.rstrip("/")
    out: dict[str, dict[str, Any]] = {}
    for method, url in seen.calls:
        if method != "GET":
            continue
        parts = urlsplit(url)
        path = parts.path or "/"
        if prefix:
            if not (path == prefix or path.startswith(prefix + "/")):
                continue  # not under the target's own address
            path = path[len(prefix) :] or "/"
        segments, objects = [], 0
        for segment in path.split("/"):
            if _OBJECT.match(segment):
                objects += 1
                segment = "{id}" if objects == 1 else f"{{id{objects}}}"
            segments.append(segment)
        template = "/".join(segments)
        names = [pair.split("=", 1)[0] for pair in parts.query.split("&") if pair]
        entry = out.setdefault(template, {"path": template, "method": "GET", "params": []})
        have = {p["name"] for p in entry["params"]}
        entry["params"] += [
            {"name": n, "in": "query"} for n in dict.fromkeys(names) if n and n not in have
        ]
        if len(out) >= MAX_READ_IN_THE_RUN:
            break
    return list(out.values())


def count(doc: Any) -> int:
    """How many calls a stored document holds."""
    log = doc.get("log") if isinstance(doc, dict) else None
    entries = log.get("entries") if isinstance(log, dict) else None
    return len(entries) if isinstance(entries, list) else 0
