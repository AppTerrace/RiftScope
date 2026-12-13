"""What a scan sent and what it was answered, kept as proof of a finding.

A finding's evidence is a few lines a check wrote. This is the request and
the answer themselves: what a client's own tester needs to see the finding
again — and to send it again.

  - :class:`Exchange` is one request and its answer as the scan's client saw
    them. The client keeps the last few of a run in memory
    (``ScopedHttpClient.exchanges``); nothing of them is stored until a
    finding is.
  - :class:`Proof` ties an exchange to a finding and says what it is to it:
    the request that showed the weakness (``PROOF``), what its answer was
    compared with (``COMPARED``), or — where a check named neither — the
    last request the check had made at the finding's address (``OBSERVED``).
  - :func:`stored` is the one way an exchange becomes a row: masked, then
    cut to size. Headers that carry a session are masked whatever they hold;
    everything else passes the two passes evidence passes (the client's
    scrubber — every account's secrets, as they were when the request was
    sent and as they are now — and the shared redactor).

Nothing here is shown to a model.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from app import redaction as shared_redaction

# What an exchange is to its finding.
PROOF = "proof"
COMPARED = "compared"
OBSERVED = "observed"
RETEST = "retest"
ROLES = (PROOF, COMPARED, OBSERVED, RETEST)

# How much of one exchange is stored.
MAX_REQUEST_BODY = 8 * 1024
MAX_RESPONSE_BODY = 16 * 1024
MAX_HEADERS = 4 * 1024
MAX_HEADER_VALUE = 1024
MAX_URL = 4096
MAX_NOTE = 300
# How many exchanges one finding keeps, and how much a scan stores in all.
MAX_PER_FINDING = 3
MAX_PER_SCAN = 24 * 1024 * 1024
# How many of a run's exchanges the client remembers, and how much of each
# answer: enough to find the one a check has just made.
REMEMBERED = 48
MAX_REMEMBERED_BODY = 256 * 1024
# A screenshot of the scan's browser: one a finding, this large at most.
MAX_SCREENSHOT = 300 * 1024
SCREENSHOT_TYPES = ("image/jpeg", "image/png")

MASK = "[REDACTED:credential]"
# Headers whose value is a session or a key, whatever it looks like.
_SECRET_REQUEST_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-amz-security-token",
    }
)
_SECRET_RESPONSE_HEADERS = frozenset({"set-cookie", "www-authenticate-info", "x-auth-token"})
_AUTH_SCHEME = re.compile(r"^(Basic|Bearer|Digest|Negotiate|NTLM|Token|ApiKey)\s", re.IGNORECASE)

Scrub = Callable[[str | None], str]


def no_mask(text: str | None) -> str:
    """The mask of a run with no session: there is nothing of its own to hide."""
    return text or ""


@dataclass(frozen=True)
class Exchange:
    """One request and its answer, as they were — not yet masked."""

    method: str
    url: str
    request_headers: dict[str, str]
    request_body: bytes | None
    status: int
    response_headers: dict[str, str]
    response_text: str
    elapsed_ms: int = 0
    # "" for the scan's own session, "anonymous", or another account's label.
    who: str = ""
    # Its place among the run's requests that were answered.
    seq: int = 0
    # The run's mask at the moment the request was sent: a session renewed
    # since is no longer in the client's mask, and was in this answer.
    scrub: Scrub = field(default=no_mask, compare=False, repr=False)
    # When it was sent, by this installation's clock (None: not recorded).
    sent_at: datetime | None = field(default=None, compare=False)

    @property
    def path(self) -> str:
        return urlsplit(self.url).path or "/"


@dataclass(frozen=True)
class Proof:
    exchange: Exchange
    role: str = PROOF
    note: str = ""
    # Text of the answer the stored part should hold, where the answer is
    # longer than what is kept: the stored part is cut around it.
    around: str = ""


def proof(resp: Any, note: str = "", *, around: str = "") -> list[Proof]:
    """The exchange behind a response of the scan's client as a finding's
    proof — nothing where the response carries none (a stand-in sender)."""
    ex = getattr(resp, "exchange", None)
    return [Proof(ex, PROOF, note, around)] if isinstance(ex, Exchange) else []


def compared(resp: Any, note: str = "") -> list[Proof]:
    """…as what a finding's proof was compared with."""
    ex = getattr(resp, "exchange", None)
    return [Proof(ex, COMPARED, note)] if isinstance(ex, Exchange) else []


def observed(recent: list[Exchange], endpoint: str, param: str = "") -> list[Proof]:
    """Where a check named no proof: the newest of the run's recent exchanges
    made at the finding's address — the one that carries the finding's
    parameter where one does. Nothing where none was made there."""
    path = urlsplit(endpoint).path or endpoint or "/"
    at = [ex for ex in recent if ex.path == path]
    if not at:
        return []
    if param:
        name = param.lower()
        for ex in reversed(at):
            body = (ex.request_body or b"")[:MAX_REQUEST_BODY].decode("utf-8", "replace")
            if name in urlsplit(ex.url).query.lower() or name in body.lower():
                return [Proof(ex, OBSERVED)]
            if any(name == h.lower() for h in (*ex.request_headers, *ex.response_headers)):
                return [Proof(ex, OBSERVED)]
    return [Proof(at[-1], OBSERVED)]


# ── Masking and cutting to size ──────────────────────────────────────────────


def _redact(text: str) -> str:
    return shared_redaction.redact(text, skip=shared_redaction.EVIDENCE_SKIP).text


def _clean(text: str, scrubs: tuple[Scrub, ...]) -> str:
    for scrub in scrubs:
        text = scrub(text)
    return _redact(text)


def _clean_pairs(text: str, scrubs: tuple[Scrub, ...]) -> str:
    """``a=1&b=2`` masked a pair at a time: the redactor takes everything
    after ``token=`` for the token, and the pairs after it are not."""
    for scrub in scrubs:
        text = scrub(text)
    return "&".join(_redact(pair) for pair in text.split("&"))


def _clean_url(url: str, scrubs: tuple[Scrub, ...]) -> str:
    head, mark, query = url.partition("?")
    if not mark:
        return _clean(url, scrubs)
    return _clean(head, scrubs) + "?" + _clean_pairs(query, scrubs)


def shown_url(url: str) -> str:
    """An address the run's scrubber has already been over — a row of the
    request log — masked the rest of the way a stored exchange's address is:
    by the shared redactor, a pair of its query at a time. The log is written
    with the run's own credentials masked and nothing else; a key the target
    itself put in a link is still in it."""
    return _clean_url(url, ())


def _cookie_names(value: str) -> str:
    """A Cookie header with every value masked: the names say which cookies a
    replay needs, the values are a session."""
    parts = []
    for piece in value.split(";"):
        name = piece.split("=", 1)[0].strip()
        if name:
            parts.append(f"{name}={MASK}")
    return "; ".join(parts)


def _set_cookie(value: str) -> str:
    """A Set-Cookie header with its value masked and its attributes kept:
    whether a cookie is HttpOnly is often the finding."""
    first, _, rest = value.partition(";")
    name = first.split("=", 1)[0].strip()
    return f"{name}={MASK}" + (f";{rest}" if rest else "")


def _secret_header(name: str, value: str, response: bool) -> str | None:
    """The masked value of a header that carries a session, or None for a
    header that does not."""
    low = name.lower()
    if response:
        if low == "set-cookie":
            # Several cookies arrive folded into one value, a line each.
            return "\n".join(_set_cookie(v) for v in value.split("\n") if v.strip())
        return MASK if low in _SECRET_RESPONSE_HEADERS else None
    if low == "cookie":
        return _cookie_names(value)
    if low in _SECRET_REQUEST_HEADERS:
        scheme = _AUTH_SCHEME.match(value)
        return f"{scheme.group(1)} {MASK}" if scheme else MASK
    return None


def _headers(headers: dict[str, str], scrubs: tuple[Scrub, ...], response: bool) -> list[list[str]]:
    out: list[list[str]] = []
    room = MAX_HEADERS
    for name, value in headers.items():
        value = str(value)
        masked = _secret_header(str(name), value, response)
        if masked is None:
            # Masked as "Name: value": the redactor knows header lines.
            line = _clean(f"{name}: {value[:MAX_HEADER_VALUE]}", scrubs)
            masked = line.split(":", 1)[1].strip() if ":" in line else line
        cost = len(name) + len(masked) + 4
        if cost > room:
            out.append(["…", "further headers not kept"])
            break
        room -= cost
        out.append([str(name), masked])
    return out


def _looks_binary(data: bytes) -> bool:
    head = data[:512]
    return b"\x00" in head or sum(1 for b in head if b < 9 or 13 < b < 32) > len(head) // 8


def _window(text: str, limit: int, around: str) -> tuple[str, bool]:
    """``text`` cut to ``limit``, around ``around`` where it is in it and
    would otherwise be cut off. (the part kept, whether anything was cut)"""
    if len(text) <= limit:
        return text, False
    at = text.find(around) if around else -1
    if at < 0 or at + len(around) <= limit:
        return text[:limit], True
    start = max(0, min(at - limit // 4, len(text) - limit))
    return text[start : start + limit], True


def stored(p: Proof, now: Scrub, position: int = 0) -> dict[str, Any]:
    """The columns of one stored exchange (``finding_exchanges``): masked with
    the mask of the moment it was sent and with the run's mask as it is
    ``now``, then cut to size."""
    from app.scanning.normalize import storable

    ex = p.exchange
    scrubs = (ex.scrub, now)
    raw = ex.request_body or b""
    if raw and _looks_binary(raw):
        body, cut = f"[a body of {len(raw)} bytes that is not text]", False
    else:
        body, cut = _window(raw.decode("utf-8", "replace"), MAX_REQUEST_BODY, "")
        kind = next((v for n, v in ex.request_headers.items() if n.lower() == "content-type"), "")
        form = "x-www-form-urlencoded" in kind.lower() or (
            not kind and "=" in body and not body.lstrip().startswith(("{", "[", "<"))
        )
        body = _clean_pairs(body, scrubs) if form else _clean(body, scrubs)
    answer, answer_cut = _window(ex.response_text or "", MAX_RESPONSE_BODY, p.around)
    return {
        "position": position,
        "role": p.role if p.role in ROLES else OBSERVED,
        "who": storable(ex.who)[:60],
        "method": storable(ex.method)[:10],
        "url": storable(_clean_url(ex.url, scrubs))[:MAX_URL],
        "request_headers": [
            [storable(n), storable(v)] for n, v in _headers(ex.request_headers, scrubs, False)
        ],
        "request_body": storable(body),
        "request_body_bytes": len(raw),
        "request_body_cut": cut,
        "status": int(ex.status),
        "response_headers": [
            [storable(n), storable(v)] for n, v in _headers(ex.response_headers, scrubs, True)
        ],
        "response_body": storable(_clean(answer, scrubs)),
        "response_body_bytes": len(ex.response_text or ""),
        "response_body_cut": answer_cut,
        "elapsed_ms": int(ex.elapsed_ms),
        "note": storable(_clean(p.note, scrubs))[:MAX_NOTE],
        "sent_at": ex.sent_at,
    }


def size_of(row: dict[str, Any]) -> int:
    """What a stored exchange counts against the scan's ceiling."""
    headers = sum(len(n) + len(v) for n, v in (*row["request_headers"], *row["response_headers"]))
    return len(row["url"]) + len(row["request_body"]) + len(row["response_body"]) + headers


# ── A stored exchange as something to send again ─────────────────────────────

# Set by whatever sends the request: a replay that states them is wrong.
_NOT_REPLAYED = frozenset({"host", "content-length", "connection", "accept-encoding"})


def _quoted(text: str) -> str:
    return "'" + text.replace("'", "'\\''") + "'"


def curl(row: Any) -> str:
    """A curl command for a stored exchange. A masked session stays masked:
    whoever replays it puts their own in its place."""
    parts = ["curl -i", "-X", row.method, _quoted(row.url)]
    for name, value in row.request_headers or ():
        if name.lower() in _NOT_REPLAYED or name == "…":
            continue
        parts += ["-H", _quoted(f"{name}: {value}")]
    if row.request_body and not row.request_body_cut:
        parts += ["--data-raw", _quoted(row.request_body)]
    return " ".join(parts)


def steps(rows: list[Any]) -> list[dict[str, Any]]:
    """Steps to see a finding again, from the requests that were kept as its
    proof: first what its answer was compared with, then what showed it —
    each a sentence and a command that sends the same request. A retest's
    own request is not a step of the finding. Masked as the rows are: a
    session that was masked stays masked, and whoever follows the steps
    puts their own in its place."""
    ordered = sorted(
        (r for r in rows if r.role in (COMPARED, OBSERVED, PROOF)),
        key=lambda r: (r.role == PROOF, r.position),
    )
    out: list[dict[str, Any]] = []
    for row in ordered:
        who = f" as {row.who}" if row.who else ""
        what = {
            COMPARED: "Send the request it is compared with",
            OBSERVED: "Send the request the check last made here",
            PROOF: "Send the request that shows it",
        }[row.role]
        said = f"{what}{who}" + (f" ({row.note})" if row.note else "")
        out.append(
            {
                "n": len(out) + 1,
                "says": f"{said}. It was answered HTTP {row.status}.",
                "role": row.role,
                "curl": curl(row),
                "status": row.status,
            }
        )
    return out


def har(rows: list[Any], creator_version: str = "") -> dict[str, Any]:
    """Stored exchanges as an HTTP Archive (HAR 1.2), for a proxy or a
    browser's developer tools to open."""
    entries = []
    for row in rows:
        split = urlsplit(row.url)
        request_type = next(
            (v for n, v in row.request_headers or () if n.lower() == "content-type"), ""
        )
        answer_type = next(
            (v for n, v in row.response_headers or () if n.lower() == "content-type"), ""
        )
        request: dict[str, Any] = {
            "method": row.method,
            "url": row.url,
            "httpVersion": "HTTP/1.1",
            "cookies": [],
            "headers": [{"name": n, "value": v} for n, v in row.request_headers or ()],
            "queryString": [
                {"name": k, "value": v}
                for k, _, v in (pair.partition("=") for pair in split.query.split("&") if pair)
            ],
            "headersSize": -1,
            "bodySize": row.request_body_bytes,
        }
        if row.request_body:
            request["postData"] = {"mimeType": request_type, "text": row.request_body}
        entries.append(
            {
                "startedDateTime": row.created_at.isoformat(),
                "time": row.elapsed_ms,
                "request": request,
                "response": {
                    "status": row.status,
                    "statusText": "",
                    "httpVersion": "HTTP/1.1",
                    "cookies": [],
                    "headers": [{"name": n, "value": v} for n, v in row.response_headers or ()],
                    "content": {
                        "size": row.response_body_bytes,
                        "mimeType": answer_type,
                        "text": row.response_body,
                    },
                    "redirectURL": next(
                        (v for n, v in row.response_headers or () if n.lower() == "location"), ""
                    ),
                    "headersSize": -1,
                    "bodySize": row.response_body_bytes,
                },
                "cache": {},
                "timings": {"send": 0, "wait": row.elapsed_ms, "receive": 0},
                "comment": " ".join(
                    part
                    for part in (
                        row.role,
                        f"sent as {row.who}" if row.who else "",
                        row.note,
                        "answer cut" if row.response_body_cut else "",
                    )
                    if part
                ),
            }
        )
    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "RiftScope", "version": creator_version or "1"},
            "entries": entries,
        }
    }
