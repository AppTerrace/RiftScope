"""The request log, read across scans.

A scan writes one row for every request it sent and for every request the
egress policy refused (``ScanRequest``; ``app/scanning/runner.py`` writes
them a few at a time while the scan runs). Until now the log was read one
scan at a time, in send order. A client asks something wider after a test:
*what was sent to my system, and what did you hold back?* That is every scan
of a target, or every round of a pentest, filtered and counted.

:func:`query` is the one way the log is read: by the three routes
(``/scans/{id}/requests``, ``/pentests/{id}/requests``,
``/targets/{id}/requests``), by the CSV export, and by any caller that is not
a route. It is a plain function of a session, a scope, filters, a cursor and
a limit; who may see the scope is decided by the caller, before it is called.

What comes back of a row is what may be shown:

  - **The address is masked.** The log is stored with the run's own
    credentials masked (the client's scrubber) and nothing else, so a key
    the target put in a link, or a token in a query, is still in the stored
    row. It passes the shared redactor here, the way the address of a
    finding's proof does (``app/scanning/exchanges.py``).
  - **Why a request was refused, or got no answer, is a short label.** The
    run's own words name hosts, addresses and settings, and for a request
    that failed they are whatever the network library said. :func:`why`
    turns them into one of a fixed list (:data:`LABELS`).

Nothing more is stored for it: a request's headers and body, and its answer,
are kept for a finding's proof only (``finding_exchanges``). Where a row of
the log is the request of such a proof, :func:`proof_links` says which
finding. A stored proof carries no sequence number, so the two are matched
on everything both hold (the scan, the method, the masked address, the
status and the milliseconds it took) and linked only where exactly one row
of that scan's log matches.

**Order and paging.** Rows come a scan at a time, newest scan first, and
within a scan newest request first (or the whole order turned round). The
cursor is the last row read: its scan and its ``seq``. A scan's log is
written by one writer in ``seq`` order, so a read that goes on from a cursor
never repeats a row and never skips one that was there, while a scan is
still writing: what a running scan adds is newer than any cursor of a
newest-first read, and comes after any cursor inside that scan of an
oldest-first one.

**Counts** are of the filtered set, with each filter's own count taken
without that filter, so that a page can say what choosing another value
would show (:class:`Counts`).
"""

from __future__ import annotations

import csv
import functools
import io
import re
import uuid
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

from sqlalchemy import ColumnElement, case, func, select
from sqlalchemy.orm import Session

from app.models import Finding, FindingExchange, Scan, ScanRequest
from app.reporting.textsafe import clean, defuse_formula
from app.scanning import exchanges

# A page of rows, and the most one read returns.
DEFAULT_LIMIT = 100
MAX_LIMIT = 500
# The most rows one export holds: the oldest of the filtered set.
EXPORT_CAP = 50_000
# Rows read at a time while an export is made.
_EXPORT_PAGE = 2000

# The bands a sent request's answer falls in. ``none``: sent, and no HTTP
# status came back (no answer, a connection that failed, a closed port, or a
# request an engine sent through the scope proxy, which does not see the
# answer). ``other``: a status outside 200 to 599 — 0 is a TLS handshake or
# a TCP connection that was accepted. A refused request has no band.
BANDS = ("2xx", "3xx", "4xx", "5xx", "none", "other")

ScopeKind = Literal["scan", "pentest", "target"]


class BadRequest(ValueError):
    """A filter or a cursor that cannot be one. A route answers 422 with it."""


@dataclass(frozen=True)
class Scope:
    """Whose requests: one scan's, a pentest's rounds', a target's scans'."""

    kind: ScopeKind
    id: uuid.UUID

    @classmethod
    def scan(cls, scan_id: uuid.UUID) -> Scope:
        return cls("scan", scan_id)

    @classmethod
    def pentest(cls, pentest_id: uuid.UUID) -> Scope:
        return cls("pentest", pentest_id)

    @classmethod
    def target(cls, target_id: uuid.UUID) -> Scope:
        return cls("target", target_id)


@dataclass(frozen=True)
class Filters:
    """What narrows the scope. ``None`` (or empty) leaves a filter off."""

    # One scan, or one round, of the scope.
    scan_id: uuid.UUID | None = None
    check: str | None = None
    method: str | None = None
    # One of BANDS.
    band: str | None = None
    # True: sent. False: refused by the egress policy or the client.
    allowed: bool | None = None
    # The start of the address's path ("/api/users"); or, written with its
    # scheme, the start of the whole address ("https://shop.example/api").
    # The query is not part of it.
    path_prefix: str | None = None

    def __post_init__(self) -> None:
        if self.band is not None and self.band not in BANDS:
            raise BadRequest(f"A status band is one of {', '.join(BANDS)}")


# ── Why a request was refused, or got no answer ──────────────────────────────

LABELS: dict[str, str] = {
    # Refused before anything was sent.
    "out_of_scope": "Out of scope",
    "port_out_of_scope": "Port out of scope",
    "outside_window": "Outside the authorization window",
    "internal_address": "Internal address, not authorized",
    "metadata_address": "Cloud metadata address, not authorized",
    "denied_network": "Address this installation never scans",
    "unresolved": "Host did not resolve",
    "excluded_path": "Excluded path",
    "logout_link": "Sign-out link, not followed",
    "state_changing_link": "State-changing link, not followed",
    "method": "Method not authorized",
    "budget": "Request budget used up",
    "not_sign_in_host": "Not the target or its sign-in host",
    "env_proxy": "Outbound proxy in the way",
    "not_relayed": "Could not be relayed",
    "refused": "Refused",
    # Sent, with no HTTP status.
    "closed": "Port closed",
    "no_answer": "No answer",
    "handshake_refused": "Handshake refused",
    "tls": "TLS handshake failed",
    "connection_refused": "Connection refused",
    "connection_reset": "Connection reset",
    "unreachable": "Host unreachable",
    "failed": "Request failed",
}

# What the run wrote, by the words it is told by: every part must be in the
# reason. The first rule that holds names it (app/scanning/policy.py,
# transport.py and egress_proxy.py write these).
_REFUSED: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("denied_network", ("no scan may reach",)),
    ("metadata_address", ("cloud metadata address",)),
    ("internal_address", (" address ", " is blocked")),
    ("port_out_of_scope", ("port ", "is not in the project scope")),
    ("out_of_scope", ("is not in the project scope",)),
    ("out_of_scope", ("outside the network range in scope",)),
    ("outside_window", ("outside the authorization window",)),
    ("unresolved", ("did not resolve",)),
    ("unresolved", ("is not a valid address",)),
    ("excluded_path", ("excluded path",)),
    ("excluded_path", ("are excluded from scans",)),
    ("logout_link", ("logout link",)),
    ("state_changing_link", ("state-changing link",)),
    ("env_proxy", ("outbound proxy",)),
    ("not_sign_in_host", ("not a sign-in host",)),
    ("budget", ("request budget",)),
    ("method", ("the method is not",)),
    ("not_relayed", ("could not be relayed",)),
)
_UNANSWERED: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("handshake_refused", ("handshake refused",)),
    ("no_answer", ("no answer",)),
    ("no_answer", ("timed out",)),
    ("no_answer", ("timeout",)),
    ("no_answer", ("filtered",)),
    ("connection_refused", ("refused",)),
    ("connection_reset", ("reset",)),
    ("unreachable", ("unreachable",)),
    ("unreachable", ("no route",)),
    ("unresolved", ("did not resolve",)),
    ("tls", ("certificate",)),
    ("tls", ("handshake",)),
    ("tls", ("ssl",)),
    ("tls", ("tls",)),
)


@dataclass(frozen=True)
class Why:
    """Why a request was refused or went unanswered: one of :data:`LABELS`."""

    code: str
    label: str


def _code(reason: str, allowed: bool) -> str:
    said = reason.strip().lower()
    if allowed and said == "closed":
        return "closed"
    for code, parts in _UNANSWERED if allowed else _REFUSED:
        if all(part in said for part in parts):
            return code
    return "failed" if allowed else "refused"


def why(allowed: bool, status: int | None, reasons: Iterable[Any] | None) -> tuple[Why, ...]:
    """The reasons a run recorded for a request, as labels: each kind once,
    in the order the run gave them. Nothing for a request that was answered;
    a refused request with no reason on record is still "Refused"."""
    if allowed and status is not None:
        return ()
    codes: dict[str, None] = {}
    for reason in reasons or ():
        if isinstance(reason, str) and reason.strip():
            codes.setdefault(_code(reason, allowed), None)
    if not codes and not allowed:
        codes["refused"] = None
    return tuple(Why(code, LABELS[code]) for code in codes)


# ── Rows ─────────────────────────────────────────────────────────────────────


@functools.lru_cache(maxsize=8192)
def shown_url(url: str) -> str:
    """A stored address as it may be shown (masked; see the module's notes).
    A scan asks the same few addresses many times over: remembered."""
    return exchanges.shown_url(url)


@dataclass(frozen=True)
class ScanRef:
    """A scan of the scope: what a row is told apart by, and a filter's choice."""

    id: uuid.UUID
    pentest_id: uuid.UUID | None
    round: int | None
    profile: str
    intensity: str
    status: str
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


@dataclass(frozen=True)
class Row:
    """One request, as it may be shown."""

    scan_id: uuid.UUID
    # The round of a pentest its scan is; None for a scan that is no round.
    round: int | None
    seq: int
    check: str
    method: str
    url: str
    allowed: bool
    status: int | None
    why: tuple[Why, ...]
    elapsed_ms: int | None
    created_at: datetime
    # The run's own words. For the scan page's route, which has always shown
    # them; not for a client, an export or a model.
    raw_reasons: tuple[str, ...] = ()

    @property
    def key(self) -> tuple[uuid.UUID, int]:
        return (self.scan_id, self.seq)


@dataclass(frozen=True)
class Counts:
    """How many requests the filters keep, and what each filter would keep.

    ``total`` is the filtered set. Every other figure answers "and if this
    one filter were set otherwise?": it is counted with every filter but its
    own. ``refused`` is taken without the allowed filter and without the
    status band (a refused request has no status); ``bands``, ``scans``,
    ``checks`` and ``methods`` each without their own filter. With no filter
    set they are all plain counts of the scope."""

    total: int = 0
    refused: int = 0
    bands: dict[str, int] = field(default_factory=dict)
    # Of the refused: how many for each kind of reason (a request refused for
    # two reasons counts under both).
    refused_why: dict[str, int] = field(default_factory=dict)
    scans: dict[uuid.UUID, int] = field(default_factory=dict)
    checks: dict[str, int] = field(default_factory=dict)
    methods: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class Page:
    rows: list[Row]
    # Where the next read goes on from; None when these rows are the last.
    next_cursor: str | None
    # None when the read was asked not to count (a further page).
    counts: Counts | None
    # The scans of the scope, newest first.
    scans: list[ScanRef]


# ── The query ────────────────────────────────────────────────────────────────

_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*://")
# Everything of an address before its path: the scheme and the host.
_BEFORE_PATH = r"^[A-Za-z][A-Za-z0-9+.\-]*://[^/?#]*"


def _band() -> ColumnElement[Any]:
    """A row's band (None for a refused request), as SQL."""
    status = ScanRequest.status
    return case(
        (ScanRequest.allowed.is_(False), None),
        (status.is_(None), "none"),
        (status.between(200, 299), "2xx"),
        (status.between(300, 399), "3xx"),
        (status.between(400, 499), "4xx"),
        (status.between(500, 599), "5xx"),
        else_="other",
    )


def _band_clause(band: str) -> ColumnElement[bool]:
    sent = ScanRequest.allowed.is_(True)
    status = ScanRequest.status
    if band == "none":
        return sent & status.is_(None)
    if band == "other":
        return sent & status.is_not(None) & ~status.between(200, 599)
    low = int(band[0]) * 100
    return sent & status.between(low, low + 99)


def _prefix_clause(prefix: str) -> ColumnElement[bool] | None:
    """Rows whose address starts with ``prefix``. Its path, as a rule; the
    whole address where the prefix is written with a scheme. The query is
    left out on both sides: what follows a ``?`` is where a link carries its
    keys, and those are masked in what is shown — a filter that looked there
    would tell what the mask hides, a character at a time."""
    prefix = prefix.strip().split("?", 1)[0].split("#", 1)[0]
    if not prefix:
        return None
    address = func.split_part(ScanRequest.url, "?", 1)
    if _SCHEME.match(prefix):
        return address.startswith(prefix, autoescape=True)
    path = func.regexp_replace(address, _BEFORE_PATH, "")
    return path.startswith(prefix if prefix.startswith("/") else f"/{prefix}", autoescape=True)


def _scans_of(db: Session, scope: Scope) -> list[ScanRef]:
    """The scans of the scope, newest first."""
    where = {
        "scan": Scan.id == scope.id,
        "pentest": Scan.pentest_id == scope.id,
        "target": Scan.target_id == scope.id,
    }[scope.kind]
    rows = db.execute(
        select(
            Scan.id,
            Scan.pentest_id,
            Scan.round,
            Scan.profile,
            Scan.intensity,
            Scan.status,
            Scan.created_at,
            Scan.started_at,
            Scan.finished_at,
        )
        .where(where)
        .order_by(Scan.created_at.desc(), Scan.id.desc())
    )
    return [
        ScanRef(
            id=r.id,
            pentest_id=r.pentest_id,
            round=r.round,
            profile=r.profile.value,
            intensity=r.intensity.value,
            status=r.status.value,
            created_at=r.created_at,
            started_at=r.started_at,
            finished_at=r.finished_at,
        )
        for r in rows
    ]


def _cursor_of(row: Row) -> str:
    return f"{row.scan_id}.{row.seq}"


def _read_cursor(cursor: str) -> tuple[uuid.UUID, int]:
    scan, _, seq = cursor.partition(".")
    try:
        return uuid.UUID(scan), int(seq)
    except ValueError as e:
        raise BadRequest("This is not a cursor of the request log") from e


def _counts(db: Session, scan_ids: list[uuid.UUID], filters: Filters) -> Counts:
    """One pass over the scope's rows: how many there are of each scan,
    check, method and outcome (only the address filter applied), from which
    every count of :class:`Counts` is added up."""
    if not scan_ids:
        return Counts()
    band = _band().label("band")
    stmt = (
        select(
            ScanRequest.scan_id,
            ScanRequest.check,
            ScanRequest.method,
            ScanRequest.allowed,
            band,
            func.count().label("n"),
        )
        .where(ScanRequest.scan_id.in_(scan_ids))
        .group_by(
            ScanRequest.scan_id, ScanRequest.check, ScanRequest.method, ScanRequest.allowed, band
        )
    )
    prefix = _prefix_clause(filters.path_prefix or "")
    if prefix is not None:
        stmt = stmt.where(prefix)

    total = refused = 0
    bands = dict.fromkeys(BANDS, 0)
    scans: dict[uuid.UUID, int] = {}
    checks: dict[str, int] = {}
    methods: dict[str, int] = {}
    for g in db.execute(stmt):
        ok_scan = filters.scan_id is None or g.scan_id == filters.scan_id
        ok_check = not filters.check or g.check == filters.check
        ok_method = not filters.method or g.method == filters.method
        ok_allowed = filters.allowed is None or g.allowed == filters.allowed
        ok_band = filters.band is None or g.band == filters.band
        if ok_scan and ok_check and ok_method:
            if ok_allowed and ok_band:
                total += g.n
            if not g.allowed:
                refused += g.n
            elif ok_allowed and g.band is not None:
                bands[g.band] += g.n
        if ok_allowed and ok_band:
            if ok_check and ok_method:
                scans[g.scan_id] = scans.get(g.scan_id, 0) + g.n
            if ok_scan and ok_method:
                checks[g.check] = checks.get(g.check, 0) + g.n
            if ok_scan and ok_check:
                methods[g.method] = methods.get(g.method, 0) + g.n
    return Counts(
        total=total,
        refused=refused,
        bands=bands,
        refused_why=_refused_why(db, scan_ids, filters) if refused else {},
        scans=scans,
        checks=checks,
        methods=methods,
    )


# How many different sets of reasons are read to say why requests were
# refused; what is beyond them (a scan refused at thousands of hosts, each
# named in its reason) is counted as "Refused".
_WHY_GROUPS = 2000


def _refused_why(db: Session, scan_ids: list[uuid.UUID], filters: Filters) -> dict[str, int]:
    """Of the refused requests the other filters keep: how many for each
    kind of reason."""
    where: list[ColumnElement[bool]] = [
        ScanRequest.scan_id.in_(scan_ids),
        ScanRequest.allowed.is_(False),
    ]
    if filters.scan_id is not None:
        where.append(ScanRequest.scan_id == filters.scan_id)
    if filters.check:
        where.append(ScanRequest.check == filters.check)
    if filters.method:
        where.append(ScanRequest.method == filters.method)
    prefix = _prefix_clause(filters.path_prefix or "")
    if prefix is not None:
        where.append(prefix)
    n = func.count().label("n")
    groups = db.execute(
        select(ScanRequest.reasons, n)
        .where(*where)
        .group_by(ScanRequest.reasons)
        .order_by(n.desc())
        .limit(_WHY_GROUPS + 1)
    ).all()
    out: dict[str, int] = {}
    for reasons, count in groups[:_WHY_GROUPS]:
        for w in why(False, None, reasons):
            out[w.code] = out.get(w.code, 0) + count
    if len(groups) > _WHY_GROUPS:
        seen = sum(count for _, count in groups[:_WHY_GROUPS])
        rest = (db.scalar(select(func.count()).select_from(ScanRequest).where(*where)) or 0) - seen
        if rest > 0:
            out["refused"] = out.get("refused", 0) + rest
    return dict(sorted(out.items(), key=lambda kv: -kv[1]))


def _row(r: ScanRequest, scan: ScanRef) -> Row:
    return Row(
        scan_id=r.scan_id,
        round=scan.round,
        seq=r.seq,
        check=r.check,
        method=r.method,
        url=shown_url(r.url),
        allowed=r.allowed,
        status=r.status,
        why=why(r.allowed, r.status, r.reasons),
        elapsed_ms=r.elapsed_ms,
        created_at=r.created_at,
        raw_reasons=tuple(str(x) for x in r.reasons or ()),
    )


def query(
    db: Session,
    scope: Scope,
    filters: Filters | None = None,
    cursor: str | None = None,
    limit: int = DEFAULT_LIMIT,
    *,
    newest_first: bool = True,
    counts: bool = True,
) -> Page:
    """Requests of ``scope`` that pass ``filters``: ``limit`` of them after
    ``cursor`` (None: from the start), with the counts of the filtered set.

    The caller has already decided that whoever asks may see the scope.
    ``newest_first`` False turns the order round: oldest scan first, each in
    the order it sent. ``counts`` False leaves the counting out, for a read
    that only goes on from a cursor. Raises :class:`BadRequest` for a cursor
    that is none of this scope's, or a scan that is not in it."""
    return _query(
        db, scope, filters, cursor, max(1, min(int(limit), MAX_LIMIT)), newest_first, counts
    )


def _query(
    db: Session,
    scope: Scope,
    filters: Filters | None,
    cursor: str | None,
    limit: int,
    newest_first: bool,
    counts: bool,
) -> Page:
    """:func:`query`, for a page of any size: the export reads larger ones."""
    filters = filters or Filters()
    scans = _scans_of(db, scope)
    by_id = {s.id: s for s in scans}
    if filters.scan_id is not None and filters.scan_id not in by_id:
        raise BadRequest("That scan is not one of these")

    counted = _counts(db, list(by_id), filters) if counts else None

    order = scans if newest_first else scans[::-1]
    if filters.scan_id is not None:
        order = [by_id[filters.scan_id]]
    after: int | None = None
    if cursor:
        at, after = _read_cursor(cursor)
        position = next((i for i, s in enumerate(order) if s.id == at), None)
        if position is None:
            raise BadRequest("This cursor is not of these requests: start again from the first")
        order = order[position:]

    where: list[ColumnElement[bool]] = []
    if filters.check:
        where.append(ScanRequest.check == filters.check)
    if filters.method:
        where.append(ScanRequest.method == filters.method)
    if filters.allowed is not None:
        where.append(ScanRequest.allowed.is_(filters.allowed))
    if filters.band is not None:
        where.append(_band_clause(filters.band))
    prefix = _prefix_clause(filters.path_prefix or "")
    if prefix is not None:
        where.append(prefix)

    # One more than asked for: whether there is a next page.
    wanted = limit + 1
    rows: list[Row] = []
    for i, scan in enumerate(order):
        resumed = i == 0 and after is not None
        if counted is not None and not resumed and not counted.scans.get(scan.id):
            # Counted a moment ago, with these filters: nothing of this scan.
            continue
        stmt = select(ScanRequest).where(ScanRequest.scan_id == scan.id, *where)
        if resumed:
            stmt = stmt.where(ScanRequest.seq < after if newest_first else ScanRequest.seq > after)
        stmt = stmt.order_by(ScanRequest.seq.desc() if newest_first else ScanRequest.seq.asc())
        rows.extend(_row(r, scan) for r in db.scalars(stmt.limit(wanted - len(rows))))
        if len(rows) >= wanted:
            break
    more = len(rows) > limit
    rows = rows[:limit]
    return Page(
        rows=rows,
        next_cursor=_cursor_of(rows[-1]) if more and rows else None,
        counts=counted,
        scans=scans,
    )


# ── A request that is a finding's proof ──────────────────────────────────────

# Rows of one scan's log read to see whether a proof matches one of them
# only: alike in method, status, milliseconds and the start of the address.
_ALIKE = 200


@dataclass(frozen=True)
class ProofLink:
    """A finding one row of the log is the kept request of."""

    finding_id: uuid.UUID
    title: str
    severity: str
    # What the request is to the finding: proof, compared, observed, retest.
    role: str


_ROLE_ORDER = {
    exchanges.PROOF: 0,
    exchanges.RETEST: 1,
    exchanges.COMPARED: 2,
    exchanges.OBSERVED: 3,
}
_PLACEHOLDER = "[REDACTED:"


def proof_links(db: Session, rows: Sequence[Row]) -> dict[tuple[uuid.UUID, int], list[ProofLink]]:
    """For each of ``rows`` that is the request of a finding's kept proof
    (by its :attr:`Row.key`): the findings. The caller has decided that
    whoever asks may read findings.

    A stored proof does not say which row of the log it was. It is matched on
    what both hold — the scan, the method, the address (masked the same
    way), the status and the milliseconds the answer took — and a link is
    made only where one row of that scan's whole log matches, not merely one
    row of the page. Two requests alike in all of that are not told apart,
    and neither is linked."""
    answered = [r for r in rows if r.allowed and r.status is not None]
    scan_ids = {r.scan_id for r in answered}
    if not scan_ids:
        return {}
    on_page: dict[tuple[uuid.UUID, str, int, int | None, str], list[Row]] = {}
    for r in answered:
        at = (r.scan_id, r.method, r.status or 0, r.elapsed_ms, r.url[: exchanges.MAX_URL])
        on_page.setdefault(at, []).append(r)
    kept = db.execute(
        select(
            FindingExchange.finding_id,
            FindingExchange.scan_id,
            FindingExchange.role,
            FindingExchange.method,
            FindingExchange.url,
            FindingExchange.status,
            FindingExchange.elapsed_ms,
            Finding.title,
            Finding.severity,
        )
        .join(Finding, Finding.id == FindingExchange.finding_id)
        .where(FindingExchange.scan_id.in_(scan_ids))
    ).all()
    out: dict[tuple[uuid.UUID, int], list[ProofLink]] = {}
    settled: dict[tuple[uuid.UUID, str, int, int | None, str], int | None] = {}
    for ex in kept:
        at = (ex.scan_id, ex.method, ex.status, ex.elapsed_ms, ex.url)
        if at not in on_page:
            continue
        if at not in settled:
            settled[at] = _only_row(db, *at)
        seq = settled[at]
        if seq is None:
            continue
        links = out.setdefault((ex.scan_id, seq), [])
        link = ProofLink(ex.finding_id, ex.title, ex.severity.value, ex.role)
        same = next((i for i, x in enumerate(links) if x.finding_id == ex.finding_id), None)
        if same is None:
            links.append(link)
        elif _ROLE_ORDER.get(link.role, 9) < _ROLE_ORDER.get(links[same].role, 9):
            links[same] = link
    return out


def _only_row(
    db: Session, scan_id: uuid.UUID, method: str, status: int, elapsed_ms: int | None, url: str
) -> int | None:
    """The ``seq`` of the one row of a scan's log a stored proof matches, or
    None where none does or more than one."""
    # What comes before the first mask is as it was sent, in the log too.
    plain = url.split(_PLACEHOLDER, 1)[0]
    candidates = db.execute(
        select(ScanRequest.seq, ScanRequest.url)
        .where(
            ScanRequest.scan_id == scan_id,
            ScanRequest.allowed.is_(True),
            ScanRequest.method == method,
            ScanRequest.status == status,
            ScanRequest.elapsed_ms == elapsed_ms,
            ScanRequest.url.startswith(plain, autoescape=True),
        )
        .order_by(ScanRequest.seq)
        .limit(_ALIKE + 1)
    ).all()
    if len(candidates) > _ALIKE:
        return None  # too many alike to say which
    matching = [c.seq for c in candidates if shown_url(c.url)[: exchanges.MAX_URL] == url]
    return matching[0] if len(matching) == 1 else None


# ── Export ───────────────────────────────────────────────────────────────────


def export_rows(
    db: Session, scope: Scope, filters: Filters | None = None, cap: int | None = None
) -> Iterator[Row]:
    """The filtered requests in the order they were sent, oldest scan first:
    ``cap`` of them at most (``EXPORT_CAP`` where none is given)."""
    cursor: str | None = None
    left = EXPORT_CAP if cap is None else cap
    while left > 0:
        page = _query(db, scope, filters, cursor, min(left, _EXPORT_PAGE), False, False)
        yield from page.rows
        left -= len(page.rows)
        cursor = page.next_cursor
        if cursor is None:
            return


CSV_COLUMNS = (
    "scan",
    "round",
    "seq",
    "time",
    "check",
    "method",
    "address",
    "outcome",
    "status",
    "reason",
    "ms",
)


def _cell(value: object) -> str:
    """A cell a spreadsheet opens as the text it is: what a target wrote into
    an address may start like a formula (``reporting/textsafe.py``)."""
    return defuse_formula(clean("" if value is None else str(value)))


def csv_bytes(rows: Iterable[Row]) -> tuple[bytes, int]:
    """``rows`` as a CSV file (UTF-8 with a mark, so a spreadsheet reads it
    as such), and how many it holds. The address is the masked one, and the
    reason the label: the run's own words are not in it."""
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(CSV_COLUMNS)
    n = 0
    for r in rows:
        n += 1
        writer.writerow(
            [
                _cell(r.scan_id),
                _cell(r.round),
                _cell(r.seq),
                _cell(r.created_at.isoformat()),
                _cell(r.check),
                _cell(r.method),
                _cell(r.url),
                "sent" if r.allowed else "refused",
                _cell(r.status),
                _cell("; ".join(w.label for w in r.why)),
                _cell(r.elapsed_ms),
            ]
        )
    return out.getvalue().encode("utf-8-sig"), n
