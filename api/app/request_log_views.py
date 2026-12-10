"""What the routes of the request log share (app/request_log.py holds the
query): the filters as query parameters, the shape they answer with, and the
CSV a filtered list is taken away as.

Kept out of app/schemas.py and out of any one router: the log is read from a
scan (app/routers/scans.py), from a target (the same file) and from a pentest
(app/routers/pentests.py).

A route decides who may see the scope before it calls anything here: the
right to read targets, and the organization of whoever asks
(``scoping.get_target_or_404``). That is what the request log of one scan
has always asked for, so a client viewer, who has no right to read targets,
reads none of this.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Annotated, Literal

from fastapi import Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app import audit, request_log
from app.config import get_settings
from app.deps import client_ip
from app.models import Target, User
from app.rbac import Permission, has_permission
from app.request_log import Filters, Scope

Band = Literal["2xx", "3xx", "4xx", "5xx", "none", "other"]


@dataclass(frozen=True)
class RequestFilters:
    """The filters of the request log, as a route takes them."""

    scan: uuid.UUID | None
    check: str | None
    method: str | None
    band: Band | None
    allowed: bool | None
    path: str | None

    def as_filters(self) -> Filters:
        return Filters(
            scan_id=self.scan,
            check=self.check or None,
            method=self.method or None,
            band=self.band,
            allowed=self.allowed,
            path_prefix=self.path or None,
        )

    def named(self) -> dict[str, str]:
        """The filters that are set, for the audit entry of an export."""
        said = {
            "scan": str(self.scan) if self.scan else "",
            "check": self.check or "",
            "method": self.method or "",
            "band": self.band or "",
            "allowed": "" if self.allowed is None else str(self.allowed).lower(),
            "path": (self.path or "")[:200],
        }
        return {k: v for k, v in said.items() if v}


def request_filters(
    scan: Annotated[uuid.UUID | None, Query(description="One scan, or one round, of these")] = None,
    check: Annotated[str | None, Query(max_length=64)] = None,
    method: Annotated[str | None, Query(max_length=16)] = None,
    band: Annotated[
        Band | None,
        Query(description="The answer's status: 2xx, 3xx, 4xx, 5xx, none (no status), other"),
    ] = None,
    allowed: Annotated[bool | None, Query(description="true: sent. false: refused")] = None,
    path: Annotated[
        str | None,
        Query(max_length=2000, description="The start of the address's path, or of the address"),
    ] = None,
) -> RequestFilters:
    return RequestFilters(scan, check, method, band, allowed, path)


FiltersDep = Annotated[RequestFilters, Depends(request_filters)]


def scan_filters(
    check: Annotated[str | None, Query(max_length=64)] = None,
    method: Annotated[str | None, Query(max_length=16)] = None,
    band: Annotated[Band | None, Query()] = None,
    allowed: Annotated[bool | None, Query()] = None,
    path: Annotated[str | None, Query(max_length=2000)] = None,
) -> RequestFilters:
    """The same, for the log of one scan: there is no scan to choose."""
    return RequestFilters(None, check, method, band, allowed, path)


ScanFiltersDep = Annotated[RequestFilters, Depends(scan_filters)]


class RequestWhyOut(BaseModel):
    code: str
    label: str


class RequestFindingOut(BaseModel):
    """A finding a request is the kept proof of."""

    id: uuid.UUID
    title: str
    severity: str
    role: str


class RequestRowOut(BaseModel):
    scan_id: uuid.UUID
    round: int | None
    seq: int
    check: str
    method: str
    # Masked: the run's credentials when it was stored, the rest when read.
    url: str
    allowed: bool
    status: int | None
    # Why it was refused or got no answer, as labels. Never the run's words.
    why: list[RequestWhyOut]
    elapsed_ms: int | None
    created_at: datetime
    findings: list[RequestFindingOut]


class RequestWhyCountOut(BaseModel):
    code: str
    label: str
    count: int


class RequestCountsOut(BaseModel):
    """See ``request_log.Counts``: ``total`` is the filtered set, every other
    figure is counted without its own filter."""

    total: int
    refused: int
    bands: dict[str, int]
    refused_why: list[RequestWhyCountOut]
    scans: dict[str, int]
    checks: dict[str, int]
    methods: dict[str, int]


class RequestScanOut(BaseModel):
    id: uuid.UUID
    pentest_id: uuid.UUID | None
    round: int | None
    profile: str
    intensity: str
    status: str
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class RequestLogOut(BaseModel):
    rows: list[RequestRowOut]
    # Pass as ``cursor`` for the rows after these; null when these are the last.
    next_cursor: str | None
    # Null when the read was asked not to count (``counts=false``).
    counts: RequestCountsOut | None
    # The scans of the scope, newest first.
    scans: list[RequestScanOut]
    # The most rows the CSV of a filtered list holds.
    export_cap: int
    # A scan's requests are removed this many days after it ended
    # (RS_SCAN_REQUEST_LOG_DAYS). 0: kept.
    kept_days: int


def _refuse(e: request_log.BadRequest) -> HTTPException:
    return HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(e))


def answer(
    db: Session,
    user: User,
    scope: Scope,
    filters: RequestFilters,
    *,
    cursor: str | None,
    limit: int,
    newest_first: bool,
    counts: bool,
) -> RequestLogOut:
    """A page of the scope's request log for ``user``, who may see the scope."""
    try:
        page = request_log.query(
            db,
            scope,
            filters.as_filters(),
            cursor,
            limit,
            newest_first=newest_first,
            counts=counts,
        )
    except request_log.BadRequest as e:
        raise _refuse(e) from e
    # A link to a finding is for those who may read findings.
    links = (
        request_log.proof_links(db, page.rows)
        if has_permission(user.role, Permission.FINDINGS_READ)
        else {}
    )
    c = page.counts
    return RequestLogOut(
        rows=[
            RequestRowOut(
                scan_id=r.scan_id,
                round=r.round,
                seq=r.seq,
                check=r.check,
                method=r.method,
                url=r.url,
                allowed=r.allowed,
                status=r.status,
                why=[RequestWhyOut(code=w.code, label=w.label) for w in r.why],
                elapsed_ms=r.elapsed_ms,
                created_at=r.created_at,
                findings=[
                    RequestFindingOut(
                        id=link.finding_id, title=link.title, severity=link.severity, role=link.role
                    )
                    for link in links.get(r.key, ())
                ],
            )
            for r in page.rows
        ],
        next_cursor=page.next_cursor,
        counts=None
        if c is None
        else RequestCountsOut(
            total=c.total,
            refused=c.refused,
            bands=c.bands,
            refused_why=[
                RequestWhyCountOut(code=code, label=request_log.LABELS[code], count=n)
                for code, n in c.refused_why.items()
            ],
            scans={str(k): v for k, v in c.scans.items()},
            checks=c.checks,
            methods=c.methods,
        ),
        scans=[RequestScanOut(**vars(s)) for s in page.scans],
        export_cap=request_log.EXPORT_CAP,
        kept_days=get_settings().scan_request_log_days,
    )


def export(
    db: Session,
    user: User,
    request: Request,
    scope: Scope,
    filters: RequestFilters,
    target: Target,
) -> Response:
    """The filtered list as a CSV file: the oldest ``EXPORT_CAP`` rows, in
    the order they were sent. How many there are, how many the file holds
    and the cap are in the response's headers, and a file that was cut says
    so in its name. Taking it is written to the audit log."""
    wanted = filters.as_filters()
    try:
        counted = request_log.query(db, scope, wanted, limit=1).counts
        data, rows = request_log.csv_bytes(request_log.export_rows(db, scope, wanted))
    except request_log.BadRequest as e:
        raise _refuse(e) from e
    total = max(counted.total if counted else 0, rows)
    cut = total > rows
    audit.record_read(
        db,
        actor=user,
        action="requests.export",
        entity_type=scope.kind,
        entity_id=scope.id,
        project_id=target.project_id,
        target_id=target.id,
        ip=client_ip(request),
        details={"format": "csv", "rows": rows, "of": total, **filters.named()},
        # Each file taken is a line: two exports an hour apart in filters
        # are two different files.
        every=None,
    )
    name = f"riftscope-requests-{scope.kind}-{scope.id}"
    if cut:
        name += f"-first-{rows}"
    return Response(
        data,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{name}.csv"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "X-Total-Count": str(total),
            "X-Row-Count": str(rows),
            "X-Row-Cap": str(request_log.EXPORT_CAP),
        },
    )
