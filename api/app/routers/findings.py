"""Findings & remediation (Phase 5).

A triage workspace: list + detail, confirm/reject, manual entry; three ratings
(CVSS 4.0 severity the engine proposes and a human confirms, confidence, and a
P1–P4 priority); and a remediation lifecycle enforced by a state machine.
Retest lives in retest.py.
"""

import hashlib
import uuid
from datetime import UTC, date, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy import String, and_, case, cast, func, not_, or_, select
from sqlalchemy.orm import undefer

from app import (
    api_tokens,
    audit,
    entitlements,
    evidence_integrity,
    exploitation,
    finding_text,
    mappings,
    notify,
    risk_acceptance,
    sarif,
    signoff,
    triage,
)
from app.apk.scope import ApkScope
from app.db import get_sessionmaker
from app.deps import DbSession, HumanOnly, client_ip, require, require_any
from app.enums import (
    Confidence,
    FindingStatus,
    LatestRun,
    Priority,
    ResolutionStack,
    ScanEngine,
    Severity,
    TargetType,
)
from app.findings_scope import latest_run, latest_scans
from app.gate import TargetNotActionable, assert_actionable
from app.models import (
    AuditLog,
    Finding,
    FindingExchange,
    FindingScreenshot,
    Project,
    ResolutionGuide,
    Scan,
    Target,
    User,
)
from app.rbac import Permission, Role, has_permission
from app.scanning import cvss4, exchanges, killswitch, retest_approval
from app.scanning import retest as retest_mod
from app.scanning.normalize import canonical_cves
from app.schemas import (
    AssigneeOut,
    FindingExchangeOut,
    FindingHistoryEntryOut,
    FindingOut,
    FindingProofOut,
    FindingRemediationOut,
    FindingRowOut,
    FindingScreenshotOut,
    FindingStepOut,
    FindingStepsOut,
    FindingSummaryOut,
    FindingTriageIn,
    FindingViewsOut,
    ManualFindingIn,
    ResolutionGuideOut,
    RiskAcceptIn,
    SeverityConfirmIn,
)
from app.scoping import (
    can_see_project,
    get_project_or_404,
    get_target_or_404,
    is_restricted,
    visible_projects,
)
from app.serializers import finding_out, finding_row_out, resolution_guide_out, run_ref_out

router = APIRouter(tags=["findings"])

Reader = Annotated[User, Depends(require(Permission.FINDINGS_READ))]
Writer = Annotated[User, Depends(require(Permission.FINDINGS_WRITE))]
Triager = Annotated[User, Depends(require(Permission.FINDINGS_TRIAGE))]
# Triage, or the narrower rights of the person fixing a finding (checked below).
Changer = Annotated[User, Depends(require_any(Permission.FINDINGS_TRIAGE, Permission.FINDINGS_FIX))]
RiskAccepter = Annotated[User, Depends(require(Permission.FINDINGS_ACCEPT_RISK))]

# What the person fixing a finding may do with it, without triage rights: start
# fixing, claim the fix (or take the claim back), and pick it up again after a
# retest reopened it. Confirming, rating, assigning, dismissing and accepting a
# risk stay with triage.
_FIXER_MOVES = {
    (FindingStatus.ASSIGNED, FindingStatus.IN_PROGRESS),
    (FindingStatus.REOPENED, FindingStatus.IN_PROGRESS),
    (FindingStatus.IN_PROGRESS, FindingStatus.FIX_CLAIMED),
    (FindingStatus.FIX_CLAIMED, FindingStatus.IN_PROGRESS),
}
_FIXER_FIELDS = {"status", "fix_note"}


def _check_fixer(actor: User, finding: Finding, fields: dict[str, object]) -> None:
    """Without triage rights, only the assignee changes a finding, and only by a
    fixing move or its fix note."""
    if has_permission(actor.role, Permission.FINDINGS_TRIAGE):
        return
    if finding.assignee_id != actor.id:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "Only the person this finding is assigned to can change it"
        )
    extra = set(fields) - _FIXER_FIELDS
    if extra:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            f"Changing {', '.join(sorted(extra))} needs triage rights",
        )
    new_status = fields.get("status")
    if (
        new_status is not None
        and new_status != finding.status
        and (finding.status, new_status) not in _FIXER_MOVES
    ):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            f"Moving a finding from {finding.status.value} to {new_status} needs triage rights",
        )


Runner = Annotated[User, Depends(require(Permission.SCANS_RUN))]

_SEVERITY_RANK = {
    s: i
    for i, s in enumerate(
        [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
    )
}
_PRIORITY_RANK = {Priority.P1: 0, Priority.P2: 1, Priority.P3: 2, Priority.P4: 3}


# The statuses that still need work: what "unresolved" means in the triage
# queue and on the Overview (web/src/lib/labels.ts, UNRESOLVED_STATUSES).
UNRESOLVED = (
    FindingStatus.OPEN,
    FindingStatus.CONFIRMED,
    FindingStatus.ASSIGNED,
    FindingStatus.IN_PROGRESS,
    FindingStatus.FIX_CLAIMED,
    FindingStatus.RETEST,
    FindingStatus.REOPENED,
)


def _assignee_names(db: DbSession, findings: list[Finding]) -> dict[uuid.UUID, str]:
    """The name of whoever each finding is assigned to: a name only, which a
    client viewer may see too (finding_out shows them no more)."""
    ids = {f.assignee_id for f in findings if f.assignee_id}
    if not ids:
        return {}
    # Never the email: the row goes to client viewers as well.
    return {
        uid: name or "Assigned"
        for uid, name in db.execute(select(User.id, User.name).where(User.id.in_(ids)))
    }


def _runs_of(db: DbSession, findings: list[Finding]) -> dict[uuid.UUID, Scan]:
    """The scans the findings were first and last reported by, by id."""
    ids = {i for f in findings for i in (f.first_scan_id, f.last_scan_id) if i}
    if not ids:
        return {}
    return {s.id: s for s in db.scalars(select(Scan).where(Scan.id.in_(ids)))}


def _rows(db: DbSession, findings: list[Finding], *, ordered: bool = False) -> list[FindingRowOut]:
    """``ordered``: the query already put the findings in the order asked for."""
    target_ids = {f.target_id for f in findings}
    targets = (
        {
            tid: (host, label)
            for tid, host, label in db.execute(
                select(Target.id, Target.hostname, Target.label).where(Target.id.in_(target_ids))
            ).all()
        }
        if target_ids
        else {}
    )
    latest = latest_scans(db, target_ids)
    apk = ApkScope(db, {f.target_id for f in findings if f.engine == ScanEngine.APK})
    names = _assignee_names(db, findings)
    runs = _runs_of(db, findings)
    issued = mappings.of(db, [f.id for f in findings])
    out = [
        finding_row_out(
            f,
            targets.get(f.target_id, ("", ""))[0],
            latest_run(f, latest, apk),
            label=targets.get(f.target_id, ("", ""))[1] or "",
            assignee_name=names.get(f.assignee_id, "") if f.assignee_id else "",
            found_by=runs.get(f.first_scan_id) if f.first_scan_id else None,
            last_seen_by=runs.get(f.last_scan_id) if f.last_scan_id else None,
            issued=issued.get(f.id),
        )
        for f in findings
    ]
    if not ordered:
        out.sort(
            key=lambda f: (
                _PRIORITY_RANK.get(f.priority, 9),
                _SEVERITY_RANK.get(f.severity, 9),
                -f.cvss4_score,
            )
        )
    return out


def _apply_filters(stmt, severity, status_filter, priority):
    if severity is not None:
        stmt = stmt.where(Finding.severity == severity)
    if status_filter is not None:
        stmt = stmt.where(Finding.status == status_filter)
    if priority is not None:
        stmt = stmt.where(Finding.priority == priority)
    return stmt


# ── The triage queue, one page at a time ─────────────────────────────────────
#
# Every finding the user can see is more than a browser should be sent: the
# list is filtered, searched, sorted and cut into pages here. As with scans,
# the body stays a plain list and the number of matches is in X-Total-Count.

PageLimit = Annotated[int, Query(ge=1, le=1000)]
PageOffset = Annotated[int, Query(ge=0)]
FindingSort = Literal["priority", "severity", "title", "target", "cvss", "status", "last_seen"]
SortDir = Literal["asc", "desc"]
# The saved views of the queue (web: the tabs above the Findings list). A
# client viewer reads its own: open, being fixed, fixed and accepted risk.
FindingView = Literal[
    "open",
    "triage",
    "retest",
    "developers",
    "mine",
    "not_retested",
    "closed",
    "all",
    "being_fixed",
    "fixed",
    "accepted_risk",
]
CLOSED_STATUSES = (
    FindingStatus.CLOSED,
    FindingStatus.REMEDIATED,
    FindingStatus.FALSE_POSITIVE,
    FindingStatus.RISK_ACCEPTED,
)
_VIEW_STATUSES: dict[str, tuple[FindingStatus, ...]] = {
    "open": UNRESOLVED,
    "triage": (FindingStatus.OPEN, FindingStatus.REOPENED),
    "retest": (FindingStatus.FIX_CLAIMED, FindingStatus.RETEST),
    "developers": (FindingStatus.ASSIGNED, FindingStatus.IN_PROGRESS),
    "mine": UNRESOLVED,
    "not_retested": UNRESOLVED,
    "closed": CLOSED_STATUSES,
    # A client viewer's views: someone is fixing it, or the fix is being
    # verified; it was fixed; its risk was accepted.
    "being_fixed": (
        FindingStatus.ASSIGNED,
        FindingStatus.IN_PROGRESS,
        FindingStatus.FIX_CLAIMED,
        FindingStatus.RETEST,
    ),
    "fixed": (FindingStatus.CLOSED, FindingStatus.REMEDIATED),
    "accepted_risk": (FindingStatus.RISK_ACCEPTED,),
}


def _in_view(stmt, view: str | None, user: User):
    """The part of a saved view a query can say. "not_retested" also needs
    how each finding stands with its target's latest run: see _not_retested."""
    if view is None or view == "all":
        return stmt
    stmt = stmt.where(Finding.status.in_(_VIEW_STATUSES[view]))
    if view == "mine":
        stmt = stmt.where(Finding.assignee_id == user.id)
    return stmt


def _not_retested(db: DbSession, findings: list[Finding]) -> list[Finding]:
    """The findings the latest run of their target did not check again: still
    open, and not taken as fixed (app/findings_scope.py, NOT_CHECKED)."""
    latest = latest_scans(db, {f.target_id for f in findings})
    apk = ApkScope(db, {f.target_id for f in findings if f.engine == ScanEngine.APK})
    return [f for f in findings if latest_run(f, latest, apk) == LatestRun.NOT_CHECKED]


# Critical first is "descending": the rank grows with the severity.
_SEVERITY_ORDER = case(
    {s: len(_SEVERITY_RANK) - rank for s, rank in _SEVERITY_RANK.items()}, value=Finding.severity
)
_PRIORITY_ORDER = case(_PRIORITY_RANK, value=Finding.priority, else_=None)


def _like(text: str) -> str:
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def _is_lead():
    """``triage.is_lead`` as a condition of a query."""
    return and_(
        Finding.status == FindingStatus.OPEN,
        Finding.signed_off_at.is_(None),
        or_(Finding.is_manual.is_(True), Finding.confidence != Confidence.HIGH),
    )


def _holds_a_report():
    """``signoff.holding`` of a finding of a report's body, as a condition of
    a query: established, not called false, and without a sign-off or with
    nothing on record behind it."""
    return and_(
        not_(_is_lead()),
        Finding.status != FindingStatus.FALSE_POSITIVE,
        or_(Finding.signed_off_at.is_(None), Finding.evidence_state == signoff.NONE),
    )


def _queue(
    user: User,
    severity,
    status_filter,
    priority,
    unresolved: bool,
    q: str,
    lead: bool | None = None,
    rule: uuid.UUID | None = None,
    awaiting: bool | None = None,
):
    """The findings ``user`` can see that pass the filters, joined to their
    target. ``lead``: only the leads, or only what is established. ``rule``:
    only those a false-positive rule holds. ``awaiting``: only those that
    hold a report back from release (app/signoff.py), or only the others."""
    from app.models import Project

    eng_ids = select(visible_projects(select(Project.id), user).subquery().c.id)
    stmt = _apply_filters(
        select(Finding)
        .join(Target, Target.id == Finding.target_id)
        .where(Finding.project_id.in_(eng_ids)),
        severity,
        status_filter,
        priority,
    )
    if unresolved:
        stmt = stmt.where(Finding.status.in_(UNRESOLVED))
    if lead is not None:
        stmt = stmt.where(_is_lead() if lead else not_(_is_lead()))
    if rule is not None:
        stmt = stmt.where(Finding.suppressed_by_rule_id == rule)
    if awaiting is not None:
        stmt = stmt.where(_holds_a_report() if awaiting else not_(_holds_a_report()))
    if q.strip():
        pattern = _like(q.strip())
        stmt = stmt.where(
            or_(
                *(
                    column.ilike(pattern, escape="\\")
                    for column in (
                        Finding.title,
                        # The title a person gave an engine's finding.
                        Finding.title_override,
                        Finding.cwe,
                        Finding.cve,
                        Finding.endpoint,
                        Finding.param,
                        Finding.owasp_category,
                        Target.hostname,
                    )
                )
            )
        )
    return stmt


def _order(sort: FindingSort | None, direction: SortDir | None):
    """ORDER BY for the queue. Without a sort: most urgent first, as the list
    has always come. A finding with nothing in the sorted column (no priority
    yet, no CVSS score) goes last whichever way the column is sorted."""
    if sort is None:
        return (
            _PRIORITY_ORDER.asc().nulls_last(),
            _SEVERITY_ORDER.desc(),
            Finding.cvss4_score.desc(),
            Finding.id,
        )
    column = {
        "priority": _PRIORITY_ORDER,
        "severity": _SEVERITY_ORDER,
        "title": func.lower(Finding.title),
        "target": func.lower(Target.hostname),
        "cvss": func.nullif(Finding.cvss4_score, 0),
        "status": cast(Finding.status, String),
        "last_seen": Finding.last_seen_at,
    }[sort]
    # A column that starts with its largest value (severity, score, newest).
    descending = {"severity", "cvss", "last_seen"}
    way = direction or ("desc" if sort in descending else "asc")
    ordered = column.desc() if way == "desc" else column.asc()
    return (ordered.nulls_last(), Finding.id)


@router.get("/findings", response_model=list[FindingRowOut])
def list_all_findings(
    user: Reader,
    db: DbSession,
    response: Response,
    severity: Severity | None = None,
    status_filter: FindingStatus | None = Query(default=None, alias="status"),
    priority: Priority | None = None,
    unresolved: bool = False,
    lead: bool | None = None,
    q: Annotated[str, Query(max_length=200)] = "",
    sort: FindingSort | None = None,
    direction: SortDir | None = Query(default=None, alias="dir"),
    limit: PageLimit = 200,
    offset: PageOffset = 0,
    view: FindingView | None = None,
    rule: uuid.UUID | None = None,
    awaiting: bool | None = None,
) -> list[FindingRowOut]:
    """Findings across the projects the user can see — the triage queue.

    ``unresolved`` keeps the statuses that still need work; ``lead`` keeps the
    leads (true) or what is established (false); ``q`` searches the title, CWE,
    CVE, endpoint, parameter, OWASP category and target host. ``view`` keeps one
    saved view of the queue (FindingView); ``rule`` the findings one
    false-positive rule holds; ``awaiting`` those that hold a report back from
    release: nobody signed them off, or nothing is on record behind them."""
    stmt = _in_view(
        _queue(user, severity, status_filter, priority, unresolved, q, lead, rule, awaiting),
        view,
        user,
    )
    if view == "not_retested":
        kept = _not_retested(db, list(db.scalars(stmt.order_by(*_order(sort, direction)))))
        response.headers["X-Total-Count"] = str(len(kept))
        return _rows(db, kept[offset : offset + limit], ordered=True)
    total = db.scalar(select(func.count()).select_from(stmt.order_by(None).subquery())) or 0
    response.headers["X-Total-Count"] = str(total)
    page = db.scalars(stmt.order_by(*_order(sort, direction)).limit(limit).offset(offset))
    return _rows(db, list(page), ordered=True)


@router.get("/findings/summary", response_model=FindingSummaryOut)
def summarize_findings(
    user: Reader,
    db: DbSession,
    severity: Severity | None = None,
    status_filter: FindingStatus | None = Query(default=None, alias="status"),
    priority: Priority | None = None,
    unresolved: bool = False,
    lead: bool | None = None,
    q: Annotated[str, Query(max_length=200)] = "",
    view: FindingView | None = None,
    rule: uuid.UUID | None = None,
    awaiting: bool | None = None,
) -> FindingSummaryOut:
    """How many findings pass the same filters as the list, by severity and by
    status: the numbers a page shows without loading the findings themselves.
    ``leads`` is how many of them are leads."""
    matching = _in_view(
        _queue(user, severity, status_filter, priority, unresolved, q, lead, rule, awaiting),
        view,
        user,
    ).order_by(None)
    if view == "not_retested":
        kept = _not_retested(db, list(db.scalars(matching)))
        by_sev = dict.fromkeys(Severity, 0)
        by_state = dict.fromkeys(FindingStatus, 0)
        for f in kept:
            by_sev[f.severity] += 1
            by_state[f.status] += 1
        return FindingSummaryOut(
            total=len(kept),
            by_severity=by_sev,
            by_status=by_state,
            leads=sum(1 for f in kept if triage.lead(f)),
        )
    leads = db.scalar(select(func.count()).select_from(matching.where(_is_lead()).subquery()))
    counts = matching.with_only_columns(Finding.severity, Finding.status, func.count()).group_by(
        Finding.severity, Finding.status
    )
    by_severity = dict.fromkeys(Severity, 0)
    by_status = dict.fromkeys(FindingStatus, 0)
    for sev, state, n in db.execute(counts):
        by_severity[sev] += n
        by_status[state] += n
    return FindingSummaryOut(
        total=sum(by_severity.values()),
        by_severity=by_severity,
        by_status=by_status,
        leads=leads or 0,
    )


@router.get("/findings/views", response_model=FindingViewsOut)
def count_finding_views(user: Reader, db: DbSession) -> FindingViewsOut:
    """How many of the findings ``user`` can see each saved view holds."""
    base = _queue(user, None, None, None, False, "").order_by(None)
    by_status = dict(
        db.execute(
            base.with_only_columns(Finding.status, func.count()).group_by(Finding.status)
        ).all()
    )

    def count(statuses: tuple[FindingStatus, ...]) -> int:
        return sum(by_status.get(s, 0) for s in statuses)

    open_now = list(db.scalars(base.where(Finding.status.in_(UNRESOLVED))))
    return FindingViewsOut(
        open=count(UNRESOLVED),
        triage=count(_VIEW_STATUSES["triage"]),
        retest=count(_VIEW_STATUSES["retest"]),
        developers=count(_VIEW_STATUSES["developers"]),
        mine=sum(1 for f in open_now if f.assignee_id == user.id),
        not_retested=len(_not_retested(db, open_now)),
        closed=count(CLOSED_STATUSES),
        all=sum(by_status.values()),
    )


@router.get("/projects/{project_id}/findings", response_model=list[FindingRowOut])
def list_project_findings(
    project_id: uuid.UUID,
    user: Reader,
    db: DbSession,
    severity: Severity | None = None,
    status_filter: FindingStatus | None = Query(default=None, alias="status"),
    priority: Priority | None = None,
) -> list[FindingRowOut]:
    get_project_or_404(db, user, project_id)
    stmt = _apply_filters(
        select(Finding).where(Finding.project_id == project_id),
        severity,
        status_filter,
        priority,
    )
    return _rows(db, list(db.scalars(stmt)))


@router.get("/targets/{target_id}/findings", response_model=list[FindingRowOut])
def list_target_findings(target_id: uuid.UUID, user: Reader, db: DbSession) -> list[FindingRowOut]:
    get_target_or_404(db, user, target_id)
    stmt = select(Finding).where(Finding.target_id == target_id)
    return _rows(db, list(db.scalars(stmt)))


@router.get("/scans/{scan_id}/findings", response_model=list[FindingRowOut])
def list_scan_findings(scan_id: uuid.UUID, user: Reader, db: DbSession) -> list[FindingRowOut]:
    """The findings one scan run produced or re-observed — that run's report."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found")
    get_target_or_404(db, user, scan.target_id)  # scope check
    if scan.finding_ids:
        ids = [uuid.UUID(i) for i in scan.finding_ids]
        stmt = select(Finding).where(Finding.id.in_(ids))
    else:
        # Runs from before finding_ids was recorded: best effort from the lineage.
        stmt = select(Finding).where(
            (Finding.first_scan_id == scan.id) | (Finding.last_scan_id == scan.id)
        )
    return _rows(db, list(db.scalars(stmt)))


def _sarif(
    db: DbSession,
    findings: list[Finding],
    min_severity: Severity,
    name: str,
    *,
    reader: User,
    request: Request,
    of: tuple[str, uuid.UUID],
    project_id: uuid.UUID | None,
    target_id: uuid.UUID | None,
) -> JSONResponse:
    from app.config import get_settings

    target_ids = {f.target_id for f in findings}
    targets = (
        {t.id: t for t in db.scalars(select(Target).where(Target.id.in_(target_ids)))}
        if target_ids
        else {}
    )
    document = sarif.build(
        findings,
        targets,
        public_url=get_settings().public_url,
        min_severity=min_severity,
        issued=mappings.of(db, [f.id for f in findings]),
    )
    # Findings taken away as a file: who took which, once an hour each.
    audit.record_read(
        db,
        actor=reader,
        action="findings.export",
        entity_type=of[0],
        entity_id=of[1],
        project_id=project_id,
        target_id=target_id,
        ip=client_ip(request),
        details={"format": "sarif", "findings": len(document["runs"][0]["results"])},
    )
    return JSONResponse(
        document,
        media_type="application/sarif+json",
        headers={"Content-Disposition": f'attachment; filename="{name}.sarif"'},
    )


@router.get("/scans/{scan_id}/findings.sarif")
def scan_findings_sarif(
    scan_id: uuid.UUID,
    user: Reader,
    db: DbSession,
    request: Request,
    min_severity: Severity = Severity.INFO,
) -> JSONResponse:
    """The findings one scan run produced or re-observed, as SARIF 2.1.0 — for
    a CI job or a code-scanning dashboard (app/sarif.py). Evidence is left
    out; each result links to the finding."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found")
    get_target_or_404(db, user, scan.target_id)  # scope check
    if scan.finding_ids:
        stmt = select(Finding).where(Finding.id.in_([uuid.UUID(i) for i in scan.finding_ids]))
    else:
        stmt = select(Finding).where(
            (Finding.first_scan_id == scan.id) | (Finding.last_scan_id == scan.id)
        )
    return _sarif(
        db,
        list(db.scalars(stmt)),
        min_severity,
        f"riftscope-scan-{scan.id}",
        reader=user,
        request=request,
        of=("scan", scan.id),
        project_id=scan.project_id,
        target_id=scan.target_id,
    )


@router.get("/targets/{target_id}/findings.sarif")
def target_findings_sarif(
    target_id: uuid.UUID,
    user: Reader,
    db: DbSession,
    request: Request,
    min_severity: Severity = Severity.INFO,
    unresolved: bool = True,
) -> JSONResponse:
    """A target's findings as SARIF 2.1.0: those that still need work, or with
    ``unresolved=false`` all of them (the decided ones marked as suppressed)."""
    target = get_target_or_404(db, user, target_id)
    stmt = select(Finding).where(Finding.target_id == target_id)
    if unresolved:
        stmt = stmt.where(Finding.status.in_(UNRESOLVED))
    return _sarif(
        db,
        list(db.scalars(stmt)),
        min_severity,
        f"riftscope-target-{target_id}",
        reader=user,
        request=request,
        of=("target", target_id),
        project_id=target.project_id,
        target_id=target_id,
    )


@router.get("/assignees", response_model=list[AssigneeOut])
def list_assignees(
    user: Triager, db: DbSession, project_id: uuid.UUID | None = None
) -> list[AssigneeOut]:
    """Active staff a finding can be assigned to; with ``project_id``, those
    who can open that project (the rule a finding's assignment is held to).

    Only someone who can assign needs the list, so it takes the triage
    permission rather than read access: a client viewer must not be handed the
    assessment team's names, addresses and roles. Client viewers are read-only
    and are not offered as assignees either.
    """
    users = db.scalars(
        select(User)
        .where(User.is_active.is_(True), User.role != Role.CLIENT_VIEWER)
        .order_by(User.name)
    )
    project = get_project_or_404(db, user, project_id) if project_id is not None else None
    return [
        AssigneeOut.model_validate(u)
        for u in users
        if project is None or can_see_project(u, project, db)
    ]


def _get_finding(
    db: DbSession, user: User, finding_id: uuid.UUID, *, to_change: bool = False
) -> Finding:
    """The finding, if ``user`` may see it. ``to_change`` takes its row lock
    and reads it afresh: two triagers deciding on one finding at once (or a
    decision and a tracker sync) are then taken one after the other, each
    judging the status the other left — not both the status they loaded."""
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found")
    get_target_or_404(db, user, finding.target_id)  # scope check
    if to_change:
        db.execute(select(Finding.id).where(Finding.id == finding_id).with_for_update())
        db.refresh(finding)
    return finding


@router.get("/findings/{finding_id}", response_model=FindingOut)
def get_finding(finding_id: uuid.UUID, user: Reader, db: DbSession, request: Request) -> FindingOut:
    finding = _get_finding(db, user, finding_id)
    _read(db, user, request, finding, "finding.read")
    out = finding_out(finding, viewer=user)
    target = db.get(Target, finding.target_id)
    if target is not None:
        out.target_label = target.label or ""
        out.target_hostname = target.hostname
    runs = _runs_of(db, [finding])
    out.found_by = run_ref_out(runs.get(finding.first_scan_id) if finding.first_scan_id else None)
    out.last_seen_by = run_ref_out(runs.get(finding.last_scan_id) if finding.last_scan_id else None)
    apk = ApkScope(db, {finding.target_id} if finding.engine == ScanEngine.APK else set())
    out.latest_run = latest_run(finding, latest_scans(db, {finding.target_id}), apk)
    if finding.imported_by and not is_restricted(user):
        # Who imported it, by name: the team's, not the client's, to read.
        out.imported_by_name = (
            db.scalar(select(User.name).where(User.id == finding.imported_by)) or "A team member"
        )
    return out


def _read(
    db: DbSession,
    user: User,
    request: Request,
    finding: Finding,
    action: str,
    details: dict | None = None,
) -> None:
    """That ``user`` read ``finding`` (or its proof): a line of the audit log,
    once an hour per reader (app/audit.py, ``record_read``)."""
    audit.record_read(
        db,
        actor=user,
        action=action,
        entity_type="finding",
        entity_id=finding.id,
        project_id=finding.project_id,
        target_id=finding.target_id,
        ip=client_ip(request),
        details=details,
    )


# What a finding's history shows of an audit entry's details: what moved and
# why. Not a tracker's address, a token's prefix, a proposal's or a user's id.
_HISTORY_DETAILS = frozenset(
    {
        "from",
        "to",
        "changed",
        "score",
        "severity",
        "verify",
        "reproduced",
        "verdict",
        "status",
        "until",
        "reason",
        "remembered",
        "rule_title",
        "expired_on",
        "provider",
        "key",
        # A change to its text, a file attached or removed, a CVSS 3.1 rating
        # (app/routers/finding_work.py), and another tool's result that named
        # it (app/routers/finding_import.py).
        "filename",
        "caption",
        "size",
        "sha256",
        "vector",
        "band",
        "previous",
        "tool",
        # A retest a person did by hand: what it came to (app/retests.py).
        "outcome",
    }
)
# What a field was and became: for the team. A client viewer is told which
# fields changed, not what an earlier draft said.
_HISTORY_TEAM_DETAILS = frozenset({"before", "after"})
_HISTORY_LIMIT = 200


def _as_uuid(value: object) -> uuid.UUID | None:
    if isinstance(value, uuid.UUID):
        return value
    if not isinstance(value, str):
        return None
    try:
        return uuid.UUID(value)
    except ValueError:
        return None


@router.get("/findings/{finding_id}/history", response_model=list[FindingHistoryEntryOut])
def finding_history(
    finding_id: uuid.UUID, user: Reader, db: DbSession
) -> list[FindingHistoryEntryOut]:
    """Who moved the finding and what they changed, newest first: for anyone
    who may read the finding, not only those who read the audit log. People
    are named, never given by address."""
    finding = _get_finding(db, user, finding_id)
    entries = list(
        db.scalars(
            select(AuditLog)
            .where(
                # Every entry about a finding carries its project: the index
                # on project_id finds them without reading the whole log.
                AuditLog.project_id == finding.project_id,
                AuditLog.entity_type == "finding",
                AuditLog.entity_id == str(finding.id),
                # What changed, not who read it.
                AuditLog.action.not_in(audit.READ_ACTIONS),
            )
            .order_by(AuditLog.id.desc())
            .limit(_HISTORY_LIMIT)
        )
    )
    people = {e.actor_id for e in entries if e.actor_id} | {
        uid for e in entries if (uid := _as_uuid((e.details or {}).get("assignee_id")))
    }
    names: dict[uuid.UUID, str] = (
        {
            uid: name
            for uid, name in db.execute(select(User.id, User.name).where(User.id.in_(people)))
        }
        if people
        else {}
    )

    def name_of(uid: uuid.UUID | None) -> str:
        # A person whose name was never set is still a person, not an address.
        return (names.get(uid) or "A team member") if uid else ""

    out = []
    for e in entries:
        raw = e.details or {}
        shown: dict[str, object] = {
            k: v
            for k, v in raw.items()
            if k in _HISTORY_DETAILS or (k in _HISTORY_TEAM_DETAILS and not is_restricted(user))
        }
        if "assignee_id" in raw:
            # The person it was given to, by name; "" when it was unassigned.
            shown["assignee"] = name_of(_as_uuid(raw["assignee_id"]))
        out.append(
            FindingHistoryEntryOut(
                id=e.id,
                created_at=e.created_at,
                action=e.action,
                actor_name=name_of(e.actor_id),
                details=shown,
            )
        )
    return out


def _exchanges(
    db: DbSession, finding_id: uuid.UUID, *, earlier: bool = False
) -> list[FindingExchange]:
    """A finding's kept requests and answers: the scan's first, in the order
    its check gave them, then a retest's. The current ones — or, with
    ``earlier``, those a newer scan or retest superseded."""
    current = (
        FindingExchange.superseded_at.is_not(None)
        if earlier
        else FindingExchange.superseded_at.is_(None)
    )
    rows = db.scalars(
        select(FindingExchange)
        .where(FindingExchange.finding_id == finding_id, current)
        .order_by(
            (FindingExchange.role == exchanges.RETEST).asc(),
            FindingExchange.position,
            FindingExchange.created_at,
        )
    ).all()
    return list(rows)


def _screenshot(db: DbSession, finding_id: uuid.UUID) -> FindingScreenshot | None:
    """The finding's current screenshot, with its bytes."""
    return db.scalar(
        select(FindingScreenshot)
        .where(
            FindingScreenshot.finding_id == finding_id,
            FindingScreenshot.superseded_at.is_(None),
        )
        .options(undefer(FindingScreenshot.data))
    )


def _evidence_changed(
    db: DbSession, user: User, request: Request, finding: Finding, records: list[str]
) -> None:
    """Write to the audit log that stored evidence of a finding no longer
    matches its digest: once an hour a reader, like a read."""
    _read(
        db,
        user,
        request,
        finding,
        "evidence.changed",
        {"records": records[:50], "found_by": "a read of the finding's proof"},
    )


@router.get("/findings/{finding_id}/proof", response_model=FindingProofOut)
def get_finding_proof(
    finding_id: uuid.UUID, user: Reader, db: DbSession, request: Request
) -> FindingProofOut:
    """The requests and answers that showed the finding, as the scan sent and
    got them — masked — and whether a screenshot was kept."""
    finding = _get_finding(db, user, finding_id)
    _read(db, user, request, finding, "finding.proof_read")
    changed: list[str] = []

    def shown(row: FindingExchange) -> FindingExchangeOut:
        out = FindingExchangeOut.model_validate(row)
        out.curl = exchanges.curl(row)
        # Held to its digest each time it is read: a record changed after it
        # was stored says so, here and in the audit log.
        out.intact = evidence_integrity.exchange_intact(row)
        if out.intact is False:
            changed.append(f"exchange {row.id}")
        return out

    rows = [shown(row) for row in _exchanges(db, finding.id)]
    earlier = [shown(row) for row in _exchanges(db, finding.id, earlier=True)]
    earlier.sort(key=lambda e: e.superseded_at or e.created_at, reverse=True)
    shot = _screenshot(db, finding.id)
    picture = None
    if shot is not None:
        picture = FindingScreenshotOut.model_validate(shot)
        picture.intact = evidence_integrity.screenshot_intact(shot)
        if picture.intact is False:
            changed.append(f"screenshot {shot.id}")
    if changed:
        _evidence_changed(db, user, request, finding, changed)
    return FindingProofOut(
        exchanges=rows, screenshot=picture, earlier=earlier, changed=len(changed)
    )


@router.get("/findings/{finding_id}/steps", response_model=FindingStepsOut)
def get_finding_steps(finding_id: uuid.UUID, user: Reader, db: DbSession) -> FindingStepsOut:
    """Steps to see the finding again: what its answer was compared with,
    then the request that showed it, each with a command that sends the
    same request. Made from the proof that was kept, masked as it is."""
    finding = _get_finding(db, user, finding_id)
    return FindingStepsOut(
        steps=[FindingStepOut(**s) for s in exchanges.steps(_exchanges(db, finding.id))]
    )


@router.get("/findings/{finding_id}/proof.har")
def get_finding_proof_har(
    finding_id: uuid.UUID, user: Reader, db: DbSession, request: Request
) -> Response:
    """The same as an HTTP Archive, for a proxy or a browser's developer tools."""
    finding = _get_finding(db, user, finding_id)
    rows = _exchanges(db, finding.id)
    if not rows:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No request was kept for this finding")
    _read(db, user, request, finding, "finding.proof_read")
    return JSONResponse(
        exchanges.har(rows),
        headers={
            "Content-Disposition": f'attachment; filename="finding-{finding.id}.har"',
            "Cache-Control": "no-store",
        },
    )


@router.get("/findings/{finding_id}/screenshot")
def get_finding_screenshot(
    finding_id: uuid.UUID, user: Reader, db: DbSession, request: Request
) -> Response:
    """What the scan's browser showed when it witnessed the finding."""
    finding = _get_finding(db, user, finding_id)
    shot = _screenshot(db, finding.id)
    if shot is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No screenshot was kept for this finding")
    _read(db, user, request, finding, "finding.proof_read")
    intact = evidence_integrity.screenshot_intact(shot)
    if intact is False:
        _evidence_changed(db, user, request, finding, [f"screenshot {shot.id}"])
    return Response(
        shot.data,
        media_type=shot.content_type,
        headers={
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Content-Disposition": "inline",
            # The digest taken when the picture was stored, and whether these
            # bytes still match it.
            "X-Evidence-Digest": f"{shot.digest_alg}:{shot.digest}" if shot.digest else "",
            "X-Evidence-Integrity": {True: "intact", False: "changed", None: "no-digest"}[intact],
        },
    )


@router.post(
    "/targets/{target_id}/findings",
    response_model=FindingOut,
    status_code=status.HTTP_201_CREATED,
)
def create_manual_finding(
    target_id: uuid.UUID, body: ManualFindingIn, actor: Writer, db: DbSession, request: Request
) -> FindingOut:
    """Manually enter a finding (e.g. from hands-on testing the scanner can't do)."""
    target = get_target_or_404(db, actor, target_id)
    vector = body.cvss4_vector or cvss4.propose_from_cvss31("", body.severity)
    if body.cvss4_vector and not cvss4.is_valid(body.cvss4_vector):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Invalid CVSS 4.0 vector")
    score4, sev4 = cvss4.score(vector)
    # A vector the tester supplied is their rating, and the severity is what
    # it says — as when a vector is confirmed later. Left as typed beside it,
    # "low" with a 10.0 vector was stored as a confirmed low.
    severity = sev4 if body.cvss4_vector else body.severity
    cve = canonical_cves(body.cve)
    if body.cve.strip() and not cve:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, "CVE ids look like CVE-2021-41773"
        )
    try:
        case = finding_text.test_case(body.test_case_id)
        weakness = finding_text.cwe(body.cwe)
    except ValueError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e
    unique = hashlib.sha256(f"manual|{target_id}|{body.title}|{uuid.uuid4()}".encode()).hexdigest()
    finding = Finding(
        project_id=target.project_id,
        target_id=target.id,
        fingerprint=unique,
        title=body.title,
        description=body.description,
        severity=severity,
        confidence=body.confidence,
        cwe=weakness,
        cve=cve,
        owasp_category=body.owasp_category,
        endpoint=body.endpoint,
        param=body.param,
        evidence=body.evidence,
        engine="baseline",
        status=FindingStatus.OPEN,
        is_manual=True,
        cvss4_vector=vector,
        cvss4_proposed_vector=vector,
        cvss4_score=score4,
        severity_confirmed=bool(body.cvss4_vector),
        priority=triage.propose_priority(severity, body.confidence),
        last_seen_at=datetime.now(UTC),
        # What a person writes beside the description (app/finding_text.py).
        steps_to_reproduce=finding_text.mask(body.steps_to_reproduce),
        impact=body.impact,
        tester_remediation=body.tester_remediation,
        tester_references=[r.model_dump() for r in body.tester_references],
        test_case_id=case,
    )
    # What the feed in use says of its CVEs, as a scan's finding keeps it:
    # the known-exploited flag (and the priority a band higher), the day
    # added, the catalogue, and EPSS (app/exploitation.py).
    exploitation.feed(db).keep(finding)
    db.add(finding)
    db.flush()
    # A person who writes a finding down with something behind it vouches for
    # it. With nothing behind it, or written through an API token, it is a
    # lead until a person signs it off (app/signoff.py).
    signed = False
    if signoff.by_person(request):
        try:
            signoff.sign(db, finding, actor)
            signed = True
        except signoff.Refused:
            pass
    else:
        signoff.refresh(db, [finding])
    # Filed under the lists of today, on record (app/mappings.py).
    mappings.issue(db, finding, api=target.type == TargetType.API)
    audit.record(
        db,
        actor=actor,
        action="finding.manual_create",
        entity_type="finding",
        entity_id=finding.id,
        project_id=finding.project_id,
        target_id=finding.target_id,
        ip=client_ip(request),
        details={
            "title": body.title,
            "severity": body.severity.value,
            "signed_off": signed,
            "evidence_state": finding.evidence_state,
        },
    )
    db.commit()
    return finding_out(finding)


def _sign_off(db: DbSession, finding: Finding, actor: User, request: Request, doing: str) -> str:
    """Sign ``finding`` off as ``actor``, or say why not. Returns ``"given"``."""
    if not signoff.by_person(request):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            f"{doing} needs a signed-in person: an API token cannot sign a finding off",
        )
    try:
        signoff.sign(db, finding, actor)
    except signoff.Refused as e:
        raise HTTPException(status.HTTP_409_CONFLICT, e.message) from e
    return "given"


@router.post("/findings/{finding_id}/sign-off", response_model=FindingOut)
def sign_off_finding(
    finding_id: uuid.UUID, actor: Triager, db: DbSession, request: Request
) -> FindingOut:
    """A person vouches for a finding, with what stands behind it. An open
    finding is confirmed by it; any other keeps its status (one whose risk was
    accepted or that a scan closed before anybody had signed it off)."""
    finding = _get_finding(db, actor, finding_id, to_change=True)
    if signoff.is_signed(finding):
        raise HTTPException(status.HTTP_409_CONFLICT, "This finding is already signed off")
    before = finding.status
    _sign_off(db, finding, actor, request, "Signing a finding off")
    if finding.status == FindingStatus.OPEN:
        finding.status = FindingStatus.CONFIRMED
    finding.triaged_by = actor.id
    audit.record(
        db,
        actor=actor,
        action="finding.sign_off",
        entity_type="finding",
        entity_id=finding.id,
        project_id=finding.project_id,
        target_id=finding.target_id,
        ip=client_ip(request),
        details={
            "from": before.value,
            "to": finding.status.value,
            "evidence_state": finding.evidence_state,
        },
    )
    db.commit()
    return finding_out(finding)


@router.patch("/findings/{finding_id}", response_model=FindingOut)
def update_finding(
    finding_id: uuid.UUID, body: FindingTriageIn, actor: Changer, db: DbSession, request: Request
) -> FindingOut:
    """Lifecycle update: status transition, priority, assignee and notes. The
    person fixing a finding, without triage rights, may only move it through
    fixing and write its fix note."""
    finding = _get_finding(db, actor, finding_id, to_change=True)
    fields = body.model_dump(exclude_unset=True)
    _check_fixer(actor, finding, fields)
    before = finding.status.value

    if "assignee_id" in fields:
        if fields["assignee_id"] is not None:
            assignee = db.get(User, fields["assignee_id"])
            if assignee is None or not assignee.is_active:
                raise HTTPException(status.HTTP_400_BAD_REQUEST, "Unknown or inactive assignee")
            # Whoever a finding is given to can open it. Someone pinned to
            # another client could not, and their name would be shown to this
            # one; nor someone a restricted project is closed to.
            project = db.get(Project, finding.project_id)
            if fields["assignee_id"] != finding.assignee_id and (
                assignee.role == Role.CLIENT_VIEWER
                or project is None
                or not can_see_project(assignee, project, db)
            ):
                raise HTTPException(
                    status.HTTP_400_BAD_REQUEST,
                    "The assignee cannot work on this project's findings",
                )
        finding.assignee_id = fields["assignee_id"]
    if "priority" in fields:
        finding.priority = fields["priority"]
    if "triage_note" in fields and fields["triage_note"] is not None:
        finding.triage_note = fields["triage_note"]
    if "fix_note" in fields and fields["fix_note"] is not None:
        finding.fix_note = fields["fix_note"]

    new_status = fields.get("status")
    sign_off = ""
    if new_status is not None and new_status != finding.status:
        if new_status == FindingStatus.RISK_ACCEPTED:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                "Use the risk-accept endpoint — an expiry and approver are required",
            )
        if not triage.can_transition(finding.status, new_status):
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                f"Cannot move a finding from {finding.status.value} to {new_status.value}",
            )
        if new_status == FindingStatus.ASSIGNED and finding.assignee_id is None:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST, "Assign a user before moving to Assigned"
            )
        # Leaving risk-accepted clears the acceptance.
        if finding.status == FindingStatus.RISK_ACCEPTED:
            finding.risk_accepted_until = None
            finding.risk_accepted_by = None
        if new_status == FindingStatus.CONFIRMED and not signoff.is_signed(finding):
            # Confirming is a person vouching for the finding, with what
            # stands behind it (app/signoff.py).
            sign_off = _sign_off(db, finding, actor, request, "Confirming a finding")
        elif (
            finding.status == FindingStatus.CONFIRMED and new_status == FindingStatus.OPEN
        ) or new_status == FindingStatus.FALSE_POSITIVE:
            # The confirmation is taken back, or the finding is called false.
            sign_off = "withdrawn" if signoff.withdraw(finding) else ""
        finding.status = new_status

    finding.triaged_by = actor.id
    details: dict[str, object] = {
        "from": before,
        "to": finding.status.value,
        "changed": sorted(fields),
    }
    if sign_off:
        details["sign_off"] = sign_off
        details["evidence_state"] = finding.evidence_state
    if "assignee_id" in fields:
        # Who it was given to, so its history can name them.
        details["assignee_id"] = str(finding.assignee_id) if finding.assignee_id else None
    audit.record(
        db,
        actor=actor,
        action="finding.update",
        entity_type="finding",
        entity_id=finding.id,
        project_id=finding.project_id,
        target_id=finding.target_id,
        ip=client_ip(request),
        details=details,
    )
    db.commit()
    return finding_out(finding)


@router.get("/resolutions", response_model=list[ResolutionGuideOut])
def list_resolutions(
    user: Reader,
    db: DbSession,
    cwe: str | None = None,
    stack: ResolutionStack | None = None,
) -> list[ResolutionGuideOut]:
    """The resolution library, optionally filtered by CWE and/or stack."""
    stmt = select(ResolutionGuide)
    if cwe:
        stmt = stmt.where(ResolutionGuide.cwe == cwe)
    if stack is not None:
        stmt = stmt.where(ResolutionGuide.stack == stack)
    stmt = stmt.order_by(ResolutionGuide.cwe, ResolutionGuide.stack)
    return [resolution_guide_out(g) for g in db.scalars(stmt)]


@router.get("/findings/{finding_id}/resolution", response_model=ResolutionGuideOut | None)
def finding_resolution(
    finding_id: uuid.UUID, user: Reader, db: DbSession
) -> ResolutionGuideOut | None:
    """Resolution guidance for a finding: its CWE, preferring the target's stack,
    falling back to generic guidance."""
    finding = _get_finding(db, user, finding_id)
    if not finding.cwe:
        return None
    target = db.get(Target, finding.target_id)
    stack = target.tech_stack if target else ResolutionStack.GENERIC
    guide = db.scalar(
        select(ResolutionGuide).where(
            ResolutionGuide.cwe == finding.cwe, ResolutionGuide.stack == stack
        )
    )
    if guide is None and stack != ResolutionStack.GENERIC:
        guide = db.scalar(
            select(ResolutionGuide).where(
                ResolutionGuide.cwe == finding.cwe,
                ResolutionGuide.stack == ResolutionStack.GENERIC,
            )
        )
    return resolution_guide_out(guide) if guide else None


# What the endpoint passes straight through from the advice.
_ADVICE_FIELDS = (
    "source",
    "title",
    "summary",
    "short_term",
    "permanent_fix",
    "code_example",
    "code_language",
    "verify",
    "references",
    "action",
    "engine_advice",
)


@router.get("/findings/{finding_id}/remediation", response_model=FindingRemediationOut)
def finding_remediation(
    finding_id: uuid.UUID,
    user: Reader,
    db: DbSession,
    stack: ResolutionStack | None = None,
    lang: Literal["en", "id"] = "en",
) -> FindingRemediationOut:
    """How to fix this finding: the same advice the reports print, tailored to
    what was found (the header, cookie, parameter or path) rather than looked up
    by CWE alone, with a code example for the target's stack and the steps that
    confirm the fix. ``stack`` previews another stack's example."""
    from app.reporting.dataset import finding_advice
    from app.reporting.i18n import t

    finding = _get_finding(db, user, finding_id)
    target = db.get(Target, finding.target_id)
    target_stack = target.tech_stack if target else ResolutionStack.GENERIC
    chosen = stack or target_stack
    advice = finding_advice(db, finding, lang, chosen)
    return FindingRemediationOut(
        **{k: advice[k] for k in _ADVICE_FIELDS},
        source_label=t(lang, "src." + advice["source"]),
        # A library guide says which stack it is for; everything else follows the request.
        stack=ResolutionStack(advice.get("stack") or chosen)
        if advice["source"] == "library"
        else chosen,
        target_stack=target_stack,
    )


@router.post("/findings/{finding_id}/confirm-severity", response_model=FindingOut)
def confirm_severity(
    finding_id: uuid.UUID,
    body: SeverityConfirmIn,
    actor: Triager,
    db: DbSession,
    request: Request,
) -> FindingOut:
    """Confirm (and optionally edit) the proposed CVSS 4.0 vector. This sets the
    finding's authoritative severity from the human-confirmed vector."""
    finding = _get_finding(db, actor, finding_id, to_change=True)
    if not cvss4.is_valid(body.cvss4_vector):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Invalid CVSS 4.0 vector")
    score4, sev4 = cvss4.score(body.cvss4_vector)
    finding.cvss4_vector = body.cvss4_vector
    finding.cvss4_score = score4
    finding.severity = sev4
    finding.severity_confirmed = True
    finding.severity_confirmed_by = actor.id
    # Re-propose priority from the confirmed severity and the function's sensitivity.
    sensitivity = finding.catalog_function.data_sensitivity if finding.catalog_function else None
    finding.priority = triage.propose_priority(
        sev4, finding.confidence, sensitivity, exploited=finding.known_exploited
    )
    audit.record(
        db,
        actor=actor,
        action="finding.severity_confirm",
        entity_type="finding",
        entity_id=finding.id,
        project_id=finding.project_id,
        target_id=finding.target_id,
        ip=client_ip(request),
        details={"vector": body.cvss4_vector, "score": score4, "severity": sev4.value},
    )
    db.commit()
    return finding_out(finding)


@router.post("/findings/{finding_id}/retest", response_model=FindingOut)
def retest_finding_endpoint(
    finding_id: uuid.UUID, actor: Runner, db: DbSession, request: Request, response: Response
) -> FindingOut:
    """Re-run only the check behind this finding to verify a fix. Gate- and
    kill-switch-checked; runs in the background and resolves to Closed/Reopened.

    It sends requests to the target, so it runs under the approval a scan of
    its impact classes runs under (app/scanning/retest_approval.py): a
    person's call is the approval and answers 200; an API token's call, and
    the first person's where the approval policy asks for a second, is put
    on record as a request, sends nothing and answers 202."""
    return _start_retest(finding_id, actor, db, request, response, verify=False)


@router.post("/findings/{finding_id}/verify", response_model=FindingOut)
def verify_finding_endpoint(
    finding_id: uuid.UUID, actor: Runner, db: DbSession, request: Request, response: Response
) -> FindingOut:
    """Look at a finding again without deciding about it: re-run only its
    check — or, for a Nuclei finding, its one template — and record whether it
    was seen again, when, and what was sent and answered. The finding goes
    back to the status it had; confirming it, or marking it a false positive,
    stays a person's decision. Held to everything a retest is held to, its
    approval included."""
    return _start_retest(finding_id, actor, db, request, response, verify=True)


def _start_retest(
    finding_id: uuid.UUID,
    actor: User,
    db: DbSession,
    request: Request,
    response: Response,
    *,
    verify: bool,
) -> FindingOut:
    if killswitch.is_halted():
        raise HTTPException(status.HTTP_409_CONFLICT, "Scanning is halted by the kill switch")
    finding = _get_finding(db, actor, finding_id, to_change=True)
    if why := retest_mod.why_not(finding):
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            f"The engine has no automated check to retest this finding by itself: {why}",
        )
    if not triage.is_active(finding.status):
        raise HTTPException(status.HTTP_409_CONFLICT, "Only an open finding can be retested")
    if verify and finding.status == FindingStatus.RETEST:
        # Its status is what a verification gives back: "retest" would stay.
        raise HTTPException(status.HTTP_409_CONFLICT, "A retest of this finding is under way")
    target = get_target_or_404(db, actor, finding.target_id)
    entitlements.assert_feature(
        entitlements.current(db), *retest_mod.features_needed(finding, target)
    )
    try:
        assert_actionable(target)
    except TargetNotActionable as e:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            {"message": "Target is not actionable; retest refused", "reasons": e.reasons},
        ) from e
    # One activity per target: said now, not after the finding has been to
    # "retest" and back.
    if busy := retest_mod.busy_reason(db, target.id):
        raise HTTPException(status.HTTP_409_CONFLICT, busy)

    # The approval it runs under. A call that is not one is a request: on
    # record, and nothing is sent.
    by_token = api_tokens.request_token(request) is not None
    waiting = retest_approval.pending(db, finding)
    asked = waiting is not None and waiting.verify == verify
    decision = retest_approval.decide(
        db,
        actor,
        by_token=by_token,
        asked_by=waiting.by if waiting is not None and asked else None,
        asked=asked,
    )
    if not decision.starts:
        audit.record(
            db,
            actor=actor,
            action=retest_approval.REQUEST_ACTION,
            entity_type="finding",
            entity_id=finding.id,
            project_id=finding.project_id,
            target_id=finding.target_id,
            ip=client_ip(request),
            details={
                "test_class": finding.test_class,
                "endpoint": finding.endpoint,
                "waits_for": decision.why,
                **({"verify": True} if verify else {}),
                **({"by_token": True} if by_token else {}),
            },
        )
        db.commit()
        response.status_code = status.HTTP_202_ACCEPTED
        return finding_out(finding)

    prior = finding.status
    finding.status = FindingStatus.RETEST
    finding.triaged_by = actor.id
    audit.record(
        db,
        actor=actor,
        action="finding.retest_start",
        entity_type="finding",
        entity_id=finding.id,
        project_id=finding.project_id,
        target_id=finding.target_id,
        ip=client_ip(request),
        details={
            "test_class": finding.test_class,
            "endpoint": finding.endpoint,
            **({"verify": True} if verify else {}),
            "approval": retest_approval.approved(finding, target, actor, decision),
        },
    )
    db.commit()

    actor_id, ip = actor.id, client_ip(request)

    def _audit_done(fid: uuid.UUID, reproduced: bool | None) -> None:
        with get_sessionmaker()() as adb:
            done = adb.get(Finding, fid)
            if done is None:
                return
            a = adb.get(User, actor_id)
            audit.record(
                adb,
                actor=a,
                action="finding.retest_done",
                entity_type="finding",
                entity_id=done.id,
                project_id=done.project_id,
                target_id=done.target_id,
                ip=ip,
                details={"reproduced": reproduced, "status": done.status.value},
            )
            if reproduced and not verify:
                notify.finding_reopened(adb, done)  # notification: a regression
            adb.commit()

    retest_mod.launch_retest(
        finding.id,
        prior,
        get_sessionmaker(),
        on_done=_audit_done,
        verify=verify,
        started_by=actor_id,
    )
    return finding_out(db.get(Finding, finding.id))


@router.get("/findings/{finding_id}/risk-acceptance/record")
def risk_acceptance_record(
    finding_id: uuid.UUID, actor: RiskAccepter, db: DbSession, request: Request
) -> JSONResponse:
    """This installation's signed statement of the acceptance that stands
    for this finding: who accepted its risk and in what capacity, on whose
    behalf as stated, until when and why, with the audit entry that recorded
    it (app/risk_acceptance.py). Checked as a report's manifest is. For those
    who may accept a risk. It is not the client's own signature."""
    finding = _get_finding(db, actor, finding_id)
    try:
        signed = risk_acceptance.record(db, finding)
    except risk_acceptance.NotAccepted:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "The risk of this finding is not accepted now: there is no acceptance to state.",
        ) from None
    except risk_acceptance.Changed as e:
        audit.record(
            db,
            actor=actor,
            action="finding.risk_accept_changed",
            entity_type="finding",
            entity_id=finding.id,
            project_id=finding.project_id,
            target_id=finding.target_id,
            ip=client_ip(request),
            details={"field": e.field, "on_record": e.on_record, "found": e.found},
        )
        db.commit()
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "This acceptance no longer matches the audit entry that recorded it "
            f"({e.field}): it was changed outside the product. No statement is signed. "
            "Accept the risk again.",
        ) from None
    audit.record(
        db,
        actor=actor,
        action="finding.risk_accept_record",
        entity_type="finding",
        entity_id=finding.id,
        project_id=finding.project_id,
        target_id=finding.target_id,
        ip=client_ip(request),
        details={
            "statement_sha256": hashlib.sha256(signed["statement"].encode()).hexdigest(),
            "key_fingerprint": signed["key_fingerprint"],
        },
    )
    db.commit()
    return JSONResponse(
        signed,
        headers={
            "Content-Disposition": f'attachment; filename="risk-acceptance-{finding.id}.json"',
            "Cache-Control": "no-store",
        },
    )


@router.post(
    "/findings/{finding_id}/risk-accept", response_model=FindingOut, dependencies=[HumanOnly]
)
def risk_accept(
    finding_id: uuid.UUID, body: RiskAcceptIn, actor: RiskAccepter, db: DbSession, request: Request
) -> FindingOut:
    """Accept the risk with a required expiry and the approver on record.

    ``on_behalf_of`` names the client's person the risk is accepted for, as
    stated to the approver: with it a letter may say the client accepted, and
    quotes it; without it the record, and every report, says only that the
    approver did (app/reporting/firm.py)."""
    finding = _get_finding(db, actor, finding_id, to_change=True)
    if body.until <= date.today():
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST, "Risk acceptance must expire in the future"
        )
    if not triage.can_transition(finding.status, FindingStatus.RISK_ACCEPTED):
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"Cannot accept risk from {finding.status.value}",
        )
    finding.status = FindingStatus.RISK_ACCEPTED
    finding.risk_accepted_until = body.until
    finding.risk_accepted_by = actor.id
    # Written with every acceptance, so one made without it never keeps the
    # name of an earlier one.
    finding.risk_accepted_on_behalf_of = body.on_behalf_of
    finding.triage_note = body.reason or finding.triage_note
    finding.triaged_by = actor.id
    details = {"until": body.until.isoformat(), "reason": body.reason}
    if body.on_behalf_of:
        details["on_behalf_of"] = body.on_behalf_of
    audit.record(
        db,
        actor=actor,
        action="finding.risk_accept",
        entity_type="finding",
        entity_id=finding.id,
        project_id=finding.project_id,
        target_id=finding.target_id,
        ip=client_ip(request),
        details=details,
    )
    db.commit()
    return finding_out(finding)
