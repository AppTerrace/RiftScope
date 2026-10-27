import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select

from app import audit
from app.deps import DbSession, client_ip, require
from app.enums import FindingStatus, Severity
from app.models import Finding, Target, User
from app.rbac import Permission
from app.schemas import FindingOut, FindingRowOut, FindingTriageIn
from app.scoping import get_engagement_or_404, get_target_or_404, visible_engagements
from app.serializers import finding_out, finding_row_out

router = APIRouter(tags=["findings"])

Reader = Annotated[User, Depends(require(Permission.FINDINGS_READ))]
Triager = Annotated[User, Depends(require(Permission.FINDINGS_TRIAGE))]

_SEVERITY_RANK = {
    s: i
    for i, s in enumerate(
        [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
    )
}


def _rows(db: DbSession, findings: list[Finding]) -> list[FindingRowOut]:
    hosts = {t.id: t.hostname for t in db.scalars(select(Target))}
    out = [finding_row_out(f, hosts.get(f.target_id, "")) for f in findings]
    out.sort(key=lambda f: (_SEVERITY_RANK.get(f.severity, 9), -f.cvss_score))
    return out


@router.get("/findings", response_model=list[FindingRowOut])
def list_all_findings(
    user: Reader,
    db: DbSession,
    severity: Severity | None = None,
    status_filter: FindingStatus | None = Query(default=None, alias="status"),
) -> list[FindingRowOut]:
    """Every finding across engagements the user can see — the triage queue."""
    from app.models import Engagement

    eng_ids = select(visible_engagements(select(Engagement.id), user).subquery().c.id)
    stmt = select(Finding).where(Finding.engagement_id.in_(eng_ids))
    if severity is not None:
        stmt = stmt.where(Finding.severity == severity)
    if status_filter is not None:
        stmt = stmt.where(Finding.status == status_filter)
    return _rows(db, list(db.scalars(stmt)))


@router.get("/engagements/{engagement_id}/findings", response_model=list[FindingRowOut])
def list_engagement_findings(
    engagement_id: uuid.UUID,
    user: Reader,
    db: DbSession,
    severity: Severity | None = None,
    status_filter: FindingStatus | None = Query(default=None, alias="status"),
) -> list[FindingRowOut]:
    get_engagement_or_404(db, user, engagement_id)
    stmt = select(Finding).where(Finding.engagement_id == engagement_id)
    if severity is not None:
        stmt = stmt.where(Finding.severity == severity)
    if status_filter is not None:
        stmt = stmt.where(Finding.status == status_filter)
    return _rows(db, list(db.scalars(stmt)))


@router.get("/targets/{target_id}/findings", response_model=list[FindingRowOut])
def list_target_findings(target_id: uuid.UUID, user: Reader, db: DbSession) -> list[FindingRowOut]:
    get_target_or_404(db, user, target_id)
    stmt = select(Finding).where(Finding.target_id == target_id)
    return _rows(db, list(db.scalars(stmt)))


@router.get("/findings/{finding_id}", response_model=FindingOut)
def get_finding(finding_id: uuid.UUID, user: Reader, db: DbSession) -> FindingOut:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found")
    get_target_or_404(db, user, finding.target_id)  # scope check
    return finding_out(finding)


@router.patch("/findings/{finding_id}", response_model=FindingOut)
def triage_finding(
    finding_id: uuid.UUID, body: FindingTriageIn, actor: Triager, db: DbSession, request: Request
) -> FindingOut:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found")
    get_target_or_404(db, actor, finding.target_id)  # scope check
    before = finding.status.value
    finding.status = body.status
    finding.triage_note = body.triage_note
    finding.triaged_by = actor.id
    audit.record(
        db,
        actor=actor,
        action="finding.triage",
        entity_type="finding",
        entity_id=finding.id,
        engagement_id=finding.engagement_id,
        target_id=finding.target_id,
        ip=client_ip(request),
        details={"from": before, "to": body.status.value},
    )
    db.commit()
    return finding_out(finding)
