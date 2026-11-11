"""False-positive memory.

When a triager marks a finding as a false positive they can ask RiftScope to
remember it for the whole organization. That creates a suppression rule which
matches on what the finding *is* — the check that produced it, its CWE, the
parameter and the title — not on its fingerprint, which includes the target and
so would never match the same false alarm on the organization's other targets.

A rule does two things, both audited per finding:
  - when it is created, the organization's existing *open* (untriaged)
    findings that match are marked false positive;
  - afterwards, a finding a scan creates that matches an active rule is created
    as false positive, with a triage note naming the rule.

It never touches a finding a person has already judged (confirmed, assigned,
reopened…), and it only applies to *new* findings: if someone reopens a
suppressed finding, later scans leave that decision alone. Disabling or
deleting a rule stops it matching; findings it already marked stay as they are.
"""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app import audit
from app.enums import FindingStatus
from app.models import Finding, Project, Scan, SuppressionRule, User


def is_active(rule: SuppressionRule, today: date | None = None) -> bool:
    today = today or datetime.now(UTC).date()
    return rule.enabled and (rule.expires_on is None or rule.expires_on >= today)


def note_for(rule: SuppressionRule) -> str:
    return (
        f"Marked false positive by rule “{rule.title}” (rule {str(rule.id)[:8]}): {rule.reason}"
    )[:2000]


def _matching(rule: SuppressionRule):
    """The SQL conditions for "this finding is what the rule describes"."""
    return (
        Finding.test_class == rule.test_class,
        Finding.cwe == rule.cwe,
        Finding.param == rule.param,
        Finding.title == rule.title,
    )


def active_rule_for(
    db: Session, organization_id: uuid.UUID, finding: Finding, today: date | None = None
) -> SuppressionRule | None:
    """The oldest active rule of the organization that matches ``finding``."""
    today = today or datetime.now(UTC).date()
    return db.scalar(
        select(SuppressionRule)
        .where(
            SuppressionRule.organization_id == organization_id,
            SuppressionRule.enabled.is_(True),
            or_(SuppressionRule.expires_on.is_(None), SuppressionRule.expires_on >= today),
            SuppressionRule.test_class == (finding.test_class or ""),
            SuppressionRule.cwe == (finding.cwe or ""),
            SuppressionRule.param == (finding.param or ""),
            SuppressionRule.title == finding.title,
        )
        .order_by(SuppressionRule.created_at)
        .limit(1)
    )


def _mark(
    db: Session,
    finding: Finding,
    rule: SuppressionRule,
    *,
    actor: User | None,
    ip: str = "",
    scan_id: uuid.UUID | None = None,
) -> None:
    """Mark one finding false positive under ``rule`` and audit it."""
    before = finding.status or FindingStatus.OPEN
    if finding.id is None:  # a finding the runner has constructed but not flushed
        finding.id = uuid.uuid4()
    finding.status = FindingStatus.FALSE_POSITIVE
    finding.suppressed_by_rule_id = rule.id
    finding.triage_note = note_for(rule)
    audit.record(
        db,
        actor=actor,
        action="finding.suppressed_by_rule",
        entity_type="finding",
        entity_id=finding.id,
        project_id=finding.project_id,
        target_id=finding.target_id,
        ip=ip,
        details={
            "rule_id": str(rule.id),
            "rule_title": rule.title,
            "from": before.value,
            "to": FindingStatus.FALSE_POSITIVE.value,
            "scan_id": str(scan_id) if scan_id else None,
        },
    )


def apply_to_new(db: Session, scan: Scan, finding: Finding) -> SuppressionRule | None:
    """The runner's hook: called for each finding a scan is about to create.

    If an active rule of the scan's organization matches, the finding is created
    as false positive (and audited). Returns the rule that applied, if any."""
    return apply_to_created(db, finding, scan_id=scan.id)


def apply_to_created(
    db: Session, finding: Finding, *, scan_id: uuid.UUID | None = None
) -> SuppressionRule | None:
    """The same hook for a finding no scan made (an APK analysis): the rule is
    looked up through the finding's own project."""
    project = db.get(Project, finding.project_id)
    if project is None:
        return None
    with db.no_autoflush:  # the finding is still being assembled by the caller
        rule = active_rule_for(db, project.organization_id, finding)
    if rule is None:
        return None
    _mark(db, finding, rule, actor=None, scan_id=scan_id)
    return rule


def organization_of(db: Session, finding: Finding) -> uuid.UUID:
    project = db.get(Project, finding.project_id)
    if project is None:
        raise RuntimeError("finding references a missing project")
    return project.organization_id


def existing_rule(
    db: Session, organization_id: uuid.UUID, finding: Finding
) -> SuppressionRule | None:
    """A rule (active or not) that already describes this finding."""
    return db.scalar(
        select(SuppressionRule).where(
            SuppressionRule.organization_id == organization_id,
            SuppressionRule.test_class == (finding.test_class or ""),
            SuppressionRule.cwe == (finding.cwe or ""),
            SuppressionRule.param == (finding.param or ""),
            SuppressionRule.title == finding.title,
        )
    )


def create_rule(
    db: Session,
    finding: Finding,
    actor: User,
    *,
    reason: str,
    expires_on: date | None = None,
    ip: str = "",
) -> tuple[SuppressionRule, int]:
    """Create a rule from ``finding`` and apply it to the organization's
    existing open matches. Returns (rule, findings updated). Caller commits."""
    organization_id = organization_of(db, finding)
    rule = SuppressionRule(
        organization_id=organization_id,
        test_class=finding.test_class or "",
        cwe=finding.cwe or "",
        param=finding.param or "",
        title=finding.title,
        reason=reason,
        expires_on=expires_on,
        source_finding_id=finding.id,
        created_by=actor.id,
    )
    db.add(rule)
    db.flush()
    audit.record(
        db,
        actor=actor,
        action="suppression_rule.create",
        entity_type="suppression_rule",
        entity_id=rule.id,
        project_id=finding.project_id,
        ip=ip,
        details={
            "organization_id": str(organization_id),
            "test_class": rule.test_class,
            "cwe": rule.cwe,
            "param": rule.param,
            "title": rule.title,
            "reason": reason,
            "expires_on": expires_on.isoformat() if expires_on else None,
            "source_finding_id": str(finding.id),
        },
    )
    project_ids = select(Project.id).where(Project.organization_id == organization_id)
    matches = list(
        db.scalars(
            select(Finding)
            .where(
                Finding.project_id.in_(project_ids),
                Finding.status == FindingStatus.OPEN,
                Finding.id != finding.id,
                *_matching(rule),
            )
            .with_for_update(of=Finding)
        )
    )
    for match in matches:
        _mark(db, match, rule, actor=actor, ip=ip)
    return rule, len(matches)


def suppressed_count(db: Session, rule_ids: list[uuid.UUID]) -> dict[uuid.UUID, int]:
    """How many findings each rule currently holds as false positive."""
    if not rule_ids:
        return {}
    rows = db.execute(
        select(Finding.suppressed_by_rule_id, func.count())
        .where(
            Finding.suppressed_by_rule_id.in_(rule_ids),
            Finding.status == FindingStatus.FALSE_POSITIVE,
        )
        .group_by(Finding.suppressed_by_rule_id)
    ).all()
    return {rule_id: count for rule_id, count in rows if rule_id is not None}
