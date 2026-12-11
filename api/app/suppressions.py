"""False-positive memory.

When a triager marks a finding as a false positive they can ask RiftScope to
remember it. That creates a suppression rule which matches on what the finding
*is* — the check that produced it, its CWE, the parameter and the title — not
on its fingerprint, which names one place on one target.

A rule has a scope: the finding's own target (what is offered first), its
project, or the whole organization — and optionally only endpoints under a
path. "This is a false positive here" is a statement about one application;
the same title on another target is another application's code.

A rule does two things, both audited per finding:
  - when it is created, the existing *open* (untriaged) findings in its scope
    that match are marked false positive;
  - afterwards, a finding a scan creates that matches an active rule is created
    as false positive, with a triage note naming the rule.

It never marks a High or Critical finding by itself: such a match is left open
with a note that the rule suggests it is a false positive, for a person to
decide (:data:`CEILING`).

It never touches a finding a person has already judged (confirmed, assigned,
reopened…), and it only applies to *new* findings: if someone reopens a
suppressed finding, later scans leave that decision alone. Disabling or
deleting a rule stops it matching; findings it already marked stay as they are.
A rule that reaches its expiry date gives back what it marked: those findings
return to ``open`` (:func:`sweep`), unless a person has since made the verdict
their own.
"""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime
from typing import Any

from sqlalchemy import ColumnElement, and_, func, literal, or_, select
from sqlalchemy.orm import Session

from app import audit, signoff
from app.enums import FindingStatus, Severity
from app.models import Finding, Project, Scan, SuppressionRule, User

# How far a rule reaches.
TARGET = "target"
PROJECT = "project"
ORGANIZATION = "organization"
SCOPES = (TARGET, PROJECT, ORGANIZATION)

# A rule does not decide these by itself. A false-positive rule is a statement
# about one finding somebody looked at; a High or Critical finding that merely
# reads the same is worth a person's look before it leaves the queue.
CEILING = frozenset({Severity.HIGH, Severity.CRITICAL})


def is_active(rule: SuppressionRule, today: date | None = None) -> bool:
    today = today or datetime.now(UTC).date()
    return rule.enabled and (rule.expires_on is None or rule.expires_on >= today)


def note_for(rule: SuppressionRule) -> str:
    return (
        f"Marked false positive by rule “{rule.title}” (rule {str(rule.id)[:8]}): {rule.reason}"
    )[:2000]


def suggestion_for(rule: SuppressionRule, severity: Severity) -> str:
    return (
        f"Rule “{rule.title}” (rule {str(rule.id)[:8]}) suggests this is a false positive: "
        f"{rule.reason} — not applied, because a rule does not decide a {severity.value} "
        "finding by itself. Review it."
    )[:2000]


def _matching(rule: SuppressionRule) -> tuple[ColumnElement[bool], ...]:
    """The SQL conditions for "this finding is what the rule describes, within
    the rule's reach"."""
    where: list[ColumnElement[bool]] = [
        Finding.test_class == rule.test_class,
        Finding.cwe == rule.cwe,
        Finding.param == rule.param,
        Finding.title == rule.title,
    ]
    if rule.scope == TARGET:
        where.append(Finding.target_id == rule.target_id)
    elif rule.scope == PROJECT:
        where.append(Finding.project_id == rule.project_id)
    else:
        where.append(
            Finding.project_id.in_(
                select(Project.id).where(Project.organization_id == rule.organization_id)
            )
        )
    if rule.endpoint_prefix:
        where.append(Finding.endpoint.startswith(rule.endpoint_prefix, autoescape=True))
    return tuple(where)


def _describes(finding: Finding) -> tuple[ColumnElement[bool], ...]:
    """The SQL conditions for "this rule describes ``finding``" (scope aside)."""
    return (
        SuppressionRule.test_class == (finding.test_class or ""),
        SuppressionRule.cwe == (finding.cwe or ""),
        SuppressionRule.param == (finding.param or ""),
        SuppressionRule.title == finding.title,
    )


def active_rule_for(
    db: Session, organization_id: uuid.UUID, finding: Finding, today: date | None = None
) -> SuppressionRule | None:
    """The oldest active rule of the organization that matches ``finding`` and
    whose scope it lies in."""
    today = today or datetime.now(UTC).date()
    endpoint = literal(finding.endpoint or "")
    return db.scalar(
        select(SuppressionRule)
        .where(
            SuppressionRule.organization_id == organization_id,
            SuppressionRule.enabled.is_(True),
            or_(SuppressionRule.expires_on.is_(None), SuppressionRule.expires_on >= today),
            *_describes(finding),
            or_(
                SuppressionRule.scope == ORGANIZATION,
                and_(
                    SuppressionRule.scope == PROJECT,
                    SuppressionRule.project_id == finding.project_id,
                ),
                and_(
                    SuppressionRule.scope == TARGET,
                    SuppressionRule.target_id == finding.target_id,
                ),
            ),
            # An empty prefix is the start of every endpoint.
            func.left(endpoint, func.length(SuppressionRule.endpoint_prefix))
            == SuppressionRule.endpoint_prefix,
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
) -> dict[str, Any]:
    """Mark one finding false positive under ``rule``. Returns its audit entry
    (the arguments of :func:`audit.record`) for the caller to write once it
    holds every row lock it is going to take: the audit log's lock comes last
    (see app/scanning/dispatch.py)."""
    before = finding.status or FindingStatus.OPEN
    if finding.id is None:  # a finding the runner has constructed but not flushed
        finding.id = uuid.uuid4()
    finding.status = FindingStatus.FALSE_POSITIVE
    # Called false: nobody vouches for it any more (app/signoff.py).
    signoff.withdraw(finding)
    finding.suppressed_by_rule_id = rule.id
    finding.triage_note = note_for(rule)
    # The rule judged it; nobody did by hand (which is what releases it again
    # when the rule expires).
    finding.triaged_by = None
    return {
        "actor": actor,
        "action": "finding.suppressed_by_rule",
        "entity_type": "finding",
        "entity_id": finding.id,
        "project_id": finding.project_id,
        "target_id": finding.target_id,
        "ip": ip,
        "details": {
            "rule_id": str(rule.id),
            "rule_title": rule.title,
            "from": before.value,
            "to": FindingStatus.FALSE_POSITIVE.value,
            "scan_id": str(scan_id) if scan_id else None,
        },
    }


def apply_to_new(db: Session, scan: Scan, finding: Finding) -> SuppressionRule | None:
    """The runner's hook: called for each finding a scan is about to create.

    If an active rule of the scan's organization matches, the finding is created
    as false positive (and audited). Returns the rule that applied, if any."""
    return apply_to_created(db, finding, scan_id=scan.id)


def judge_created(
    db: Session,
    finding: Finding,
    *,
    scan_id: uuid.UUID | None = None,
    audit_events: list[dict[str, Any]] | None = None,
) -> tuple[SuppressionRule | None, bool]:
    """What the rules say of a finding that is being created: (the rule that
    matches, whether it was applied). A match at or above the ceiling is not
    applied: the finding stays open and its triage note carries the suggestion.

    With ``audit_events`` the audit entry of a marked finding is appended to
    that list instead of written, for a caller that still has rows to lock."""
    project = db.get(Project, finding.project_id)
    if project is None:
        return None, False
    with db.no_autoflush:  # the finding is still being assembled by the caller
        rule = active_rule_for(db, project.organization_id, finding)
    if rule is None:
        return None, False
    if finding.severity in CEILING:
        finding.triage_note = suggestion_for(rule, finding.severity)
        return rule, False
    event = _mark(db, finding, rule, actor=None, scan_id=scan_id)
    if audit_events is None:
        audit.record(db, **event)
    else:
        audit_events.append(event)
    return rule, True


def apply_to_created(
    db: Session,
    finding: Finding,
    *,
    scan_id: uuid.UUID | None = None,
    audit_events: list[dict[str, Any]] | None = None,
) -> SuppressionRule | None:
    """The same hook for a finding no scan made (an APK analysis): the rule is
    looked up through the finding's own project. Returns the rule that marked
    the finding, if one did."""
    rule, applied = judge_created(db, finding, scan_id=scan_id, audit_events=audit_events)
    return rule if applied else None


def organization_of(db: Session, finding: Finding) -> uuid.UUID:
    project = db.get(Project, finding.project_id)
    if project is None:
        raise RuntimeError("finding references a missing project")
    return project.organization_id


def existing_rule(
    db: Session,
    organization_id: uuid.UUID,
    finding: Finding,
    *,
    scope: str = ORGANIZATION,
    endpoint_prefix: str = "",
) -> SuppressionRule | None:
    """A rule (active or not) that already describes this finding with the
    same reach: the same scope, on the same target or project, under the same
    path."""
    where = [
        SuppressionRule.organization_id == organization_id,
        *_describes(finding),
        SuppressionRule.scope == scope,
        SuppressionRule.endpoint_prefix == endpoint_prefix,
    ]
    if scope == TARGET:
        where.append(SuppressionRule.target_id == finding.target_id)
    elif scope == PROJECT:
        where.append(SuppressionRule.project_id == finding.project_id)
    return db.scalars(select(SuppressionRule).where(*where).limit(1)).first()


def create_rule(
    db: Session,
    finding: Finding,
    actor: User,
    *,
    reason: str,
    expires_on: date | None = None,
    ip: str = "",
    scope: str = ORGANIZATION,
    endpoint_prefix: str = "",
    audit_first: list[dict[str, Any]] | None = None,
) -> tuple[SuppressionRule, int]:
    """Create a rule from ``finding`` and apply it to the existing open matches
    within its scope (those below the severity ceiling). Returns (rule,
    findings updated). Caller commits.

    ``scope`` is how far the rule reaches. Left out, it is the organization,
    as a rule always was; what a person is offered when they make one from a
    finding is that finding's target (app/routers/suppressions.py).

    ``audit_first`` are audit entries of the caller's (the arguments of
    :func:`audit.record`) that belong before the rule's own: written here, once
    the rows are locked, rather than by the caller before it calls."""
    if scope not in SCOPES:
        raise ValueError(f"unknown scope {scope!r}")
    organization_id = organization_of(db, finding)
    rule = SuppressionRule(
        organization_id=organization_id,
        scope=scope,
        project_id=finding.project_id if scope == PROJECT else None,
        target_id=finding.target_id if scope == TARGET else None,
        endpoint_prefix=endpoint_prefix,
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
    # Row locks first, the audit log's lock last: every finding the rule will
    # mark is locked — in id order, so two of these cannot wait on each other —
    # before the first audit entry is written. A triage request holding one of
    # those rows and waiting to write its own audit entry then simply goes
    # first, instead of each waiting for what the other holds.
    matches = list(
        db.scalars(
            select(Finding)
            .where(
                Finding.status == FindingStatus.OPEN,
                Finding.id != finding.id,
                Finding.severity.not_in(list(CEILING)),
                *_matching(rule),
            )
            .order_by(Finding.id)
            .with_for_update(of=Finding)
        )
    )
    events = [_mark(db, match, rule, actor=actor, ip=ip) for match in matches]
    db.flush()
    for event in audit_first or ():
        audit.record(db, **event)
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
            "scope": rule.scope,
            "scope_project_id": str(rule.project_id) if rule.project_id else None,
            "scope_target_id": str(rule.target_id) if rule.target_id else None,
            "endpoint_prefix": rule.endpoint_prefix,
            "test_class": rule.test_class,
            "cwe": rule.cwe,
            "param": rule.param,
            "title": rule.title,
            "reason": reason,
            "expires_on": expires_on.isoformat() if expires_on else None,
            "source_finding_id": str(finding.id),
        },
    )
    for event in events:
        audit.record(db, **event)
    return rule, len(matches)


def sweep(db: Session, today: date | None = None) -> dict[str, int]:
    """Give back what expired rules marked: a finding a rule holds as false
    positive returns to ``open`` once the rule's last day has passed, with an
    audit entry — the rule's verdict had an end date, and the finding outlived
    it. A finding a person has since judged themselves (any triage of it by
    hand) is theirs and stays. A rule that was disabled keeps what it marked,
    as disabling always did. Run hourly by app/sweeps.py. Commits."""
    today = today or datetime.now(UTC).date()
    rows = db.execute(
        select(Finding, SuppressionRule)
        .join(SuppressionRule, SuppressionRule.id == Finding.suppressed_by_rule_id)
        .where(
            Finding.status == FindingStatus.FALSE_POSITIVE,
            Finding.triaged_by.is_(None),
            SuppressionRule.enabled.is_(True),
            SuppressionRule.expires_on.is_not(None),
            SuppressionRule.expires_on < today,
        )
        .order_by(Finding.id)
        .with_for_update(of=Finding)
    ).all()
    events: list[dict[str, Any]] = []
    for finding, rule in rows:
        expired = rule.expires_on
        finding.status = FindingStatus.OPEN
        finding.suppressed_by_rule_id = None
        finding.triage_note = (
            f"Open again: rule “{rule.title}” (rule {str(rule.id)[:8]}), which had marked this "
            f"a false positive, expired on {expired.isoformat() if expired else '?'}."
        )[:2000]
        events.append(
            {
                "action": "finding.suppression_released",
                "entity_type": "finding",
                "entity_id": finding.id,
                "project_id": finding.project_id,
                "target_id": finding.target_id,
                "details": {
                    "rule_id": str(rule.id),
                    "rule_title": rule.title,
                    "expired_on": expired.isoformat() if expired else None,
                    "from": FindingStatus.FALSE_POSITIVE.value,
                    "to": FindingStatus.OPEN.value,
                },
            }
        )
    db.flush()
    for event in events:
        audit.record(db, **event)
    db.commit()
    return {"released": len(events)}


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
