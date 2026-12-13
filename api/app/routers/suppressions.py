"""False-positive rules: create one from a finding, list, disable, delete.

Everything here needs ``findings:triage``. A user pinned to an organization
only sees and manages that organization's rules.
"""

import uuid
from datetime import UTC, date, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select

from app import audit, signoff, suppressions, triage
from app.deps import DbSession, client_ip, require
from app.enums import FindingStatus
from app.models import Finding, Project, SuppressionRule, Target, User
from app.rbac import Permission, has_permission
from app.schemas import FindingOut
from app.scoping import can_see_project, get_target_or_404, not_closed
from app.serializers import finding_out

router = APIRouter(tags=["false-positive rules"])

Triager = Annotated[User, Depends(require(Permission.FINDINGS_TRIAGE))]


class FalsePositiveRuleIn(BaseModel):
    """Mark the finding false positive *and* remember it."""

    reason: str = Field(min_length=3, max_length=2000)
    # Last day the rule applies. Omit for a rule that lasts until it is removed.
    expires_on: date | None = None
    # How far the rule reaches: the finding's own target unless asked for more.
    scope: Literal["target", "project", "organization"] = "target"
    # Only endpoints that start with this ("" = any endpoint in the scope).
    endpoint_prefix: str = Field(default="", max_length=2048)

    @field_validator("reason")
    @classmethod
    def _reason(cls, v: str) -> str:
        v = v.strip()
        if len(v) < 3:
            raise ValueError("Say why this is a false positive")
        return v


class SuppressionRuleOut(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    organization_name: str
    # "target", "project" or "organization", with the one it is limited to.
    scope: str
    project_id: uuid.UUID | None
    project_name: str | None
    target_id: uuid.UUID | None
    target_label: str | None
    endpoint_prefix: str
    test_class: str
    cwe: str
    param: str
    title: str
    reason: str
    enabled: bool
    expires_on: date | None
    # Enabled and not past its expiry date: it is matching new findings.
    active: bool
    source_finding_id: uuid.UUID | None
    created_by_name: str
    created_at: datetime
    # Findings this rule currently holds as false positive.
    suppressed_findings: int


class FalsePositiveRuleOut(BaseModel):
    finding: FindingOut
    rule: SuppressionRuleOut
    # Other open findings within the rule's scope that it marked.
    also_marked: int


class SuppressionRulePatch(BaseModel):
    enabled: bool | None = None
    # Send null to remove the expiry.
    expires_on: date | None = None
    reason: str | None = Field(default=None, min_length=3, max_length=2000)


def _rule_out(db: DbSession, rule: SuppressionRule, count: int) -> SuppressionRuleOut:
    project = db.get(Project, rule.project_id) if rule.project_id else None
    target = db.get(Target, rule.target_id) if rule.target_id else None
    return SuppressionRuleOut(
        id=rule.id,
        organization_id=rule.organization_id,
        organization_name=rule.organization.name,
        scope=rule.scope,
        project_id=rule.project_id,
        project_name=project.name if project is not None else None,
        target_id=rule.target_id,
        target_label=(target.label or target.base_url) if target is not None else None,
        endpoint_prefix=rule.endpoint_prefix,
        test_class=rule.test_class,
        cwe=rule.cwe,
        param=rule.param,
        title=rule.title,
        reason=rule.reason,
        enabled=rule.enabled,
        expires_on=rule.expires_on,
        active=suppressions.is_active(rule),
        source_finding_id=rule.source_finding_id,
        created_by_name=rule.creator.name or rule.creator.email,
        created_at=rule.created_at,
        suppressed_findings=count,
    )


def _get_rule(db: DbSession, user: User, rule_id: uuid.UUID) -> SuppressionRule:
    rule = db.get(SuppressionRule, rule_id)
    if rule is None or (
        user.organization_id is not None and rule.organization_id != user.organization_id
    ):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "False-positive rule not found")
    # A rule of one project or one target is that project's: not for someone
    # a restricted project is closed to.
    target = db.get(Target, rule.target_id) if rule.target_id is not None else None
    project_id = rule.project_id or (target.project_id if target is not None else None)
    project = db.get(Project, project_id) if project_id is not None else None
    if project is not None and not can_see_project(user, project, db):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "False-positive rule not found")
    return rule


def _check_scope_right(user: User, scope: str) -> None:
    """A rule for a whole project or organization marks findings beyond one
    target, now and as scans find them: that is a Lead's or an Admin's call."""
    if scope != "target" and not has_permission(user.role, Permission.PROJECTS_MANAGE):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "Only a Lead or an Admin can make a false-positive rule for a whole project "
            "or organization; choose this target instead",
        )


def _check_expiry(expires_on: date | None) -> None:
    if expires_on is not None and expires_on < datetime.now(UTC).date():
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, "The expiry date must not be in the past"
        )


@router.post(
    "/findings/{finding_id}/false-positive-rule",
    response_model=FalsePositiveRuleOut,
    status_code=status.HTTP_201_CREATED,
)
def mark_false_positive_and_remember(
    finding_id: uuid.UUID,
    body: FalsePositiveRuleIn,
    actor: Triager,
    db: DbSession,
    request: Request,
) -> FalsePositiveRuleOut:
    """Mark this finding false positive and also apply that to matching findings
    within the chosen scope (its target, its project or its organization): the
    open ones now, and new ones as scans find them."""
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found")
    get_target_or_404(db, actor, finding.target_id)  # scope check
    _check_scope_right(actor, body.scope)
    _check_expiry(body.expires_on)
    if not triage.can_transition(finding.status, FindingStatus.FALSE_POSITIVE):
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"Cannot mark a finding false positive from {finding.status.value}",
        )
    organization_id = suppressions.organization_of(db, finding)
    prefix = body.endpoint_prefix.strip()
    if prefix and not (finding.endpoint or "").startswith(prefix):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "The endpoint prefix must be the start of this finding's own endpoint",
        )
    if (
        suppressions.existing_rule(
            db, organization_id, finding, scope=body.scope, endpoint_prefix=prefix
        )
        is not None
    ):
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "A false-positive rule for this kind of finding already exists with that "
            "scope; enable or edit that rule instead",
        )
    ip = client_ip(request)
    before = finding.status
    if before != FindingStatus.FALSE_POSITIVE:
        if before == FindingStatus.RISK_ACCEPTED:
            finding.risk_accepted_until = None
            finding.risk_accepted_by = None
        finding.status = FindingStatus.FALSE_POSITIVE
        signoff.withdraw(finding)
    finding.triage_note = body.reason
    finding.triaged_by = actor.id
    # Written by create_rule, after it has locked the findings the rule marks:
    # the audit log's lock is taken last.
    updated = {
        "actor": actor,
        "action": "finding.update",
        "entity_type": "finding",
        "entity_id": finding.id,
        "project_id": finding.project_id,
        "target_id": finding.target_id,
        "ip": ip,
        "details": {
            "from": before.value,
            "to": finding.status.value,
            "changed": ["status", "triage_note"],
            "remembered": True,
        },
    }
    rule, also_marked = suppressions.create_rule(
        db,
        finding,
        actor,
        reason=body.reason,
        expires_on=body.expires_on,
        ip=ip,
        scope=body.scope,
        endpoint_prefix=prefix,
        audit_first=[updated],
    )
    db.commit()
    return FalsePositiveRuleOut(
        finding=finding_out(finding),
        rule=_rule_out(db, rule, also_marked),
        also_marked=also_marked,
    )


@router.get("/suppression-rules", response_model=list[SuppressionRuleOut])
def list_rules(user: Triager, db: DbSession) -> list[SuppressionRuleOut]:
    """Every false-positive rule the caller may see, newest first."""
    stmt = select(SuppressionRule).order_by(SuppressionRule.created_at.desc())
    if user.organization_id is not None:
        stmt = stmt.where(SuppressionRule.organization_id == user.organization_id)
    stmt = stmt.where(*not_closed(user, SuppressionRule.project_id, SuppressionRule.target_id))
    rules = list(db.scalars(stmt))
    counts = suppressions.suppressed_count(db, [r.id for r in rules])
    return [_rule_out(db, r, counts.get(r.id, 0)) for r in rules]


@router.patch("/suppression-rules/{rule_id}", response_model=SuppressionRuleOut)
def update_rule(
    rule_id: uuid.UUID, body: SuppressionRulePatch, actor: Triager, db: DbSession, request: Request
) -> SuppressionRuleOut:
    """Disable or re-enable a rule, or change its expiry or reason. Findings it
    already marked are not changed here; once its expiry date has passed, the
    hourly sweep returns them to open (app/suppressions.py)."""
    rule = _get_rule(db, actor, rule_id)
    _check_scope_right(actor, rule.scope)
    fields = body.model_dump(exclude_unset=True)
    changed: dict[str, dict] = {}
    if fields.get("enabled") is not None and fields["enabled"] != rule.enabled:
        changed["enabled"] = {"from": rule.enabled, "to": fields["enabled"]}
        rule.enabled = fields["enabled"]
    if "expires_on" in fields and fields["expires_on"] != rule.expires_on:
        _check_expiry(fields["expires_on"])
        changed["expires_on"] = {
            "from": rule.expires_on.isoformat() if rule.expires_on else None,
            "to": fields["expires_on"].isoformat() if fields["expires_on"] else None,
        }
        rule.expires_on = fields["expires_on"]
    if fields.get("reason") is not None and fields["reason"].strip() != rule.reason:
        changed["reason"] = {"from": rule.reason, "to": fields["reason"].strip()}
        rule.reason = fields["reason"].strip()
    if changed:
        audit.record(
            db,
            actor=actor,
            action="suppression_rule.update",
            entity_type="suppression_rule",
            entity_id=rule.id,
            ip=client_ip(request),
            details={"title": rule.title, "changed": changed},
        )
        db.commit()
    counts = suppressions.suppressed_count(db, [rule.id])
    return _rule_out(db, rule, counts.get(rule.id, 0))


@router.delete("/suppression-rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_rule(rule_id: uuid.UUID, actor: Triager, db: DbSession, request: Request) -> None:
    """Delete a rule. Findings it marked stay false positive (with the note
    that names the rule); they are simply no longer linked to it."""
    rule = _get_rule(db, actor, rule_id)
    _check_scope_right(actor, rule.scope)
    counts = suppressions.suppressed_count(db, [rule.id])
    audit.record(
        db,
        actor=actor,
        action="suppression_rule.delete",
        entity_type="suppression_rule",
        entity_id=rule.id,
        ip=client_ip(request),
        details={
            "organization_id": str(rule.organization_id),
            "scope": rule.scope,
            "title": rule.title,
            "test_class": rule.test_class,
            "cwe": rule.cwe,
            "param": rule.param,
            "findings_kept_false_positive": counts.get(rule.id, 0),
        },
    )
    db.delete(rule)
    db.commit()
