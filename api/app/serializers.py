from app.models import User
from app.rbac import permissions_for
from app.schemas import MeOut, UserOut


def user_out(user: User) -> UserOut:
    return UserOut(
        id=user.id,
        email=user.email,
        name=user.name,
        role=user.role,
        is_active=user.is_active,
        has_password=user.password_hash is not None,
        sso_linked=user.oidc_subject is not None,
        last_login_at=user.last_login_at,
        created_at=user.created_at,
    )


def me_out(user: User) -> MeOut:
    return MeOut(
        **user_out(user).model_dump(),
        permissions=sorted(permissions_for(user.role)),
    )


# ── Phase 1 ─────────────────────────────────────────────────────────────────

from datetime import UTC, datetime  # noqa: E402

from app.models import AuditLog, Document, Engagement, Organization, Target, VerificationAttempt  # noqa: E402
from app.schemas import (  # noqa: E402
    AuditLogOut,
    DocumentOut,
    EngagementOut,
    OrganizationOut,
    TargetOut,
    VerificationAttemptOut,
)


def org_out(org: Organization) -> OrganizationOut:
    return OrganizationOut.model_validate(org)


def document_out(doc: Document) -> DocumentOut:
    return DocumentOut.model_validate(doc)


def engagement_out(eng: Engagement, now: datetime | None = None) -> EngagementOut:
    now = now or datetime.now(UTC)
    return EngagementOut(
        id=eng.id,
        organization_id=eng.organization_id,
        organization_name=eng.organization.name,
        name=eng.name,
        description=eng.description,
        status=eng.status,
        criticality=eng.criticality,
        window_start=eng.window_start,
        window_end=eng.window_end,
        roe_document=document_out(eng.roe_document) if eng.roe_document else None,
        roe_signed_by=eng.roe_signed_by,
        roe_signed_on=eng.roe_signed_on,
        allow_private_ips=eng.allow_private_ips,
        allow_metadata_ip=eng.allow_metadata_ip,
        window_open=eng.window_start <= now < eng.window_end,
        created_at=eng.created_at,
    )


def target_out(target: Target) -> TargetOut:
    return TargetOut.model_validate(target)


def attempt_out(attempt: VerificationAttempt) -> VerificationAttemptOut:
    return VerificationAttemptOut.model_validate(attempt)


def audit_out(entry: AuditLog) -> AuditLogOut:
    return AuditLogOut.model_validate(entry)


def target_row_out(target: Target):
    from app.gate import evaluate_target
    from app.schemas import TargetRowOut

    decision = evaluate_target(target)
    base = target_out(target).model_dump()
    eng = target.engagement
    return TargetRowOut(
        **base,
        engagement_name=eng.name,
        engagement_status=eng.status,
        window_open=_window_open(eng),
        actionable=decision.actionable,
        gate_reasons=decision.reasons,
    )


def _window_open(eng) -> bool:
    now = datetime.now(UTC)
    return eng.window_start <= now < eng.window_end


def scan_out(scan):
    from app.schemas import ScanOut

    return ScanOut.model_validate(scan)


def scan_row_out(scan):
    from app.schemas import ScanRowOut

    return ScanRowOut(**scan_out(scan).model_dump(), target_hostname=scan.target.hostname)


def finding_out(finding):
    from app.schemas import FindingOut

    return FindingOut.model_validate(finding)


def finding_row_out(finding, hostname: str):
    from app.schemas import FindingRowOut

    return FindingRowOut(
        id=finding.id,
        target_id=finding.target_id,
        title=finding.title,
        severity=finding.severity,
        confidence=finding.confidence,
        cvss_score=finding.cvss_score,
        cwe=finding.cwe,
        owasp_category=finding.owasp_category,
        endpoint=finding.endpoint,
        param=finding.param,
        engine=finding.engine,
        status=finding.status,
        last_seen_at=finding.last_seen_at,
        target_hostname=hostname,
    )


def system_state_out(state):
    from app.schemas import SystemStateOut

    return SystemStateOut(
        scanning_halted=state.scanning_halted,
        halted_at=state.halted_at,
        halt_reason=state.halt_reason,
    )
