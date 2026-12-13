from sqlalchemy.orm import object_session

from app import audit, scan_diagnostics, second_factor
from app.enums import LatestRun, TargetType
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
        sso_linked=user.oidc_subject is not None or user.saml_subject is not None,
        last_login_at=user.last_login_at,
        created_at=user.created_at,
        organization_id=user.organization_id,
        organization_name=user.organization.name if user.organization else None,
        second_factor=second_factor.enrolled(user),
    )


def me_out(user: User) -> MeOut:
    db = object_session(user)
    enrolled = second_factor.enrolled(user)
    return MeOut(
        **user_out(user).model_dump(),
        permissions=sorted(permissions_for(user.role)),
        must_enrol_second_factor=second_factor.must_enrol(user),
        second_factor_suggested=second_factor.suggested(user),
        must_change_password=bool(user.must_change_password),
        recovery_codes_left=(
            second_factor.recovery_codes_left(db, user) if enrolled and db is not None else 0
        ),
    )


# ── Phase 1 ─────────────────────────────────────────────────────────────────

from datetime import UTC, datetime  # noqa: E402

from app import compliance, mappings, top10  # noqa: E402
from app.models import (  # noqa: E402
    AuditLog,
    Authorization,
    Document,
    Organization,
    Project,
    Target,
    VerificationAttempt,
)
from app.schemas import (  # noqa: E402
    AuditLogOut,
    AuthorizationOut,
    DocumentOut,
    OrganizationOut,
    ProjectOut,
    TargetOut,
    VerificationAttemptOut,
)


def org_out(org: Organization) -> OrganizationOut:
    return OrganizationOut.model_validate(org)


def document_out(doc: Document) -> DocumentOut:
    return DocumentOut.model_validate(doc)


def project_out(eng: Project, now: datetime | None = None) -> ProjectOut:
    now = now or datetime.now(UTC)
    return ProjectOut(
        id=eng.id,
        organization_id=eng.organization_id,
        organization_name=eng.organization.name,
        name=eng.name,
        description=eng.description,
        pic=eng.pic,
        status=eng.status,
        criticality=eng.criticality,
        window_start=eng.window_start,
        window_end=eng.window_end,
        timezone=eng.timezone,
        is_sample=eng.is_sample,
        restricted=eng.restricted,
        roe_document=document_out(eng.roe_document) if eng.roe_document else None,
        roe_signed_by=eng.roe_signed_by,
        roe_signed_on=eng.roe_signed_on,
        allow_private_ips=eng.allow_private_ips,
        allow_metadata_ip=eng.allow_metadata_ip,
        allow_port_scan=eng.allow_port_scan,
        allow_proof=eng.allow_proof,
        filters_in_scope=eng.filters_in_scope,
        allow_model_requests=eng.allow_model_requests,
        allow_design_to_model=eng.allow_design_to_model,
        keep_screenshots=eng.keep_screenshots,
        ai_level=_ai_level(eng.ai_level),
        compliance_frameworks=list(compliance.chosen(eng.compliance_frameworks)),
        owasp_top10=top10.edition_of(eng.owasp_top10),
        allow_destructive=eng.allow_destructive,
        destructive_authorized_by=eng.destructive_authorized_by,
        destructive_authorized_at=eng.destructive_authorized_at,
        window_open=eng.window_start <= now < eng.window_end,
        created_at=eng.created_at,
        authorization=(
            authorization_out(eng.authorization, in_force=True) if eng.authorization else None
        ),
        halted_at=eng.halted_at,
        halted_by=eng.halted_by,
        halted_by_name=eng.halted_by_name,
        halt_reason=eng.halt_reason,
    )


def authorization_out(
    record: Authorization, *, in_force: bool = False, project_exists: bool = True
) -> AuthorizationOut:
    return AuthorizationOut(
        id=record.id,
        project_id=record.project_id,
        version=record.version,
        origin=record.origin,
        in_force=in_force,
        project_name=record.project_name,
        organization_name=record.organization_name,
        project_exists=project_exists,
        approver_name=record.approver_name,
        approver_title=record.approver_title,
        approver_organization=record.approver_organization,
        approver_contact=record.approver_contact,
        signed_on=record.signed_on,
        window_start=record.window_start,
        window_end=record.window_end,
        timezone=record.timezone,
        daily_hours=record.daily_hours or None,
        scope=[s for s in record.scope or [] if isinstance(s, dict)],
        out_of_scope=list(record.out_of_scope or []),
        sign_in_hosts=list(record.sign_in_hosts or []),
        techniques={k: bool(v) for k, v in (record.techniques or {}).items()},
        rate_ceiling=record.rate_ceiling,
        emergency_contact=record.emergency_contact,
        data_handling=record.data_handling,
        document_id=record.document_id,
        document_sha256=record.document_sha256,
        document_filename=record.document_filename,
        note=record.note,
        created_by_name=record.created_by_name,
        created_at=record.created_at,
    )


def _ai_level(stored: str | None) -> str | None:
    """A project's stored AI level, or None where it has none (or one this
    version does not know)."""
    return stored if stored in ("none", "less", "half", "full") else None


def target_out(target: Target) -> TargetOut:
    return TargetOut.model_validate(target)


def attempt_out(attempt: VerificationAttempt) -> VerificationAttemptOut:
    return VerificationAttemptOut.model_validate(attempt)


def audit_out(entry: AuditLog) -> AuditLogOut:
    return AuditLogOut.model_validate(entry).model_copy(
        update={"details": audit.display_details(entry)}
    )


def target_row_out(target: Target):
    from app.gate import evaluate_target
    from app.schemas import TargetRowOut

    decision = evaluate_target(target)
    base = target_out(target).model_dump()
    eng = target.project
    return TargetRowOut(
        **base,
        project_name=eng.name,
        project_status=eng.status,
        window_open=_window_open(eng),
        actionable=decision.actionable,
        gate_reasons=decision.reasons,
    )


def _window_open(eng) -> bool:
    now = datetime.now(UTC)
    return eng.window_start <= now < eng.window_end


def scan_out(scan, positions=None, *, viewer: User):
    """``positions`` is dispatch.queue_positions() when the caller already has
    it (a list of scans); otherwise it is looked up for a waiting scan."""
    from sqlalchemy.orm import object_session

    from app.enums import ScanStatus
    from app.scanning import dispatch
    from app.scanning.runner import progress, stored_progress
    from app.schemas import ScanOut

    out = ScanOut.model_validate(scan)
    out.progress = progress(scan.id)
    if out.progress is None and scan.status == ScanStatus.RUNNING:
        # Run by a separate worker: its executor publishes the progress.
        session = object_session(scan)
        if session is not None:
            out.progress = stored_progress(session, scan.id)
    if scan.status in dispatch.WAITING:
        if positions is None:
            session = object_session(scan)
            positions = dispatch.queue_positions(session) if session is not None else {}
        out.queue_position = positions.get(scan.id)
    return scan_diagnostics.present(out, viewer)


def scan_row_out(scan, positions=None, *, viewer: User):
    from app.schemas import ScanRowOut

    row = scan_out(scan, positions, viewer=viewer).model_dump()
    # A list polls every second or two while a scan runs: the stored stages of
    # every finished run on the page are for the scan's own detail to fetch.
    # (A running scan's live stages ride on its progress, and stay.)
    row["timeline"] = []
    return ScanRowOut(**row, target_hostname=scan.target.hostname)


def finding_epss_out(finding, session, table=None):
    """EPSS for a finding, as the finding keeps it, or None when it names no
    CVE. The vulnerability feed in use is read only for what it says today
    where that differs (``now``). ``table`` is the feed's exploitation data,
    when the caller has it already (a list of findings)."""
    from app import exploitation
    from app.scanning import cve_feed
    from app.schemas import FindingEpssNowOut, FindingEpssOut

    if not finding.cve:
        return None
    if table is None and session is not None:
        table = cve_feed.exploitation(session)
    view = exploitation.epss_shown(finding, table)
    if view is None:
        return None
    return FindingEpssOut(
        known=view.known,
        cve=view.cve,
        score=view.score,
        percentile=view.percentile,
        scored_on=view.scored_on,
        model_version=view.model_version,
        age_days=view.age_days,
        stale=view.stale,
        stale_after_days=cve_feed.EPSS_STALE_DAYS,
        now=FindingEpssNowOut(
            cve=view.now.cve,
            score=view.now.score,
            percentile=view.now.percentile,
            scored_on=view.now.scored_on,
            model_version=view.now.model_version,
        )
        if view.now is not None
        else None,
    )


def finding_out(finding, viewer=None):
    """``viewer`` is who the finding is shown to. A client viewer gets the
    assignee's name only (the staff roster is withheld from them, see
    ``GET /assignees``); leave it out for a caller already known to be staff."""
    from app import signoff, triage
    from app.enums import FindingStatus
    from app.schemas import AssigneeOut, FindingMappingOut, FindingOut, FindingTraceOut
    from app.scoping import is_restricted

    order = {s: i for i, s in enumerate(FindingStatus)}
    out = FindingOut.model_validate(finding)
    if viewer is not None and is_restricted(viewer) and out.assignee is not None:
        out.assignee = AssigneeOut(
            id=out.assignee.id, name=out.assignee.name or "Assigned", email=None, role=None
        )
    if finding.status != FindingStatus.FALSE_POSITIVE:
        # The rule link only means something while the rule's verdict stands.
        out.suppressed_by_rule_id = None
    out.allowed_transitions = sorted(
        triage.ALLOWED_TRANSITIONS.get(finding.status, set()), key=lambda s: order[s]
    )
    out.lead = triage.lead(finding)
    out.awaiting = signoff.holding(
        finding.status, finding.signed_off_at is not None, finding.evidence_state
    )
    # Both editions of the Top 10, and the API list where the target is an API.
    session = object_session(finding)
    if viewer is not None and is_restricted(viewer):
        # As for the assignee: the client's side is told that it was signed
        # off and when, not by which of the firm's people.
        out.signed_off_by = None
    elif session is not None and finding.signed_off_by is not None:
        signer = session.get(User, finding.signed_off_by)
        out.signed_off_by_name = (signer.name or signer.email) if signer is not None else ""
    target = session.get(Target, finding.target_id) if session is not None else None
    # What it is filed under, as on record (app/mappings.py); one never
    # issued is read by today's tables, and its mappings say so.
    api = target is not None and target.type == TargetType.API
    issued = mappings.of(session, [finding.id])[finding.id] if session is not None else []
    filed = mappings.shown(issued, finding, api=api)
    out.mappings = [FindingMappingOut(**m) for m in mappings.listed(issued, finding, api=api)]
    out.owasp_2021 = filed.get(top10.Y2021, "")
    out.owasp_2025 = filed.get(top10.Y2025, "")
    out.owasp_api = filed.get(top10.API_2023, "")
    out.epss = finding_epss_out(finding, session)
    from app import cwe as cwe_list
    from app.schemas import CweListedOut

    out.cwe_listed = CweListedOut(**cwe_list.shown(finding.cwe))
    # Which of its text a person may change (app/finding_text.py).
    from app import finding_text, retests

    out.editable_fields = list(finding_text.editable_fields(finding))
    out.retest_kind, out.retest_reason = retests.how(finding)
    fn = finding.catalog_function
    if fn is not None:
        out.trace = FindingTraceOut(
            function_id=fn.id,
            function_name=fn.name,
            method=fn.method,
            path=fn.path,
            source_section=fn.source_section,
            spec_document_id=fn.spec_document_id,
            spec_filename=fn.spec.filename if fn.spec else "",
        )
    return out


def catalog_function_out(fn):
    from app.schemas import CatalogFunctionOut

    return CatalogFunctionOut.model_validate(fn)


def spec_document_out(spec):
    from app.enums import CatalogFunctionStatus
    from app.schemas import SpecDocumentOut

    fns = spec.functions
    ingest = spec.ingest if isinstance(spec.ingest, dict) else {}

    def count(key: str) -> int | None:
        value = ingest.get(key)
        return value if isinstance(value, int) and not isinstance(value, bool) else None

    warnings = ingest.get("warnings")
    return SpecDocumentOut(
        id=spec.id,
        project_id=spec.project_id,
        target_id=spec.target_id,
        filename=spec.filename,
        source_format=spec.source_format,
        size=spec.size,
        sha256=spec.sha256,
        function_count=len(fns),
        approved_count=sum(1 for f in fns if f.status == CatalogFunctionStatus.APPROVED),
        approved_at=spec.approved_at,
        created_at=spec.created_at,
        parsed_count=count("parsed"),
        kept_count=count("kept"),
        dropped_count=count("dropped"),
        warnings=[str(w) for w in (warnings if isinstance(warnings, list) else [])[:20]],
        not_sent_count=sum(1 for f in fns if (f.transport or "http") != "http"),
    )


def spec_detail_out(spec):
    from app.schemas import SpecDocumentDetailOut

    base = spec_document_out(spec).model_dump()
    return SpecDocumentDetailOut(
        **base, functions=[catalog_function_out(f) for f in spec.functions]
    )


def apk_analysis_out(analysis):
    from app.schemas import ApkAnalysisOut

    return ApkAnalysisOut(**_apk_analysis_fields(analysis))


def apk_analysis_detail_out(analysis):
    from app.schemas import ApkAnalysisDetailOut

    return ApkAnalysisDetailOut(
        **_apk_analysis_fields(analysis),
        report=analysis.report or {},
        checks=analysis.checks or {},
        summary=analysis.summary,
        finding_ids=[str(i) for i in (analysis.finding_ids or [])],
        stages=analysis.stages or {},
        endpoints=analysis.endpoints or {},
    )


def _apk_analysis_fields(analysis) -> dict:
    who = analysis.uploader
    target = analysis.target
    return {
        "id": analysis.id,
        "project_id": analysis.project_id,
        "target_id": analysis.target_id,
        "target_hostname": target.hostname if target else "",
        "target_label": target.label if target else "",
        "project_name": target.project.name if target and target.project else "",
        "filename": analysis.filename,
        "size": analysis.size,
        "sha256": analysis.sha256,
        "package": analysis.package,
        "platform": analysis.platform or "android",
        "app_label": analysis.app_label,
        "version_name": analysis.version_name,
        "version_code": analysis.version_code,
        "min_sdk": analysis.min_sdk,
        "target_sdk": analysis.target_sdk,
        "partial_reason": analysis.partial_reason,
        "findings_new": analysis.findings_new,
        "findings_total": analysis.findings_total,
        "findings_reopened": analysis.findings_reopened,
        "uploaded_by_name": (who.name or who.email) if who else "",
        "created_at": analysis.created_at,
        "job_status": analysis.job_status or "none",
    }


def run_ref_out(scan):
    """The run a finding points to, or None for a finding no scan reported
    (a manual one) or whose scan is gone."""
    from app.schemas import RunRefOut

    if scan is None:
        return None
    return RunRefOut(
        scan_id=scan.id,
        profile=scan.profile,
        intensity=scan.intensity,
        pentest_id=scan.pentest_id,
        round=scan.round,
        finished_at=scan.finished_at,
    )


def finding_row_out(
    finding,
    hostname: str,
    latest_run: LatestRun = LatestRun.REPORTED,
    *,
    label: str = "",
    assignee_name: str = "",
    found_by=None,
    last_seen_by=None,
    issued=None,
):
    """``issued``: the finding's mappings on record (app/mappings.py), where
    the caller read them for the whole list."""
    from app import signoff, triage
    from app.schemas import FindingRowOut

    return FindingRowOut(
        id=finding.id,
        project_id=finding.project_id,
        target_id=finding.target_id,
        title=finding.title,
        severity=finding.severity,
        confidence=finding.confidence,
        cvss_score=finding.cvss_score,
        cvss4_score=finding.cvss4_score,
        severity_confirmed=finding.severity_confirmed,
        priority=finding.priority,
        known_exploited=finding.known_exploited,
        feed_matched_at=finding.feed_matched_at,
        cwe=finding.cwe,
        cve=finding.cve,
        owasp_category=finding.owasp_category,
        owasp_2025=mappings.shown(issued or [], finding, api=False).get(top10.Y2025, ""),
        endpoint=finding.endpoint,
        param=finding.param,
        engine=finding.engine,
        status=finding.status,
        is_manual=finding.is_manual,
        lead=triage.lead(finding),
        evidence_state=finding.evidence_state,
        signed_off=finding.signed_off_at is not None,
        awaiting=signoff.holding(
            finding.status, finding.signed_off_at is not None, finding.evidence_state
        ),
        last_seen_at=finding.last_seen_at,
        target_hostname=hostname,
        in_latest_scan=latest_run != LatestRun.NO_LONGER_OBSERVED,
        latest_run=latest_run,
        target_label=label,
        assignee_id=finding.assignee_id,
        assignee_name=assignee_name,
        found_by=run_ref_out(found_by),
        last_seen_by=run_ref_out(last_seen_by),
        last_retest_at=finding.last_retest_at,
        retest_reproduced=finding.retest_reproduced,
        title_override=finding.title_override or "",
        source_tool=finding.source_tool or "",
    )


def resolution_guide_out(guide):
    from app.schemas import ResolutionGuideOut

    return ResolutionGuideOut.model_validate(guide)


def _generated_by(gen, viewer) -> str:
    """Who generated a report, as shown to ``viewer``: a client viewer is never
    given a staff email address in place of a missing name."""
    from app.scoping import is_restricted

    if gen is None:
        return ""
    if viewer is not None and is_restricted(viewer):
        return gen.name or ""
    return gen.name or gen.email


def report_out(
    report,
    up_to_date: bool = True,
    viewer=None,
    *,
    superseded: bool = False,
    separate_releaser: bool = False,
):
    """``superseded``: a later version of the same deliverable exists.
    ``separate_releaser``: the installation asks that another person than the
    one who generated a report releases it."""
    from app.rbac import Permission, has_permission
    from app.reporting import delta
    from app.schemas import ReportHeldOut, ReportOut

    gen = report.generator
    released = report.released_at is not None
    # What held it back when it was generated: findings of its body nobody
    # had signed off, or with nothing behind them (app/reporting/release.py).
    held = None
    if not released and not superseded:
        gate = delta.gate_of(report.snapshot)
        if gate is None:
            held = ReportHeldOut(regenerate=True)
        elif gate.get("sign_off") or gate.get("evidence"):
            held = ReportHeldOut(
                sign_off=int(gate.get("sign_off") or 0), evidence=int(gate.get("evidence") or 0)
            )
    releasable = bool(
        viewer is not None
        and not released
        and not superseded
        and held is None
        and has_permission(viewer.role, Permission.REPORTS_RELEASE)
        and not (separate_releaser and report.generated_by == viewer.id)
    )
    return ReportOut(
        version=report.version,
        replaces_report_id=report.replaces_report_id,
        superseded=superseded,
        status="released" if released else "draft",
        released_at=report.released_at,
        released_by_name=_generated_by(report.releaser, viewer),
        releasable=releasable,
        # Of what a download gets now (app/routers/reports.py).
        sha256=report.sha256 if released or not report.draft_sha256 else report.draft_sha256,
        digest_origin=report.digest_origin,
        standards=report.standards,
        held=held,
        id=report.id,
        project_id=report.project_id,
        kind=report.kind,
        format=report.format,
        lang=report.lang,
        title=report.title,
        filename=report.filename,
        content_type=report.content_type,
        size=report.size,
        finding_count=report.finding_count,
        targets=list(report.scope_targets or []),
        base_report_id=report.base_report_id,
        generated_by_name=_generated_by(gen, viewer),
        created_at=report.created_at,
        up_to_date=up_to_date,
    )


def system_state_out(state, db=None, viewer=None):
    """The kill switch's state; with ``db`` it names who halted scanning, and with
    ``viewer`` it says whether that person may resume it."""
    from app.models import User
    from app.rbac import Permission, has_permission
    from app.schemas import SystemStateOut

    name = ""
    if db is not None and state.scanning_halted and state.halted_by is not None:
        who = db.get(User, state.halted_by)
        name = (who.name or who.email) if who is not None else ""
    can_resume = bool(
        viewer is not None
        and state.scanning_halted
        and (
            has_permission(viewer.role, Permission.SCANS_RESUME)
            or (has_permission(viewer.role, Permission.SCANS_RUN) and state.halted_by == viewer.id)
        )
    )
    return SystemStateOut(
        scanning_halted=state.scanning_halted,
        halted_at=state.halted_at,
        halt_reason=state.halt_reason,
        halted_by_name=name,
        can_resume=can_resume,
    )


# ── Area F (UX review 2): users ──────────────────────────────────────────────


from app.schemas import UserRowOut  # noqa: E402


def user_row_out(user: User, now: datetime | None = None) -> UserRowOut:
    """A user for the Users page: ``locked_until`` only while the lock holds."""
    now = now or datetime.now(UTC)
    locked = user.locked_until if user.locked_until and user.locked_until > now else None
    return UserRowOut(**user_out(user).model_dump(), locked_until=locked, erased_at=user.erased_at)
