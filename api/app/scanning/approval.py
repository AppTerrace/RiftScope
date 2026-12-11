"""Approving a scan plan: the one place a plan becomes a run.

A person approves a plan from the scan itself (``POST /scans/{id}/approve``)
or, for a round of a pentest, in one step with the proposal that made it
(``POST /ai/proposals/{id}/approve-and-start``). Both come here, so that both
are held to the same checks, in the same order: the kill switch, the gate,
whether the plan still says what would run, the license, the destructive
grant, and — where the approval policy asks for it — a second person.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit, authorization, entitlements, verification
from app.db import get_sessionmaker
from app.enums import ScanStatus
from app.gate import TargetNotActionable, assert_actionable
from app.models import Scan, User
from app.scanning import changes as scan_changes
from app.scanning import killswitch, plan_basis
from app.scanning import settings as scan_settings
from app.scanning.runner import launch_background

SECOND_PERSON = (
    "The approval policy requires a second person: a plan cannot be approved "
    "by the user who requested it"
)


class Refused(Exception):
    """The plan was not approved. ``status_code`` and ``detail`` are what the
    API answers with; ``second_person`` says the only thing in the way is
    that the approver is the requester — the plan stands and waits."""

    def __init__(self, status_code: int, detail: object, *, second_person: bool = False) -> None:
        super().__init__(str(detail))
        self.status_code = status_code
        self.detail = detail
        self.second_person = second_person


def lock_for_decision(db: Session, scan: Scan) -> None:
    """Two decisions on one plan that arrive together are taken one after the
    other: the second waits here, then finds the plan already decided. Without
    the lock both read "awaiting approval", and the later write could put
    "approved" (or "rejected") over a scan the dispatcher had already started."""
    db.execute(select(Scan.id).where(Scan.id == scan.id).with_for_update())
    db.refresh(scan)


def needs_second_person(db: Session, scan: Scan, actor: User) -> bool:
    """Four eyes, when the approval policy asks for it: the person who
    planned a scan cannot be the one who lets it run. Checked against the
    plan (what the requester was told) and the current policy (it may have
    been tightened since)."""
    policy = scan_settings.load(db)
    return scan.requested_by == actor.id and bool(
        scan.plan.get("second_approver_required")
        or policy.needs_second_approver(destructive=scan.destructive)
    )


def plan_hash(plan: dict | None) -> str:
    """The SHA-256 of a plan as it is stored: what an approval's audit entry
    names, so that the plan a scan ran can be shown to be the one approved."""
    canonical = json.dumps(plan or {}, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def approve(db: Session, scan: Scan, actor: User, *, note: str = "", ip: str = "") -> Scan:
    """Approve ``scan``'s plan as ``actor`` and hand it to the dispatcher.

    Commits. Raises :class:`Refused` when the plan may not run; where the
    refusal closes the plan (the gate, a plan that no longer says what would
    run), that is committed too."""
    if killswitch.is_halted():
        raise Refused(409, "Scanning is halted by the kill switch")
    lock_for_decision(db, scan)
    if scan.status != ScanStatus.AWAITING_APPROVAL:
        raise Refused(409, "This scan is not awaiting approval")
    # Re-check the gate at approval time — the window may have closed since planning.
    try:
        assert_actionable(scan.target)
    except TargetNotActionable as e:
        scan.status = ScanStatus.BLOCKED
        scan.blocked_reasons = e.reasons
        scan.finished_at = datetime.now(UTC)
        audit.record(
            db,
            actor=actor,
            action="scan.blocked",
            entity_type="scan",
            entity_id=scan.id,
            project_id=scan.project_id,
            target_id=scan.target_id,
            ip=ip,
            details={"reasons": e.reasons, "at": "approval"},
        )
        db.commit()
        raise Refused(
            409, {"message": "Target is no longer actionable", "reasons": e.reasons}
        ) from e
    # Is the signed document still the file the authorization was recorded
    # with? Its stored bytes are hashed again before a person's approval lets
    # anything be sent.
    record = scan.target.project.authorization
    if record is not None and not authorization.stored_document_intact(db, record):
        scan.status = ScanStatus.BLOCKED
        scan.blocked_reasons = [authorization.TAMPERED]
        scan.finished_at = datetime.now(UTC)
        audit.record(
            db,
            actor=actor,
            action="scan.blocked",
            entity_type="scan",
            entity_id=scan.id,
            project_id=scan.project_id,
            target_id=scan.target_id,
            ip=ip,
            details={
                "reasons": [authorization.TAMPERED],
                "at": "approval",
                "authorization_id": str(record.id),
                "recorded_sha256": record.document_sha256,
            },
        )
        db.commit()
        raise Refused(
            409,
            {"message": "Target is no longer actionable", "reasons": [authorization.TAMPERED]},
        )
    # Is the target still its owner's to offer? A proof that can be asked for
    # again — a DNS record, a challenge file — is asked for again before a
    # person's approval lets anything be sent. One that is gone refuses the
    # approval and leaves the plan waiting: put the record back, or verify
    # the target again, and approve then.
    again = verification.proven_again(scan.target)
    if again is not None and not again.ok:
        audit.record(
            db,
            actor=actor,
            action="target.ownership_not_proven_again",
            entity_type="target",
            entity_id=scan.target_id,
            project_id=scan.project_id,
            target_id=scan.target_id,
            ip=ip,
            details={"scan_id": str(scan.id), "detail": again.detail[:300]},
        )
        db.commit()
        raise Refused(
            409,
            {
                "message": "Ownership of the target could not be proven again",
                "reasons": [
                    f"{again.detail}. The proof this target was verified by is asked for "
                    "again before a scan is approved: restore it, or verify the target "
                    "again, then approve."
                ],
            },
        )
    # Is it still the plan on the screen? What a plan does not freeze — the
    # probe lists, the target's settings and credentials, the functions a Focus
    # plan is scoped to — may have changed since it was made. Then nobody has
    # seen what would run: the plan is made again, not approved.
    stale, changed = plan_basis.refusal(db, scan)
    if stale:
        scan.status = ScanStatus.BLOCKED
        scan.blocked_reasons = stale
        scan.finished_at = datetime.now(UTC)
        audit.record(
            db,
            actor=actor,
            action="scan.blocked",
            entity_type="scan",
            entity_id=scan.id,
            project_id=scan.project_id,
            target_id=scan.target_id,
            ip=ip,
            details={"reasons": stale, "at": "approval", **changed},
        )
        db.commit()
        raise Refused(409, {"message": "This plan no longer says what would run", "reasons": stale})
    # Re-check the license at approval: it may have expired or changed since planning.
    entitlements.assert_feature(entitlements.current(db), *entitlements.scan_features(scan))
    # Re-check the destructive grant at approval: it may have been revoked since
    # planning. A revoked grant turns an approved destructive scan into a no-op at
    # run time anyway (the two-key check in the runner), but refuse it up front.
    if scan.destructive and not scan.target.project.allow_destructive:
        raise Refused(409, "Destructive testing is no longer authorized for this project")
    if needs_second_person(db, scan, actor):
        raise Refused(403, SECOND_PERSON, second_person=True)
    if plan_basis.KEY not in scan.plan:
        # A plan that carries no fingerprint (made before they were taken, or
        # by something that does not take one) gets it now: there is nothing
        # to compare the approval with, but what starts is then at least what
        # stood when it was approved.
        scan.plan = plan_basis.stamp(dict(scan.plan), db, scan.target)
    scan.status = ScanStatus.APPROVED
    scan.approved_by = actor.id
    scan.approved_at = datetime.now(UTC)
    scan.decision_note = note
    # What was approved, and under which permission: the plan's hash as it
    # stands at this moment, and the version of the project's authorization
    # record in force. Either can be held against the scan later.
    record = scan.target.project.authorization
    audit.record(
        db,
        actor=actor,
        action="scan.approve",
        entity_type="scan",
        entity_id=scan.id,
        project_id=scan.project_id,
        target_id=scan.target_id,
        ip=ip,
        details={
            "note": note,
            "plan_sha256": plan_hash(scan.plan),
            "authorization_version": record.version if record is not None else None,
            "authorization_id": str(record.id) if record is not None else None,
        },
    )
    db.commit()

    actor_id = actor.id

    def _audit_done(scan_id: uuid.UUID) -> None:
        with get_sessionmaker()() as adb:
            done = adb.get(Scan, scan_id)
            if done is None:
                return
            a = adb.get(User, actor_id)
            audit.record(
                adb,
                actor=a,
                action="scan.executed",
                entity_type="scan",
                entity_id=done.id,
                project_id=done.project_id,
                target_id=done.target_id,
                ip=ip,
                details={
                    "status": done.status.value,
                    "findings_total": done.findings_total,
                    "findings_new": done.findings_new,
                    "findings_reopened": done.findings_reopened,
                    "findings_suppressed": scan_changes.suppressed_by_rule(done),
                    "partial_reason": done.partial_reason,
                    "requests_made": done.requests_made,
                    "requests_blocked": done.requests_blocked,
                    "error": done.error,
                },
            )
            adb.commit()

    # Hands the scan to the dispatcher: it starts now if a slot is free, and is
    # queued otherwise (or when a separate worker executes scans).
    launch_background(scan.id, get_sessionmaker(), on_done=_audit_done)
    db.refresh(scan)  # running already, or queued with its place in line
    return scan
