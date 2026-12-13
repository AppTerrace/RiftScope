"""A scan that ended before its end, planned again from where it stopped (R1).

A run that broke off (its executor was lost or stopped, the kill switch, a
person's stop, an error) keeps what its finished stages found: their
findings were stored as the stages ended (app/scanning/checkpoints.py). To
resume it is to plan a new scan of the same target with the same plan, less
the checks whose stage ran to its end (``Scan.timeline``): those are not run
again. The sign-in and the crawl are run again, because the checks that are
left read what they find.

A resumed plan is a plan like any other: the gate is asked again, the plan
carries a fingerprint of the target's settings as they are now, and nothing
runs until a person approves it (app/scanning/approval.py). The destructive
classes that are left run only if the approval finds the destructive
authorization in force, as for any plan.
"""

from __future__ import annotations

import copy
import uuid
from typing import Any

from fastapi import APIRouter, HTTPException, Request, status

from app import audit, entitlements, notify
from app.deps import DbSession, client_ip
from app.entitlements import Feature
from app.enums import DestructiveClass, ScanProfile, ScanStatus, TestClass
from app.gate import TargetNotActionable, assert_actionable
from app.models import Scan, Target
from app.routers.scans import Runner, _gate_refusal, _get_scan
from app.scanning import killswitch, plan_basis, stages
from app.schemas import ScanOut
from app.serializers import scan_out

router = APIRouter(tags=["scans"])

# The ends a run can come to before its own: what can be resumed.
RESUMABLE = frozenset({ScanStatus.FAILED, ScanStatus.KILLED, ScanStatus.CANCELLED})
# A stage that came to one of these ran to its end: its check is not run again.
FINISHED = frozenset({stages.DONE, stages.PARTIAL})


def split(scan: Scan) -> tuple[list[str], list[str]]:
    """The checks of ``scan`` that ran to their end, and those that did not —
    the built-in checks and engines, then the destructive classes, in the
    plan's order."""
    states = {
        str(entry.get("key")): str(entry.get("state"))
        for entry in scan.timeline or []
        if isinstance(entry, dict)
    }
    planned = [*(scan.test_classes or [])]
    if scan.destructive:
        planned += [str(d) for d in (scan.plan or {}).get("destructive_classes") or []]
    finished = [c for c in planned if states.get(c) in FINISHED]
    return finished, [c for c in planned if c not in finished]


def _used(scan: Scan, finished: list[str]) -> int:
    """The requests the finished checks sent, by the run's own count."""
    return sum(
        int(entry.get("requests") or 0)
        for entry in scan.timeline or []
        if isinstance(entry, dict) and entry.get("key") in finished
    )


@router.post("/scans/{scan_id}/resume", response_model=ScanOut, status_code=status.HTTP_201_CREATED)
def resume_scan(scan_id: uuid.UUID, actor: Runner, db: DbSession, request: Request) -> ScanOut:
    """Plan the checks of a scan that ended before its end and did not run to
    theirs. The plan awaits a person's approval like any other."""
    old = _get_scan(db, actor, scan_id)
    if old.status not in RESUMABLE:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "Only a scan that ended before its end (failed, stopped or halted) can be resumed",
        )
    finished, left = split(old)
    if not left:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "Every check of this scan ran to its end: there is nothing to resume. "
            "Plan a new scan to run them again.",
        )
    if killswitch.is_halted():
        raise HTTPException(status.HTTP_409_CONFLICT, "Scanning is halted by the kill switch")
    target = db.get(Target, old.target_id)
    if target is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Target not found")
    checks = [c for c in left if c in {t.value for t in TestClass}]
    attacks = [c for c in left if c in {d.value for d in DestructiveClass}]
    # The license, for what is left: as a plan asks it.
    ent = entitlements.current(db)
    entitlements.assert_feature(ent, Feature.SCAN)
    if old.profile == ScanProfile.FOCUS:
        entitlements.assert_feature(ent, Feature.FOCUS)
    entitlements.assert_feature(
        ent, *entitlements.plan_features(old.profile, checks, bool(attacks), target)
    )
    # The gate, asked again: the target may have lost its proof since.
    try:
        assert_actionable(target)
    except TargetNotActionable as e:
        raise _gate_refusal(e) from e

    document: dict[str, Any] = copy.deepcopy(old.plan or {})
    document["test_classes"] = checks
    document["destructive_classes"] = attacks
    estimate = int(document.get("estimated_requests") or 0)
    if estimate:
        document["estimated_requests"] = max(1, estimate - _used(old, finished))
    document["resumes"] = {
        "scan_id": str(old.id),
        "not_run_again": finished,
        "ended": old.status.value,
    }
    when = (old.started_at or old.created_at).strftime("%Y-%m-%d %H:%M UTC")
    document["notes"] = [
        f"Resumes the scan of {when}, which ended before its end: "
        + (
            f"{len(finished)} check(s) that ran to their end are not run again "
            f"({', '.join(finished)}); what they found was kept. "
            if finished
            else "no check had run to its end, so every one is run. "
        )
        + "The sign-in and the crawl are run again.",
        *[n for n in document.get("notes") or [] if not str(n).startswith("Resumes the scan")],
    ]
    document.pop("request_note", None)
    document = plan_basis.stamp(document, db, target)
    scan = Scan(
        project_id=old.project_id,
        target_id=old.target_id,
        requested_by=actor.id,
        status=ScanStatus.AWAITING_APPROVAL,
        profile=old.profile,
        intensity=old.intensity,
        severity_floor=old.severity_floor,
        test_classes=checks,
        destructive=old.destructive and bool(attacks),
        plan=document,
    )
    db.add(scan)
    db.flush()
    audit.record(
        db,
        actor=actor,
        action="scan.plan",
        entity_type="scan",
        entity_id=scan.id,
        project_id=scan.project_id,
        target_id=scan.target_id,
        ip=client_ip(request),
        details={
            "resumes": str(old.id),
            "not_run_again": finished,
            "profile": old.profile.value,
            "intensity": old.intensity.value,
            "estimated_requests": document.get("estimated_requests") or 0,
            "destructive": scan.destructive,
            "checks": checks,
        },
    )
    notify.scan_awaiting_approval(db, scan)
    db.commit()
    return scan_out(scan, viewer=actor)
