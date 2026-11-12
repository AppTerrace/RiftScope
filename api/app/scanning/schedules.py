"""Scheduled / recurring scans.

A schedule says *what* to run on one target (profile, intensity, optional check
selection, rate, Nuclei — never destructive) and *when* (every N hours, daily
at HH:MM UTC, or weekly on given weekdays at HH:MM UTC).

It is not a way around approval. A schedule runs only while a human's
**standing approval** is recorded on it; changing what or when it runs clears
that approval, and when the approval policy asks for a second person the
approver must differ from whoever last changed it. Each firing creates an
ordinary ``Scan`` row marked with the schedule, approved under the standing
approval (the approver is recorded on the scan), which then goes through the
queue and — when it actually starts — the gate, like any other scan.

A firing is **skipped**, with the reason kept on the schedule and in the audit
log, when the kill switch is engaged, the target does not pass the gate, the
previous run of the same schedule has not finished, or the standing approval no
longer holds. A schedule whose project window has closed disables itself.

``tick`` is what the executor's loop calls (about every 30 seconds). It claims
due schedules with row locks (``FOR UPDATE SKIP LOCKED``) and moves
``next_run_at`` forward in the same transaction, so two processes cannot fire
the same schedule twice.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, time, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app import audit
from app.enums import ProjectStatus, ScanStatus, TestClass
from app.gate import TargetNotActionable, assert_actionable
from app.models import Scan, ScanSchedule, User
from app.rbac import Permission, has_permission
from app.scanning import engines, killswitch, nuclei, wordlists
from app.scanning import settings as scan_settings
from app.scanning.planner import build_plan

CADENCES = ("interval", "daily", "weekly")


def _uses_zap(sched) -> bool:
    return bool((sched.options or {}).get("zap"))


# Most schedules one tick fires; the rest wait for the next tick.
MAX_PER_TICK = 200
# The fields that say what a schedule runs and when. Changing any of them
# clears the standing approval.
APPROVED_FIELDS = (
    "profile",
    "intensity",
    "checks",
    "rate_per_second",
    "use_nuclei",
    "options",
    "cadence",
    "interval_hours",
    "time_of_day",
    "weekdays",
)
# A scheduled run that has not reached a terminal status yet.
_UNFINISHED = (
    ScanStatus.AWAITING_APPROVAL,
    ScanStatus.APPROVED,
    ScanStatus.QUEUED,
    ScanStatus.RUNNING,
)


def _at(day: datetime, hhmm: str) -> datetime:
    hour, minute = (int(p) for p in hhmm.split(":"))
    return datetime.combine(day.date(), time(hour, minute), tzinfo=UTC)


def next_run(
    cadence: str,
    *,
    after: datetime,
    interval_hours: int | None = None,
    time_of_day: str | None = None,
    weekdays: list[int] | None = None,
    previous: datetime | None = None,
) -> datetime:
    """The first run time strictly after ``after`` (UTC).

    For an interval, ``previous`` (the run time just served) keeps the rhythm:
    the next one is ``previous + N hours`` unless that has already passed, in
    which case missed runs are not replayed — it is ``after + N hours``."""
    after = after.astimezone(UTC)
    if cadence == "interval":
        step = timedelta(hours=interval_hours or 24)
        if previous is not None and previous + step > after:
            return previous + step
        return after + step
    hhmm = time_of_day or "00:00"
    if cadence == "daily":
        candidate = _at(after, hhmm)
        return candidate if candidate > after else candidate + timedelta(days=1)
    days = set(weekdays or [])
    for offset in range(8):
        candidate = _at(after + timedelta(days=offset), hhmm)
        if candidate > after and candidate.weekday() in days:
            return candidate
    raise ValueError("a weekly schedule needs at least one weekday")


def schedule_next(sched: ScanSchedule, now: datetime, previous: datetime | None = None) -> datetime:
    return next_run(
        sched.cadence,
        after=now,
        interval_hours=sched.interval_hours,
        time_of_day=sched.time_of_day,
        weekdays=sched.weekdays,
        previous=previous,
    )


def describe(sched: ScanSchedule) -> str:
    if sched.cadence == "interval":
        n = sched.interval_hours or 0
        return f"every {n} hour{'s' if n != 1 else ''}"
    if sched.cadence == "daily":
        return f"daily at {sched.time_of_day} UTC"
    names = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
    days = ", ".join(names[d] for d in sorted(set(sched.weekdays or [])))
    return f"weekly on {days} at {sched.time_of_day} UTC"


def window_closed(sched: ScanSchedule, now: datetime) -> bool:
    project = sched.target.project
    return project.status == ProjectStatus.CLOSED or now >= project.window_end


def approval_problem(db: Session, sched: ScanSchedule) -> str:
    """Why the standing approval does not hold right now ("" = it holds)."""
    if sched.approved_by is None or sched.approved_at is None:
        return "The schedule has no standing approval"
    approver = db.get(User, sched.approved_by)
    if (
        approver is None
        or not approver.is_active
        or not has_permission(approver.role, Permission.SCANS_RUN)
    ):
        return "The person who approved this schedule may no longer run scans"
    if (
        scan_settings.load(db).needs_second_approver(destructive=False)
        and sched.approved_by == sched.changed_by
    ):
        return (
            "The approval policy now requires a second person: the schedule must be "
            "approved by someone other than the user who last changed it"
        )
    return ""


def has_unfinished_run(db: Session, sched: ScanSchedule) -> bool:
    return (
        db.scalar(
            select(Scan.id)
            .where(Scan.schedule_id == sched.id, Scan.status.in_(_UNFINISHED))
            .limit(1)
        )
        is not None
    )


def last_scan(db: Session, sched: ScanSchedule) -> Scan | None:
    return db.scalar(
        select(Scan).where(Scan.schedule_id == sched.id).order_by(Scan.created_at.desc()).limit(1)
    )


@dataclass
class FireResult:
    schedule_id: uuid.UUID
    # "started" (a scan was created and queued), "skipped" or "disabled".
    outcome: str
    detail: str = ""
    scan_id: uuid.UUID | None = None


def _event(sched: ScanSchedule, action: str, details: dict, actor: User | None) -> dict:
    return {
        "action": action,
        "entity_type": "scan_schedule",
        "entity_id": sched.id,
        "project_id": sched.project_id,
        "target_id": sched.target_id,
        "actor": actor,
        "details": {"name": sched.name, **details},
    }


def fire(
    db: Session, sched: ScanSchedule, now: datetime, *, manual_by: User | None = None, ip: str = ""
) -> FireResult:
    """Run the schedule once, now: create its scan under the standing approval,
    or record why not. The caller holds the schedule's row lock and commits.

    Row changes come first and the audit entries last (the audit log's lock is
    always taken last — see dispatch.py)."""
    trigger = "manual" if manual_by is not None else "schedule"
    sched.last_run_at = now

    def skipped(reason: str, *, clear_approval: bool = False) -> FireResult:
        sched.last_result = "skipped"
        sched.last_detail = reason
        if clear_approval:
            sched.approved_by = None
            sched.approved_at = None
        db.flush()
        audit.record(
            db,
            ip=ip,
            **_event(
                sched,
                "schedule.skip",
                {"reason": reason, "trigger": trigger, "approval_cleared": clear_approval},
                manual_by,
            ),
        )
        return FireResult(sched.id, "skipped", reason)

    if window_closed(sched, now):
        reason = "The project's authorization window has closed"
        sched.enabled = False
        sched.next_run_at = None
        sched.last_result = "disabled"
        sched.last_detail = reason
        db.flush()
        audit.record(
            db,
            ip=ip,
            **_event(sched, "schedule.disable", {"reason": reason, "automatic": True}, manual_by),
        )
        return FireResult(sched.id, "disabled", reason)
    if killswitch.engaged(db):
        return skipped("Scanning is halted by the kill switch")
    problem = approval_problem(db, sched)
    if problem:
        return skipped(problem, clear_approval=sched.approved_by is not None)
    if has_unfinished_run(db, sched):
        return skipped("The previous run of this schedule is still active")
    target = sched.target
    try:
        assert_actionable(target, now)
    except TargetNotActionable as e:
        return skipped("The gate refused the target: " + "; ".join(e.reasons))
    from app import entitlements

    ent = entitlements.current(db)
    license_refusal = entitlements.plan_refusal(
        ent,
        [
            entitlements.Feature.SCAN_SCHEDULES,
            *entitlements.plan_features(
                sched.profile,
                [c for c, on in (("nuclei", sched.use_nuclei), ("zap", _uses_zap(sched))) if on],
                False,
                target,
            ),
        ],
    )
    if license_refusal:
        return skipped("; ".join(license_refusal))

    plan = build_plan(
        sched.profile,
        sched.intensity,
        target,
        [],
        destructive=False,  # destructive scans are never automated
        wordlists=wordlists.load(db),
        use_nuclei=sched.use_nuclei,
        nuclei_available=nuclei.availability(db)["available"],
        settings=scan_settings.load(db),
        only_checks=[TestClass(c) for c in sched.checks] if sched.checks is not None else None,
        rate_per_second=sched.rate_per_second,
        crawl=bool((sched.options or {}).get("crawl")),
        # Like the crawl, ZAP is an option of the recipe.
        use_zap=bool((sched.options or {}).get("zap")),
        zap_available=engines.zap_available(),
    )
    if not plan.test_classes:
        return skipped("Nothing to run: every selected check is switched off in Scan configuration")
    approver = db.get(User, sched.approved_by)
    plan_dict = plan.as_dict()
    plan_dict["schedule"] = {"id": str(sched.id), "name": sched.name, "trigger": trigger}
    plan_dict["notes"] = [
        *plan_dict.get("notes", []),
        f"Scheduled run of “{sched.name}” ({describe(sched)}), under the standing approval "
        f"given by {approver.email if approver else 'a reviewer'}",
    ]
    scan = Scan(
        project_id=sched.project_id,
        target_id=sched.target_id,
        requested_by=sched.changed_by,
        # Straight into the queue: the dispatcher re-checks the gate and the
        # kill switch when it actually starts.
        status=ScanStatus.QUEUED,
        profile=sched.profile,
        intensity=sched.intensity,
        severity_floor=plan.severity_floor,
        test_classes=[t.value for t in plan.test_classes],
        destructive=False,
        plan=plan_dict,
        approved_by=sched.approved_by,
        approved_at=now,
        decision_note=f"Standing approval of schedule “{sched.name}”",
        schedule_id=sched.id,
    )
    db.add(scan)
    sched.last_result = "started"
    sched.last_detail = ""
    db.flush()
    audit.record(
        db,
        action="scan.scheduled",
        entity_type="scan",
        entity_id=scan.id,
        project_id=scan.project_id,
        target_id=scan.target_id,
        actor=manual_by,
        ip=ip,
        details={
            "schedule_id": str(sched.id),
            "schedule_name": sched.name,
            "trigger": trigger,
            "standing_approval_by": approver.email if approver else "",
            "standing_approval_at": sched.approved_at.isoformat() if sched.approved_at else "",
            "requested_by": str(sched.changed_by),
            "profile": sched.profile.value,
            "intensity": sched.intensity.value,
            "checks": [t.value for t in plan.test_classes],
            "estimated_requests": plan.estimated_requests,
            "rate_per_second": plan.rate_per_second,
        },
    )
    return FireResult(sched.id, "started", "", scan.id)


def tick(sm: sessionmaker[Session], now: datetime | None = None) -> list[FireResult]:
    """Fire every enabled, approved schedule that is due. Safe to call from
    several processes at once: a due row is locked by exactly one of them, and
    its next run time is moved on before the lock is released."""
    now = now or datetime.now(UTC)
    results: list[FireResult] = []
    due = (
        select(ScanSchedule)
        .where(
            ScanSchedule.enabled.is_(True),
            ScanSchedule.approved_at.is_not(None),
            ScanSchedule.next_run_at.is_not(None),
            ScanSchedule.next_run_at <= now,
        )
        .order_by(ScanSchedule.next_run_at)
        .limit(1)
        .with_for_update(skip_locked=True, of=ScanSchedule)
    )
    with sm() as db:
        # One schedule per transaction: its row lock, its scan and its audit
        # entry commit together, and the audit log's lock is held only briefly.
        for _ in range(MAX_PER_TICK):
            sched = db.scalar(due)
            if sched is None:
                break
            served = sched.next_run_at
            # Moved on first, whatever happens next: a firing is never repeated.
            sched.next_run_at = schedule_next(sched, now, previous=served)
            results.append(fire(db, sched, now))
            db.commit()
        db.rollback()
    return results
