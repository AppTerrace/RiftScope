"""Scheduled / recurring scans.

A schedule says *what* to run on one target (profile, intensity, optional check
selection, rate, Nuclei — never destructive) and *when* (every N hours, daily
at HH:MM, or weekly on given weekdays at HH:MM — in the schedule's time zone,
which is UTC unless one was chosen).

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

The standing approval is for the plan as it stood when it was given. The
schedule's own fields are compared when it is edited; what a plan is made
from besides them — Scan configuration, the probe lists, the target's settings
and credentials — is compared at every firing, against the fingerprint and the
request estimate kept with the approval (``approved_basis``). When the plan a
firing would run is no longer that plan, or would send more than twice as
much, the approval lapses like any other and a person approves again.

A run is for its hour. One that is found overdue by more than its grace (the
executor was not running then) is recorded as **missed** and not started; the
schedule moves on to its next time.

``tick`` is what the executor's loop calls (about every 30 seconds). It claims
due schedules with row locks (``FOR UPDATE SKIP LOCKED``) and moves
``next_run_at`` forward in the same transaction, so two processes cannot fire
the same schedule twice. Each schedule is fired in a transaction of its own
and a firing that raises is recorded on that schedule and left behind: the
next schedule in line is not kept waiting by it.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, time, timedelta
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import select, update
from sqlalchemy.orm import Session, sessionmaker

from app import audit, target_identities
from app.config import get_settings
from app.design import rules as design_rules
from app.enums import NETWORK_TEST_CLASSES, ProjectStatus, ScanStatus, TestClass
from app.gate import TargetNotActionable, assert_actionable
from app.models import Scan, ScanSchedule, User
from app.oast import tokens as oast_tokens
from app.rbac import Permission, has_permission
from app.scanning import engines, killswitch, netscan, nuclei, plan_basis, render, wordlists
from app.scanning import settings as scan_settings
from app.scanning.planner import ScanPlan, build_plan

log = logging.getLogger("riftscope.schedules")

CADENCES = ("interval", "daily", "weekly")
# A firing's plan may ask for this many times the requests the standing
# approval was given for before it is no longer the plan that was approved.
ESTIMATE_GROWTH_LIMIT = 2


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
    "timezone",
)
# A scheduled run that has not reached a terminal status yet.
_UNFINISHED = (
    ScanStatus.AWAITING_APPROVAL,
    ScanStatus.APPROVED,
    ScanStatus.QUEUED,
    ScanStatus.RUNNING,
)


def zone(name: str | None) -> ZoneInfo:
    """The zone a schedule's time of day is in. Raises ValueError for a name
    that is none (the API refuses those; a row never holds one)."""
    try:
        return ZoneInfo(name or "UTC")
    except (ZoneInfoNotFoundError, ValueError, OSError) as e:
        raise ValueError(f"{name!r} is not a time zone") from e


def _at(day: datetime, hhmm: str, tz: ZoneInfo) -> datetime:
    """``hhmm`` on the calendar day of ``day`` (which is in ``tz``), as the
    moment it is in UTC. A wall-clock time a change of the clocks skips is
    the moment the clock shows next; one it shows twice is the first."""
    hour, minute = (int(p) for p in hhmm.split(":"))
    local = datetime.combine(day.date(), time(hour, minute), tzinfo=tz)
    return local.astimezone(UTC)


def next_run(
    cadence: str,
    *,
    after: datetime,
    interval_hours: int | None = None,
    time_of_day: str | None = None,
    weekdays: list[int] | None = None,
    previous: datetime | None = None,
    timezone: str | None = None,
) -> datetime:
    """The first run time strictly after ``after`` (UTC).

    For an interval, ``previous`` (the run time just served) keeps the rhythm:
    the next one is ``previous + N hours`` unless that has already passed, in
    which case missed runs are not replayed — it is ``after + N hours``.

    A daily or weekly schedule's time of day and weekdays are those of
    ``timezone``: "02:00" in Asia/Jakarta is 19:00 UTC the day before, and
    its Monday begins seven hours before UTC's."""
    after = after.astimezone(UTC)
    if cadence == "interval":
        step = timedelta(hours=interval_hours or 24)
        if previous is not None and previous + step > after:
            return previous + step
        return after + step
    tz = zone(timezone)
    hhmm = time_of_day or "00:00"
    days = set(weekdays or []) if cadence == "weekly" else set(range(7))
    if not days:
        raise ValueError("a weekly schedule needs at least one weekday")
    # The calendar days of the schedule's zone, from the one ``after`` falls on.
    today = after.astimezone(tz)
    for offset in range(9):
        day = today + timedelta(days=offset)
        candidate = _at(day, hhmm, tz)
        if candidate > after and day.weekday() in days:
            return candidate
    raise ValueError("no run time was found in the nine days ahead")


def schedule_next(sched: ScanSchedule, now: datetime, previous: datetime | None = None) -> datetime:
    return next_run(
        sched.cadence,
        after=now,
        interval_hours=sched.interval_hours,
        time_of_day=sched.time_of_day,
        weekdays=sched.weekdays,
        previous=previous,
        timezone=sched.timezone,
    )


def latest_slot(sched: ScanSchedule, served: datetime, now: datetime) -> datetime:
    """The schedule's most recent run time that is not after ``now``, given
    that ``served`` was one. After a long silence that is not ``served``: an
    hourly schedule found three and a half hours late is half an hour late
    for its latest run, and three runs were missed before it."""
    if now <= served:
        return served
    if sched.cadence == "interval":
        step = timedelta(hours=sched.interval_hours or 24)
        return served + step * ((now - served) // step)
    now = now.astimezone(UTC)
    tz = zone(sched.timezone)
    hhmm = sched.time_of_day or "00:00"
    days = set(sched.weekdays or []) if sched.cadence == "weekly" else set(range(7))
    today = now.astimezone(tz)
    for offset in range(-1, 9):
        day = today - timedelta(days=offset)
        candidate = _at(day, hhmm, tz)
        if candidate <= now and day.weekday() in days:
            return max(candidate, served)
    return served


def misfire_grace(sched: ScanSchedule) -> timedelta | None:
    """How late a run of this schedule may start: the configured grace, or the
    schedule's own interval when it runs more often than that (None = however
    late)."""
    hours = get_settings().schedule_misfire_grace_hours
    if hours <= 0:
        return None
    grace = timedelta(hours=hours)
    if sched.cadence == "interval":
        grace = min(grace, timedelta(hours=sched.interval_hours or 24))
    return grace


def describe(sched: ScanSchedule) -> str:
    if sched.cadence == "interval":
        n = sched.interval_hours or 0
        if n >= 48 and n % 24 == 0:
            # Whole days, from two on: "every 30 days" reads; "every 720 hours" is sums.
            return f"every {n // 24} days"
        return f"every {n} hour{'s' if n != 1 else ''}"
    where = sched.timezone or "UTC"
    if sched.cadence == "daily":
        return f"daily at {sched.time_of_day} {where}"
    names = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
    days = ", ".join(names[d] for d in sorted(set(sched.weekdays or [])))
    return f"weekly on {days} at {sched.time_of_day} {where}"


def window_closed(sched: ScanSchedule, now: datetime) -> bool:
    project = sched.target.project
    return project.status == ProjectStatus.CLOSED or now >= project.window_end


def approval_problem(
    db: Session, sched: ScanSchedule, *, second_approver: bool | None = None
) -> str:
    """Why the standing approval does not hold right now ("" = it holds).
    ``second_approver``: whether the approval policy asks for a second person,
    for a caller that asks about many schedules and has read the policy once."""
    if sched.approved_by is None or sched.approved_at is None:
        return "The schedule has no standing approval"
    approver = db.get(User, sched.approved_by)
    if (
        approver is None
        or not approver.is_active
        or not has_permission(approver.role, Permission.SCANS_RUN)
    ):
        return "The person who approved this schedule may no longer run scans"
    if second_approver is None:
        second_approver = scan_settings.load(db).needs_second_approver(destructive=False)
    if second_approver and sched.approved_by == sched.changed_by:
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
    # "started" (a scan was created and queued), "skipped", "disabled",
    # "missed" (found too late to start) or "error" (the firing raised).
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


def unknown_checks(sched: ScanSchedule) -> list[str]:
    """Check names stored on the schedule that this version does not have."""
    known = {t.value for t in TestClass}
    return [str(c) for c in (sched.checks or []) if c not in known]


def planned(db: Session, sched: ScanSchedule) -> ScanPlan:
    """The plan a run of this schedule would get now."""
    return build_plan(
        sched.profile,
        sched.intensity,
        sched.target,
        [],
        destructive=False,  # destructive scans are never automated
        wordlists=wordlists.load(db),
        design_rules=design_rules.for_run(db, sched.target.id),
        use_nuclei=sched.use_nuclei,
        nuclei_available=nuclei.availability(db)["available"],
        settings=scan_settings.load(db),
        only_checks=[TestClass(c) for c in sched.checks] if sched.checks is not None else None,
        rate_per_second=sched.rate_per_second,
        crawl=bool((sched.options or {}).get("crawl")),
        # Like the crawl, ZAP is an option of the recipe.
        use_zap=bool((sched.options or {}).get("zap")),
        zap_available=engines.zap_available(),
        # And so is a port scan, with its ports (a preset or a list).
        port_scan=bool((sched.options or {}).get("port_scan")),
        ports=_ports_of(sched),
        oob_available=bool(oast_tokens.public_url()),
        accounts=target_identities.all_for(db, sched.target_id),
        # Rendering the crawl's pages is an option of the recipe too.
        render=bool((sched.options or {}).get("render")),
        render_available=render.available(),
    )


def _ports_of(sched: ScanSchedule) -> tuple[int, ...]:
    """The ports a schedule's port scan asks; the common preset when what is
    stored cannot be read (it is checked when the schedule is saved)."""
    try:
        return netscan.parse_ports(str((sched.options or {}).get("ports") or ""))
    except netscan.InvalidPorts:
        return netscan.COMMON_PORTS


def basis_of(db: Session, sched: ScanSchedule, plan: ScanPlan) -> dict[str, Any]:
    """What a standing approval of ``plan`` rests on: the fingerprint of
    everything the plan was made from, and how much it would send."""
    return {
        "fingerprint": plan_basis.fingerprint(
            db, sched.target, [t.value for t in plan.test_classes]
        ),
        "estimated_requests": plan.estimated_requests,
    }


def record_approval_basis(db: Session, sched: ScanSchedule) -> None:
    """Keep, with a standing approval just given, what it was given for. A
    schedule that cannot be planned right now (a check it names is gone) keeps
    none; its firing says why it does not run."""
    sched.approved_basis = None
    if unknown_checks(sched):
        return
    sched.approved_basis = basis_of(db, sched, planned(db, sched))


def basis_problem(approved: dict[str, Any] | None, current: dict[str, Any]) -> tuple[str, dict]:
    """Why a firing's plan is no longer the one the standing approval was
    given for ("" = it is), and what to put in the audit entry."""
    if not isinstance(approved, dict):
        return "", {}
    parts = plan_basis.changed_parts(approved.get("fingerprint"), current["fingerprint"])
    if parts:
        return (
            "What this schedule runs changed after it was approved ("
            + plan_basis.describe(parts)
            + "); approve the schedule again",
            {"changed": parts},
        )
    was = approved.get("estimated_requests")
    now = current["estimated_requests"]
    if isinstance(was, int) and was > 0 and now > ESTIMATE_GROWTH_LIMIT * was:
        return (
            f"This run would send about {now:,} requests, more than twice the {was:,} the "
            "schedule was approved for; approve the schedule again",
            {"estimated_requests": now, "approved_estimate": was},
        )
    return "", {}


def fire(
    db: Session, sched: ScanSchedule, now: datetime, *, manual_by: User | None = None, ip: str = ""
) -> FireResult:
    """Run the schedule once, now: create its scan under the standing approval,
    or record why not. The caller holds the schedule's row lock and commits.

    Row changes come first and the audit entries last (the audit log's lock is
    always taken last — see dispatch.py)."""
    trigger = "manual" if manual_by is not None else "schedule"
    sched.last_run_at = now

    def skipped(
        reason: str, *, clear_approval: bool = False, details: dict | None = None
    ) -> FireResult:
        sched.last_result = "skipped"
        sched.last_detail = reason
        if clear_approval:
            sched.approved_by = None
            sched.approved_at = None
            sched.approved_basis = None
        db.flush()
        audit.record(
            db,
            ip=ip,
            **_event(
                sched,
                "schedule.skip",
                {
                    "reason": reason,
                    "trigger": trigger,
                    "approval_cleared": clear_approval,
                    **(details or {}),
                },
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

    gone = unknown_checks(sched)
    if gone:
        # Renamed or removed since the schedule was written. Running the rest
        # would not be what was approved, and the name cannot be planned.
        return skipped(
            "The schedule names a check that no longer exists ("
            + ", ".join(gone)
            + "); edit the schedule's checks and approve it again"
        )
    plan = planned(db, sched)
    if set(plan.test_classes) & set(NETWORK_TEST_CLASSES) and not target.project.allow_port_scan:
        # The second key of a port scan, asked at every run as it is when a
        # person plans one.
        return skipped("A port scan is not authorized for this project")
    if not plan.test_classes:
        return skipped("Nothing to run: every selected check is switched off in Scan configuration")
    # Is this still the plan the standing approval was given for? The
    # schedule's own fields are; what else a plan is made from may not be.
    basis = basis_of(db, sched, plan)
    problem, changed = basis_problem(sched.approved_basis, basis)
    if problem:
        return skipped(problem, clear_approval=True, details=changed)
    if sched.approved_basis is None:
        # Approved before this was kept: from this run on there is something
        # to compare with.
        sched.approved_basis = basis
    approver = db.get(User, sched.approved_by)
    plan_dict = plan.as_dict()
    plan_dict[plan_basis.KEY] = basis["fingerprint"]
    plan_dict["schedule"] = {"id": str(sched.id), "name": sched.name, "trigger": trigger}
    plan_dict["notes"] = [
        *plan_dict.get("notes", []),
        # Who gave it is the scan's ``approved_by``: no copy of a name or an
        # address is kept in the plan (app/privacy.py).
        f"Scheduled run of “{sched.name}” ({describe(sched)}), under the schedule's "
        "standing approval",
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
            # The account's id: an entry names nobody by address (app/audit.py).
            "standing_approval_by": str(approver.id) if approver else "",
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


def _missed(db: Session, sched: ScanSchedule, due: datetime, now: datetime) -> FireResult:
    """Record a run that was found too late to start. The caller commits."""
    late = now - due
    hours = late.total_seconds() / 3600
    reason = (
        f"Missed: the run due {due.astimezone(UTC):%Y-%m-%d %H:%M} UTC was not started — "
        f"nothing was there to start it until {hours:.1f} hour(s) later"
    )
    sched.last_run_at = now
    sched.last_result = "skipped"
    sched.last_detail = reason
    db.flush()
    audit.record(
        db,
        **_event(
            sched,
            "schedule.missed",
            {
                "reason": reason,
                "due_at": due.isoformat(),
                "late_seconds": int(late.total_seconds()),
                "next_run_at": sched.next_run_at.isoformat() if sched.next_run_at else None,
            },
            None,
        ),
    )
    return FireResult(sched.id, "missed", reason)


def _failed(db: Session, sched: ScanSchedule, now: datetime, error: Exception) -> FireResult:
    """Record a firing that raised. The caller commits."""
    reason = f"Error: this run could not be started ({type(error).__name__}: {str(error)[:300]})"
    if sched.next_run_at is not None and sched.next_run_at <= now:
        # Its own next time could not be worked out. Looked at again in an
        # hour, rather than first in line on every tick.
        sched.next_run_at = now + timedelta(hours=1)
    sched.last_run_at = now
    sched.last_result = "skipped"
    sched.last_detail = reason
    db.flush()
    audit.record(db, **_event(sched, "schedule.error", {"reason": reason}, None))
    return FireResult(sched.id, "error", reason)


def _serve(db: Session, sched: ScanSchedule, now: datetime) -> FireResult:
    """One due schedule, in the caller's transaction: its next run time moved
    on first, then the run started, found missed, or its failure recorded."""
    served = sched.next_run_at or now
    schedule_id = sched.id
    try:
        # Moved on first, whatever happens next: a firing is never repeated.
        sched.next_run_at = schedule_next(sched, now, previous=served)
        due = latest_slot(sched, served, now)
        grace = misfire_grace(sched)
        if grace is not None and now - due > grace:
            return _missed(db, sched, due, now)
        # A savepoint: what a firing that raises had half-written goes, and
        # the next run time moved on above stays.
        with db.begin_nested():
            return fire(db, sched, now)
    except Exception as e:
        log.exception("schedule %s could not be fired", schedule_id)
        try:
            return _failed(db, sched, now, e)
        except Exception:
            # Not even that could be written with the rest. What must not
            # happen is this row being picked first again on every tick, in
            # front of every other schedule: move it on by itself.
            log.exception("could not record the failed firing of schedule %s", schedule_id)
            db.rollback()
            db.execute(
                update(ScanSchedule)
                .where(ScanSchedule.id == schedule_id)
                .values(next_run_at=now + timedelta(hours=1))
            )
            return FireResult(schedule_id, "error", f"{type(e).__name__}: {str(e)[:300]}")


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
            results.append(_serve(db, sched, now))
            db.commit()
        db.rollback()
    return results
