"""Scheduled / recurring scans — see app/scanning/schedules.py for the rules.

Anyone who can see a target can see its schedules. Creating, changing,
enabling, deleting, approving and "run now" need ``scans:run``.

Watch (app/scanning/watch.py) is a front on the same schedules: switching it
on creates a recipe's schedules as ``POST /targets/{id}/schedules`` would,
one by one, and asks what that asks (``scans:run`` and the edition's
``scan.schedules``); it approves nothing. Switching it off removes the
schedules it made, as deleting them by hand would.
"""

import uuid
from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select

from app import audit, entitlements, notify
from app.db import get_sessionmaker
from app.deps import DbSession, HumanOnly, client_ip, require
from app.entitlements import Feature, require_feature
from app.enums import TargetType
from app.gate import MOBILE_APP_REASON
from app.models import Organization, Project, ScanSchedule, Target, User
from app.rbac import Permission
from app.scan_schemas import (
    ScanScheduleIn,
    ScanScheduleOut,
    ScanScheduleRowOut,
    WatchIn,
    WatchOut,
)
from app.scanning import dispatch, schedules, watch
from app.scanning import settings as scan_settings
from app.scoping import get_target_or_404, visible_projects
from app.serializers import scan_out

router = APIRouter(tags=["schedules"])

Reader = Annotated[User, Depends(require(Permission.TARGETS_READ))]
Runner = Annotated[User, Depends(require(Permission.SCANS_RUN))]


def schedule_out(db: DbSession, sched: ScanSchedule, *, viewer: User) -> ScanScheduleOut:
    changer = db.get(User, sched.changed_by)
    approver = db.get(User, sched.approved_by) if sched.approved_by is not None else None
    last = schedules.last_scan(db, sched)
    return ScanScheduleOut(
        id=sched.id,
        project_id=sched.project_id,
        target_id=sched.target_id,
        name=sched.name,
        profile=sched.profile,
        intensity=sched.intensity,
        checks=sched.checks,
        rate_per_second=sched.rate_per_second,
        use_nuclei=sched.use_nuclei,
        options=sched.options or {},
        cadence=sched.cadence,
        interval_hours=sched.interval_hours,
        time_of_day=sched.time_of_day,
        weekdays=sched.weekdays,
        timezone=sched.timezone or "UTC",
        cadence_label=schedules.describe(sched),
        enabled=sched.enabled,
        next_run_at=sched.next_run_at,
        last_run_at=sched.last_run_at,
        last_result=sched.last_result,
        last_detail=sched.last_detail,
        last_scan=scan_out(last, viewer=viewer) if last is not None else None,
        created_by=sched.created_by,
        changed_by=sched.changed_by,
        changed_by_name=changer.name if changer is not None else "",
        approved_by=sched.approved_by,
        approved_by_name=approver.name if approver is not None else None,
        approved_at=sched.approved_at,
        second_approver_required=scan_settings.load(db).needs_second_approver(destructive=False),
        approval_problem=schedules.approval_problem(db, sched),
        watch=sched.watch,
        created_at=sched.created_at,
        updated_at=sched.updated_at,
    )


def _get(db: DbSession, user: User, schedule_id: uuid.UUID, *, lock: bool = False) -> ScanSchedule:
    stmt = select(ScanSchedule).where(ScanSchedule.id == schedule_id)
    if lock:
        # Serialises with the scheduler's tick, which holds this lock while it fires.
        stmt = stmt.with_for_update(of=ScanSchedule)
    sched = db.scalar(stmt)
    if sched is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Schedule not found")
    get_target_or_404(db, user, sched.target_id)  # scope check
    return sched


def _what_and_when(sched: ScanSchedule) -> dict:
    out = {}
    for field in schedules.APPROVED_FIELDS:
        value = getattr(sched, field)
        out[field] = value.value if hasattr(value, "value") else value
    return out


def _apply(sched: ScanSchedule, body: ScanScheduleIn) -> None:
    sched.name = body.name
    sched.profile = body.profile
    sched.intensity = body.intensity
    sched.checks = [c.value for c in body.checks] if body.checks is not None else None
    sched.rate_per_second = body.rate_per_second
    sched.use_nuclei = body.use_nuclei
    sched.options = body.options
    sched.cadence = body.cadence
    sched.interval_hours = body.interval_hours
    sched.time_of_day = body.time_of_day
    sched.weekdays = body.weekdays
    sched.timezone = body.timezone


def _refuse_if_window_closed(sched: ScanSchedule, now: datetime) -> None:
    if schedules.window_closed(sched, now):
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "The project's authorization window has closed; a schedule cannot be enabled",
        )


def _record(
    db: DbSession, request: Request, actor: User, sched: ScanSchedule, action: str, details: dict
) -> None:
    audit.record(
        db,
        actor=actor,
        action=action,
        entity_type="scan_schedule",
        entity_id=sched.id,
        project_id=sched.project_id,
        target_id=sched.target_id,
        ip=client_ip(request),
        details={"name": sched.name, **details},
    )


@router.get("/targets/{target_id}/schedules", response_model=list[ScanScheduleOut])
def list_schedules(target_id: uuid.UUID, user: Reader, db: DbSession) -> list[ScanScheduleOut]:
    get_target_or_404(db, user, target_id)
    rows = db.scalars(
        select(ScanSchedule)
        .where(ScanSchedule.target_id == target_id)
        .order_by(ScanSchedule.created_at)
    )
    return [schedule_out(db, s, viewer=user) for s in rows]


@router.post(
    "/targets/{target_id}/schedules",
    response_model=ScanScheduleOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[require_feature(Feature.SCAN_SCHEDULES)],
)
def create_schedule(
    target_id: uuid.UUID, body: ScanScheduleIn, actor: Runner, db: DbSession, request: Request
) -> ScanScheduleOut:
    """Create a schedule. It does not run until someone approves it."""
    target = get_target_or_404(db, actor, target_id)
    if target.type == TargetType.MOBILE_APP:
        raise HTTPException(status.HTTP_409_CONFLICT, MOBILE_APP_REASON)
    now = datetime.now(UTC)
    sched = ScanSchedule(
        project_id=target.project_id,
        target_id=target.id,
        enabled=body.enabled,
        created_by=actor.id,
        changed_by=actor.id,
        target=target,
    )
    _apply(sched, body)
    if sched.enabled:
        _refuse_if_window_closed(sched, now)
        sched.next_run_at = schedules.schedule_next(sched, now)
    db.add(sched)
    db.flush()
    _record(
        db,
        request,
        actor,
        sched,
        "schedule.create",
        {**_what_and_when(sched), "enabled": sched.enabled},
    )
    db.commit()
    return schedule_out(db, sched, viewer=actor)


@router.get("/schedules", response_model=list[ScanScheduleRowOut])
def list_all_schedules(
    user: Reader,
    db: DbSession,
    state: Literal["awaiting_approval"] | None = None,
) -> list[ScanScheduleRowOut]:
    """Every schedule of the targets ``user`` can see, the latest changed first.

    ``state=awaiting_approval`` keeps those a person has to approve before
    they run: switched on, in a project whose window has not closed, and
    without a standing approval that holds (never given, cleared by a change,
    or void since: see ``schedules.approval_problem``)."""
    eng_ids = select(visible_projects(select(Project.id), user).subquery().c.id)
    rows = db.scalars(
        select(ScanSchedule)
        .where(ScanSchedule.project_id.in_(eng_ids))
        .order_by(ScanSchedule.updated_at.desc(), ScanSchedule.id)
    ).all()
    now = datetime.now(UTC)
    orgs: dict[uuid.UUID, str] = {}
    out: list[ScanScheduleRowOut] = []
    for sched in rows:
        if state == "awaiting_approval" and (
            not sched.enabled or schedules.window_closed(sched, now)
        ):
            continue
        row = schedule_out(db, sched, viewer=user)
        if state == "awaiting_approval" and not row.approval_problem:
            continue
        project = sched.target.project
        if project.organization_id not in orgs:
            org = db.get(Organization, project.organization_id)
            orgs[project.organization_id] = org.name if org is not None else ""
        out.append(
            ScanScheduleRowOut(
                **row.model_dump(),
                target_label=sched.target.label,
                target_hostname=sched.target.hostname,
                project_name=project.name,
                organization_name=orgs[project.organization_id],
            )
        )
    return out


@router.get("/schedules/{schedule_id}", response_model=ScanScheduleOut)
def get_schedule(schedule_id: uuid.UUID, user: Reader, db: DbSession) -> ScanScheduleOut:
    return schedule_out(db, _get(db, user, schedule_id), viewer=user)


@router.put(
    "/schedules/{schedule_id}",
    response_model=ScanScheduleOut,
    dependencies=[require_feature(Feature.SCAN_SCHEDULES)],
)
def update_schedule(
    schedule_id: uuid.UUID, body: ScanScheduleIn, actor: Runner, db: DbSession, request: Request
) -> ScanScheduleOut:
    """Replace a schedule's definition. Changing what or when it runs clears the
    standing approval: it must be approved again before it runs."""
    sched = _get(db, actor, schedule_id, lock=True)
    now = datetime.now(UTC)
    before = _what_and_when(sched)
    was_enabled = sched.enabled
    _apply(sched, body)
    sched.enabled = body.enabled
    after = _what_and_when(sched)
    changed = sorted(k for k in after if after[k] != before[k])
    cleared = bool(changed) and sched.approved_by is not None
    if changed:
        sched.changed_by = actor.id
        sched.approved_by = None
        sched.approved_at = None
        sched.approved_basis = None
    if sched.enabled and (changed or not was_enabled or sched.next_run_at is None):
        _refuse_if_window_closed(sched, now)
        sched.next_run_at = schedules.schedule_next(sched, now)
    elif not sched.enabled:
        sched.next_run_at = None
    db.flush()
    _record(
        db,
        request,
        actor,
        sched,
        "schedule.update",
        {"changed": changed, "approval_cleared": cleared, "enabled": sched.enabled, **after},
    )
    db.commit()
    return schedule_out(db, sched, viewer=actor)


# A standing approval lets scans run unattended, so a person gives it — never
# an API token.
@router.post(
    "/schedules/{schedule_id}/approve",
    response_model=ScanScheduleOut,
    dependencies=[HumanOnly, require_feature(Feature.SCAN_SCHEDULES)],
)
def approve_schedule(
    schedule_id: uuid.UUID, actor: Runner, db: DbSession, request: Request
) -> ScanScheduleOut:
    """Record a standing approval: every run of this schedule, as it is defined
    now, is approved by this person until the definition changes."""
    sched = _get(db, actor, schedule_id, lock=True)
    # Four eyes, when the approval policy asks for it — for a schedule the
    # "requester" is whoever last changed what or when it runs.
    if (
        scan_settings.load(db).needs_second_approver(destructive=False)
        and sched.changed_by == actor.id
    ):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "The approval policy requires a second person: a schedule cannot be approved "
            "by the user who last changed it",
        )
    now = datetime.now(UTC)
    sched.approved_by = actor.id
    sched.approved_at = now
    # What is being approved is the plan a run would get now: kept with the
    # approval, so a run whose plan has since become another one is noticed.
    schedules.record_approval_basis(db, sched)
    if sched.enabled:
        _refuse_if_window_closed(sched, now)
        # Counted from the approval, so a time that passed while it waited for
        # approval does not fire the moment it is approved.
        sched.next_run_at = schedules.schedule_next(sched, now)
    db.flush()
    _record(db, request, actor, sched, "schedule.approve", _what_and_when(sched))
    db.commit()
    return schedule_out(db, sched, viewer=actor)


def _set_enabled(
    schedule_id: uuid.UUID, enabled: bool, actor: User, db: DbSession, request: Request
) -> ScanScheduleOut:
    sched = _get(db, actor, schedule_id, lock=True)
    now = datetime.now(UTC)
    if enabled:
        _refuse_if_window_closed(sched, now)
        if not sched.enabled or sched.next_run_at is None:
            sched.next_run_at = schedules.schedule_next(sched, now)
    else:
        sched.next_run_at = None
    sched.enabled = enabled
    db.flush()
    _record(
        db,
        request,
        actor,
        sched,
        "schedule.enable" if enabled else "schedule.disable",
        {"automatic": False},
    )
    db.commit()
    return schedule_out(db, sched, viewer=actor)


@router.post(
    "/schedules/{schedule_id}/enable",
    response_model=ScanScheduleOut,
    dependencies=[require_feature(Feature.SCAN_SCHEDULES)],
)
def enable_schedule(
    schedule_id: uuid.UUID, actor: Runner, db: DbSession, request: Request
) -> ScanScheduleOut:
    return _set_enabled(schedule_id, True, actor, db, request)


@router.post("/schedules/{schedule_id}/disable", response_model=ScanScheduleOut)
def disable_schedule(
    schedule_id: uuid.UUID, actor: Runner, db: DbSession, request: Request
) -> ScanScheduleOut:
    return _set_enabled(schedule_id, False, actor, db, request)


@router.delete("/schedules/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_schedule(schedule_id: uuid.UUID, actor: Runner, db: DbSession, request: Request) -> None:
    """Delete a schedule. Scans it already created are kept."""
    sched = _get(db, actor, schedule_id, lock=True)
    db.delete(sched)
    db.flush()
    _record(db, request, actor, sched, "schedule.delete", _what_and_when(sched))
    db.commit()


# Starting a run under somebody's standing approval is using that approval:
# a person does it, like the approval itself — never an API token, which
# could otherwise send traffic in a reviewer's name at any hour it liked.
@router.post(
    "/schedules/{schedule_id}/run",
    response_model=ScanScheduleOut,
    dependencies=[HumanOnly, require_feature(Feature.SCAN_SCHEDULES)],
)
def run_schedule_now(
    schedule_id: uuid.UUID, actor: Runner, db: DbSession, request: Request
) -> ScanScheduleOut:
    """Run the schedule once, now, under its standing approval — the same checks
    as a timed run (approval, kill switch, gate, previous run) apply, and the
    next timed run is left where it was. A refusal is recorded and returned."""
    sched = _get(db, actor, schedule_id, lock=True)
    result = schedules.fire(db, sched, datetime.now(UTC), manual_by=actor, ip=client_ip(request))
    db.commit()
    if result.outcome != "started":
        raise HTTPException(status.HTTP_409_CONFLICT, result.detail)
    # Embedded: start it now if a slot is free. The worker picks it up otherwise.
    dispatch.kick(get_sessionmaker())
    db.refresh(sched)
    return schedule_out(db, sched, viewer=actor)


# ── Watch ────────────────────────────────────────────────────────────────────


def watch_out(db: DbSession, target: Target, *, viewer: User) -> WatchOut:
    made = watch.made_for(db, target.id)
    recipe = watch.recipe_for(target)
    second = scan_settings.load(db).needs_second_approver(destructive=False)
    return WatchOut(
        target_id=target.id,
        state=watch.state_of(db, made, second_approver=second),
        recipe=made[0].watch if made else None,
        recipe_label=recipe.label if recipe is not None else "",
        unavailable=watch.unavailable(target),
        schedules=[schedule_out(db, s, viewer=viewer) for s in made],
        notifies=entitlements.current(db).has(Feature.NOTIFICATIONS)
        and notify.anyone_told(db, notify.SCAN_FINISHED, notify.FINDING_REOPENED),
    )


@router.get("/targets/{target_id}/watch", response_model=WatchOut)
def get_watch(target_id: uuid.UUID, user: Reader, db: DbSession) -> WatchOut:
    """Whether the target is watched: the schedules Watch made for it, and
    whether they are approved."""
    return watch_out(db, get_target_or_404(db, user, target_id), viewer=user)


@router.post(
    "/targets/{target_id}/watch",
    response_model=WatchOut,
    dependencies=[require_feature(Feature.SCAN_SCHEDULES)],
)
def switch_watch_on(
    target_id: uuid.UUID,
    actor: Runner,
    db: DbSession,
    request: Request,
    body: WatchIn | None = None,
) -> WatchOut:
    """Watch the target: create the schedules of the recipe for its kind.
    They do not run until someone approves them, like any schedule. Asked
    again while the target is watched, it makes nothing new and switches back
    on what was paused."""
    target = get_target_or_404(db, actor, target_id)
    recipe = watch.recipe_for(target)
    if recipe is None:
        raise HTTPException(status.HTTP_409_CONFLICT, watch.unavailable(target))
    zone = (body.timezone if body is not None else "UTC").strip()

    def write(sched: ScanSchedule, step: watch.Step) -> None:
        # Through the model a schedule written by hand goes through.
        try:
            _apply(sched, ScanScheduleIn(**watch.step_body(step, zone)))
        except ValueError as e:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e

    try:
        created, resumed = watch.switch_on(db, target, actor, recipe, write, datetime.now(UTC))
    except ValueError as e:
        raise HTTPException(status.HTTP_409_CONFLICT, str(e)) from e
    for sched in created:
        _record(
            db,
            request,
            actor,
            sched,
            "schedule.create",
            {**_what_and_when(sched), "enabled": True, "watch": sched.watch},
        )
    for sched in resumed:
        _record(
            db, request, actor, sched, "schedule.enable", {"automatic": False, "watch": sched.watch}
        )
    if created or resumed:
        _record_watch(db, request, actor, target, True, recipe.name, [*created, *resumed])
    db.commit()
    return watch_out(db, target, viewer=actor)


@router.delete("/targets/{target_id}/watch", response_model=WatchOut)
def switch_watch_off(
    target_id: uuid.UUID, actor: Runner, db: DbSession, request: Request
) -> WatchOut:
    """Stop watching the target: the schedules Watch made are deleted, and no
    other. Scans they created, and their findings, are kept."""
    target = get_target_or_404(db, actor, target_id)
    removed = watch.switch_off(db, target)
    for sched in removed:
        _record(
            db,
            request,
            actor,
            sched,
            "schedule.delete",
            {**_what_and_when(sched), "watch": sched.watch},
        )
    if removed:
        _record_watch(db, request, actor, target, False, removed[0].watch or "", removed)
    db.commit()
    return watch_out(db, target, viewer=actor)


def _record_watch(
    db: DbSession,
    request: Request,
    actor: User,
    target: Target,
    on: bool,
    recipe: str,
    made: list[ScanSchedule],
) -> None:
    audit.record(
        db,
        actor=actor,
        action="target.watch",
        entity_type="target",
        entity_id=target.id,
        project_id=target.project_id,
        target_id=target.id,
        ip=client_ip(request),
        details={
            "on": on,
            "recipe": recipe,
            "schedules": [{"id": str(s.id), "name": s.name} for s in made],
        },
    )
