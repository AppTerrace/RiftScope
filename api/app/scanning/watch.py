"""Watch: one switch that makes a target's schedules from a named recipe.

"Watch this target" is not a second scheduler. Switching it on creates
ordinary schedules (app/scanning/schedules.py), each marked with the recipe
that made it (``scan_schedules.watch``); switching it off removes the
schedules that carry the mark and leaves a person's own alone. Everything a
schedule is held to, a watched target's schedules are held to:

- a schedule runs only under a person's **standing approval**, which Watch
  does not give. It makes the schedules; a person approves them where every
  schedule is approved, under the same four-eyes rule;
- each run is a plan checked at the gate, the kill switch and the licence
  when it starts, and is never destructive;
- what a run found is announced as any scan's is (``scan.finished`` and
  ``finding.reopened``, app/notify.py): Watch adds no notification of its own.

The recipes:

    default   a Full scan at Passive intensity every week (Monday 02:00 in
              the zone given), and a Full scan at Active intensity every 30
              days. Both read-only, as every schedule is; both crawl where a
              Full scan planned by hand would (``RS_SCAN_FULL_CRAWLS``).
    range     for a network range, which has hosts and no application: its
              hosts and their services (the common ports) every week.

A schedule has no calendar-month cadence, so "monthly" is every 720 hours,
counted from the standing approval.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.enums import ScanIntensity, ScanProfile, TargetType
from app.gate import MOBILE_APP_REASON
from app.models import ScanSchedule, Target, User
from app.scanning import netscan, profiles, schedules
from app.scanning import settings as scan_settings

DEFAULT = "default"
RANGE = "range"

OFF = "off"
AWAITING_APPROVAL = "awaiting_approval"
ACTIVE = "active"
PAUSED = "paused"


@dataclass(frozen=True)
class Step:
    """One schedule of a recipe."""

    name: str
    intensity: ScanIntensity
    cadence: str
    interval_hours: int | None = None
    time_of_day: str | None = None
    weekdays: tuple[int, ...] | None = None
    profile: ScanProfile = ScanProfile.FULL
    options: dict[str, Any] = field(default_factory=dict)
    # Crawls where a Full scan planned by hand does.
    crawls: bool = True


@dataclass(frozen=True)
class Recipe:
    name: str
    # What the switch says it sets up, in a few words.
    label: str
    steps: tuple[Step, ...]


RECIPES: dict[str, Recipe] = {
    DEFAULT: Recipe(
        DEFAULT,
        "Passive weekly · Active monthly",
        (
            Step(
                "Watch: passive, weekly",
                ScanIntensity.PASSIVE,
                "weekly",
                time_of_day="02:00",
                weekdays=(0,),
            ),
            Step("Watch: active, monthly", ScanIntensity.ACTIVE, "interval", interval_hours=720),
        ),
    ),
    RANGE: Recipe(
        RANGE,
        "Hosts and services weekly",
        (
            Step(
                "Watch: hosts and services, weekly",
                ScanIntensity.ACTIVE,
                "weekly",
                time_of_day="02:00",
                weekdays=(0,),
                options={"port_scan": True, "ports": netscan.DEFAULT_PRESET},
                crawls=False,
            ),
        ),
    ),
}


def recipe_for(target: Target) -> Recipe | None:
    """The recipe Watch uses for a target; None where there is nothing to
    schedule (a mobile app is analysed from its file)."""
    if target.type == TargetType.MOBILE_APP:
        return None
    return RECIPES[RANGE if target.type == TargetType.NETWORK_RANGE else DEFAULT]


def unavailable(target: Target) -> str:
    """Why Watch cannot be switched on for this target ("" = it can)."""
    return MOBILE_APP_REASON if recipe_for(target) is None else ""


def step_body(step: Step, timezone: str) -> dict[str, Any]:
    """A step as the body of a schedule a person would write by hand: it goes
    through the same model (``ScanScheduleIn``), so a recipe cannot hold what
    the API would refuse."""
    options = dict(step.options)
    if (
        step.crawls
        and profiles.get(step.profile).crawls == "default"
        and get_settings().scan_full_crawls
    ):
        options["crawl"] = True
    return {
        "name": step.name,
        "profile": step.profile,
        "intensity": step.intensity,
        "options": options,
        "cadence": step.cadence,
        "interval_hours": step.interval_hours,
        "time_of_day": step.time_of_day,
        "weekdays": list(step.weekdays) if step.weekdays is not None else None,
        "timezone": timezone,
        "enabled": True,
    }


def made_for(db: Session, target_id: uuid.UUID, *, lock: bool = False) -> list[ScanSchedule]:
    """The schedules Watch made for a target, in the order of the recipe's
    steps (they are made in one transaction, so their times are the same)."""
    stmt = select(ScanSchedule).where(
        ScanSchedule.target_id == target_id, ScanSchedule.watch.is_not(None)
    )
    if lock:
        # Serialises with the scheduler's tick, which holds this lock while it fires.
        stmt = stmt.with_for_update(of=ScanSchedule)
    return sorted(db.scalars(stmt), key=_in_recipe_order)


def _in_recipe_order(sched: ScanSchedule) -> tuple[datetime, int, str]:
    recipe = RECIPES.get(sched.watch or "")
    names = [step.name for step in recipe.steps] if recipe else []
    place = names.index(sched.name) if sched.name in names else len(names)
    return (sched.created_at, place, str(sched.id))


def state_of(db: Session, made: Iterable[ScanSchedule], *, second_approver: bool) -> str:
    """Where a target's watch stands, from the schedules Watch made for it:
    ``off`` (none), ``paused`` (none switched on), ``awaiting_approval`` (one
    that is switched on has no standing approval that holds) or ``active``."""
    made = list(made)
    if not made:
        return OFF
    on = [s for s in made if s.enabled]
    if not on:
        return PAUSED
    if any(schedules.approval_problem(db, s, second_approver=second_approver) for s in on):
        return AWAITING_APPROVAL
    return ACTIVE


def states(db: Session, in_scope: Any) -> dict[uuid.UUID, str]:
    """The watch state of every watched target among the schedules
    ``in_scope`` keeps (a condition on ``ScanSchedule``): one query, and the
    approval policy read once, however many targets."""
    by_target: dict[uuid.UUID, list[ScanSchedule]] = {}
    for sched in db.scalars(select(ScanSchedule).where(ScanSchedule.watch.is_not(None), in_scope)):
        by_target.setdefault(sched.target_id, []).append(sched)
    if not by_target:
        return {}
    second = scan_settings.load(db).needs_second_approver(destructive=False)
    return {
        target_id: state_of(db, made, second_approver=second)
        for target_id, made in by_target.items()
    }


def switch_on(
    db: Session, target: Target, actor: User, recipe: Recipe, body_of: Any, now: datetime
) -> tuple[list[ScanSchedule], list[ScanSchedule]]:
    """Make the recipe's schedules for ``target``, or — where Watch already
    made some — switch back on the ones that were paused. Returns (created,
    switched back on). ``body_of`` turns a step into the validated body a
    schedule is written from (the router's, so the two cannot differ). Raises
    ValueError when the project's window has closed. Flushes; the caller
    writes the audit entries and commits."""
    existing = made_for(db, target.id, lock=True)
    if existing:
        resumed = []
        for sched in existing:
            if sched.enabled and sched.next_run_at is not None:
                continue
            _refuse_closed(sched, now)
            sched.enabled = True
            sched.next_run_at = schedules.schedule_next(sched, now)
            resumed.append(sched)
        db.flush()
        return [], resumed
    created = []
    for step in recipe.steps:
        sched = ScanSchedule(
            project_id=target.project_id,
            target_id=target.id,
            enabled=True,
            created_by=actor.id,
            changed_by=actor.id,
            watch=recipe.name,
            target=target,
        )
        body_of(sched, step)
        _refuse_closed(sched, now)
        sched.next_run_at = schedules.schedule_next(sched, now)
        db.add(sched)
        created.append(sched)
    db.flush()
    return created, []


def _refuse_closed(sched: ScanSchedule, now: datetime) -> None:
    if schedules.window_closed(sched, now):
        raise ValueError(
            "The project's authorization window has closed; a target cannot be watched"
        )


def switch_off(db: Session, target: Target) -> list[ScanSchedule]:
    """Remove the schedules Watch made for ``target``: those, and no other.
    Scans they created are kept. Returns what was removed. Flushes; the
    caller writes the audit entries and commits."""
    removed = made_for(db, target.id, lock=True)
    for sched in removed:
        db.delete(sched)
    db.flush()
    return removed
