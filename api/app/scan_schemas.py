"""Request/response models for scan comparison, schedules and presets.

Kept out of app/schemas.py so that file stays a small merge surface.
"""

import uuid as _uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.enums import (
    BASELINE_TEST_CLASSES,
    FindingStatus,
    ScanIntensity,
    ScanProfile,
    Severity,
    TestClass,
)
from app.schemas import ScanOut, ScanRowOut


class ScanFindingBrief(BaseModel):
    """A finding as a scan comparison or change summary lists it."""

    id: _uuid.UUID
    title: str
    severity: Severity
    status: FindingStatus
    endpoint: str
    cwe: str


class ScanCompareOut(BaseModel):
    """Two scans of one target side by side, from each scan's finding ids."""

    a: ScanRowOut
    b: ScanRowOut
    only_a: list[ScanFindingBrief]
    only_b: list[ScanFindingBrief]
    both: list[ScanFindingBrief]


def _baseline_only(v: list[TestClass] | None) -> list[TestClass] | None:
    if v is None:
        return None
    extra = [c.value for c in v if c not in BASELINE_TEST_CLASSES]
    if extra:
        raise ValueError(f"Not a built-in check: {', '.join(extra)}")
    # Stable order, no duplicates.
    return [c for c in BASELINE_TEST_CLASSES if c in v]


class ScanRecipe(BaseModel):
    """What to run — the part a schedule and a preset have in common."""

    profile: ScanProfile = ScanProfile.FULL
    intensity: ScanIntensity = ScanIntensity.ACTIVE
    checks: list[TestClass] | None = None
    rate_per_second: float | None = Field(default=None, ge=0.1, le=50.0)
    use_nuclei: bool = False
    # Options this version does not model yet (e.g. a crawl switch) are stored
    # as given, so adding one later needs no migration.
    options: dict = Field(default_factory=dict)
    # Never part of a recipe: destructive checks are a fresh, per-scan decision.
    destructive: bool = False

    @field_validator("checks")
    @classmethod
    def _checks(cls, v: list[TestClass] | None) -> list[TestClass] | None:
        return _baseline_only(v)

    @field_validator("options")
    @classmethod
    def _options(cls, v: dict) -> dict:
        import json

        if "destructive" in v:
            raise ValueError("Destructive testing cannot be stored as an option")
        if len(v) > 50 or len(json.dumps(v, default=str)) > 8000:
            raise ValueError("Too many options")
        if v.get("ports") is not None:
            # The ports of a port scan (``port_scan``): a preset or a list.
            from app.scanning import netscan

            try:
                netscan.parse_ports(str(v["ports"]))
            except netscan.InvalidPorts as e:
                raise ValueError(str(e)) from e
        return v


class ScanScheduleIn(ScanRecipe):
    name: str = Field(min_length=1, max_length=120)
    # "interval": every interval_hours. "daily": at time_of_day.
    # "weekly": on weekdays (0 = Monday … 6 = Sunday) at time_of_day.
    # Both in ``timezone``, an IANA name ("Asia/Jakarta"); UTC when not given.
    cadence: str
    interval_hours: int | None = Field(default=None, ge=1, le=24 * 60)
    time_of_day: str | None = Field(default=None, pattern=r"^([01]\d|2[0-3]):[0-5]\d$")
    weekdays: list[int] | None = None
    timezone: str = Field(default="UTC", min_length=1, max_length=64)
    enabled: bool = True

    @field_validator("timezone")
    @classmethod
    def _timezone(cls, v: str) -> str:
        from app.scanning import schedules

        v = v.strip()
        schedules.zone(v)  # ValueError for a name that is not a zone
        return v

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("Name is required")
        return v

    @model_validator(mode="after")
    def _consistent(self) -> "ScanScheduleIn":
        if self.destructive:
            raise ValueError("Destructive scans are never automated: a schedule cannot be one")
        if self.profile == ScanProfile.FOCUS:
            raise ValueError(
                "A Focus scan depends on a function selection made per scan; "
                "schedule a Quick or Full scan"
            )
        if self.cadence == "interval":
            if self.interval_hours is None:
                raise ValueError("An interval schedule needs interval_hours")
            self.time_of_day = None
            self.weekdays = None
            # An interval has no time of day for a zone to place.
            self.timezone = "UTC"
        elif self.cadence in ("daily", "weekly"):
            if self.time_of_day is None:
                raise ValueError("A daily or weekly schedule needs time_of_day (HH:MM)")
            self.interval_hours = None
            if self.cadence == "weekly":
                days = sorted(set(self.weekdays or []))
                if not days or any(d < 0 or d > 6 for d in days):
                    raise ValueError("A weekly schedule needs weekdays between 0 (Mon) and 6 (Sun)")
                self.weekdays = days
            else:
                self.weekdays = None
        else:
            raise ValueError("cadence must be interval, daily or weekly")
        return self


class ScanScheduleOut(BaseModel):
    id: _uuid.UUID
    project_id: _uuid.UUID
    target_id: _uuid.UUID
    name: str
    profile: ScanProfile
    intensity: ScanIntensity
    checks: list[str] | None
    rate_per_second: float | None
    use_nuclei: bool
    options: dict
    cadence: str
    interval_hours: int | None
    time_of_day: str | None
    weekdays: list[int] | None
    timezone: str = "UTC"
    # The cadence in words, e.g. "weekly on Mon, Thu at 02:00 Asia/Jakarta".
    cadence_label: str
    enabled: bool
    next_run_at: datetime | None
    last_run_at: datetime | None
    # How the last firing went: "started", "skipped", "disabled" or "".
    last_result: str
    last_detail: str
    # The newest scan this schedule created, if any.
    last_scan: ScanOut | None = None
    created_by: _uuid.UUID
    # Who last changed what or when it runs.
    changed_by: _uuid.UUID
    changed_by_name: str
    approved_by: _uuid.UUID | None
    approved_by_name: str | None
    approved_at: datetime | None
    # The approval policy currently requires an approver other than changed_by.
    second_approver_required: bool
    # Why the standing approval does not hold right now ("" = it holds).
    approval_problem: str
    # The Watch recipe that made it (app/scanning/watch.py); None for a
    # schedule a person made by hand.
    watch: str | None = None
    created_at: datetime
    updated_at: datetime


class ScanPresetIn(ScanRecipe):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=500)

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("Name is required")
        return v

    @model_validator(mode="after")
    def _never_destructive(self) -> "ScanPresetIn":
        if self.destructive:
            raise ValueError("A preset cannot opt in to destructive testing")
        return self


class ScanPresetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: _uuid.UUID
    name: str
    description: str
    profile: ScanProfile
    intensity: ScanIntensity
    checks: list[str] | None
    rate_per_second: float | None
    use_nuclei: bool
    options: dict
    created_at: datetime
    updated_at: datetime


class WatchIn(BaseModel):
    """Switch Watch on for a target. The zone is the one the weekly run's
    time of day is in ("02:00 on Monday" where the reader is)."""

    timezone: str = Field(default="UTC", min_length=1, max_length=64)

    @field_validator("timezone")
    @classmethod
    def _timezone(cls, v: str) -> str:
        from app.scanning import schedules

        v = v.strip()
        schedules.zone(v)  # ValueError for a name that is not a zone
        return v


class WatchOut(BaseModel):
    """Whether a target is watched, and how that stands."""

    target_id: _uuid.UUID
    # off | awaiting_approval | active | paused (app/scanning/watch.py).
    state: str
    # The recipe that made the schedules; None while Watch is off.
    recipe: str | None
    # What the recipe for this target sets up, in a few words.
    recipe_label: str
    # Why Watch cannot be switched on for this target ("" = it can).
    unavailable: str
    # The schedules Watch made, as the schedule list shows them.
    schedules: list[ScanScheduleOut]
    # Some enabled channel is told when a scan finishes or a finding comes
    # back, and the edition sends notifications.
    notifies: bool


# ── Area A: schedules across the targets a reader can see ───────────────────


class ScanScheduleRowOut(ScanScheduleOut):
    """A schedule as a list across targets shows it (GET /schedules): with the
    target and project it belongs to, by name."""

    target_label: str
    target_hostname: str
    project_name: str
    organization_name: str
