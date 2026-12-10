"""Engine settings — the operator-tunable knobs every scan runs with.

Probe lists and header rules say *what* a scan looks for; these say *how* it
behaves on the wire: how fast it sends, how long it waits, how much it may send
in total, how far an opted-in crawl goes, how it identifies itself, which checks
are switched off everywhere, and whether a plan needs a second person to approve
it.

One row (``ScanSettingsRow``, id=1) stores only the values an admin changed;
anything absent falls back to the built-in default, so new settings added later
need no data migration. Settings are read when a scan is *planned* and frozen
into its plan, so the reviewer approves exactly what will run.
"""

from __future__ import annotations

import math
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)
from sqlalchemy.orm import Session

from app.apk.rules import ApkRuleOverride
from app.apk.rules import canonical as canonical_apk_rules
from app.enums import BASELINE_TEST_CLASSES, ScanIntensity, TestClass
from app.scanning.transport import DEFAULT_TIMEOUT, DEFAULT_USER_AGENT

# Who may approve a scan plan.
#   off          — anyone with scans:run, including the person who planned it;
#   destructive  — a destructive plan needs a different approver (four eyes);
#   always       — every plan needs a different approver.
SecondApprover = Literal["off", "destructive", "always"]

MAX_RATE = 50.0
_BASELINE_VALUES = tuple(t.value for t in BASELINE_TEST_CLASSES)


class ScanSettings(BaseModel):
    """The effective engine settings. Field defaults are the built-in values."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    # Requests per second, per intensity. Lower is gentler on a fragile target.
    rate_passive: float = Field(default=2.0, ge=0.1, le=MAX_RATE)
    rate_active: float = Field(default=4.0, ge=0.1, le=MAX_RATE)
    rate_thorough: float = Field(default=8.0, ge=0.1, le=MAX_RATE)
    # How long one request may take before it is abandoned.
    request_timeout_seconds: float = Field(default=DEFAULT_TIMEOUT, ge=1.0, le=60.0)
    # Hard cap on requests one scan sends (0 = no cap): the built-in checks'
    # and, through the scope proxy, an external engine's. When reached the
    # scan stops probing and keeps what it found. The default leaves room for
    # an engine's attack beside the built-in checks: 5,000 was set when only
    # the built-in checks were counted, and ZAP's active scan of a large
    # application used it up alone.
    max_requests_per_scan: int = Field(default=50_000, ge=0, le=1_000_000)
    # How long one scan may run, in minutes (0 = no limit). When reached the
    # scan sends nothing more, keeps what it found and is a partial result —
    # as with the request budget. An engine gets what is left of it.
    max_scan_minutes: int = Field(default=240, ge=0, le=10_080)
    # Sent on every request, so the target's owner can recognise (or allow-list)
    # assessment traffic in their logs and WAF.
    user_agent: str = Field(default=DEFAULT_USER_AGENT, min_length=1, max_length=200)
    # The most requests a second Nuclei may send. It does not use the built-in
    # limiter, so it is told a rate of its own: the plan's rate, and never
    # more than this (see :func:`nuclei_rate`).
    nuclei_rate_limit: int = Field(default=20, ge=1, le=500)
    # Wall-clock cap on one Nuclei run. When it is reached the run is stopped
    # and what it found is kept (a partial result). Rate x limit is the most
    # requests a run can send, so the default — 20/s for an hour, 72,000
    # requests — leaves room for a full template library on one target.
    nuclei_timeout_seconds: int = Field(default=3600, ge=60, le=86_400)
    # Wall-clock cap on one ZAP run: starting ZAP, its spider, and the passive
    # scan of what the spider fetched. The spider is given part of it, so that
    # ZAP normally ends by itself with a report; at the cap it is stopped.
    zap_timeout_seconds: int = Field(default=900, ge=180, le=86_400)
    # Wall-clock cap on one ZAP *active* scan (app/scanning/zap.py): the
    # requests it starts from, the attack, and the report. Longer than a
    # passive run's: an attack sends many requests a parameter.
    zap_active_timeout_seconds: int = Field(default=1800, ge=300, le=86_400)
    # Whether an active scan runs ZAP's persistent cross-site-scripting rules,
    # which write script text into whatever the target keeps — and leave it
    # there (app/scanning/zap_rules.py). Off unless an Admin switches it on.
    zap_active_stored_xss: bool = False
    # How many scans may run at once (and never two on one target). An approved
    # scan beyond that waits in the queue. Read by the dispatcher when it starts
    # a scan — unlike the values above it is not frozen into a plan.
    max_concurrent_scans: int = Field(default=2, ge=1, le=20)
    # An opted-in crawl stops after this many pages, and follows links at most
    # this many steps from the target's base URL. The page cap bounds the
    # traffic a crawl adds: every discovered page gets the per-page checks.
    # These two are an Active scan's; a Passive and a Thorough scan have their
    # own below (:meth:`crawl_pages_for`, :meth:`crawl_depth_for`).
    crawl_max_pages: int = Field(default=30, ge=1, le=500)
    crawl_max_depth: int = Field(default=2, ge=0, le=10)
    # …a Passive scan's, and a Thorough scan's, which reads further: more
    # pages, one link deeper. An installation that set the two above before
    # there were these has what it set for every intensity until it sets
    # these too (:meth:`_one_setting_for_all`).
    crawl_max_pages_passive: int = Field(default=30, ge=1, le=500)
    crawl_max_depth_passive: int = Field(default=2, ge=0, le=10)
    crawl_max_pages_thorough: int = Field(default=100, ge=1, le=500)
    crawl_max_depth_thorough: int = Field(default=3, ge=0, le=10)
    # Built-in checks switched off for every scan.
    disabled_checks: tuple[str, ...] = ()
    second_approver: SecondApprover = "off"
    # A signed authorization letter is approved by a second person: neither
    # whoever uploaded it nor whoever added a target it covers. Off, the
    # uploader may approve it, and the approval is recorded as their own. It
    # is off only where an Admin switched it off: an installation with one
    # Lead or Admin has nobody else to ask.
    letter_second_approver: bool = True
    # What an operator changed about the APK rules (app/apk/rules.py): a rule's
    # CWE or OWASP category, or the rule switched off. Only what differs from
    # the built-in rules is kept. Read when an APK is analysed.
    apk_rules: dict[str, ApkRuleOverride] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def _one_setting_for_all(cls, data: object) -> object:
        """The crawl's limits were one pair for every intensity. Values that
        name that pair and not an intensity's own — what an installation
        stored before, what an older client sends — mean what they meant:
        that limit, whatever the intensity."""
        if not isinstance(data, dict):
            return data
        filled = dict(data)
        for single in ("crawl_max_pages", "crawl_max_depth"):
            if single not in data or data[single] == cls.model_fields[single].default:
                continue
            for intensity in ("passive", "thorough"):
                filled.setdefault(f"{single}_{intensity}", data[single])
        return filled

    @field_validator("user_agent")
    @classmethod
    def _printable(cls, v: str) -> str:
        v = v.strip()
        if not v or any(not (32 <= ord(c) < 127) for c in v):
            raise ValueError("User-Agent must be printable ASCII with no line breaks")
        return v

    @field_validator("disabled_checks")
    @classmethod
    def _known_checks(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        unknown = sorted(set(v) - set(_BASELINE_VALUES))
        if unknown:
            raise ValueError(f"Unknown check(s): {', '.join(unknown)}")
        # Stable order, no duplicates.
        return tuple(c for c in _BASELINE_VALUES if c in v)

    @field_validator("apk_rules")
    @classmethod
    def _known_rules(cls, v: dict[str, ApkRuleOverride]) -> dict[str, ApkRuleOverride]:
        # What is stored was reduced against the rules of its day (the built-in
        # ones, or the vendor's package): its values are kept as they are.
        return canonical_apk_rules(v, stored=True)

    def rate_for(self, intensity: ScanIntensity) -> float:
        return {
            ScanIntensity.PASSIVE: self.rate_passive,
            ScanIntensity.THOROUGH: self.rate_thorough,
        }.get(intensity, self.rate_active)

    def crawl_pages_for(self, intensity: ScanIntensity) -> int:
        """The page cap of a crawl in a scan of this intensity."""
        return {
            ScanIntensity.PASSIVE: self.crawl_max_pages_passive,
            ScanIntensity.THOROUGH: self.crawl_max_pages_thorough,
        }.get(intensity, self.crawl_max_pages)

    def crawl_depth_for(self, intensity: ScanIntensity) -> int:
        """How many links deep a crawl goes in a scan of this intensity."""
        return {
            ScanIntensity.PASSIVE: self.crawl_max_depth_passive,
            ScanIntensity.THOROUGH: self.crawl_max_depth_thorough,
        }.get(intensity, self.crawl_max_depth)

    @property
    def disabled(self) -> frozenset[TestClass]:
        return frozenset(TestClass(c) for c in self.disabled_checks)

    def needs_second_approver(self, *, destructive: bool) -> bool:
        return self.second_approver == "always" or (
            self.second_approver == "destructive" and destructive
        )


DEFAULTS = ScanSettings()


def nuclei_rate(plan_rate: float, ceiling: int) -> int:
    """How many requests a second Nuclei is told to send for a plan that runs
    at ``plan_rate``: that rate in whole requests — Nuclei takes no fewer
    than one — and never more than ``ceiling``, the engine's own setting as
    the target's scan settings cap it.

    A plan a person approved at four requests a second is not one in which an
    engine sends twenty."""
    return max(1, min(int(ceiling), math.floor(plan_rate)))


def format_duration(seconds: float) -> str:
    """A time limit, or an estimate of one, in the unit a person would say it in."""
    if seconds < 120:
        return f"{math.ceil(seconds)} s"
    return f"{math.ceil(seconds / 60)} min"


def changed_values(settings: ScanSettings) -> dict:
    """Only the fields that differ from the built-in defaults (what is stored)."""
    current = settings.model_dump(mode="json")
    base = DEFAULTS.model_dump(mode="json")
    changed = {k: v for k, v in current.items() if v != base[k]}
    # A crawl limit that is stored alone is read as the limit of every
    # intensity (``_one_setting_for_all``). Where it is stored, an
    # intensity's own is stored beside it wherever it says something else —
    # also where that is the default — and left out where it says the same:
    # what an installation stored before there were these is stored as it
    # was.
    for single in ("crawl_max_pages", "crawl_max_depth"):
        if single in changed:
            for intensity in ("passive", "thorough"):
                own = f"{single}_{intensity}"
                if current[own] == current[single]:
                    changed.pop(own, None)
                else:
                    changed[own] = current[own]
    return changed


def load(db: Session) -> ScanSettings:
    """The effective settings: stored overrides on top of the defaults. A stored
    value that no longer validates (a tightened bound, a removed check) is
    dropped rather than breaking every scan."""
    from app.models import ScanSettingsRow

    row = db.get(ScanSettingsRow, 1)
    stored = dict(row.values) if row is not None and row.values else {}
    if not stored:
        return DEFAULTS
    try:
        return ScanSettings(**stored)
    except ValidationError as e:
        bad = {str(err["loc"][0]) for err in e.errors() if err.get("loc")}
        return ScanSettings(**{k: v for k, v in stored.items() if k not in bad})


def save(db: Session, settings: ScanSettings, user_id) -> ScanSettings:
    from app.models import ScanSettingsRow

    row = db.get(ScanSettingsRow, 1)
    if row is None:
        row = ScanSettingsRow(id=1)
        db.add(row)
    row.values = changed_values(settings)
    row.updated_by = user_id
    db.flush()
    return settings
