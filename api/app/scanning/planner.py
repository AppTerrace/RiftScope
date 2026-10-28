"""Deterministic scan planner.

Turns a (profile, intensity) choice into a concrete plan a human can review
before anything runs. No AI: the plan is a pure function of the inputs.

  - profile  -> what to report: Quick = High/Critical only, Full = everything,
                Focus = scoped to approved spec functions (Phase 4).
  - intensity -> how hard to probe: Passive (header reads), Active (adds error
                and reflection probes), Thorough (adds directory enumeration).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.enums import ScanIntensity, ScanProfile, Severity, TestClass
from app.models import Target

# intensity -> which baseline checks run
# Passive = response-header reads only (one GET of the base URL).
_PASSIVE_CHECKS = [
    TestClass.SECURITY_HEADERS,
    TestClass.BANNER_DISCLOSURE,
    TestClass.INSECURE_COOKIES,
    TestClass.CORS_MISCONFIG,
]
# Active = passive plus benign probes that send crafted parameters/paths.
_ACTIVE_CHECKS = [
    *_PASSIVE_CHECKS,
    TestClass.VERBOSE_ERRORS,
    TestClass.INPUT_REFLECTION,
    TestClass.OPEN_REDIRECT,
]
# Thorough = active plus wider enumeration (directories, sensitive files).
_THOROUGH_CHECKS = [
    *_ACTIVE_CHECKS,
    TestClass.DIRECTORY_LISTING,
    TestClass.SENSITIVE_FILES,
]

_INTENSITY_CHECKS: dict[ScanIntensity, list[TestClass]] = {
    ScanIntensity.PASSIVE: _PASSIVE_CHECKS,
    ScanIntensity.ACTIVE: _ACTIVE_CHECKS,
    ScanIntensity.THOROUGH: _THOROUGH_CHECKS,
    ScanIntensity.SAFE: _ACTIVE_CHECKS,  # back-compat alias for ACTIVE
}

# profile -> only findings at or above this severity are kept
_PROFILE_FLOOR: dict[ScanProfile, Severity] = {
    ScanProfile.QUICK: Severity.HIGH,
    ScanProfile.FULL: Severity.INFO,
    ScanProfile.FOCUS: Severity.INFO,
}

# rough per-check request estimate, so the reviewer sees the traffic volume
_CHECK_REQUESTS: dict[TestClass, int] = {
    TestClass.SECURITY_HEADERS: 1,
    TestClass.BANNER_DISCLOSURE: 1,
    TestClass.VERBOSE_ERRORS: 1,
    TestClass.INPUT_REFLECTION: 8,
    TestClass.DIRECTORY_LISTING: 12,
    TestClass.INSECURE_COOKIES: 1,
    TestClass.CORS_MISCONFIG: 1,
    TestClass.OPEN_REDIRECT: 6,
    TestClass.SENSITIVE_FILES: 12,
}

_RATE: dict[ScanIntensity, float] = {
    ScanIntensity.PASSIVE: 2.0,
    ScanIntensity.ACTIVE: 4.0,
    ScanIntensity.THOROUGH: 8.0,
    ScanIntensity.SAFE: 4.0,
}


@dataclass
class ScanPlan:
    test_classes: list[TestClass]
    severity_floor: Severity
    scope_hosts: list[str]
    estimated_requests: int
    rate_per_second: float
    # Focus profile: list of {function_id, path, method, name}; empty otherwise.
    scoped_endpoints: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "test_classes": [t.value for t in self.test_classes],
            "severity_floor": self.severity_floor.value,
            "scope_hosts": self.scope_hosts,
            "estimated_requests": self.estimated_requests,
            "rate_per_second": self.rate_per_second,
            "scoped_endpoints": self.scoped_endpoints,
            "notes": self.notes,
        }


def normalize_intensity(intensity: ScanIntensity) -> ScanIntensity:
    return ScanIntensity.ACTIVE if intensity == ScanIntensity.SAFE else intensity


def build_plan(
    profile: ScanProfile,
    intensity: ScanIntensity,
    target: Target,
    scoped_endpoints: list[dict] | None = None,
) -> ScanPlan:
    checks = _INTENSITY_CHECKS[intensity]
    floor = _PROFILE_FLOOR[profile]
    scoped = scoped_endpoints or []
    est = sum(_CHECK_REQUESTS.get(c, 1) for c in checks)
    notes = [
        f"{profile.value.title()} profile — "
        + ("report High/Critical only" if floor == Severity.HIGH else "report all severities"),
        f"{normalize_intensity(intensity).value.title()} intensity — {len(checks)} check types",
        "Non-destructive: GET/HEAD/OPTIONS only, all traffic scope-enforced",
    ]
    if profile == ScanProfile.FOCUS and scoped:
        notes.append(f"Focus: scoped to {len(scoped)} approved spec function(s)")
        est += len(scoped)
    return ScanPlan(
        test_classes=checks,
        severity_floor=floor,
        scope_hosts=[target.hostname.lower()],
        estimated_requests=est,
        rate_per_second=_RATE[intensity],
        scoped_endpoints=scoped,
        notes=notes,
    )
