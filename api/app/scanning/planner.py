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

from app.enums import (
    DESTRUCTIVE_TEST_CLASSES,
    DestructiveClass,
    ScanIntensity,
    ScanProfile,
    Severity,
    TestClass,
)
from app.models import Target
from app.scanning.wordlists import Wordlists

# Destructive checks are stubs; this is only a per-reviewer traffic estimate.
_DESTRUCTIVE_REQUESTS: dict[DestructiveClass, int] = {
    DestructiveClass.ACTIVE_SQL_INJECTION: 10,
    DestructiveClass.BRUTE_FORCE: 25,
    DestructiveClass.COMMAND_INJECTION: 10,
    DestructiveClass.FILE_UPLOAD_ABUSE: 5,
}

# intensity -> which baseline checks run
# Passive = reads of the base URL's response only, nothing crafted.
_PASSIVE_CHECKS = [
    TestClass.SECURITY_HEADERS,
    TestClass.BANNER_DISCLOSURE,
    TestClass.INSECURE_COOKIES,
    TestClass.CORS_MISCONFIG,
    TestClass.TRANSPORT_SECURITY,
]
# Active = passive plus benign probes that send crafted parameters/paths.
_ACTIVE_CHECKS = [
    *_PASSIVE_CHECKS,
    TestClass.VERBOSE_ERRORS,
    TestClass.INPUT_REFLECTION,
    TestClass.OPEN_REDIRECT,
    TestClass.HTTP_METHODS,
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
    TestClass.CORS_MISCONFIG: 2,
    TestClass.HTTP_METHODS: 1,
    TestClass.TRANSPORT_SECURITY: 1,
    TestClass.OPEN_REDIRECT: 6,
    TestClass.SENSITIVE_FILES: 12,
}

# Nuclei is template-driven; its real request count can't be known ahead of time.
# A nominal figure keeps the reviewer's estimate sane and above a baseline scan.
_NUCLEI_NOMINAL_REQUESTS = 150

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
    # Destructive classes, only populated when a destructive scan is authorized.
    destructive_classes: list[DestructiveClass] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "test_classes": [t.value for t in self.test_classes],
            "severity_floor": self.severity_floor.value,
            "scope_hosts": self.scope_hosts,
            "estimated_requests": self.estimated_requests,
            "rate_per_second": self.rate_per_second,
            "scoped_endpoints": self.scoped_endpoints,
            "destructive_classes": [d.value for d in self.destructive_classes],
            "notes": self.notes,
        }


def normalize_intensity(intensity: ScanIntensity) -> ScanIntensity:
    return ScanIntensity.ACTIVE if intensity == ScanIntensity.SAFE else intensity


def build_plan(
    profile: ScanProfile,
    intensity: ScanIntensity,
    target: Target,
    scoped_endpoints: list[dict] | None = None,
    destructive: bool = False,
    wordlists: Wordlists | None = None,
    use_nuclei: bool = False,
    nuclei_available: bool = False,
) -> ScanPlan:
    # Copy: _INTENSITY_CHECKS holds shared module lists we must not mutate.
    checks = list(_INTENSITY_CHECKS[intensity])
    # The Nuclei engine is added only when requested AND actually runnable
    # (binary present and templates imported).
    run_nuclei = use_nuclei and nuclei_available
    if run_nuclei:
        checks.append(TestClass.NUCLEI)
    floor = _PROFILE_FLOOR[profile]
    scoped = scoped_endpoints or []
    # The list-driven checks send one request per wordlist entry; when the resolved
    # lists are known (operator-tuned), the estimate reflects their sizes.
    per_check = dict(_CHECK_REQUESTS)
    if wordlists is not None:
        per_check[TestClass.DIRECTORY_LISTING] = len(wordlists.dirs)
        per_check[TestClass.SENSITIVE_FILES] = len(wordlists.sensitive_files)
        per_check[TestClass.OPEN_REDIRECT] = len(wordlists.redirect_params)
        per_check[TestClass.INPUT_REFLECTION] = len(wordlists.reflection_params)
    est = sum(per_check.get(c, 1) for c in checks)
    # Destructive classes ride on top of the baseline plan and are only ever added
    # here when the caller has already verified the two-key authorization.
    destructive_classes = list(DESTRUCTIVE_TEST_CLASSES) if destructive else []
    method_note = (
        "DESTRUCTIVE: state-changing methods permitted — requires explicit "
        "project + scan authorization; still scope- and window-enforced"
        if destructive
        else "Non-destructive: GET/HEAD/OPTIONS only, all traffic scope-enforced"
    )
    notes = [
        f"{profile.value.title()} profile — "
        + ("report High/Critical only" if floor == Severity.HIGH else "report all severities"),
        f"{normalize_intensity(intensity).value.title()} intensity — {len(checks)} check types",
        method_note,
    ]
    if profile == ScanProfile.FOCUS and scoped:
        notes.append(f"Focus: scoped to {len(scoped)} approved spec function(s)")
        est += len(scoped)
    if destructive_classes:
        notes.append(f"Destructive: {len(destructive_classes)} authorized attack class(es)")
        est += sum(_DESTRUCTIVE_REQUESTS.get(d, 1) for d in destructive_classes)
    if run_nuclei:
        notes.append("Nuclei: template-driven CVE checks — request volume varies with templates")
        est += _NUCLEI_NOMINAL_REQUESTS
    return ScanPlan(
        test_classes=checks,
        severity_floor=floor,
        scope_hosts=[target.hostname.lower()],
        estimated_requests=est,
        rate_per_second=_RATE[intensity],
        scoped_endpoints=scoped,
        destructive_classes=destructive_classes,
        notes=notes,
    )
