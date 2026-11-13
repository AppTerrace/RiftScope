"""Which findings each target's latest scan reported.

A scan stamps ``last_scan_id`` on every finding it produces or re-observes, so a
finding whose ``last_scan_id`` is older than its target's newest completed scan
was not reported by that run. The Results panel and the reports use this to
follow the latest scan instead of accumulating every run's findings.

"Not reported" only means "gone" when the latest scan actually *looked*: a Quick
scan drops everything below High, a Passive scan runs four of the nine checks,
a Focus scan visits only its scoped endpoints, and a capped run stops early. A
finding the latest scan could not have re-observed is *not checked*
(:class:`LatestRun`): the Results panel's "Latest scan" leaves it out — that
run did not report it — but it is not taken as fixed, and reports keep it
among the current findings, or a narrower scan would silently empty them.
"""

from __future__ import annotations

import uuid
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.orm import Session

from app.apk.scope import ApkScope
from app.enums import LatestRun, ScanEngine, ScanStatus, Severity, TestClass
from app.models import Finding, Scan

_SEVERITY_RANK = {
    s: i
    for i, s in enumerate(
        [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    )
}
# Probe fixed paths under the origin, whatever endpoints the scan was scoped to.
_HOST_LEVEL = frozenset(
    {
        TestClass.VERBOSE_ERRORS.value,
        TestClass.DIRECTORY_LISTING.value,
        TestClass.SENSITIVE_FILES.value,
        TestClass.TRANSPORT_SECURITY.value,
        TestClass.TLS_CERTIFICATE.value,
        TestClass.WELL_KNOWN_FILES.value,
        TestClass.API_EXPOSURE.value,
        TestClass.HOST_HEADER.value,
    }
)
_ENGINES = frozenset({TestClass.NUCLEI.value, TestClass.ZAP.value})


def latest_scans(db: Session, target_ids: set[uuid.UUID]) -> dict[uuid.UUID, Scan]:
    """Each target's most recent completed scan."""
    if not target_ids:
        return {}
    stmt = (
        select(Scan)
        .where(Scan.target_id.in_(target_ids), Scan.status == ScanStatus.COMPLETED)
        .ext(distinct_on(Scan.target_id))
        .order_by(Scan.target_id, Scan.finished_at.desc().nulls_last(), Scan.created_at.desc())
    )
    return {scan.target_id: scan for scan in db.scalars(stmt)}


def _path(url_or_path: str) -> str:
    return (urlsplit(url_or_path).path or "/").rstrip("/") or "/"


def could_reobserve(scan: Scan, f: Finding) -> bool:
    """Would ``scan`` have reported ``f`` again if the issue were still there?"""
    tc = f.test_class
    if not tc:
        return True  # legacy rows without a check: keep the old, stricter reading
    if tc not in (scan.test_classes or []):
        return False  # the check was not part of this run
    entry = (scan.engines or {}).get(tc) or {}
    if entry.get("available") is False or entry.get("complete") is False:
        return False  # the check (or engine) did not run to the end
    # A template the run held back (it speaks more than HTTP) was not run, so
    # what it reported before was not looked for this time.
    held_back = entry.get("held_back_templates") or ()
    if tc == TestClass.NUCLEI.value and f.param and f.param.split(":", 1)[0] in held_back:
        return False
    floor = _SEVERITY_RANK.get(scan.severity_floor, 0)
    if _SEVERITY_RANK.get(f.severity, 0) < floor:
        return False  # the profile's severity floor would have dropped it
    if tc in _HOST_LEVEL or tc in _ENGINES:
        return True
    # Per-page checks only see the URLs the run visited: the base URL, any
    # Focus-scoped endpoints, and any pages a crawl discovered.
    visited = {_path(scan.target.base_url)} if scan.target is not None else {"/"}
    for ep in (scan.plan or {}).get("scoped_endpoints", []) or []:
        if isinstance(ep, dict) and ep.get("path"):
            visited.add(_path("/" + str(ep["path"]).lstrip("/")))
    # …and the pages an opted-in crawl found and handed to the per-page checks.
    crawled = ((scan.engines or {}).get("crawl") or {}).get("pages") or []
    visited.update(_path(str(p)) for p in crawled)
    return _path(f.endpoint or "/") in visited


def latest_run(f: Finding, latest: dict[uuid.UUID, Scan], apk: ApkScope | None = None) -> LatestRun:
    """How ``f`` stands with its target's latest completed scan: reported by
    it, not checked by it (not something it could have re-observed), or no
    longer observed. A manual finding, and one of a target with no completed
    scan, has no run to go by and counts as reported; so does one seen since
    the run finished (a retest, or a halted run's partial results), which is
    newer news than the run.

    A finding from the APK analysis is not something a scan looks for; it
    follows the latest analysis of its app instead (``apk``, see
    app/apk/scope.py)."""
    if f.engine == ScanEngine.APK:
        return apk.latest_run(f) if apk is not None else LatestRun.REPORTED
    scan = latest.get(f.target_id)
    if f.is_manual or scan is None or f.last_scan_id == scan.id:
        return LatestRun.REPORTED
    if scan.finished_at is not None and f.last_seen_at > scan.finished_at:
        return LatestRun.REPORTED  # seen since then
    return LatestRun.NO_LONGER_OBSERVED if could_reobserve(scan, f) else LatestRun.NOT_CHECKED


def in_latest_scan(f: Finding, latest: dict[uuid.UUID, Scan], apk: ApkScope | None = None) -> bool:
    """Still current as of its target's latest completed scan (or build): every
    finding but one that run looked for and no longer observed. What reports
    count as current; see :func:`latest_run`."""
    return latest_run(f, latest, apk) != LatestRun.NO_LONGER_OBSERVED
