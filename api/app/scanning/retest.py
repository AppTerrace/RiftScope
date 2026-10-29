"""Targeted retest: re-run only the check behind one finding.

Like a scan, a retest sends traffic, so it runs through the same egress policy
and kill switch, and only against a gate-cleared target. It reproduces the
finding's check at its endpoint and compares by fingerprint: still present ->
REOPENED, gone -> CLOSED (verified fixed).
"""

from __future__ import annotations

import threading
from datetime import UTC, datetime

from app.enums import BASELINE_TEST_CLASSES, FindingStatus, TestClass
from app.models import Finding, Project, Target
from app.scanning import checks, killswitch
from app.scanning.normalize import normalize
from app.scanning.ratelimit import RateLimiter
from app.scanning.runner import _build_auth_session, build_context
from app.scanning.transport import ScanHalted, ScopedHttpClient

_BASELINE_VALUES = {t.value for t in BASELINE_TEST_CLASSES}


def is_retestable(finding: Finding) -> bool:
    """Only engine findings from a baseline check can be auto-retested."""
    return bool(finding.test_class) and finding.test_class in _BASELINE_VALUES


def retest_finding(db, finding: Finding) -> bool:
    """Re-run the finding's check and report whether it still reproduces."""
    target = db.get(Target, finding.target_id)
    project = db.get(Project, finding.project_id)
    if target is None or project is None:
        raise RuntimeError("finding references a missing target or project")

    ctx = build_context(target, project)
    # A finding behind the login only reproduces with the session applied.
    auth_session = _build_auth_session(target)
    client = ScopedHttpClient(
        ctx, rate_limiter=RateLimiter(4.0), halt_check=killswitch.is_halted, auth=auth_session
    )
    if auth_session is not None:
        client.prepare()
    tc = TestClass(finding.test_class)

    # Re-run the check at the base URL and, for a concrete path, at that path too.
    urls = [target.base_url]
    ep = finding.endpoint
    if ep.startswith("/") and ep != "/":
        urls.append(target.base_url.rstrip("/") + "/" + ep.lstrip("/"))

    fingerprints: set[str] = set()
    for url in urls:
        for raw in checks.run_check(tc, client, url):
            fingerprints.add(normalize(raw, str(target.id)).fingerprint)
    return finding.fingerprint in fingerprints


def launch_retest(finding_id, prior_status: FindingStatus, sessionmaker, on_done=None):
    """Run a retest in the background. Sets REOPENED/CLOSED, or reverts on halt."""

    def _job() -> None:
        reproduced: bool | None = None
        with sessionmaker() as db:
            finding = db.get(Finding, finding_id)
            if finding is None or finding.status != FindingStatus.RETEST:
                return
            try:
                reproduced = retest_finding(db, finding)
            except (ScanHalted, Exception):  # noqa: BLE001 — never crash the worker
                # Inconclusive: revert to where it was, leave retest result unset.
                finding.status = prior_status
                db.commit()
                if on_done is not None:
                    on_done(finding_id, None)
                return
            now = datetime.now(UTC)
            finding.last_retest_at = now
            finding.retest_reproduced = reproduced
            finding.status = FindingStatus.REOPENED if reproduced else FindingStatus.CLOSED
            if reproduced:
                finding.times_seen += 1
                finding.last_seen_at = now
            db.commit()
        if on_done is not None:
            on_done(finding_id, reproduced)

    thread = threading.Thread(target=_job, daemon=True)
    thread.start()
    return thread
