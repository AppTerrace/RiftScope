"""ScanRunner — the deterministic engine. No AI, non-destructive by default.

run(target, test_classes, intensity):
  1. build the egress context from the (already gate-cleared) target and its
     engagement — scope = the target host, plus the RoE's private/metadata
     allowances and the authorization window;
  2. run the selected baseline checks through the scoped client;
  3. run any selected external engines (Nuclei/ZAP) through the egress proxy;
  4. normalize everything into Findings, deduplicating by fingerprint.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.enums import (
    BASELINE_TEST_CLASSES,
    ScanEngine,
    ScanIntensity,
    ScanStatus,
    TestClass,
)
from app.models import Engagement, Finding, Scan, Target
from app.scanning import checks
from app.scanning.engines import ENGINES
from app.scanning.normalize import NormalizedFinding, normalize
from app.scanning.policy import EgressContext
from app.scanning.proxy_thread import ProxyThread
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import ScopedHttpClient

_RATE_BY_INTENSITY = {
    ScanIntensity.PASSIVE: 2.0,
    ScanIntensity.SAFE: 4.0,
    ScanIntensity.THOROUGH: 8.0,
}


@dataclass
class ScanOutcome:
    requests_made: int
    requests_blocked: int
    findings_new: int
    findings_total: int
    engines: dict
    raw: list[NormalizedFinding] = field(default_factory=list)


def build_context(target: Target, engagement: Engagement) -> EgressContext:
    return EgressContext(
        allowed_hosts=frozenset({target.hostname.lower()}),
        window_start=engagement.window_start,
        window_end=engagement.window_end,
        allow_private_ips=engagement.allow_private_ips,
        allow_metadata_ip=engagement.allow_metadata_ip,
    )


def _run_engines(
    engine_classes: list[TestClass], base_url: str, ctx: EgressContext
) -> tuple[list, dict]:
    raw: list = []
    report: dict = {}
    for tc in engine_classes:
        engine = ENGINES[ScanEngine(tc.value)]
        if engine.is_available():
            with ProxyThread(ctx) as proxy:
                result = engine.run(base_url, proxy.proxy_url)
        else:
            from app.scanning.engines import EngineResult

            result = EngineResult(
                engine.engine, False, [], f"{tc.value} is not installed on this host"
            )
        report[tc.value] = {
            "available": result.available,
            "findings": len(result.findings),
            "detail": result.detail,
        }
        raw.extend(result.findings)
    return raw, report


def run_scan(db: Session, scan: Scan) -> ScanOutcome:
    """Execute a scan that has already passed the authorization gate."""
    target = db.get(Target, scan.target_id)
    engagement = db.get(Engagement, scan.engagement_id)
    if target is None or engagement is None:
        raise RuntimeError("scan references a missing target or engagement")

    ctx = build_context(target, engagement)
    rate = _RATE_BY_INTENSITY[scan.intensity]
    client = ScopedHttpClient(ctx, rate_limiter=RateLimiter(rate))

    requested = [TestClass(t) for t in scan.test_classes]
    baseline_classes: list[TestClass] = [t for t in requested if t in BASELINE_TEST_CLASSES]
    engine_classes: list[TestClass] = [
        t for t in requested if t in (TestClass.NUCLEI, TestClass.ZAP)
    ]

    raw_findings = []
    for tc in baseline_classes:
        raw_findings.extend(checks.run_check(tc, client, target.base_url))

    engine_raw, engines_report = _run_engines(engine_classes, target.base_url, ctx)
    raw_findings.extend(engine_raw)

    normalized = [normalize(r, str(target.id)) for r in raw_findings]

    # Deduplicate across this scan's own output first (same fingerprint once).
    by_fp: dict[str, NormalizedFinding] = {}
    for n in normalized:
        by_fp.setdefault(n.fingerprint, n)

    new_count = _persist(db, scan, list(by_fp.values()))

    requests_blocked = sum(1 for r in client.records if not r.allowed)
    return ScanOutcome(
        requests_made=client.request_count,
        requests_blocked=requests_blocked,
        findings_new=new_count,
        findings_total=len(by_fp),
        engines=engines_report,
        raw=list(by_fp.values()),
    )


def _persist(db: Session, scan: Scan, findings: list[NormalizedFinding]) -> int:
    """Upsert findings by (target_id, fingerprint). Triage state is preserved."""
    new_count = 0
    now = datetime.now(UTC)
    for n in findings:
        existing = db.scalar(
            select(Finding).where(
                Finding.target_id == scan.target_id, Finding.fingerprint == n.fingerprint
            )
        )
        if existing is None:
            db.add(
                Finding(
                    engagement_id=scan.engagement_id,
                    target_id=scan.target_id,
                    fingerprint=n.fingerprint,
                    title=n.title,
                    description=n.description,
                    severity=n.severity,
                    confidence=n.confidence,
                    cvss_vector=n.cvss_vector,
                    cvss_score=n.cvss_score,
                    owasp_category=n.owasp_category,
                    cwe=n.cwe,
                    endpoint=n.endpoint,
                    param=n.param,
                    evidence=n.evidence,
                    engine=n.engine,
                    first_scan_id=scan.id,
                    last_scan_id=scan.id,
                    last_seen_at=now,
                )
            )
            new_count += 1
        else:
            # Refresh the technical detail; keep the human's triage decision.
            existing.last_scan_id = scan.id
            existing.times_seen += 1
            existing.last_seen_at = now
            existing.severity = n.severity
            existing.cvss_score = n.cvss_score
            existing.evidence = n.evidence
    db.flush()
    return new_count


def execute(db: Session, scan: Scan) -> Scan:
    """Transition a queued scan through running → completed/failed and persist."""
    scan.status = ScanStatus.RUNNING
    scan.started_at = datetime.now(UTC)
    db.flush()
    try:
        outcome = run_scan(db, scan)
    except Exception as e:  # defensive: a scan must never crash the worker
        scan.status = ScanStatus.FAILED
        scan.error = str(e)[:1000]
        scan.finished_at = datetime.now(UTC)
        db.flush()
        return scan
    scan.requests_made = outcome.requests_made
    scan.requests_blocked = outcome.requests_blocked
    scan.findings_new = outcome.findings_new
    scan.findings_total = outcome.findings_total
    scan.engines = outcome.engines
    scan.status = ScanStatus.COMPLETED
    scan.finished_at = datetime.now(UTC)
    db.flush()
    return scan
