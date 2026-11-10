"""ScanRunner — the deterministic engine. No AI, non-destructive by default.

Phase 3 lifecycle: a scan is created as a plan that AWAITS HUMAN APPROVAL, and
only executes once a human approves it. Execution runs in the background so the
dashboard shows live status and the kill switch can halt traffic mid-flight.

Execution:
  1. build the egress context from the (gate-cleared) target and its project;
  2. run the plan's checks through the scoped client, which checks the kill
     switch before every request;
  3. normalize, apply the profile's severity floor, dedupe by fingerprint,
     persist, preserving triage across re-scans;
  4. record per-check coverage (requests sent, findings kept, findings dropped
     by the floor) and which findings this run produced, so the scan reports
     exactly what it did and what it found.
"""

from __future__ import annotations

import logging
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import triage
from app.enums import (
    BASELINE_TEST_CLASSES,
    DestructiveClass,
    ScanEngine,
    ScanStatus,
    Severity,
    TargetAuthKind,
    TestClass,
)
from app.models import Finding, Project, Scan, ScanRequest, Target
from app.scanning import (
    checks,
    cve_feed,
    cvss4,
    destructive,
    header_rules,
    killswitch,
    nuclei,
    wordlists,
)
from app.scanning.auth import AuthError, AuthSession
from app.scanning.engines import ENGINES
from app.scanning.normalize import NormalizedFinding, RawFinding, normalize
from app.scanning.policy import EgressContext
from app.scanning.proxy_thread import ProxyThread
from app.scanning.ratelimit import RateLimiter
from app.scanning.transport import RequestRecord, ScanHalted, ScopedHttpClient

log = logging.getLogger("riftscope.scan")

# Live progress of running scans, for the scan-detail poll: which check or engine
# is running and, for Nuclei, its own request/percent counters. Process-local,
# like the kill switch's event — the scan's transaction holds its row until the
# run ends, so progress can't be written there.
_PROGRESS: dict[uuid.UUID, dict] = {}


def progress(scan_id: uuid.UUID) -> dict | None:
    return _PROGRESS.get(scan_id)


# Scans a user asked to stop, checked before every request like the kill switch
# (which halts everything; this halts one run). Process-local for the same reason.
_STOP_REQUESTED: set[uuid.UUID] = set()
# Scans this process is executing right now. A scan the database calls running
# that is not here was orphaned by a restart.
_ACTIVE: set[uuid.UUID] = set()


def request_stop(scan_id: uuid.UUID) -> bool:
    """Ask a running scan to stop at its next request. False when this process
    is not running it (nothing to signal)."""
    if scan_id not in _ACTIVE:
        return False
    _STOP_REQUESTED.add(scan_id)
    return True


def is_active(scan_id: uuid.UUID) -> bool:
    return scan_id in _ACTIVE


class ScanAborted(Exception):
    """The run could not test anything (target unreachable, or every request
    refused). Carries the traffic counts so the failed scan still reports them."""

    def __init__(self, message: str, requests_made: int, requests_blocked: int) -> None:
        super().__init__(message)
        self.requests_made = requests_made
        self.requests_blocked = requests_blocked


def recover_interrupted(db: Session) -> int:
    """Close out scans left approved/running by a process that is gone. Called on
    startup: nothing is executing yet, so any such row can never finish, and it
    would otherwise show as running forever."""
    now = datetime.now(UTC)
    stale = db.scalars(
        select(Scan).where(Scan.status.in_((ScanStatus.RUNNING, ScanStatus.APPROVED)))
    ).all()
    for scan in stale:
        scan.status = ScanStatus.FAILED
        scan.error = "Interrupted: the service restarted during this run. Plan the scan again."
        scan.finished_at = now
    db.flush()
    return len(stale)


_SITE_LEVEL_CHECKS = frozenset({TestClass.TRANSPORT_SECURITY})

_SEVERITY_RANK = {
    s: i
    for i, s in enumerate(
        [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    )
}


@dataclass
class ScanOutcome:
    requests_made: int
    requests_blocked: int
    findings_new: int
    findings_total: int
    engines: dict
    raw: list[NormalizedFinding] = field(default_factory=list)
    finding_ids: list[str] = field(default_factory=list)


def build_context(
    target: Target, project: Project, allow_destructive: bool = False
) -> EgressContext:
    return EgressContext(
        allowed_hosts=frozenset({target.hostname.lower()}),
        window_start=project.window_start,
        window_end=project.window_end,
        allow_private_ips=project.allow_private_ips,
        allow_metadata_ip=project.allow_metadata_ip,
        allow_destructive=allow_destructive,
    )


def _build_auth_session(target: Target) -> AuthSession | None:
    """An :class:`AuthSession` for an authenticated target, or ``None`` for a
    plain anonymous scan. Imported here to keep crypto out of the hot path."""
    if target.auth_kind == TargetAuthKind.NONE:
        return None
    from app import target_auth

    try:
        spec = target_auth.spec_from_target(target)
    except Exception as e:  # bad config or an undecryptable stored secret
        raise RuntimeError(f"authentication is misconfigured: {str(e)[:200]}") from e
    return AuthSession(spec) if spec.active else None


def _meets_floor(sev: Severity, floor: Severity) -> bool:
    return _SEVERITY_RANK[sev] >= _SEVERITY_RANK[floor]


def _destructive_classes(scan: Scan) -> list[DestructiveClass]:
    out: list[DestructiveClass] = []
    for v in scan.plan.get("destructive_classes", []):
        try:
            out.append(DestructiveClass(v))
        except ValueError:
            continue
    return out


def _run_engines(
    engine_classes: list[TestClass],
    base_url: str,
    ctx: EgressContext,
    nuclei_templates_dir: str | None = None,
    scan_id: uuid.UUID | None = None,
    auth_headers: dict[str, str] | None = None,
    halt_check: Callable[[], bool] = killswitch.is_halted,
) -> tuple[list, dict]:
    raw: list = []
    report: dict = {}
    for tc in engine_classes:
        engine = ENGINES[ScanEngine(tc.value)]
        live: dict = {"phase": tc.value, "started_at": datetime.now(UTC).isoformat()}
        if scan_id is not None:
            _PROGRESS[scan_id] = live
        refused: list[str] = []
        if engine.is_available():
            with ProxyThread(ctx, halt_check=halt_check) as proxy:
                result = engine.run(
                    base_url,
                    proxy.proxy_url,
                    templates_dir=nuclei_templates_dir,
                    halt_check=halt_check,
                    on_progress=live.update,
                    auth_headers=auth_headers,
                )
                refused = list(proxy.denials)
        else:
            from app.scanning.engines import EngineResult

            result = EngineResult(
                engine.engine, False, [], f"{tc.value} is not installed on this host"
            )
        detail = result.detail
        if refused:
            # Out-of-scope traffic the engine tried; otherwise these fail silently.
            detail = "; ".join(
                d
                for d in (
                    detail,
                    f"{len(refused)} connection(s) refused by the scope proxy: {refused[0]}",
                )
                if d
            )
        report[tc.value] = {
            "available": result.available,
            "findings": len(result.findings),
            "detail": detail,
        }
        if result.requests is not None:
            report[tc.value]["requests"] = result.requests
        for rf in result.findings:
            rf.test_class = tc.value
        raw.extend(result.findings)
    return raw, report


class RequestLog:
    """Turns each request the scan's client makes into a ScanRequest row, tagged
    with the check that sent it, and hands it to ``write`` as it happens."""

    def __init__(self, scan_id: uuid.UUID, write: Callable[[ScanRequest], None]) -> None:
        self.scan_id = scan_id
        self.check = ""
        self.seq = 0
        self._write = write

    def __call__(self, rec: RequestRecord) -> None:
        self.seq += 1
        self._write(
            ScanRequest(
                scan_id=self.scan_id,
                seq=self.seq,
                check=self.check,
                method=rec.method,
                url=rec.url,
                allowed=rec.allowed,
                status=rec.status,
                reasons=rec.reasons,
                elapsed_ms=rec.elapsed_ms,
            )
        )


def live_request_writer(sessionmaker) -> tuple[Callable[[ScanRequest], None], Callable[[], None]]:
    """A writer that commits each request in its own session, so the log can be
    watched while the scan's own transaction is still open. Returns (write, close)."""
    ldb = sessionmaker()

    def write(row: ScanRequest) -> None:
        try:
            ldb.add(row)
            ldb.commit()
        except Exception:  # the log must never break the scan
            ldb.rollback()
            log.exception("could not record scan request %s#%s", row.scan_id, row.seq)

    return write, ldb.close


def run_scan(
    db: Session, scan: Scan, write_request: Callable[[ScanRequest], None] | None = None
) -> ScanOutcome:
    """Execute a scan that has already passed the gate and been approved."""
    target = db.get(Target, scan.target_id)
    project = db.get(Project, scan.project_id)
    if target is None or project is None:
        raise RuntimeError("scan references a missing target or project")

    # Two-key rule: destructive traffic needs both the project grant and the
    # per-scan opt-in. Either missing => a strictly non-destructive run.
    allow_destructive = bool(scan.destructive and project.allow_destructive)
    ctx = build_context(target, project, allow_destructive=allow_destructive)
    rate = float(scan.plan.get("rate_per_second", 4.0))
    request_log = RequestLog(scan.id, write_request or db.add)
    scan_id = scan.id

    def halted() -> bool:
        """The global kill switch, or a stop requested for this scan alone."""
        return killswitch.is_halted() or scan_id in _STOP_REQUESTED

    # Authenticated scan: build the session and log in before any probe, so the
    # whole run reaches the target's authenticated surface. A login failure
    # fails the scan loudly rather than silently scanning as an anonymous user.
    auth_session = _build_auth_session(target)
    client = ScopedHttpClient(
        ctx,
        rate_limiter=RateLimiter(rate),
        halt_check=halted,
        on_record=request_log,
        auth=auth_session,
    )
    if auth_session is not None:
        request_log.check = "auth.login"
        _PROGRESS[scan.id] = {"phase": "auth", "check": "login"}
        try:
            client.prepare()
        except AuthError as e:
            raise RuntimeError(f"authentication failed: {e}") from e

    requested = [TestClass(t) for t in scan.test_classes]
    baseline_classes: list[TestClass] = [t for t in requested if t in BASELINE_TEST_CLASSES]
    engine_classes: list[TestClass] = [
        t for t in requested if t in (TestClass.NUCLEI, TestClass.ZAP)
    ]
    # Focus profile: list of {function_id, path, method, name}; empty otherwise.
    scoped: list[dict] = scan.plan.get("scoped_endpoints", [])

    # Resolve the (possibly operator-tuned) probe wordlists, security-header
    # rules and the imported CVE feed once for the whole run.
    feed = cve_feed.load_active(db)
    check_ctx = checks.CheckContext(
        wordlists=wordlists.load(db),
        header_rules=header_rules.load(db),
        cve_matcher=feed.match if feed is not None else None,
    )

    # Collect (finding, catalog_function_id) so Focus findings trace to their function.
    raw_pairs: list[tuple[RawFinding, uuid.UUID | None]] = []
    # Requests each baseline check sent, for the per-check coverage report.
    check_requests: dict[str, int] = {}
    # Checks that crashed. One bad check must not cost the run its other results.
    check_errors: dict[str, str] = {}

    def run_one(tc: TestClass, url: str, func_id: uuid.UUID | None) -> None:
        try:
            found = checks.run_check(tc, client, url, check_ctx)
        except ScanHalted:
            raise
        except Exception as e:
            log.exception("check %s failed on scan %s", tc.value, scan_id)
            check_errors.setdefault(tc.value, f"{type(e).__name__}: {str(e)[:200]}")
            return
        raw_pairs.extend((rf, func_id) for rf in found)

    for tc in baseline_classes:
        request_log.check = tc.value
        _PROGRESS[scan.id] = {"phase": "checks", "check": tc.value}
        before = client.request_count
        run_one(tc, target.base_url, None)
        # A Focus scan repeats each check on its approved endpoints, except the
        # ones that describe the whole site and would only say the same thing again.
        for ep in scoped if tc not in _SITE_LEVEL_CHECKS else []:
            path = ep.get("path", "") if isinstance(ep, dict) else str(ep)
            fid = ep.get("function_id") if isinstance(ep, dict) else None
            url = target.base_url.rstrip("/") + "/" + path.lstrip("/")
            run_one(tc, url, uuid.UUID(fid) if fid else None)
        check_requests[tc.value] = client.request_count - before

    # Nothing answered: the checks above saw no responses, so "no findings" would
    # be a false all-clear. Fail the run and say why instead.
    if client.records and not client.answered:
        blocked = [r for r in client.records if not r.allowed]
        if len(blocked) == len(client.records):
            why = "; ".join(blocked[0].reasons) or "refused"
            message = f"Every request was refused by the egress policy ({why}). Nothing was tested."
        else:
            failure = next((r for r in client.records if r.allowed and r.reasons), None)
            why = failure.reasons[0] if failure else "no response"
            message = f"The target did not answer any request ({why}). Nothing was tested."
        raise ScanAborted(message, client.request_count, len(blocked))

    nuclei_templates_dir = (
        nuclei.resolve_templates_dir(db)
        if any(t == TestClass.NUCLEI for t in engine_classes)
        else None
    )
    engine_raw, engines_report = _run_engines(
        engine_classes,
        target.base_url,
        ctx,
        nuclei_templates_dir,
        scan.id,
        auth_headers=auth_session.engine_headers() if auth_session is not None else None,
        halt_check=halted,
    )
    for rf in engine_raw:
        raw_pairs.append((rf, None))

    # Destructive classes run only when the two-key authorization held above.
    if allow_destructive:
        for dc in _destructive_classes(scan):
            request_log.check = dc.value
            for rf in destructive.run_destructive_check(dc, client, target.base_url):
                raw_pairs.append((rf, None))

    floor = Severity(scan.severity_floor)
    normalized: list[NormalizedFinding] = []
    below_floor: dict[str, int] = {}
    for rf, func_id in raw_pairs:
        if not _meets_floor(rf.severity, floor):
            below_floor[rf.test_class] = below_floor.get(rf.test_class, 0) + 1
            continue
        n = normalize(rf, str(target.id))
        if func_id is not None:
            n.extra["catalog_function_id"] = func_id
        if auth_session is not None:
            # Belt-and-braces: a credential must never land in saved evidence,
            # even if a probe echoed the authenticated request back to us.
            scrub = auth_session.scrubber()
            n.evidence = scrub(n.evidence)
        normalized.append(n)

    by_fp: dict[str, NormalizedFinding] = {}
    for n in normalized:
        by_fp.setdefault(n.fingerprint, n)

    new_count, finding_ids = _persist(db, scan, list(by_fp.values()))

    kept: dict[str, int] = {}
    for n in by_fp.values():
        kept[n.test_class] = kept.get(n.test_class, 0) + 1
    coverage: dict = {}
    for tc in baseline_classes:
        failed = check_errors.get(tc.value)
        coverage[tc.value] = {
            "available": True,
            "requests": check_requests[tc.value],
            "findings": kept.get(tc.value, 0),
            "below_floor": below_floor.get(tc.value, 0),
            # A crashed check reports that, not a clean result.
            "detail": f"Check did not finish ({failed})" if failed else "",
        }
        if failed:
            coverage[tc.value]["failed"] = True
    for name, entry in engines_report.items():
        coverage[name] = {**entry, "findings": kept.get(name, 0)}
        coverage[name]["below_floor"] = below_floor.get(name, 0)

    requests_blocked = sum(1 for r in client.records if not r.allowed)
    return ScanOutcome(
        requests_made=client.request_count,
        requests_blocked=requests_blocked,
        findings_new=new_count,
        findings_total=len(by_fp),
        engines=coverage,
        raw=list(by_fp.values()),
        finding_ids=finding_ids,
    )


def _persist(db: Session, scan: Scan, findings: list[NormalizedFinding]) -> tuple[int, list[str]]:
    """Insert new findings, refresh re-seen ones; return (new count, ids this run hit)."""
    new_count = 0
    hit: list[Finding] = []
    now = datetime.now(UTC)
    for n in findings:
        existing = db.scalar(
            select(Finding).where(
                Finding.target_id == scan.target_id, Finding.fingerprint == n.fingerprint
            )
        )
        if existing is None:
            # AI/engine proposes a CVSS 4.0 vector and a priority; a human confirms.
            proposed4 = cvss4.propose_from_cvss31(n.cvss_vector, n.severity)
            score4, _ = cvss4.score(proposed4)
            priority = triage.propose_priority(n.severity, n.confidence)
            finding = Finding(
                project_id=scan.project_id,
                target_id=scan.target_id,
                fingerprint=n.fingerprint,
                title=n.title,
                description=n.description,
                severity=n.severity,
                confidence=n.confidence,
                cvss_vector=n.cvss_vector,
                cvss_score=n.cvss_score,
                cvss4_vector=proposed4,
                cvss4_proposed_vector=proposed4,
                cvss4_score=score4,
                priority=priority,
                owasp_category=n.owasp_category,
                cwe=n.cwe,
                cve=n.cve,
                remediation=n.remediation,
                reference_links=n.references,
                endpoint=n.endpoint,
                param=n.param,
                evidence=n.evidence,
                engine=n.engine,
                test_class=n.test_class,
                first_scan_id=scan.id,
                last_scan_id=scan.id,
                last_seen_at=now,
                **n.extra,
            )
            db.add(finding)
            hit.append(finding)
            new_count += 1
        else:
            existing.last_scan_id = scan.id
            existing.times_seen += 1
            existing.last_seen_at = now
            existing.severity = n.severity
            existing.cvss_score = n.cvss_score
            existing.evidence = n.evidence
            if n.cve:
                existing.cve = n.cve
            if n.remediation:
                existing.remediation = n.remediation
                existing.reference_links = n.references
            hit.append(existing)
    db.flush()
    return new_count, [str(f.id) for f in hit]


def execute(
    db: Session, scan: Scan, write_request: Callable[[ScanRequest], None] | None = None
) -> Scan:
    """Run an approved scan: running -> completed (or killed/failed).

    Requests are logged through ``write_request``; by default they join ``db``'s
    transaction, so they appear when the scan commits."""
    scan.status = ScanStatus.RUNNING
    scan.started_at = scan.started_at or datetime.now(UTC)
    db.flush()
    _ACTIVE.add(scan.id)
    try:
        outcome = run_scan(db, scan, write_request)
    except ScanHalted as e:
        scan.requests_made = e.requests_made
        scan.requests_blocked = e.requests_blocked
        # The kill switch outranks a single stop: if both are set, it was killed.
        if scan.id in _STOP_REQUESTED and not killswitch.is_halted():
            scan.status = ScanStatus.CANCELLED
            scan.error = "Stopped before it finished; no findings were recorded from this run"
        else:
            scan.status = ScanStatus.KILLED
            scan.error = "Halted by the kill switch"
        scan.finished_at = datetime.now(UTC)
        db.flush()
        return scan
    except ScanAborted as e:
        scan.status = ScanStatus.FAILED
        scan.error = str(e)[:1000]
        scan.requests_made = e.requests_made
        scan.requests_blocked = e.requests_blocked
        scan.finished_at = datetime.now(UTC)
        db.flush()
        return scan
    except Exception as e:  # defensive: a scan must never crash the worker
        scan.status = ScanStatus.FAILED
        scan.error = str(e)[:1000]
        scan.finished_at = datetime.now(UTC)
        db.flush()
        return scan
    finally:
        _PROGRESS.pop(scan.id, None)
        _ACTIVE.discard(scan.id)
        _STOP_REQUESTED.discard(scan.id)
    scan.requests_made = outcome.requests_made
    scan.requests_blocked = outcome.requests_blocked
    scan.findings_new = outcome.findings_new
    scan.findings_total = outcome.findings_total
    scan.engines = outcome.engines
    scan.finding_ids = outcome.finding_ids
    # The run is done; humans review each finding through its own status.
    scan.status = ScanStatus.COMPLETED
    scan.finished_at = datetime.now(UTC)
    db.flush()
    return scan


def launch_background(scan_id, sessionmaker, on_done=None) -> threading.Thread:
    """Execute an approved scan in a background thread (its own session)."""

    def _job() -> None:
        with sessionmaker() as db:
            scan = db.get(Scan, scan_id)
            if scan is None or scan.status != ScanStatus.APPROVED:
                return
            # Publish 'running' now so the dashboard shows it while requests stream in.
            scan.status = ScanStatus.RUNNING
            scan.started_at = datetime.now(UTC)
            db.commit()
            write, close = live_request_writer(sessionmaker)
            try:
                execute(db, scan, write)
            finally:
                close()
            db.commit()
        if on_done is not None:
            on_done(scan_id)

    def _guarded() -> None:
        try:
            _job()
        finally:
            _ACTIVE.discard(scan_id)
            _STOP_REQUESTED.discard(scan_id)

    # Claimed before the thread starts, so a stop that arrives in the gap between
    # approval and the first request is still delivered to this run.
    _ACTIVE.add(scan_id)
    thread = threading.Thread(target=_guarded, daemon=True)
    thread.start()
    return thread
