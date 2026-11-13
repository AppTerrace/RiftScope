"""ScanRunner — the deterministic engine. No AI, non-destructive by default.

Phase 3 lifecycle: a scan is created as a plan that AWAITS HUMAN APPROVAL, and
only executes once a human approves it. Execution runs in the background so the
dashboard shows live status and the kill switch can halt traffic mid-flight.

Execution:
  1. build the egress context from the (gate-cleared) target and its project;
  2. run the plan's checks through the scoped client, which checks the kill
     switch before every request;
  3. normalize, apply the profile's severity floor, dedupe by fingerprint,
     persist, preserving triage across re-scans (a human-confirmed severity is
     kept; a finding closed as fixed that shows up again is reopened);
  4. record per-check coverage (requests sent, findings kept, findings dropped
     by the floor) and which findings this run produced, so the scan reports
     exactly what it did and what it found.

When the plan includes a crawl, it runs first (its own progress phase and
coverage entry): the pages it discovers get the per-page checks, like
Focus-scoped endpoints without a function, and the parameter names it saw on a
page join that page's reflection and redirect probes.

A run that is cut short — the kill switch, a stop, the request budget, one
check or one engine raising, the executor shutting down or losing touch with
the database — keeps everything found up to that point and says why it is
partial.

Every run also keeps its own account of itself: the stages it went through
(app/scanning/stages.py), live on its progress while it runs and stored on the
scan when it ends.
"""

from __future__ import annotations

import contextlib
import logging
import math
import re
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

from sqlalchemy import ColumnElement, and_, delete, or_, select
from sqlalchemy.orm import Session

from app import suppressions, triage
from app.enums import (
    BASELINE_TEST_CLASSES,
    DestructiveClass,
    FindingStatus,
    ScanEngine,
    ScanStatus,
    Severity,
    TargetAuthKind,
    TestClass,
)
from app.models import Finding, Project, Scan, ScanLiveProgress, ScanRequest, Target
from app.scanning import changes as scan_changes
from app.scanning import (
    checks,
    cve_feed,
    cvss4,
    destructive,
    header_rules,
    killswitch,
    nuclei,
    target_settings,
    wordlists,
)
from app.scanning import settings as scan_settings
from app.scanning import stages as stage
from app.scanning.auth import AuthError, AuthSession
from app.scanning.crawl import Crawler
from app.scanning.engines import ENGINES
from app.scanning.normalize import NormalizedFinding, RawFinding, normalize
from app.scanning.policy import EgressContext, normalize_host
from app.scanning.proxy_thread import ProxyThread
from app.scanning.ratelimit import RateLimiter
from app.scanning.stages import RunStages
from app.scanning.transport import (
    TLS_LEGACY_VERSIONS,
    RequestBudgetExhausted,
    RequestRecord,
    ScanHalted,
    ScopedHttpClient,
    _merge_headers,
)

log = logging.getLogger("riftscope.scan")

# Live progress of running scans, for the scan-detail poll: which check or engine
# is running and, for Nuclei, its own request/percent counters. Process-local,
# like the kill switch's event — the scan's transaction holds its row until the
# run ends, so progress can't be written there.
_PROGRESS: dict[uuid.UUID, dict] = {}
# The stages of each running scan (app/scanning/stages.py). They ride on its
# live progress, and are stored on the scan when the run ends.
_STAGES: dict[uuid.UUID, RunStages] = {}


def progress(scan_id: uuid.UUID) -> dict | None:
    return _PROGRESS.get(scan_id)


def _show(scan_id: uuid.UUID, live: dict) -> dict:
    """Make ``live`` the scan's progress: what it is doing now, with the whole
    run around it — every stage and how it stands, how many requests have gone
    out, and when it last did anything."""
    stages = _STAGES.get(scan_id)
    if stages is not None:
        live["stages"] = stages.as_list()
        live["step"] = stages.step
        live["steps"] = stages.total
    before = _PROGRESS.get(scan_id) or {}
    live.setdefault("sent", before.get("sent", 0))
    if "budget" in before:
        live.setdefault("budget", before["budget"])
    live["active_at"] = datetime.now(UTC).isoformat()
    _PROGRESS[scan_id] = live
    return live


def _touch(scan_id: uuid.UUID, **values: object) -> None:
    """The scan just did something (sent a request, read a page, heard from
    its engine): note it on the progress it is already showing. The keys set
    here exist from :func:`_show`, so a reader copying the dict in another
    thread never sees it change size."""
    live = _PROGRESS.get(scan_id)
    if live is not None:
        live.update(values)
        live["active_at"] = datetime.now(UTC).isoformat()


# A stored progress row older than this is from an executor that stopped
# writing (a worker that died): it no longer says what the scan is doing.
STORED_PROGRESS_TTL = timedelta(seconds=30)


def publish_progress(db: Session) -> None:
    """Copy the live progress of the scans this process is running into
    ``scan_live_progress``, where an API in another process can read it.
    The caller commits."""
    from sqlalchemy.dialects.postgresql import insert

    now = datetime.now(UTC)
    for scan_id in list(_ACTIVE):
        live = _PROGRESS.get(scan_id)
        if live is None:
            continue
        # An engine updates its dict from its own thread; copy before writing.
        row = {"scan_id": scan_id, "progress": dict(live), "updated_at": now}
        db.execute(
            insert(ScanLiveProgress)
            .values(**row)
            .on_conflict_do_update(
                index_elements=[ScanLiveProgress.scan_id],
                set_={"progress": row["progress"], "updated_at": now},
            )
        )


def stored_progress(db: Session, scan_id: uuid.UUID) -> dict | None:
    """The progress an executor in another process last published for a scan,
    or None when it has published none lately."""
    row = db.get(ScanLiveProgress, scan_id)
    if row is None or row.updated_at < datetime.now(UTC) - STORED_PROGRESS_TTL:
        return None
    return dict(row.progress)


def forget_progress(db: Session, scan_id: uuid.UUID) -> None:
    """Drop a finished scan's stored progress. The caller commits."""
    db.execute(delete(ScanLiveProgress).where(ScanLiveProgress.scan_id == scan_id))


# Scans a user asked to stop, checked before every request like the kill switch
# (which halts everything; this halts one run). This is the in-process signal;
# the request itself is persisted on the scan row (``stop_requested``) and the
# executor's loop copies it here, so the API and a separate worker need not
# share memory — see app/scanning/dispatch.py.
_STOP_REQUESTED: set[uuid.UUID] = set()
# Scans this process is executing right now. A scan the database calls running
# that is not here is run by another process, or was orphaned by a restart.
_ACTIVE: set[uuid.UUID] = set()


# Scans whose authorization ended while they were running, with the gate's
# reasons: ownership revoked, the project closed or its window moved, or the
# window simply running out. Checked before every request like a stop; the
# executor's loop re-asks the gate for each running scan and records it here.
_WITHDRAWN: dict[uuid.UUID, list[str]] = {}


def withdraw(scan_id: uuid.UUID, reasons: list[str]) -> bool:
    """End a running scan because the gate no longer opens for its target.
    False when this process is not running it. The first reasons given stand."""
    if scan_id not in _ACTIVE:
        return False
    _WITHDRAWN.setdefault(scan_id, list(reasons) or ["The target is no longer authorized"])
    return True


def withdrawn_reasons(scan_id: uuid.UUID) -> list[str]:
    return list(_WITHDRAWN.get(scan_id, ()))


def _withdrawn_text(reasons: list[str]) -> str:
    return "authorization withdrawn: " + "; ".join(reasons)


# Scans this process ended for a reason of its own — it is shutting down, or it
# can no longer hear the kill switch — with that reason. Checked before every
# request like a stop.
_INTERRUPTED: dict[uuid.UUID, str] = {}
# Set once this process begins to shut down: nothing more is sent.
_SHUTDOWN = threading.Event()

SHUTDOWN_REASON = "the scan executor was shut down"


def begin_shutdown() -> None:
    """This process is stopping: every scan it runs ends at its next request,
    keeping what it found, instead of dying with the process and being found
    "running" at the next start."""
    _SHUTDOWN.set()


def shutting_down() -> bool:
    return _SHUTDOWN.is_set()


def cancel_shutdown() -> None:
    """For tests, and for a process that goes on after all."""
    _SHUTDOWN.clear()


def interrupted_reason(scan_id: uuid.UUID) -> str:
    return _INTERRUPTED.get(scan_id, "")


# The dead-man's switch. The kill switch, a Stop and a withdrawn authorization
# reach a running scan through the executor's poll of the database
# (dispatch.sync_signals). While that poll works, nothing here matters. When it
# has not succeeded for ``grace`` seconds — the database is unreachable, or the
# loop is stuck — nobody can stop these scans any more, so they stop
# themselves. Armed only by a running ExecutorLoop: code that calls the runner
# directly (tests, a retest) is not watched.
_SIGNAL_WATCH: dict[str, float] = {"grace": 0.0, "synced": 0.0}


def arm_signal_watch(grace: float) -> None:
    _SIGNAL_WATCH["synced"] = time.monotonic()
    _SIGNAL_WATCH["grace"] = max(0.0, grace)


def disarm_signal_watch() -> None:
    _SIGNAL_WATCH["grace"] = 0.0


def signals_synced() -> None:
    """The executor has just read the kill switch and stop requests."""
    _SIGNAL_WATCH["synced"] = time.monotonic()


def signals_silent_for() -> float | None:
    """Seconds since the signals were last read, once that is past the grace;
    None while all is well (or nothing is watching)."""
    grace = _SIGNAL_WATCH["grace"]
    if grace <= 0:
        return None
    silent = time.monotonic() - _SIGNAL_WATCH["synced"]
    return silent if silent > grace else None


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
    findings_reopened: int = 0
    # The kill switch (or a stop of this scan) ended the run early; what was
    # found before that is kept.
    halted: bool = False
    # Ended by a stop of this one scan rather than the kill switch.
    stopped: bool = False
    # Ended because the gate closed for the target mid-run: the gate's reasons.
    withdrawn: list[str] = field(default_factory=list)
    # Ended by the executor itself (it was shutting down, or it lost touch
    # with the database): why.
    interrupted: str = ""
    # Why the results are incomplete ("" = the whole plan ran).
    partial_reason: str = ""
    # The stages the run went through (app/scanning/stages.py).
    timeline: list[dict] = field(default_factory=list)


def build_context(
    target: Target, project: Project, allow_destructive: bool = False
) -> EgressContext:
    # The ports in scope: the target's own, plus 80 and 443 so the transport
    # check can ask the same host over the other scheme. Nothing else on the
    # host is reachable — by the built-in client or through the scope proxy.
    parts = urlsplit(target.base_url)
    own_port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    return EgressContext(
        # The policy compares names without a trailing dot, on both sides.
        allowed_hosts=frozenset({normalize_host(target.hostname)}),
        allowed_ports=frozenset({own_port, 80, 443}),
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
    return AuthSession(spec, target.base_url) if spec.active else None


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
    rate_limit: int | None = None,
    halt_check: Callable[[], bool] = killswitch.is_halted,
    timeout: int | None = None,
    urls: list[str] | None = None,
    zap_timeout: int | None = None,
    zap_rate: int | None = None,
    excluded_paths: tuple[str, ...] = (),
    user_agent: str | None = None,
    stages: RunStages | None = None,
    *,
    request_timeout: float | None = None,
    severity_floor: Severity | None = None,
    auth: object | None = None,
    results: dict | None = None,
) -> tuple[list, dict]:
    """``timeout`` and ``rate_limit`` are Nuclei's; ZAP has its own time limit,
    and keeps to the plan's own request rate. ``request_timeout`` and
    ``severity_floor`` are the plan's, for an engine that can be held to them;
    ``auth`` is the scan's session, asked what it has to say about the
    credentials an engine was given. ``results``, when given, receives each
    engine's own result by name — what the coverage entry leaves out, such as
    the ids of every template that ran.

    An engine that raises (its adapter, or the scope proxy it runs behind) is
    reported as failed and the run goes on: what the built-in checks found is
    not the price of an engine that could not start."""
    import inspect

    from app.scanning.engines import EngineResult, coverage_gap
    from app.scanning.transport import path_is_excluded

    # An approved function under an excluded path is not an address for an
    # engine either: it is left out here whatever the caller handed over.
    given = list(urls or [])
    handed = [u for u in given if path_is_excluded(u, excluded_paths) is None]
    left_out: list[str] = []
    if len(handed) < len(given):
        left_out.append(
            f"{len(given) - len(handed)} approved function address(es) under an excluded "
            "path were not handed over"
        )
    if cut := int(getattr(urls, "cut", 0) or 0):
        left_out.append(
            f"{cut} more approved function address(es) were not handed over: an engine is "
            f"given {MAX_ENGINE_URLS} at most"
        )
    # The scope proxy holds an engine to the excluded paths where it can see a
    # path at all (plain HTTP), when it has been taught to.
    proxy_options: dict = {}
    if excluded_paths and "excluded_paths" in inspect.signature(ProxyThread.__init__).parameters:
        proxy_options["excluded_paths"] = excluded_paths
    note_of = getattr(auth, "engine_credentials_note", None)
    credentials_note = str(note_of() or "").strip() if callable(note_of) else ""

    raw: list = []
    report: dict = {}
    for tc in engine_classes:
        engine = ENGINES[ScanEngine(tc.value)]
        live: dict = {"phase": tc.value, "started_at": datetime.now(UTC).isoformat()}
        if stages is not None:
            stages.begin(tc.value, stage.ENGINE)
        if scan_id is not None:
            _show(scan_id, live)

        def heard(stats: dict, live: dict = live) -> None:
            # The engine's own counters, and proof that it is still at work.
            live.update(stats)
            live["active_at"] = datetime.now(UTC).isoformat()

        refused: list[str] = []
        unreachable = proxied = 0
        crashed = False
        try:
            if engine.is_available():
                with ProxyThread(ctx, halt_check=halt_check, **proxy_options) as proxy:
                    result = engine.run(
                        base_url,
                        proxy.proxy_url,
                        templates_dir=nuclei_templates_dir,
                        timeout=zap_timeout if tc == TestClass.ZAP else timeout,
                        halt_check=halt_check,
                        on_progress=heard,
                        auth_headers=auth_headers,
                        rate_limit=zap_rate if tc == TestClass.ZAP else rate_limit,
                        urls=handed,
                        excluded_paths=excluded_paths,
                        user_agent=user_agent,
                        # The two-key destructive authorization, as the scope
                        # proxy has it: without it an engine is held to
                        # GET, HEAD and OPTIONS like everything else.
                        allow_unsafe_methods=ctx.allow_destructive,
                        request_timeout=request_timeout,
                        severity_floor=severity_floor,
                    )
                    refused = list(proxy.denials)
                    # Connections the proxy allowed and then could not open,
                    # where it counts them.
                    unreachable = int(getattr(proxy, "unreachable", 0) or 0)
                    proxied = proxy.allowed + proxy.denied
            else:
                result = EngineResult(
                    engine.engine, False, [], f"{tc.value} is not installed on this host"
                )
        except ScanHalted:
            raise
        except Exception as e:  # one broken engine must not sink the rest of the run
            log.exception("engine %s failed in scan %s", tc.value, scan_id)
            crashed = True
            result = EngineResult(
                engine.engine,
                True,
                [],
                f"{tc.value} did not finish ({type(e).__name__}: {str(e)[:200]})",
            )
        if results is not None:
            results[tc.value] = result
        entry: dict = {
            "available": result.available,
            "findings": len(result.findings),
            "detail": result.detail,
            # Whether the engine's own account says it broke off. Said here,
            # of that account alone: what is added to ``detail`` below is not
            # the engine speaking.
            "cut_short": any(m in result.detail for m in _ENGINE_CUT_SHORT),
        }
        report[tc.value] = entry
        if crashed:
            entry["failed"] = True
        if result.timed_out:
            # Cut short at the time limit with its findings kept: partial, not failed.
            entry["partial"] = True
        if refused:
            # Out-of-scope traffic the engine tried; otherwise these fail silently.
            # Kept apart from ``detail``: the proxy doing its job is not an engine error.
            entry["refused"] = len(refused)
            entry["refused_example"] = refused[0]
        if unreachable:
            entry["unreachable"] = unreachable
        if result.held_back:
            # Templates left out on purpose. Kept apart from ``detail`` as well:
            # the engine ran all it was allowed to, so this is no sign of a run
            # cut short — but what those templates report was not looked for.
            entry["held_back"] = result.held_back
            entry["held_back_templates"] = list(result.held_back_templates)
        if result.requests is not None:
            entry["requests"] = result.requests
        elif proxied:
            # An engine that does not count its requests: what it asked the
            # scope proxy for is the nearest figure.
            entry["proxied"] = proxied
        if result.errors is not None:
            entry["errors"] = result.errors
        if result.templates is not None:
            entry["templates"] = result.templates
        notes: list[str] = []
        if result.available and not crashed:
            # A run that ended by itself and still did not see everything: its
            # requests failed or were refused, or it could not report it all.
            why = "; ".join(part for part in (result.incomplete, coverage_gap(entry)) if part)
            if why:
                entry["incomplete"] = why
                notes.append(why)
                if not entry["cut_short"]:
                    entry["partial"] = True
            notes += left_out
            if credentials_note and auth_headers:
                notes.append(credentials_note)
        entry["detail"] = "; ".join(part for part in (result.detail, *notes) if part)
        for rf in result.findings:
            rf.test_class = tc.value
        raw.extend(result.findings)
        if stages is not None:
            stages.end(
                tc.value,
                stage.engine_state(entry, _engine_ran_fully(entry)),
                requests=result.requests or 0,
                detail="; ".join(part for part in (entry["detail"], result.held_back) if part),
            )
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


# A request the client declined by design, not one the check lost.
_BY_DESIGN = ("logout link skipped", "excluded path skipped")


def _unseen(records: list[RequestRecord], silence_is_an_answer: bool = False) -> str:
    """Why a check that ran to its end still did not see everything it asked
    for ("" = every request was answered). A request refused by the egress
    policy (the window closed under the run, an address stopped resolving to
    somewhere allowed) or left unanswered (a timeout, a reset, a WAF that
    started dropping the scanner) looked at nothing: the check then reports
    less than is there, and what it reported before must not read as gone."""
    refused = [r for r in records if not r.allowed and not any(m in r.reasons for m in _BY_DESIGN)]
    unanswered = [
        r
        for r in records
        # A legacy TLS version this host cannot offer says nothing either way,
        # on any scan: the TLS check leaves that part out by itself.
        if r.allowed and not r.got_answer and r.method not in TLS_LEGACY_VERSIONS
    ]
    if silence_is_an_answer:
        unanswered = []
    parts: list[str] = []
    if refused:
        why = (refused[0].reasons[0] if refused[0].reasons else "refused")[:160]
        parts.append(
            f"{len(refused)} of {len(records)} request(s) refused by the egress policy ({why})"
        )
    if unanswered:
        why = (unanswered[0].reasons[0] if unanswered[0].reasons else "no response")[:160]
        parts.append(f"{len(unanswered)} of {len(records)} request(s) got no answer ({why})")
    return "; ".join(parts)


# How an engine's own report says it did not get through its whole run.
_ENGINE_CUT_SHORT = ("not run", "stopped", "exited with code", "failed to start")


def _engine_ran_fully(entry: dict) -> bool:
    """Whether an engine's coverage entry is that of a run that looked at all
    it was to. Not when it broke off, and not when it ran to its end past a
    target it never reached: an engine whose requests failed, or were refused
    by the scope proxy, found nothing because it saw nothing."""
    from app.scanning.engines import coverage_gap

    detail = str(entry.get("detail", ""))
    # An entry the run wrote says itself whether the engine broke off; an
    # older one, or one made elsewhere, is read by what its detail says.
    cut_short = (
        bool(entry["cut_short"])
        if "cut_short" in entry
        else any(m in detail for m in _ENGINE_CUT_SHORT)
    )
    return (
        bool(entry.get("available"))
        and not entry.get("partial")
        and not entry.get("failed")
        and not cut_short
        and not entry.get("incomplete")
        and not coverage_gap(entry)
    )


def _engine_partial_reason(name: str, entry: dict) -> str:
    """Why an engine the plan names makes the whole scan's result partial
    ("" = it does not): it could not run at all, it hit its time limit, it
    broke off before the end, or it ran to the end and saw little of the
    target."""
    from app.scanning.engines import coverage_gap

    if not entry.get("available"):
        # The plan that was approved had this engine in it. A scan without it
        # is not the scan that was approved, and must not read as whole.
        why = str(entry.get("detail") or "it is not available")
        return f"the {name} engine could not run: {why}"
    if _engine_ran_fully(entry):
        return ""
    broke_off = (
        bool(entry["cut_short"])
        if "cut_short" in entry
        else any(m in str(entry.get("detail", "")) for m in _ENGINE_CUT_SHORT)
    )
    if not broke_off and (why := str(entry.get("incomplete") or coverage_gap(entry))):
        return f"the {name} engine did not see everything: {why}"
    if entry.get("partial"):
        return f"the {name} engine reached its time limit"
    return f"the {name} engine did not finish"


def zap_rate_for(rate: float) -> int:
    """A plan's request rate as ZAP takes one: whole requests per second, and
    never fewer than one (the planner says so when that is above the plan's)."""
    return max(1, math.floor(rate))


# Each address multiplies what a template engine sends; this many at most.
MAX_ENGINE_URLS = 50
_NOT_IN_A_PATH = re.compile(r"[\x00-\x20\x7f\x85\u2028\u2029]")


def engine_urls(base_url: str, scoped: list, excluded_paths: tuple[str, ...] = ()) -> list[str]:
    """The addresses of a scan's scoped endpoints, for an external engine. A
    path with a placeholder (``/users/{id}``) is taken up to it: an engine
    cannot fill it in, and requesting the braces tests nothing. An address
    under one of ``excluded_paths`` is not handed over.

    At most MAX_ENGINE_URLS come back; how many more there were is the
    result's ``cut``, which the engines' coverage then says."""
    from app.scanning.engines import Addresses
    from app.scanning.transport import path_is_excluded

    out = Addresses()
    for ep in scoped:
        path = str(ep.get("path", "") if isinstance(ep, dict) else ep)
        cut = path.find("{")
        if cut != -1:
            path = path[:cut].rsplit("/", 1)[0]
        path = path.strip()
        if not path or path == "/":
            continue
        if _NOT_IN_A_PATH.search(path):
            # A line break in a path would be a second address in an engine's
            # list of targets; a path with one is not requested at all.
            continue
        url = base_url.rstrip("/") + "/" + path.lstrip("/")
        if url in out or path_is_excluded(url, excluded_paths) is not None:
            continue
        if len(out) >= MAX_ENGINE_URLS:
            out.cut += 1
            continue
        out.append(url)
    return out


def _plan_settings(plan: dict) -> tuple[float, float, int, str, int, int]:
    """(rate, timeout, max_requests, user_agent, nuclei_rate, nuclei_timeout) frozen
    into the plan, falling back to the built-in defaults for a plan made before
    they existed."""
    d = scan_settings.DEFAULTS
    return (
        float(plan.get("rate_per_second", d.rate_active)),
        float(plan.get("timeout_seconds", d.request_timeout_seconds)),
        int(plan.get("max_requests", d.max_requests_per_scan)),
        str(plan.get("user_agent") or d.user_agent),
        int(plan.get("nuclei_rate_limit", d.nuclei_rate_limit)),
        int(plan.get("nuclei_timeout_seconds", d.nuclei_timeout_seconds)),
    )


def _planned_stages(
    scan: Scan,
    *,
    login: bool,
    baseline: list[TestClass],
    engines: list[TestClass],
    destructive: list[DestructiveClass],
) -> list[tuple[str, str]]:
    """What this run will go through, in order, before it has sent anything."""
    planned: list[tuple[str, str]] = []
    if login:
        planned.append((stage.LOGIN_KEY, stage.AUTH))
    if scan.plan.get("crawl"):
        planned.append((stage.CRAWL_KEY, stage.CRAWL))
    planned += [(tc.value, stage.CHECK) for tc in baseline]
    planned += [(tc.value, stage.ENGINE) for tc in engines]
    planned += [(dc.value, stage.DESTRUCTIVE) for dc in destructive]
    planned.append((stage.STORE_KEY, stage.STORE))
    return planned


def run_scan(
    db: Session,
    scan: Scan,
    write_request: Callable[[ScanRequest], None] | None = None,
    *,
    detach: bool = False,
) -> ScanOutcome:
    """Execute a scan that has already passed the gate and been approved.
    See :func:`_run_scan`; this sees to it that what the run held open (its
    connections to the target) is closed however it ends."""
    with contextlib.ExitStack() as cleanup:
        return _run_scan(db, scan, write_request, detach=detach, cleanup=cleanup)


def _run_scan(
    db: Session,
    scan: Scan,
    write_request: Callable[[ScanRequest], None] | None,
    *,
    detach: bool,
    cleanup: contextlib.ExitStack,
) -> ScanOutcome:
    """Execute a scan that has already passed the gate and been approved.

    ``detach`` ends ``db``'s transaction once everything the run needs has been
    read from it, and before any traffic. The run that follows can take an
    hour; without this it would sit idle in a transaction for all of it and
    keep one pooled connection per running scan — with enough scans running
    at once, the ones the API needs to answer anything. ``db`` is used again
    only to store the findings. The dispatcher asks for it; a caller that owns
    the transaction (a test, a script) does not."""
    target = db.get(Target, scan.target_id)
    project = db.get(Project, scan.project_id)
    if target is None or project is None:
        raise RuntimeError("scan references a missing target or project")

    # Two-key rule: destructive traffic needs both the project grant and the
    # per-scan opt-in. Either missing => a strictly non-destructive run.
    allow_destructive = bool(scan.destructive and project.allow_destructive)
    ctx = build_context(target, project, allow_destructive=allow_destructive)
    rate, timeout, max_requests, user_agent, nuclei_rate, nuclei_timeout = _plan_settings(scan.plan)
    # The target's own scan settings, as they stand now (like its credentials):
    # a path excluded after the plan was made is still left alone. The plan
    # already carries the capped rate; capping again covers a ceiling that was
    # lowered since.
    tsettings = target_settings.load(target)
    rate = tsettings.cap_rate(rate)
    nuclei_rate = tsettings.cap_engine_rate(nuclei_rate)
    request_log = RequestLog(scan.id, write_request or db.add)
    scan_id = scan.id

    def halted_now() -> bool:
        """The global kill switch, a stop requested for this scan alone, the
        end of its authorization, or the executor ending its own runs. The
        window is watched here as well as by the egress policy: a run past its
        end is over, engines and all, rather than a row of refused requests."""
        if (
            killswitch.is_halted()
            or scan_id in _STOP_REQUESTED
            or scan_id in _WITHDRAWN
            or scan_id in _INTERRUPTED
        ):
            return True
        if datetime.now(UTC) >= ctx.window_end:
            _WITHDRAWN.setdefault(scan_id, ["After the authorization window has closed"])
            return True
        if _SHUTDOWN.is_set():
            _INTERRUPTED.setdefault(scan_id, SHUTDOWN_REASON)
            return True
        silent = signals_silent_for()
        if silent is not None:
            # Nobody can stop this scan any more, so it stops itself.
            _INTERRUPTED.setdefault(
                scan_id,
                f"the executor could not read the kill switch or stop requests for "
                f"{int(silent)}s (is the database reachable?)",
            )
            return True
        return False

    requested = [TestClass(t) for t in scan.test_classes]
    baseline_classes: list[TestClass] = [t for t in requested if t in BASELINE_TEST_CLASSES]
    engine_classes: list[TestClass] = [
        t for t in requested if t in (TestClass.NUCLEI, TestClass.ZAP)
    ]
    # Focus profile: list of {function_id, path, method, name}; empty otherwise.
    scoped: list[dict] = scan.plan.get("scoped_endpoints", [])

    # The run's own account of itself: every stage it will go through, shown
    # live with its progress and stored on the scan when it ends.
    stages = RunStages(
        _planned_stages(
            scan,
            login=target.auth_kind != TargetAuthKind.NONE,
            baseline=baseline_classes,
            engines=engine_classes,
            destructive=_destructive_classes(scan) if allow_destructive else [],
        )
    )
    _STAGES[scan_id] = stages
    _show(scan_id, {"phase": "starting", "sent": 0, "budget": max_requests})

    # Authenticated scan: build the session and log in before any probe, so the
    # whole run reaches the target's authenticated surface. A login failure
    # fails the scan loudly rather than silently scanning as an anonymous user.
    try:
        auth_session = _build_auth_session(target)
    except RuntimeError as e:
        stages.begin(stage.LOGIN_KEY, stage.AUTH)
        stages.end(stage.LOGIN_KEY, stage.FAILED, detail=str(e))
        raise
    if auth_session is None and stages.total and target.auth_kind != TargetAuthKind.NONE:
        stages.skip(stage.LOGIN_KEY, "no credentials are active for this target")

    # Resolve the (possibly operator-tuned) probe wordlists, security-header
    # rules, the imported CVE feed and the engine's templates once for the
    # whole run — and before any traffic: this is the last the run reads from
    # the database until it stores what it found.
    feed = cve_feed.load_active(db)
    check_ctx = checks.CheckContext(
        wordlists=wordlists.load(db),
        header_rules=header_rules.load(db),
        cve_matcher=feed.match if feed is not None else None,
        authenticated=auth_session is not None,
        cve_feed=feed,
    )
    nuclei_templates_dir: str | None = None
    if any(t == TestClass.NUCLEI for t in engine_classes):
        try:
            nuclei_templates_dir = nuclei.resolve_templates_dir(db)
        except Exception:  # the engine then reports that it has no templates
            log.exception("could not resolve the Nuclei templates for scan %s", scan_id)
    if detach:
        db.commit()

    def on_request(rec: RequestRecord) -> None:
        request_log(rec)
        _touch(scan_id, sent=request_log.seq)

    client = ScopedHttpClient(
        ctx,
        rate_limiter=RateLimiter(rate),
        halt_check=halted_now,
        on_record=on_request,
        auth=auth_session,
        timeout=timeout,
        user_agent=user_agent,
        max_requests=max_requests,
        # One connection carries the run's requests one after another, rather
        # than each opening (and, over HTTPS, negotiating) its own.
        keep_connections=True,
        **tsettings.client_options(),
    )
    cleanup.callback(client.close)
    if auth_session is not None:
        request_log.check = stage.LOGIN_KEY
        stages.begin(stage.LOGIN_KEY, stage.AUTH)
        _show(scan_id, {"phase": "auth", "check": "login"})
        try:
            client.prepare()
        except AuthError as e:
            stages.end(stage.LOGIN_KEY, stage.FAILED, requests=client.request_count, detail=str(e))
            raise RuntimeError(f"authentication failed: {e}") from e
        stages.end(stage.LOGIN_KEY, stage.DONE, requests=client.request_count)

    # Collect (finding, catalog_function_id) so Focus findings trace to their function.
    raw_pairs: list[tuple[RawFinding, uuid.UUID | None]] = []
    # Requests each baseline check sent, for the per-check coverage report.
    check_requests: dict[str, int] = {}
    # Per check: why it did not run to the end ("" = it did).
    check_detail: dict[str, str] = {}
    engines_report: dict = {}
    stopped = False
    withdrawn: list[str] = []
    interrupted = ""
    # Baseline checks that ran to the end, and those that raised.
    finished: set[str] = set()
    check_failed: set[str] = set()
    halted = False
    partial: list[str] = []
    # Checks that ran to the end without seeing everything they asked for.
    unseen: list[str] = []

    # An opted-in crawl (never on a Focus scan — the planner leaves it out).
    # Every fetch is the shared page fetch through the scan's client, so the
    # crawl is scope-checked, rate-limited, budgeted and logged like a check,
    # and a page it read is not fetched again by the header-reading checks.
    crawler: Crawler | None = None
    crawl_requests = 0
    crawl_detail = ""
    if scan.plan.get("crawl"):
        d = scan_settings.DEFAULTS

        def crawl_progress(pages: int) -> None:
            _touch(scan_id, pages=pages)

        crawler = Crawler(
            target.base_url,
            lambda url: checks._page(client, url, check_ctx),
            max_pages=int(scan.plan.get("crawl_max_pages", d.crawl_max_pages)),
            max_depth=int(scan.plan.get("crawl_max_depth", d.crawl_max_depth)),
            skip=client.would_skip,
            on_page=crawl_progress,
        )
    # Per-page contexts: the scan's own, plus the parameter names the crawl saw
    # on that page added to its reflection and redirect probes.
    page_contexts: dict[str, checks.CheckContext] = {}

    def context_for(path: str) -> checks.CheckContext:
        found = crawler.params_for(path) if crawler is not None else ()
        if not found:
            return check_ctx
        if path not in page_contexts:
            wl = check_ctx.wordlists
            page_contexts[path] = replace(
                check_ctx,  # the page cache is carried over, not copied
                wordlists=replace(
                    wl,
                    reflection_params=(
                        *wl.reflection_params,
                        *(p for p in found if p not in wl.reflection_params),
                    ),
                    redirect_params=(
                        *wl.redirect_params,
                        *(p for p in found if p not in wl.redirect_params),
                    ),
                ),
            )
        return page_contexts[path]

    def run_baseline(tc: TestClass) -> None:
        base_ctx = context_for(urlsplit(target.base_url).path or "/")
        for rf in checks.iter_check(tc, client, target.base_url, base_ctx):
            raw_pairs.append((rf, None))
        if tc in checks.HOST_LEVEL_CHECKS:
            return  # host-wide probes: nothing new to ask per endpoint
        for ep in scoped:
            path = ep.get("path", "") if isinstance(ep, dict) else str(ep)
            fid = ep.get("function_id") if isinstance(ep, dict) else None
            url = target.base_url.rstrip("/") + "/" + path.lstrip("/")
            func_id = uuid.UUID(fid) if fid else None
            for rf in checks.iter_check(tc, client, url, check_ctx):
                raw_pairs.append((rf, func_id))
        # Pages the crawl discovered: checked like scoped endpoints, with no
        # function to trace to.
        for page in crawler.checkable() if crawler is not None else ():
            for rf in checks.iter_check(tc, client, page.url, context_for(page.path)):
                raw_pairs.append((rf, None))

    try:
        budget_spent = False
        if crawler is not None:
            request_log.check = stage.CRAWL_KEY
            stages.begin(stage.CRAWL_KEY, stage.CRAWL)
            _show(scan_id, {"phase": "crawl", "pages": 0})
            before = client.request_count
            crawl_state = stage.DONE
            try:
                crawler.run()
            except RequestBudgetExhausted as e:
                budget_spent = True
                crawl_state = stage.STOPPED
                crawl_detail = f"stopped — the request budget of {e.limit} was reached"
                partial.append(f"the request budget of {e.limit} was reached")
            except ScanHalted:
                crawl_state = stage.STOPPED
                crawl_detail = "stopped before it finished"
                raise
            except Exception as e:  # a crawl bug must not sink the checks
                log.exception("crawl failed in scan %s", scan.id)
                crawl_state = stage.FAILED
                crawl_detail = f"Crawl did not finish ({type(e).__name__}: {str(e)[:200]})"
                partial.append("the crawl failed")
            finally:
                crawl_requests = client.request_count - before
                stages.end(
                    stage.CRAWL_KEY, crawl_state, requests=crawl_requests, detail=crawl_detail
                )
        for tc in baseline_classes:
            if budget_spent:
                check_requests[tc.value] = 0
                check_detail[tc.value] = "not run — the request budget was reached"
                stages.skip(tc.value, check_detail[tc.value])
                continue
            request_log.check = tc.value
            stages.begin(tc.value, stage.CHECK)
            _show(scan_id, {"phase": "checks", "check": tc.value})
            before = client.request_count
            gaps_before = len(check_ctx.gaps)
            try:
                run_baseline(tc)
                finished.add(tc.value)
                # Ran to its end — but did it see what it asked for?
                lost = _unseen(client.records[before:], tc in checks.SILENCE_IS_AN_ANSWER)
                missed = "; ".join(x for x in (lost, *check_ctx.gaps[gaps_before:]) if x)
                if missed:
                    check_detail[tc.value] = f"Incomplete — {missed}"
                    unseen.append(tc.value)
            except RequestBudgetExhausted as e:
                budget_spent = True
                check_detail[tc.value] = f"stopped — the request budget of {e.limit} was reached"
                partial.append(f"the request budget of {e.limit} was reached")
            except ScanHalted:
                check_detail[tc.value] = "stopped before it finished"
                raise
            except Exception as e:  # one broken check must not sink the rest of the run
                log.exception("check %s failed in scan %s", tc.value, scan.id)
                check_detail[tc.value] = (
                    f"Check did not finish ({type(e).__name__}: {str(e)[:200]})"
                )
                check_failed.add(tc.value)
                partial.append(f"the {tc.value} check failed")
            finally:
                check_requests[tc.value] = client.request_count - before
                stages.end(
                    tc.value,
                    stage.check_state(
                        failed=tc.value in check_failed, detail=check_detail.get(tc.value, "")
                    ),
                    requests=check_requests[tc.value],
                    detail=check_detail.get(tc.value, ""),
                )

        if unseen:
            partial.append(
                "requests were refused or went unanswered in: " + ", ".join(sorted(unseen))
            )
        if client.session_unstable:
            partial.append(
                f"the target answered as logged out after {client.relogins} fresh logins; "
                "part of the scan may have run without a session"
            )

        # Nothing answered: the checks above saw no responses, so "no findings"
        # would be a false all-clear. Fail the run and say why instead.
        if client.records and not client.answered:
            refused = [r for r in client.records if not r.allowed]
            if len(refused) == len(client.records):
                why = "; ".join(refused[0].reasons) or "refused"
                message = (
                    f"Every request was refused by the egress policy ({why}). Nothing was tested."
                )
            else:
                failure = next((r for r in client.records if r.allowed and r.reasons), None)
                why = failure.reasons[0] if failure else "no response"
                message = f"The target did not answer any request ({why}). Nothing was tested."
            raise ScanAborted(message, client.request_count, len(refused))

        # The engines send through the scope proxy, not this client, and can
        # take an hour: nothing of the client's is left open on the target
        # meanwhile. (What follows them opens a connection again.)
        client.close()
        engine_raw, engines_report = _run_engines(
            engine_classes,
            target.base_url,
            ctx,
            nuclei_templates_dir,
            scan.id,
            # The target's extra headers reach the external engines too; the
            # session's credentials win over a header of the same name.
            auth_headers=_merge_headers(
                tsettings.extra_headers,
                auth_session.engine_headers() if auth_session is not None else None,
            )
            or None,
            rate_limit=nuclei_rate,
            halt_check=halted_now,
            timeout=nuclei_timeout,
            # A scan scoped to approved functions gives their addresses to the
            # external engines as well as to the built-in checks.
            urls=engine_urls(target.base_url, scoped),
            zap_timeout=int(
                scan.plan.get("zap_timeout_seconds", scan_settings.DEFAULTS.zap_timeout_seconds)
            ),
            zap_rate=zap_rate_for(rate),
            # ZAP is told which paths to leave alone and how to name itself.
            excluded_paths=tsettings.excluded_paths,
            user_agent=user_agent,
            stages=stages,
        )
        for rf in engine_raw:
            raw_pairs.append((rf, None))
        if engine_classes and halted_now():
            # An engine stops itself when halted and returns what it had.
            raise ScanHalted("Scanning halted")
        # An engine cut short on its own (time limit, a crash) leaves the plan
        # unfinished just as a spent request budget does, so the scan says so.
        for name, entry in engines_report.items():
            if why := _engine_partial_reason(name, entry):
                partial.append(why)

        # Destructive classes run only when the two-key authorization held above.
        if allow_destructive:
            for dc in _destructive_classes(scan):
                if budget_spent:
                    stages.skip(dc.value, "not run — the request budget was reached")
                    continue
                request_log.check = dc.value
                stages.begin(dc.value, stage.DESTRUCTIVE)
                _show(scan_id, {"phase": "destructive", "check": dc.value})
                before = client.request_count
                dc_state, dc_detail = stage.DONE, ""
                try:
                    for rf in destructive.run_destructive_check(dc, client, target.base_url):
                        raw_pairs.append((rf, None))
                except RequestBudgetExhausted as e:
                    budget_spent = True
                    dc_state = stage.STOPPED
                    dc_detail = f"stopped — the request budget of {e.limit} was reached"
                    partial.append(f"the request budget of {e.limit} was reached")
                except ScanHalted:
                    dc_state, dc_detail = stage.STOPPED, "stopped before it finished"
                    raise
                except Exception as e:  # as for a built-in check: the rest is kept
                    log.exception("destructive check %s failed in scan %s", dc.value, scan.id)
                    dc_state = stage.FAILED
                    dc_detail = f"Check did not finish ({type(e).__name__}: {str(e)[:200]})"
                    partial.append(f"the {dc.value} check failed")
                finally:
                    stages.end(
                        dc.value,
                        dc_state,
                        requests=client.request_count - before,
                        detail=dc_detail,
                    )
    except ScanHalted:
        halted = True
        # The kill switch outranks the rest: if it is set, the scan was killed.
        # Then a withdrawn authorization, then a stop of this one scan, then the
        # executor ending its own runs.
        killed = killswitch.is_halted()
        withdrawn = [] if killed else withdrawn_reasons(scan_id)
        stopped = not killed and not withdrawn and scan_id in _STOP_REQUESTED
        if not killed and not withdrawn and not stopped:
            interrupted = interrupted_reason(scan_id)
        if withdrawn:
            why = _withdrawn_text(withdrawn)
        elif interrupted:
            why = interrupted
        else:
            why = "stopped by a user" if stopped else "halted by the kill switch"
        partial.insert(0, why)
        # The stage at work was cut short; what had not begun never will.
        stages.close(stage.STOPPED, why)
        for tc in baseline_classes:
            check_requests.setdefault(tc.value, 0)
            if tc.value not in finished:
                check_detail.setdefault(tc.value, f"not run — {why}")
        for tc in engine_classes:
            engines_report.setdefault(
                tc.value, {"available": True, "findings": 0, "detail": f"not run — {why}"}
            )

    # What is left is the run's own work: fit what was found to the profile,
    # fold duplicates, and store it.
    stages.begin(stage.STORE_KEY, stage.STORE)
    _show(scan_id, {"phase": "store", "found": len(raw_pairs)})
    floor = Severity(scan.severity_floor)
    normalized: list[NormalizedFinding] = []
    below_floor: dict[str, int] = {}
    scrub = auth_session.scrubber() if auth_session is not None else None
    for rf, func_id in raw_pairs:
        if not _meets_floor(rf.severity, floor):
            below_floor[rf.test_class] = below_floor.get(rf.test_class, 0) + 1
            continue
        n = normalize(rf, str(target.id))
        if func_id is not None:
            n.extra["catalog_function_id"] = func_id
        if scrub is not None:
            # Belt-and-braces: a credential must never land in saved evidence,
            # even if a probe echoed the authenticated request back to us.
            n.evidence = scrub(n.evidence)
        normalized.append(n)

    by_fp: dict[str, NormalizedFinding] = {}
    for n in normalized:
        by_fp.setdefault(n.fingerprint, n)

    new_count, reopened, finding_ids = _persist(db, scan, list(by_fp.values()))
    stages.end(
        stage.STORE_KEY,
        stage.DONE,
        detail=f"{len(by_fp)} finding(s) stored, {new_count} new"
        + (f", {reopened} reopened" if reopened else ""),
    )

    kept: dict[str, int] = {}
    for n in by_fp.values():
        kept[n.test_class] = kept.get(n.test_class, 0) + 1
    coverage: dict = {}
    for tc in baseline_classes:
        detail = check_detail.get(tc.value, "")
        coverage[tc.value] = {
            "available": True,
            "requests": check_requests.get(tc.value, 0),
            "findings": kept.get(tc.value, 0),
            "below_floor": below_floor.get(tc.value, 0),
            "detail": detail,
            # False when the check did not run to the end, so "not seen by this
            # scan" is never read as "fixed" for the findings it would report.
            "complete": not detail,
        }
        if tc.value in check_failed:
            coverage[tc.value]["failed"] = True
    for name, entry in engines_report.items():
        coverage[name] = {**entry, "findings": kept.get(name, 0)}
        coverage[name]["below_floor"] = below_floor.get(name, 0)
        coverage[name]["complete"] = _engine_ran_fully(entry)
    if crawler is not None:
        if halted and not crawler.finished and not crawl_detail:
            crawl_detail = "not run — " + partial[0]
        # Its own entry: what the crawl sent, and the pages it handed to the
        # per-page checks (which is also what "latest scan" coverage reads).
        coverage["crawl"] = {
            "available": True,
            "requests": crawl_requests,
            "findings": 0,
            "below_floor": 0,
            "detail": crawl_detail,
            "complete": crawler.finished,
            "pages": [p.path for p in crawler.checkable()],
            "discovered": len(crawler.pages),
            "fetched": crawler.fetched,
            # The page cap was reached with links still unvisited.
            "truncated": crawler.truncated,
            "skipped": dict(crawler.skipped),
        }

    requests_blocked = sum(1 for r in client.records if not r.allowed)
    return ScanOutcome(
        requests_made=client.request_count,
        requests_blocked=requests_blocked,
        findings_new=new_count,
        findings_total=len(by_fp),
        engines=coverage,
        raw=list(by_fp.values()),
        finding_ids=finding_ids,
        findings_reopened=reopened,
        halted=halted,
        stopped=halted and stopped,
        withdrawn=withdrawn if halted else [],
        interrupted=interrupted if halted else "",
        timeline=stages.as_list(),
        # De-duplicated, in the order they happened.
        partial_reason="; ".join(dict.fromkeys(partial)),
    )


# A human closed these as fixed; seeing the issue again is a regression.
_RESOLVED = (FindingStatus.CLOSED, FindingStatus.REMEDIATED)


def _find_existing(db: Session, target_id: uuid.UUID, n: NormalizedFinding) -> Finding | None:
    existing = db.scalar(
        select(Finding).where(Finding.target_id == target_id, Finding.fingerprint == n.fingerprint)
    )
    editable_cwe = n.test_class == TestClass.SECURITY_HEADERS.value or n.engine == ScanEngine.APK
    if existing is not None or not editable_cwe:
        return existing
    # A header rule's CWE is operator-editable and part of the fingerprint, and
    # so is an APK rule's. When it was changed, the same missing header (or the
    # same issue in the app) must stay the same finding, with its triage
    # history, not become a duplicate under a new fingerprint. Endpoint and
    # param name one header on one page, or one rule's finding in one app.
    moved = db.scalar(
        select(Finding).where(
            Finding.target_id == target_id,
            Finding.test_class == n.test_class,
            Finding.endpoint == n.endpoint,
            Finding.param == n.param,
            Finding.is_manual.is_(False),
        )
    )
    if moved is not None:
        moved.fingerprint = n.fingerprint
        moved.cwe = n.cwe
    return moved


def _persist(
    db: Session, scan: Scan, findings: list[NormalizedFinding]
) -> tuple[int, int, list[str]]:
    """Insert new findings, refresh re-seen ones; return (new count, reopened
    count, ids this run hit)."""
    new, reopened, hit = upsert_findings(
        db,
        project_id=scan.project_id,
        target_id=scan.target_id,
        findings=findings,
        scan_id=scan.id,
    )
    return len(new), len(reopened), [str(f.id) for f in hit]


def upsert_findings(
    db: Session,
    *,
    project_id: uuid.UUID,
    target_id: uuid.UUID,
    findings: list[NormalizedFinding],
    scan_id: uuid.UUID | None = None,
) -> tuple[list[Finding], list[Finding], list[Finding]]:
    """Store what an engine reported for a target: insert the findings that are
    new, refresh the ones seen before, and reopen the ones a human had closed
    as fixed. Returns (new, reopened, every finding hit).

    ``scan_id`` is the scan that reported them; an engine that is not a scan
    (the APK analysis) passes none, and its findings carry no scan."""
    new: list[Finding] = []
    reopened: list[Finding] = []
    hit: list[Finding] = []
    now = datetime.now(UTC)
    for n in findings:
        existing = _find_existing(db, target_id, n)
        if existing is None:
            # AI/engine proposes a CVSS 4.0 vector and a priority; a human confirms.
            proposed4 = cvss4.propose_from_cvss31(n.cvss_vector, n.severity)
            score4, _ = cvss4.score(proposed4)
            priority = triage.propose_priority(n.severity, n.confidence)
            finding = Finding(
                project_id=project_id,
                target_id=target_id,
                fingerprint=n.fingerprint,
                title=n.title[:300],
                description=n.description,
                severity=n.severity,
                confidence=n.confidence,
                cvss_vector=n.cvss_vector[:100],
                cvss_score=n.cvss_score,
                cvss4_vector=proposed4,
                cvss4_proposed_vector=proposed4,
                cvss4_score=score4,
                priority=priority,
                owasp_category=n.owasp_category[:32],
                cwe=n.cwe[:32],
                cve=n.cve,
                remediation=n.remediation,
                reference_links=n.references,
                endpoint=n.endpoint[:2048],
                param=n.param[:200],
                evidence=n.evidence,
                engine=n.engine,
                test_class=n.test_class,
                first_scan_id=scan_id,
                last_scan_id=scan_id,
                last_seen_at=now,
                **n.extra,
            )
            db.add(finding)
            # False-positive memory: a matching rule of this organization marks
            # the new finding false positive (app/suppressions.py).
            suppressions.apply_to_created(db, finding, scan_id=scan_id)
            hit.append(finding)
            new.append(finding)
        else:
            if scan_id is not None:
                existing.last_scan_id = scan_id
            existing.times_seen += 1
            existing.last_seen_at = now
            # The engine's rating follows the engine (a tuned rule, a new feed) —
            # unless a human confirmed the severity, which then stands.
            if not existing.severity_confirmed:
                existing.severity = n.severity
            if n.engine == ScanEngine.APK:
                # An APK rule's OWASP category is editable too, and follows the rule.
                existing.owasp_category = n.owasp_category[:32]
            existing.cvss_vector = n.cvss_vector[:100]
            existing.cvss_score = n.cvss_score
            existing.evidence = n.evidence
            if n.cve:
                existing.cve = n.cve
            if n.remediation:
                existing.remediation = n.remediation
                existing.reference_links = n.references
            if existing.status in _RESOLVED:
                # Verified fixed, and here it is again.
                existing.status = FindingStatus.REOPENED
                reopened.append(existing)
            hit.append(existing)
    db.flush()
    return new, reopened, hit


_WITHDRAWN_ERROR = "Stopped: the authorization to scan this target ended during the run"


def _interrupted_error(reason: str, *, kept: bool) -> str:
    return (
        f"Interrupted: {reason}"
        + ("; what it had found is kept" if kept else "")
        + ". Plan the scan again."
    )


def _close_out(scan: Scan, state: str = stage.FAILED, detail: str = "") -> None:
    """Store the run's stages on the scan, however the run ended: the stage at
    work ends as ``state`` and the ones that never began are marked skipped."""
    stages = _STAGES.pop(scan.id, None)
    if stages is None:
        return
    stages.close(state, detail)
    scan.timeline = stages.as_list()


def _log_end(scan: Scan) -> None:
    took = (
        (scan.finished_at - scan.started_at).total_seconds()
        if scan.finished_at and scan.started_at
        else 0.0
    )
    log.info(
        "scan %s ended status=%s seconds=%.1f requests=%d blocked=%d findings=%d new=%d%s",
        scan.id,
        scan.status.value,
        took,
        scan.requests_made,
        scan.requests_blocked,
        scan.findings_total,
        scan.findings_new,
        f" partial={scan.partial_reason!r}" if scan.partial_reason else "",
    )


def execute(
    db: Session,
    scan: Scan,
    write_request: Callable[[ScanRequest], None] | None = None,
    *,
    detach: bool = False,
) -> Scan:
    """Run an approved scan: running -> completed (or killed/failed).

    Requests are logged through ``write_request``; by default they join ``db``'s
    transaction, so they appear when the scan commits. ``detach``: see
    :func:`run_scan`."""
    scan.status = ScanStatus.RUNNING
    scan.started_at = scan.started_at or datetime.now(UTC)
    db.flush()
    # Finding statuses before the run, to tell afterwards what it reopened.
    before = scan_changes.snapshot(db, scan)
    _ACTIVE.add(scan.id)
    log.info(
        "scan %s started target=%s profile=%s intensity=%s checks=%d",
        scan.id,
        scan.target_id,
        scan.profile.value,
        scan.intensity.value,
        len(scan.test_classes or []),
    )
    try:
        outcome = run_scan(db, scan, write_request, detach=detach)
    except ScanHalted as e:  # halted before any probe could be collected (e.g. at login)
        scan.requests_made = e.requests_made
        scan.requests_blocked = e.requests_blocked
        withdrawn = withdrawn_reasons(scan.id)
        interrupted = interrupted_reason(scan.id)
        if withdrawn and not killswitch.is_halted():
            scan.status = ScanStatus.CANCELLED
            scan.error = _WITHDRAWN_ERROR
            scan.blocked_reasons = withdrawn
            scan.partial_reason = _withdrawn_text(withdrawn)
        elif scan.id in _STOP_REQUESTED and not killswitch.is_halted():
            scan.status = ScanStatus.CANCELLED
            scan.error = "Stopped before it finished"
            scan.partial_reason = "stopped by a user"
        elif interrupted and not killswitch.is_halted():
            scan.status = ScanStatus.FAILED
            scan.error = _interrupted_error(interrupted, kept=False)
            scan.partial_reason = interrupted
        else:
            scan.status = ScanStatus.KILLED
            scan.error = "Halted by the kill switch"
            scan.partial_reason = "halted by the kill switch"
        scan.finished_at = datetime.now(UTC)
        _close_out(scan, stage.STOPPED, scan.partial_reason)
        db.flush()
        _log_end(scan)
        return scan
    except ScanAborted as e:
        scan.status = ScanStatus.FAILED
        scan.error = str(e)[:1000]
        scan.requests_made = e.requests_made
        scan.requests_blocked = e.requests_blocked
        scan.finished_at = datetime.now(UTC)
        _close_out(scan, stage.FAILED, "nothing was tested")
        db.flush()
        _log_end(scan)
        return scan
    except Exception as e:  # defensive: a scan must never crash the worker
        log.exception("scan %s failed", scan.id)
        scan.status = ScanStatus.FAILED
        scan.error = str(e)[:1000]
        scan.finished_at = datetime.now(UTC)
        _close_out(scan, stage.FAILED, str(e)[:200])
        db.flush()
        _log_end(scan)
        return scan
    finally:
        _PROGRESS.pop(scan.id, None)
        _STAGES.pop(scan.id, None)
        _ACTIVE.discard(scan.id)
        _STOP_REQUESTED.discard(scan.id)
        _WITHDRAWN.pop(scan.id, None)
        _INTERRUPTED.pop(scan.id, None)
    # The row as it stands now. While the run was out, something else may have
    # written to it — the reaper, taking this executor for lost. The run did
    # end, and its own account is what stands: read the row again so that
    # everything written below replaces what was put there, error included.
    db.refresh(scan)
    scan.requests_made = outcome.requests_made
    scan.requests_blocked = outcome.requests_blocked
    scan.findings_new = outcome.findings_new
    scan.findings_total = outcome.findings_total
    scan.findings_reopened = outcome.findings_reopened
    scan.engines = outcome.engines
    scan.finding_ids = outcome.finding_ids
    scan.partial_reason = outcome.partial_reason
    scan.timeline = outcome.timeline
    if outcome.withdrawn:
        # The gate closed under it; what it found while authorized is kept.
        scan.status = ScanStatus.CANCELLED
        scan.error = _WITHDRAWN_ERROR + "; what it had found is kept"
        scan.blocked_reasons = outcome.withdrawn
    elif outcome.stopped:
        # One scan was stopped; what it found before that is kept.
        scan.status = ScanStatus.CANCELLED
        scan.error = "Stopped before it finished; what it had found is kept"
    elif outcome.interrupted:
        # The executor ended its own run (it was shutting down, or it could no
        # longer be told to stop). Not a result to rely on, but nothing is lost.
        scan.status = ScanStatus.FAILED
        scan.error = _interrupted_error(outcome.interrupted, kept=True)
    elif outcome.halted:
        # Traffic stopped; what was found before the halt is kept.
        scan.status = ScanStatus.KILLED
        scan.error = "Halted by the kill switch"
    else:
        # The run is done; humans review each finding through its own status.
        scan.status = ScanStatus.COMPLETED
        scan.error = ""
        try:
            # What changed against the target's previous completed scan. In a
            # savepoint: a summary must never cost the scan its results.
            with db.begin_nested():
                scan.summary = scan_changes.summarize(db, scan, before)
        except Exception:
            log.exception("could not summarise the changes of scan %s", scan.id)
    scan.finished_at = datetime.now(UTC)
    db.flush()
    _log_end(scan)
    return scan


def recover_interrupted(db: Session, owner: str | None = None) -> int:
    """Fail scans left 'running' by a process that has since died.

    A restart ends its scans without a trace: the row would say "running"
    forever and the dashboard would wait on it. Called once at startup by the
    process that executes scans, before it starts any.

    With ``owner`` (the executor's id) only the scans that executor had claimed
    are failed — another worker's runs are left alone — and scans still waiting
    in the queue are kept: they start once a slot is free. Scans claimed before
    executors were named (no ``claimed_by``) belong to the embedded API.
    Without ``owner`` every approved or running scan is failed (the behaviour
    before the queue existed)."""
    where: ColumnElement[bool]
    if owner is None:
        where = Scan.status.in_((ScanStatus.APPROVED, ScanStatus.RUNNING))
    else:
        mine: ColumnElement[bool] = Scan.claimed_by == owner
        if owner == "api":
            mine = or_(mine, Scan.claimed_by.is_(None))
        where = and_(Scan.status == ScanStatus.RUNNING, mine)
    stuck = list(db.scalars(select(Scan).where(where)))
    now = datetime.now(UTC)
    for scan in stuck:
        scan.status = ScanStatus.FAILED
        scan.error = "Interrupted: the service restarted during this run. Plan the scan again."
        scan.finished_at = now
    db.flush()
    return len(stuck)


def launch_background(scan_id, sessionmaker, on_done=None) -> None:
    """Hand an approved scan to the dispatcher (app/scanning/dispatch.py).

    It starts in a background thread of this process at once when a slot is
    free and the API executes scans itself; otherwise it is queued and starts
    when a slot frees, or when the separate worker claims it. ``on_done`` is
    called with the scan id after a run that this process executed."""
    from app.scanning import dispatch

    dispatch.submit(scan_id, sessionmaker, on_done)
