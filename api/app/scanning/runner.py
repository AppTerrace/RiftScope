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
import hashlib
import logging
import math
import re
import threading
import time
import uuid
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qsl, quote, urlsplit

from sqlalchemy import ColumnElement, and_, delete, or_, select, update
from sqlalchemy.orm import Session

from app import (
    audit,
    crypto_inventory,
    evidence_integrity,
    exploitation,
    mappings,
    signoff,
    suppressions,
    target_identities,
    triage,
)
from app import flows as target_flows
from app.ai import composer as ai_composer
from app.ai import director as ai_director
from app.ai import redaction as ai_redaction
from app.config import get_settings
from app.db import get_sessionmaker
from app.design import rules as design_rules
from app.enums import (
    ACCOUNT_TEST_CLASSES,
    BASELINE_TEST_CLASSES,
    INPUT_TEST_CLASSES,
    NETWORK_TEST_CLASSES,
    Confidence,
    DestructiveClass,
    FindingStatus,
    ScanEngine,
    ScanStatus,
    Severity,
    TargetAuthKind,
    TargetType,
    TestClass,
)
from app.models import (
    AiDecision,
    AiStep,
    Finding,
    FindingExchange,
    FindingScreenshot,
    Project,
    Scan,
    ScanCheckpoint,
    ScanLiveProgress,
    ScanRequest,
    Target,
)
from app.oast import session as oob_session
from app.scanning import (
    active_probes,
    ai_probes,
    api_attacks,
    api_object_validation,
    api_objects,
    api_properties,
    api_registration,
    attack_values,
    attacks,
    checkpoints,
    checks,
    code_wait,
    composed,
    content_discovery,
    cve_feed,
    cvss4,
    destructive,
    discovery_forms,
    dom_xss,
    engines,
    exchanges,
    facts,
    flows,
    focus,
    followups,
    function_writes,
    graphql_mutations,
    header_rules,
    impact,
    input_tests,
    killswitch,
    ledger,
    markup,
    netscan,
    nuclei,
    place_probes,
    places,
    profiles,
    prototype_pollution,
    ranking,
    render,
    seen_api,
    signin_tests,
    tactics,
    target_settings,
    wordlists,
    write_tactics,
    xss_confirm,
    zap,
)
from app.scanning import changes as scan_changes
from app.scanning import products as product_catalogue
from app.scanning import settings as scan_settings
from app.scanning import stages as stage
from app.scanning.access_matrix import Account
from app.scanning.auth import AuthError, AuthSession
from app.scanning.checkpoints import Writer as CheckpointWriter
from app.scanning.crawl import (
    MAX_PARAMS_PER_PAGE,
    MAX_REDIRECTING_ASKED,
    Crawler,
    path_template,
)
from app.scanning.egress_proxy import BUDGET_SPENT
from app.scanning.engines import ENGINES
from app.scanning.normalize import (
    NormalizedFinding,
    RawFinding,
    cvss_score,
    normalize,
    storable,
)
from app.scanning.policy import EgressContext, normalize_host, scope_ports
from app.scanning.proxy_thread import ProxyThread
from app.scanning.stages import RunStages
from app.scanning.target_rate import limiter as target_limiter
from app.scanning.transport import (
    ACTION_LINK_SKIPPED,
    TLS_LEGACY_VERSIONS,
    EgressDenied,
    RequestBudgetExhausted,
    RequestFailed,
    RequestRecord,
    ScanHalted,
    ScopedHttpClient,
    SessionGone,
    TargetNotAnswering,
    TimeLimitReached,
    _merge_headers,
)
from app.specs import graphql_sdl
from app.urls import endpoint_identity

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
    # A wait for a code a person types (app/scanning/code_wait.py): what the
    # run waits for, as whom, until when, and whether the last code was turned
    # down — empty while it waits for nothing.
    for key, empty in code_wait.NOT_WAITING.items():
        live.setdefault(key, before.get(key, empty))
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
    The caller commits.

    The row is stamped with the database's clock, and carries how long the
    scan had been quiet by then (``idle_seconds``, both ends read on this
    host's clock): the reader's own clock never enters into it, so two hosts
    that disagree about the time still agree about how stale a row is."""
    from sqlalchemy import func
    from sqlalchemy.dialects.postgresql import insert

    now = datetime.now(UTC)
    for scan_id in list(_ACTIVE):
        live = _PROGRESS.get(scan_id)
        if live is None:
            continue
        # An engine updates its dict from its own thread; copy before writing.
        shown = dict(live)
        try:
            active = datetime.fromisoformat(str(shown.get("active_at")))
            shown["idle_seconds"] = round(max(0.0, (now - active).total_seconds()), 3)
        except ValueError:
            shown.pop("idle_seconds", None)
        db.execute(
            insert(ScanLiveProgress)
            .values(scan_id=scan_id, progress=shown, updated_at=func.now())
            .on_conflict_do_update(
                index_elements=[ScanLiveProgress.scan_id],
                set_={"progress": shown, "updated_at": func.now()},
            )
        )


def stored_progress(db: Session, scan_id: uuid.UUID) -> dict | None:
    """The progress an executor in another process last published for a scan,
    or None when it has published none lately. "Lately" is judged on the
    database's clock, the one the row was written with."""
    from sqlalchemy import func

    age = func.extract("epoch", func.clock_timestamp() - ScanLiveProgress.updated_at)
    row = db.execute(
        select(ScanLiveProgress.progress, age).where(ScanLiveProgress.scan_id == scan_id)
    ).one_or_none()
    if row is None:
        return None
    stale = max(0.0, float(row[1] or 0.0))
    if stale > STORED_PROGRESS_TTL.total_seconds():
        return None
    shown = dict(row[0])
    if isinstance(shown.get("idle_seconds"), int | float):
        # Quiet for that long when it was written, and the row's age since.
        shown["idle_seconds"] = round(shown["idle_seconds"] + stale, 3)
    return shown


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
    # The input inventory of a run that crawled (app/scanning/inputs.py); None
    # for a run that did not.
    inputs: dict | None = None
    # The pages a crawl fetched, as it asked for them; None for a run that
    # did not crawl.
    site_map: dict | None = None
    # The description of its own API the target served this run (checks.py,
    # ``found_specs``); None when it served none.
    found_spec: dict | None = None
    # The calls the scan's browser saw the pages' scripts make to the
    # application's own API, without their values (app/scanning/seen_api.py);
    # None for a run whose browser saw none.
    seen_api: dict | None = None
    # Every place of the target a value can be put in, as this run knew them
    # (app/scanning/places.py): their shape, no values. None for a run that
    # knew none.
    places: dict | None = None
    # What became of each of those places, by family of tests
    # (app/scanning/ledger.py). None for a run that knew none.
    ledger: dict | None = None
    # What the run learned about the target (app/scanning/facts.py), masked;
    # and what its facts made due that it did not take
    # (app/scanning/followups.py). None for a run that had none.
    facts: list | None = None
    next_steps: list | None = None
    # What the run's checks said of the rules of the target's design
    # (app/scanning/design_checks.py), by the rule's id. None for a run
    # that was handed no rule, or asked none.
    rules: dict | None = None
    # The decisions of the run's director where a model was asked, or was to
    # be (app/ai/director.py). None for a run that asked none.
    decisions: list | None = None
    # The steps of the run's composer (app/ai/composer.py): what a model was
    # shown, what it wrote and what the engine did with it. None for a run in
    # which no model wrote requests.
    steps: list | None = None
    # What walking a recorded flow learned (app/scanning/flows.py): the
    # flow's id, its chain and what its last page said. None for a run that
    # walked none.
    flow: dict | None = None
    # New findings a false-positive rule marked, and new High or Critical ones
    # a rule matched but left open for a person (app/suppressions.py).
    findings_suppressed: int = 0
    findings_rule_suggested: int = 0
    # Audit entries the store owes (the arguments of ``audit.record``): written
    # once the scan's own row has been written, so that the audit log's lock is
    # the last one this transaction takes.
    audit_events: list[dict] = field(default_factory=list)


def build_context(
    target: Target, project: Project, allow_destructive: bool = False
) -> EgressContext:
    # What the project's authorization record adds to its own fields: the
    # hosts nothing is sent to and the hours of the day (app/authorization.py).
    record = getattr(project, "authorization", None)
    daily = record.daily_hours if record is not None else None
    terms: dict[str, Any] = {
        "out_of_scope": tuple(record.out_of_scope or ()) if record is not None else (),
        "daily_hours": (
            (str(daily["from"]), str(daily["to"]), tuple(daily.get("days") or range(1, 8)))
            if daily
            else None
        ),
        "timezone": record.timezone if record is not None else "UTC",
        "sign_in_permitted": (
            frozenset(record.sign_in_hosts or ()) if record is not None else None
        ),
        "practice": bool(getattr(project, "is_sample", False)),
    }
    if getattr(target, "type", None) == TargetType.NETWORK_RANGE:
        # The range's addresses are in scope, as addresses; no name is, and no
        # port until a sweep names the ones the plan lists.
        return EgressContext(
            allowed_hosts=frozenset(),
            allowed_networks=(netscan.parse_network(target.base_url),),
            allowed_ports=frozenset(),
            window_start=project.window_start,
            window_end=project.window_end,
            allow_private_ips=project.allow_private_ips,
            allow_metadata_ip=project.allow_metadata_ip,
            # For the default credentials at the range's services, and for
            # nothing else: a range has no application to attack.
            allow_destructive=allow_destructive,
            **terms,
        )
    return EgressContext(
        # The policy compares names without a trailing dot, on both sides.
        allowed_hosts=frozenset({normalize_host(target.hostname)}),
        allowed_ports=scope_ports(target.base_url),
        window_start=project.window_start,
        window_end=project.window_end,
        allow_private_ips=project.allow_private_ips,
        allow_metadata_ip=project.allow_metadata_ip,
        allow_destructive=allow_destructive,
        **terms,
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


def _kept(rf: RawFinding, floor: Severity, cvss_floor: float | None) -> bool:
    """Whether the scan's profile keeps a finding. The plan's floor is a CVSS
    base score (app/scanning/profiles.py): a finding is held to the score of
    the vector its check filed, and one that carries no vector to its label.
    A plan made before the floor was a score has none, and is read by label
    as it was approved."""
    if cvss_floor is None:
        return _meets_floor(rf.severity, floor)
    score = cvss_score((rf.cvss_vector or "").strip())
    return profiles.keeps(cvss_floor, score or 0.0, score is not None, rf.severity)


def _cvss_floor(scan: Scan) -> float | None:
    value = (scan.plan or {}).get("cvss_floor")
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value)


_CONFIDENCE_RANK = {Confidence.LOW: 0, Confidence.MEDIUM: 1, Confidence.HIGH: 2}


def _weight(n: NormalizedFinding) -> tuple[int, int]:
    """How much a finding showed, to choose between two of one fingerprint."""
    return _SEVERITY_RANK[n.severity], _CONFIDENCE_RANK.get(n.confidence, 0)


def _folded(normalized: list[NormalizedFinding]) -> list[NormalizedFinding]:
    """What a run found, each weakness once.

    One finding per fingerprint: where two checks report the same weakness in
    the same place — the reflection check saw a database error, the
    destructive class made the database answer — the one that showed more is
    kept: the higher severity, then the higher confidence. Then one finding
    per place: a page the run reached under two spellings (``/docs`` and
    ``/docs/``, two session ids in the path) is one page."""
    by_fp: dict[str, NormalizedFinding] = {}
    for n in normalized:
        had = by_fp.get(n.fingerprint)
        if had is None or _weight(n) > _weight(had):
            by_fp[n.fingerprint] = n
    by_place: dict[tuple, NormalizedFinding] = {}
    for n in by_fp.values():
        by_place.setdefault(_same_finding_key(n), n)
    return _grouped(_without_zaps_repeats(list(by_place.values())))


# ZAP's passive rules that say what a built-in check says: the rule's number,
# the built-in check, and — for a header — the header both are about. Where a
# run's own check filed the fact, ZAP's alert of it is the same fact a second
# time, under another title and another fingerprint: it is not filed.
_ZAP_REPEATS: dict[str, tuple[str, str]] = {
    "10038": (TestClass.SECURITY_HEADERS.value, "content-security-policy"),
    "10020": (TestClass.SECURITY_HEADERS.value, "x-frame-options"),
    "10021": (TestClass.SECURITY_HEADERS.value, "x-content-type-options"),
    "10035": (TestClass.SECURITY_HEADERS.value, "strict-transport-security"),
    "10063": (TestClass.SECURITY_HEADERS.value, "permissions-policy"),
    "10036": (TestClass.BANNER_DISCLOSURE.value, "server"),
    "10037": (TestClass.BANNER_DISCLOSURE.value, "x-powered-by"),
    "10010": (TestClass.INSECURE_COOKIES.value, ""),
    "10011": (TestClass.INSECURE_COOKIES.value, ""),
    "10054": (TestClass.INSECURE_COOKIES.value, ""),
    "10098": (TestClass.CORS_MISCONFIG.value, ""),
}


def _without_zaps_repeats(found: list[NormalizedFinding]) -> list[NormalizedFinding]:
    """``found`` without the alerts of ZAP that repeat a finding one of the
    run's own checks filed (``_ZAP_REPEATS``). ZAP's alert stays where the
    built-in check filed nothing of the kind: then it is the only word on it."""
    own = [n for n in found if n.engine == ScanEngine.BASELINE]
    out: list[NormalizedFinding] = []
    for n in found:
        repeats = (
            _ZAP_REPEATS.get(n.param.removeprefix("zap-").split("-")[0])
            if n.engine == ScanEngine.ZAP and n.param.startswith("zap-")
            else None
        )
        if repeats is not None:
            check, about = repeats
            if any(b.test_class == check and about in b.title.lower() for b in own):
                continue
        out.append(n)
    return out


# The checks whose findings are about an answer and not about a place in a
# request: what its headers lack, what its cookies carry, whom its CORS
# headers admit, how it may be cached, which scripts it loads unpinned. The
# same finding of one of these at sixty addresses is one fact about the
# application, said sixty times. (A weakness at a parameter is another
# matter: the same parameter name on two pages is two places to fix.)
_ABOUT_THE_ANSWER = frozenset(
    {
        TestClass.SECURITY_HEADERS.value,
        TestClass.BANNER_DISCLOSURE.value,
        TestClass.INSECURE_COOKIES.value,
        TestClass.CORS_MISCONFIG.value,
        TestClass.PAGE_CONTENT.value,
        TestClass.CLIENT_SCRIPTS.value,
        TestClass.HTTP_METHODS.value,
    }
)
# How many other addresses one finding lists.
MAX_AFFECTED = 200


def _grouped(found: list[NormalizedFinding]) -> list[NormalizedFinding]:
    """One finding where a run found the same thing about the answers of
    several addresses: same check, same weakness, same title, same parameter,
    rated the same. The one kept is at the shortest address (the one a later
    run is likeliest to read again, so that it stays the same finding); it
    lists the others (``affected``) and says how many there are."""
    groups: dict[tuple, list[NormalizedFinding]] = {}
    out: list[NormalizedFinding] = []
    for n in found:
        if n.test_class not in _ABOUT_THE_ANSWER or n.engine != ScanEngine.BASELINE:
            out.append(n)
            continue
        key = (n.test_class, n.cwe, n.title, n.param, n.severity, n.confidence)
        groups.setdefault(key, []).append(n)
    for members in groups.values():
        members.sort(key=lambda n: (len(n.endpoint), n.endpoint))
        kept, others = members[0], members[1:]
        if others:
            where = [m.endpoint for m in others]
            kept.extra["affected"] = where[:MAX_AFFECTED]
            shown = ", ".join(where[:5]) + (f" and {len(where) - 5} more" if len(where) > 5 else "")
            kept.evidence = (
                f"{kept.evidence}\nThe same at {len(where)} other address(es) this scan read: "
                f"{shown}."
            ).strip()
        else:
            kept.extra.setdefault("affected", [])
        out.append(kept)
    return out


def _destructive_classes(scan: Scan) -> list[DestructiveClass]:
    out: list[DestructiveClass] = []
    for v in scan.plan.get("destructive_classes", []):
        try:
            out.append(DestructiveClass(v))
        except ValueError:
            continue
    return out


def engine_share(
    left: int | None, estimated: int, sent: int, *, more_follows: bool = True
) -> int | None:
    """What an engine may send of the run's request budget (None: the run
    has none). The engines run before the classes that need both keys and
    the input tests, and an engine sends as much as it is let: handed all
    that is left, it leaves them nothing. So it takes what the plan does not
    expect the stages after it to need — and never less than half of what is
    left, the plan's estimate being an upper bound. In a run where nothing
    follows the engines (``more_follows`` false) all that is left is the
    engine's: there is no one to keep it for."""
    if left is None or not more_follows:
        return left
    owed = max(0, estimated - sent)
    return max(left - owed, left // 2)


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
    zap_active: zap.Active | None = None,
    budget_left: Callable[[], int | None] | None = None,
    spent: Callable[[int], None] | None = None,
    record: Callable[[str, list], None] | None = None,
    not_run: Callable[[], str] | None = None,
    seconds_left: Callable[[], float | None] | None = None,
) -> tuple[list, dict]:
    """``timeout`` and ``rate_limit`` are Nuclei's; ZAP has its own time limit,
    and keeps to the plan's own request rate. ``request_timeout`` and
    ``severity_floor`` are the plan's, for an engine that can be held to them;
    ``auth`` is the scan's session, asked what it has to say about the
    credentials an engine was given. ``results``, when given, receives each
    engine's own result by name — what the coverage entry leaves out, such as
    the ids of every template that ran.

    The run's request budget binds an engine as it binds the built-in checks:
    ``budget_left`` says what is left of it when an engine starts (None: the
    run has none), the scope proxy lets that many requests through and no
    more, and ``spent`` is told what the engine sent. ``record`` is handed
    what each engine asked the proxy for, for the run's request log.
    ``not_run`` says why an engine should not be started at all ("" = start
    it): a limit of the run already met, a target that no longer answers.
    ``seconds_left`` is what is left of the run's own time limit (None: it
    has none): an engine's time limit is never longer.

    An engine that raises (its adapter, or the scope proxy it runs behind) is
    reported as failed and the run goes on: what the built-in checks found is
    not the price of an engine that could not start."""
    import inspect

    from app.scanning import delivered_checks, engine_contract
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
    # What of the login an engine cannot be given at all (a signature per
    # request, a Digest answer): said whether or not it was handed a header.
    without_of = getattr(auth, "engines_run_without", None)
    without_note = str(without_of() or "").strip() if callable(without_of) else ""

    raw: list = []
    report: dict = {}
    for tc in engine_classes:
        engine = ENGINES[tc.value]
        # The check entries a package delivered for the templates this run was
        # handed, as they stand when the engine starts (None: none do).
        described = (
            delivered_checks.for_run(nuclei_templates_dir) if tc == TestClass.NUCLEI else None
        )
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
        unreachable = proxied = over_budget = let_through = 0
        asked_for: list = []
        crashed = False
        engine_rate = zap_rate if tc == TestClass.ZAP else rate_limit
        left = budget_left() if budget_left is not None else None
        taught = inspect.signature(ProxyThread.__init__).parameters
        options = dict(proxy_options)
        if left is not None and "max_requests" in taught:
            options["max_requests"] = left
        if engine_rate and "rate" in taught:
            # The rate the engine is told, held by the proxy as well.
            options["rate"] = float(engine_rate)
        why_not = not_run() if not_run is not None else ""
        if not why_not and left == 0:
            # Nothing is left to send: starting the engine would only have the
            # proxy refuse all of it.
            why_not = "the request budget was reached"
        engine_limit = zap_timeout if tc == TestClass.ZAP else timeout
        time_left = seconds_left() if seconds_left is not None else None
        if time_left is not None:
            # The run's own time limit binds an engine as well: it gets what
            # is left of it, and is not started for less than a moment's work.
            if time_left < MIN_ENGINE_SECONDS and not why_not:
                why_not = "the scan's time limit was reached"
            engine_limit = int(min(engine_limit, time_left)) if engine_limit else int(time_left)
        try:
            if why_not and engine.is_available():
                result = EngineResult(engine.engine, True, [], f"not run — {why_not}")
            elif engine.is_available():
                with ProxyThread(ctx, halt_check=halt_check, **options) as proxy:
                    result = engine.run(
                        base_url,
                        proxy.proxy_url,
                        **({"active": zap_active} if tc == TestClass.ZAP and zap_active else {}),
                        templates_dir=nuclei_templates_dir,
                        timeout=engine_limit,
                        halt_check=halt_check,
                        on_progress=heard,
                        auth_headers=auth_headers,
                        rate_limit=engine_rate,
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
                    over_budget = int(getattr(proxy, "over_budget", 0) or 0)
                    # Out of scope is one thing, out of budget another: the
                    # second is said by itself below.
                    refused = [d for d in proxy.denials if not d.endswith(BUDGET_SPENT)]
                    # Connections the proxy allowed and then could not open,
                    # where it counts them.
                    unreachable = int(getattr(proxy, "unreachable", 0) or 0)
                    proxied = proxy.allowed + proxy.denied
                    let_through = proxy.allowed
                    drain = getattr(proxy, "drain", None)
                    asked_for = drain() if callable(drain) else []
            else:
                result = EngineResult(
                    engine.engine, False, [], f"{tc.value} is not installed on this host"
                )
            # What an adapter hands back is held to the adapter contract
            # before any of it is used (app/scanning/engine_contract.py).
            result = engine_contract.accepted(tc.value, result)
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
        # What the engine sent counts against the run's budget: its own count
        # where it keeps one (inside an HTTPS tunnel the proxy sees none of
        # its requests), else what the proxy let through.
        if spent is not None and (used := max(let_through, result.requests or 0)):
            spent(used)
        if record is not None and asked_for:
            with contextlib.suppress(Exception):  # the log must never break the scan
                record(tc.value, asked_for)
        entry: dict = {
            "available": result.available,
            "findings": len(result.findings),
            "detail": result.detail,
            # Whether the engine's own account says it broke off. Said here,
            # of that account alone: what is added to ``detail`` below is not
            # the engine speaking.
            "cut_short": any(m in result.detail for m in _ENGINE_CUT_SHORT),
        }
        if result.confined:
            # Started in a network whose only way out was the scope proxy.
            entry["confined"] = True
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
        if over_budget:
            entry["over_budget"] = over_budget
        if result.held_back:
            # Templates left out on purpose. Kept apart from ``detail`` as well:
            # the engine ran all it was allowed to, so this is no sign of a run
            # cut short — but what those templates report was not looked for.
            entry["held_back"] = result.held_back
            entry["held_back_templates"] = list(result.held_back_templates)
        if result.noted:
            # What the engine said that is no finding: for whoever reads the
            # run, not for the tracker.
            entry["noted"] = list(result.noted)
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
            spent_up = (
                f"the scan's request budget was used up: {over_budget} of its requests were "
                "not sent"
                if over_budget
                else ""
            )
            why = "; ".join(
                part for part in (result.incomplete, spent_up, coverage_gap(entry)) if part
            )
            if why:
                entry["incomplete"] = why
                notes.append(why)
                if not entry["cut_short"]:
                    entry["partial"] = True
            notes += left_out
            if credentials_note and auth_headers:
                notes.append(credentials_note)
            if without_note:
                notes.append(without_note)
        entry["detail"] = "; ".join(part for part in (result.detail, *notes) if part)
        for rf in result.findings:
            rf.test_class = tc.value
        if described is not None:
            # A result of a template a delivered check describes is filed
            # under that check (app/scanning/delivered_checks.py).
            delivered_checks.name(result.findings, described)
        if engine_contract.stored_name(tc.value) is None:
            # An adapter whose name the database cannot store findings under
            # (a sample, registered in a test): its findings are handed to
            # ``results`` and not to what is stored.
            entry["not_stored"] = len(result.findings)
        else:
            raw.extend(result.findings)
        if stages is not None:
            stages.end(
                tc.value,
                stage.engine_state(entry, _engine_ran_fully(entry)),
                requests=result.requests or 0,
                detail="; ".join(part for part in (entry["detail"], result.held_back) if part),
            )
    return raw, report


def _not_carried(client: ScopedHttpClient, label: str) -> str:
    """Why what files its requests under ``label`` is not run by this plan:
    its impact class is not one the approved plan carries ("" where it is).
    The client would refuse each of its requests; this says it once."""
    own = client.declares(label).impact
    if client.carries is None or own in client.carries:
        return ""
    return f"not run — its impact class ({own.value}) is not one the approved plan carries"


class RequestLog:
    """Turns each request the scan's client makes into a ScanRequest row, tagged
    with the check that sent it, and hands it to ``write`` as it happens."""

    def __init__(self, scan_id: uuid.UUID, write: Callable[[ScanRequest], None]) -> None:
        self.scan_id = scan_id
        # Told each new name the requests are filed under: the run's client,
        # which holds what is sending to what it declared (impact.py).
        self.follow: Callable[[str], None] | None = None
        self._check = ""
        self.seq = 0
        self._write = write

    @property
    def check(self) -> str:
        return self._check

    @check.setter
    def check(self, label: str) -> None:
        self._check = label
        if self.follow is not None:
            self.follow(label)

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


# The request log is written a few rows at a time: as many as this, or
# whatever has gathered once this long has passed since the last write. A
# commit a request was one round trip to the database for every round trip
# to the target; a scan of 50,000 requests made 50,000 of them. The log is
# still there to watch while the scan runs, a second behind.
REQUEST_LOG_BATCH = 25
REQUEST_LOG_SECONDS = 1.0


def _again(row: ScanRequest) -> ScanRequest:
    """A fresh row holding what ``row`` holds: one a failed flush left in an
    unusable state is not added to the session a second time."""
    return ScanRequest(
        scan_id=row.scan_id,
        seq=row.seq,
        check=row.check,
        method=row.method,
        url=row.url,
        allowed=row.allowed,
        status=row.status,
        reasons=row.reasons,
        elapsed_ms=row.elapsed_ms,
    )


class LiveRequestWriter:
    """Commits a scan's requests in a session of its own, a few at a time
    (``REQUEST_LOG_BATCH``, ``REQUEST_LOG_SECONDS``), so the log can be
    watched while the scan's own transaction is still open. Called with a
    row to log it. ``flush`` writes what is held now: the runner calls it as
    each stage ends, so that a worker killed later leaves the requests of its
    finished stages in the log, as the checkpoints leave what they found.
    ``close`` writes what is left. ``before`` is called as each row comes
    (the dispatcher keeps the scan's live stages with it)."""

    def __init__(
        self, sessionmaker: Callable[[], Session], before: Callable[[], None] | None = None
    ) -> None:
        self._db = sessionmaker()
        self._pending: list[ScanRequest] = []
        self._lock = threading.Lock()
        self._last = time.monotonic()
        self._before = before

    def _write_held(self) -> None:
        rows, self._pending = self._pending, []
        self._last = time.monotonic()
        if not rows:
            return
        try:
            self._db.add_all(rows)
            self._db.commit()
            return
        except Exception:  # the log must never break the scan
            self._db.rollback()
        # One row the database refuses must not cost the others of its batch:
        # they are written again one at a time, and the one that fails is
        # the one left out.
        for row in rows:
            try:
                self._db.add(_again(row))
                self._db.commit()
            except Exception:
                self._db.rollback()
                log.exception("could not record scan request %s#%s", row.scan_id, row.seq)

    def __call__(self, row: ScanRequest) -> None:
        if self._before is not None:
            self._before()
        with self._lock:
            self._pending.append(row)
            if (
                len(self._pending) >= REQUEST_LOG_BATCH
                or time.monotonic() - self._last >= REQUEST_LOG_SECONDS
            ):
                self._write_held()

    def flush(self) -> None:
        with self._lock:
            self._write_held()

    def close(self) -> None:
        with self._lock:
            self._write_held()
        self._db.close()


def live_request_writer(
    sessionmaker, before: Callable[[], None] | None = None
) -> tuple[LiveRequestWriter, Callable[[], None]]:
    """A :class:`LiveRequestWriter`, and its ``close``."""
    writer = LiveRequestWriter(sessionmaker, before)
    return writer, writer.close


# A request the client declined by design, not one the check lost.
_BY_DESIGN = ("logout link skipped", "excluded path skipped", ACTION_LINK_SKIPPED)
# Answers that are about the scanner, or about the moment, rather than about
# what was asked for.
_RATE_LIMITED = 429
_UNAVAILABLE = frozenset({502, 503, 504})
_LOGGED_OUT = 401
_NO_SESSION = frozenset({401, 403})


def _not_answered(records: list[RequestRecord], silence_is_an_answer: bool = False) -> list[str]:
    """Requests of a check that looked at nothing: refused by the egress
    policy (the window closed under the run, an address stopped resolving to
    somewhere allowed) or left unanswered (a timeout, a reset, a WAF that
    started dropping the scanner)."""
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
    return parts


def _turned_away(
    records: list[RequestRecord],
    authenticated: bool = False,
    pages: frozenset[str] | set[str] = frozenset(),
) -> list[str]:
    """Answers of a check that were not a look at what it asked for:

    - 429 is the target declining to answer this client. Each one is a request
      that did not look.
    - 502, 503 and 504 are a gateway speaking for an application that is not
      there. A few of them to a probe are the application's own doing, and
      some checks report exactly that; when they are at least half of what the
      check was answered, the target was down (or a WAF had closed the door)
      and the check saw the outage, not the site.
    - On a scan that carries a session, being treated as someone without one:
      401 for at least half of the answers, or 401 or 403 for at least half
      of the pages the check was run on (``pages``: the base URL, the scoped
      endpoints, what the crawl found). The run was approved to test those
      pages as a signed-in user and was not shown them. A 403 to a probe is
      not that: a dotfile the server denies to everyone, or a foreign Origin
      it refuses, is the answer the probe was after, with a session or
      without. And on a scan without a session a 401 or 403 is simply what
      an anonymous visitor gets, and stays an answer."""
    # Answers that carry an HTTP status (a TLS probe logs 0).
    answered = [r for r in records if r.allowed and r.got_answer and r.status]
    # …and, of those, the ones sent as the scan itself: a request sent on
    # purpose as nobody, or as another account, being refused is its answer.
    own = [r for r in answered if not r.who]
    # (One the target asked to wait for, and that was then asked again, is
    # judged by the answer to that second asking.)
    limited = [r for r in answered if r.status == _RATE_LIMITED and not r.asked_again]
    down = [r for r in answered if r.status in _UNAVAILABLE]
    parts: list[str] = []
    if limited:
        parts.append(f"{len(limited)} of {len(records)} request(s) were rate-limited (429)")
    if down and 2 * len(down) >= len(answered):
        codes = ", ".join(str(c) for c in sorted({r.status for r in down if r.status}))
        parts.append(
            f"{len(down)} of {len(records)} request(s) were answered {codes}: "
            "the target was unavailable"
        )
    if authenticated:
        logged_out = [r for r in own if r.status == _LOGGED_OUT]
        shown = [r for r in own if r.url in pages]
        refused = [r for r in shown if r.status in _NO_SESSION]
        if (logged_out and 2 * len(logged_out) >= len(own)) or (
            refused and 2 * len(refused) >= len(shown)
        ):
            shut_out = len({id(r) for r in (*logged_out, *refused)})
            parts.append(
                f"{shut_out} of {len(records)} request(s) were answered as logged out "
                "or forbidden (401 or 403)"
            )
    return parts


def _login_note(client: ScopedHttpClient) -> str:
    """What the login stage says beside "done": that nothing showed the
    credentials are accepted, and when the token the scan carries says it
    ends, where that is before the scan's own time is up."""
    said = [client.session_note] if client.session_state == "unverified" else []
    auth = client.auth
    ends = auth.expires_at if auth is not None else None
    left = client.seconds_left
    if ends is not None and (left is None or ends - time.time() < left):
        minutes = max(0, int((ends - time.time()) // 60))
        renews = (
            "the scan signs in again when it does"
            if auth is not None and auth.spec.signs_in
            else "the scan ends its asking when it does"
        )
        said.append(f"the scan's token says it expires in {minutes} minute(s); {renews}")
    return "; ".join(part for part in said if part)


def _unseen(
    records: list[RequestRecord],
    silence_is_an_answer: bool = False,
    authenticated: bool = False,
    pages: frozenset[str] | set[str] = frozenset(),
) -> str:
    """Why a check that ran to its end still did not see everything it asked
    for ("" = every request was answered, and with the site). The check then
    reports less than is there, and what it reported before must not read as
    gone. See :func:`_not_answered` and :func:`_turned_away`."""
    return "; ".join(
        (
            *_not_answered(records, silence_is_an_answer),
            *_turned_away(records, authenticated, pages),
        )
    )


def _path_of(ep: object) -> str:
    return str(ep.get("path", "")) if isinstance(ep, dict) else str(ep)


# What a function answered that says it is not there to be tested: no such
# address, no such method, or a failure whatever is asked.
_NOT_THERE = {404: "not found", 410: "gone", 405: "method not allowed", 501: "not implemented"}
# The most functions asked before the checks begin.
MAX_FUNCTIONS_ASKED = 200


def _reads(ep: object) -> bool:
    """Whether a scoped function can be asked by GET: only then is asking
    whether it is there a request the scan may send without both keys."""
    if not isinstance(ep, dict):
        return True
    methods = {str(ep.get("method") or "").upper()}
    for m in ep.get("methods") or []:
        methods.add(str(m.get("method") if isinstance(m, dict) else m).upper())
    return "GET" in methods


def _functions_not_there(client: ScopedHttpClient, base_url: str, scoped: list) -> dict[str, str]:
    """The scoped functions that are not there, each with what it answered:
    a GET of each function that reads and whose path names no object (a
    placeholder is not an address). One request a function; a function that
    did not answer at all is not judged here — the run's own limits speak of
    a target that is silent."""
    out: dict[str, str] = {}
    asked = 0
    for ep in scoped:
        path = _path_of(ep)
        if not path or "{" in path or not _reads(ep) or asked >= MAX_FUNCTIONS_ASKED:
            continue
        asked += 1
        url = base_url.rstrip("/") + "/" + path.lstrip("/")
        try:
            status = client.get(url).status
        except (EgressDenied, RequestFailed):
            continue
        except RequestBudgetExhausted:
            break
        if status in _NOT_THERE:
            out[path] = f"HTTP {status}, {_NOT_THERE[status]}"
        elif status >= 500:
            out[path] = f"HTTP {status}, a server error to an ordinary request"
    return out


def _not_there_note(not_there: dict[str, str]) -> str:
    shown = "; ".join(f"{path} ({why})" for path, why in list(not_there.items())[:5])
    more = f" and {len(not_there) - 5} more" if len(not_there) > 5 else ""
    return (
        f"{len(not_there)} scoped function(s) are not there and were not tested: {shown}{more}. "
        "Check the description they came from"
    )


def _templated_note(paths: list[str]) -> str:
    """The coverage note for scoped paths the built-in checks did not request."""
    if not paths:
        return ""
    shown = ", ".join(paths[:5]) + (f" and {len(paths) - 5} more" if len(paths) > 5 else "")
    return (
        f"{len(paths)} scoped path(s) with a placeholder were not requested "
        f"(nothing says what to put in it): {shown}"
    )


def _storable(value):
    """``value`` — text, or JSON made of dicts, lists and text — without the
    characters the database refuses. The same rule the finding's own text gets
    when it is normalized; this is for what the run writes beside the findings
    (coverage, the timeline, reference links, its error)."""
    if isinstance(value, str):
        return storable(value)
    if isinstance(value, dict):
        return {_storable(k): _storable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_storable(v) for v in value]
    return value


# A probe list longer than this is not written into the scan's coverage (it is
# returned with every scan); the check's findings are then read as before.
MAX_RECORDED_KEYS = 2000


def _keys_in_force(tc: TestClass, ctx: checks.CheckContext) -> dict[str, list[str]]:
    """What an editable check ran with, for its coverage entry: the header
    rules in force, the paths or the parameter names of its probe list. A rule
    switched off or an entry removed reports nothing whatever the site does —
    with this on record, its earlier findings read "not checked", not "no
    longer observed" (app/findings_scope.py)."""
    wl = ctx.wordlists
    keys: dict[str, list[str]] = {}
    if tc == TestClass.SECURITY_HEADERS:
        keys["rules"] = [r.header for r in ctx.header_rules]
    elif tc == TestClass.DIRECTORY_LISTING:
        keys["paths"] = list(wl.dirs)
    elif tc == TestClass.SENSITIVE_FILES:
        keys["paths"] = [path for path, _ in wl.sensitive_files]
    elif tc == TestClass.API_EXPOSURE:
        keys["paths"] = [path for path, _ in wl.api_docs]
    elif tc == TestClass.INPUT_REFLECTION:
        keys["params"] = list(wl.reflection_params)
    elif tc == TestClass.OPEN_REDIRECT:
        keys["params"] = list(wl.redirect_params)
    return {k: v for k, v in keys.items() if len(v) <= MAX_RECORDED_KEYS}


# What a failed run had sent, kept for the scan row: (requests made, requests
# blocked). Written when the run ends, however it ends.
_TRAFFIC: dict[uuid.UUID, tuple[int, int]] = {}


def _note_traffic(scan_id: uuid.UUID, client: ScopedHttpClient) -> None:
    _TRAFFIC[scan_id] = (client.request_count, sum(1 for r in client.records if not r.allowed))


# The mask of a run's own client, kept for as long as the run can still fail:
# what a failure says may name an address, and an address may carry a
# credential (an API key in the query, a login sent by GET). The scan's error
# and its timeline get the same mask the request log gives that address.
_MASKS: dict[uuid.UUID, Callable[[str | None], str]] = {}


def _masked(scan_id: uuid.UUID, text: str) -> str:
    """``text`` with the credentials of scan ``scan_id``'s run masked, where
    the run got as far as having a client (as it is otherwise: nothing was
    sent, and nothing of a credential can be in it)."""
    mask = _MASKS.get(scan_id)
    return mask(text) if mask is not None else text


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


def _after_zap_attack(
    entry: dict,
    client: ScopedHttpClient,
    session: AuthSession | None,
    base_url: str,
    left: list[str],
    halted: Callable[[], bool],
    attacked: zap.Active,
) -> None:
    """What is said of an active ZAP scan beside what ZAP said itself: what
    it was not handed, and — for a scan that signs in — whether the session
    was still there when it was done. An attack can end a session (a value
    written where the logout is, a lockout), and what ZAP attacked after
    that, it attacked signed out: that is not the scan the plan described."""
    # Where ZAP was sent: what a later "no longer observed" may be said of
    # (app/findings_scope.py) — it walked nothing beside.
    entry["attacked"] = sorted({urlsplit(seed.url).path or "/" for seed in attacked.seeds})[
        : zap.MAX_SEEDS
    ]
    said = [str(entry.get("detail") or "")]
    if left:
        said.append(
            f"{len(left)} form(s) or link(s) named for what sending them does were not "
            "handed to ZAP"
        )
    if session is not None and not halted():
        before = client.relogins
        with contextlib.suppress(EgressDenied, RequestFailed, RequestBudgetExhausted):
            client.get(session.spec.logged_in_url or base_url)
        if client.relogins > before or client.session_state == "lost":
            why = (
                "the scan's session did not survive ZAP's active scan: what ZAP attacked "
                "after it ended, it attacked signed out"
            )
            said.append(why)
            entry.setdefault("incomplete", why)
            entry["partial"] = True
    entry["detail"] = "; ".join(part for part in said if part)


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
# An engine is not started for less of the run's time than this.
MIN_ENGINE_SECONDS = 30
# How a stage that was not run says the target had stopped answering, and how
# many stages in a row may find it so before the run stops asking.
NOT_ANSWERING = "the target was not answering"
# …and that it was not run because the target takes no connection without a
# client certificate, which an engine cannot be given.
ENGINE_NEEDS_CERTIFICATE = (
    "this target's connections present a client certificate, and an engine cannot be "
    "given one: without it an engine would test something else than this scan does"
)
SILENT_STAGES_END_THE_RUN = 3
_NOT_IN_A_PATH = re.compile(r"[\x00-\x20\x7f\x85\u2028\u2029]")


def focus_paths(plan: Mapping[str, Any], sessions: Iterable[Any] = ()) -> tuple[str, ...]:
    """The paths a scan's client is held to: those of the approved functions
    of a Focus scan that stays on them (``focus_only`` in its plan), as their
    specification writes them. Empty for every other scan.

    With them, the signed-in page each of the run's accounts is checked by
    (``sessions``: their ``logged_in_url``, where it is on the target): a
    person named it in the target's sign-in settings, and the checks of a
    session read it to tell whether the session still stands."""
    scoped = plan.get("scoped_endpoints") or []
    if not plan.get("focus_only") or not scoped:
        return ()
    paths = [str(ep.get("path") or "") if isinstance(ep, dict) else str(ep) for ep in scoped]
    for session in sessions:
        checked = getattr(getattr(session, "spec", None), "logged_in_url", "") or ""
        if checked:
            paths.append(urlsplit(checked).path or "/")
    return tuple(dict.fromkeys(p for p in paths if p.startswith("/")))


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


# Pages of the crawl handed to an external engine beside the base URL.
MAX_CRAWLED_ENGINE_URLS = 20


def with_crawled(urls: list[str], crawler: Crawler | None, skip: Callable[[str], Any]) -> list[str]:
    """``urls`` (see :func:`engine_urls`) with the pages the crawl was served
    that take parameters, each as it is asked with them: an engine's
    templates that try a parameter had the base URL to try, which has none.
    A page the scan itself leaves alone (an excluded path, an address named
    for what it does) is not handed over. Within the same bound; what did
    not fit is the result's ``cut``."""
    if crawler is None:
        return urls
    added = 0
    for page in crawler.checkable():
        if not page.params:
            continue
        try:
            have = {name for name, _ in parse_qsl(urlsplit(page.url).query, keep_blank_values=True)}
        except ValueError:
            continue
        more = [name for name in page.params if name not in have]
        url = page.url
        if more:
            url += ("&" if "?" in url else "?") + "&".join(f"{quote(n, safe='')}=1" for n in more)
        if url in urls or _NOT_IN_A_PATH.search(url) or skip(url) is not None:
            continue
        if len(urls) >= MAX_ENGINE_URLS or added >= MAX_CRAWLED_ENGINE_URLS:
            if hasattr(urls, "cut"):
                urls.cut += 1
            continue
        urls.append(url)
        added += 1
    return urls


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
    write_checkpoint: Callable[[ScanCheckpoint], None] | None = None,
) -> ScanOutcome:
    """Execute a scan that has already passed the gate and been approved.
    See :func:`_run_scan`; this sees to it that what the run held open (its
    connections to the target) is closed however it ends."""
    with contextlib.ExitStack() as cleanup:
        return _run_scan(
            db,
            scan,
            write_request,
            detach=detach,
            cleanup=cleanup,
            write_checkpoint=write_checkpoint,
        )


def _run_scan(
    db: Session,
    scan: Scan,
    write_request: Callable[[ScanRequest], None] | None,
    *,
    detach: bool,
    cleanup: contextlib.ExitStack,
    write_checkpoint: Callable[[ScanCheckpoint], None] | None = None,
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
    # The plan's own rate binds Nuclei too — said again here for a plan made
    # before the planner said it.
    nuclei_rate = scan_settings.nuclei_rate(rate, tsettings.cap_engine_rate(nuclei_rate))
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
    # The network checks run among the built-in ones, through the same client.
    baseline_classes: list[TestClass] = [
        t
        for t in requested
        if t in BASELINE_TEST_CLASSES or t in NETWORK_TEST_CLASSES or t in INPUT_TEST_CLASSES
    ]
    # The second key of a port scan, as it stands now: the plan was approved
    # under the project's authorization, and runs only while it lasts.
    port_scan_allowed = bool(project.allow_port_scan)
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
    # The flow this plan walks or tests, read now with everything else: a
    # flow that is no longer what the plan was made for ends the run here,
    # before anything is sent.
    flow_run = target_flows.for_run(db, scan.plan.get("flow")) if allow_destructive else None
    learned_flow: dict | None = None
    # The target's further accounts, for the checks that ask as an account:
    # read now, with everything else the run reads, and signed in after the
    # scan's own login. A scan without those checks never touches them.
    further: list[tuple[str, int, str, AuthSession]] = []
    unusable_accounts: list[str] = []
    # The retest of one finding (app/scanning/retest_plans.py): the plan's
    # class is aimed at that finding's place and at nothing else.
    retest_of: dict = scan.plan.get("retest_of") or {}
    asks_as_accounts = (
        any(t in ACCOUNT_TEST_CLASSES for t in baseline_classes)
        or (
            # …or a class that writes to an object as another account,
            allow_destructive
            and bool(scoped)
            and DestructiveClass.API_ACCESS_CONTROL in _destructive_classes(scan)
        )
        or (
            # …or the one that sends the target's sign-in wrong sign-ins: for
            # the lowest-ranked further account, where there is one. (Not in
            # a retest: those tests take the sign-in as a whole.)
            allow_destructive
            and not retest_of
            and any(destructive.uses_the_sign_in(d) for d in _destructive_classes(scan))
        )
        or (
            # …or the probes for an AI application, one of which asks the
            # feature as a second account for what the scan's own stored
            # (scanning/ai_probes.py).
            allow_destructive and bool(scan.plan.get("ai_application"))
        )
    )
    if auth_session is not None and asks_as_accounts:
        held, unusable_accounts = target_identities.sessions(db, target)
        further = [(i.label, i.rank, target_identities.name_of(i), session) for i, session in held]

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
        products=product_catalogue.load(db),
        # What every page of a site shows alike is filed for the first page
        # only. A retest builds its own context without this: it asks about
        # one page, and "the same as the base page" must not read as fixed.
        site_wide_once=True,
        # Content discovery, as far as the plan froze it (Thorough).
        discovery=content_discovery.limits_of(scan.plan),
        # A port scan: the ports the plan lists, and for a range target the
        # range as the target has it (which is also what the policy allows).
        ports=tuple(int(p) for p in scan.plan.get("ports") or ()),
        # What the plan says of a port scan beyond the connection attempts.
        udp_ports=tuple(int(p) for p in scan.plan.get("udp_ports") or ()),
        service_probes=bool(scan.plan.get("service_probes")),
        icmp_discovery=bool(scan.plan.get("icmp_discovery")),
        network_logins=bool(scan.plan.get("network_logins")),
        network=target.base_url if target.type == TargetType.NETWORK_RANGE else "",
        # Addresses of the callback listener to hand the target, when the plan
        # has the out-of-band check and a callback address is (still) set.
        # …or lists a mutation that is handed one (graphql_mutations.py).
        oob=(
            oob_session.from_database(
                get_sessionmaker(),
                halted=halted_now,
                # What each address was for is written down, masked as this
                # run's log is, so that a callback after the run still
                # belongs to its probe (app/oast/late.py).
                target_id=target.id,
                scan_id=scan_id,
                mask=lambda text: _masked(scan_id, text),
            )
            if TestClass.OUT_OF_BAND in baseline_classes
            or graphql_mutations.lists(scan.plan.get("graphql_mutations"), graphql_mutations.FETCH)
            else None
        ),
        # The GraphQL schema a person kept with the target as a file, for an
        # endpoint that gives none (app/specs/graphql_sdl.py).
        graphql_schema=(
            graphql_sdl.stored_for(db, target.id) if TestClass.GRAPHQL in baseline_classes else None
        ),
        # The mutations this plan lists by name, and the pages read again for
        # what one of them stored. Without the destructive authorization the
        # transport sends none of them, whatever the plan says.
        graphql_listed=dict(scan.plan.get("graphql_mutations") or {}),
        # The input tests a person approved with this plan (app/scanning/input_tests.py).
        input_tests=dict(scan.plan.get("input_tests") or {}),
        # How far the site is crawled as each account by the checks that ask
        # as one: the plan's own crawl caps.
        # (A Focus scan that stays on its functions follows no links: the
        # account check asks the functions' objects and crawls nothing.)
        account_pages=(
            0
            if focus_paths(scan.plan)
            else int(scan.plan.get("crawl_max_pages", scan_settings.DEFAULTS.crawl_max_pages))
        ),
        account_depth=int(scan.plan.get("crawl_max_depth", scan_settings.DEFAULTS.crawl_max_depth)),
    )
    nuclei_templates_dir: str | None = None
    if any(t == TestClass.NUCLEI for t in engine_classes):
        try:
            nuclei_templates_dir = nuclei.resolve_templates_dir(db)
        except Exception:  # the engine then reports that it has no templates
            log.exception("could not resolve the Nuclei templates for scan %s", scan_id)
    # Read while the run still holds its connection: the values the tactics
    # send, and who orders the run's moves (the AI level, the license, the
    # month's cap). Nothing below asks the database again until the run ends.
    run_values = attack_values.load(db)
    director = ai_director.for_run(db, project.id)
    # …and the rules the target's design states, as a person approved them
    # (design/rules.py): the access checks ask them of the target exactly.
    check_ctx.design_rules.extend(design_rules.for_run(db, target.id))
    # …and, where the plan holds requests a model writes, who writes them
    # (ai/composer.py). Read now: the run holds no database connection later.
    writer = (
        ai_composer.for_run(
            db,
            project,
            max_tokens=int(scan.plan.get("model_tokens") or 0) or ai_composer.MAX_RUN_TOKENS,
        )
        if scan.plan.get("model_requests")
        else None
    )
    written: composed.Session | None = None
    if detach:
        db.commit()

    def on_request(rec: RequestRecord) -> None:
        request_log(rec)
        _touch(scan_id, sent=request_log.seq)

    def log_engine_requests(engine: str, asked: list) -> None:
        """What an engine asked the scope proxy for, into the run's request
        log under the engine's name: a request over plain HTTP as it was
        asked, a tunnel over HTTPS as ``CONNECT host:port`` — the requests
        inside one are the engine's own to count. Masked as the client's own
        requests are."""
        stage_was = request_log.check
        request_log.check = engine
        try:
            # Counted under the engine's class in this plan: the proxy sees
            # a request's method on plain HTTP only, so the class is the
            # engine's, not one read off each request.
            sent_as = impact.in_plan(engine, keys=allow_destructive, **impact.facts_of(scan.plan))
            for a in asked:
                on_request(
                    RequestRecord(
                        client.masked(a.url),
                        a.method,
                        a.allowed,
                        None,
                        list(a.reasons),
                        impact=sent_as.value,
                    )
                )
                if a.allowed:
                    client.count_sent(engine, sent_as)
        finally:
            request_log.check = stage_was

    client = ScopedHttpClient(
        ctx,
        # The target's clock, shared with whatever else this process sends
        # there meanwhile (a retest): together they keep to one rate.
        rate_limiter=target_limiter(target.id, rate, ceiling=tsettings.max_rate_per_second),
        halt_check=halted_now,
        on_record=on_request,
        auth=auth_session,
        timeout=timeout,
        user_agent=user_agent,
        max_requests=max_requests,
        # How long the run may go on sending: the plan's (0: a plan made
        # before plans had one).
        max_seconds=float(scan.plan.get("max_duration_seconds") or 0),
        # One connection carries the run's requests one after another, rather
        # than each opening (and, over HTTPS, negotiating) its own.
        keep_connections=True,
        # A Focus scan that stays on its functions is held to their paths by
        # the client too, whatever a check asks for.
        only_paths=focus_paths(
            scan.plan, [s for s in (auth_session, *(their for *_, their in further)) if s]
        ),
        **tsettings.client_options(),
    )
    cleanup.callback(client.close)
    # What the approved plan carries, and nothing above it: every request is
    # held to the impact class of whatever sends it (app/scanning/impact.py).
    client.carries = impact.of_plan(scan.plan, keys=allow_destructive)
    plan_facts = impact.facts_of(scan.plan)
    client.declares = lambda label: impact.declared_in(label, **plan_facts)
    request_log.follow = client.now_sending
    client.now_sending(request_log.check)
    # Each stage says its class in this plan and what was sent under each
    # class while it ran: live on the run's progress, stored with the scan.
    stages.account(
        client.sent_by,
        lambda key: (
            impact.in_plan(key, keys=allow_destructive, **plan_facts).value
            if key in impact.DECLARED
            else ""
        ),
    )
    # However the run ends, what it had sent is on record for the scan row.
    cleanup.callback(_note_traffic, scan_id, client)
    # Kept past the run's own end: the failure it ends in is written after.
    _MASKS[scan_id] = client.masked
    # A sign-in that needs a code a person types waits for it here: the wait
    # shows on the run's progress, and the code comes from the scan's page.
    code_seconds = float(get_settings().sign_in_code_wait_seconds)

    def code_from_person(label: str, again: bool) -> str | None:
        return code_wait.ask(
            scan_id,
            label,
            client.wait_for_code,
            code_seconds,
            lambda **state: _touch(scan_id, **state),
            again=again,
        )

    client.code_from_person = code_from_person
    if auth_session is not None:
        request_log.check = stage.LOGIN_KEY
        stages.begin(stage.LOGIN_KEY, stage.AUTH)
        _show(scan_id, {"phase": "auth", "check": "login"})
        try:
            client.prepare()
        except AuthError as e:
            # A login that could not be reached says which address it asked.
            why = client.masked(str(e))
            stages.end(stage.LOGIN_KEY, stage.FAILED, requests=client.request_count, detail=why)
            raise RuntimeError(f"authentication failed: {why}") from e
        except RequestBudgetExhausted as e:
            # Not a refused login: the run may send too little to log in at all.
            why = f"{e.reached} before the login was complete"
            stages.end(stage.LOGIN_KEY, stage.FAILED, requests=client.request_count, detail=why)
            raise RuntimeError(why) from e
        # (A halt during the login is not caught here: it ends the run as a
        # halt does anywhere, not as a failed login.)
        stages.end(
            stage.LOGIN_KEY,
            stage.DONE,
            requests=client.request_count,
            # Nothing showed that the credentials are accepted: said where the
            # login is reported, so "0 findings behind the login" is read with it.
            detail=_login_note(client),
        )

    # The accounts the run can ask as: its own, and each further one that
    # signs in. One that is refused is left out and said so — the scan is the
    # scan of its own account, and goes on.
    accounts_note: list[str] = list(unusable_accounts)
    if auth_session is not None:
        own = target_identities.own_account(target, auth_session)
        if own is not None:
            check_ctx.accounts.append(own)
        for label, rank, name, their in further:
            try:
                client.sign_in(their, label, may_ask=True)
            except AuthError as e:
                accounts_note.append(f"account '{label}' could not sign in: {str(e)[:160]}")
                continue
            except RequestBudgetExhausted as e:
                accounts_note.append(f"account '{label}' was not signed in: {e.reached}")
                break
            check_ctx.accounts.append(Account(label, rank, their, name=name))
    # Where the target's settings name a wait: a session is made now and left
    # alone, and asked whether it still stands when the run has done
    # everything else (scanning/session_lifetime.py). Nothing waits for it.
    idle_said: list[str] = []
    leaves_idle = bool(
        tsettings.idle_session_minutes
        and check_ctx.accounts
        and TestClass.SESSION_MANAGEMENT in baseline_classes
    )
    if leaves_idle:
        from app.scanning import session_lifetime

        try:
            session_lifetime.note_idle(
                client,
                target.base_url,
                check_ctx.accounts,
                tsettings.idle_session_minutes,
                said=idle_said,
            )
        except RequestBudgetExhausted as e:
            idle_said.append(f"an idle session was not left: {e.reached}")

    # Collect (finding, catalog_function_id) so Focus findings trace to their function.
    raw_pairs: list[tuple[RawFinding, uuid.UUID | None]] = []
    # The client's last request when the check now running began: what it
    # sent since is where a finding's proof is looked for.
    check_began = 0

    def keep(rf: RawFinding, func_id: uuid.UUID | None = None) -> None:
        """Take a finding of a check or a class, with its proof: what the
        check named, else the last request it made at the finding's address,
        else the page of the run's own cache it read (exchanges.py)."""
        if not rf.proof:
            recent = [ex for ex in getattr(client, "exchanges", ()) if ex.seq > check_began]
            rf.proof = exchanges.observed(recent, rf.endpoint, rf.param) or exchanges.observed(
                [
                    page.exchange
                    for page in check_ctx.pages.values()
                    if page is not None and page.exchange is not None
                ],
                rf.endpoint,
            )
        raw_pairs.append((rf, func_id))

    floor = Severity(scan.severity_floor)
    cvss_floor = _cvss_floor(scan)

    def stored_form(rf: RawFinding, func_id: uuid.UUID | None) -> NormalizedFinding:
        """A finding as the store takes it: normalized, masked, its proof cut
        to size."""
        # Every account's secrets, not the scan's own session's alone: a check
        # that asks as another account has that account's session in its
        # answers.
        scrub = getattr(client, "masked", None)
        if scrub is None and auth_session is not None:
            scrub = auth_session.scrubber()
        n = normalize(rf, str(target.id))
        if func_id is not None:
            n.extra["catalog_function_id"] = func_id
        if scrub is not None:
            # Belt-and-braces: a credential must never land in saved evidence,
            # even if a probe echoed the authenticated request back to us.
            n.evidence = scrub(n.evidence)
        # The proof is masked here, where the run's mask is: with the mask of
        # the moment each request was sent, and with the mask as it is now.
        n.proof = [
            exchanges.stored(p, scrub or exchanges.no_mask, position)
            for position, p in enumerate(rf.proof[: exchanges.MAX_PER_FINDING])
        ]
        if project.keep_screenshots:
            n.screenshot = rf.screenshot
        return n

    # What each stage found is written down as the stage ends, apart from the
    # run's own transaction (app/scanning/checkpoints.py): a run that never
    # gets to store its findings is closed out with what is there.
    save_checkpoint = (
        CheckpointWriter(scan_id, write_checkpoint, authenticated=auth_session is not None)
        if write_checkpoint is not None
        else None
    )
    checkpointed = 0

    def checkpoint(stage_key: str) -> None:
        """Write down what was found since the last checkpoint, as
        ``stage_key``'s. Never the reason a run breaks."""
        nonlocal checkpointed
        # The requests of the stage that ended, written now where the log
        # holds them a few at a time: a run killed later keeps them, as it
        # keeps what the stage found.
        flush = getattr(write_request, "flush", None)
        if callable(flush):
            try:
                flush()
            except Exception:
                log.exception("could not write the request log of scan %s", scan_id)
        fresh, checkpointed = raw_pairs[checkpointed:], len(raw_pairs)
        if save_checkpoint is None or not fresh:
            return
        try:
            save_checkpoint(
                stage_key,
                [stored_form(rf, func_id) for rf, func_id in fresh if _kept(rf, floor, cvss_floor)],
            )
        except Exception:
            log.exception("could not checkpoint stage %s of scan %s", stage_key, scan_id)

    # Requests each baseline check sent, for the per-check coverage report.
    check_requests: dict[str, int] = {}
    # Per check: why it did not run to the end ("" = it did).
    check_detail: dict[str, str] = {}
    engines_report: dict = {}
    # Per destructive class: how its stage ended, what it sent and the places
    # it attacked — its coverage entry, as a built-in check has one.
    attack_report: dict[str, dict] = {}
    # Each engine's own result, beside its coverage entry: what the entry does
    # not carry (the ids of the templates Nuclei was allowed to use).
    engine_results: dict = {}
    stopped = False
    withdrawn: list[str] = []
    interrupted = ""
    # Baseline checks that ran to the end, and those that raised.
    finished: set[str] = set()
    check_failed: set[str] = set()
    halted = False
    partial: list[str] = list(accounts_note)
    # Checks that ran to the end without seeing everything they asked for.
    unseen: list[str] = []
    # …and those that were answered, but not with the site: turned away by a
    # rate limit, an outage, or as someone who is not signed in.
    turned_away: list[str] = []
    # Is each scoped function there? Asked once, before anything is tested
    # there: a function the description names and the target does not serve
    # answers every check with its error page, and what that page lacks was
    # filed under the function. The ones that are not there are left out of
    # everything below, and the run says which.
    not_there = _functions_not_there(client, target.base_url, scoped)
    if not_there:
        scoped = [ep for ep in scoped if _path_of(ep) not in not_there]
        partial.append(_not_there_note(not_there))
    # A Focus scan stays on its functions (``focus_only`` in its plan): the
    # base address is not checked, and nothing is taken from its pages.
    focus_only = bool(scan.plan.get("focus_only")) and bool(scan.plan.get("scoped_endpoints"))
    # Scoped paths with a placeholder (``/users/{id}``), which the built-in
    # checks do not request: asked for as written, the braces are a page that
    # does not exist, and what its 404 lacks would be filed under the function.
    templated = list(
        dict.fromkeys(
            str(ep.get("path", "")) if isinstance(ep, dict) else str(ep)
            for ep in scoped
            if "{" in (str(ep.get("path", "")) if isinstance(ep, dict) else str(ep))
        )
    )
    # Per check: the addresses it was run on, beyond its own requests.
    pages_given: dict[str, list[str]] = {}
    # What became of each place the run knew, by family of tests
    # (scanning/ledger.py).
    covered = ledger.Ledger()

    # An opted-in crawl (never on a Focus scan — the planner leaves it out).
    # Every fetch is the shared page fetch through the scan's client, so the
    # crawl is scope-checked, rate-limited, budgeted and logged like a check,
    # and a page it read is not fetched again by the header-reading checks.
    crawler: Crawler | None = None
    renderer: render.Renderer | None = None
    crawl_requests = 0
    crawl_detail = ""
    # What asking the crawl's pages about parameter names came to.
    found_parameters: content_discovery.Parameters | None = None
    if scan.plan.get("crawl"):
        d = scan_settings.DEFAULTS

        def crawl_progress(pages: int) -> None:
            _touch(scan_id, pages=pages)

        if scan.plan.get("crawl_render"):
            # The crawl's pages are opened in a browser too. It is started
            # when the crawl begins, and stopped however the run ends.
            renderer = render.Renderer(
                client,
                target.base_url,
                user_agent=user_agent,
                verify_tls=not tsettings.accept_invalid_certificate,
                halt_check=halted_now,
                request_timeout=timeout,
                screenshots=project.keep_screenshots,
            )
            cleanup.callback(renderer.close)

        def script_text(url: str) -> str | None:
            """One of the target's script files, read once per run for the
            crawl and for the client-scripts check alike."""
            script = checks._script(client, url, check_ctx)
            return script.text if script is not None else None

        def rendered(url: str, routes: tuple[str, ...] = ()) -> render.Rendered | None:
            """One page as the browser shows it. A browser that breaks is the
            end of rendering, not of the crawl."""
            if renderer is None:
                return None
            try:
                return renderer.render(url, routes=routes)
            except (ScanHalted, RequestBudgetExhausted):
                raise
            except Exception as e:
                log.exception("rendering failed in scan %s", scan_id)
                renderer.stats.error = f"{type(e).__name__}: {str(e)[:200]}"
                renderer.close()
                return None

        crawler = Crawler(
            target.base_url,
            lambda url: checks._page(client, url, check_ctx),
            max_pages=int(scan.plan.get("crawl_max_pages", d.crawl_max_pages)),
            max_depth=int(scan.plan.get("crawl_max_depth", d.crawl_max_depth)),
            skip=client.would_skip,
            on_page=crawl_progress,
            render=rendered if renderer is not None else None,
            scripts=script_text,
            # Forms sent by GET it submits once each: what the plan froze,
            # held to the engine's own bound — and never one named for what
            # it does in the target's own words.
            submit_forms=min(
                int(scan.plan.get("crawl_forms", 0) or 0), discovery_forms.MAX_FORMS_SUBMITTED
            ),
            action_words=client.action_words,
        )
    # Per-page contexts: the scan's own, plus the parameter names the crawl saw
    # on that page added to its reflection and redirect probes.
    page_contexts: dict[str, checks.CheckContext] = {}

    def context_for(path: str, named: tuple[str, ...] = ()) -> checks.CheckContext:
        """The context for one page: with the parameter names the crawl saw
        on it, or — for an approved function — those its specification gives
        (``named``)."""
        found = named or (crawler.params_for(path) if crawler is not None else ())
        if not found:
            return check_ctx
        if path not in page_contexts:
            wl = check_ctx.wordlists
            page_contexts[path] = replace(
                check_ctx,  # the page cache is carried over, not copied
                # What the crawl saw this page take: the active probes ask
                # about these names, not about a list.
                found_params=tuple(found),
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

    # Reflections a browser was asked to confirm in this run.
    confirmations = 0

    def confirm_xss(rf: RawFinding, page_url: str) -> None:
        """Where the crawl rendered pages, its browser is asked whether a
        script placed in a reflecting parameter runs (xss_confirm.py). The
        finding is already on file when this is asked: a halt or a spent
        budget ends the asking, not the finding."""
        nonlocal confirmations
        if (
            renderer is None
            or not renderer.alive
            or rf.cwe != "CWE-79"
            or rf.test_class != TestClass.INPUT_REFLECTION.value
            or confirmations >= xss_confirm.MAX_FINDINGS
        ):
            return
        confirmations += 1
        try:
            xss_confirm.apply(rf, xss_confirm.confirm(renderer, page_url, rf.param))
        except (ScanHalted, RequestBudgetExhausted):
            raise
        except Exception:
            log.exception("confirming a reflection failed in scan %s", scan_id)

    # Pages the browser was asked whether their own script writes a
    # parameter as markup (dom_xss.py), in this run — and the views.
    dom_pages = 0
    dom_views = 0

    def dom_xss_of(page_url: str, found: tuple[str, ...], settled: set[str]) -> None:
        """Where the crawl rendered pages, its browser is asked about the
        parameters the crawl saw the page take and no reflection was found
        in: a halt or a spent budget ends the asking."""
        nonlocal dom_pages
        if renderer is None or not renderer.alive or dom_pages >= dom_xss.MAX_PAGES:
            return
        names = dom_xss.parameters(page_url, found, settled)
        if not names:
            return
        dom_pages += 1
        try:
            for rf in dom_xss.check(renderer, page_url, names):
                keep(rf)
        except (ScanHalted, RequestBudgetExhausted):
            raise
        except Exception:
            log.exception("asking the browser about a page's script failed in scan %s", scan_id)

    def framed_pages(urls: list[str]) -> None:
        """Where the crawl rendered pages and its browser is still there: a
        page whose answer forbids no framing is loaded in a frame of a page
        of another origin, and the browser says whether it drew
        (scanning/framing.py). A halt or a spent budget ends the asking."""
        if renderer is None or not renderer.alive:
            return
        from app.scanning import framing

        try:
            for rf in framing.check(renderer, urls, check_ctx.pages, auth_session):
                # Where the check has the missing header on file for this
                # page, what the browser saw is written into that finding.
                on_file = next((old for old, _f in raw_pairs if framing.same_place(old, rf)), None)
                if on_file is not None:
                    framing.apply(on_file, rf)
                else:
                    keep(rf)
        except (ScanHalted, RequestBudgetExhausted):
            raise
        except Exception:
            log.exception("asking the browser to frame a page failed in scan %s", scan_id)

    # Kinds of page the browser was asked whether an address can set a
    # property of every object on (prototype_pollution.py), in this run.
    prototype_pages: set[str] = set()
    # What a check says of a run beside its findings, by check: for its
    # stage's detail where nothing made it incomplete.
    said_beside: dict[str, str] = {}
    # The places the state-changing tactics of the injection probes wrote to
    # in this run (scanning/write_tactics.py): [path, what a finding there is
    # filed under], for the check's coverage.
    written_at: list[list[str]] = []
    # What the probes for an AI application did, where the target is declared
    # one and the plan sends them (scanning/ai_probes.py).
    ai_asked = ai_probes.Asked()

    def prototype_of(page_url: str) -> None:
        """Where the crawl rendered pages, its browser loads a page with a
        property for the prototype of every object in its address, and says
        whether the prototype then holds it: each kind of page once, a few a
        run. A halt or a spent budget ends the asking."""
        kind = path_template(urlsplit(page_url).path or "/")
        if (
            renderer is None
            or not renderer.alive
            or kind in prototype_pages
            or len(prototype_pages) >= prototype_pollution.MAX_PAGES
        ):
            return
        prototype_pages.add(kind)
        try:
            for rf in prototype_pollution.check_client(renderer, page_url):
                keep(rf)
        except (ScanHalted, RequestBudgetExhausted):
            raise
        except Exception:
            log.exception("asking the browser about a page's prototype failed in scan %s", scan_id)

    def dom_xss_of_views() -> None:
        """…and about the views an application drawn in the browser keeps in
        the fragment: each with the parameters it was seen to hand on to the
        application's own API."""
        nonlocal dom_views
        if renderer is None or crawler is None:
            return
        for page_url, route, name in dom_xss.views_to_ask(crawler.views):
            if not renderer.alive:
                return
            if client.would_skip(page_url) is not None:
                continue
            dom_views += 1
            try:
                for rf in dom_xss.check_view(renderer, page_url, route, name):
                    keep(rf)
            except (ScanHalted, RequestBudgetExhausted):
                raise
            except Exception:
                log.exception("asking the browser about a view failed in scan %s", scan_id)

    def run_baseline(tc: TestClass) -> None:
        given = pages_given.setdefault(tc.value, [])
        base_ctx = context_for(urlsplit(target.base_url).path or "/")
        # A Focus scan asks its functions and not the page above them — but
        # for a check of the host as a whole, which a person put in its plan
        # by name (planner.build_plan leaves the others out).
        if not focus_only or tc in checks.HOST_LEVEL_CHECKS:
            for rf in checks.iter_check(tc, client, target.base_url, base_ctx):
                keep(rf)
                confirm_xss(rf, target.base_url)
            if tc == TestClass.INPUT_REFLECTION:
                # The landing page, where a single-page application reads its
                # address, is the first page asked whether its script lets the
                # address set a property of every object.
                prototype_of(target.base_url)
        if tc in checks.HOST_LEVEL_CHECKS:
            return  # host-wide probes: nothing new to ask per endpoint
        if not focus_only:
            given.append(target.base_url)
        for ep in scoped:
            path = ep.get("path", "") if isinstance(ep, dict) else str(ep)
            if "{" in path:
                continue  # a placeholder is not an address (see ``templated``)
            fid = ep.get("function_id") if isinstance(ep, dict) else None
            url = target.base_url.rstrip("/") + "/" + path.lstrip("/")
            func_id = uuid.UUID(fid) if fid else None
            given.append(url)
            # The names the specification gives the function are probed there.
            spec_ctx = context_for("function:" + path, focus.query_names(ep))
            for rf in checks.iter_check(tc, client, url, spec_ctx):
                keep(rf, func_id)
        # Pages the crawl discovered: checked like scoped endpoints, with no
        # function to trace to.
        for page in crawler.checkable() if crawler is not None else ():
            given.append(page.url)
            reflected: set[str] = set()
            for rf in checks.iter_check(tc, client, page.url, context_for(page.key or page.path)):
                keep(rf)
                confirm_xss(rf, page.url)
                if rf.cwe == "CWE-79":
                    reflected.add(rf.param)
            if tc == TestClass.INPUT_REFLECTION:
                # …and what the server does not write back, the page's own
                # script may: asked of the browser, where there is one.
                dom_xss_of(page.url, tuple(page.params), reflected)
                # …as is whether its script lets the address set a property
                # of every object (scanning/prototype_pollution.py).
                prototype_of(page.url)
        if tc == TestClass.INPUT_REFLECTION:
            dom_xss_of_views()
        if tc == TestClass.SECURITY_HEADERS:
            framed_pages(given)
        if tc == TestClass.OPEN_REDIRECT and crawler is not None:
            # An address that sent the visitor elsewhere is no page, so the
            # loop above never came to it — and it is the first to ask
            # whether a parameter decides where. Its own parameters, not
            # the list's: it is known to take them.
            for page in crawler.redirecting[:MAX_REDIRECTING_ASKED]:
                given.append(page.url)
                own = replace(
                    check_ctx,
                    found_params=tuple(page.params),
                    wordlists=replace(check_ctx.wordlists, redirect_params=tuple(page.params)),
                )
                for rf in checks.iter_check(tc, client, page.url, own):
                    keep(rf)
        if tc in place_probes.CHECKS:
            # …and the places the check did not reach by asking about query
            # parameters: the path, a few request headers, the cookies the
            # application set (scanning/place_probes.py).
            asked_of, left_out = place_probes.considered(
                places_of_run(), client, family=tc.value, hints=rank_hints
            )
            for place, why in left_out:
                covered.say(tc.value, place, ledger.NOT_SENT, why)
            covered.expect(tc.value, asked_of)
            learn()
            asked_of = [
                asked_of[i]
                for i in director.order(
                    tc.value,
                    ai_director.READ_ONLY,
                    [p.shape() for p in asked_of],
                    notes.document(),
                    client.budget_left,
                )
            ]
            for place in asked_of:
                sent_before, reported = client.request_count, False
                for rf in place_probes.run(tc, client, place, check_ctx, of_run=tactic_run):
                    keep(rf, uuid.UUID(place.function_id) if place.function_id else None)
                    reported = True
                covered.say(
                    tc.value,
                    place,
                    ledger.FINDING
                    if reported
                    else ledger.CLEAN
                    if client.request_count > sent_before
                    else ledger.CUT_SHORT,
                )
            if asked_of:
                given.extend(dict.fromkeys(pl.url for pl in asked_of))
        if (
            tc == write_tactics.FAMILY
            and allow_destructive
            and write_tactics.planned([tc], _destructive_classes(scan))
        ):
            # …and, with both keys, the bodies of requests that change
            # something: a form's fields, a JSON or an XML body, a function
            # a person marked as taking a prompt (scanning/write_tactics.py).
            written = write_tactics.choose(
                client,
                target.base_url,
                pages=[url for url, _func_id in attack_pages()],
                functions=api_functions,
                seen_bodies=crawler.seen_bodies if crawler is not None else (),
                seen_fields=[p for p in places_of_run() if p.source == places.BROWSER],
                hints=rank_hints,
            )
            for place, why in written.left:
                covered.say(tc.value, place, ledger.NOT_SENT, why)
            covered.expect(tc.value, written.places)
            try:
                sent_before = client.request_count
                for place, found_there in write_tactics.run(tactic_run, written):
                    for rf in found_there:
                        keep(rf, uuid.UUID(place.function_id) if place.function_id else None)
                    covered.say(
                        tc.value,
                        place,
                        ledger.FINDING
                        if found_there
                        else ledger.CLEAN
                        if client.request_count > sent_before
                        else ledger.CUT_SHORT,
                    )
                    if client.request_count > sent_before:
                        # Written to: what a later reading of this run's
                        # coverage takes for "asked about again".
                        written_at.append([place.path, write_tactics.param_of(place)])
                    sent_before = client.request_count
                if scan.plan.get("ai_application") and tsettings.ai_application:
                    # A target a person declared an AI application, in a
                    # plan that says so: its functions marked as taking a
                    # prompt are asked the probes for one beside the canary
                    # (scanning/ai_probes.py).
                    for place, found_there in ai_probes.run(
                        tactic_run, written.places, api_functions, target.base_url, ai_asked
                    ):
                        for rf in found_there:
                            keep(rf, uuid.UUID(place.function_id) if place.function_id else None)
                        if found_there:
                            covered.say(tc.value, place, ledger.FINDING)
                    written_at.extend(ai_asked.written)
                for rf in write_tactics.finish(tactic_run, written):
                    keep(rf)
            finally:
                # What these tactics say beside their findings: a function
                # sent back what it held, or one that could not be.
                said_beside[tc.value] = write_tactics.said(client)
        if tc == TestClass.INPUT_REFLECTION and renderer is not None and writer is None:
            # The browser was kept for this check; nothing after it needs one
            # — but a model's request whose oracle is the browser itself.
            renderer.close()
        if tc == TestClass.OUT_OF_BAND:
            # The last probe is given its time to be answered, once per run.
            for rf in active_probes.settle(check_ctx):
                keep(rf)

    def attack_pages() -> Iterator[tuple[str, uuid.UUID | None]]:
        """The addresses a destructive class is given, as the built-in checks
        are: the base URL, each approved function, each page the crawl found.
        A Focus scan gives it its functions and nothing else: not the base
        address, whose forms and links are no part of what was approved."""
        if not focus_only and not retest_of:
            yield target.base_url, None
        for ep in scoped:
            path = ep.get("path", "") if isinstance(ep, dict) else str(ep)
            if "{" in path:
                continue  # a placeholder is not an address (see ``templated``)
            fid = ep.get("function_id") if isinstance(ep, dict) else None
            yield (
                target.base_url.rstrip("/") + "/" + path.lstrip("/"),
                uuid.UUID(fid) if fid else None,
            )
        for page in crawler.checkable() if crawler is not None else ():
            yield page.url, None
        # …and, in a round of a pentest that does not crawl, the pages an
        # earlier round was served (the plan's own list, vetted when it was
        # made; the transport refuses what is not the target's all the same).
        for page in scan.plan.get("pages") or [] if crawler is None else ():
            if isinstance(page, dict) and isinstance(page.get("url"), str):
                yield page["url"], None

    # The functions a scoped scan attacks as an API's (scanning/api_attacks.py).
    api_functions = api_attacks.functions_of(scoped)
    # …and those handed to the checks that ask as an account alone, in a plan
    # scoped to none (a round of a pentest): nothing attacks these.
    check_ctx.functions.extend(
        api_functions or api_attacks.functions_of(scan.plan.get("account_functions") or [])
    )
    # The functions a person marked as only reading, though they are sent by
    # POST: the one POST a scan without both keys sends (decided one function
    # at a time, in the Function Catalog).
    client.reads_only = tuple(api_attacks.reads_only_addresses(api_functions, target.base_url))

    # What the tactics of this run are handed, and what they learn
    # (scanning/tactics.py): the keys the run holds, and its facts.
    attack_state = attacks.state_of(client)
    attack_state.values = run_values
    # A Focus scan guesses at no sign-in page: the functions approved for it
    # are what it tests (attacks.check_brute_force reads this).
    if focus_only or retest_of:
        attack_state.looked_for_logins = True
    aim = retest_of.get("aim") if isinstance(retest_of.get("aim"), dict) else None
    if aim and aim.get("path"):
        # Nothing but the finding's place is any class's to attack.
        attack_state.aim = (
            endpoint_identity(str(aim["path"]), keep_query=False),
            str(aim.get("name") or ""),
        )
    # What the project's Rules of Engagement allow beside both keys.
    attack_state.proof_allowed = allow_destructive and bool(project.allow_proof)
    attack_state.filters_in_scope = allow_destructive and bool(project.filters_in_scope)
    # The callback listener, for the files the upload class hands the target.
    attack_state.oob = check_ctx.oob if allow_destructive else None
    # Which of the run's allowed moves comes first: the engine's own order,
    # or — where the AI level says so — a model's (ai/director.py).
    director.masks_with(client.masked)
    if writer is not None:
        writer.masks_with(client.masked)
    tactic_run = tactics.Run(
        client,
        check_ctx,
        both_keys=allow_destructive,
        proof_allowed=attack_state.proof_allowed,
        filters_in_scope=attack_state.filters_in_scope,
        values=run_values,
    )
    # Which place a family is tried at first, by what it is called and what
    # was seen there (scanning/ranking.py), with the run's own probe lists.
    rank_hints = ranking.Hints.of(check_ctx.wordlists, check_ctx.design_rules)
    # Every place of the target a value can be put in, as this run knows
    # them (scanning/places.py): filled once, from what the run has by then.
    run_places = places.Places()
    places_filled = False

    def places_of_run() -> places.Places:
        """The run's places: the parameters and the path of each address the
        crawl read and of the base URL, the cookies their answers set that
        are not the session, the request headers of a few of them, and the
        parameters of each approved function that is read."""
        nonlocal places_filled
        if places_filled:
            return run_places
        places_filled = True
        # A Focus scan's places are its functions': the base address above
        # them is no part of what was approved.
        addresses: list[tuple[str, tuple[str, ...]]] = (
            [] if focus_only or retest_of else [(target.base_url, ())]
        )
        if crawler is not None:
            addresses += [(pg.url, tuple(pg.params)) for pg in crawler.checkable()]
            # An address that sent the visitor elsewhere is no page, and its
            # parameters are the first to ask whether one decides where.
            addresses += [(pg.url, tuple(pg.params)) for pg in crawler.redirecting]
        for page in scan.plan.get("pages") or [] if crawler is None else ():
            if isinstance(page, dict) and isinstance(page.get("url"), str):
                named = page.get("params")
                addresses.append(
                    (page["url"], tuple(str(n) for n in named) if isinstance(named, list) else ())
                )
        # A cookie the session holds is the session's, whatever it is named.
        session_cookies = list(auth_session.cookies()) if auth_session is not None else []
        with_headers = 0
        kinds_of_page: set[str] = set()
        for url, names in addresses:
            run_places.extend(places.of_address(url, names=names))
            run_places.extend(places.of_path(url))
            answer = check_ctx.pages.get(url)
            if answer is None and retest_of:
                # A retest runs no check that would have read the page: it is
                # read here, for the cookies it sets.
                try:
                    answer = check_ctx.pages[url] = client.get(url)
                except (EgressDenied, RequestFailed):
                    answer = None
            if answer is not None:
                run_places.extend(
                    places.of_cookies(
                        url, answer.headers.get("set-cookie", ""), session_names=session_cookies
                    )
                )
            kind = path_template(urlsplit(url).path or "/")
            if with_headers < place_probes.MAX_HEADER_ADDRESSES and kind not in kinds_of_page:
                kinds_of_page.add(kind)
                with_headers += 1
                run_places.extend(places.of_headers(url, user_agent=user_agent))
        for function in api_functions:
            run_places.extend(places.of_function(function, target.base_url, api_attacks.sample))
            run_places.extend(api_attacks.read_only_places(function, target.base_url))
        # What a page's script tried to send: its fields. Never asked about
        # by a check that reads; attacked, with both keys, by the classes
        # that attack a place of any kind.
        for method, url, ctype, body, page_url in crawler.seen_bodies if crawler else ():
            run_places.extend(places.of_body(method, url, ctype, body, page=page_url))
        return run_places

    # The run's notes (scanning/facts.py), and the follow-ups it took
    # (scanning/followups.py): (rule, place) pairs.
    notes = facts.Notes()
    followed: set[tuple[str, str]] = set()
    # Per (class, place): the facts that pointed the class at it.
    led_there: dict[tuple[str, tuple[str, str, str, str]], str] = {}

    def learn() -> None:
        """Take in what the tactics and the classes have learned so far."""
        notes.take(tactic_run.facts)
        for kind, value, where in attack_state.learned:
            notes.add(kind, value, where, "attack class")

    def where_a_fact_points(kind: str, wanted: str) -> set[str]:
        """The places the run's facts of ``kind`` were seen at, as a place
        is named in a fact."""
        return {f.place for f in notes.of(kind) if f.place and wanted in f.value}

    def attack_places(dc: DestructiveClass | None = None) -> list[places.Place]:
        """The places beyond forms and links that the two-key classes
        attack: first those a fact of this run points at — a follow-up: the
        place where a database complained is where the SQL class begins —
        then a field of a body a script sends, the path, the cookies, the
        headers."""
        order = {
            places.JSON: 0, places.FORM: 0, places.PATH: 1, places.COOKIE: 2, places.HEADER: 3,
        }  # fmt: skip
        learn()
        pointed: set[str] = set()
        rule = ""
        if dc == DestructiveClass.ACTIVE_SQL_INJECTION:
            pointed, rule = where_a_fact_points(facts.DATABASE, ""), "sql_at_the_error"
        elif dc == DestructiveClass.COMMAND_INJECTION:
            pointed = {
                f.place for f in notes.of(facts.EVALUATES) if f.place and "operator" not in f.value
            }
            rule = "command_where_a_value_is_run"

        def named(p: places.Place) -> str:
            method, path, kind, name = p.key
            return f"{method} {path} ({kind} {name})"

        found = [
            p
            for p in places_of_run()
            if p.kind in order and (p.kind != places.FORM or p.source == places.BROWSER)
        ]
        first = [p for p in found if named(p) in pointed]
        followed.update((rule, named(p)) for p in first)
        for p in first:
            led_there[(dc.value if dc else "", p.key)] = "; ".join(
                f"{f.kind}: {f.value}" for f in notes if f.place == named(p)
            )
        rest = sorted((p for p in found if named(p) not in pointed), key=lambda p: order[p.kind])
        if dc is not None:
            # Of those, first the places whose name or kind of value suggests
            # this class, and last those a marker changed nothing at
            # (scanning/ranking.py). None is left out.
            rest = ranking.ordered(
                dc.value, rest, rank_hints, inert=lambda p: p.key in tactic_run.inert
            )
        if dc is not None:
            # What a follow-up points at stays first; of the rest, which
            # comes first is the director's to say.
            rest = [
                rest[i]
                for i in director.order(
                    dc.value,
                    ai_director.BOTH_KEYS,
                    [p.shape() for p in rest],
                    notes.document(),
                    client.budget_left,
                )
            ]
        return [*first, *rest]

    def answers_for(tc: TestClass, before: int) -> list[RequestRecord]:
        """Every answer the check went by: the requests it sent, and the pages
        it was run on that an earlier check or the crawl had already fetched —
        the header-reading checks share one fetch of a page, and the one that
        read a 503 from the cache has looked at as little as the one that was
        sent it."""
        sent = list(client.records[before:])
        asked = {r.url for r in sent}
        for url in pages_given.get(tc.value, ()):
            page = check_ctx.pages.get(url)
            if page is not None and url not in asked:
                sent.append(RequestRecord(url, "GET", True, page.status))
        return sent

    # A limit of the run that ends everything after it — the request budget,
    # the time limit, a target that stays silent — and how the stages that
    # were not run for it say so.
    budget_spent = False
    spent_why = ""
    silent_stages = 0

    def limit_met(e: RequestBudgetExhausted) -> str:
        """Note a limit the run met while it was asking, and say how the
        stage that met it ended. A final one ends every later stage too; a
        target that stopped answering ends this one, and the next asks."""
        nonlocal budget_spent, spent_why
        if e.final:
            budget_spent = True
            spent_why = (
                e.reached
                if isinstance(e, TimeLimitReached | TargetNotAnswering | SessionGone)
                else "the request budget was reached"
            )
        if e.reached not in partial:
            partial.append(e.reached)
        return f"stopped — {e.reached}"

    def target_silent() -> bool:
        """Whether the target stopped answering and, asked once more, still
        does not: the stage about to start is then not run. Three stages in a
        row that find it so, and the rest of the run stops asking."""
        nonlocal budget_spent, spent_why, silent_stages
        if budget_spent:
            return False
        try:
            answers = client.answering(target.base_url)
        except RequestBudgetExhausted as e:
            limit_met(e)
            return False
        if answers:
            silent_stages = 0
            return False
        silent_stages += 1
        if NOT_ANSWERING not in partial:
            partial.append(NOT_ANSWERING)
        if silent_stages >= SILENT_STAGES_END_THE_RUN:
            budget_spent, spent_why = True, NOT_ANSWERING
        return True

    def left_by_engines(url: str) -> str | None:
        """Why an address is not handed to the external engines (None: it
        is). The list is one for every engine of the run, so it is the list
        of whichever of them may do least: an address named for what it does
        is handed over only where each engine that runs declared a write for
        this plan — whatever check happened to send last."""
        least = min(
            (tc.value for tc in engine_classes),
            key=lambda name: impact.ORDER.index(
                impact.in_plan(name, keys=allow_destructive, **plan_facts)
            ),
            default="",
        )
        stage_was = request_log.check
        request_log.check = least
        try:
            return client.would_skip(url)
        finally:
            request_log.check = stage_was

    def engine_not_run() -> str:
        """Why an engine is not started ("" = it is)."""
        if budget_spent:
            return spent_why
        left = client.seconds_left
        if left is not None and left < MIN_ENGINE_SECONDS:
            return limit_met(TimeLimitReached(client.max_seconds)).removeprefix("stopped — ")
        if client.own_certificate() is not None:
            # An engine makes its own TLS connections, and the scope proxy it
            # runs behind cannot present a certificate for it.
            return ENGINE_NEEDS_CERTIFICATE
        return NOT_ANSWERING if target_silent() else ""

    try:
        if crawler is not None:
            request_log.check = stage.CRAWL_KEY
            stages.begin(stage.CRAWL_KEY, stage.CRAWL)
            _show(scan_id, {"phase": "crawl", "pages": 0})
            before = client.request_count
            crawl_state = stage.DONE
            try:
                if renderer is not None:
                    try:
                        renderer.start()
                    except render.RenderUnavailable as e:
                        renderer.stats.error = str(e)
                        crawler._render = None
                crawler.run()
                if check_ctx.discovery.param_pages:
                    # The pages that take parameters are asked which more
                    # they read: a name found joins that page's parameters,
                    # before any check asks about them.
                    found_parameters = content_discovery.find_parameters(
                        crawler.taking_parameters(),
                        lambda url: checks._safe_get(client, url),
                        check_ctx.wordlists.param_names,
                        check_ctx.discovery,
                        client.would_skip,
                        max_per_page=MAX_PARAMS_PER_PAGE,
                    )
            except RequestBudgetExhausted as e:
                crawl_state = stage.STOPPED
                crawl_detail = limit_met(e)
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
                if renderer is not None:
                    # The browser is not kept past the crawl — unless the
                    # reflection check is still to come, which asks it whether
                    # what it finds runs.
                    if TestClass.INPUT_REFLECTION in baseline_classes and not budget_spent:
                        renderer.refresh()
                    else:
                        renderer.close()
                    crawl_detail = "; ".join(p for p in (crawl_detail, renderer.stats.note()) if p)
                    if crawler.seen_api.calls:
                        # What a person can send to the Function Catalog.
                        crawl_detail += (
                            f"; {len(crawler.seen_api.calls)} call(s) of the pages' scripts to "
                            "the application's own API kept by their shape (no values)"
                        )
                        # …and those of them that only read are asked about
                        # in this run, by the checks that ask as an account
                        # and send nothing but GET (the object-access check):
                        # what a page's own script asked for while the scan
                        # watched, the scan may ask for again.
                        known = {(f.method, f.path) for f in check_ctx.functions}
                        check_ctx.functions.extend(
                            f
                            for f in api_attacks.functions_of(
                                seen_api.read_functions(crawler.seen_api, target.base_url)
                            )
                            if (f.method, f.path) not in known
                        )
                    if renderer.stats.error:
                        partial.append("the crawl's pages were not all rendered in a browser")
                if found_parameters is not None and found_parameters.pages:
                    crawl_detail = "; ".join(
                        p for p in (crawl_detail, found_parameters.sentence()) if p
                    )
                if crawler.mined_queued:
                    crawl_detail = "; ".join(
                        p
                        for p in (
                            crawl_detail,
                            f"{crawler.mined_queued} address(es) the pages' scripts name were "
                            "asked for like links",
                        )
                        if p
                    )
                stages.end(
                    stage.CRAWL_KEY, crawl_state, requests=crawl_requests, detail=crawl_detail
                )
                # Logout links it left alone: where a session of its own is
                # signed out by the session checks.
                check_ctx.logout_links.extend(crawler.logout_links)
        for tc in baseline_classes:
            silent = target_silent()
            if budget_spent or silent:
                check_requests[tc.value] = 0
                check_detail[tc.value] = f"not run — {spent_why if budget_spent else NOT_ANSWERING}"
                stages.skip(tc.value, check_detail[tc.value])
                continue
            if tc in NETWORK_TEST_CLASSES and not port_scan_allowed:
                check_requests[tc.value] = 0
                check_detail[tc.value] = "not run — the project no longer authorizes a port scan"
                stages.skip(tc.value, check_detail[tc.value])
                partial.append("the project no longer authorizes a port scan")
                continue
            if above_plan := _not_carried(client, tc.value):
                check_requests[tc.value] = 0
                check_detail[tc.value] = above_plan
                stages.skip(tc.value, above_plan)
                partial.append(f"{tc.value}: its impact class is not one the plan carries")
                continue
            request_log.check = tc.value
            check_began = getattr(client, "exchange_seq", 0)
            stages.begin(tc.value, stage.CHECK)
            _show(scan_id, {"phase": "checks", "check": tc.value})
            before = client.request_count
            gaps_before = len(check_ctx.gaps)
            limits_before = len(check_ctx.limits)
            if tc == TestClass.INPUT_VALIDATION and (
                (allow_destructive and input_tests.script_forms_of(check_ctx.input_tests))
                or input_tests.asks_browser(check_ctx.input_tests)
            ):
                # Forms a page's script sends, and rules only a page's script
                # knows: a browser to see what the script sends, and what it
                # refuses (it sends none of it), for this check alone. One
                # that does not start costs those tests, which then say so,
                # and nothing else.
                form_browser = render.Renderer(
                    client,
                    target.base_url,
                    user_agent=user_agent,
                    verify_tls=not tsettings.accept_invalid_certificate,
                    halt_check=halted_now,
                    request_timeout=timeout,
                    screenshots=project.keep_screenshots,
                )
                cleanup.callback(form_browser.close)
                try:
                    form_browser.start()
                    check_ctx.browser.append(form_browser)
                except render.RenderUnavailable as e:
                    check_ctx.gaps.append(
                        "forms a page's script sends, and rules only a page's script "
                        f"knows, were not tested: the scan's browser did not start ({str(e)[:200]})"
                    )
            drawing: render.Renderer | None = None
            if (
                tc == TestClass.GRAPHQL
                and allow_destructive
                and graphql_mutations.lists(check_ctx.graphql_listed, graphql_mutations.STORED)
                and render.available()
            ):
                # A value a mutation stored is looked for on the pages as a
                # visitor's browser draws them: a browser for this check
                # alone. One that does not start costs that look, which then
                # says so, and nothing else.
                drawing = render.Renderer(
                    client,
                    target.base_url,
                    user_agent=user_agent,
                    verify_tls=not tsettings.accept_invalid_certificate,
                    halt_check=halted_now,
                    request_timeout=timeout,
                )
                cleanup.callback(drawing.close)
                try:
                    drawing.start()
                    check_ctx.browser.insert(0, drawing)
                except render.RenderUnavailable:
                    drawing = None
            try:
                run_baseline(tc)
                finished.add(tc.value)
                # Ran to its end — but did it see what it asked for?
                lost = [
                    *_not_answered(client.records[before:], tc in checks.SILENCE_IS_AN_ANSWER),
                    *(x for x in check_ctx.gaps[gaps_before:] if x),
                ]
                # …and was what it saw the site?
                away = _turned_away(
                    answers_for(tc, before),
                    auth_session is not None,
                    set(pages_given.get(tc.value, ())),
                )
                # …and was there, on this target as it is set up, anything it
                # could not ask at all? The check is then not complete — but
                # nothing was refused, and the run is not cut short by it.
                limited = [x for x in check_ctx.limits[limits_before:] if x]
                if lost or away or limited:
                    check_detail[tc.value] = "Incomplete — " + "; ".join((*lost, *away, *limited))
                    if lost:
                        unseen.append(tc.value)
                    if away:
                        turned_away.append(tc.value)
            except RequestBudgetExhausted as e:
                check_detail[tc.value] = limit_met(e)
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
                if drawing is not None:
                    if drawing in check_ctx.browser:
                        check_ctx.browser.remove(drawing)
                    drawing.close()
                check_requests[tc.value] = client.request_count - before
                stages.end(
                    tc.value,
                    stage.check_state(
                        failed=tc.value in check_failed, detail=check_detail.get(tc.value, "")
                    ),
                    requests=check_requests[tc.value],
                    detail="; ".join(
                        said
                        for said in (check_detail.get(tc.value, ""), said_beside.get(tc.value, ""))
                        if said
                    )
                    or ("" if tc in checks.HOST_LEVEL_CHECKS else _templated_note(templated)),
                )
                checkpoint(tc.value)

        if unseen:
            partial.append(
                "requests were refused or went unanswered in: " + ", ".join(sorted(unseen))
            )
        if turned_away:
            partial.append(
                "the target turned requests away (rate limit, outage or no session) in: "
                + ", ".join(sorted(turned_away))
            )
        if client.session_was_lost:
            # Lost and not established again, or only later: either way part
            # of the run was sent without the session it was meant to carry.
            partial.append(client.session_note)
        elif client.session_unstable:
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
        zap_attack: zap.Active | None = None
        zap_left: list[str] = []
        if scan.plan.get("zap_active") and TestClass.ZAP in engine_classes and allow_destructive:
            # What ZAP is handed to attack: the pages of this run and what
            # each offers, by the rules the attack classes keep, and each
            # approved function. Read by the scan's own client, now — ZAP
            # itself finds nothing.
            pages = [url for url, _fid in attack_pages()]
            pages += engine_urls(target.base_url, scoped, tsettings.excluded_paths)
            # Read for ZAP, and so under ZAP's name: what it may be handed
            # is decided by what ZAP declared for this plan, not by whatever
            # check sent last.
            stage_was = request_log.check
            request_log.check = TestClass.ZAP.value
            try:
                requests_to_attack, zap_left = attacks.requests_of(
                    client, list(dict.fromkeys(pages)), zap.MAX_SEEDS
                )
            finally:
                request_log.check = stage_was
            zap_attack = zap.Active(
                tuple(zap.Seed(m, u, b) for m, u, b in requests_to_attack),
                stored_xss=bool(scan.plan.get("zap_active_stored_xss")),
            )

        # What runs after the engines: the classes that need both keys.
        more_follows = allow_destructive and bool(_destructive_classes(scan))

        def engine_budget() -> int | None:
            return engine_share(
                client.budget_left,
                int(scan.plan.get("estimated_requests") or 0),
                client.sent,
                more_follows=more_follows,
            )

        engine_raw, engines_report = _run_engines(
            # (An engine whose class the plan does not carry is not started:
            # the scope proxy holds an engine to scope, not to a class.)
            [tc for tc in engine_classes if not _not_carried(client, tc.value)],
            target.base_url,
            ctx,
            nuclei_templates_dir,
            scan.id,
            zap_active=zap_attack,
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
            # external engines as well as to the built-in checks — and the
            # pages its crawl found that take parameters.
            urls=with_crawled(
                engine_urls(target.base_url, scoped, tsettings.excluded_paths),
                crawler,
                left_by_engines,
            ),
            zap_timeout=int(
                scan.plan.get("zap_timeout_seconds", scan_settings.DEFAULTS.zap_timeout_seconds)
            ),
            zap_rate=zap_rate_for(rate),
            # ZAP is told which paths to leave alone and how to name itself.
            excluded_paths=tsettings.excluded_paths,
            user_agent=user_agent,
            stages=stages,
            # The plan's request timeout and the profile's floor bind the
            # engines as they bind the built-in checks.
            request_timeout=timeout,
            severity_floor=Severity(scan.severity_floor),
            auth=auth_session,
            results=engine_results,
            # The run's request budget, its request log: an engine's traffic
            # is the run's traffic.
            budget_left=engine_budget,
            spent=client.count_external,
            record=log_engine_requests,
            # …and so are its limits: the time that is left, a target that
            # no longer answers.
            not_run=engine_not_run,
            seconds_left=lambda: client.seconds_left,
        )
        for engine_tc in engine_classes:
            if above_plan := _not_carried(client, engine_tc.value):
                engines_report[engine_tc.value] = {
                    "available": True,
                    "findings": 0,
                    "detail": above_plan,
                }
                stages.skip(engine_tc.value, above_plan)
                partial.append(f"{engine_tc.value}: its impact class is not one the plan carries")
        if zap_attack is not None and TestClass.ZAP.value in engines_report:
            # A pause ZAP reported is asked again by the scan's own client:
            # what is not there twice was a slow answer, and is not filed.
            engine_raw, not_filed = zap.reask(client, engine_raw)
            if not_filed:
                entry = engines_report[TestClass.ZAP.value]
                entry["noted"] = [*entry.get("noted", []), *not_filed]
                entry["findings"] = max(0, int(entry.get("findings", 0)) - len(not_filed))
        for rf in engine_raw:
            raw_pairs.append((rf, None))
        if engine_classes:
            checkpoint("+".join(tc.value for tc in engine_classes))
        if zap_attack is not None and TestClass.ZAP.value in engines_report:
            _after_zap_attack(
                engines_report[TestClass.ZAP.value],
                client,
                auth_session,
                target.base_url,
                zap_left,
                halted_now,
                zap_attack,
            )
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
                if not destructive.is_implemented(dc):
                    # A stub sends nothing: shown as what it is, not as a
                    # class that ran and found the target clean.
                    stages.skip(dc.value, destructive.NOT_IMPLEMENTED)
                    attack_report[dc.value] = {
                        "available": False,
                        "requests": 0,
                        "detail": destructive.NOT_IMPLEMENTED,
                    }
                    continue
                silent = target_silent()
                if budget_spent or silent or _not_carried(client, dc.value):
                    not_run = _not_carried(client, dc.value) or (
                        f"not run — {spent_why if budget_spent else NOT_ANSWERING}"
                    )
                    stages.skip(dc.value, not_run)
                    attack_report[dc.value] = {
                        "available": True,
                        "requests": 0,
                        "detail": not_run,
                    }
                    continue
                request_log.check = dc.value
                check_began = getattr(client, "exchange_seq", 0)
                stages.begin(dc.value, stage.DESTRUCTIVE)
                _show(scan_id, {"phase": "destructive", "check": dc.value})
                before = client.request_count
                dc_state, dc_detail = stage.DONE, ""
                try:
                    if dc in destructive.FLOW_ONLY:
                        # The one flow this plan was made for, walked or
                        # tested (scanning/flows.py) — and nothing else.
                        if flow_run is not None:
                            learned_flow = _flow_stage(
                                client,
                                target.base_url,
                                flow_run,
                                getattr(auth_session, "spec", None),
                                keep,
                                user_agent=user_agent,
                                verify_tls=not tsettings.accept_invalid_certificate,
                                halt_check=halted_now,
                                request_timeout=timeout,
                            )
                        continue
                    upload_browser: render.Renderer | None = None
                    if (
                        dc == DestructiveClass.FILE_UPLOAD_ABUSE
                        and destructive._built_in(dc)
                        and scan.plan.get("crawl_render")
                        and render.available()
                    ):
                        # An upload form its page's script sends: a browser to
                        # see what the script sends (it sends none of it), for
                        # this class alone. One that does not start costs
                        # those forms, which the class then says, and nothing
                        # else.
                        upload_browser = render.Renderer(
                            client,
                            target.base_url,
                            user_agent=user_agent,
                            verify_tls=not tsettings.accept_invalid_certificate,
                            halt_check=halted_now,
                            request_timeout=timeout,
                        )
                        cleanup.callback(upload_browser.close)
                        try:
                            upload_browser.start()
                            attack_state.browser = upload_browser
                        except render.RenderUnavailable:
                            upload_browser = None
                    try:
                        for url, func_id in attack_pages():
                            for rf in destructive.run_destructive_check(dc, client, url):
                                keep(rf, func_id)
                    finally:
                        if upload_browser is not None:
                            attack_state.browser = None
                            upload_browser.close()
                    # …and each approved function as what it is: a function of
                    # an API, the placeholders of its path filled in.
                    for function in api_functions:
                        for rf in destructive.run_api_check(dc, client, target.base_url, function):
                            keep(
                                rf,
                                uuid.UUID(function.function_id) if function.function_id else None,
                            )
                    for passed in attacks.filter_findings(client):
                        # A filter that can be passed: a finding of its own.
                        passed.test_class = dc.value
                        keep(passed)
                    if dc in attacks.PLACE_CLASSES and destructive._built_in(dc):
                        # …and the places no form and no link shows: the
                        # path, a cookie, a request header, a field of a body
                        # a page's script sends (scanning/places.py).
                        at_places = attack_places(dc)
                        covered.expect(dc.value, at_places)
                        for place in at_places:
                            sent_before = client.request_count
                            found_there = attacks.check_place(dc, client, place)
                            covered.say(
                                dc.value,
                                place,
                                ledger.FINDING
                                if found_there is not None
                                else ledger.CLEAN
                                if client.request_count > sent_before
                                else ledger.CUT_SHORT,
                            )
                            if found_there is not None:
                                found_there.test_class = dc.value
                                led = led_there.get((dc.value, place.key))
                                if led:
                                    # What led to it, kept with it: the first
                                    # line of an attack path.
                                    found_there.evidence = followups.reached(
                                        found_there.evidence, led
                                    )
                                keep(
                                    found_there,
                                    uuid.UUID(place.function_id) if place.function_id else None,
                                )
                        for passed in attacks.filter_findings(client):
                            passed.test_class = dc.value
                            keep(passed)
                    if dc == DestructiveClass.API_ACCESS_CONTROL and api_functions:
                        # …and the functions that write to an object, sent as
                        # another account (scanning/api_objects.py).
                        for rf in api_objects.check_writes(
                            client, target.base_url, api_functions, check_ctx.accounts
                        ):
                            keep(rf)
                        # …and the scan's own token, signed in the ways a
                        # backend should refuse (scanning/token_attacks.py).
                        from app.scanning import token_attacks

                        for rf in token_attacks.check(
                            client,
                            target.base_url,
                            api_functions,
                            check_ctx.accounts,
                            # A callback address for the one token that
                            # names where its keys are: the run's own
                            # session of them, or one made for this.
                            oob=check_ctx.oob
                            or oob_session.from_database(get_sessionmaker(), halted=halted_now),
                        ):
                            keep(rf)
                        # …and the properties this plan lists, sent changed
                        # (scanning/api_properties.py).
                        for rf in api_properties.check(
                            client,
                            target.base_url,
                            api_functions,
                            check_ctx.accounts,
                            scan.plan.get("unoffered_properties"),
                        ):
                            keep(rf)
                        # …and a function that registers an account, sent a
                        # property it does not offer (api_registration.py).
                        for rf in api_registration.check(
                            client, target.base_url, api_functions, check_ctx.accounts
                        ):
                            rf.test_class = dc.value
                            keep(rf)
                        # …and a function only a higher account should call —
                        # one that makes accounts, or removes one — sent as a
                        # lower account (scanning/function_writes.py).
                        for rf in function_writes.check(
                            client,
                            target.base_url,
                            api_functions,
                            check_ctx.accounts,
                            rules=check_ctx.design_rules,
                            verdicts=check_ctx.rule_verdicts,
                        ):
                            rf.test_class = dc.value
                            keep(rf, function_writes.function_id(rf, api_functions))
                    if dc == DestructiveClass.API_INPUT_VALIDATION and api_functions:
                        # …and the functions that write where their path
                        # names an object, for an object of the scan's own
                        # account (scanning/api_object_validation.py).
                        for rf in api_object_validation.check(
                            client, target.base_url, api_functions, check_ctx.accounts
                        ):
                            rf.test_class = dc.value
                            keep(rf)
                    if retest_of:
                        continue  # the sign-in's own tests are no part of a retest
                    if destructive.tests_sign_ins(dc) and check_ctx.accounts:
                        # …and the target's own sign-in, sent wrong sign-ins
                        # (scanning/signin_tests.py).
                        for rf in signin_tests.check(
                            client,
                            target.base_url,
                            check_ctx.accounts,
                            reset=signin_tests.reset_of(tsettings),
                        ):
                            keep(rf)
                    if destructive.tests_sign_in_sql(dc) and check_ctx.accounts:
                        # …or a quote and a pause, as a user that does not
                        # exist (signin_tests.check_sql).
                        for rf in signin_tests.check_sql(
                            client, target.base_url, check_ctx.accounts
                        ):
                            keep(rf)
                except RequestBudgetExhausted as e:
                    dc_state = stage.STOPPED
                    dc_detail = limit_met(e)
                except ScanHalted:
                    dc_state, dc_detail = stage.STOPPED, "stopped before it finished"
                    raise
                except flows.NotAFlow as e:
                    # Walked, and not something these tests can repeat: said
                    # in the flow's own words, not as a check that broke.
                    dc_state, dc_detail = stage.FAILED, str(e)[:500]
                    partial.append("the flow could not be learned")
                except Exception as e:  # as for a built-in check: the rest is kept
                    log.exception("destructive check %s failed in scan %s", dc.value, scan.id)
                    dc_state = stage.FAILED
                    dc_detail = f"Check did not finish ({type(e).__name__}: {str(e)[:200]})"
                    partial.append(f"the {dc.value} check failed")
                finally:
                    # What the class says beside its findings: a file it left
                    # on the target, a form it left alone, a login that began
                    # to refuse.
                    said = destructive.notes(client, dc)
                    stages.end(
                        dc.value,
                        dc_state,
                        requests=client.request_count - before,
                        detail="; ".join(part for part in (dc_detail, said) if part),
                    )
                    # ``detail`` is why the class did not run to the end ("" when
                    # it did); what it says beside its findings is kept apart,
                    # and does not make the run incomplete.
                    attack_report[dc.value] = {
                        "available": True,
                        "requests": client.request_count - before,
                        "detail": dc_detail,
                        "said": said,
                        # The places it attacked: a finding at one of them is
                        # what this run asked about again (app/findings_scope.py).
                        "asked": destructive.asked(client, dc),
                    }
                    # The parts of a class that ask one case's question each:
                    # which of them sent what they ask (app/methodology.py).
                    from app import methodology

                    if dc.value in methodology.SUBTESTS:
                        ran_parts = attacks.parts_for(client, dc)
                        attack_report[dc.value]["subtests"] = {
                            name: "ran"
                            if name in ran_parts
                            else "not_run: this run had nothing to ask it of"
                            for name in methodology.SUBTESTS[dc.value]
                        }
                    checkpoint(dc.value)

        # Requests a model writes (ai/composer.py, scanning/composed.py), where
        # the plan holds them: after everything the engine does by itself, so
        # that a model works on what the engine left, with what it learned.
        if writer is not None:
            wrote = composed.FAMILY
            silent = target_silent()
            why_not = (
                writer.why_not
                or (spent_why if budget_spent else "")
                or (NOT_ANSWERING if silent else "")
            )
            if why_not:
                if renderer is not None and renderer.alive:
                    renderer.close()  # it was kept for this stage alone
                stages.skip(wrote, f"not run — {why_not}")
                attack_report[wrote] = {
                    "available": not writer.why_not,
                    "requests": 0,
                    "detail": f"not run — {why_not}",
                }
            else:
                request_log.check = wrote
                check_began = getattr(client, "exchange_seq", 0)
                stages.begin(wrote, stage.DESTRUCTIVE if allow_destructive else stage.CHECK)
                _show(
                    scan_id,
                    {"phase": "destructive" if allow_destructive else "check", "check": wrote},
                )
                before = client.request_count
                wrote_state, wrote_detail = stage.DONE, ""

                def confirm_at(dc: DestructiveClass, place: places.Place) -> RawFinding | None:
                    """The engine's own test of a place a lead points at."""
                    proven = attacks.check_place(dc, client, place)
                    if proven is not None:
                        proven.test_class = dc.value
                    return proven

                # What the engine's own tests already reported, by address and
                # name: a model is told, so that its steps go elsewhere.
                reported: dict[tuple[str, str], list[str]] = {}
                for known_rf, _fid in raw_pairs:
                    spot = (
                        path_template(urlsplit(known_rf.endpoint).path or "/"),
                        known_rf.param.split(" (", 1)[0],
                    )
                    reported.setdefault(spot, []).append(known_rf.title)

                def facts_at(place: places.Place) -> list[str]:
                    method, path, kind, name = place.key
                    at = f"{method} {path} ({kind} {name})"
                    return (
                        [f"{f.kind}: {f.value}" for f in notes if f.place == at]
                        + [
                            "already reported here by the engine, not to be repeated: "
                            f"{title[:120]}"
                            for title in reported.get((path, name), [])[:3]
                        ]
                        # …and what the application's design says of this
                        # place, where a rule a person approved is about it:
                        # a case is opened there first (design/rules.py).
                        + design_rules.said_at(check_ctx.design_rules, path, name)
                    )

                def suggested_first(found: list[places.Place]) -> list[places.Place]:
                    """A place whose name or value suggests any family first."""
                    return sorted(
                        found,
                        key=lambda p: (
                            0
                            if any(
                                rank_hints.suggests(f, p.name, places.value_shape(p.sample), p.kind)
                                for f in ranking.OF_FAMILY
                            )
                            else 1
                        ),
                    )

                def on_step(case: composed.Case, step: composed.Step) -> None:
                    if step.finding is not None:
                        keep(step.finding)
                    if step.place_key is not None:
                        covered.say(
                            wrote,
                            step.place_key,
                            ledger.FINDING
                            if step.finding is not None
                            else ledger.CLEAN
                            if step.requests
                            else ledger.CUT_SHORT,
                            step.refused,
                        )

                browser = renderer if renderer is not None and renderer.alive else None
                written = composed.Session(
                    client,
                    target.base_url,
                    limits=composed.Limits(
                        both_keys=allow_destructive,
                        max_requests=int(scan.plan.get("model_request_max") or 0),
                        max_cases=int(scan.plan.get("model_cases") or 0),
                    ),
                    accounts=list(check_ctx.accounts),
                    oob=check_ctx.oob,
                    browse=(lambda url, token: browser.confirm(url, token))
                    if browser is not None
                    else None,
                    confirm=confirm_at if allow_destructive else None,
                    redact=lambda text: ai_redaction.redact(text, redact_pii=True).text,
                )
                try:
                    learn()
                    opened = composed.cases(
                        list(places_of_run()),
                        limit=written.limits.max_cases,
                        ordered=suggested_first,
                        facts_at=facts_at,
                        both_keys=allow_destructive,
                    )
                    # One more case, with no place of its own: the addresses
                    # the application's scripts name. No test of the engine
                    # writes a request for those; a model may (a look, or a
                    # request of its own), under the same rules.
                    # (Those this run's crawl read out of script files — also
                    # one that answers no GET, as an address that only takes a
                    # POST does not — and those an earlier round noted.)
                    mined = crawler.mined.endpoints if crawler is not None else []
                    named_by_scripts = list(
                        dict.fromkeys(
                            [
                                *(urlsplit(a).path or "/" for a in mined),
                                *(f.value for f in notes.of(facts.ENDPOINT)),
                            ]
                        )
                    )[:30]
                    if named_by_scripts and written.limits.max_cases > 0:
                        opened = opened[: written.limits.max_cases - 1]
                        opened.append(
                            composed.Case(
                                len(opened),
                                "the addresses the application's own scripts name",
                                [],
                                [f"a script names: {value}" for value in named_by_scripts],
                            )
                        )
                    for case in opened:
                        covered.expect(wrote, case.places)
                    writer.work(written, opened, on_step=on_step)
                except RequestBudgetExhausted as e:
                    wrote_state, wrote_detail = stage.STOPPED, limit_met(e)
                except ScanHalted:
                    wrote_state, wrote_detail = stage.STOPPED, "stopped before it finished"
                    raise
                except Exception as e:  # as for a built-in check: the rest is kept
                    log.exception("model-written requests failed in scan %s", scan.id)
                    wrote_state = stage.FAILED
                    wrote_detail = f"Did not finish ({type(e).__name__}: {str(e)[:200]})"
                    partial.append("the requests a model writes failed")
                finally:
                    if browser is not None:
                        browser.close()
                    tally = writer.summary(written)
                    stages.end(
                        wrote,
                        wrote_state,
                        requests=client.request_count - before,
                        detail=wrote_detail,
                    )
                    attack_report[wrote] = {
                        "available": True,
                        "requests": client.request_count - before,
                        "detail": wrote_detail,
                        # Why the model asked no more, where it stopped early:
                        # said beside the findings, and not a run cut short.
                        "said": f"the model asked no more: {writer.stopped}"
                        if writer.stopped
                        else "",
                        "model": tally,
                    }
                    checkpoint(wrote)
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
        if allow_destructive:
            for dc in _destructive_classes(scan):
                attack_report.setdefault(
                    dc.value, {"available": True, "requests": 0, "detail": f"not run — {why}"}
                )

    if leaves_idle:
        # The session left alone since the run began is asked now, once, and
        # its requests and what it could not ask are the session check's.
        from app.scanning import session_lifetime

        idle_key = TestClass.SESSION_MANAGEMENT.value
        request_log.check = idle_key
        check_began = getattr(client, "exchange_seq", 0)
        before = client.request_count
        try:
            if halted:
                idle_said.append("the idle session was not asked: the run was stopped")
            else:
                for rf in session_lifetime.ask_idle(client, said=idle_said):
                    keep(rf)
        except (ScanHalted, RequestBudgetExhausted):
            idle_said.append(
                "the idle session was not asked: the run was stopped, or had sent all it may"
            )
        except Exception:  # one broken test must not cost the run what it found
            log.exception("asking the idle session failed in scan %s", scan.id)
            idle_said.append("the idle session could not be asked")
        check_requests[idle_key] = check_requests.get(idle_key, 0) + client.request_count - before
        if idle_said:
            was = check_detail.get(idle_key, "")
            check_detail[idle_key] = (f"{was}; " if was else "Incomplete — ") + "; ".join(idle_said)

    # What is left is the run's own work: fit what was found to the profile,
    # fold duplicates, and store it.
    stages.begin(stage.STORE_KEY, stage.STORE)
    _show(scan_id, {"phase": "store", "found": len(raw_pairs)})
    normalized: list[NormalizedFinding] = []
    below_floor: dict[str, int] = {}
    for rf, func_id in raw_pairs:
        if not _kept(rf, floor, cvss_floor):
            below_floor[rf.test_class] = below_floor.get(rf.test_class, 0) + 1
            continue
        normalized.append(stored_form(rf, func_id))
    found = _folded(normalized)

    # Whether the run carried a session, and how that session stood at the end
    # (none, verified, unverified or lost — as far as the client says).
    authenticated = auth_session is not None
    session_state = getattr(client, "session_state", None)
    if session_state is None and authenticated and client.session_unstable:
        session_state = "lost"

    stored = _persist(db, scan, found, authenticated=authenticated)
    new_count, reopened, finding_ids = stored.new, stored.reopened, stored.finding_ids
    if stored.skipped:
        first, why = stored.skipped[0]
        partial.append(
            _storable(
                f"{len(stored.skipped)} finding(s) could not be stored: "
                f"“{first.title[:120]}” at {first.endpoint[:120]} ({why})"
            )
        )
    stages.end(
        stage.STORE_KEY,
        stage.PARTIAL if stored.skipped else stage.DONE,
        detail=f"{len(finding_ids)} finding(s) stored, {new_count} new"
        + (f", {reopened} reopened" if reopened else "")
        + (f", {stored.suppressed} marked false positive by a rule" if stored.suppressed else "")
        + (
            f", {stored.suggested} left open that a rule suggests are false positives"
            if stored.suggested
            else ""
        )
        + (f", {len(stored.skipped)} could not be stored" if stored.skipped else ""),
    )

    not_stored = {id(n) for n, _ in stored.skipped}
    kept: dict[str, int] = {}
    for n in found:
        if id(n) not in not_stored:
            kept[n.test_class] = kept.get(n.test_class, 0) + 1
    session: dict = {"authenticated": authenticated}
    if session_state is not None:
        session["session_state"] = str(session_state)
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
            # What the check ran as and with, which is what "it would have
            # reported this again" rests on (app/findings_scope.py).
            **session,
            **_keys_in_force(tc, check_ctx),
        }
        if tc.value in check_failed:
            coverage[tc.value]["failed"] = True
        if tc == write_tactics.FAMILY and written_at:
            # The bodies and fields its state-changing tactics wrote to: a
            # finding of theirs was asked about again only by a run that
            # wrote to the same place (app/findings_scope.py).
            coverage[tc.value]["written"] = written_at[: write_tactics.MAX_WRITTEN]
        if tc == write_tactics.FAMILY and tsettings.ai_application:
            # A target declared an AI application: which of the probes for
            # one sent what it asks, and of each that did not, why
            # (scanning/ai_probes.py).
            coverage[tc.value]["subtests"] = ai_probes.subtests(
                ai_asked,
                ""
                if scan.plan.get("ai_application")
                else "this scan's plan sends none of the probes for an AI application: it "
                "holds no keys with an attack class, or no function marked as taking a prompt",
            )
        if tc == TestClass.INPUT_VALIDATION:
            # Each test and how the server answered it, for the scan's view;
            # and, per field ("path name"), the tests that were sent and
            # judged: a test the run did not get to says nothing of what an
            # earlier one found with it (app/findings_scope.py).
            coverage[tc.value]["cases"] = check_ctx.input_results[: input_tests.MAX_CASES]
            coverage[tc.value]["asked"] = dict(check_ctx.input_asked)
            # The forms that keep something (a profile, settings) and got
            # their page's own values back once their tests were done.
            coverage[tc.value]["put_back"] = list(check_ctx.input_put_back)
            # The pages its forms led to, which no crawl reaches: named here,
            # and — in a run that keeps an inventory — their forms added to it.
            if check_ctx.input_led:
                coverage[tc.value]["led_to"] = [
                    urlsplit(p["url"]).path or "/" for p in check_ctx.input_led
                ]
        if tc == TestClass.GRAPHQL and check_ctx.graphql:
            # Where the endpoint is and how its fields were asked: what a
            # pentest reads to offer a round that asks by POST.
            coverage[tc.value]["endpoint"] = str(check_ctx.graphql.get("path") or "")[:300]
            coverage[tc.value]["asked_by"] = str(check_ctx.graphql.get("asked_by") or "")[:8]
            # The mutations its three tests would send (names only), for a
            # later plan to list; how many it left alone; and, where this
            # plan listed some, which arguments were written into
            # (app/scanning/graphql_mutations.py).
            for key in (
                graphql_mutations.KEPT_UNDER,
                graphql_mutations.LEFT_UNDER,
                graphql_mutations.SENT_UNDER,
            ):
                if key in check_ctx.graphql:
                    coverage[tc.value][key] = _storable(check_ctx.graphql[key])
        if tc == TestClass.INPUT_REFLECTION:
            # Whether the scan's browser was asked anything beside the check:
            # the cases about a page's own script rest on it (app/methodology.py).
            asked_browser = dom_pages + dom_views + confirmations
            coverage[tc.value]["subtests"] = {
                "browser": "ran"
                if asked_browser
                else "not_run: "
                + ("the browser was asked about no page" if renderer is not None else "no browser")
            }
        if tc == TestClass.SESSION_MANAGEMENT:
            # Whether the page's storage was read: only an account the scan's
            # browser signed in has it (auth.py, ``_take_storage``), and the
            # case about browser storage rests on it (app/methodology.py).
            read_storage = any(
                getattr(account.session, "storage_version", 0)
                for account in check_ctx.accounts
                if account.session is not None
            )
            # …and the parts that run only where the sign-in offers them.
            parts = check_ctx.ran_parts.get(tc.value, set())
            coverage[tc.value]["subtests"] = {
                "storage": "ran"
                if read_storage
                else "not_run: no account was signed in by the scan's browser",
                "remember_me": "ran"
                if "remember_me" in parts
                else "not_run: no login of the run offered to remember the visitor",
                "sign_in_flow": "ran"
                if "sign_in_flow" in parts
                else "not_run: no sign-in through an identity provider was traced",
            }
        if tc == TestClass.API_EXPOSURE and check_ctx.found_specs:
            # A specification was served: the scan keeps it, and says where.
            coverage[tc.value]["spec"] = str(check_ctx.found_specs[0]["path"])[:300]
        if tc == TestClass.ACCESS_MATRIX:
            # Per page, who it was asked as: what "no longer observed" may
            # be said about (app/findings_scope.py).
            coverage[tc.value]["asked"] = dict(check_ctx.matrix_asked.pages)
            if check_ctx.functions and tc.value in finished:
                # What the objects of the approved functions show beside what
                # their writes offer — names only; empty where it looked and
                # found none. A later plan lists them (api_properties.py).
                coverage[tc.value][api_properties.KEPT_UNDER] = list(check_ctx.unoffered)
        if tc in ACCOUNT_TEST_CLASSES:
            coverage[tc.value]["accounts"] = [a.label for a in check_ctx.accounts]
        if tc in NETWORK_TEST_CLASSES and check_ctx.network:
            # The hosts discovery found: the ones whose services were asked,
            # which is what "no longer observed" may be said about.
            coverage[tc.value]["hosts"] = list(check_ctx.discovered.get("live", []))
        if (algorithms := check_ctx.crypto.of(tc.value)) is not None:
            # The public-key algorithms the check saw, for the report's
            # cryptographic inventory (app/crypto_inventory.py). Not findings.
            coverage[tc.value][crypto_inventory.KEPT_UNDER] = algorithms
        if not_there and tc not in checks.HOST_LEVEL_CHECKS:
            coverage[tc.value]["functions_not_there"] = sorted(not_there)
        if templated and tc not in checks.HOST_LEVEL_CHECKS:
            # Left out on purpose, and said so: not a check cut short.
            coverage[tc.value]["skipped_paths"] = templated
            coverage[tc.value]["held_back"] = _templated_note(templated)
    addresses = list(
        dict.fromkeys(
            urlsplit(u).path or "/"
            for u in with_crawled(engine_urls(target.base_url, scoped), crawler, left_by_engines)
        )
    )
    for name, entry in engines_report.items():
        coverage[name] = {**entry, "findings": kept.get(name, 0)}
        coverage[name]["below_floor"] = below_floor.get(name, 0)
        coverage[name]["complete"] = _engine_ran_fully(entry)
        coverage[name].update(session)
        if addresses:
            # A scoped scan: the engine was given these beside the base URL,
            # and looked nowhere else.
            coverage[name]["addresses"] = addresses
        if name == TestClass.NUCLEI.value and (
            absent := _absent_templates(db, scan, engine_results)
        ):
            # Templates behind this target's earlier findings that this run
            # did not have: their silence is not "no longer observed".
            coverage[name]["absent_templates"] = absent
    for name, entry in attack_report.items():
        # A destructive class, recorded as a check is: without this entry its
        # findings could never be "no longer observed", and nothing could say
        # which weaknesses a run had attacked and not found.
        coverage[name] = {
            **entry,
            "findings": kept.get(name, 0),
            "below_floor": below_floor.get(name, 0),
            "complete": entry.get("available") is not False and not entry.get("detail"),
            **session,
        }
    if crawler is not None:
        # The pages the input tests' forms led to are read like the crawl's:
        # what they ask a visitor to fill in joins the inventory.
        for led_page in check_ctx.input_led:
            crawler.inputs.add_document(led_page["url"], markup.parse(led_page["html"]))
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
            # The parameter names it read off each page, which joined that
            # page's reflection and redirect probes.
            "params": {
                (p.key or p.path): list(p.params) for p in crawler.pages.values() if p.params
            },
            "discovered": len(crawler.pages),
            # How many inputs the pages ask a visitor to fill in, and how each
            # is sent (app/scanning/inputs.py). The inventory itself is stored
            # on the scan by itself: this entry is returned with every scan.
            "inputs": crawler.inputs.counts(),
            "inputs_truncated": crawler.inputs.truncated,
            "fetched": crawler.fetched,
            # Addresses asked that were no page: an API's answer, a redirect
            # elsewhere, an error, the first page again under another path.
            "others": crawler.others,
            # The page cap was reached with links still unvisited.
            "truncated": crawler.truncated,
            "skipped": dict(crawler.skipped),
            # Forms sent by GET it submitted once to read what they answer.
            **({"forms_submitted": crawler.forms_submitted} if crawler.forms_submitted else {}),
            # The parameter names its pages were asked about, and which each
            # was seen to read (app/scanning/content_discovery.py).
            **(
                {"param_names": found_parameters.document()}
                if found_parameters is not None and found_parameters.pages
                else {}
            ),
            # A rendering crawl: how many pages a browser opened, and how many
            # different calls to the application's own API their scripts made.
            **({"rendered": renderer.stats.pages} if renderer is not None else {}),
            **({"seen_api": len(crawler.seen_api.calls)} if crawler.seen_api.calls else {}),
        }

    # What the run learned, and what that makes due that it did not take.
    learn()
    base_answer = check_ctx.pages.get(target.base_url)
    if base_answer is not None:
        for header in ("server", "x-powered-by"):
            said = (base_answer.headers.get(header) or "").strip()
            if said:
                notes.add(facts.TECHNOLOGY, f"{header}: {said}"[:200], "", "response header")
        for seen in product_catalogue.recognise(
            check_ctx.products, base_answer.headers, base_answer.text or ""
        ):
            notes.add(facts.TECHNOLOGY, seen.label, "", "product catalogue")
    for rf in found:
        if rf.param.startswith("secret:"):
            # Its kind and where it stands: never the value.
            notes.add(facts.CREDENTIAL, rf.param[len("secret:") :], rf.endpoint, "client scripts")
    for address, (service, where) in check_ctx.storage.items():
        # Where the application keeps files, as its pages name it.
        notes.add(facts.STORAGE, f"{service}: {address}", where, "client scripts")
    if crawler is not None:
        for address in crawler.mined.endpoints:
            page = crawler.pages.get(address.split("?", 1)[0])
            if page is not None and page.answered_ok:
                notes.add(facts.ENDPOINT, page.path, "", "a script file")
    forms_with: dict[str, set[str]] = {"password": set(), "file": set()}
    for entry in crawler.inputs.entries if crawler is not None else ():
        if entry.kind in forms_with and (entry.form_action or entry.page):
            forms_with[entry.kind].add(urlsplit(entry.form_action or entry.page).path or "/")
    run_holds = followups.Held(
        both_keys=allow_destructive,
        families=frozenset(
            [tc.value for tc in baseline_classes]
            + [str(d) for d in scan.plan.get("destructive_classes") or [] if allow_destructive]
        ),
        login_forms=tuple(sorted(forms_with["password"]))[:10],
        upload_forms=tuple(sorted(forms_with["file"]))[:10],
        seen_calls=len(crawler.seen_api.calls) if crawler is not None else 0,
        accounts=len(check_ctx.accounts),
        filters_in_scope=attack_state.filters_in_scope,
    )
    if run_holds.seen_calls and not followups.why_not(
        followups.Step(followups.BY_KEY["seen_calls_as_other_accounts"]), run_holds
    ):
        followed.add(("seen_calls_as_other_accounts", ""))
    not_taken = followups.next_steps(notes, run_holds, followed)
    if written is not None:
        # What a model suspected and no oracle could show: a person's to test.
        not_taken = [
            *not_taken,
            *(
                {
                    "rule": "a_models_note",
                    "then": note,
                    "place": "",
                    "because": "a model that wrote requests in this round noted it",
                    "tier": "",
                    "family": composed.FAMILY,
                    "needs": "a person: nothing the engine can check shows it",
                }
                for note in written.notes[: followups.MAX_NEXT_STEPS]
            ),
        ][: followups.MAX_NEXT_STEPS + 20]

    requests_blocked = sum(1 for r in client.records if not r.allowed)
    return ScanOutcome(
        requests_made=client.request_count,
        requests_blocked=requests_blocked,
        findings_new=new_count,
        findings_total=len(finding_ids),
        # A page can put a character the database refuses into anything the
        # run quotes from it; one of those must not cost the scan its results.
        engines=_storable(coverage),
        raw=found,
        finding_ids=finding_ids,
        findings_reopened=reopened,
        halted=halted,
        stopped=halted and stopped,
        withdrawn=withdrawn if halted else [],
        interrupted=interrupted if halted else "",
        timeline=_storable(stages.as_list()),
        # De-duplicated, in the order they happened.
        partial_reason=_storable("; ".join(dict.fromkeys(partial))),
        findings_suppressed=stored.suppressed,
        findings_rule_suggested=stored.suggested,
        audit_events=stored.audit_events,
        # What a crawl found to fill in — also of one that was cut short.
        inputs=_storable(crawler.inputs.as_document()) if crawler is not None else None,
        site_map=_storable(_site_map(crawler)) if crawler is not None else None,
        found_spec=_found_spec(client, check_ctx.found_specs),
        seen_api=(
            _storable(seen_api.document(crawler.seen_api, masked=client.masked))
            if crawler is not None
            else None
        ),
        places=_storable(places_of_run().document(masked=client.masked)),
        ledger=_storable(_ledger_of(covered, places_of_run(), found, pages_given, client.masked)),
        facts=_storable(notes.document(masked=client.masked)) if len(notes) else None,
        next_steps=_storable(not_taken) if not_taken else None,
        rules=_storable(dict(check_ctx.rule_verdicts)) if check_ctx.rule_verdicts else None,
        decisions=_storable(
            [d.document() for d in director.decisions if d.by == "model" or d.fell_back]
        )
        or None,
        flow=learned_flow,
        steps=_storable([r.document() for r in writer.records]) if writer is not None else None,
    )


# The checks that ask about a page's query parameters page by page
# (scanning/checks.py), and the two-key classes that attack a page's forms and
# links (scanning/attacks.py): what the ledger says of those places is that
# they were asked with their page.
_ASKS_QUERY_BY_PAGE = frozenset(
    {
        TestClass.INPUT_REFLECTION.value,
        TestClass.OPEN_REDIRECT.value,
        TestClass.INJECTION_PROBES.value,
        TestClass.OUT_OF_BAND.value,
    }
)


def _ledger_of(
    covered: ledger.Ledger,
    known: places.Places,
    reported: list,
    pages_given: dict[str, list[str]],
    masked: Any,
) -> dict | None:
    """The run's coverage ledger as it is stored: what the run said place by
    place, the query parameters of each page a page-by-page check was run
    on, and the run's findings read back onto their places."""
    for family, urls in pages_given.items():
        if family not in _ASKS_QUERY_BY_PAGE:
            continue
        given = {u.split("?", 1)[0] for u in urls}
        for place in known.of_kind(places.QUERY):
            if place.method == "GET" and place.url.split("?", 1)[0] in given:
                covered.say(family, place, ledger.WITH_PAGE)
    covered.overlay(reported)
    from app.scanning import families  # it reads the planner, which reads this module's kin

    def label(family: str) -> str:
        """The family as a person approving a round reads it."""
        for known_family in families.FAMILIES.values():
            if known_family.kind != families.RECON and family in known_family.coverage_keys:
                return known_family.title
        return family.replace("_", " ").capitalize()

    return covered.document(known, masked=masked, labels=label)


def _flow_stage(
    client: ScopedHttpClient,
    base_url: str,
    run: dict[str, Any],
    spec: Any,
    keep: Callable[[RawFinding], None],
    **browser: Any,
) -> dict | None:
    """Walk the plan's flow and hand back what was learned of it — or test
    it, and hand its findings to ``keep``. Raises :class:`flows.NotAFlow`
    where a walk produced nothing the tests can repeat."""
    if run["mode"] != flows.LEARN:
        for rf in flows.run(client, base_url, run["chain"], run["marks"], run["tests"]):
            keep(rf)
        return None
    walker = render.Renderer(client, base_url, **browser)
    try:
        walker.start()
        got = walker.walk(run["steps"], spec)
    except render.RenderUnavailable as e:
        raise flows.NotAFlow(
            f"the scan's browser did not start, so the flow was not walked ({str(e)[:200]})"
        ) from e
    finally:
        walker.close()
    if got is None:
        raise flows.NotAFlow(
            "the scan's browser failed while it walked the flow"
            + (f" ({walker.stats.error[:200]})" if walker.stats.error else "")
        )
    done = [s for s in got.get("steps") or [] if isinstance(s, dict)]
    if got.get("error"):
        raise flows.NotAFlow(
            f"the flow could not be walked to its end: {str(got['error'])[:200]} "
            f"({len(done)} step(s) were done). What it began on the target may be left "
            "half done"
        )
    chain = flows.chain_of(got.get("seen") or [], base_url)
    for link in chain:
        # A literal value that is the session itself is not kept as one.
        for entry in [*link["query"], *link["fields"]]:
            if entry.get("value") and client.masked(entry["value"]) != entry["value"]:
                entry.update(value="", secret=True)
    writes = sum(1 for link in chain if link["writes"])
    refused = int(got.get("refused") or 0) + int(got.get("off_origin") or 0)
    attacks.state_of(client).note(
        DestructiveClass.BUSINESS_FLOW,
        f"the flow was walked once, to {str(got.get('ended_at') or 'its end')[:200]}: "
        f"{writes} request(s) that change something were kept as its chain, with "
        f"{len(chain) - writes} read(s) they take a value from"
        + (
            f"; {refused} request(s) of its pages were not sent (another origin, or refused)"
            if refused
            else ""
        )
        + ". What it made on the target stays",
    )
    return {"id": run["id"], "chain": chain, "shows": client.masked(str(got.get("shows") or ""))}


def _found_spec(client: ScopedHttpClient, found: list) -> dict | None:
    """The specification a check was served, as the scan stores it: its
    text with the scan's own secrets masked, and what that text hashes to."""
    if not found:
        return None
    text = client.masked(str(found[0]["text"]))
    return _storable(
        {
            "path": str(found[0]["path"])[:300],
            "text": text,
            "sha256": hashlib.sha256(text.encode()).hexdigest(),
        }
    )


def _site_map(crawler: Crawler) -> dict:
    """The pages a crawl fetched, each as it was asked for: what a later
    round of a pentest goes back to. A crawl keeps a page by its path; the
    address it was first linked by — its query included — is what the checks
    asked, and is what is kept here."""
    return {
        "pages": [
            {"url": p.url, "path": p.path, "status": p.status, "params": list(p.params)}
            for p in crawler.pages.values()
            if p.fetched
        ]
    }


# A human closed these as fixed; seeing the issue again is a regression.
_RESOLVED = (FindingStatus.CLOSED, FindingStatus.REMEDIATED)

# Sources whose ``param`` names the rule that made the finding (a header, a
# template, an alert rule, an APK rule): rule and place are the whole identity.
# Everywhere else ``param`` may be a request parameter, which several different
# findings can share at one place — there the title tells them apart.
_RULE_KEYED_ENGINES = frozenset({ScanEngine.NUCLEI, ScanEngine.ZAP, ScanEngine.APK})


def _place(n_engine: ScanEngine, endpoint: str) -> str:
    """Where a finding is, for telling whether two are at the same place. A
    file inside an app is named as it is; an address is compared in one
    spelling (:func:`app.urls.endpoint_identity`)."""
    return endpoint if n_engine == ScanEngine.APK else endpoint_identity(endpoint)


def _rule_keyed(engine: ScanEngine, test_class: str) -> bool:
    return engine in _RULE_KEYED_ENGINES or test_class == TestClass.SECURITY_HEADERS.value


def _same_finding_key(n: NormalizedFinding) -> tuple:
    """What makes two results of one run the same finding, whatever their
    fingerprints say: the check, the rule or parameter, and the place."""
    return (n.test_class, n.engine, n.param, _place(n.engine, n.endpoint), n.title)


def _find_existing(
    db: Session,
    target_id: uuid.UUID,
    n: NormalizedFinding,
    taken: set[uuid.UUID] | frozenset[uuid.UUID] = frozenset(),
    known: dict[tuple, list[tuple[uuid.UUID, str]]] | None = None,
) -> tuple[Finding | None, bool]:
    """The stored finding that ``n`` is, and whether it has to be re-keyed to
    ``n``'s fingerprint (``moved``).

    The fingerprint covers the endpoint as it was written and the CWE, and
    neither is what the finding *is*. A header rule's CWE is operator-editable,
    an APK rule's too; a feed or a template update adds a CWE where there was
    none; a link gains a slash or a session id. Each of those would file the
    same issue again under a new fingerprint and leave the old one — with its
    triage, its risk acceptance, its false-positive mark — behind. So when the
    fingerprint is not on file, the finding of the same check and engine with
    the same rule or parameter at the same place is the one (for checks whose
    ``param`` is a request parameter, with the same title as well: one
    parameter on one page can carry several different findings).

    Never across checks, and never by guessing: with more than one candidate
    (or one that another result of this run already is — ``taken``) the
    result is filed as new.

    ``known`` remembers, for one store, the stored findings of each check and
    rule (id and endpoint), so that a crawl's worth of new findings asks once
    per rule rather than once each."""
    existing = db.scalar(
        select(Finding).where(Finding.target_id == target_id, Finding.fingerprint == n.fingerprint)
    )
    if existing is not None:
        return existing, False
    title = None if _rule_keyed(n.engine, n.test_class) else n.title[:300]
    key = (n.test_class, n.engine, n.param[:200], title)
    rows = known.get(key) if known is not None else None
    if rows is None:
        where = [
            Finding.target_id == target_id,
            Finding.test_class == n.test_class,
            Finding.engine == n.engine,
            Finding.param == n.param[:200],
            Finding.is_manual.is_(False),
        ]
        if title is not None:
            where.append(Finding.title == title)
        rows = [
            (fid, ep) for fid, ep in db.execute(select(Finding.id, Finding.endpoint).where(*where))
        ]
        if known is not None:
            known[key] = rows
    place = _place(n.engine, n.endpoint[:2048])
    candidates = [fid for fid, ep in rows if fid not in taken and _place(n.engine, ep) == place]
    if len(candidates) != 1:
        return None, False
    return db.get(Finding, candidates[0]), True


@dataclass
class StoreReport:
    """What storing a run's findings did, beyond the rows themselves."""

    new: int = 0
    reopened: int = 0
    # Ids of the findings the run produced or re-observed.
    finding_ids: list[str] = field(default_factory=list)
    # Findings the database refused, each with why: left out, the rest kept.
    skipped: list[tuple[NormalizedFinding, str]] = field(default_factory=list)
    # New findings a false-positive rule marked, and new ones a rule matched
    # but left open because of their severity.
    suppressed: int = 0
    suggested: int = 0
    # Audit entries owed (the arguments of ``audit.record``), for the caller to
    # write after the last row it locks.
    audit_events: list[dict] = field(default_factory=list)


def _persist(
    db: Session,
    scan: Scan,
    findings: list[NormalizedFinding],
    *,
    authenticated: bool | None = None,
) -> StoreReport:
    """Insert new findings, refresh re-seen ones; say what that came to."""
    report = StoreReport()
    new, reopened, hit = upsert_findings(
        db,
        project_id=scan.project_id,
        target_id=scan.target_id,
        findings=findings,
        scan_id=scan.id,
        authenticated=authenticated,
        report=report,
    )
    report.new, report.reopened = len(new), len(reopened)
    report.finding_ids = [str(f.id) for f in hit]
    return report


def _absent_templates(db: Session, scan: Scan, engine_results: dict) -> list[str]:
    """The Nuclei templates this target has findings from that were not among
    those the run could use — taken out of the library, renamed by an update,
    held back by the screen, or below the scan's severity. Only the ids the
    target's own findings name are kept: the run's whole set can be tens of
    thousands."""
    result = engine_results.get(TestClass.NUCLEI.value)
    if result is None or not getattr(result, "available", False):
        return []
    params = db.scalars(
        select(Finding.param)
        .where(Finding.target_id == scan.target_id, Finding.test_class == TestClass.NUCLEI.value)
        .distinct()
    ).all()
    return engines.absent_template_ids(params, result.template_ids)


def _why_not_stored(e: Exception) -> str:
    cause = getattr(e, "orig", None) or e
    text = str(cause).strip().splitlines()[0] if str(cause).strip() else ""
    return f"{type(cause).__name__}: {text}"[:200]


def _end_acceptance(f: Finding, old: Severity, new: Severity, scan_id: uuid.UUID | None) -> dict:
    """A risk was accepted at one severity and the engine now rates the
    finding higher: what was accepted is not what is there. The acceptance
    ends as it does on its expiry date — the finding is open again, for the
    decision to be made about the finding as it now stands — and says why.
    Returns the audit entry."""
    until, accepted_by = f.risk_accepted_until, f.risk_accepted_by
    f.status = FindingStatus.OPEN
    f.risk_accepted_until = None
    f.risk_accepted_by = None
    f.risk_expiry_notified_until = None
    note = (
        f"Open again: the risk was accepted when this was rated {old.value}; "
        f"a scan now rates it {new.value}. Decide again."
    )
    f.triage_note = f"{f.triage_note}\n{note}".strip() if f.triage_note else note
    return {
        "action": "finding.risk_acceptance_ended",
        "entity_type": "finding",
        "entity_id": f.id,
        "project_id": f.project_id,
        "target_id": f.target_id,
        "details": {
            "reason": "severity_raised",
            "severity_from": old.value,
            "severity_to": new.value,
            "until": until.isoformat() if until else None,
            "accepted_by": str(accepted_by) if accepted_by else None,
            "from": FindingStatus.RISK_ACCEPTED.value,
            "to": FindingStatus.OPEN.value,
            "scan_id": str(scan_id) if scan_id else None,
        },
    }


def _refresh(
    existing: Finding,
    n: NormalizedFinding,
    *,
    moved: bool,
    scan_id: uuid.UUID | None,
    authenticated: bool | None,
    now: datetime,
    events: list[dict],
    exploited: bool = False,
) -> bool:
    """Bring a finding seen before up to date with what the engine reports
    now. Returns whether that reopened it. ``exploited``: one of its CVEs is
    known to be exploited, by the feed in use now."""
    # What was proposed while the feed said otherwise is proposed again; a
    # priority a person chose differs from the proposal, and stays.
    if existing.known_exploited != exploited:
        if existing.priority == triage.propose_priority(
            existing.severity, existing.confidence, exploited=existing.known_exploited
        ):
            existing.priority = triage.propose_priority(
                existing.severity, existing.confidence, exploited=exploited
            )
        existing.known_exploited = exploited
    if moved:
        # The same finding under a new fingerprint. The endpoint goes with it:
        # the two are read together when the finding is retested.
        existing.fingerprint = n.fingerprint
        existing.cwe = n.cwe[:32]
        existing.endpoint = n.endpoint[:2048]
    if scan_id is not None:
        existing.last_scan_id = scan_id
    existing.times_seen += 1
    existing.last_seen_at = now
    # Seen by a scan or a build: no longer known from the feed alone.
    existing.feed_matched_at = None
    if authenticated is False:
        existing.seen_authenticated = False  # visible without a session
    elif authenticated and existing.seen_authenticated is None:
        existing.seen_authenticated = True
    existing.engine_severity = n.severity
    # The engine's rating follows the engine (a tuned rule, a new feed) —
    # unless a human confirmed the severity, which then stands.
    if not existing.severity_confirmed:
        old = existing.severity
        rerated = old != n.severity or existing.cvss_vector != n.cvss_vector[:100]
        if old != n.severity:
            # What was proposed from the old severity is proposed again from
            # the new one — a High at the bottom of the queue as P4 is the
            # rating of a finding that no longer exists. A priority a person
            # chose differs from the proposal, and stays.
            if existing.priority == triage.propose_priority(
                old, existing.confidence, exploited=exploited
            ):
                existing.priority = triage.propose_priority(
                    n.severity, n.confidence, exploited=exploited
                )
            if (
                existing.status == FindingStatus.RISK_ACCEPTED
                and _SEVERITY_RANK[n.severity] > _SEVERITY_RANK[old]
            ):
                events.append(_end_acceptance(existing, old, n.severity, scan_id))
            existing.severity = n.severity
        if rerated:
            # Unconfirmed, the CVSS 4.0 rating is the proposal; it is made
            # again from what it was made from.
            proposed4 = cvss4.propose_from_cvss31(n.cvss_vector, n.severity)
            existing.cvss4_vector = proposed4
            existing.cvss4_proposed_vector = proposed4
            existing.cvss4_score = cvss4.score(proposed4)[0]
    if n.engine == ScanEngine.APK:
        # An APK rule's OWASP category is editable too, and follows the rule.
        existing.owasp_category = n.owasp_category[:32]
    existing.cvss_vector = n.cvss_vector[:100]
    existing.cvss_score = n.cvss_score
    # Two checks can file one finding: one that suspects it ("…causes a
    # database error (possible SQL injection)") and one that shows it. Which
    # ran first is an accident of the plan. What showed more is what the
    # finding says: a later run that is surer takes its title and its
    # confidence over — so a finding that has been proven is not left called
    # possible, and is not left a lead (app/triage.py) — and a later run that
    # is less sure adds to how often it was seen, and takes nothing away.
    was, now_ = _CONFIDENCE_RANK.get(existing.confidence, 0), _CONFIDENCE_RANK.get(n.confidence, 0)
    if now_ > was and not existing.is_manual:
        if existing.priority == triage.propose_priority(
            existing.severity, existing.confidence, exploited=exploited
        ):
            existing.priority = triage.propose_priority(
                existing.severity, n.confidence, exploited=exploited
            )
        existing.title = n.title[:300]
        existing.confidence = n.confidence
        if n.test_class:
            existing.test_class = n.test_class
    if now_ >= was:
        existing.evidence = n.evidence
        if n.check_id and not existing.is_manual:
            # The run whose evidence the finding shows is the one whose check,
            # check version and definitions version it names.
            existing.check_id = n.check_id[:120]
            existing.check_version = n.check_version[:40]
            existing.definitions_version = n.definitions_version[:40]
    if "affected" in n.extra:
        # The newest run that reported it says which other addresses it
        # stands for.
        existing.affected = _storable(list(n.extra["affected"]))
    if n.description and now_ >= was:
        # Nobody can edit an engine's description, so it follows the engine
        # like the evidence: one that names what was seen (which cookies lack
        # which flag) is otherwise the first scan's, under today's evidence.
        existing.description = n.description
    if n.cve:
        existing.cve = n.cve
    if n.remediation:
        existing.remediation = n.remediation
        existing.reference_links = _storable(n.references)
    if existing.status not in _RESOLVED:
        return False
    # Verified fixed, and here it is again.
    before = existing.status
    existing.status = FindingStatus.REOPENED
    events.append(
        {
            "action": "finding.reopened",
            "entity_type": "finding",
            "entity_id": existing.id,
            "project_id": existing.project_id,
            "target_id": existing.target_id,
            "details": {
                "from": before.value,
                "to": FindingStatus.REOPENED.value,
                "scan_id": str(scan_id) if scan_id else None,
                "reason": "observed again",
            },
        }
    )
    return True


def upsert_findings(
    db: Session,
    *,
    project_id: uuid.UUID,
    target_id: uuid.UUID,
    findings: list[NormalizedFinding],
    scan_id: uuid.UUID | None = None,
    authenticated: bool | None = None,
    report: StoreReport | None = None,
) -> tuple[list[Finding], list[Finding], list[Finding]]:
    """Store what an engine reported for a target: insert the findings that are
    new, refresh the ones seen before, and reopen the ones a human had closed
    as fixed. Returns (new, reopened, every finding hit).

    ``scan_id`` is the scan that reported them; an engine that is not a scan
    (the APK analysis) passes none, and its findings carry no scan.
    ``authenticated`` says whether that scan carried a session (None: not a
    scan, nothing to say).

    Each finding is written in a savepoint of its own. With ``report``, one
    the database refuses is left out and named there, and the rest are kept —
    one row must not cost a run everything else it found; without it the
    refusal is raised, as it always was. ``report`` also takes the audit
    entries the store owes (a finding a rule marked, one reopened, an
    acceptance ended) for the caller to write after the last row *it* locks;
    without it they are written here, after the last finding.

    Lock order: the rows first — the findings seen before in id order, then
    each as it is written — and the audit log's lock last, as everywhere
    (app/scanning/dispatch.py). A triage request holds its finding's row while
    it waits to write its audit entry; a store that held the audit lock while
    it waited for that row would have each waiting for the other."""
    new: list[Finding] = []
    reopened: list[Finding] = []
    hit: list[Finding] = []
    events: list[dict] = []
    now = datetime.now(UTC)
    # What the feed in use says of exploitation: the CVEs known to be
    # exploited, and EPSS (read once a store; app/exploitation.py).
    feed = exploitation.feed(db)
    # What this store may still keep of requests and answers, in all.
    proof_room = exchanges.MAX_PER_SCAN

    resolved: list[tuple[NormalizedFinding, Finding | None, bool]] = []
    taken: set[uuid.UUID] = set()
    known: dict[tuple, list[tuple[uuid.UUID, str]]] = {}
    for n in findings:
        existing, moved = _find_existing(db, target_id, n, taken, known)
        if existing is not None:
            taken.add(existing.id)
        resolved.append((n, existing, moved))
    if taken:
        # Locked in one order, and read again under the lock: a status a person
        # set since the row was loaded is the one that counts.
        db.execute(
            select(Finding)
            .where(Finding.id.in_(list(taken)))
            .order_by(Finding.id)
            .with_for_update(of=Finding)
            .execution_options(populate_existing=True)
        ).all()

    stored_on = db.get(Target, target_id)
    api = stored_on is not None and stored_on.type == TargetType.API
    for n, existing, moved in resolved:
        owed: list[dict] = []
        suppressed = suggested = was_reopened = False
        filed_as = (existing.cwe, existing.owasp_category) if existing is not None else None
        # The CVEs it will name once stored: this run's, else the ones on file.
        named = existing.cve if existing is not None else None
        exploited = feed.of(n.cve or named or "").exploited
        try:
            with db.begin_nested():
                if existing is None:
                    # AI/engine proposes a CVSS 4.0 vector and a priority; a human confirms.
                    proposed4 = cvss4.propose_from_cvss31(n.cvss_vector, n.severity)
                    score4, _ = cvss4.score(proposed4)
                    priority = triage.propose_priority(
                        n.severity, n.confidence, exploited=exploited
                    )
                    finding = Finding(
                        project_id=project_id,
                        target_id=target_id,
                        fingerprint=n.fingerprint,
                        title=n.title[:300],
                        description=n.description,
                        severity=n.severity,
                        engine_severity=n.severity,
                        confidence=n.confidence,
                        cvss_vector=n.cvss_vector[:100],
                        cvss_score=n.cvss_score,
                        cvss4_vector=proposed4,
                        cvss4_proposed_vector=proposed4,
                        cvss4_score=score4,
                        priority=priority,
                        known_exploited=exploited,
                        owasp_category=n.owasp_category[:32],
                        cwe=n.cwe[:32],
                        cve=n.cve,
                        remediation=n.remediation,
                        reference_links=_storable(n.references),
                        endpoint=n.endpoint[:2048],
                        param=n.param[:200],
                        evidence=n.evidence,
                        engine=n.engine,
                        test_class=n.test_class,
                        check_id=n.check_id[:120],
                        check_version=n.check_version[:40],
                        definitions_version=n.definitions_version[:40],
                        first_scan_id=scan_id,
                        last_scan_id=scan_id,
                        last_seen_at=now,
                        seen_authenticated=authenticated,
                        **n.extra,
                    )
                    db.add(finding)
                    # False-positive memory: a matching rule in whose scope the
                    # finding lies marks it false positive, or — for a High or
                    # Critical one — leaves it open with its suggestion
                    # (app/suppressions.py).
                    rule, applied = suppressions.judge_created(
                        db, finding, scan_id=scan_id, audit_events=owed
                    )
                    suppressed = rule is not None and applied
                    suggested = rule is not None and not applied
                else:
                    finding = existing
                    was_reopened = _refresh(
                        existing,
                        n,
                        moved=moved,
                        scan_id=scan_id,
                        authenticated=authenticated,
                        now=now,
                        events=owed,
                        exploited=exploited,
                    )
                # The day added, the catalogue and EPSS, beside the flag.
                feed.keep(finding, was=named)
                db.flush()
                if n.proof or n.screenshot:
                    proof_room = _keep_proof(db, finding, n, scan_id, proof_room)
                # What stands behind it (app/signoff.py). Proof an earlier run
                # kept is still there: only a finding with none stored is read
                # by its text.
                if finding.evidence_state != signoff.RECORDED:
                    finding.evidence_state = signoff.from_text(finding)
                # Filed under the lists of today, on record; filed again only
                # where this scan changed its weakness or its category
                # (app/mappings.py).
                if filed_as is None:
                    mappings.issue(db, finding, api=api)
                elif filed_as != (finding.cwe, finding.owasp_category):
                    refiled = mappings.reissue(db, finding, api=api)
                    if refiled:
                        owed.append(mappings.audit_event(finding, refiled, "scan", scan_id))
        except Exception as e:
            if report is None:
                raise
            # The savepoint took the row back out; the transaction, and
            # everything stored before, stands.
            log.warning(
                "finding %r at %r could not be stored (scan %s): %s",
                n.title[:120],
                n.endpoint[:120],
                scan_id,
                _why_not_stored(e),
            )
            report.skipped.append((n, _why_not_stored(e)))
            continue
        events.extend(owed)
        hit.append(finding)
        if existing is None:
            new.append(finding)
        if was_reopened:
            reopened.append(finding)
        if report is not None:
            report.suppressed += suppressed
            report.suggested += suggested
    events.extend(_close_what_was_grouped(db, target_id, hit, scan_id))
    if report is not None:
        report.audit_events.extend(events)
    else:
        for event in events:
            audit.record(db, **event)
    return new, reopened, hit


def _close_what_was_grouped(
    db: Session, target_id: uuid.UUID, stored: list[Finding], scan_id: uuid.UUID | None
) -> list[dict]:
    """Findings an earlier scan filed one an address, of what a finding now
    stands for at all of them: closed, each saying which finding lists its
    address now. Only one nobody has touched (still open) — a finding a
    person confirmed, assigned or accepted is theirs, and stays. Returns the
    audit entries."""
    events: list[dict] = []
    for kept in stored:
        where = [a for a in (kept.affected or []) if isinstance(a, str)]
        if not where or kept.is_manual:
            continue
        earlier = db.scalars(
            select(Finding)
            .where(
                Finding.target_id == target_id,
                Finding.id != kept.id,
                Finding.status == FindingStatus.OPEN,
                Finding.test_class == kept.test_class,
                Finding.cwe == kept.cwe,
                Finding.param == kept.param,
                Finding.title == kept.title,
                Finding.endpoint.in_(where),
            )
            .order_by(Finding.id)
            .with_for_update(of=Finding)
        ).all()
        for old in earlier:
            old.status = FindingStatus.CLOSED
            note = (
                f"Closed by a scan: the finding at {kept.endpoint} now stands for this "
                "address too (the same thing, read at several addresses, is one finding)."
            )
            old.triage_note = f"{old.triage_note}\n{note}".strip() if old.triage_note else note
            events.append(
                {
                    "action": "finding.grouped",
                    "entity_type": "finding",
                    "entity_id": old.id,
                    "project_id": old.project_id,
                    "target_id": old.target_id,
                    "details": {
                        "from": FindingStatus.OPEN.value,
                        "to": FindingStatus.CLOSED.value,
                        "into": str(kept.id),
                        "scan_id": str(scan_id) if scan_id else None,
                    },
                }
            )
    return events


def _keep_proof(
    db: Session,
    finding: Finding,
    n: NormalizedFinding,
    scan_id: uuid.UUID | None,
    room: int,
) -> int:
    """Store the proof a run brought for a finding as its current proof — what
    an earlier run kept is kept and marked superseded, a retest's stays
    beside it — and its screenshot, each with its digest. Returns what
    is left of the store's room: past it, a finding is stored without proof."""
    rows = []
    for row in n.proof:
        cost = exchanges.size_of(row)
        if cost > room:
            break
        room -= cost
        rows.append(row)
    now = datetime.now(UTC)
    if rows:
        # What an earlier run kept stays, marked as no longer current: proof
        # is evidence of what was seen then (SP 800-115 §7.4).
        db.execute(
            update(FindingExchange)
            .where(
                FindingExchange.finding_id == finding.id,
                FindingExchange.role != exchanges.RETEST,
                FindingExchange.superseded_at.is_(None),
            )
            .values(superseded_at=now)
        )
        db.add_all(
            FindingExchange(
                finding_id=finding.id,
                scan_id=scan_id,
                **evidence_integrity.sealed(row, finding.id),
            )
            for row in rows
        )
        finding.evidence_state = signoff.RECORDED
    if n.screenshot is not None:
        data, content_type = n.screenshot
        if (
            0 < len(data) <= exchanges.MAX_SCREENSHOT
            and content_type in exchanges.SCREENSHOT_TYPES
            and len(data) <= room
        ):
            room -= len(data)
            db.execute(
                update(FindingScreenshot)
                .where(
                    FindingScreenshot.finding_id == finding.id,
                    FindingScreenshot.superseded_at.is_(None),
                )
                .values(superseded_at=now)
            )
            db.add(
                FindingScreenshot(
                    finding_id=finding.id,
                    scan_id=scan_id,
                    content_type=content_type,
                    size=len(data),
                    data=data,
                    **evidence_integrity.sealed_picture(data),
                )
            )
            finding.evidence_state = signoff.RECORDED
    db.flush()
    return room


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
    scan.timeline = _storable(stages.as_list())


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
    :func:`run_scan`.

    A detached run — one a dispatcher started, which may be out for an hour —
    also writes down what each of its stages found as the stage ends, in a
    session of its own (app/scanning/checkpoints.py). They are cleared with
    the write that stores the run's findings, and are what the run is closed
    out with where it never got to that write."""
    with contextlib.ExitStack() as held:
        write_checkpoint = None
        if detach:
            try:
                write_checkpoint, close_checkpoints = checkpoints.live_writer(get_sessionmaker())
                held.callback(close_checkpoints)
            except Exception:  # a safety net that cannot be hung is not why a scan fails
                log.exception("scan %s runs without checkpoints", scan.id)
        return _execute(db, scan, write_request, detach=detach, write_checkpoint=write_checkpoint)


def _execute(
    db: Session,
    scan: Scan,
    write_request: Callable[[ScanRequest], None] | None,
    *,
    detach: bool,
    write_checkpoint: Callable[[ScanCheckpoint], None] | None,
) -> Scan:
    scan.status = ScanStatus.RUNNING
    scan.started_at = scan.started_at or datetime.now(UTC)
    db.flush()
    scan_id, started_at = scan.id, scan.started_at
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
        outcome = run_scan(
            db, scan, write_request, detach=detach, write_checkpoint=write_checkpoint
        )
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
        scan.error = _masked(scan_id, str(e))[:1000]
        scan.requests_made = e.requests_made
        scan.requests_blocked = e.requests_blocked
        scan.finished_at = datetime.now(UTC)
        _close_out(scan, stage.FAILED, "nothing was tested")
        db.flush()
        _log_end(scan)
        return scan
    except Exception as e:  # defensive: a scan must never crash the worker
        log.exception("scan %s failed", scan_id)
        # The failure may be the database's own (the store): the transaction is
        # then over, and nothing more can be written into it — not even that
        # the scan failed. Start a new one; what the failed one held is gone
        # either way.
        db.rollback()
        why = _masked(scan_id, str(e))
        scan.status = ScanStatus.FAILED
        scan.error = _storable(why[:1000])
        scan.started_at = scan.started_at or started_at
        scan.finished_at = datetime.now(UTC)
        # What it sent, it sent: a failed scan is not one that made no requests.
        scan.requests_made, scan.requests_blocked = _TRAFFIC.get(scan_id, (0, 0))
        _close_out(scan, stage.FAILED, _storable(why[:200]))
        # …and what its stages had found before it broke is not lost with it.
        salvage(db, scan)
        db.flush()
        _log_end(scan)
        return scan
    finally:
        _MASKS.pop(scan_id, None)
        _PROGRESS.pop(scan_id, None)
        _STAGES.pop(scan_id, None)
        _ACTIVE.discard(scan_id)
        _STOP_REQUESTED.discard(scan_id)
        _WITHDRAWN.pop(scan_id, None)
        _INTERRUPTED.pop(scan_id, None)
        _TRAFFIC.pop(scan_id, None)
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
    if outcome.inputs is not None:
        scan.inputs = outcome.inputs
    if outcome.site_map is not None:
        scan.site_map = outcome.site_map
    if outcome.found_spec is not None:
        scan.found_spec = outcome.found_spec
    if outcome.seen_api is not None:
        scan.seen_api = outcome.seen_api
    if outcome.places is not None:
        scan.places = outcome.places
    if outcome.ledger is not None:
        scan.ledger = outcome.ledger
    if outcome.rules is not None:
        scan.rules = outcome.rules
    if outcome.next_steps is not None:
        scan.next_steps = outcome.next_steps
    for position, taken in enumerate(outcome.steps or []):
        # Every request a model wrote, and what became of it: on record.
        db.add(
            AiStep(
                scan_id=scan.id,
                project_id=scan.project_id,
                position=position,
                case_no=int(taken.get("case") or 0),
                step_no=int(taken.get("step") or 0),
                about=str(taken.get("about", ""))[:300],
                end=str(taken.get("end", ""))[:16],
                oracle=str(taken.get("oracle", ""))[:40],
                refused=str(taken.get("refused", ""))[:400],
                said=str(taken.get("said", ""))[:400],
                requests=int(taken.get("requests") or 0),
                finding=str(taken.get("finding", ""))[:300],
                note=str(taken.get("note", "")),
                asked=dict(taken.get("asked") or {}),
                fell_back=str(taken.get("fell_back", ""))[:300],
                mode=str(taken.get("mode", ""))[:32],
                model=str(taken.get("model", ""))[:80],
                seat=str(taken.get("seat", ""))[:16],
                usage=dict(taken.get("usage") or {}),
                prompt=str(taken.get("prompt", "")),
                prompt_sha256=str(taken.get("prompt_sha256", ""))[:64],
                answer=str(taken.get("answer", "")),
                prompt_version=str(taken.get("prompt_version", ""))[:40],
                # Whose scan the model was asked in.
                triggered_by=scan.requested_by,
            )
        )
    for position, decided in enumerate(outcome.decisions or []):
        # What the director decided, and what a model was shown: on record.
        db.add(
            AiDecision(
                scan_id=scan.id,
                project_id=scan.project_id,
                position=position,
                family=str(decided.get("family", ""))[:64],
                tier=str(decided.get("tier", ""))[:16],
                by=str(decided.get("by", ""))[:16],
                fell_back=str(decided.get("fell_back", ""))[:300],
                candidates=int(decided.get("candidates") or 0),
                chosen=list(decided.get("chosen") or []),
                why=str(decided.get("why", ""))[:300],
                mode=str(decided.get("mode", ""))[:32],
                model=str(decided.get("model", ""))[:80],
                seat=str(decided.get("seat", ""))[:16],
                usage=dict(decided.get("usage") or {}),
                prompt=str(decided.get("prompt", "")),
                prompt_sha256=str(decided.get("prompt_sha256", ""))[:64],
                answer=str(decided.get("answer", "")),
                prompt_version=str(decided.get("prompt_version", ""))[:40],
                triggered_by=scan.requested_by,
            )
        )
    if outcome.facts:
        # What the run learned is the target's from now on. Never the reason
        # a scan's own results are lost.
        try:
            with db.begin_nested():
                facts.store(db, scan.target_id, scan.id, outcome.facts)
        except Exception:
            log.exception("could not store the facts of scan %s", scan.id)
    if outcome.flow is not None:
        # What a walk learned replaces the flow's chain, and what was said
        # and approved of the earlier one goes with it.
        target_flows.learned(db, scan, outcome.flow)
    scan.finding_ids = outcome.finding_ids
    scan.partial_reason = outcome.partial_reason
    scan.timeline = outcome.timeline
    # The findings are stored: what the stages wrote down on the way goes.
    checkpoints.clear(db, scan.id)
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
                scan.summary = scan_changes.summarize(
                    db,
                    scan,
                    before,
                    suppressed=outcome.findings_suppressed,
                    rule_suggested=outcome.findings_rule_suggested,
                )
        except Exception:
            log.exception("could not summarise the changes of scan %s", scan.id)
    scan.finished_at = datetime.now(UTC)
    db.flush()
    # The audit entries the store owes — a finding a rule marked, one reopened,
    # an acceptance ended — now that every row this run writes is written: the
    # audit log's lock is the last one taken (see ``upsert_findings``).
    for event in outcome.audit_events:
        audit.record(db, **event)
    _log_end(scan)
    return scan


KEPT_NOTE = "what its stages had found before that is kept"


def salvage(db: Session, scan: Scan) -> int:
    """Store what a scan's checkpoints hold, for a run that will not store its
    own findings: its executor is gone, its process was killed, or its own
    store failed. Returns how many findings were kept (0: it had none).

    The findings go through the same fold and the same store as a run's own.
    The scan is whoever closes it out's to mark — failed, and why; this adds
    what was kept to that account, and takes the checkpoints away. In a
    savepoint: a close-out must never be lost for what it could not salvage.
    Does not commit."""
    try:
        with db.begin_nested():
            kept = checkpoints.load(db, scan.id)
            if not kept.findings:
                checkpoints.clear(db, scan.id)
                return 0
            stored = _persist(db, scan, _folded(kept.findings), authenticated=kept.authenticated)
            checkpoints.clear(db, scan.id)
    except Exception:
        log.exception("could not store what scan %s had found before it ended", scan.id)
        return 0
    scan.finding_ids = stored.finding_ids
    scan.findings_total = len(stored.finding_ids)
    scan.findings_new = stored.new
    scan.findings_reopened = stored.reopened
    said = (
        f"{KEPT_NOTE}: {len(stored.finding_ids)} finding(s) of {len(kept.stages)} stage(s) — "
        "the stage it was in when it ended is not among them"
    )
    scan.partial_reason = "; ".join(part for part in (scan.partial_reason or "", said) if part)
    if scan.error and KEPT_NOTE not in scan.error:
        ends = ". Plan the scan again."
        scan.error = (
            scan.error[: -len(ends)] + f"; {KEPT_NOTE}" + ends
            if scan.error.endswith(ends)
            else f"{scan.error}; {KEPT_NOTE}"
        )
    log.warning(
        "scan %s: kept %d finding(s) its stages had written down before it ended",
        scan.id,
        len(stored.finding_ids),
    )
    return len(stored.finding_ids)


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
        salvage(db, scan)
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
