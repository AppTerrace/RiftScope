"""The retest of a finding that was found by changing the target: a plan.

A read-only check is run again for one finding at the press of a button
(app/scanning/retest.py). A class that needs both keys — SQL injection,
command injection, file upload, brute force, API access control, API input
validation — sends what changes the target, and nothing of that kind runs
without a person having read what will be sent. So the retest of such a
finding is a **scan plan**, made here and approved like any plan
(app/scanning/approval.py: never by an API token, and by a second person
where the approval policy asks for one):

  - it holds **one class**, the finding's, and no check beside it;
  - the class is **aimed at the finding's place** (``plan["retest_of"]``): a
    finding at a parameter of a page is retested at that parameter of that
    form or address, one at a path segment, a cookie or a request header at
    that place, one on a function of an API at that function (a Focus plan
    of it). Everything else the class comes across is left alone
    (``attacks.RunState.aim``), and so are the base address, guessed sign-in
    pages and the tests of the target's own sign-in (app/scanning/runner.py);
  - it carries the **destructive authorization only where the project has
    granted it**: without the grant no plan is made;
  - it lists what it will send as the class's plans do (the planner's own
    notes: what the class does to the target, how many requests at most).

When the scan ends the finding's retest is on record as any retest is
(:func:`settle`): the class reported the finding again — still there,
reopened; the class attacked the finding's place to the end and did not —
fixed, closed; anything else (the plan rejected, the scan stopped, the place
no longer found) — no verdict, and the finding goes back to where it was.
The judge of "attacked the place and did not find it" is the one a scan's
"no longer observed" rests on (``findings_scope.could_reobserve``).

What is **not** given a plan, and why (:func:`why_not`):

  - a finding of a **recorded flow**: a flow is tested whole, every test of
    it, and a finding of one test is not a place the class can be aimed at;
  - a finding of the **tests of the target's own sign-in** (user-name
    enumeration, no limit on wrong passwords or codes, the reset form, SQL
    injection at the sign-in): they take the sign-in as a whole, may lock an
    account, and keep no record of which of them reached a verdict;
  - a finding in a **body a page's script sends**: only a scan that crawls
    with its browser comes across that body again;
  - a finding of a class a deployment replaced or switched off.

Each of those is retested by a scan with its class, or by a person
(app/retests.py).
"""

from __future__ import annotations

import logging
import re
import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit, entitlements, notify, target_identities, triage
from app.enums import (
    TERMINAL_SCAN_STATUSES,
    CatalogFunctionStatus,
    DestructiveClass,
    FindingStatus,
    ScanIntensity,
    ScanProfile,
    ScanStatus,
)
from app.findings_scope import could_reobserve
from app.gate import TargetNotActionable, assert_actionable
from app.models import (
    CatalogFunction,
    Finding,
    FindingExchange,
    FindingRetest,
    RetestRoundItem,
    Scan,
    Target,
    User,
)
from app.scanning import (
    api_attacks,
    api_objects,
    api_properties,
    destructive,
    function_writes,
    killswitch,
    plan_basis,
    signin_tests,
    wordlists,
)
from app.scanning import exchanges as exchange_proof
from app.scanning import retest as engine_retest
from app.scanning import settings as scan_settings
from app.scanning.focus import focus_scope_endpoints
from app.scanning.planner import ScanPlan, build_plan
from app.urls import endpoint_identity

log = logging.getLogger("riftscope.retest")

PLAN = "plan"
FIXED, STILL_THERE, INCONCLUSIVE = "fixed", "still_there", "inconclusive"
PLANNED_ACTION = "finding.retest_plan"

# The classes that take a form or a function as a whole: aimed at its path,
# whatever parameter the finding names.
_WHOLE = frozenset(
    {
        DestructiveClass.BRUTE_FORCE,
        DestructiveClass.FILE_UPLOAD_ABUSE,
        DestructiveClass.API_ACCESS_CONTROL,
        DestructiveClass.API_INPUT_VALIDATION,
    }
)
# How a finding at a place beyond the query names it (place_probes.param_of).
_PLACE = re.compile(r"^(?P<name>.+) \((?:request header|cookie)\)$")
_SEGMENT = re.compile(r"^path segment (?P<n>\d{1,3})$")
_BODY = re.compile(r" \((?:JSON field|form field|multipart field)\)$")
# Pages a plan reads to find the finding's place.
_MAX_PAGES = 4


class Refused(Exception):
    """No plan was made. ``status_code`` and ``detail`` are what the API
    answers with."""

    def __init__(self, status_code: int, detail: object) -> None:
        super().__init__(str(detail))
        self.status_code = status_code
        self.detail = detail


def _class_of(finding: Finding) -> DestructiveClass | None:
    try:
        return DestructiveClass(finding.test_class or "")
    except ValueError:
        return None


def why_not(finding: Finding) -> str:
    """Why no retest plan is made for a finding of this kind ("" = one is).
    About the finding alone: what the project has granted is asked when the
    plan is made."""
    dc = _class_of(finding)
    if dc is None:
        if engine_retest.is_two_key(finding):
            return (
                "found by sending a GraphQL mutation: a round of a pentest that lists the "
                "mutation asks again"
            )
        return "its check sends nothing that needs a plan"
    if dc in destructive.FLOW_ONLY:
        return (
            "found by testing a recorded flow, which is tested whole: a scan that tests the "
            "flow asks again"
        )
    if not destructive.is_implemented(dc) or not destructive._built_in(dc):
        return "its class is switched off or replaced on this installation"
    if signin_tests.files(finding.title or ""):
        return (
            "found by the tests of the target's own sign-in, which are run together: a scan "
            "with the class asks again"
        )
    if _BODY.search(finding.param or ""):
        return (
            "found in a body a page's script sends: a scan that crawls with its browser "
            "comes across it again"
        )
    if dc in api_attacks.API_ONLY or finding.catalog_function_id is not None:
        return ""  # which function, the plan says when it is made
    if not (finding.endpoint or "").startswith("/"):
        return "the place it was found at is not an address of the target"
    return ""


def _aim_name(dc: DestructiveClass, finding: Finding) -> str:
    """What of the finding's path the class is aimed at: the parameter or
    the place's own name — or "", for a class that takes the whole form."""
    param = finding.param or ""
    if dc in _WHOLE:
        return ""
    if place := _PLACE.match(param):
        return place.group("name")
    if segment := _SEGMENT.match(param):
        return f"#{int(segment.group('n')) - 1}"
    return param


def _function_ids(db: Session, target: Target, finding: Finding) -> list[uuid.UUID]:
    """The approved functions a retest of ``finding`` is scoped to: every
    method of its path — and, where the path names an object, the function
    that lists its collection, which the class reads to find an object (it
    is read and not attacked: the run is aimed at the finding's path)."""
    path = finding.endpoint or ""
    if finding.catalog_function_id is not None:
        named = db.get(CatalogFunction, finding.catalog_function_id)
        if named is not None and named.target_id == target.id:
            path = named.path
    approved = db.execute(
        select(CatalogFunction.id, CatalogFunction.path, CatalogFunction.method).where(
            CatalogFunction.target_id == target.id,
            CatalogFunction.status == CatalogFunctionStatus.APPROVED,
        )
    ).all()
    here = [fid for fid, fpath, _method in approved if fpath == path]
    if not here:
        return []
    if finding.title in function_writes.TITLES:
        # A higher account's function sent as a lower one: the run makes an
        # account, reads it back and removes it, so the retest needs every
        # function of the collection that does one of those.
        method = (finding.param or "POST").split(" ", 1)[0]
        collection = function_writes.collection_of(method, path)
        mine = [
            fid
            for fid, fpath, fmethod in approved
            if collection and function_writes.collection_of(fmethod, fpath) == collection
        ]
        return list(dict.fromkeys([*here, *mine]))
    split = api_objects._split(path)
    collection = split[0] if split is not None else ""
    lists = [
        fid
        for fid, fpath, method in approved
        if method == "GET" and collection and fpath == collection
    ]
    return [*here, *lists]


def _pages(db: Session, target: Target, finding: Finding, name: str) -> list[dict[str, Any]]:
    """Where the class is given to find the finding's place: the address the
    finding was seen at (query included), and the pages the requests that
    showed it were sent from — a form's action is not always the page that
    shows the form."""
    base = urlsplit(target.base_url)
    origin = (base.scheme.lower(), base.netloc.lower())
    out: list[str] = [engine_retest.observed_url(db, finding, target)]
    kept = db.scalars(
        select(FindingExchange)
        .where(
            FindingExchange.finding_id == finding.id,
            FindingExchange.role != exchange_proof.RETEST,
            FindingExchange.superseded_at.is_(None),
        )
        .order_by(FindingExchange.position)
    )
    for row in kept:
        for header, value in row.request_headers or []:
            if str(header).lower() != "referer" or "[REDACTED" in str(value):
                continue
            parts = urlsplit(str(value))
            if (parts.scheme.lower(), parts.netloc.lower()) == origin:
                out.append(urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, "")))
    return [
        {"url": url, "params": [name] if name and not name.startswith("#") else []}
        for url in list(dict.fromkeys(out))[:_MAX_PAGES]
    ]


def build(db: Session, finding: Finding, target: Target) -> tuple[ScanPlan, ScanProfile]:
    """The plan a retest of ``finding`` gets now. Raises :class:`Refused`."""
    if why := why_not(finding):
        raise Refused(409, f"No retest plan is made for this finding: {why}")
    dc = _class_of(finding)
    assert dc is not None  # noqa: S101 — why_not
    if not target.project.allow_destructive:
        raise Refused(
            409,
            "Destructive testing is not authorized for this project, and a retest of this "
            "finding sends what changes the target: grant it on the project (when the Rules "
            "of Engagement authorize it), or record a retest done by hand",
        )
    name = _aim_name(dc, finding)
    scoped: list[dict] = []
    pages: list[dict[str, Any]] = []
    profile = ScanProfile.FULL
    path = finding.endpoint or "/"
    if dc in api_attacks.API_ONLY or finding.catalog_function_id is not None:
        scoped = focus_scope_endpoints(db, target, _function_ids(db, target, finding))
        if not scoped:
            raise Refused(
                409,
                "No retest plan can be made: the function this was found on is not an "
                "approved function of the target's Function Catalog now",
            )
        profile = ScanProfile.FOCUS
        # A function is taken as it is: its parameters are the class's to try.
        name = "" if dc in _WHOLE else name
    else:
        pages = _pages(db, target, finding, name)
    document = {
        "finding_id": str(finding.id),
        "title": finding.shown_title[:200],
        "class": dc.value,
        "endpoint": path,
        "param": finding.param or "",
        "aim": {"path": endpoint_identity(path, keep_query=False), "name": name},
    }
    plan = build_plan(
        profile,
        ScanIntensity.ACTIVE,
        target,
        scoped,
        destructive=True,
        wordlists=wordlists.load(db),
        settings=scan_settings.load(db),
        only_checks=[],
        attack_only=[dc],
        pages=pages,
        accounts=target_identities.all_for(db, target.id),
        unoffered=api_properties.noted_for(db, target.id) if scoped else None,
        retest_of=document,
    )
    if dc not in plan.destructive_classes:
        raise Refused(409, "No retest plan can be made: the finding's class is not available")
    return plan, profile


def pending(db: Session, finding_id: uuid.UUID) -> FindingRetest | None:
    """The finding's retest plan that has not ended, if it has one."""
    return db.scalar(
        select(FindingRetest)
        .where(
            FindingRetest.finding_id == finding_id,
            FindingRetest.kind == PLAN,
            FindingRetest.outcome == "",
            FindingRetest.scan_id.is_not(None),
        )
        .order_by(FindingRetest.created_at.desc())
        .limit(1)
    )


def make(
    db: Session,
    finding: Finding,
    actor: User,
    *,
    ip: str = "",
    round_id: uuid.UUID | None = None,
) -> Scan:
    """Plan the retest of ``finding``: a scan awaiting approval, and the
    record of a retest whose outcome is not yet known. Flushes; the caller
    commits. Raises :class:`Refused`."""
    if killswitch.is_halted():
        raise Refused(409, "Scanning is halted by the kill switch")
    if not triage.is_active(finding.status):
        raise Refused(409, "Only an open finding can be retested")
    target = db.get(Target, finding.target_id)
    if target is None:
        raise Refused(404, "Finding not found")
    waiting = pending(db, finding.id)
    if waiting is not None:
        raise Refused(
            409,
            {
                "message": "A retest plan of this finding has not ended yet",
                "scan_id": str(waiting.scan_id),
            },
        )
    try:
        assert_actionable(target)
    except TargetNotActionable as e:
        raise Refused(
            409, {"message": "Target is not actionable; retest refused", "reasons": e.reasons}
        ) from e
    plan, profile = build(db, finding, target)
    refused = entitlements.plan_refusal(
        entitlements.current(db), entitlements.plan_features(profile, [], True, target)
    )
    if refused:
        raise Refused(402, "; ".join(refused))
    document = plan_basis.stamp(plan.as_dict(), db, target)
    scan = Scan(
        project_id=target.project_id,
        target_id=target.id,
        requested_by=actor.id,
        status=ScanStatus.AWAITING_APPROVAL,
        profile=profile,
        intensity=ScanIntensity.ACTIVE,
        severity_floor=plan.severity_floor,
        test_classes=[t.value for t in plan.test_classes],
        destructive=True,
        plan=document,
    )
    db.add(scan)
    db.flush()
    db.add(
        FindingRetest(
            finding_id=finding.id,
            kind=PLAN,
            performed_by=actor.id,
            round_id=round_id,
            scan_id=scan.id,
            status_before=finding.status.value,
        )
    )
    audit.record(
        db,
        actor=actor,
        action="scan.plan",
        entity_type="scan",
        entity_id=scan.id,
        project_id=target.project_id,
        target_id=target.id,
        ip=ip,
        details={
            "profile": profile.value,
            "intensity": ScanIntensity.ACTIVE.value,
            "estimated_requests": plan.estimated_requests,
            "destructive": True,
            "checks": [],
            "rate_per_second": plan.rate_per_second,
            "crawl": False,
            "retest_of": str(finding.id),
        },
    )
    audit.record(
        db,
        actor=actor,
        action=PLANNED_ACTION,
        entity_type="finding",
        entity_id=finding.id,
        project_id=finding.project_id,
        target_id=finding.target_id,
        ip=ip,
        details={"scan_id": str(scan.id), "test_class": finding.test_class},
    )
    notify.scan_awaiting_approval(db, scan)
    return scan


# ── When the scan has ended ──────────────────────────────────────────────────


def _verdict(scan: Scan, finding: Finding) -> tuple[str, str]:
    """(outcome, why there is none) of a retest plan whose scan has ended."""
    if scan.status == ScanStatus.REJECTED:
        return INCONCLUSIVE, "the retest plan was rejected: nothing was sent"
    if scan.status == ScanStatus.BLOCKED:
        return INCONCLUSIVE, "the retest plan could not be approved: " + "; ".join(
            str(r) for r in (scan.blocked_reasons or [])[:2]
        )
    if finding.last_scan_id == scan.id:
        # Whatever else became of the run: it saw the finding.
        return STILL_THERE, ""
    if scan.status != ScanStatus.COMPLETED:
        return INCONCLUSIVE, (
            f"the retest's scan ended {scan.status.value.replace('_', ' ')} before the class "
            "had finished"
        )
    if could_reobserve(scan, finding):
        return FIXED, ""
    return INCONCLUSIVE, (
        "the class did not get to attack the place the finding was found at (it is no longer "
        "there as the plan was given it, or the class did not run to its end): this does "
        "not say the finding is gone"
    )


def settle(db: Session, scan: Scan) -> dict[str, Any] | None:
    """Write the outcome of a retest plan whose scan has ended to its record
    and to the finding, as a retest's is written: still there — reopened;
    fixed — closed; no verdict — the finding stays as it is, with why. A
    decision a person took on the finding meanwhile stands (as for any
    retest). Does nothing for a scan that is no retest, has not ended, or
    was settled before. Flushes; the caller commits."""
    document = (scan.plan or {}).get("retest_of") or {}
    if not document or scan.status not in TERMINAL_SCAN_STATUSES:
        return None
    record = db.scalar(
        select(FindingRetest)
        .where(FindingRetest.scan_id == scan.id, FindingRetest.kind == PLAN)
        .with_for_update()
    )
    if record is None or record.outcome:
        return None
    db.execute(select(Finding.id).where(Finding.id == record.finding_id).with_for_update())
    finding = db.get(Finding, record.finding_id)
    if finding is None:
        return None
    db.refresh(finding)
    outcome, why = _verdict(scan, finding)
    now = datetime.now(UTC)
    out: dict[str, Any] = {
        "verdict": {FIXED: "fixed", STILL_THERE: "reproduced"}.get(outcome, "inconclusive"),
        "scan_id": str(scan.id),
        "applied": False,
    }
    if why:
        out["reason"] = why[:600]
    decided = finding.status.value != record.status_before and finding.last_scan_id != scan.id
    if decided:
        # A person moved it on while the plan waited or ran: theirs stands.
        out["decided_meanwhile"] = finding.status.value
    else:
        finding.last_retest_at = now
        finding.retest_reproduced = None if outcome == INCONCLUSIVE else outcome == STILL_THERE
        finding.retest_evidence = ""
        if outcome == FIXED:
            finding.status = FindingStatus.CLOSED
            finding.triage_note = engine_retest._without_note(finding.triage_note)
        elif outcome == STILL_THERE:
            finding.status = FindingStatus.REOPENED
            finding.triage_note = engine_retest._without_note(finding.triage_note)
        else:
            finding.triage_note = engine_retest._with_note(finding.triage_note, now, why)
        out["applied"] = True
    record.outcome = outcome
    record.note = why
    record.status_after = finding.status.value
    record.finished_at = now
    out["status"] = finding.status.value
    for item in db.scalars(
        select(RetestRoundItem).where(
            RetestRoundItem.scan_id == scan.id, RetestRoundItem.finding_id == finding.id
        )
    ):
        item.state = outcome
        item.reason = why
        item.retest_id = record.id
        item.updated_at = now
    db.flush()
    audit.record(
        db,
        action=engine_retest.RESULT_ACTION,
        entity_type="finding",
        entity_id=finding.id,
        project_id=finding.project_id,
        target_id=finding.target_id,
        details=out,
    )
    if outcome == STILL_THERE and out["applied"]:
        notify.finding_reopened(db, finding)
    return out


def settle_ended(db: Session) -> int:
    """Settle every retest plan whose scan has ended and whose outcome is not
    written yet: one that was rejected, stopped, or run by another process.
    Commits each. Returns how many."""
    ids = list(
        db.scalars(
            select(FindingRetest.scan_id)
            .join(Scan, Scan.id == FindingRetest.scan_id)
            .where(
                FindingRetest.kind == PLAN,
                FindingRetest.outcome == "",
                Scan.status.in_(TERMINAL_SCAN_STATUSES),
            )
            .limit(200)
        )
    )
    done = 0
    for scan_id in ids:
        scan = db.get(Scan, scan_id)
        if scan is None:
            continue
        try:
            if settle(db, scan) is not None:
                done += 1
            db.commit()
        except Exception:
            db.rollback()
            log.exception("could not settle the retest plan %s", scan_id)
    return done
