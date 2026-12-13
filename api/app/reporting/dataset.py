"""Assemble the single-source report dataset from stored findings.

Returns a plain, JSON-serializable dict that every renderer consumes, so an
executive summary, a technical report, a tracker export and a SARIF file all
describe exactly the same findings. No formatting or translation here — that is
the renderers' job (via i18n).
"""

from __future__ import annotations

import base64
import hashlib
import json
import uuid
from collections.abc import Collection
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session, undefer

from app import (
    APP_VERSION,
    attachments,
    compliance,
    crypto_inventory,
    evidence_integrity,
    exploitation,
    finding_text,
    mappings,
    methodology,
    methods,
    pentests,
    provisions,
    report_identity,
    signoff,
    top10,
    triage,
)
from app import cwe as cwe_list
from app.ai.types import ProposalStatus
from app.apk.scope import ApkScope
from app.enums import (
    FindingStatus,
    Priority,
    ResolutionStack,
    ScanEngine,
    ScanStatus,
    Severity,
    TargetAuthKind,
    TargetType,
    VerificationStatus,
)
from app.findings_scope import in_latest_scan, latest_scans
from app.models import (
    AiDecision,
    AiProposal,
    AiStep,
    ApkAnalysis,
    Finding,
    FindingAttachment,
    FindingExchange,
    FindingRetest,
    FindingScreenshot,
    Pentest,
    Project,
    ResolutionGuide,
    RetestRound,
    Scan,
    Target,
    User,
)
from app.reporting import firm
from app.reporting.methodology_text import TITLES as CASE_TITLES
from app.reporting.mitigation import mitigation_for
from app.reporting.proof import exchange_dict
from app.scanning import cve_feed, exchanges, followups, impact

_SEVERITIES = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
_SEV_RANK = {s: i for i, s in enumerate(_SEVERITIES)}
_PRIO_RANK = {Priority.P1: 0, Priority.P2: 1, Priority.P3: 2, Priority.P4: 3, None: 9}

RESOLVED_STATUSES = (FindingStatus.CLOSED, FindingStatus.REMEDIATED)

# Status groups for the remediation-progress chart, in reading order.
STATUS_GROUPS: list[tuple[str, tuple[FindingStatus, ...]]] = [
    ("open", (FindingStatus.OPEN, FindingStatus.CONFIRMED, FindingStatus.REOPENED)),
    (
        "in_remediation",
        (
            FindingStatus.ASSIGNED,
            FindingStatus.IN_PROGRESS,
            FindingStatus.FIX_CLAIMED,
            FindingStatus.RETEST,
        ),
    ),
    ("resolved", RESOLVED_STATUSES),
    ("risk_accepted", (FindingStatus.RISK_ACCEPTED,)),
    ("false_positive", (FindingStatus.FALSE_POSITIVE,)),
]


def _resolution_index(db: Session, cwes: set[str]) -> dict[tuple[str, str], ResolutionGuide]:
    if not cwes:
        return {}
    guides = db.scalars(select(ResolutionGuide).where(ResolutionGuide.cwe.in_(cwes))).all()
    return {(g.cwe, g.stack.value): g for g in guides}


def _resolution_for(
    idx: dict[tuple[str, str], ResolutionGuide], cwe: str, stack: ResolutionStack
) -> dict | None:
    g = idx.get((cwe, stack.value)) or idx.get((cwe, ResolutionStack.GENERIC.value))
    if g is None:
        return None
    return {
        "cwe": g.cwe,
        "stack": g.stack.value,
        "title": g.title,
        "summary": g.summary,
        "short_term": g.short_term,
        "permanent_fix": g.permanent_fix,
        "code_example": g.code_example,
        "code_language": g.code_language,
        "references": list(g.references),
    }


def _finding_dict(
    f: Finding, hostname: str, stack: ResolutionStack, idx, base_url: str = ""
) -> dict:
    trace = None
    if f.catalog_function is not None:
        fn = f.catalog_function
        trace = {
            "function_name": fn.name,
            "method": fn.method,
            "path": fn.path,
            "source_section": fn.source_section,
            "spec_filename": fn.spec.filename if fn.spec else "",
        }
    return {
        "id": str(f.id),
        "fingerprint": f.fingerprint,
        # The title a reader is shown: a person's, where they gave an
        # engine's finding one. The engine's own stays beside it.
        "title": f.title_override or f.title,
        "engine_title": f.title if f.title_override else "",
        "description": f.description,
        "severity": f.severity.value,
        "confidence": f.confidence.value,
        # A person's CVSS 3.1 rating where they gave one, else the rating the
        # finding's source gave, with the CVSS version its vector declares
        # (app/cvss_version.py): 3.1 or 3.0 from an engine, sometimes 2.0 or
        # 4.0 from an imported file. The keys are named for the common case.
        "cvss3_score": f.person_cvss3_score if f.person_cvss3_vector else f.cvss_score,
        "cvss3_vector": f.person_cvss3_vector or f.cvss_vector,
        "cvss3_version": f.cvss3_shown_version,
        "cvss3_by_person": bool(f.person_cvss3_vector),
        # What a person added (app/routers/finding_work.py).
        "steps_to_reproduce": f.steps_to_reproduce,
        "impact": f.impact,
        "tester_remediation": f.tester_remediation,
        "tester_references": [
            {"title": str(r.get("title") or ""), "url": str(r.get("url") or "")}
            for r in (f.tester_references or [])
            if isinstance(r, dict)
        ],
        "test_case_id": f.test_case_id,
        "test_case_titles": CASE_TITLES.get(f.test_case_id, {}) if f.test_case_id else {},
        # An imported finding's tool, and the tools that reported it too.
        "source_tool": f.source_tool,
        "also_reported_by": sorted(
            {str(e.get("tool")) for e in (f.also_reported_by or []) if isinstance(e, dict)}
            - {"", "None"}
        ),
        # The files a person attached: filled in by :func:`_attach_files`.
        "attachments": [],
        "cvss4_score": f.cvss4_score,
        "cvss4_vector": f.cvss4_vector,
        "severity_confirmed": f.severity_confirmed,
        "priority": f.priority.value if f.priority else None,
        "status": f.status.value,
        "cwe": f.cwe,
        "cve": f.cve,
        "owasp_category": f.owasp_category,
        "endpoint": f.endpoint,
        "param": f.param,
        "evidence": f.evidence,
        "remediation": f.remediation,
        "references": list(f.reference_links or []),
        "engine": f.engine.value,
        "is_manual": f.is_manual,
        # The other addresses this finding stands for: the same property of
        # an answer, read at each of them (app/scanning/runner.py, _grouped).
        "affected": [str(a) for a in (f.affected or [])],
        "assignee": f.assignee.name if f.assignee else None,
        "fix_note": f.fix_note,
        "triage_note": f.triage_note,
        "risk_accepted_until": f.risk_accepted_until.isoformat() if f.risk_accepted_until else None,
        "times_seen": f.times_seen,
        "last_seen_at": f.last_seen_at.isoformat() if f.last_seen_at else None,
        # Filed from a newer CVE feed held against a version on record, and
        # not observed since (app/scanning/rematch.py): a report says so.
        "feed_matched_at": f.feed_matched_at.isoformat() if f.feed_matched_at else None,
        "created_at": f.created_at.isoformat() if f.created_at else None,
        "target_id": str(f.target_id),
        "target_hostname": hostname,
        # What the remediation advice is tailored with: which check found it,
        # where the target lives, and the stack its code examples are written for.
        "test_class": f.test_class,
        # The registered check that filed it, its version, and the version of
        # the definitions it was filed under (docs/checks.md).
        "check_id": f.check_id,
        "check_version": f.check_version,
        "definitions_version": f.definitions_version,
        # The compliance controls a person mapped it to, and the same on one line.
        "compliance": compliance.resolve(f.compliance),
        "compliance_text": compliance.short_text(f.compliance),
        "base_url": base_url,
        "stack": stack.value,
        "trace": trace,
        "guide": _resolution_for(idx, f.cwe, stack) if f.cwe else None,
        # The requests and answers that showed it, and the picture the scan's
        # browser took: filled in by :func:`_attach_proof` for a whole report.
        "proof": [],
        "screenshot": None,
        # Steps to see it again, each a sentence and a command, made from the
        # same kept requests (scanning/exchanges.py).
        "steps": [],
    }


def _epss(f: Finding, table: cve_feed.Exploitation | None) -> dict | None:
    """EPSS for a finding, as a report carries it: None when the finding names
    no CVE, ``known`` False when it keeps no score. The values are the ones
    the finding keeps (app/exploitation.py), so a report says which score, of
    which day and model, the finding was rated with; what the feed in use says
    at the time of the report is ``now``, and only where it differs."""
    view = exploitation.epss_shown(f, table)
    if view is None:
        return None
    now = view.now
    return {
        "known": view.known,
        "cve": view.cve,
        "score": view.score,
        "percentile": view.percentile,
        "scored_on": view.scored_on.isoformat() if view.scored_on else None,
        "model_version": view.model_version,
        "age_days": view.age_days,
        "stale": view.stale,
        "now": {
            "cve": now.cve,
            "score": now.score,
            "percentile": now.percentile,
            "scored_on": now.scored_on.isoformat() if now.scored_on else None,
            "model_version": now.model_version,
        }
        if now is not None
        else None,
    }


def _attach_proof(db: Session, rows: list[dict]) -> None:
    """Give each finding of a report what was kept as its proof."""
    by_id = {uuid.UUID(d["id"]): d for d in rows}
    if not by_id:
        return
    kept = db.scalars(
        select(FindingExchange)
        .where(
            FindingExchange.finding_id.in_(list(by_id)),
            FindingExchange.superseded_at.is_(None),
        )
        .order_by(
            FindingExchange.finding_id,
            (FindingExchange.role == "retest").asc(),
            FindingExchange.position,
            FindingExchange.created_at,
        )
    ).all()
    of_finding: dict[uuid.UUID, list[FindingExchange]] = {}
    for row in kept:
        by_id[row.finding_id]["proof"].append(exchange_dict(row))
        of_finding.setdefault(row.finding_id, []).append(row)
    for finding_id, rows_kept in of_finding.items():
        by_id[finding_id]["steps"] = [
            {"n": step["n"], "says": step["says"], "curl": step["curl"]}
            for step in exchanges.steps(rows_kept)
        ]
    shots = db.scalars(
        select(FindingScreenshot)
        .where(
            FindingScreenshot.finding_id.in_(list(by_id)),
            FindingScreenshot.superseded_at.is_(None),
        )
        .options(undefer(FindingScreenshot.data))
    ).all()
    for shot in shots:
        by_id[shot.finding_id]["screenshot"] = {
            "content_type": shot.content_type,
            "size": shot.size,
            "data": base64.b64encode(shot.data).decode("ascii"),
            "digest": shot.digest,
            "digest_alg": shot.digest_alg,
            "intact": evidence_integrity.screenshot_intact(shot),
        }


def _attach_retests(db: Session, rows: list[dict], viewer: User) -> None:
    """Give each finding of a report its retests on record (app/retests.py),
    oldest first: how it was retested, who did it or started it, when, in
    which round and with what outcome. People are named for the team: a
    report a client viewer generates does not say who (app/retest_view.py)."""
    for row in rows:
        row["retests"] = []
    by_id = {uuid.UUID(d["id"]): d for d in rows}
    if not by_id:
        return
    kept = db.scalars(
        select(FindingRetest)
        .where(FindingRetest.finding_id.in_(list(by_id)))
        .order_by(FindingRetest.finding_id, FindingRetest.created_at, FindingRetest.id)
    ).all()
    if not kept:
        return
    # Read here: app/retests.py reads the reports' own modules.
    from app import retest_view

    who = retest_view.names(db, viewer, [r.performed_by for r in kept])
    wanted = {r.round_id for r in kept if r.round_id}
    rounds: dict[uuid.UUID, str] = {}
    if wanted:
        for round_id, name in db.execute(
            select(RetestRound.id, RetestRound.name).where(RetestRound.id.in_(wanted))
        ):
            rounds[round_id] = name
    for r in kept:
        by_id[r.finding_id]["retests"].append(
            {
                # engine | plan | person
                "kind": r.kind,
                # "" while not known | fixed | still_there | inconclusive
                "outcome": r.outcome,
                "by": who.get(r.performed_by, "") if r.performed_by else "",
                "started_at": r.created_at.isoformat() if r.created_at else None,
                "finished_at": r.finished_at.isoformat() if r.finished_at else None,
                "round_id": str(r.round_id) if r.round_id else None,
                "round": rounds.get(r.round_id, "") if r.round_id else "",
                "status_before": r.status_before,
                "status_after": r.status_after,
                # A person's: what was done, in their words. The engine's and
                # a plan's: why there was no verdict, where there was none.
                "note": r.note,
            }
        )


# Pictures a person attached that a report prints under their finding: this
# many, each no larger than this. The rest, and files of other kinds, are
# listed by name and hash.
MAX_FIGURES = 6
MAX_FIGURE_BYTES = 4 * 1024 * 1024
_FIGURE_TYPES = ("image/png", "image/jpeg")


def _attach_files(db: Session, rows: list[dict]) -> None:
    """Give each finding of a report the files a person attached to it: every
    one by name, size and hash; a picture with its bytes, to be printed as an
    evidence figure with its caption."""
    by_id = {uuid.UUID(d["id"]): d for d in rows}
    if not by_id:
        return
    # A client's signed acceptance of the risk is not evidence of the finding:
    # it is named with the acceptance (reporting/firm.py ``acceptances``).
    files = db.scalars(
        select(FindingAttachment)
        .where(
            FindingAttachment.finding_id.in_(list(by_id)),
            FindingAttachment.kind == attachments.EVIDENCE,
        )
        .order_by(FindingAttachment.finding_id, FindingAttachment.created_at, FindingAttachment.id)
    ).all()
    figures: dict[uuid.UUID, dict] = {}
    shown: dict[uuid.UUID, int] = {}
    for file in files:
        entry = {
            "filename": file.filename,
            "content_type": file.content_type,
            "size": file.size,
            "sha256": file.sha256,
            "caption": file.caption,
            "data": None,
        }
        by_id[file.finding_id]["attachments"].append(entry)
        if (
            file.content_type in _FIGURE_TYPES
            and file.size <= MAX_FIGURE_BYTES
            and shown.get(file.finding_id, 0) < MAX_FIGURES
        ):
            shown[file.finding_id] = shown.get(file.finding_id, 0) + 1
            figures[file.id] = entry
    if not figures:
        return
    for file_id, data in db.execute(
        select(FindingAttachment.id, FindingAttachment.data).where(
            FindingAttachment.id.in_(list(figures))
        )
    ):
        figures[file_id]["data"] = base64.b64encode(data).decode("ascii")


def _any_login(targets: list[Target]) -> list[Target]:
    return [t for t in targets if getattr(t, "auth_kind", None) not in (None, TargetAuthKind.NONE)]


def _ojk_annex(targets: list[Target], findings: list[dict], with_accounts: bool) -> dict:
    """What a bank reports of a vulnerability-based security test, in the
    order of PADK OJK 1/2026 Format 3.2.14 — as far as this report knows it.
    What only the bank knows (whether an asset is development or production,
    what a finding means for the continuity of its business) is left for the
    bank to state, and said to be."""
    return {
        # A. Scope: the assets tested; the purpose and the method.
        "assets": [
            {
                "name": t.label or t.hostname,
                "address": t.base_url or t.hostname,
                "type": t.type.value,
            }
            for t in targets
        ],
        "method": "grey" if with_accounts else "black",
        # B. Findings and their criticality; C. where each stands.
        "findings": [
            {
                "ref": f["ref"],
                "title": f["title"],
                "severity": f["severity"],
                "status": f["status"],
                "assignee": f.get("assignee") or "",
                "fix_note": f.get("fix_note") or "",
            }
            for f in findings
        ],
    }


def _compliance_summary(findings: list[dict]) -> list[dict]:
    """The controls the report's findings are mapped to, in the catalog's
    order, each with the findings that bear on it and the worst of them.

    Counts what was mapped, not what applies: a finding nobody mapped is in
    none of the rows, and a control with no row is not thereby met."""
    rows: dict[tuple[str, str], dict] = {}
    for f in findings:
        for c in f["compliance"]:
            row = rows.setdefault(
                (c["framework"], c["control"]), {**c, "refs": [], "worst": "info"}
            )
            row["refs"].append(f["ref"])
            if _SEV_RANK[Severity(f["severity"])] < _SEV_RANK[Severity(row["worst"])]:
                row["worst"] = f["severity"]
    # (A reference the catalog no longer holds still counts; it sorts last.)
    return [rows[key] for key in sorted(rows, key=compliance.position)]


def finding_advice(db: Session, finding: Finding, lang: str, stack: ResolutionStack) -> dict:
    """The remediation advice for one finding, as the reports compute it.

    ``stack`` is normally the target's own; the app passes another to preview the
    code example for a different technology."""
    target = db.get(Target, finding.target_id)
    idx = _resolution_index(db, {finding.cwe}) if finding.cwe else {}
    row = _finding_dict(
        finding,
        target.hostname if target else "",
        stack,
        idx,
        target.base_url if target else "",
    )
    return mitigation_for(row, row.pop("guide"), lang, stack.value)


def _stats(findings: list[dict]) -> dict:
    by_sev = {s.value: 0 for s in _SEVERITIES}
    open_by_sev = {s.value: 0 for s in _SEVERITIES}
    by_status: dict[str, int] = {}
    by_priority = {p.value: 0 for p in Priority}
    resolved = risk_accepted = false_positive = open_count = 0

    for f in findings:
        by_sev[f["severity"]] += 1
        by_status[f["status"]] = by_status.get(f["status"], 0) + 1
        if f["priority"]:
            by_priority[f["priority"]] += 1
        status = FindingStatus(f["status"])
        if status in RESOLVED_STATUSES:
            resolved += 1
        elif status == FindingStatus.RISK_ACCEPTED:
            risk_accepted += 1
        elif status == FindingStatus.FALSE_POSITIVE:
            false_positive += 1
        if triage.is_active(status):
            open_count += 1
            open_by_sev[f["severity"]] += 1

    by_group = {name: 0 for name, _ in STATUS_GROUPS}
    for f in findings:
        for name, statuses in STATUS_GROUPS:
            if FindingStatus(f["status"]) in statuses:
                by_group[name] += 1

    actionable = len(findings) - false_positive
    handled = resolved + risk_accepted
    remediation_pct = round(handled / actionable * 100) if actionable else 100
    highest = next((s.value for s in _SEVERITIES if open_by_sev[s.value] > 0), None)
    return {
        "total": len(findings),
        # Findings that are findings: everything but the false positives. Each
        # is resolved, risk-accepted or open.
        "confirmed": actionable,
        "open": open_count,
        "resolved": resolved,
        "risk_accepted": risk_accepted,
        "false_positive": false_positive,
        "by_severity": by_sev,
        "open_by_severity": open_by_sev,
        "by_status": by_status,
        "by_status_group": by_group,
        "by_priority": by_priority,
        "remediation_pct": remediation_pct,
        "highest_open_severity": highest,
        "max_cvss4": max((f["cvss4_score"] for f in findings), default=0.0),
    }


def _owasp_label(row: dict, lang: str, edition: str) -> str:
    """A finding's OWASP categories in one line: of the edition the report
    counts by first, then of the other, then of the API list and of a list for
    AI applications. One filed under
    another list (an app's, under the Mobile Top 10) is shown as written."""
    filed = row["owasp"]
    order = (
        edition,
        *(e for e in top10.editions() if e != edition),
        *top10.api_lists(),
        *top10.ai_lists(),
    )
    said = [top10.label(filed[key], lang) for key in order if filed.get(key)]
    return " · ".join(said) or row["owasp_category"]


# How far a category was tested, as a row of the table says it.
T10_FINDINGS, T10_TESTED, T10_PARTLY = "findings", "tested", "partly"
T10_NOT_TESTED, T10_PERSON, T10_NO_CASE = "not_tested", "person", "no_case"
_T10_RAN = (methodology.TESTED, methodology.BY_HAND)
_T10_SOME = (methodology.PARTLY_TESTED, methodology.INCOMPLETE, methodology.FINDING)


def _top10_testing(code_cases: tuple[str, ...], coverage: list[dict]) -> dict:
    """Where the test cases that bear on one category stand, over the
    targets of the report the method applies to: one count per case and
    target. A case a person recorded as not applicable to a target is left
    out for that target."""
    counts = {"tested": 0, "partly": 0, "not_tested": 0, "person": 0, "total": 0}
    wanted = set(code_cases)
    for target in coverage:
        for item in target["items"]:
            if item["id"] not in wanted or item["status"] == methodology.NOT_APPLICABLE:
                continue
            counts["total"] += 1
            if item["status"] in _T10_RAN:
                counts["tested"] += 1
            elif item["status"] in _T10_SOME:
                counts["partly"] += 1
            elif item["status"] == methodology.NOT_TESTED:
                counts["not_tested"] += 1
            else:
                counts["person"] += 1
    return counts


def _top10_state(total: int, cases: dict) -> str:
    """A category with nothing filed under it was tested, tested in part,
    not tested, or is a person's to test: the table says which, so that an
    empty row is not read as a sound one."""
    if total:
        return T10_FINDINGS
    if not cases["total"]:
        return T10_NO_CASE
    if cases["tested"] == cases["total"]:
        return T10_TESTED
    if cases["tested"] or cases["partly"]:
        return T10_PARTLY
    if cases["not_tested"]:
        return T10_NOT_TESTED
    return T10_PERSON


def _top10(
    findings: list[dict], lang: str, edition: str, coverage: list[dict] | None = None
) -> dict:
    """The findings by category of one edition of the Top 10: every category
    of the list, in its order, with the findings filed under it. A false
    positive is in no row; a finding whose weakness is in no category of the
    edition is counted beside the table, not left out in silence.

    ``coverage``: the report's coverage matrix (:func:`_methodology`). With
    it each row also says how far the category was tested: by the cases of
    the method that bear on it (``methodology.cases_of_top10``) and where
    each stands on each target. Without one — no target of the report is of
    a kind the method applies to — the rows say nothing of testing."""
    rows: dict[str, dict] = {
        code: {
            "code": code,
            "name": top10.name(code, lang),
            "total": 0,
            "open": 0,
            "worst": None,
            "refs": [],
        }
        for code in top10.categories(edition)
    }
    unfiled = 0
    for f in findings:
        if f["status"] == FindingStatus.FALSE_POSITIVE.value:
            continue
        row = rows.get(f["owasp"].get(edition, ""))
        if row is None:
            unfiled += 1
            continue
        row["total"] += 1
        row["refs"].append(f["ref"])
        if triage.is_active(FindingStatus(f["status"])):
            row["open"] += 1
        worst = row["worst"]
        if worst is None or _SEV_RANK[Severity(f["severity"])] < _SEV_RANK[Severity(worst)]:
            row["worst"] = f["severity"]
    if coverage:
        of = methodology.cases_of_top10(edition)
        for code, row in rows.items():
            row["cases"] = _top10_testing(of.get(code, ()), coverage)
            row["testing"] = _top10_state(row["total"], row["cases"])
    return {
        "edition": edition,
        "label": f"OWASP Top 10:{edition}",
        "rows": list(rows.values()),
        "filed": sum(row["total"] for row in rows.values()),
        "unfiled": unfiled,
        # Whether the rows say how far each category was tested.
        "tested": bool(coverage),
    }


def _risk_rating(stats: dict) -> str:
    """Overall rating: the highest open severity; 'minimal' when only informational
    observations (or nothing) remain open."""
    highest = stats["highest_open_severity"]
    return "minimal" if highest in (None, "info") else highest


def _categories(findings: list[dict], limit: int = 6) -> list[dict]:
    """Open, non-informational findings per weakness (CWE), most frequent first."""
    counts: dict[str, dict] = {}
    for f in findings:
        # Informational observations and unclassified (CWE-0) items say little
        # about weaknesses; leave them out of the ranking.
        if (
            not triage.is_active(FindingStatus(f["status"]))
            or f["severity"] == Severity.INFO.value
            or f["cwe"] in ("", "CWE-0")
        ):
            continue
        cwe = f["cwe"]
        c = counts.setdefault(
            cwe, {"cwe": cwe, "name": cwe_list.short_name(cwe) or cwe, "count": 0, "worst": "info"}
        )
        c["count"] += 1
        if _SEV_RANK[Severity(f["severity"])] < _SEV_RANK[Severity(c["worst"])]:
            c["worst"] = f["severity"]
    ranked = sorted(
        counts.values(), key=lambda c: (-c["count"], _SEV_RANK[Severity(c["worst"])], c["cwe"])
    )
    return ranked[:limit]


def _matrix(findings: list[dict]) -> dict:
    """Open findings by severity x confidence — the risk matrix."""
    grid = {s.value: {"high": 0, "medium": 0, "low": 0} for s in _SEVERITIES}
    for f in findings:
        if triage.is_active(FindingStatus(f["status"])):
            grid[f["severity"]][f["confidence"]] = grid[f["severity"]].get(f["confidence"], 0) + 1
    return grid


def _coverage(db: Session, targets: list[Target], latest: dict) -> dict:
    """What was tested: completed scans per target and the latest run's reach."""
    scans = db.scalars(
        select(Scan).where(
            Scan.target_id.in_([t.id for t in targets]), Scan.status == ScanStatus.COMPLETED
        )
    ).all()
    # A mobile app is analysed, not scanned: its analyses stand where another
    # target's completed scans do (app/apk/).
    analyses: dict = {}
    for a in db.scalars(
        select(ApkAnalysis)
        .where(ApkAnalysis.target_id.in_([t.id for t in targets]))
        .order_by(ApkAnalysis.created_at)
    ):
        analyses.setdefault(a.target_id, []).append(a)
    per_target = []
    requests = checks = 0
    # What the latest run of each target sent under each impact class
    # (app/scanning/impact.py), as its stages recorded it; a run from before
    # they did adds nothing here.
    sent_as: dict[str, dict[str, int]] = {}
    first: datetime | None = None
    last: datetime | None = None
    for t in targets:
        builds = analyses.get(t.id, [])
        if t.type == TargetType.MOBILE_APP and builds:
            for a in builds:
                first = a.created_at if first is None or a.created_at < first else first
                last = a.created_at if last is None or a.created_at > last else last
            per_target.append(
                {
                    "hostname": t.hostname,
                    "scans": len(builds),
                    "last_scan_at": builds[-1].created_at.isoformat(),
                    "latest_requests": 0,  # nothing is sent: the file is read
                    "latest_checks": len(builds[-1].checks or {}),
                    "latest_profile": "ipa" if builds[-1].platform == "ios" else "apk",
                    "latest_intensity": None,
                }
            )
            continue
        mine = [s for s in scans if s.target_id == t.id]
        # ``latest`` maps a target to its latest completed scan (the row itself).
        newest = latest.get(t.id)
        reqs = n_checks = 0
        if newest:
            # Engine coverage counts each check's requests (Nuclei's included); runs
            # from before coverage was recorded fall back to the scan's own totals.
            reqs = sum(int(c.get("requests", 0) or 0) for c in newest.engines.values())
            reqs = reqs or newest.requests_made
            # A crawl has a coverage entry (its requests count) but is not a check.
            n_checks = len([k for k in newest.engines if k != "crawl"]) or len(
                newest.plan.get("test_classes", [])
            )
        requests += reqs
        checks = max(checks, n_checks)
        for at, stage in enumerate((newest.timeline or []) if newest else []):
            if isinstance(stage, dict) and isinstance(stage.get("sent"), dict):
                sent_as[f"{t.id}:{at}"] = {
                    str(k): int(v) for k, v in stage["sent"].items() if isinstance(v, int)
                }
        for s in mine:
            when = s.finished_at or s.created_at
            first = when if first is None or when < first else first
            last = when if last is None or when > last else last
        per_target.append(
            {
                "hostname": t.hostname,
                "scans": len(mine),
                "last_scan_at": (newest.finished_at or newest.created_at).isoformat()
                if newest
                else None,
                "latest_requests": reqs,
                "latest_checks": n_checks,
                "latest_profile": newest.profile.value if newest else None,
                "latest_intensity": newest.intensity.value if newest else None,
            }
        )
    return {
        "scans_completed": len(scans),
        "requests_latest": requests,
        # {class: requests}, least first; empty where no run recorded it.
        "impact_sent": impact.totals(sent_as),
        "checks": checks,
        "first_scan_at": first.isoformat() if first else None,
        "last_scan_at": last.isoformat() if last else None,
        "targets": per_target,
    }


def _method_records(
    db: Session, project: Project, targets: list[Target], data: dict
) -> dict[str, int]:
    """What the engagement has on record, by the names a table of phases may
    use (app/methods.py, ``RECORDS``): each a count this dataset already
    holds, so that a phase is stated as carried out on nothing else."""
    coverage = data["coverage"]
    sent = coverage.get("impact_sent") or {}
    cases = 0
    for target in data.get("methodology") or []:
        n = target["summary"]
        cases += n["tested"] + n["by_hand"] + n["partly"] + n["finding"]
    return {
        "roe_signed": int(project.roe_signed_on is not None),
        "targets_verified": sum(
            1 for t in targets if t.verification_status == VerificationStatus.VERIFIED
        ),
        "places_known": int(coverage.get("places_known") or 0),
        "requests_reads": int(sent.get("reads", 0)),
        "requests_probes": int(sent.get("probes", 0)),
        # A mobile build that was analysed stands where a completed scan does.
        "scans_completed": sum(int(t["scans"]) for t in coverage.get("targets") or []),
        "cases_tested": cases,
        "design_rules": int(coverage.get("design_rules") or 0),
        "requests_attack": int(sent.get("changes_state", 0)) + int(sent.get("destructive", 0)),
        "attack_scans": int(bool(coverage.get("destructive"))),
        # The report that states this is itself the record of reporting.
        "report": 1,
        # Retests of these targets' findings that ended with an outcome
        # (app/retests.py): the engine's, a plan's or a person's.
        "retests": int(
            db.scalar(
                select(func.count())
                .select_from(FindingRetest)
                .join(Finding, Finding.id == FindingRetest.finding_id)
                .where(
                    Finding.target_id.in_([t.id for t in targets]),
                    FindingRetest.outcome != "",
                )
            )
            or 0
        )
        if targets
        else 0,
        "findings_reported": int(coverage.get("findings_reported") or 0),
    }


def _ran_destructive(db: Session, targets: list[Target]) -> bool:
    """Whether any scan of these targets ran with the destructive
    authorization: what the report says of its method depends on it."""
    if not targets:
        return False
    return (
        db.scalar(
            select(Scan.id)
            .where(
                Scan.target_id.in_([t.id for t in targets]),
                Scan.destructive.is_(True),
                Scan.started_at.is_not(None),
            )
            .limit(1)
        )
        is not None
    )


def _ahead_of_time(db: Session, targets: list[Target]) -> dict[str, Any]:
    """What ran without a person's click for each scan, so that the report's
    method says it: rounds started inside the limits of an engagement a
    person approved once, and decisions about the order of a run's tests
    that a model answered (app/ai/director.py)."""
    if not targets:
        return {
            "engagement_rounds": 0,
            "director_decisions": 0,
            "model_steps": 0,
            "model_requests": 0,
            "places_known": 0,
            "places_tested": 0,
            "places_not_tested": 0,
            "places_untested": dict(_NONE_UNTESTED),
            **_design_rules(db, []),
        }
    ids = [t.id for t in targets]
    places_counted, places_untested = _places_read(db, [(t.id, t.hostname) for t in targets])
    rounds = db.scalar(
        select(func.count())
        .select_from(Scan)
        .where(
            Scan.target_id.in_(ids),
            Scan.engagement_id.is_not(None),
            Scan.started_at.is_not(None),
        )
    )
    decisions = db.scalar(
        select(func.count())
        .select_from(AiDecision)
        .join(Scan, Scan.id == AiDecision.scan_id)
        .where(Scan.target_id.in_(ids), AiDecision.by == "model")
    )
    wrote = db.execute(
        select(func.count(), func.coalesce(func.sum(AiStep.requests), 0))
        .select_from(AiStep)
        .join(Scan, Scan.id == AiStep.scan_id)
        .where(Scan.target_id.in_(ids), AiStep.requests > 0)
    ).one()
    return {
        "engagement_rounds": int(rounds or 0),
        "director_decisions": int(decisions or 0),
        # Requests a model wrote that the engine sent (app/ai/composer.py).
        "model_steps": int(wrote[0] or 0),
        "model_requests": int(wrote[1] or 0),
        **places_counted,
        # The places no test got through at, by reason and one by one.
        "places_untested": places_untested,
        **_design_rules(db, ids),
    }


# A finding in one of these states has had a person's decision on it: it was
# confirmed, handed to somebody, worked on, or its risk accepted. Open,
# closed and reopened are states a run can leave a finding in by itself.
_DECIDED_BY_A_PERSON = frozenset(
    {
        FindingStatus.CONFIRMED,
        FindingStatus.ASSIGNED,
        FindingStatus.IN_PROGRESS,
        FindingStatus.FIX_CLAIMED,
        FindingStatus.RETEST,
        FindingStatus.RISK_ACCEPTED,
        FindingStatus.REMEDIATED,
    }
)
# The engines beside the built-in checks, as a report names them.
_ENGINE_NAMES = {"nuclei": "Nuclei", "zap": "ZAP"}


def _how_it_was_done(db: Session, targets: list[Target], current: list[dict]) -> dict:
    """What a report's method paragraph may say of the work, each a count of
    something on record: how many of the findings it reports a person
    decided on, which external engines ran, how many scans a schedule
    started, and how many proposals a model wrote that a person approved.
    The paragraph says of each only what is here (reporting/i18n.py)."""
    decided = sum(
        1
        for f in current
        if f.get("is_manual") or FindingStatus(f["status"]) in _DECIDED_BY_A_PERSON
    )
    out: dict = {
        "findings_reported": len(current),
        "findings_person": decided,
        "engines_used": [],
        "scheduled_scans": 0,
        "model_proposals": 0,
    }
    if not targets:
        return out
    ids = [t.id for t in targets]
    ran: set[str] = set()
    for engines in db.scalars(
        select(Scan.engines).where(Scan.target_id.in_(ids), Scan.started_at.is_not(None))
    ):
        for key in _ENGINE_NAMES:
            entry = (engines or {}).get(key)
            if isinstance(entry, dict) and entry.get("available") is not False:
                ran.add(key)
    out["engines_used"] = [_ENGINE_NAMES[k] for k in _ENGINE_NAMES if k in ran]
    out["scheduled_scans"] = int(
        db.scalar(
            select(func.count())
            .select_from(Scan)
            .where(
                Scan.target_id.in_(ids),
                Scan.schedule_id.is_not(None),
                Scan.started_at.is_not(None),
            )
        )
        or 0
    )
    out["model_proposals"] = int(
        db.scalar(
            select(func.count())
            .select_from(AiProposal)
            .where(
                AiProposal.project_id.in_({t.project_id for t in targets}),
                AiProposal.status.in_((ProposalStatus.APPLIED, ProposalStatus.APPROVED)),
                AiProposal.mode.notin_(("heuristic", "disabled", "")),
            )
        )
        or 0
    )
    return out


# Rules that were not held, as a report names them.
_MAX_BROKEN_RULES = 12


def _design_rules(db: Session, target_ids: list) -> dict:
    """How the rules of the targets' design documents stand, where a person
    approved any (app/design/rules.py): how many there are, how many a scan
    tested, how many were not held — and those, each with its sentence and
    the section it came from. What the report's method says of the design is
    written from this."""
    from app.design import rules as design_rules

    total = tested = broken = held = for_person = 0
    not_held: list[dict] = []
    for target_id in target_ids:
        read = design_rules.ledger(db, target_id)
        total += read["total"]
        tested += read["tested"]
        broken += read["counts"][design_rules.BROKEN]
        held += read["counts"][design_rules.HELD]
        for_person += read["counts"][design_rules.FOR_PERSON]
        for rule in read["rules"]:
            if rule["verdict"] == design_rules.BROKEN and len(not_held) < _MAX_BROKEN_RULES:
                not_held.append(
                    {
                        "number": rule["number"],
                        "says": rule["quote"] or rule["statement"],
                        "section": rule["section"],
                        "page": rule["page"],
                        "where": rule["where"],
                    }
                )
    return {
        "design_rules": total,
        "design_tested": tested,
        "design_broken": broken,
        "design_held": held,
        "design_for_person": for_person,
        "design_not_tested": max(0, total - tested - for_person),
        "design_not_held": not_held,
    }


# The scans of a report's targets whose ledgers are read together: the newest.
_MAX_LEDGERS = 60
# The untested places a report lists one by one; the rest are counted.
MAX_UNTESTED_LISTED = 60
_NONE_UNTESTED: dict[str, Any] = {"total": 0, "by_reason": [], "places": [], "more": 0}


def _places_read(
    db: Session, named: list[tuple[Any, str]]
) -> tuple[dict[str, int], dict[str, Any]]:
    """Of the places the scans knew a value can be put in: how many a test
    got through at, and how many not (app/scanning/ledger.py) — each target's
    scans read together, so that a place an earlier round asked at is not
    counted as untested for a later, narrower one. What the report's method
    says of what was not looked at is written from this.

    Beside the counts, the places no test got through at: how many by
    reason (all of them), and the first of them one by one — each with its
    target, how it was left (``cut_short``, ``not_sent``, or ``""`` where no
    test of the runs is tried at a place of its kind) and the ledger's
    reason — with how many more there are than are listed."""
    from app.scanning import ledger

    known = tested = 0
    reasons: dict[str, int] = {}
    untested: list[dict[str, str]] = []
    for target_id, hostname in named:
        rows = db.execute(
            select(Scan.places, Scan.ledger)
            .where(Scan.target_id == target_id, Scan.ledger.is_not(None))
            .order_by(Scan.created_at.desc())
            .limit(_MAX_LEDGERS)
        ).all()
        stands = ledger.standing((r.places, r.ledger) for r in reversed(rows))
        known += len(stands)
        for (method, path, kind, name), (verdict, why) in sorted(stands.items()):
            if verdict in ledger.TESTED:
                tested += 1
                continue
            reasons[why] = reasons.get(why, 0) + 1
            if len(untested) < MAX_UNTESTED_LISTED:
                untested.append(
                    {
                        "target": hostname,
                        "method": method,
                        "path": path,
                        "kind": kind,
                        "name": name,
                        "state": verdict,
                        "why": why,
                    }
                )
    total = known - tested
    counted = {"places_known": known, "places_tested": tested, "places_not_tested": total}
    return counted, {
        "total": total,
        "by_reason": [
            {"why": why, "n": n}
            for why, n in sorted(reasons.items(), key=lambda kv: (-kv[1], kv[0]))
        ],
        "places": untested,
        "more": total - len(untested),
    }


def _places_tested(db: Session, target_ids: list) -> dict[str, int]:
    """The counts of :func:`_places_read` alone."""
    return _places_read(db, [(target_id, "") for target_id in target_ids])[0]


def _rounds(db: Session, target: Target) -> list[dict]:
    """The rounds of the target's newest pentest that were started
    (app/pentests.py): what each ran, when, and who approved it. A round
    that was planned and never ran is not part of how the target was
    assessed."""
    pentest = db.scalar(
        select(Pentest)
        .where(Pentest.target_id == target.id)
        .order_by(Pentest.created_at.desc())
        .limit(1)
    )
    if pentest is None:
        return []
    scans = [s for s in pentests.rounds(db, pentest.id) if s.started_at is not None]
    approvers = {s.approved_by for s in scans if s.approved_by is not None}
    names = (
        {u.id: firm.display_name(u) for u in db.scalars(select(User).where(User.id.in_(approvers)))}
        if approvers
        else {}
    )
    return [
        {
            "round": s.round,
            "families": [f.key for f in pentests.planned_families(s)],
            "at": s.started_at.isoformat() if s.started_at else None,
            "approved_by": names.get(s.approved_by, "") if s.approved_by else "",
            "destructive": bool(s.destructive),
            "findings_new": s.findings_new,
            "status": s.status.value,
        }
        for s in scans
    ]


def _methodology(
    db: Session, targets: list[Target], lang: str, ref_by_id: dict[str, str]
) -> list[dict]:
    """The coverage matrix of each target the method applies to
    (app/methodology.py): per test case where the target stands, what tested
    it, and the report's own references of its findings."""
    out: list[dict] = []
    for t in targets:
        rows = methodology.status_for(db, t, lang)
        if not rows:
            continue
        out.append(
            {
                "target_id": str(t.id),
                "hostname": t.hostname,
                "summary": methodology.summary(rows),
                # How it was assessed, where that was a pentest: its rounds.
                "rounds": _rounds(db, t),
                "items": [
                    {
                        "id": r["id"],
                        "framework": r["framework"],
                        "area": r["area"],
                        "area_title": r["area_title"],
                        "title": r["title"],
                        "status": r["status"],
                        "status_label": r["status_label"],
                        "left": r["left"],
                        # The sources that ran to the end, by what they are:
                        # a class, and the part of it where the case names one.
                        "tested_by": list(
                            dict.fromkeys(
                                s["name"] for s in r["sources"] if s["state"] == methodology.RAN
                            )
                        ),
                        "finding_count": r["finding_count"],
                        "refs": [ref_by_id[f["id"]] for f in r["findings"] if f["id"] in ref_by_id],
                        "mark": (
                            {
                                "status": r["mark"]["status"],
                                "note": r["mark"]["note"],
                                "by": r["mark"]["marked_by_name"],
                                "at": r["mark"]["marked_at"],
                            }
                            if r["mark"]
                            else None
                        ),
                    }
                    for r in rows
                ],
            }
        )
    return out


def finding_revision(f: Finding, behind: str) -> str:
    """A private comparison key for what a person wrote and vouched for.

    Keep the evidence and prose out of the snapshot. Seeing a finding again
    without changing this record does not invalidate a report.
    """
    fields = {name: getattr(f, name) for name in finding_text.editable_fields(f)}
    fields.update(
        fix_note=f.fix_note,
        triage_note=f.triage_note,
        person_cvss3_vector=f.person_cvss3_vector,
        evidence_state=behind,
        signed_off_at=f.signed_off_at.astimezone(UTC).isoformat() if f.signed_off_at else None,
        signed_off_by=str(f.signed_off_by) if f.signed_off_by else None,
        signed_off_origin=f.signed_off_origin if f.signed_off_at else "",
    )
    return hashlib.sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest()


def build_dataset(
    db: Session,
    project: Project,
    lang: str,
    generated_by: User,
    target_ids: Collection[uuid.UUID] | None = None,
    *,
    with_proof: bool = False,
    revisions: dict[str, str] | None = None,
) -> dict:
    """The single source every renderer consumes.

    ``revisions`` receives private snapshot keys from the same rows as the
    report, without putting them in a renderer or an export.

    ``with_proof`` adds to each finding the requests and answers kept as its
    proof and its screenshot (the technical report prints them).

    ``target_ids`` narrows the report to those targets of the project: their
    findings, their statistics, their coverage. ``None`` is the whole project.

    Findings follow each target's latest completed scan: a finding the newest run
    no longer reports leaves the body and the statistics and is listed under
    ``not_observed`` (to verify and close) unless its lifecycle already ended
    (resolved, accepted, false positive), which stays part of the record.

    The body, the statistics, the risk rating and the compliance tables carry
    what is established (``triage.is_lead``). A lead — what an engine reported
    without being sure, and nobody has looked at — is listed under ``leads``
    and counted nowhere else; one the newest run no longer reports is left
    out altogether."""
    all_targets = list(
        db.scalars(
            select(Target).where(Target.project_id == project.id).order_by(Target.hostname)
        ).all()
    )
    wanted = None if target_ids is None else set(target_ids)
    targets = [t for t in all_targets if wanted is None or t.id in wanted]
    host_by_id = {t.id: t.hostname for t in targets}
    api_by_id = {t.id: t.type == TargetType.API for t in targets}
    stack_by_id = {t.id: t.tech_stack for t in targets}
    url_by_id = {t.id: t.base_url for t in targets}

    # What stands behind each finding, read from what is stored now: a
    # report never rests on a column that went stale, and reading changes
    # no finding (app/signoff.py).
    evidence_states = signoff.states(db, project.id)
    stmt = select(Finding).where(Finding.project_id == project.id)
    if wanted is not None:
        stmt = stmt.where(Finding.target_id.in_([t.id for t in targets]))
    findings = db.scalars(stmt).all()
    signer_ids = {f.signed_off_by for f in findings if f.signed_off_by is not None}
    signers = (
        {
            u.id: firm.display_name(u)
            for u in db.scalars(select(User).where(User.id.in_(signer_ids)))
        }
        if signer_ids
        else {}
    )
    idx = _resolution_index(db, {f.cwe for f in findings if f.cwe})
    # What each finding was issued under, as on record (app/mappings.py).
    issued = mappings.of(db, [f.id for f in findings])
    latest = latest_scans(db, {t.id for t in targets})
    apk = ApkScope(db, {f.target_id for f in findings if f.engine == ScanEngine.APK})

    current: list[dict] = []
    not_observed: list[dict] = []
    leads: list[dict] = []
    # What the CVE feed in use says of exploitation (app/scanning/cve_feed.py),
    # read once for the report.
    exploitation_table = cve_feed.exploitation(db)
    for f in findings:
        observed = in_latest_scan(f, latest, apk)
        lead = triage.lead(f)
        if lead and not observed:
            continue
        signed = f.signed_off_at is not None
        d = _finding_dict(
            f,
            host_by_id.get(f.target_id, ""),
            stack_by_id.get(f.target_id, ResolutionStack.GENERIC),
            idx,
            url_by_id.get(f.target_id, ""),
        )
        # On CISA's catalogue, with the day it was added and the catalogue
        # that said so, as the finding keeps them.
        d["known_exploited"] = f.known_exploited
        d["known_exploited_added_on"] = f.kev_added_on.isoformat() if f.kev_added_on else None
        d["known_exploited_catalog_version"] = f.kev_catalog_version
        d["known_exploited_catalog_date"] = (
            f.kev_catalog_date.isoformat() if f.kev_catalog_date else None
        )
        d["epss"] = _epss(f, exploitation_table)
        # Its category of each edition of the Top 10, and of the API list on
        # a target that is an API: what it was issued under, not what today's
        # tables would make of it (app/mappings.py). With every mapping it
        # has, the version of each standard and where each came from.
        on_api = api_by_id.get(f.target_id, False)
        d["owasp"] = mappings.shown(issued[f.id], f, api=on_api)
        d["mappings"] = mappings.listed(issued[f.id], f, api=on_api)
        # The ATT&CK techniques among them, named (app/attack.py).
        d["attack"] = mappings.techniques(d["mappings"])
        # Where the two editions of the Top 10 do not say the same of it, why.
        d["owasp_note"] = " ".join(
            mappings.top10_notes(d["mappings"], f.cwe, lang, stored=f.owasp_category).values()
        )
        # What stands behind it, who vouched for it, and — for a finding of
        # the body — why the report is held back from release, if it is
        # (app/signoff.py, app/reporting/release.py).
        behind = evidence_states.get(f.id, f.evidence_state)
        d["evidence_state"] = behind
        d["signed_off_at"] = f.signed_off_at.isoformat() if f.signed_off_at else None
        d["signed_off_by"] = signers.get(f.signed_off_by, "") if f.signed_off_by else ""
        d["signed_off_origin"] = f.signed_off_origin if signed else ""
        d["awaiting"] = "" if lead else signoff.holding(f.status, signed, behind)
        if lead:
            leads.append(d)
        elif observed or not triage.is_active(f.status):
            current.append(d)
            if revisions is not None:
                revisions[d["id"]] = finding_revision(f, behind)
        else:
            not_observed.append(d)
    # A lead rated High or Critical is described in the body of a report as
    # the findings are — marked unconfirmed, and counted in nothing: a reader
    # must not learn of the worst thing a scan saw from one line of a table.
    unconfirmed = [
        d for d in leads if d["severity"] in (Severity.CRITICAL.value, Severity.HIGH.value)
    ]
    for d in unconfirmed:
        d["unconfirmed"] = True
    if with_proof:
        _attach_proof(db, current + unconfirmed)
        _attach_files(db, current + unconfirmed)
    _attach_retests(db, current + not_observed + leads, generated_by)
    frameworks = compliance.chosen(project.compliance_frameworks)
    edition = top10.edition_of(project.owasp_top10)

    def order(f: dict) -> tuple:
        return (
            _PRIO_RANK[Priority(f["priority"]) if f["priority"] else None],
            _SEV_RANK[Severity(f["severity"])],
            -f["cvss4_score"],
            f["title"],
        )

    current.sort(key=order)
    not_observed.sort(key=order)
    leads.sort(key=order)
    for i, row in enumerate(current + not_observed, start=1):
        row["ref"] = f"RS-{i:03d}"
    # A lead has a reference of its own kind: it is not one of the findings.
    for i, row in enumerate(leads, start=1):
        row["ref"] = f"LEAD-{i:03d}"
    for row in current + not_observed + leads:
        # What an earlier test of the same scan had learned, where a
        # follow-up reached this one: the first line of an attack path.
        row["led_by"] = followups.led_by(row["evidence"])
        row["mitigation"] = mitigation_for(row, row.pop("guide"), lang, row["stack"])
        # Kept under its old name: the DOCX, tracker and machine renderers read it.
        row["resolution"] = row["mitigation"]
        # The name a report prints, and what the installed CWE list says of
        # the identifier (app/cwe.py): a report counts the ones it does not allow.
        row["cwe_name"] = cwe_list.short_name(row["cwe"])
        row["cwe_state"] = cwe_list.state(row["cwe"])
        row["owasp_label"] = _owasp_label(row, lang, edition)
        # The controls it was mapped to, among the frameworks the project is
        # held to, and titled in the report's language.
        row["compliance"] = compliance.resolve(row["compliance"], lang, frameworks=frameworks)
        row["compliance_text"] = compliance.short_of(row["compliance"])
        # Each control with the version of its framework it was approved
        # under (app/mappings.py).
        versions = {(m["standard"], m["item"]): m["version"] for m in row["mappings"]}
        for ref in row["compliance"]:
            fw = compliance.FRAMEWORKS.get(ref["framework"])
            ref["version"] = versions.get(
                (ref["framework"], ref["control"]), fw.version if fw else ""
            )

    stats = _stats(current)
    stats["risk_rating"] = _risk_rating(stats)
    stats["not_observed"] = len(not_observed)
    stats["leads"] = len(leads)
    stats["leads_high"] = len(unconfirmed)
    # The findings of the body that hold the report back from release.
    held = [d for d in current + not_observed if d["awaiting"]]
    stats["awaiting_sign_off"] = sum(1 for d in held if d["awaiting"] == signoff.NO_SIGN_OFF)
    stats["no_evidence"] = sum(1 for d in held if d["awaiting"] == signoff.NO_EVIDENCE)

    # Which test cases of the method were run, found something, or are left
    # for a person — per target. Read before the Top 10 table, whose rows
    # say how far each category was tested.
    coverage_matrix = _methodology(
        db,
        targets,
        lang,
        {row["id"]: row["ref"] for row in current + not_observed + leads},
    )
    data: dict = {
        "meta": {
            "tool": "RiftScope",
            # The product's version (the shape of a JSON export has its own:
            # app/reporting/export_schema.py).
            "version": APP_VERSION,
            "lang": lang,
            "generated_at": datetime.now(UTC).isoformat(),
            "generated_by": firm.display_name(generated_by),
        },
        "project": {
            "id": str(project.id),
            "name": project.name,
            "description": project.description,
            "status": project.status.value,
            "criticality": project.criticality.value,
            "organization": project.organization.name,
            "window_start": project.window_start.isoformat(),
            "window_end": project.window_end.isoformat(),
            "roe_signed_by": project.roe_signed_by,
            "roe_signed_on": project.roe_signed_on.isoformat() if project.roe_signed_on else None,
        },
        # Which of the project's targets this report covers.
        "scope": {
            "all_targets": len(targets) == len(all_targets),
            "targets_in_report": len(targets),
            "targets_in_project": len(all_targets),
        },
        "targets": [
            {
                "id": str(t.id),
                "hostname": t.hostname,
                "base_url": t.base_url,
                "type": t.type.value,
                "status": t.status.value,
                "tech_stack": t.tech_stack.value,
            }
            for t in targets
        ],
        "stats": stats,
        # The compliance frameworks the project is held to; under which
        # provision of them a periodic test is due; where they were read; and,
        # for a bank, the test's result in the shape it reports it in.
        "compliance_frameworks": list(frameworks),
        "testing_duties": compliance.testing_duties(frameworks, lang),
        "regulations": compliance.cited(frameworks, lang),
        "ojk_annex": (
            _ojk_annex(targets, current, bool(_any_login(targets)))
            if compliance.OJK in frameworks
            else None
        ),
        "findings": current,
        "not_observed": not_observed,
        # Reported by an engine that was not sure, and not yet looked at by a
        # person: listed for the tester, counted in nothing above.
        "leads": leads,
        # Findings a follow-up reached, each with what led to it.
        "attack_paths": [
            {
                "ref": row["ref"],
                "title": row["title"],
                "severity": row["severity"],
                "target_hostname": row["target_hostname"],
                "endpoint": row["endpoint"],
                "param": row["param"],
                "cve": row["cve"],
                "led_by": row["led_by"],
            }
            for row in current
            if row["led_by"]
        ],
        "categories": _categories(current),
        # The findings by category of the Top 10, in the edition the project
        # counts by.
        "owasp_top10": _top10(current, lang, edition, coverage_matrix),
        "compliance_summary": _compliance_summary(current),
        "matrix": _matrix(current),
        "coverage": {
            **_coverage(db, targets, latest),
            "destructive": _ran_destructive(db, targets),
            **_ahead_of_time(db, targets),
            **_how_it_was_done(db, targets, current),
        },
        "methodology": coverage_matrix,
    }
    # Whose report it is, what a person wrote for it, who tested, what
    # happened when, what was covered against the scope and who accepted
    # which risk (reporting/firm.py): read from the records, counted nowhere
    # a second time.
    data["identity"] = report_identity.for_report(db, lang)
    data["writing"] = firm.writing(db, project, lang)
    data["testers"] = firm.testers(db, project)
    data["timeline"] = firm.timeline(db, project, targets, len(targets) == len(all_targets))
    data["totality"] = firm.totality(
        db, targets, latest, data["coverage"]["targets"], data["methodology"]
    )
    data["acceptances"] = firm.acceptances(db, current)
    # The methods the report names, and which of their phases the records
    # above show (app/methods.py).
    on_record = _method_records(db, project, targets, data)
    data["methods"] = methods.statement(on_record, lang)
    # The provisions about the test itself, of the frameworks the project is
    # held to, and what the same records show of each (app/provisions.py).
    # Only for a framework the project chose: one that chose nothing is
    # proposed controls of four all the same (``compliance.chosen``), and a
    # report does not say of such a project that it is held to PCI DSS.
    asked = frameworks if project.compliance_frameworks else ()
    data["engagement_provisions"] = provisions.statement(asked, on_record, lang)
    # The public-key algorithms the scans and app analyses saw the targets
    # use, and what NIST IR 8547 says of each (app/crypto_inventory.py):
    # information for migration planning, counted in no figure above. None
    # where nothing was read; the report then has no such section.
    data["crypto_inventory"] = crypto_inventory.for_report(db, targets)
    # Every standard and version this report used (app/mappings.py); stored
    # on the report when it is generated.
    data["standards"] = mappings.manifest(data)
    return data


def __getattr__(name: str) -> Any:
    # The names a report prints were a literal here; they are data now
    # (app/standards/riftscope_cwe_choices.json).
    if name == "CWE_NAMES":
        return dict(cwe_list._choices().get("names") or {})
    raise AttributeError(name)
