"""What makes a report the testing firm's, as the dataset carries it.

Five things, each read from what is on record and none of it written by the
engine on a person's behalf:

- ``writing``: what a person wrote for the project's reports (executive
  summary, conclusion, limitations) in the report's language, with who saved
  it and when;
- ``testers``: who tested, their part in the test and their qualifications;
- ``timeline``: what happened and when, one line an event, from the audit log;
- ``totality``: per target of the report, whether its tests ran to the end and
  how the test cases of the method stand, from the coverage the dataset
  already holds;
- ``acceptances``: for each finding whose risk is accepted, who accepted it,
  in what capacity, and on whose behalf if that was recorded.

The renderers turn these into sections (reporting/html.py, docx_report.py);
the sentences are in reporting/i18n.py.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.enums import FindingStatus, ScanStatus
from app.models import (
    ApkAnalysis,
    AuditLog,
    Finding,
    Project,
    ProjectReportText,
    ProjectTester,
    Scan,
    Target,
    User,
)

# The texts a person may write for a project's reports.
SECTIONS = ("executive_summary", "conclusion", "limitations")
MAX_TEXT = 20000


def display_name(user: User | None) -> str:
    """A report can be handed to a client. A missing staff name stays blank."""
    return (user.name or "").strip() if user is not None else ""


def writing(db: Session, project: Project, lang: str) -> dict[str, dict | None]:
    """Each section a person wrote in ``lang``, or ``None`` where nobody did:
    the generated text, where there is one, then stands as before."""
    rows = db.scalars(
        select(ProjectReportText).where(
            ProjectReportText.project_id == project.id, ProjectReportText.lang == lang
        )
    ).all()
    out: dict[str, dict | None] = dict.fromkeys(SECTIONS)
    for row in rows:
        if row.section in out and row.text.strip():
            out[row.section] = {
                "text": row.text.strip(),
                "by": display_name(row.writer),
                "at": row.updated_at.isoformat() if row.updated_at else None,
            }
    return out


def testers(db: Session, project: Project) -> list[dict]:
    rows = db.scalars(
        select(ProjectTester)
        .where(ProjectTester.project_id == project.id)
        .order_by(ProjectTester.created_at, ProjectTester.id)
    ).all()
    return [
        {
            "name": display_name(row.user),
            "role_in_test": row.role_in_test,
            "qualifications": row.qualifications,
        }
        for row in rows
    ]


# ── timeline ─────────────────────────────────────────────────────────────────

# What a timeline lists, by the audit log's own action names. A milestone is
# kept whatever the length of the list; of the day-to-day entries (scans and
# retests) the newest are kept.
_MILESTONES = frozenset(
    {
        "project.roe_upload",
        "project.activate",
        "project.close",
        "project.destructive_authorize",
        "project.destructive_revoke",
        "target.verify.dns_txt",
        "target.verify.well_known",
        "target.verify.letter_approve",
        "target.verification_revoke",
        "pentest.start",
        "pentest.close",
        "engagement.approve",
    }
)
_ACTIVITY = frozenset(
    {
        "scan.plan",
        "scan.approve",
        "scan.reject",
        "scan.scheduled",
        "scan.executed",
        "scan.stop",
        "scan.interrupted",
        "finding.retest_start",
        "finding.retest_done",
    }
)
# An entry the engine wrote: the audit log attributes a finished run to
# whoever approved it, which is not who "did" the ending.
_NO_ACTOR = frozenset({"scan.executed", "scan.interrupted", "scan.scheduled"})
MAX_TIMELINE = 150
_MAX_MILESTONES = 60


def _line(entry: AuditLog) -> tuple[str, dict[str, Any]] | None:
    """The sentence key of an audit entry and what it is filled with, or
    ``None`` for an entry a timeline does not list (a failed attempt)."""
    action, details = entry.action, entry.details or {}
    if action in ("target.verify.dns_txt", "target.verify.well_known"):
        if details.get("outcome") != "verified":
            return None
        return "tl.verified", {"method": action.rsplit(".", 1)[1]}
    if action == "scan.plan":
        return (
            "tl.scan.plan_destructive" if details.get("destructive") else "tl.scan.plan",
            {"profile": str(details.get("profile") or "")},
        )
    if action == "scan.executed":
        status = str(details.get("status") or "")
        key = {
            ScanStatus.COMPLETED.value: "tl.scan.completed",
            ScanStatus.FAILED.value: "tl.scan.failed",
            ScanStatus.KILLED.value: "tl.scan.killed",
            ScanStatus.CANCELLED.value: "tl.scan.cancelled",
        }.get(status, "tl.scan.ended")
        if status == ScanStatus.COMPLETED.value and details.get("partial_reason"):
            key = "tl.scan.partial"
        return key, {"requests": int(details.get("requests_made") or 0)}
    if action == "finding.retest_done":
        reproduced = details.get("reproduced")
        return (
            "tl.retest.reproduced"
            if reproduced
            else "tl.retest.not_reproduced"
            if reproduced is False
            else "tl.retest.undecided",
            {},
        )
    return "tl." + action, {}


def timeline(db: Session, project: Project, targets: list[Target], whole: bool) -> dict:
    """What happened in the project, oldest first, from the audit log: scans
    planned, approved, run and stopped; ownership verified; the destructive
    authorization granted; retests. One entry an event, each with its moment
    and who did it. A report narrowed to some targets lists their events and
    the project's own."""
    ids = [t.id for t in targets]
    hosts = {t.id: t.hostname for t in targets}
    stmt = select(AuditLog).where(
        AuditLog.project_id == project.id,
        AuditLog.action.in_(_MILESTONES | _ACTIVITY),
    )
    if not whole:
        stmt = stmt.where(or_(AuditLog.target_id.is_(None), AuditLog.target_id.in_(ids)))
    # Newest first, so that what a long project drops is its oldest activity.
    rows = db.scalars(stmt.order_by(AuditLog.id.desc())).all()

    kept: list[tuple[AuditLog, str, dict]] = []
    milestones = activity = left_out = 0
    for row in rows:
        line = _line(row)
        if line is None:
            continue
        if row.action in _MILESTONES:
            if milestones >= _MAX_MILESTONES:
                left_out += 1
                continue
            milestones += 1
        else:
            if activity >= MAX_TIMELINE - _MAX_MILESTONES:
                left_out += 1
                continue
            activity += 1
        kept.append((row, *line))
    kept.reverse()

    actor_ids = {row.actor_id for row, _k, _f in kept if row.actor_id is not None}
    names = (
        {u.id: display_name(u) for u in db.scalars(select(User).where(User.id.in_(actor_ids)))}
        if actor_ids
        else {}
    )
    entries = [
        {
            "at": row.created_at.isoformat(),
            "key": key,
            "fill": fill,
            "who": ""
            if row.action in _NO_ACTOR
            else (names.get(row.actor_id, "") if row.actor_id else ""),
            "target": hosts.get(row.target_id, "") if row.target_id else "",
        }
        for row, key, fill in kept
    ]
    return {"entries": entries, "left_out": left_out}


# ── statement of totality ────────────────────────────────────────────────────

# How a target's tests stand: every scan of its latest run ran to the end,
# one did not, or no scan of it completed at all.
COMPLETE, INCOMPLETE, NOT_SCANNED = "complete", "incomplete", "none"


def _latest_run(latest: Mapping, scan: Scan) -> list[Scan]:
    """The scans of the target's latest run that were started: the rounds of
    its pentest, or the scan alone (as app/findings_scope.py reads a run)."""
    rounds = getattr(latest, "rounds", {}).get(scan.target_id) or []
    if scan.pentest_id is not None and any(r.id == scan.id for r in rounds):
        return [r for r in rounds if r.started_at is not None]
    return [scan]


def totality(
    db: Session,
    targets: list[Target],
    latest: Mapping,
    coverage_targets: list[dict],
    methodology: list[dict],
) -> list[dict]:
    """Per target of the report: whether its tests ran to the end, and how
    the method's test cases stand — what was tested, what found something,
    what did not finish, what no scan tests and what is left to a person.

    Nothing is counted again here: ``coverage_targets`` is the coverage table
    of the dataset and ``methodology`` its coverage matrix; the only thing
    read anew is whether the latest run of each target finished."""
    cases = {m["target_id"]: m["summary"] for m in methodology}
    analyses: dict[uuid.UUID, ApkAnalysis] = {}
    if targets:
        for a in db.scalars(
            select(ApkAnalysis)
            .where(ApkAnalysis.target_id.in_([t.id for t in targets]))
            .order_by(ApkAnalysis.created_at)
        ):
            analyses[a.target_id] = a  # the newest of each target is kept
    out = []
    for target, cov in zip(targets, coverage_targets, strict=True):
        scan = latest.get(target.id)
        if cov.get("latest_profile") in ("apk", "ipa") and target.id in analyses:
            state = INCOMPLETE if analyses[target.id].partial_reason else COMPLETE
        elif scan is None:
            state = NOT_SCANNED
        else:
            run = _latest_run(latest, scan)
            done = all(s.status == ScanStatus.COMPLETED and not s.partial_reason for s in run)
            state = COMPLETE if done else INCOMPLETE
        out.append(
            {
                "hostname": target.hostname,
                "type": target.type.value,
                "state": state,
                "scans": cov.get("scans", 0),
                "last_scan_at": cov.get("last_scan_at"),
                # The method's cases, where the method applies to the target.
                "cases": cases.get(str(target.id)),
            }
        )
    return out


# ── risk acceptances ─────────────────────────────────────────────────────────


def acceptances(db: Session, findings: list[dict]) -> list[dict]:
    """For each finding of the report whose risk is accepted: who accepted
    it and in what capacity, as the product records it (the account and its
    role), until when, and — only where it was recorded — the client's person
    it was accepted on behalf of. In the report's order."""
    accepted = [f for f in findings if f["status"] == FindingStatus.RISK_ACCEPTED.value]
    if not accepted:
        return []
    rows = {
        str(row.id): row
        for row in db.execute(
            select(
                Finding.id,
                Finding.risk_accepted_by,
                Finding.risk_accepted_on_behalf_of,
                Finding.risk_accepted_until,
            ).where(Finding.id.in_([uuid.UUID(f["id"]) for f in accepted]))
        )
    }
    user_ids = {r.risk_accepted_by for r in rows.values() if r.risk_accepted_by is not None}
    users = (
        {u.id: u for u in db.scalars(select(User).where(User.id.in_(user_ids)))} if user_ids else {}
    )
    # When: the moment the audit log recorded the acceptance that stands
    # (app/risk_acceptance.py). None for one from before acceptances were
    # logged.
    from app import risk_acceptance

    logged = risk_acceptance.entries(db, list(rows))
    documents = risk_acceptance.documents(db, list(rows))
    out = []
    for f in accepted:
        row = rows.get(f["id"])
        who = users.get(row.risk_accepted_by) if row is not None else None
        entry = logged.get(f["id"])
        out.append(
            {
                "ref": f.get("ref", ""),
                "title": f["title"],
                "severity": f["severity"],
                "accepted_by": display_name(who),
                "capacity": who.role.value if who is not None else "",
                "on_behalf_of": (row.risk_accepted_on_behalf_of if row is not None else "").strip(),
                "accepted_at": entry.created_at.isoformat() if entry is not None else None,
                "until": row.risk_accepted_until.isoformat()
                if row is not None and row.risk_accepted_until
                else None,
                # The client's signed acceptance, where one was put on file:
                # each by name, digest and the moment it was put on file.
                "documents": documents.get(f["id"], []),
            }
        )
    return out
