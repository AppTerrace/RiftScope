"""Retests on record and retest rounds, as they are shown (app/retests.py).

One reading of a round serves the API (``GET /retest-rounds/{id}``) and the
JSON export of a report (its ``retest_rounds`` section, :func:`report_section`),
so that a report made of a round says what the round's own page says: who
started it and when, and per finding what it is, who retests it, where that
stands and — once there is one — the record of its retest with its files.

People are named for the team. A client viewer is not told who.
"""

from __future__ import annotations

import uuid
from collections.abc import Collection, Iterable
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import retests
from app.models import (
    AuditLog,
    Finding,
    FindingAttachment,
    FindingRetest,
    Project,
    Report,
    RetestRound,
    RetestRoundItem,
    Scan,
    Target,
    User,
)
from app.scanning import retest_approval
from app.schemas import (
    FindingAttachmentOut,
    RetestOut,
    RetestRoundItemOut,
    RetestRoundOut,
    RetestRoundRowOut,
)
from app.scoping import is_restricted

# The rounds a report's JSON export carries: the newest of its project's.
MAX_REPORT_ROUNDS = 50


def names(
    db: Session, viewer: User | None, ids: Iterable[uuid.UUID | None]
) -> dict[uuid.UUID, str]:
    """People by name, for the team: a client viewer is not told who."""
    people = {i for i in ids if i is not None}
    if not people or viewer is None or is_restricted(viewer):
        return {}
    return {
        uid: name or "A team member"
        for uid, name in db.execute(select(User.id, User.name).where(User.id.in_(people)))
    }


def retests_out(db: Session, viewer: User | None, rows: list[FindingRetest]) -> list[RetestOut]:
    """Records as they are shown, each with the files that are its evidence."""
    if not rows:
        return []
    files = db.scalars(
        select(FindingAttachment)
        .where(FindingAttachment.retest_id.in_([r.id for r in rows]))
        .order_by(FindingAttachment.created_at, FindingAttachment.id)
    ).all()
    who = names(db, viewer, [r.performed_by for r in rows] + [f.uploaded_by for f in files])
    of: dict[uuid.UUID, list[FindingAttachmentOut]] = {}
    for f in files:
        out = FindingAttachmentOut.model_validate(f)
        out.uploaded_by_name = who.get(f.uploaded_by, "") if f.uploaded_by else ""
        if f.retest_id is not None:
            of.setdefault(f.retest_id, []).append(out)
    return [
        RetestOut(
            id=r.id,
            finding_id=r.finding_id,
            kind=r.kind,
            outcome=r.outcome,
            note=r.note,
            performed_by_name=who.get(r.performed_by, "") if r.performed_by else "",
            round_id=r.round_id,
            scan_id=r.scan_id,
            status_before=r.status_before,
            status_after=r.status_after,
            created_at=r.created_at,
            finished_at=r.finished_at,
            attachments=of.get(r.id, []),
        )
        for r in rows
    ]


def target_labels(db: Session, ids: Iterable[uuid.UUID | None]) -> dict[uuid.UUID, str]:
    wanted = {i for i in ids if i is not None}
    if not wanted:
        return {}
    return {
        tid: label or hostname
        for tid, label, hostname in db.execute(
            select(Target.id, Target.label, Target.hostname).where(Target.id.in_(wanted))
        )
    }


def round_rows(
    db: Session, viewer: User | None, rounds: list[RetestRound]
) -> list[RetestRoundRowOut]:
    """Rounds as a list shows them: who started each and when, and how many
    of its findings stand in each state."""
    if not rounds:
        return []
    items = db.execute(
        select(RetestRoundItem, Scan)
        .outerjoin(Scan, Scan.id == RetestRoundItem.scan_id)
        .where(RetestRoundItem.round_id.in_([r.id for r in rounds]))
    ).all()
    states: dict[uuid.UUID, list[str]] = {}
    last: dict[uuid.UUID, Any] = {}
    # Rounds with a finding the engine has still to retest.
    engine_waits: set[uuid.UUID] = set()
    for item, scan in items:
        states.setdefault(item.round_id, []).append(retests.shown_state(item, scan))
        if item.kind == retests.ENGINE and item.state == retests.WAITING:
            engine_waits.add(item.round_id)
        if item.round_id not in last or item.updated_at > last[item.round_id]:
            last[item.round_id] = item.updated_at
    who = names(db, viewer, [r.started_by for r in rounds])
    labels = target_labels(db, [r.target_id for r in rounds])
    reports = {
        rid: (title, created)
        for rid, title, created in db.execute(
            select(Report.id, Report.title, Report.created_at).where(
                Report.id.in_([r.report_id for r in rounds if r.report_id])
            )
        )
    }
    approved = {
        entity
        for (entity,) in db.execute(
            select(AuditLog.entity_id).where(
                AuditLog.entity_type == "retest_round",
                AuditLog.entity_id.in_([str(r.id) for r in rounds if r.id in engine_waits]),
                AuditLog.action == retest_approval.ROUND_APPROVE_ACTION,
            )
        )
    }
    out = []
    for r in rounds:
        mine = states.get(r.id, [])
        over = retests.is_over(mine)
        title, made = reports.get(r.report_id, ("", None)) if r.report_id else ("", None)
        out.append(
            RetestRoundRowOut(
                id=r.id,
                project_id=r.project_id,
                target_id=r.target_id,
                target_label=labels.get(r.target_id, "") if r.target_id else "",
                report_id=r.report_id,
                report_title=title,
                report_created_at=made,
                name=r.name,
                scope=r.scope,
                statuses=list(r.statuses or []),
                started_by_name=who.get(r.started_by, "") if r.started_by else "",
                created_at=r.created_at,
                counts={s: mine.count(s) for s in retests.STATES if s in mine},
                total=len(mine),
                over=over,
                ended_at=last.get(r.id) if over else None,
                # Its engine part sends nothing before a person approves it
                # (app/scanning/retest_approval.py).
                awaiting_approval=r.id in engine_waits and str(r.id) not in approved,
            )
        )
    return out


def round_out(db: Session, viewer: User | None, round_: RetestRound) -> RetestRoundOut:
    """A round with everything a report of it needs: who started it and
    when, and per finding what it is, who retests it, where that stands and
    — once there is one — the record of its retest."""
    row = round_rows(db, viewer, [round_])[0]
    rows = db.execute(
        select(RetestRoundItem, Finding, Scan)
        .join(Finding, Finding.id == RetestRoundItem.finding_id)
        .outerjoin(Scan, Scan.id == RetestRoundItem.scan_id)
        .where(RetestRoundItem.round_id == round_.id)
        .order_by(RetestRoundItem.position)
    ).all()
    wanted = [item.retest_id for item, _f, _s in rows if item.retest_id]
    records = list(db.scalars(select(FindingRetest).where(FindingRetest.id.in_(wanted))))
    shown = {r.id: r for r in retests_out(db, viewer, records)}
    labels = target_labels(db, [finding.target_id for _i, finding, _s in rows])
    project = db.get(Project, round_.project_id)
    items = [
        RetestRoundItemOut(
            finding_id=finding.id,
            target_id=finding.target_id,
            target_label=labels.get(finding.target_id, ""),
            title=finding.shown_title,
            severity=finding.severity,
            cwe=finding.cwe,
            endpoint=finding.endpoint,
            param=finding.param,
            kind=item.kind,
            state=retests.shown_state(item, scan),
            reason=item.reason,
            status_before=item.status_before,
            status_now=finding.status.value,
            scan_id=item.scan_id,
            scan_status=scan.status.value if scan is not None else "",
            retest=shown.get(item.retest_id) if item.retest_id else None,
            updated_at=item.updated_at,
        )
        for item, finding, scan in rows
    ]
    # The counts are taken from the items shown, not from the row read a
    # moment earlier: an item the engine finished between the two reads would
    # otherwise be "fixed" in the list and "running" in the counts.
    states = [i.state for i in items]
    over = retests.is_over(states)
    summary = row.model_dump()
    summary.update(
        counts={s: states.count(s) for s in retests.STATES if s in states},
        total=len(states),
        over=over,
        ended_at=max((i.updated_at for i in items if i.updated_at), default=None) if over else None,
    )
    return RetestRoundOut(
        **summary,
        project_name=project.name if project is not None else "",
        items=items,
    )


def report_section(
    db: Session,
    project: Project,
    viewer: User | None,
    target_ids: Collection[uuid.UUID] | None = None,
) -> list[dict[str, Any]]:
    """The ``retest_rounds`` section of a report's JSON export: the project's
    rounds, newest first, each as ``GET /retest-rounds/{id}`` gives it. A
    report narrowed to some targets carries the findings of those targets
    only, the counts of a round taken over them, and no round that had none
    of theirs."""
    rounds = list(
        db.scalars(
            select(RetestRound)
            .where(RetestRound.project_id == project.id)
            .order_by(RetestRound.created_at.desc(), RetestRound.id)
            .limit(MAX_REPORT_ROUNDS)
        )
    )
    wanted = None if target_ids is None else set(target_ids)
    out: list[dict[str, Any]] = []
    for round_ in rounds:
        shown = round_out(db, viewer, round_)
        if wanted is not None:
            items = [i for i in shown.items if i.target_id in wanted]
            if not items:
                continue
            states = [i.state for i in items]
            over = retests.is_over(states)
            times = [i.updated_at for i in items if i.updated_at is not None]
            shown = shown.model_copy(
                update={
                    "items": items,
                    "counts": {s: states.count(s) for s in retests.STATES if s in states},
                    "total": len(items),
                    "over": over,
                    "ended_at": max(times) if over and times else None,
                }
            )
        out.append(shown.model_dump(mode="json"))
    return out
