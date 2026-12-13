"""How long each class of data is kept, and the sweep that removes what is
past its period (matrix row E7a; roadmap package P0-13).

Four periods, in days, set by an administrator and kept in one row
(``retention_settings``):

  ``proof``     the requests and answers that prove a finding, screenshots
                and attached files
  ``report``    stored reports, in every version and format
  ``finding``   findings, with everything that hangs from them
  ``ai_log``    what the AI layer was asked and what it answered: its
                decisions and steps during scans, the conversations
                people had with it, and what a model was sent and
                answered for a proposal (the proposal itself stays, with
                the digest of what was sent)

The first three count from the day a project was **closed**: an open project
loses nothing, however old it is. ``ai_log`` counts from the day an entry
was written, in any project. 0 keeps a class for good, and every
installation starts with four zeros: nothing is removed until someone sets a
period.

Two classes are kept elsewhere: the request log
(``RS_SCAN_REQUEST_LOG_DAYS``, app/sweeps.py), shown beside these, and
backups (``RS_BACKUP_KEEP_DAYS``, deploy/backup.sh), which are files outside
the installation: the script that takes them removes the old ones, and
writes what it is about to remove to the audit log through this module's
command line.

A period that was set or changed takes effect a day later (``GRACE``): a
mistyped number can be put right before anything is gone. What the sweep
removes is written to the audit log, one entry per project and class, with
counts and no content.

What is never removed here: the project itself, its targets and scans, its
authorization record and the documents recorded with it (docs/adr/0005 says
why those outlive even a deleted project), and the audit log.
"""

from __future__ import annotations

import argparse
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.orm import Session

from app import audit
from app.enums import ProjectStatus
from app.models import (
    AiConversation,
    AiDecision,
    AiMessage,
    AiProposal,
    AiStep,
    Finding,
    FindingAttachment,
    FindingExchange,
    FindingIssueLink,
    FindingScreenshot,
    Project,
    Report,
    RetentionSettingsRow,
    User,
)

PROOF, REPORT, FINDING, AI_LOG = "proof", "report", "finding", "ai_log"
CLASSES = (PROOF, REPORT, FINDING, AI_LOG)
MAX_DAYS = 36_500
# A period set or changed is not acted on before this long has passed.
GRACE = timedelta(hours=24)
# Projects handled per class in one pass, and AI-log rows per table: a first
# run on an old installation does its work over several passes.
_PROJECTS_PER_PASS = 25
_ROWS_PER_PASS = 20_000


@dataclass(frozen=True)
class Periods:
    proof: int = 0
    report: int = 0
    finding: int = 0
    ai_log: int = 0
    updated_at: datetime | None = None
    updated_by: uuid.UUID | None = None

    def days(self, kind: str) -> int:
        return int(getattr(self, kind))

    @property
    def any(self) -> bool:
        return any(self.days(kind) > 0 for kind in CLASSES)

    def in_force_at(self) -> datetime | None:
        """When the periods as they stand start to be acted on (None: now)."""
        return self.updated_at + GRACE if self.updated_at is not None else None


def periods(db: Session) -> Periods:
    row = db.get(RetentionSettingsRow, 1)
    if row is None:
        return Periods()
    return Periods(
        proof=row.proof_days,
        report=row.report_days,
        finding=row.finding_days,
        ai_log=row.ai_log_days,
        updated_at=row.updated_at,
        updated_by=row.updated_by,
    )


def set_periods(db: Session, actor: User, wanted: dict[str, int], ip: str = "") -> Periods:
    """Store the periods and write the change to the audit log; the caller
    commits. ``wanted`` holds a number of days for every class."""
    row = db.get(RetentionSettingsRow, 1)
    if row is None:
        row = RetentionSettingsRow(id=1)
        db.add(row)
        db.flush()
    before = {kind: int(getattr(row, f"{kind}_days")) for kind in CLASSES}
    for kind in CLASSES:
        setattr(row, f"{kind}_days", int(wanted[kind]))
    row.updated_at = datetime.now(UTC)
    row.updated_by = actor.id
    audit.record(
        db,
        actor=actor,
        action="retention.set",
        entity_type="system",
        entity_id="retention",
        ip=ip,
        details={
            "from": before,
            "to": {kind: int(wanted[kind]) for kind in CLASSES},
            "in_force_at": (row.updated_at + GRACE).isoformat(),
        },
    )
    return periods(db)


# ── What is past its period ──────────────────────────────────────────────────


def _closed_before(days: int, now: datetime) -> Any:
    return select(Project.id).where(
        Project.status == ProjectStatus.CLOSED,
        Project.closed_at.is_not(None),
        Project.closed_at < now - timedelta(days=days),
    )


def _findings_of(project_ids: Any) -> Any:
    return select(Finding.id).where(Finding.project_id.in_(project_ids))


def _count(db: Session, model: Any, *where: Any) -> int:
    return int(db.scalar(select(func.count()).select_from(model).where(*where)) or 0)


def due(db: Session, wanted: Periods | None = None, now: datetime | None = None) -> dict[str, Any]:
    """What a sweep under these periods would remove, counted and not
    touched: for the screen that sets them, so that a period is seen for
    what it does before it is saved. The grace period is left out of it."""
    wanted = wanted or periods(db)
    now = now or datetime.now(UTC)
    out: dict[str, Any] = {}
    if wanted.proof > 0:
        findings = _findings_of(_closed_before(wanted.proof, now))
        out[PROOF] = {
            "exchanges": _count(db, FindingExchange, FindingExchange.finding_id.in_(findings)),
            "screenshots": _count(
                db, FindingScreenshot, FindingScreenshot.finding_id.in_(findings)
            ),
            "attachments": _count(
                db, FindingAttachment, FindingAttachment.finding_id.in_(findings)
            ),
        }
    if wanted.report > 0:
        out[REPORT] = {
            "reports": _count(db, Report, Report.project_id.in_(_closed_before(wanted.report, now)))
        }
    if wanted.finding > 0:
        out[FINDING] = {
            "findings": _count(
                db, Finding, Finding.project_id.in_(_closed_before(wanted.finding, now))
            )
        }
    if wanted.ai_log > 0:
        before = now - timedelta(days=wanted.ai_log)
        out[AI_LOG] = {
            "decisions": _count(db, AiDecision, AiDecision.created_at < before),
            "steps": _count(db, AiStep, AiStep.created_at < before),
            "conversations": _count(db, AiConversation, AiConversation.updated_at < before),
            "proposal_exchanges": _count(
                db,
                AiProposal,
                AiProposal.created_at < before,
                or_(AiProposal.prompt != "", AiProposal.answer != ""),
            ),
        }
    return out


# ── The sweep ────────────────────────────────────────────────────────────────


def _gone(db: Session, statement: Any) -> int:
    """Run a delete and return how many rows it removed."""
    return int(getattr(db.execute(statement), "rowcount", 0) or 0)


def _projects_with(db: Session, model: Any, days: int, now: datetime, via_finding: bool) -> list:
    """Closed projects past the period that still hold rows of ``model``."""
    closed = _closed_before(days, now)
    if via_finding:
        holds = select(Finding.project_id).where(
            Finding.id.in_(select(model.finding_id)), Finding.project_id.in_(closed)
        )
    else:
        holds = select(model.project_id).where(model.project_id.in_(closed))
    return list(db.scalars(holds.distinct().limit(_PROJECTS_PER_PASS)))


def _note(
    db: Session, kind: str, days: int, project_id: uuid.UUID | None, removed: dict[str, int]
) -> None:
    """One audit entry for what was removed: counts, the class and the
    period it was removed under. No actor: the installation did it, under
    the periods ``retention.set`` records who set."""
    audit.record(
        db,
        action="retention.sweep",
        entity_type="project" if project_id is not None else "system",
        entity_id=project_id if project_id is not None else "retention",
        project_id=project_id,
        details={"class": kind, "days": days, "removed": removed},
    )


def _sweep_proof(db: Session, days: int, now: datetime) -> int:
    total = 0
    seen: set[uuid.UUID] = set()
    for model in (FindingExchange, FindingScreenshot, FindingAttachment):
        seen.update(_projects_with(db, model, days, now, via_finding=True))
    for project_id in list(seen)[:_PROJECTS_PER_PASS]:
        findings = select(Finding.id).where(Finding.project_id == project_id)
        removed = {}
        for name, model in (
            ("exchanges", FindingExchange),
            ("screenshots", FindingScreenshot),
            ("attachments", FindingAttachment),
        ):
            removed[name] = _gone(db, delete(model).where(model.finding_id.in_(findings)))
        _note(db, PROOF, days, project_id, removed)
        db.commit()
        total += sum(removed.values())
    return total


def _sweep_reports(db: Session, days: int, now: datetime) -> int:
    total = 0
    for project_id in _projects_with(db, Report, days, now, via_finding=False):
        count = _gone(db, delete(Report).where(Report.project_id == project_id))
        _note(db, REPORT, days, project_id, {"reports": count})
        db.commit()
        total += count
    return total


def _sweep_findings(db: Session, days: int, now: datetime) -> int:
    total = 0
    for project_id in _projects_with(db, Finding, days, now, via_finding=False):
        findings = select(Finding.id).where(Finding.project_id == project_id)
        # The link to an external issue is removed with the finding it links;
        # the issue in the tracker is the tracker's to keep or not.
        db.execute(delete(FindingIssueLink).where(FindingIssueLink.finding_id.in_(findings)))
        count = _gone(db, delete(Finding).where(Finding.project_id == project_id))
        _note(db, FINDING, days, project_id, {"findings": count})
        db.commit()
        total += count
    return total


def _oldest(model: Any, column: Any, before: datetime) -> Any:
    return select(model.id).where(column < before).order_by(column).limit(_ROWS_PER_PASS)


def _sweep_ai_log(db: Session, days: int, now: datetime) -> int:
    before = now - timedelta(days=days)
    removed = {
        "decisions": _gone(
            db,
            delete(AiDecision).where(
                AiDecision.id.in_(_oldest(AiDecision, AiDecision.created_at, before))
            ),
        ),
        "steps": _gone(
            db, delete(AiStep).where(AiStep.id.in_(_oldest(AiStep, AiStep.created_at, before)))
        ),
    }
    # A proposal is a record of a decision and stays. What the model was sent
    # for it and what it answered are log: the two texts are emptied, and
    # their digest and the prompt's version stay on the proposal.
    emptied = list(
        db.scalars(
            select(AiProposal.id)
            .where(
                AiProposal.created_at < before,
                or_(AiProposal.prompt != "", AiProposal.answer != ""),
            )
            .order_by(AiProposal.created_at)
            .limit(_ROWS_PER_PASS)
        )
    )
    if emptied:
        db.execute(
            update(AiProposal).where(AiProposal.id.in_(emptied)).values(prompt="", answer="")
        )
        removed["proposal_exchanges"] = len(emptied)
    old = list(db.scalars(_oldest(AiConversation, AiConversation.updated_at, before)))
    if old:
        removed["messages"] = _gone(db, delete(AiMessage).where(AiMessage.conversation_id.in_(old)))
        db.execute(delete(AiConversation).where(AiConversation.id.in_(old)))
    removed["conversations"] = len(old)
    total = sum(removed.values())
    if total:
        _note(db, AI_LOG, days, None, removed)
    db.commit()
    return total


def sweep(db: Session, now: datetime | None = None) -> dict[str, int]:
    """Remove what is past its period. Nothing where no period is set, and
    nothing until a day after the periods were last changed."""
    now = now or datetime.now(UTC)
    held = periods(db)
    if not held.any:
        return {}
    in_force = held.in_force_at()
    if in_force is not None and now < in_force:
        return {"waiting": 1}
    out: dict[str, int] = {}
    if held.proof > 0:
        out[PROOF] = _sweep_proof(db, held.proof, now)
    if held.report > 0:
        out[REPORT] = _sweep_reports(db, held.report, now)
    if held.finding > 0:
        out[FINDING] = _sweep_findings(db, held.finding, now)
    if held.ai_log > 0:
        out[AI_LOG] = _sweep_ai_log(db, held.ai_log, now)
    return out


# ── Backups ──────────────────────────────────────────────────────────────────

BACKUP = "backup"
# A backup directory as deploy/backup.sh names it.
_BACKUP_NAME = re.compile(r"riftscope-\d{8}T\d{6}Z")


def note_backups(db: Session, days: int, names: list[str]) -> None:
    """Write to the audit log which backups deploy/backup.sh is about to
    remove, and under what period; the caller commits. The script removes
    nothing where this did not succeed."""
    audit.record(
        db,
        action="retention.sweep",
        entity_type="system",
        entity_id="backups",
        details={
            "class": BACKUP,
            "days": days,
            "removed": {"backups": len(names)},
            "names": names,
        },
    )


def main(argv: list[str] | None = None) -> int:
    """``python -m app.retention backups-removed --days N NAME...``: what
    deploy/backup.sh calls before it removes backups past their period."""
    parser = argparse.ArgumentParser(prog="python -m app.retention")
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("backups-removed", help="write a removal of backups to the audit log")
    one.add_argument("--days", type=int, required=True)
    one.add_argument("names", nargs="+")
    args = parser.parse_args(argv)
    if args.days < 1 or not all(_BACKUP_NAME.fullmatch(name) for name in args.names):
        parser.error("a period of at least a day, and names as deploy/backup.sh writes them")
    from app.db import get_sessionmaker

    with get_sessionmaker()() as db:
        note_backups(db, args.days, sorted(args.names))
        db.commit()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
