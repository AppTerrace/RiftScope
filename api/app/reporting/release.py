"""Draft, release and versions of a report.

A generated report is a draft. Releasing it is a person's act, recorded with
who and when; until then every download of a PDF, HTML or Word report carries
"Draft" on each page, and the client's side (a client viewer, or anybody
pinned to a client's organization who does not generate reports) neither sees
nor downloads it. A released report is what it was when it was generated:
nothing in it changes at release but which of its two stored renditions is
handed out.

A report is not released while a finding in its body has no sign-off of a
person, or nothing on record behind it (app/signoff.py): the draft shows such
findings, marked, and the version generated after they are signed off is the
one to release.

A report is not released while the text people wrote for it has one of the
claim words this product does not write (app/claims.py): the person edits the
text and releases the version generated after that.

A deliverable is one kind of report in one format and language for one set of
targets. Generating it again makes the next version, which names the one it
replaces. Only the newest version of a deliverable can be released: an older
draft was replaced by what came after it.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from datetime import UTC, datetime

from sqlalchemy import Select, cast, func, select, tuple_
from sqlalchemy.dialects.postgresql import JSONB, JSONPATH
from sqlalchemy.orm import Session, aliased

from app import report_identity
from app.enums import ReportFormat, ReportKind, ReportLang
from app.models import Report, Target, User
from app.rbac import Permission, has_permission
from app.reporting import delta, wording
from app.scoping import is_restricted


class ReleaseRefused(Exception):
    """Why a report cannot be released, as the API says it."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


def sees_drafts(user: User) -> bool:
    """Whether ``user`` is shown reports that are not released: whoever may
    generate them, and anybody else of the testing firm. The client's side —
    a client viewer, or an account pinned to a client's organization that
    cannot generate — is shown released reports only."""
    return has_permission(user.role, Permission.REPORTS_GENERATE) or not is_restricted(user)


def visible(stmt: Select, user: User) -> Select:
    """``stmt`` over reports, cut down to the ones ``user`` is shown."""
    return stmt if sees_drafts(user) else stmt.where(Report.released_at.is_not(None))


def is_visible(report: Report, user: User) -> bool:
    return report.released_at is not None or sees_drafts(user)


def _scope_key(scope_targets: Iterable[dict] | None) -> str:
    return ",".join(sorted(str(t.get("id")) for t in scope_targets or []))


def newest_version(
    db: Session,
    project_id: uuid.UUID,
    kind: ReportKind,
    fmt: ReportFormat,
    lang: ReportLang,
    targets: list[Target] | None,
) -> Report | None:
    """The newest report of the deliverable a report about to be generated
    belongs to, or ``None`` for its first version."""
    wanted = _scope_key([{"id": str(t.id)} for t in targets or []])
    rows = db.scalars(
        select(Report)
        .where(
            Report.project_id == project_id,
            Report.kind == kind,
            Report.format == fmt,
            Report.lang == lang,
        )
        .order_by(Report.version.desc(), Report.created_at.desc())
    )
    return next((r for r in rows if _scope_key(r.scope_targets) == wanted), None)


def superseded_ids(db: Session, reports: Iterable[Report], user: User | None) -> set[uuid.UUID]:
    """IDs on this page with a newer visible version anywhere in their history.

    Project access has already been checked for the page. Compare the target
    IDs as sets, independent of their order and of any hostname changes.
    Only the release guard (no viewer) considers drafts unconditionally.
    """
    ids = [r.id for r in reports]
    if not ids:
        return set()
    page = aliased(Report)
    path = cast("$[*].id", JSONPATH)
    scope = func.jsonb_path_query_array(page.scope_targets, path, type_=JSONB)
    other = func.jsonb_path_query_array(Report.scope_targets, path, type_=JSONB)
    newer = select(Report.id).where(
        Report.project_id == page.project_id,
        Report.kind == page.kind,
        Report.format == page.format,
        Report.lang == page.lang,
        tuple_(Report.version, Report.created_at, Report.id)
        > tuple_(page.version, page.created_at, page.id),
        other.contains(scope),
        scope.contains(other),
    )
    if user is not None:
        newer = visible(newer, user)
    return set(db.scalars(select(page.id).where(page.id.in_(ids), newer.exists())))


def refusal(db: Session, report: Report, actor: User) -> str | None:
    """Why ``actor`` cannot release ``report`` now, or ``None`` if they can."""
    if report.released_at is not None:
        return "This report is already released"
    if superseded_ids(db, [report], None):
        return "A newer version of this report exists: release that one"
    if report_identity.requires_separate_releaser(db) and report.generated_by == actor.id:
        return (
            "This installation requires a report to be released by another person "
            "than the one who generated it"
        )
    held = _held(report)
    if held:
        return held
    # What people wrote for it claims nothing an auditor decides
    # (app/reporting/wording.py). Asked last: it reads the findings.
    return wording.refusal(db, report)


def _some(refs: list, count: int) -> str:
    shown = ", ".join(str(r) for r in refs[:5])
    more = count - min(count, 5)
    return f"{shown} and {more} more" if more > 0 and shown else shown


def _held(report: Report) -> str | None:
    """Why ``report`` is held back by the findings of its body, or ``None``.

    A report's body takes a finding that a person signed off and that has
    something on record behind it (app/signoff.py). A draft shows the others,
    marked as what they are; a document with such a mark in it is not what a
    client is handed. What decides is the report as it was generated — it
    does not change at release — so signing the findings off afterwards calls
    for the next version."""
    gate = delta.gate_of(report.snapshot)
    if gate is None:
        return (
            "This report was generated before findings were signed off one by one, so "
            "it does not say which of its findings a person vouched for. Generate it "
            "again and release that version."
        )
    unsigned, bare = int(gate.get("sign_off") or 0), int(gate.get("evidence") or 0)
    if not unsigned and not bare:
        return None
    parts = []
    if unsigned:
        refs = _some(gate.get("sign_off_refs") or [], unsigned)
        parts.append(
            f"{unsigned} finding{'s' if unsigned != 1 else ''} in its body "
            f"{'were' if unsigned != 1 else 'was'} not signed off by a person ({refs})"
        )
    if bare:
        refs = _some(gate.get("evidence_refs") or [], bare)
        parts.append(
            f"{bare} {'have' if bare != 1 else 'has'} nothing on record behind "
            f"{'them' if bare != 1 else 'it'} ({refs})"
        )
    return (
        f"This report is not released yet: {' and '.join(parts)}. Sign each off, give it "
        "its evidence or mark it false positive, then generate the report again and "
        "release that version."
    )


def release(db: Session, report: Report, actor: User) -> None:
    """Release ``report`` as ``actor``. The caller records it in the audit
    log and commits. From here on a download is the document without the
    draft mark, and the marked rendition is dropped."""
    why = refusal(db, report, actor)
    if why:
        raise ReleaseRefused(why)
    report.released_at = datetime.now(UTC)
    report.released_by = actor.id
    report.draft_data = None
