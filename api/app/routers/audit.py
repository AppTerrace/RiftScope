import json
import re
import uuid
from collections.abc import Callable, Iterable
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import ColumnElement, String, and_, cast, func, not_, or_, select
from sqlalchemy.orm import InstrumentedAttribute, Session

from app import audit as audit_svc
from app import audit_checkpoints
from app.deps import DbSession, require
from app.models import (
    AiProposal,
    ApkAnalysis,
    AuditCheckpoint,
    AuditLog,
    Finding,
    Organization,
    Project,
    SpecDocument,
    Target,
    User,
)
from app.rbac import Permission
from app.schemas import (
    AuditCheckpointKeyOut,
    AuditCheckpointOut,
    AuditCheckpointsOut,
    AuditFacetsOut,
    AuditGapOut,
    AuditLogOut,
    AuditPageOut,
    AuditVerifyOut,
)
from app.scoping import closed_projects, not_closed
from app.serializers import audit_out

router = APIRouter(prefix="/audit", tags=["audit"])

AuditReader = Annotated[User, Depends(require(Permission.AUDIT_READ))]

# A query is split on whitespace and every term must match; past this many
# terms the extra ones add cost without narrowing anything useful.
_MAX_SEARCH_TERMS = 8


# Projects were called engagements. Rows recorded before the rename keep the old
# word (the log is append-only), so filters, search and facets treat it as an
# alias: asking for "project.close" also finds "engagement.close".
_OLD, _NEW = "engagement", "project"


def _with_legacy(value: str) -> list[str]:
    legacy = re.sub(_NEW, _OLD, value, flags=re.IGNORECASE)
    return [value] if legacy == value else [value, legacy]


def _current_name(value: str) -> str:
    return value.replace(_OLD, _NEW)


def _like_escape(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _open_to(reader: User) -> list[ColumnElement[bool]]:
    """Entries about a restricted project are for its members and
    administrators (app/scoping.py). An entry is told to be about a project by
    the project or the target it names, or by being about the project
    itself; one that names neither is not held back."""
    closed = closed_projects(reader)
    if closed is None:
        return []
    closed_as_text = select(cast(Project.id, String)).where(Project.id.in_(closed))
    return [
        *not_closed(reader, AuditLog.project_id, AuditLog.target_id),
        or_(AuditLog.entity_type.not_in((_NEW, _OLD)), AuditLog.entity_id.not_in(closed_as_text)),
    ]


@router.get("", response_model=AuditPageOut)
def list_audit(
    reader: AuditReader,
    db: DbSession,
    q: Annotated[str | None, Query(max_length=200)] = None,
    action: str | None = None,
    entity_type: str | None = None,
    actor: Annotated[str | None, Query(description="Actor email; empty for system")] = None,
    since: datetime | None = None,
    until: datetime | None = None,
    project_id: uuid.UUID | None = None,
    target_id: uuid.UUID | None = None,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    before_id: int | None = None,
    no_sign_ins: Annotated[
        bool, Query(description="Leave out sign-ins, sign-outs, failed sign-ins and lockouts")
    ] = False,
) -> AuditPageOut:
    """Newest first. Page with ``offset`` (numbered pages, with ``total``) or with
    ``before_id`` (keyset: pass the last id seen; stays fast however deep you go).
    Each entry carries the names of the people and things it is about, as they
    are now."""
    conds: list[ColumnElement[bool]] = _open_to(reader)
    if no_sign_ins:
        conds.append(not_(AuditLog.action.like("auth.%")))
    if action is not None:
        conds.append(AuditLog.action.in_(_with_legacy(action)))
    if entity_type is not None:
        conds.append(AuditLog.entity_type.in_(_with_legacy(entity_type)))
    if actor is not None:
        conds.append(audit_svc.by_actor(actor))
    if since is not None:
        conds.append(AuditLog.created_at >= since)
    if until is not None:
        conds.append(AuditLog.created_at < until)
    if project_id is not None:
        conds.append(AuditLog.project_id == project_id)
    if target_id is not None:
        conds.append(AuditLog.target_id == target_id)
    if q:
        haystack = audit_svc.search_text()
        for term in q.split()[:_MAX_SEARCH_TERMS]:
            conds.append(
                or_(
                    *(
                        haystack.ilike(f"%{_like_escape(t)}%", escape="\\")
                        for t in _with_legacy(term)
                    ),
                    # The page names people and things: their names are found too.
                    _named_like(f"%{_like_escape(term)}%"),
                )
            )

    total = db.scalar(select(func.count()).select_from(AuditLog).where(*conds)) or 0
    page = select(AuditLog).where(*conds).order_by(AuditLog.id.desc()).limit(limit).offset(offset)
    if before_id is not None:
        page = page.where(AuditLog.id < before_id)
    return AuditPageOut(
        items=_named(db, list(db.scalars(page))), total=total, limit=limit, offset=offset
    )


def _named_like(pattern: str) -> ColumnElement[bool]:
    """Entries about someone or something whose name, as it is now, matches:
    the actor, the target, the project, or the finding, person or
    organization the entry is about."""

    def like(column: InstrumentedAttribute[str]) -> ColumnElement[bool]:
        return column.ilike(pattern, escape="\\")

    def entity(kind: str, model: Any, name: InstrumentedAttribute[str]) -> ColumnElement[bool]:
        ids = select(cast(model.id, String)).where(like(name))
        return and_(AuditLog.entity_type == kind, AuditLog.entity_id.in_(ids))

    return or_(
        AuditLog.actor_email.in_(select(User.email).where(like(User.name))),
        # Entries since migration 0088 name the actor by account, not address.
        AuditLog.actor_id.in_(
            select(User.id).where(User.erased_at.is_(None), or_(like(User.name), like(User.email)))
        ),
        AuditLog.target_id.in_(
            select(Target.id).where(or_(like(Target.label), like(Target.hostname)))
        ),
        AuditLog.project_id.in_(select(Project.id).where(like(Project.name))),
        entity("finding", Finding, Finding.title),
        entity("user", User, User.name),
        entity("organization", Organization, Organization.name),
    )


def _uuid(value: object) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(value))
    except ValueError:
        return None


# What an entity is called, by its type in the log: the model, and its name.
_NAMES: dict[str, tuple[Any, Callable[[Any], str]]] = {
    "finding": (Finding, lambda f: f.title),
    "target": (Target, lambda t: t.label or t.hostname),
    "project": (Project, lambda p: p.name),
    "organization": (Organization, lambda o: o.name),
    "user": (User, lambda u: u.name or u.email),
    "ai_proposal": (AiProposal, lambda p: p.title),
    "spec_document": (SpecDocument, lambda d: d.filename),
    "apk_analysis": (ApkAnalysis, lambda a: a.app_label or a.package),
}


def _lookup(db: Session, kind: str, ids: Iterable[uuid.UUID]) -> dict[uuid.UUID, str]:
    wanted = set(ids)
    if not wanted:
        return {}
    model, name = _NAMES[kind]
    return {row.id: name(row) for row in db.scalars(select(model).where(model.id.in_(wanted)))}


def _named(db: Session, entries: list[AuditLog]) -> list[AuditLogOut]:
    """The entries of one page, with names for their actor, entity, target and
    project: one query per kind of thing named, not one per entry."""
    wanted: dict[str, set[uuid.UUID]] = {kind: set() for kind in _NAMES}
    for e in entries:
        kind = _current_name(e.entity_type)
        entity = _uuid(e.entity_id)
        if kind in wanted and entity is not None:
            wanted[kind].add(entity)
        if e.target_id is not None:
            wanted["target"].add(e.target_id)
        if e.project_id is not None:
            wanted["project"].add(e.project_id)
    names = {kind: _lookup(db, kind, ids) for kind, ids in wanted.items()}
    # Earlier entries name their actor by address only where the account was
    # not known; later ones by account. Both are looked up as they are now.
    emails = {e.actor_email for e in entries if e.actor_email}
    by_address = (
        {u.email: u.name or u.email for u in db.scalars(select(User).where(User.email.in_(emails)))}
        if emails
        else {}
    )
    people = audit_svc.actors(db, entries)

    out: list[AuditLogOut] = []
    for e in entries:
        kind = _current_name(e.entity_type)
        entity = _uuid(e.entity_id)
        out.append(
            audit_out(e).model_copy(
                update={
                    "actor_email": audit_svc.actor_address(e, people),
                    "actor_name": audit_svc.actor_name(e, people)
                    or by_address.get(e.actor_email, ""),
                    "entity_name": names.get(kind, {}).get(entity, "") if entity else "",
                    "target_name": names["target"].get(e.target_id, "") if e.target_id else "",
                    "project_name": names["project"].get(e.project_id, "") if e.project_id else "",
                }
            )
        )
    return out


@router.get("/facets", response_model=AuditFacetsOut)
def audit_facets(_: AuditReader, db: DbSession) -> AuditFacetsOut:
    def distinct(col: InstrumentedAttribute[str]) -> list[str]:
        return sorted({_current_name(v) for v in db.scalars(select(col).distinct())})

    return AuditFacetsOut(
        actions=distinct(AuditLog.action),
        entity_types=distinct(AuditLog.entity_type),
        # The addresses earlier entries were written with, and those of the
        # accounts later entries name, as they are now.
        actors=sorted(
            set(db.scalars(select(AuditLog.actor_email).distinct()))
            | set(
                db.scalars(
                    select(User.email).where(
                        User.erased_at.is_(None),
                        User.id.in_(
                            select(AuditLog.actor_id).where(AuditLog.actor_id.is_not(None))
                        ),
                    )
                )
            )
        ),
    )


def checkpoints_out(db: Session) -> AuditCheckpointsOut:
    found = audit_checkpoints.standing(db)
    return AuditCheckpointsOut(
        ok=found.ok,
        count=found.count,
        newest_seq=found.newest_seq,
        newest_at=found.newest_at,
        newest_through_id=found.newest_through_id,
        entries_after=found.entries_after,
        key_fingerprint=found.key,
        problems=found.problems,
        gaps=[AuditGapOut(after=a, before=b) for a, b in found.gaps],
    )


@router.get("/verify", response_model=AuditVerifyOut)
def verify_audit(_: AuditReader, db: DbSession) -> AuditVerifyOut:
    """Recompute the chain, and hold every signed checkpoint against it: a
    chain that was recomputed after a change verifies by itself, and no
    longer has the hash a checkpoint signed."""
    chain_ok, first_bad, entries = audit_svc.verify_chain(db)
    checkpoints = checkpoints_out(db)
    return AuditVerifyOut(
        ok=chain_ok and checkpoints.ok,
        chain_ok=chain_ok,
        entries=entries,
        first_bad_id=first_bad,
        checkpoints=checkpoints,
    )


@router.get("/checkpoints", response_model=list[AuditCheckpointOut])
def list_checkpoints(
    _: AuditReader,
    db: DbSession,
    before: Annotated[int | None, Query(ge=1)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[AuditCheckpointOut]:
    """The signed checkpoints, newest first, each with the statement that was
    signed and its signature: what someone needs to check one without this
    installation, given the public key (``/checkpoints/key``)."""
    q = select(AuditCheckpoint).order_by(AuditCheckpoint.seq.desc()).limit(limit)
    if before is not None:
        q = q.where(AuditCheckpoint.seq < before)
    return [
        AuditCheckpointOut(
            seq=c.seq,
            created_at=c.created_at,
            through_id=c.through_id,
            scope=c.scope,
            chain_ok=c.chain_ok,
            key_fingerprint=c.key_fingerprint,
            statement=c.statement,
            signature=c.signature,
        )
        for c in db.scalars(q)
    ]


@router.get("/checkpoints/key", response_model=AuditCheckpointKeyOut)
def checkpoint_key(_: AuditReader) -> AuditCheckpointKeyOut:
    """The public key checkpoints are signed with now. Its fingerprint is
    what to write down outside this installation."""
    pem = audit_checkpoints.signer().public_key_pem().decode()
    return AuditCheckpointKeyOut(
        alg=audit_checkpoints.ALG,
        fingerprint=audit_checkpoints.fingerprint(pem),
        public_key_pem=pem,
    )


# How many entries one export hands over; ``after`` asks for the next lot.
EXPORT_PAGE = 5000


@router.get("/export")
def export_audit(
    actor: AuditReader,
    db: DbSession,
    after: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=EXPORT_PAGE)] = EXPORT_PAGE,
    through: Annotated[int | None, Query(ge=0, le=2**63 - 1)] = None,
) -> StreamingResponse:
    """The audit log as it is stored, one JSON object a line, oldest first:
    every entry with the hash of the one before it and its own, so that
    whoever keeps a copy elsewhere (a SIEM, an archive) can check the chain
    without asking this installation. ``after`` is the id of the last entry
    already held; the ``X-Audit-Last-Id`` header says where this lot ended,
    and ``X-Audit-More`` whether there is more. Pass the first page’s
    ``X-Audit-Through`` as ``through`` on each following request for a finite
    export. Omit it to keep reading the live log.

    The screen's list shows names in place of ids and is paged for reading;
    this is the record itself, for a machine. Asking for it is written to
    the log, as reading anything of weight is.

    An entry about a restricted project is handed to its members and to
    administrators. Anyone else gets its place in the chain and nothing of
    what it says: its id, the hash before it and its own, and ``withheld``.
    The chain's links can still be followed across it; ``X-Audit-Withheld``
    says how many there were."""
    # Reading the export appends an event. Freeze the upper bound before
    # recording that event, including for a one-row page or an empty log.
    latest = db.scalar(select(func.max(AuditLog.id))) or 0
    upper = latest if through is None else min(through, latest)
    rows = db.scalars(
        select(AuditLog)
        .where(AuditLog.id > after, AuditLog.id <= upper)
        .order_by(AuditLog.id)
        .limit(limit + 1)
    ).all()
    more, rows = len(rows) > limit, list(rows[:limit])
    last = rows[-1].id if rows else after
    shown = _open_to(actor)
    open_ids = (
        set(db.scalars(select(AuditLog.id).where(AuditLog.id.in_([e.id for e in rows]), *shown)))
        if shown and rows
        else {e.id for e in rows}
    )
    withheld = len(rows) - len(open_ids)

    def line(e: AuditLog) -> dict[str, Any]:
        if e.id in open_ids:
            return audit_svc.export_line(e)
        return {"id": e.id, "prev_hash": e.prev_hash, "hash": e.hash, "withheld": True}

    def lines() -> Iterable[bytes]:
        for e in rows:
            yield json.dumps(line(e), sort_keys=True, separators=(",", ":")).encode() + b"\n"

    audit_svc.record(
        db,
        actor=actor,
        action="audit.export",
        entity_type="audit",
        entity_id="",
        details={
            "after": after,
            "through": upper,
            "entries": len(rows),
            "last_id": last,
            "withheld": withheld,
        },
    )
    db.commit()
    return StreamingResponse(
        lines(),
        media_type="application/x-ndjson",
        headers={
            "X-Audit-Through": str(upper),
            "X-Audit-Last-Id": str(last),
            "X-Audit-More": "true" if more else "false",
            "X-Audit-Withheld": str(withheld),
            "Content-Disposition": f'attachment; filename="audit-after-{after}.ndjson"',
        },
    )
