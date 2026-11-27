"""Design documents: upload, reading, and the review of what was read.

A person uploads (or pastes) the design document of a target's application.
Code splits it into sections; a reader — the reading seat's model, or the
built-in one — writes down what each section says as items, each with the
sentence it came from (app/design). A person reviews the items here:
approves, edits, excludes, adds their own, and says which account stands
for which role. Only an approved item steers a scan. Nothing here sends
traffic to a target.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import func, select

from app import audit
from app.db import get_sessionmaker
from app.deps import DbSession, client_ip, require
from app.design import catalog as design_catalog
from app.design import documents, linking, reader
from app.design import items as design_items
from app.design import rules as design_rules
from app.design.sections import DesignParseError
from app.entitlements import Feature, require_feature
from app.enums import TargetType
from app.models import CatalogFunction, DesignDocument, DesignItem, Project, Target, User
from app.rbac import Permission
from app.scanning import dispatch as scan_dispatch
from app.schemas import (
    DesignAccountOut,
    DesignCatalogOut,
    DesignCompareOut,
    DesignDecideIn,
    DesignDocumentOut,
    DesignItemIn,
    DesignItemOut,
    DesignItemUpdateIn,
    DesignOverviewOut,
    DesignRuleLedgerOut,
    DesignTextIn,
)
from app.scoping import can_see_organization, get_target_or_404
from app.uploads import read_bounded

router = APIRouter(tags=["design"])

Reader = Annotated[User, Depends(require(Permission.TARGETS_READ))]
Runner = Annotated[User, Depends(require(Permission.SCANS_RUN))]
Focus = [require_feature(Feature.FOCUS)]


def _document_out(db: DbSession, document: DesignDocument) -> DesignDocumentOut:
    uploader = db.get(User, document.uploaded_by)
    return DesignDocumentOut(
        id=document.id,
        target_id=document.target_id,
        filename=document.filename,
        source_format=document.source_format,
        size=document.size,
        pages=document.pages,
        replaces_id=document.replaces_id,
        read_state=document.read_state,
        reader=document.reader,
        reader_note=document.reader_note,
        note=document.note,
        read_at=document.read_at,
        created_at=document.created_at,
        uploaded_by_name=uploader.name if uploader else "",
        **documents.summary(db, document),
    )


def _get_document(db: DbSession, user: User, document_id: uuid.UUID) -> DesignDocument:
    document = db.get(DesignDocument, document_id)
    project = db.get(Project, document.project_id) if document is not None else None
    if (
        document is None
        or project is None
        or not can_see_organization(user, project.organization_id)
    ):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Design document not found")
    return document


def _get_item(db: DbSession, user: User, item_id: uuid.UUID) -> DesignItem:
    item = db.get(DesignItem, item_id)
    project = db.get(Project, item.project_id) if item is not None else None
    if item is None or project is None or not can_see_organization(user, project.organization_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Design item not found")
    return item


def _start_reading() -> None:
    if not scan_dispatch.is_external():
        # This process runs the jobs: start now rather than at the next poll.
        reader.dispatch(get_sessionmaker(), scan_dispatch.EMBEDDED_OWNER)


def _take_in(
    db: DbSession,
    actor: User,
    target: Target,
    filename: str,
    content_type: str,
    data: bytes,
    replaces_id: uuid.UUID | None,
    request: Request,
) -> DesignDocument:
    if target.type == TargetType.NETWORK_RANGE:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "A network range has no application to hold a design for"
        )
    replaces = None
    if replaces_id is not None:
        replaces = db.get(DesignDocument, replaces_id)
        if replaces is None or replaces.target_id != target.id:
            raise HTTPException(
                status.HTTP_404_NOT_FOUND, "The document to replace is not one of this target's"
            )
    try:
        document = documents.ingest(
            db, actor, target, filename, content_type, data, replaces=replaces
        )
    except documents.Refused as e:
        db.rollback()
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e
    except DesignParseError as e:
        db.rollback()
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e
    except HTTPException:
        raise
    except Exception as e:  # noqa: BLE001 — untrusted parsers; never 500 on bad input
        db.rollback()
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, "This document could not be read"
        ) from e
    audit.record(
        db,
        actor=actor,
        action="design.upload",
        entity_type="design_document",
        entity_id=document.id,
        project_id=target.project_id,
        target_id=target.id,
        ip=client_ip(request),
        details={
            "filename": document.filename,
            "format": document.source_format,
            "sections": len(document.sections),
            "replaces": str(replaces.id) if replaces is not None else None,
        },
    )
    db.commit()
    return document


@router.get("/targets/{target_id}/design", response_model=DesignOverviewOut)
def overview(target_id: uuid.UUID, user: Reader, db: DbSession) -> DesignOverviewOut:
    """A target's design documents, how many items of each kind stand at
    each status, the accounts a role may be matched to, and who would read
    a document uploaded now."""
    target = get_target_or_404(db, user, target_id)
    counts: dict[str, dict[str, int]] = {}
    for kind, state, n in db.execute(
        select(DesignItem.kind, DesignItem.status, func.count(DesignItem.id))
        .where(DesignItem.target_id == target.id)
        .group_by(DesignItem.kind, DesignItem.status)
    ):
        counts.setdefault(kind, {})[state] = int(n)
    who = reader.who_reads(db, target.project_id)
    project = db.get(Project, target.project_id)
    return DesignOverviewOut(
        documents=[_document_out(db, d) for d in documents.current(db, target.id)],
        counts=counts,
        accounts=[DesignAccountOut(**a) for a in linking.accounts_of(db, target.id)],
        reader=who.by,
        reader_note=who.note,
        leaves_installation=who.leaves,
        allow_design_to_model=bool(getattr(project, "allow_design_to_model", False)),
        kinds=list(design_items.KINDS),
        rules={k: list(v) for k, v in design_items.RULES.items()},
    )


@router.post(
    "/targets/{target_id}/design",
    response_model=DesignDocumentOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=Focus,
)
async def upload(
    target_id: uuid.UUID,
    actor: Runner,
    db: DbSession,
    request: Request,
    file: UploadFile = File(...),
    replaces_id: uuid.UUID | None = Form(None),
) -> DesignDocumentOut:
    """Take in a design document (PDF, Word, Markdown or text). It is split
    into sections here and read in the background. ``replaces_id``: the
    earlier version this one replaces, whose unchanged sections are not read
    again."""
    target = get_target_or_404(db, actor, target_id)
    data = await read_bounded(
        file, documents.MAX_BYTES, f"Document exceeds {documents.MAX_BYTES // (1024 * 1024)} MB"
    )
    content_type = (file.content_type or "").split(";")[0].strip().lower()
    # Parsing is work, and what is parsed is whatever was uploaded: off the
    # event loop.
    document = await run_in_threadpool(
        _take_in,
        db,
        actor,
        target,
        file.filename or "design",
        content_type,
        data,
        replaces_id,
        request,
    )
    _start_reading()
    return _document_out(db, document)


@router.post(
    "/targets/{target_id}/design/text",
    response_model=DesignDocumentOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=Focus,
)
def paste(
    target_id: uuid.UUID, body: DesignTextIn, actor: Runner, db: DbSession, request: Request
) -> DesignDocumentOut:
    """Take in a design document pasted as text or Markdown."""
    target = get_target_or_404(db, actor, target_id)
    document = _take_in(
        db,
        actor,
        target,
        body.filename,
        "text/markdown" if body.filename.lower().endswith((".md", ".markdown")) else "text/plain",
        body.text.encode(),
        body.replaces_id,
        request,
    )
    _start_reading()
    return _document_out(db, document)


@router.get("/design/{document_id}", response_model=DesignDocumentOut)
def read_one(document_id: uuid.UUID, user: Reader, db: DbSession) -> DesignDocumentOut:
    return _document_out(db, _get_document(db, user, document_id))


@router.post("/design/{document_id}/read", response_model=DesignDocumentOut, dependencies=Focus)
def read_again(
    document_id: uuid.UUID, actor: Runner, db: DbSession, request: Request
) -> DesignDocumentOut:
    """Read the document again: every section, by whoever reads now. What a
    reader wrote before and no person decided on is replaced; an item a
    person approved, excluded, edited or wrote stays."""
    document = _get_document(db, actor, document_id)
    if document.read_state in (reader.QUEUED, reader.READING):
        raise HTTPException(status.HTTP_409_CONFLICT, "This document is being read")
    undecided = db.scalars(
        select(DesignItem).where(
            DesignItem.document_id == document.id,
            DesignItem.status == design_items.PENDING,
            DesignItem.source != design_items.BY_PERSON,
            DesignItem.decided_by.is_(None),
        )
    ).all()
    for item in undecided:
        db.delete(item)
    for section in document.sections:
        section.state = reader.PENDING
        section.by, section.fell_back = "", ""
    reader.queue(document)
    audit.record(
        db,
        actor=actor,
        action="design.read",
        entity_type="design_document",
        entity_id=document.id,
        project_id=document.project_id,
        target_id=document.target_id,
        ip=client_ip(request),
        details={"sections": len(document.sections), "replaced_items": len(undecided)},
    )
    db.commit()
    _start_reading()
    return _document_out(db, document)


@router.delete("/design/{document_id}", status_code=status.HTTP_204_NO_CONTENT, dependencies=Focus)
def remove(document_id: uuid.UUID, actor: Runner, db: DbSession, request: Request) -> None:
    """Remove a document with its sections and the items read from it."""
    document = _get_document(db, actor, document_id)
    if document.read_state == reader.READING:
        raise HTTPException(status.HTTP_409_CONFLICT, "This document is being read")
    audit.record(
        db,
        actor=actor,
        action="design.remove",
        entity_type="design_document",
        entity_id=document.id,
        project_id=document.project_id,
        target_id=document.target_id,
        ip=client_ip(request),
        details={"filename": document.filename},
    )
    db.delete(document)
    db.commit()


# ── the items ────────────────────────────────────────────────────────────────


@router.get("/targets/{target_id}/design/items", response_model=list[DesignItemOut])
def list_items(
    target_id: uuid.UUID,
    user: Reader,
    db: DbSession,
    kind: str | None = None,
    item_status: str | None = None,
    document_id: uuid.UUID | None = None,
    limit: int = 500,
    offset: int = 0,
) -> list[DesignItemOut]:
    target = get_target_or_404(db, user, target_id)
    query = select(DesignItem).where(DesignItem.target_id == target.id)
    if kind:
        query = query.where(DesignItem.kind == kind)
    if item_status:
        query = query.where(DesignItem.status == item_status)
    if document_id is not None:
        query = query.where(DesignItem.document_id == document_id)
    rows = db.scalars(
        query.order_by(DesignItem.number).limit(max(1, min(limit, 2000))).offset(max(0, offset))
    ).all()
    return [DesignItemOut.model_validate(row) for row in rows]


@router.post(
    "/targets/{target_id}/design/items",
    response_model=DesignItemOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=Focus,
)
def add_item(
    target_id: uuid.UUID, body: DesignItemIn, actor: Runner, db: DbSession, request: Request
) -> DesignItemOut:
    """A rule a person writes: it counts the same as one a document states."""
    target = get_target_or_404(db, actor, target_id)
    try:
        item = design_items.by_person(body.kind, body.statement, body.quote, body.attributes)
    except ValueError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e
    row = DesignItem(
        project_id=target.project_id,
        target_id=target.id,
        number=reader.next_number(db, target.id),
        kind=item.kind,
        statement=item.statement,
        quote=item.quote,
        attributes=dict(item.attributes),
        links={},
        status=body.status,
        source=design_items.BY_PERSON,
        decided_by=actor.id,
        decided_at=datetime.now(UTC),
    )
    db.add(row)
    db.flush()
    linking.link_target(db, target.id)
    audit.record(
        db,
        actor=actor,
        action="design.item_add",
        entity_type="design_item",
        entity_id=row.id,
        project_id=target.project_id,
        target_id=target.id,
        ip=client_ip(request),
        details={"kind": row.kind, "number": row.number},
    )
    db.commit()
    return DesignItemOut.model_validate(row)


@router.patch("/design/items/{item_id}", response_model=DesignItemOut, dependencies=Focus)
def update_item(
    item_id: uuid.UUID, body: DesignItemUpdateIn, actor: Runner, db: DbSession, request: Request
) -> DesignItemOut:
    """Edit an item, decide on it, say which account stands for a role, or
    say which functions an item is about."""
    item = _get_item(db, actor, item_id)
    changed: dict[str, object] = {}
    if body.kind is not None or body.statement is not None or body.attributes is not None:
        try:
            cleaned = design_items.by_person(
                body.kind if body.kind is not None else item.kind,
                body.statement if body.statement is not None else item.statement,
                item.quote,
                body.attributes if body.attributes is not None else item.attributes,
            )
        except ValueError as e:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e
        item.kind, item.statement = cleaned.kind, cleaned.statement
        item.attributes = dict(cleaned.attributes)
        changed["edited"] = True
    links = dict(item.links or {})
    if body.account is not None:
        if item.kind != design_items.ROLE:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY, "Only a role is matched to an account"
            )
        known = {a["label"] for a in linking.accounts_of(db, item.target_id)}
        if body.account and body.account not in known:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY, "This target has no account of that name"
            )
        if body.account:
            links.update(account=body.account, account_by="person", account_confirmed=True)
        else:
            for key in ("account", "account_by", "account_confirmed"):
                links.pop(key, None)
        changed["account"] = body.account
    if body.function_ids is not None:
        ids = [str(i) for i in body.function_ids]
        found = (
            db.scalars(
                select(CatalogFunction.id).where(
                    CatalogFunction.id.in_(body.function_ids),
                    CatalogFunction.target_id == item.target_id,
                )
            ).all()
            if ids
            else []
        )
        if len(found) != len(set(ids)):
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                "A function named is not in this target's catalog",
            )
        if ids:
            links.update(function_ids=ids, functions_by="person", functions_by_person=True)
        else:
            for key in ("function_ids", "functions_by", "functions_by_person"):
                links.pop(key, None)
        changed["functions"] = len(ids)
    item.links = links
    if body.status is not None and body.status != item.status:
        changed["status"] = {"from": item.status, "to": body.status}
        item.status = body.status
    if changed:
        item.decided_by, item.decided_at = actor.id, datetime.now(UTC)
        db.flush()
        if "edited" in changed:
            linking.link_target(db, item.target_id)
        audit.record(
            db,
            actor=actor,
            action="design.item_update",
            entity_type="design_item",
            entity_id=item.id,
            project_id=item.project_id,
            target_id=item.target_id,
            ip=client_ip(request),
            details={"number": item.number, **changed},
        )
        db.commit()
    return DesignItemOut.model_validate(item)


@router.post("/targets/{target_id}/design/items/decide", dependencies=Focus)
def decide(
    target_id: uuid.UUID, body: DesignDecideIn, actor: Runner, db: DbSession, request: Request
) -> dict[str, int]:
    """Approve or exclude several items at once: those named, or every
    pending one (of one kind, where a kind is given)."""
    target = get_target_or_404(db, actor, target_id)
    query = select(DesignItem).where(DesignItem.target_id == target.id)
    if body.ids is not None:
        query = query.where(DesignItem.id.in_(body.ids))
    else:
        query = query.where(DesignItem.status == design_items.PENDING)
    if body.kind:
        query = query.where(DesignItem.kind == body.kind)
    now = datetime.now(UTC)
    changed = 0
    for item in db.scalars(query):
        if item.status == body.status:
            continue
        item.status, item.decided_by, item.decided_at = body.status, actor.id, now
        changed += 1
    if changed:
        audit.record(
            db,
            actor=actor,
            action="design.items_decide",
            entity_type="target",
            entity_id=target.id,
            project_id=target.project_id,
            target_id=target.id,
            ip=client_ip(request),
            details={"status": body.status, "items": changed, "kind": body.kind or ""},
        )
        db.commit()
    return {"changed": changed}


@router.post("/targets/{target_id}/design/link", dependencies=Focus)
def link(target_id: uuid.UUID, actor: Runner, db: DbSession) -> dict[str, int]:
    """Match the items again to the catalog and the accounts as they are now
    (after a specification was uploaded, or an account was added)."""
    target = get_target_or_404(db, actor, target_id)
    counts = linking.link_target(db, target.id)
    db.commit()
    return counts


@router.get("/targets/{target_id}/design/rules", response_model=DesignRuleLedgerOut)
def rule_ledger(target_id: uuid.UUID, user: Reader, db: DbSession) -> DesignRuleLedgerOut:
    """Every approved rule of the target's design with how it stands after
    the scans so far: held, broken, tested in part, not tested and why, or
    left for a person."""
    target = get_target_or_404(db, user, target_id)
    return DesignRuleLedgerOut(**design_rules.ledger(db, target.id))


@router.get("/targets/{target_id}/design/catalog", response_model=DesignCatalogOut)
def catalog_proposal(target_id: uuid.UUID, user: Reader, db: DbSession) -> DesignCatalogOut:
    """What the approved items would fill in of the Function Catalog: who a
    function is for, what its fields may hold, the rules about it, and the
    functions the catalog lacks. Nothing is written."""
    target = get_target_or_404(db, user, target_id)
    return DesignCatalogOut(**design_catalog.proposal(db, target.id))


@router.post(
    "/targets/{target_id}/design/catalog", response_model=DesignCatalogOut, dependencies=Focus
)
def catalog_apply(
    target_id: uuid.UUID, actor: Runner, db: DbSession, request: Request
) -> DesignCatalogOut:
    """Write it. A value the catalog already holds stays; a function the
    design adds is pending until a person approves it there."""
    target = get_target_or_404(db, actor, target_id)
    done = design_catalog.apply(db, actor, target.id, target.project_id)
    audit.record(
        db,
        actor=actor,
        action="design.catalog_apply",
        entity_type="target",
        entity_id=target.id,
        project_id=target.project_id,
        target_id=target.id,
        ip=client_ip(request),
        details=done,
    )
    db.commit()
    return DesignCatalogOut(**design_catalog.proposal(db, target.id), **done)


@router.get("/targets/{target_id}/design/compare", response_model=DesignCompareOut)
def compare(target_id: uuid.UUID, user: Reader, db: DbSession) -> DesignCompareOut:
    """The design beside what was seen: documented and never seen, seen and
    not documented, and the roles no account was given for."""
    target = get_target_or_404(db, user, target_id)
    return DesignCompareOut(**design_catalog.compare(db, target.id))


@router.get("/targets/{target_id}/design/brief")
def brief(target_id: uuid.UUID, user: Reader, db: DbSession) -> dict:
    """The target's brief: the hypotheses of the last design brief a person
    approved, or ``{}`` where there is none. A new one is asked for like any
    proposal (``POST /ai/proposals`` with agent ``design_brief`` and the
    target as its subject)."""
    from app.ai.agents import brief as design_brief

    target = get_target_or_404(db, user, target_id)
    return design_brief.current(db, target.id) or {}
