"""A finding a person works on: its text changed with a record, what a person
adds to it, files attached to it, a CVSS 3.1 rating, and its removal.

- ``PATCH  /findings/{id}/text``: change what a person wrote (a finding a
  person entered), or add to what an engine filed. Every change is an audit
  entry with what each field was and became, masked; the finding's history
  shows it.
- ``DELETE /findings/{id}``: remove a finding a person entered. A Lead or an
  Admin, signed in, with a reason. An engine's finding is never removed.
- ``/findings/{id}/attachments``: attach, list, download and remove files.
- ``PUT /findings/{id}/cvss31`` and ``GET /cvss31/score``: a CVSS 3.1 base
  vector, validated and scored here.
"""

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, Response, UploadFile
from fastapi import status as http
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import func, select

from app import (
    attachments,
    audit,
    cvss31,
    exploitation,
    finding_text,
    mappings,
    signoff,
    triage,
)
from app.deps import DbSession, HumanOnly, client_ip, require
from app.documents import content_disposition
from app.enums import Severity
from app.models import Finding, FindingAttachment, User
from app.rbac import Permission
from app.routers.findings import _get_finding
from app.scanning import cvss4
from app.scanning.normalize import canonical_cves, storable
from app.schemas import (
    Cvss31In,
    Cvss31Out,
    FindingAttachmentOut,
    FindingEditIn,
    FindingOut,
    FindingRemoveIn,
)
from app.scoping import is_restricted
from app.serializers import finding_out

router = APIRouter(tags=["findings"])

Reader = Annotated[User, Depends(require(Permission.FINDINGS_READ))]
Writer = Annotated[User, Depends(require(Permission.FINDINGS_WRITE))]
Triager = Annotated[User, Depends(require(Permission.FINDINGS_TRIAGE))]
Remover = Annotated[User, Depends(require(Permission.FINDINGS_DELETE))]

_ENGINE_ONLY_ADDS = (
    "An engine filed this finding: what it observed is not rewritten. "
    "Add steps, impact, a fix, references, the testing-guide case, or a title of your own"
)


# ── The text ─────────────────────────────────────────────────────────────────


def _checked(finding: Finding, fields: dict[str, Any]) -> dict[str, Any]:
    """The values to store for the fields sent, each checked and cleaned."""
    out: dict[str, Any] = {}
    for name, value in fields.items():
        if name == "severity":
            out[name] = value
        elif name == "tester_references":
            out[name] = [{"title": storable(r["title"]), "url": storable(r["url"])} for r in value]
        elif name == "test_case_id":
            try:
                out[name] = finding_text.test_case(value)
            except ValueError as e:
                raise HTTPException(http.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e
        elif name == "cve":
            cve = canonical_cves(value)
            if value.strip() and not cve:
                raise HTTPException(
                    http.HTTP_422_UNPROCESSABLE_ENTITY, "CVE ids look like CVE-2021-41773"
                )
            out[name] = cve
        elif name == "cwe":
            try:
                out[name] = finding_text.cwe(value, was=finding.cwe)
            except ValueError as e:
                raise HTTPException(http.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e
        elif name in finding_text.MASKED_FIELDS:
            out[name] = finding_text.mask(value)
        else:
            out[name] = storable(value)
    return out


def _rate_again(finding: Finding, severity: Severity) -> None:
    """A person changed the severity of a finding they wrote: the proposed
    CVSS 4.0 vector and the proposed priority follow it."""
    was = finding.severity
    proposal = triage.propose_priority(was, finding.confidence, exploited=finding.known_exploited)
    finding.severity = severity
    vector = cvss4.propose_from_cvss31("", severity)
    finding.cvss4_vector = vector
    finding.cvss4_proposed_vector = vector
    finding.cvss4_score = cvss4.score(vector)[0]
    # A priority a person chose differs from the proposal, and stays.
    if finding.priority is None or finding.priority == proposal:
        finding.priority = triage.propose_priority(
            severity, finding.confidence, exploited=finding.known_exploited
        )


@router.patch("/findings/{finding_id}/text", response_model=FindingOut)
def edit_finding_text(
    finding_id: uuid.UUID, body: FindingEditIn, actor: Writer, db: DbSession, request: Request
) -> FindingOut:
    """Change a finding's text. A finding a person entered: its title,
    description, evidence, weakness, address, parameter and severity, and what
    a person adds. A finding an engine filed: only what a person adds, and a
    title shown in place of the engine's. Recorded with what changed."""
    finding = _get_finding(db, actor, finding_id, to_change=True)
    fields = {k: v for k, v in body.model_dump(exclude_unset=True).items() if v is not None}
    allowed = finding_text.editable_fields(finding)
    refused = sorted(set(fields) - set(allowed))
    if refused:
        if finding.is_manual:
            # Only ``title_override`` is not a field of a person's finding.
            detail = "A person wrote this finding: change its title itself"
        else:
            detail = f"{_ENGINE_ONLY_ADDS} ({', '.join(refused)} cannot be changed)"
        raise HTTPException(http.HTTP_409_CONFLICT, detail)
    values = _checked(finding, fields)
    if (
        "severity" in values
        and values["severity"] != finding.severity
        and finding.severity_confirmed
    ):
        raise HTTPException(
            http.HTTP_409_CONFLICT,
            "Its severity is the confirmed CVSS 4.0 rating: confirm another vector to change it",
        )

    before: dict[str, Any] = {}
    after: dict[str, Any] = {}
    named = finding.cve
    for name, value in values.items():
        old = getattr(finding, name)
        if old == value:
            continue
        before[name] = finding_text.audit_value(old)
        after[name] = finding_text.audit_value(value)
        if name == "severity":
            _rate_again(finding, value)
        else:
            setattr(finding, name, value)
    if not after:
        return finding_out(finding)
    if "cve" in after:
        # Other CVEs: what the feed in use says of them is kept with them
        # (app/exploitation.py).
        exploitation.feed(db).keep(finding, was=named)
    # Its evidence text or its steps may be what stands behind it.
    signoff.refresh(db, [finding])
    audit.record(
        db,
        actor=actor,
        action="finding.edit",
        entity_type="finding",
        entity_id=finding.id,
        project_id=finding.project_id,
        target_id=finding.target_id,
        ip=client_ip(request),
        details={"changed": sorted(after), "before": before, "after": after},
    )
    if {"cwe", "owasp_category"} & set(after):
        # Its weakness or its category is another: it is filed again, and the
        # audit log keeps what it was filed under (app/mappings.py).
        refiled = mappings.reissue(db, finding, api=mappings.is_api(db, finding))
        if refiled:
            audit.record(
                db,
                actor=actor,
                ip=client_ip(request),
                **mappings.audit_event(finding, refiled, "edit"),
            )
    db.commit()
    return finding_out(finding)


@router.delete(
    "/findings/{finding_id}", status_code=http.HTTP_204_NO_CONTENT, dependencies=[HumanOnly]
)
def remove_finding(
    finding_id: uuid.UUID, body: FindingRemoveIn, actor: Remover, db: DbSession, request: Request
) -> Response:
    """Remove a finding a person entered, with the reason on record. It
    leaves the lists and the reports; the audit entry keeps what it was. An
    engine's finding is not removed: mark it a false positive instead."""
    finding = _get_finding(db, actor, finding_id, to_change=True)
    if not finding.is_manual:
        raise HTTPException(
            http.HTTP_409_CONFLICT,
            "An engine filed this finding: it cannot be removed. Mark it a false positive",
        )
    files = db.execute(
        select(FindingAttachment.filename, FindingAttachment.sha256).where(
            FindingAttachment.finding_id == finding.id
        )
    ).all()
    audit.record(
        db,
        actor=actor,
        action="finding.remove",
        entity_type="finding",
        entity_id=finding.id,
        project_id=finding.project_id,
        target_id=finding.target_id,
        ip=client_ip(request),
        details={
            "reason": body.reason,
            "title": finding_text.audit_value(finding.title),
            "severity": finding.severity.value,
            "status": finding.status.value,
            "cwe": finding.cwe,
            "endpoint": finding_text.audit_value(finding.endpoint),
            "param": finding_text.audit_value(finding.param),
            "source_tool": finding.source_tool,
            "attachments": [{"filename": name, "sha256": digest} for name, digest in files],
        },
    )
    db.delete(finding)
    db.commit()
    return Response(status_code=http.HTTP_204_NO_CONTENT)


# ── CVSS 3.1 ─────────────────────────────────────────────────────────────────


def _scored(vector: str) -> Cvss31Out:
    try:
        vector = cvss31.canonical(vector)
        score = cvss31.base_score(vector)
    except cvss31.InvalidVector as e:
        raise HTTPException(http.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e
    return Cvss31Out(vector=vector, score=score, severity=cvss31.severity(score))


@router.get("/cvss31/score", response_model=Cvss31Out)
def score_cvss31(vector: str, user: Reader) -> Cvss31Out:
    """What a CVSS 3.1 base vector scores, by the specification's equations
    and rounding (app/cvss31.py)."""
    return _scored(vector[:200])


@router.put("/findings/{finding_id}/cvss31", response_model=FindingOut)
def rate_cvss31(
    finding_id: uuid.UUID, body: Cvss31In, actor: Triager, db: DbSession, request: Request
) -> FindingOut:
    """Rate a finding with a CVSS 3.1 base vector: validated and scored here,
    stored beside the engine's own vector, and recorded. An empty vector takes
    the rating back. The finding's severity stays its CVSS 4.0 rating."""
    finding = _get_finding(db, actor, finding_id, to_change=True)
    previous = finding.person_cvss3_vector
    if body.vector.strip():
        scored = _scored(body.vector)
        vector, score, band = scored.vector, scored.score, scored.severity.value
    else:
        vector, score, band = "", 0.0, ""
    if vector == previous:
        return finding_out(finding)
    finding.person_cvss3_vector = vector
    finding.person_cvss3_score = score
    audit.record(
        db,
        actor=actor,
        action="finding.cvss31",
        entity_type="finding",
        entity_id=finding.id,
        project_id=finding.project_id,
        target_id=finding.target_id,
        ip=client_ip(request),
        details={"vector": vector, "score": score, "band": band, "previous": previous},
    )
    db.commit()
    return finding_out(finding)


# ── Attachments ──────────────────────────────────────────────────────────────


def _attachment_out(
    row: FindingAttachment, names: dict[uuid.UUID, str] | None = None
) -> FindingAttachmentOut:
    out = FindingAttachmentOut.model_validate(row)
    if names and row.uploaded_by:
        out.uploaded_by_name = names.get(row.uploaded_by, "")
    return out


def _attachment(db: DbSession, finding: Finding, attachment_id: uuid.UUID) -> FindingAttachment:
    row = db.scalar(
        select(FindingAttachment).where(
            FindingAttachment.id == attachment_id, FindingAttachment.finding_id == finding.id
        )
    )
    if row is None:
        raise HTTPException(http.HTTP_404_NOT_FOUND, "Attachment not found")
    return row


@router.get("/findings/{finding_id}/attachments", response_model=list[FindingAttachmentOut])
def list_attachments(
    finding_id: uuid.UUID, user: Reader, db: DbSession
) -> list[FindingAttachmentOut]:
    """The files attached to a finding, oldest first: for anyone who may
    read the finding. A client viewer is not told who attached them."""
    finding = _get_finding(db, user, finding_id)
    rows = db.scalars(
        select(FindingAttachment)
        .where(FindingAttachment.finding_id == finding.id)
        .order_by(FindingAttachment.created_at, FindingAttachment.id)
    ).all()
    names: dict[uuid.UUID, str] = {}
    people = {r.uploaded_by for r in rows if r.uploaded_by}
    if people and not is_restricted(user):
        names = {
            uid: name or "A team member"
            for uid, name in db.execute(select(User.id, User.name).where(User.id.in_(people)))
        }
    return [_attachment_out(r, names) for r in rows]


@router.post(
    "/findings/{finding_id}/attachments",
    response_model=FindingAttachmentOut,
    status_code=http.HTTP_201_CREATED,
)
async def add_attachment(
    finding_id: uuid.UUID,
    actor: Writer,
    db: DbSession,
    request: Request,
    file: Annotated[UploadFile, File()],
    caption: Annotated[str, Form(max_length=attachments.MAX_CAPTION)] = "",
    mask: Annotated[bool, Form()] = False,
    kind: Annotated[str, Form(max_length=20)] = attachments.EVIDENCE,
) -> FindingAttachmentOut:
    """Attach a file to a finding as evidence: a PNG or JPEG picture, a PDF,
    a plain-text file or a HAR recording, within the size of a document and
    the number a finding takes.

    ``kind``: ``evidence`` (the default), or ``acceptance`` for a document in
    which the client accepts the finding's risk (a PDF or a picture). An
    acceptance is kept on file and named with the acceptance in reports; it
    is not evidence of the finding, and is not printed among its evidence.

    ``mask``: mask secrets and personal data in the file before it is
    stored (app/attachments.py ``mask``), for a plain-text file or a HAR
    recording; refused for a picture or a PDF, which cannot be masked here.
    The answer's ``masked`` says how many values were, and the file kept is
    the masked one."""
    finding = _get_finding(db, actor, finding_id, to_change=True)
    have = db.scalar(
        select(func.count())
        .select_from(FindingAttachment)
        .where(FindingAttachment.finding_id == finding.id)
    )
    if (have or 0) >= attachments.MAX_PER_FINDING:
        raise HTTPException(
            http.HTTP_409_CONFLICT,
            f"A finding takes {attachments.MAX_PER_FINDING} attachments: remove one first",
        )
    if kind not in attachments.KINDS:
        raise HTTPException(
            http.HTTP_422_UNPROCESSABLE_CONTENT,
            "kind is evidence, or acceptance for the client's signed acceptance of the risk",
        )
    row = await attachments.read(file, caption, actor)
    if kind == attachments.ACCEPTANCE and row.content_type not in attachments.ACCEPTANCE_TYPES:
        raise HTTPException(
            http.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            "A signed acceptance is put on file as a PDF, or as a PNG or JPEG picture of it",
        )
    masked = await run_in_threadpool(attachments.mask, row) if mask else None
    row.finding_id = finding.id
    row.kind = kind
    db.add(row)
    signoff.refresh(db, [finding])
    audit.record(
        db,
        actor=actor,
        action="finding.attachment_add",
        entity_type="finding",
        entity_id=finding.id,
        project_id=finding.project_id,
        target_id=finding.target_id,
        ip=client_ip(request),
        details={
            "attachment_id": str(row.id),
            "filename": row.filename,
            "content_type": row.content_type,
            "size": row.size,
            "sha256": row.sha256,
            "caption": row.caption,
            "kind": row.kind,
            # Counts by kind, where masking was asked for: never a value.
            **({"masked": masked} if masked is not None else {}),
        },
    )
    db.commit()
    out = _attachment_out(row, {actor.id: actor.name or "A team member"})
    out.masked = sum(masked.values()) if masked is not None else None
    return out


@router.get("/findings/{finding_id}/attachments/{attachment_id}")
def download_attachment(
    finding_id: uuid.UUID,
    attachment_id: uuid.UUID,
    user: Reader,
    db: DbSession,
    request: Request,
) -> Response:
    """One attached file, as it was uploaded: scoped as the finding is. Who
    read which file is written to the audit log, once an hour each."""
    finding = _get_finding(db, user, finding_id)
    row = _attachment(db, finding, attachment_id)
    audit.record_read(
        db,
        actor=user,
        action="finding.attachment_read",
        entity_type="finding_attachment",
        entity_id=row.id,
        project_id=finding.project_id,
        target_id=finding.target_id,
        ip=client_ip(request),
        details={"finding_id": str(finding.id), "filename": row.filename, "sha256": row.sha256},
    )
    db.refresh(row, attribute_names=["data"])
    return Response(
        content=row.data,
        media_type=row.content_type,
        headers={
            "Content-Disposition": content_disposition(row.filename),
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; sandbox",
            "Cache-Control": "no-store",
        },
    )


@router.delete(
    "/findings/{finding_id}/attachments/{attachment_id}", status_code=http.HTTP_204_NO_CONTENT
)
def remove_attachment(
    finding_id: uuid.UUID,
    attachment_id: uuid.UUID,
    actor: Writer,
    db: DbSession,
    request: Request,
) -> Response:
    """Remove an attached file. The audit entry keeps its name and hash."""
    finding = _get_finding(db, actor, finding_id, to_change=True)
    row = _attachment(db, finding, attachment_id)
    audit.record(
        db,
        actor=actor,
        action="finding.attachment_remove",
        entity_type="finding",
        entity_id=finding.id,
        project_id=finding.project_id,
        target_id=finding.target_id,
        ip=client_ip(request),
        details={
            "attachment_id": str(row.id),
            "filename": row.filename,
            "size": row.size,
            "sha256": row.sha256,
            "caption": row.caption,
        },
    )
    db.delete(row)
    signoff.refresh(db, [finding])
    db.commit()
    return Response(status_code=http.HTTP_204_NO_CONTENT)
