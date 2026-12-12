"""Phase 4: Focus Scan — spec ingest, Function Catalog and approval.

A human uploads (or pastes) a spec, RiftScope parses it into a Function Catalog,
the human reviews/edits and approves the functions, and a Focus scan is then
scoped to the approved functions. Nothing here sends traffic.
"""

import hashlib
import json
import uuid
from datetime import UTC, datetime
from typing import Annotated
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from app import api_tokens, audit
from app.deps import DbSession, HumanOnly, client_ip, require
from app.entitlements import Feature, require_feature
from app.enums import CatalogFunctionStatus, TargetType
from app.gate import MOBILE_APP_REASON, NETWORK_RANGE_REASON
from app.models import CatalogFunction, Scan, SpecDocument, Target, User
from app.rbac import Permission
from app.scanning import seen_api
from app.schemas import (
    CatalogApproveIn,
    CatalogFunctionOut,
    CatalogFunctionUpdateIn,
    SpecDocumentDetailOut,
    SpecDocumentOut,
    SpecTextIn,
)
from app.scoping import get_target_or_404
from app.serializers import catalog_function_out, spec_detail_out, spec_document_out
from app.specs import SpecParseError, Where, read
from app.specs.parsers import HTTP, clean_text
from app.uploads import HAR, incoming, read_bounded

router = APIRouter(tags=["specs"])

Reader = Annotated[User, Depends(require(Permission.TARGETS_READ))]
Runner = Annotated[User, Depends(require(Permission.SCANS_RUN))]

MAX_BYTES = 15 * 1024 * 1024
MAX_FUNCTIONS = 1000
# Where a function is said to come from when a scan's own browser saw it called.
SEEN_BY_SCAN = "Seen by the scan's browser"
NOT_SENT_REASON = (
    "This function is not one the engine sends (a gRPC method, a field of a GraphQL "
    "schema): it is listed for the record and cannot be approved for a Focus scan"
)


def _ingest(
    db: DbSession,
    actor: User,
    target: Target,
    filename: str,
    content_type: str,
    data: bytes,
    request: Request,
    recording: bool = False,
    *,
    known: set[tuple[str, str]] | None = None,
    section: str | None = None,
) -> SpecDocument:
    """``recording``: a browser's recording of the target's traffic (a HAR
    file). It is read for the functions it shows — those asked of the
    target's own host — and is not kept: it holds what a person typed, their
    cookies and what they were answered.

    ``known``: the (method, path) of functions that are not to be added
    again; ``section``: where the functions are said to come from, in place
    of what the parser says."""
    if target.type == TargetType.MOBILE_APP:
        # A function catalog scopes a Focus scan; a mobile app is never scanned.
        raise HTTPException(status.HTTP_409_CONFLICT, MOBILE_APP_REASON)
    if target.type == TargetType.NETWORK_RANGE:
        raise HTTPException(status.HTTP_409_CONFLICT, NETWORK_RANGE_REASON)
    if not data:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "The uploaded spec is empty")
    if len(data) > (HAR.max_bytes() if recording else MAX_BYTES):
        raise HTTPException(
            status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            HAR.too_large() if recording else "Spec exceeds 15 MB",
        )
    filename = clean_text(filename).strip()[:255] or "spec"
    content_type = clean_text(content_type)[:100]
    # Parsing and storing are one step as far as the caller is concerned: a spec
    # the parsers accept but the database cannot hold is still a bad spec (422),
    # never a server error.
    try:
        if recording and not filename.lower().endswith(".har"):
            filename = f"{filename[:251]}.har"
        try:
            base_path = urlsplit(target.base_url).path.rstrip("/")
        except ValueError:
            base_path = ""
        result = read(
            filename,
            content_type,
            data,
            host=target.hostname if recording else "",
            # Where the target is: a description that says where its API is
            # has its paths stored relative to the target's base URL.
            where=Where(target.hostname, base_path),
        )
        fmt, parsed = result.format, result.functions
        if known is not None:
            new = [p for p in parsed if (p.method.upper(), p.path) not in known]
            if parsed and not new:
                raise HTTPException(
                    status.HTTP_409_CONFLICT,
                    "The Function Catalog already holds every call this scan's browser saw",
                )
            parsed = new
        if section is not None:
            for p in parsed:
                p.source_section = section
        if not parsed and recording:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                f"This recording holds no request to {target.hostname[:200]}: record the "
                "target's own site, and export it as HAR.",
            )
        if not parsed:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                "No API functions were found. Expecting endpoints like 'GET /path', "
                "an OpenAPI document, a Postman collection, a WSDL, a GraphQL schema or a "
                ".proto file.",
            )
        # What a description holds, what of it the catalog keeps, and what was
        # left out — said, not left for somebody to notice.
        found, kept_of = len(parsed), min(len(parsed), MAX_FUNCTIONS)
        warnings = list(result.warnings)
        if found > kept_of or result.more:
            warnings.append(
                f"This description holds {found:,} functions"
                + (" or more (reading stopped there)" if result.more else "")
                + f". A catalog keeps {MAX_FUNCTIONS:,} of one description: the first "
                f"{kept_of:,} were kept and {found - kept_of:,} were dropped. Send it in "
                "parts to have the rest."
            )
        spec = SpecDocument(
            project_id=target.project_id,
            target_id=target.id,
            filename=filename,
            content_type=content_type,
            source_format=fmt,
            size=len(data),
            sha256=hashlib.sha256(data).hexdigest(),
            data=b"" if recording else data,
            uploaded_by=actor.id,
            ingest={
                "parsed": found,
                "kept": kept_of,
                "dropped": found - kept_of,
                "more": bool(result.more),
                "warnings": warnings,
            },
        )
        db.add(spec)
        db.flush()

        kept = 0
        for p in parsed[:MAX_FUNCTIONS]:  # already unique by (method, path)
            kept += 1
            db.add(
                CatalogFunction(
                    spec_document_id=spec.id,
                    project_id=target.project_id,
                    target_id=target.id,
                    name=p.name,
                    method=p.method,
                    path=p.path,
                    params=p.params,
                    role_required=p.role_required,
                    data_sensitivity=p.data_sensitivity,
                    business_rules=p.business_rules,
                    source_section=p.source_section,
                    transport=p.transport,
                    security=p.security,
                    request=p.request,
                )
            )
        db.flush()
    except HTTPException:
        db.rollback()
        raise
    except SpecParseError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e
    except SQLAlchemyError as e:
        db.rollback()
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "This spec contains values that cannot be stored (for example a field "
            "that is too long or holds control characters)",
        ) from e
    except Exception as e:  # noqa: BLE001 — untrusted parsers; never 500 on bad input
        db.rollback()
        reason = clean_text(str(e))[:300]
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, f"Could not parse this spec: {reason}"
        ) from e
    audit.record(
        db,
        actor=actor,
        action="spec.ingest",
        entity_type="spec",
        entity_id=spec.id,
        project_id=target.project_id,
        target_id=target.id,
        ip=client_ip(request),
        details={
            "format": fmt.value,
            "functions": kept,
            "dropped": found - kept_of,
            "filename": filename[:255],
        },
    )
    db.commit()
    return spec


def _read_file(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read(HAR.max_bytes() + 1)


@router.post(
    "/targets/{target_id}/specs",
    response_model=SpecDocumentDetailOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[require_feature(Feature.FOCUS)],
)
async def upload_spec(
    target_id: uuid.UUID,
    actor: Runner,
    db: DbSession,
    request: Request,
    file: UploadFile | None = File(None),
    upload: str | None = Form(None, max_length=64),
) -> SpecDocumentDetailOut:
    """Ingest a description of the target's API — Markdown, DOCX, PDF,
    OpenAPI, Postman, a WSDL, a GraphQL schema, a ``.proto`` file; told apart
    by what the file holds — into a Function Catalog. Or a browser's
    recording (a ``.har`` file), which may also be sent in pieces first and
    named here as ``upload``."""
    target = get_target_or_404(db, actor, target_id)
    if upload is not None or (file is not None and (file.filename or "").lower().endswith(".har")):
        given = incoming(file, upload, actor, HAR)
        async with given.on_disk(".har") as path:
            data = await run_in_threadpool(_read_file, path)
        spec = await run_in_threadpool(
            _ingest, db, actor, target, given.filename or "recording.har", "", data, request, True
        )
        return spec_detail_out(spec)
    if file is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Send the spec as `file`")
    data = await read_bounded(
        file, MAX_BYTES, "Spec exceeds 15 MB", what="specification", actor=actor
    )
    content_type = (file.content_type or "").split(";")[0].strip().lower()
    # Parsing is work, and what is parsed is whatever was uploaded: off the
    # event loop, where a slow document would hold up every other request —
    # the kill switch among them.
    spec = await run_in_threadpool(
        _ingest, db, actor, target, file.filename or "spec", content_type, data, request
    )
    return spec_detail_out(spec)


@router.post(
    "/targets/{target_id}/specs/text",
    response_model=SpecDocumentDetailOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[require_feature(Feature.FOCUS)],
)
def ingest_spec_text(
    target_id: uuid.UUID, body: SpecTextIn, actor: Runner, db: DbSession, request: Request
) -> SpecDocumentDetailOut:
    """Ingest a pasted Markdown / OpenAPI / Postman spec (no file upload)."""
    target = get_target_or_404(db, actor, target_id)
    data = body.content.encode("utf-8")
    spec = _ingest(db, actor, target, body.filename, "text/plain", data, request)
    return spec_detail_out(spec)


@router.post(
    "/scans/{scan_id}/found-spec/import",
    response_model=SpecDocumentDetailOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[require_feature(Feature.FOCUS)],
)
def import_found_spec(
    scan_id: uuid.UUID, actor: Runner, db: DbSession, request: Request
) -> SpecDocumentDetailOut:
    """Send the description of its own API that a scan was served to the
    target's Function Catalog. It is read as an uploaded specification is —
    nothing is asked of the target again — and its functions wait for a
    person's approval like any other's."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found")
    target = get_target_or_404(db, actor, scan.target_id)  # scope-checked
    found = scan.found_spec
    if not isinstance(found, dict) or not isinstance(found.get("text"), str):
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "This scan was not served a machine-readable API specification",
        )
    name = str(found.get("path") or "").strip("/").replace("/", "-")[:200] or "openapi"
    filename = name if name.endswith((".json", ".yaml", ".yml")) else f"{name}.json"
    spec = _ingest(db, actor, target, filename, "application/json", found["text"].encode(), request)
    return spec_detail_out(spec)


@router.post(
    "/scans/{scan_id}/seen-api/import",
    response_model=SpecDocumentDetailOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[require_feature(Feature.FOCUS)],
)
def import_seen_api(
    scan_id: uuid.UUID, actor: Runner, db: DbSession, request: Request
) -> SpecDocumentDetailOut:
    """Send the calls a scan's browser saw the application's scripts make
    (app/scanning/seen_api.py) to the target's Function Catalog: those the
    catalog does not hold yet, each waiting for a person's approval like any
    other function. Nothing is asked of the target, and nothing is tested
    until a function is approved."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found")
    target = get_target_or_404(db, actor, scan.target_id)  # scope-checked
    seen = scan.seen_api
    if seen is None or not seen_api.count(seen):
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "This scan's browser saw no call to the application's own API",
        )
    known = {
        (method.upper(), path)
        for method, path in db.execute(
            select(CatalogFunction.method, CatalogFunction.path).where(
                CatalogFunction.target_id == target.id
            )
        )
    }
    data = json.dumps({"log": seen["log"]}).encode()
    spec = _ingest(
        db,
        actor,
        target,
        f"seen-by-scan-{scan.created_at:%Y-%m-%d}.har",
        "application/json",
        data,
        request,
        True,
        known=known,
        section=SEEN_BY_SCAN,
    )
    return spec_detail_out(spec)


@router.get("/targets/{target_id}/specs", response_model=list[SpecDocumentOut])
def list_specs(target_id: uuid.UUID, user: Reader, db: DbSession) -> list[SpecDocumentOut]:
    get_target_or_404(db, user, target_id)
    stmt = (
        select(SpecDocument)
        .where(SpecDocument.target_id == target_id)
        .order_by(SpecDocument.created_at.desc())
    )
    return [spec_document_out(s) for s in db.scalars(stmt)]


@router.get("/targets/{target_id}/catalog", response_model=list[CatalogFunctionOut])
def list_approved_functions(
    target_id: uuid.UUID, user: Reader, db: DbSession
) -> list[CatalogFunctionOut]:
    """Approved functions for a target — the pool a Focus scan can be scoped to."""
    get_target_or_404(db, user, target_id)
    stmt = (
        select(CatalogFunction)
        .where(
            CatalogFunction.target_id == target_id,
            CatalogFunction.status == CatalogFunctionStatus.APPROVED,
        )
        .order_by(CatalogFunction.path)
    )
    return [catalog_function_out(f) for f in db.scalars(stmt)]


def _get_spec(db: DbSession, user: User, spec_id: uuid.UUID) -> SpecDocument:
    spec = db.get(SpecDocument, spec_id)
    if spec is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Spec not found")
    get_target_or_404(db, user, spec.target_id)  # scope check
    return spec


@router.get("/specs/{spec_id}", response_model=SpecDocumentDetailOut)
def get_spec(spec_id: uuid.UUID, user: Reader, db: DbSession) -> SpecDocumentDetailOut:
    return spec_detail_out(_get_spec(db, user, spec_id))


@router.patch(
    "/functions/{function_id}",
    response_model=CatalogFunctionOut,
    dependencies=[require_feature(Feature.FOCUS)],
)
def update_function(
    function_id: uuid.UUID,
    body: CatalogFunctionUpdateIn,
    actor: Runner,
    db: DbSession,
    request: Request,
) -> CatalogFunctionOut:
    """Refine a catalog function (role, sensitivity, rules, include/exclude)."""
    fn = db.get(CatalogFunction, function_id)
    if fn is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Function not found")
    get_target_or_404(db, actor, fn.target_id)  # scope check
    # None of these columns is nullable, so an explicit null means "leave it".
    fields = {k: v for k, v in body.model_dump(exclude_unset=True).items() if v is not None}
    deciding = "status" in fields and fields["status"] != fn.status
    if deciding and fields["status"] == CatalogFunctionStatus.APPROVED and fn.transport != HTTP:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, NOT_SENT_REASON)
    if deciding and api_tokens.request_token(request) is not None:
        # Approving or excluding a function sets what a Focus scan may touch —
        # as approving the catalog does, one function at a time. That is a
        # person's decision; a token may refine the rest.
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "This action needs a signed-in person: API tokens cannot approve or grant",
        )
    marking = "reads_only" in fields and bool(fields["reads_only"]) != bool(fn.reads_only)
    if marking:
        if api_tokens.request_token(request) is not None:
            # Saying a POST only reads lets a scan send it without the
            # project's destructive authorization: a grant, and a person's.
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                "This action needs a signed-in person: API tokens cannot approve or grant",
            )
        if fields["reads_only"] and fn.method != "POST":
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                "Only a function sent by POST can be marked as one that only reads: a GET "
                "is read as it is, and a PUT, a PATCH or a DELETE changes what it names",
            )
        fn.reads_only_by = actor.id if fields["reads_only"] else None
        fn.reads_only_at = datetime.now(UTC) if fields["reads_only"] else None
        audit.record(
            db,
            actor=actor,
            action="function.reads_only",
            entity_type="function",
            entity_id=fn.id,
            project_id=fn.project_id,
            target_id=fn.target_id,
            ip=client_ip(request),
            details={"method": fn.method, "path": fn.path, "to": bool(fields["reads_only"])},
        )
    prompting = "takes_prompt" in fields and bool(fields["takes_prompt"]) != bool(fn.takes_prompt)
    if prompting:
        if api_tokens.request_token(request) is not None:
            # Saying a function takes a prompt has a scan with both keys send
            # it instructions: what is sent where is a person's to say.
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                "This action needs a signed-in person: API tokens cannot approve or grant",
            )
        if fields["takes_prompt"] and fn.method not in ("GET", "POST", "PUT", "PATCH"):
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                "Only a function sent by GET, POST, PUT or PATCH can be marked as one that "
                "takes a prompt: nothing is sent to any other",
            )
        fn.takes_prompt_by = actor.id if fields["takes_prompt"] else None
        fn.takes_prompt_at = datetime.now(UTC) if fields["takes_prompt"] else None
        audit.record(
            db,
            actor=actor,
            action="function.takes_prompt",
            entity_type="function",
            entity_id=fn.id,
            project_id=fn.project_id,
            target_id=fn.target_id,
            ip=client_ip(request),
            details={"method": fn.method, "path": fn.path, "to": bool(fields["takes_prompt"])},
        )
    before = fn.status
    for key, value in fields.items():
        setattr(fn, key, clean_text(value) if isinstance(value, str) else value)
    if "status" in fields:
        fn.decided_by = actor.id
        fn.decided_at = datetime.now(UTC)
    if deciding:
        audit.record(
            db,
            actor=actor,
            action="function.decide",
            entity_type="function",
            entity_id=fn.id,
            project_id=fn.project_id,
            target_id=fn.target_id,
            ip=client_ip(request),
            details={
                "method": fn.method,
                "path": fn.path,
                "from": str(getattr(before, "value", before)),
                "to": str(getattr(fn.status, "value", fn.status)),
                "spec_id": str(fn.spec_document_id),
            },
        )
    db.commit()
    return catalog_function_out(fn)


# Approving a catalog sets what a Focus scan may touch: a person's decision.
@router.post(
    "/specs/{spec_id}/approve",
    response_model=SpecDocumentDetailOut,
    dependencies=[HumanOnly, require_feature(Feature.FOCUS)],
)
def approve_catalog(
    spec_id: uuid.UUID,
    body: CatalogApproveIn,
    actor: Runner,
    db: DbSession,
    request: Request,
) -> SpecDocumentDetailOut:
    """Approve the catalog: listed functions become APPROVED, the rest EXCLUDED.

    Omitting the list approves every function in the spec; an empty list
    approves none.
    """
    spec = _get_spec(db, actor, spec_id)
    approve_all = body.approved_function_ids is None
    wanted = set(body.approved_function_ids or [])
    now = datetime.now(UTC)
    approved = 0
    for fn in spec.functions:
        if fn.transport != HTTP:
            # Listed, and not the engine's to send: it stays as it is, and no
            # Focus scan is ever scoped to it. (Approving a GraphQL schema is
            # approving the document — see ``graphql_sdl.stored_for``.)
            continue
        is_approved = approve_all or fn.id in wanted
        fn.status = (
            CatalogFunctionStatus.APPROVED if is_approved else CatalogFunctionStatus.EXCLUDED
        )
        fn.decided_by = actor.id
        fn.decided_at = now
        approved += int(is_approved)
    spec.approved_by = actor.id
    spec.approved_at = now
    audit.record(
        db,
        actor=actor,
        action="spec.approve",
        entity_type="spec",
        entity_id=spec.id,
        project_id=spec.project_id,
        target_id=spec.target_id,
        ip=client_ip(request),
        details={"approved": approved, "total": len(spec.functions), "note": clean_text(body.note)},
    )
    db.commit()
    return spec_detail_out(spec)
