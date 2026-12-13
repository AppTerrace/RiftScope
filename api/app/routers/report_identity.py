"""Whose reports these are: the testing firm's identity, set by an
administrator (app/report_identity.py). One installation is one testing firm,
so there is one identity; every human-readable report and letter generated
afterwards carries it."""

import hashlib
from typing import Annotated

from fastapi import APIRouter, Depends, File, HTTPException, Request, Response, UploadFile, status

from app import audit, report_identity
from app.deps import DbSession, client_ip, require
from app.models import User
from app.rbac import Permission
from app.schemas import ReportIdentityIn, ReportIdentityOut
from app.uploads import read_bounded

router = APIRouter(prefix="/system/report-identity", tags=["reports"])

Admin = Annotated[User, Depends(require(Permission.SYSTEM_MANAGE))]


def _out(db: DbSession) -> ReportIdentityOut:
    return ReportIdentityOut.model_validate(report_identity.settings_dict(db))


@router.get("", response_model=ReportIdentityOut)
def get_identity(_: Admin, db: DbSession) -> ReportIdentityOut:
    return _out(db)


@router.put("", response_model=ReportIdentityOut)
def set_identity(
    body: ReportIdentityIn, actor: Admin, db: DbSession, request: Request
) -> ReportIdentityOut:
    """Set the firm's name, contact line, confidentiality marking, cover text
    and signatories, and whether a report must be released by another person
    than the one who generated it. The logo has routes of its own. Reports
    already generated keep what they were generated with."""
    row = report_identity.ensure_row(db)
    before = row.require_separate_releaser
    row.firm_name = body.firm_name
    row.contact_line = body.contact_line
    row.confidentiality = body.confidentiality.model_dump()
    row.cover_text = body.cover_text.model_dump()
    row.signatories = [s.model_dump() for s in body.signatories]
    row.require_separate_releaser = body.require_separate_releaser
    row.updated_by = actor.id
    audit.record(
        db,
        actor=actor,
        action="report_identity.update",
        entity_type="report_identity",
        ip=client_ip(request),
        details={
            "firm_name": body.firm_name,
            "signatories": [s.name for s in body.signatories],
            "require_separate_releaser": body.require_separate_releaser,
            "separate_releaser_changed": before != body.require_separate_releaser,
        },
    )
    db.commit()
    return _out(db)


@router.put("/logo", response_model=ReportIdentityOut)
async def set_logo(
    actor: Admin, db: DbSession, request: Request, file: Annotated[UploadFile, File()]
) -> ReportIdentityOut:
    """The firm's logo: a PNG or JPEG of at most 512 KB. What the file is, is
    read from its bytes; an SVG is refused, as is anything else."""
    raw = await read_bounded(
        file,
        report_identity.MAX_LOGO_BYTES,
        f"The logo is larger than {report_identity.MAX_LOGO_BYTES // 1024} KB",
        what="report logo",
        actor=actor,
    )
    try:
        content_type = report_identity.check_logo(raw)
    except report_identity.LogoError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e
    row = report_identity.ensure_row(db)
    row.logo = raw
    row.logo_content_type = content_type
    row.updated_by = actor.id
    audit.record(
        db,
        actor=actor,
        action="report_identity.logo",
        entity_type="report_identity",
        ip=client_ip(request),
        details={
            "content_type": content_type,
            "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        },
    )
    db.commit()
    return _out(db)


@router.delete("/logo", response_model=ReportIdentityOut)
def remove_logo(actor: Admin, db: DbSession, request: Request) -> ReportIdentityOut:
    row = report_identity.row(db)
    if row is not None and row.logo_content_type:
        row.logo = None
        row.logo_content_type = ""
        row.updated_by = actor.id
        audit.record(
            db,
            actor=actor,
            action="report_identity.logo_remove",
            entity_type="report_identity",
            ip=client_ip(request),
            details={},
        )
        db.commit()
    return _out(db)


@router.get("/logo")
def get_logo(_: Admin, db: DbSession) -> Response:
    """The stored logo, for the Admin screen to show. Served as the image it
    was checked to be, and as nothing a browser may run."""
    row = report_identity.row(db, with_logo=True)
    if row is None or not row.logo or not row.logo_content_type:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No logo is set")
    return Response(
        content=row.logo,
        media_type=row.logo_content_type,
        headers={
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'",
            "Cache-Control": "no-store",
        },
    )
