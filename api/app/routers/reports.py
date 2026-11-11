"""Phase 6: reporting API. Generate, list and download reports — every one
rendered from the same stored findings (single source)."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import undefer

from app import audit
from app.deps import DbSession, client_ip, require
from app.enums import ReportKind
from app.models import Report, User
from app.offline import service as offline_service
from app.rbac import Permission
from app.reporting.generate import ReportFormatError, generate
from app.reporting.pdf import PdfUnavailable
from app.schemas import ReportGenerateIn, ReportOut
from app.scoping import get_project_or_404
from app.serializers import report_out

router = APIRouter(tags=["reports"])

Reader = Annotated[User, Depends(require(Permission.REPORTS_READ))]
# Generating stores a new deliverable and writes the audit log: it is a write,
# so the read-only roles (Developer, ClientViewer) may download but not create.
Generator = Annotated[User, Depends(require(Permission.REPORTS_GENERATE))]


@router.get("/projects/{project_id}/reports", response_model=list[ReportOut])
def list_reports(project_id: uuid.UUID, user: Reader, db: DbSession) -> list[ReportOut]:
    get_project_or_404(db, user, project_id)
    stmt = select(Report).where(Report.project_id == project_id).order_by(Report.created_at.desc())
    return [report_out(r) for r in db.scalars(stmt)]


@router.post(
    "/projects/{project_id}/reports",
    response_model=ReportOut,
    status_code=status.HTTP_201_CREATED,
)
def create_report(
    project_id: uuid.UUID,
    body: ReportGenerateIn,
    actor: Generator,
    db: DbSession,
    request: Request,
) -> ReportOut:
    eng = get_project_or_404(db, actor, project_id)
    offline_service.assert_mutations(db)
    offline_service.assert_module(db, "reporting")

    base: Report | None = None
    if body.kind == ReportKind.DELTA:
        if body.base_report_id:
            base = db.get(Report, body.base_report_id)
            if base is None or base.project_id != eng.id:
                raise HTTPException(status.HTTP_404_NOT_FOUND, "Base report not found")
        else:
            # Diff against the most recent prior report for this project.
            base = db.scalar(
                select(Report)
                .where(Report.project_id == eng.id)
                .order_by(Report.created_at.desc())
                .limit(1)
            )

    try:
        rendered = generate(db, eng, body.kind, body.format, body.lang, actor, base)
    except ReportFormatError as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(e)) from e
    except PdfUnavailable as e:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, f"PDF rendering unavailable: {e}"
        ) from e

    report = Report(
        project_id=eng.id,
        kind=body.kind,
        format=body.format,
        lang=body.lang,
        title=rendered.title,
        filename=rendered.filename,
        content_type=rendered.content_type,
        size=len(rendered.body),
        data=rendered.body,
        snapshot=rendered.snapshot,
        finding_count=rendered.finding_count,
        base_report_id=base.id if base else None,
        generated_by=actor.id,
    )
    db.add(report)
    db.flush()
    audit.record(
        db,
        actor=actor,
        action="report.generate",
        entity_type="report",
        entity_id=report.id,
        project_id=eng.id,
        ip=client_ip(request),
        details={
            "kind": body.kind.value,
            "format": body.format.value,
            "lang": body.lang.value,
            "findings": rendered.finding_count,
        },
    )
    db.commit()
    return report_out(report)


def _get_report(db: DbSession, user: User, report_id: uuid.UUID, with_data: bool = False) -> Report:
    q = db.query(Report)
    if with_data:
        q = q.options(undefer(Report.data))
    report = q.filter(Report.id == report_id).first()
    if report is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Report not found")
    get_project_or_404(db, user, report.project_id)  # scope check
    return report


@router.get("/reports/{report_id}", response_model=ReportOut)
def get_report(report_id: uuid.UUID, user: Reader, db: DbSession) -> ReportOut:
    return report_out(_get_report(db, user, report_id))


@router.get("/reports/{report_id}/download")
def download_report(report_id: uuid.UUID, user: Reader, db: DbSession) -> Response:
    report = _get_report(db, user, report_id, with_data=True)
    return Response(
        content=report.data,
        media_type=report.content_type,
        headers={
            "Content-Disposition": f'attachment; filename="{report.filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )
