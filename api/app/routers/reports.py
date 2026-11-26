"""Phase 6: reporting API. Generate, list and download reports — every one
rendered from the same stored findings (single source)."""

import re
import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import undefer

from app import audit
from app.deps import DbSession, client_ip, require
from app.entitlements import Entitlements, Feature, require_feature
from app.enums import ReportKind
from app.models import Project, Report, Target, User
from app.rbac import Permission, has_permission
from app.reporting import audit_pack, freshness
from app.reporting.generate import ReportFormatError, generate
from app.reporting.pdf import PdfUnavailable
from app.schemas import ReportGenerateIn, ReportOut
from app.scoping import get_project_or_404, visible_projects
from app.serializers import report_out

router = APIRouter(tags=["reports"])

Reader = Annotated[User, Depends(require(Permission.REPORTS_READ))]
# Generating stores a new deliverable and writes the audit log: it is a write,
# so the read-only roles (Developer, ClientViewer) may download but not create.
Generator = Annotated[User, Depends(require(Permission.REPORTS_GENERATE))]


def _selected_targets(
    db: DbSession, project: Project, target_ids: list[uuid.UUID] | None
) -> list[Target] | None:
    """The targets a report is narrowed to, or ``None`` for the whole project.

    Naming every target of the project is the whole project, so the two ways of
    asking for it are stored (and compared by a later delta) as one."""
    if not target_ids:
        return None
    wanted = set(target_ids)
    targets = list(
        db.scalars(
            select(Target).where(Target.project_id == project.id).order_by(Target.hostname)
        ).all()
    )
    if wanted - {t.id for t in targets}:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Target not found in this project")
    if len(wanted) == len(targets):
        return None
    return [t for t in targets if t.id in wanted]


def _covers(scope_targets: list[dict] | None, targets: list[Target] | None) -> bool:
    """Whether a report with this stored scope can be the base of a delta for
    ``targets``: it must have looked at every one of them."""
    if not scope_targets:
        return True  # the base covered the whole project
    if targets is None:
        return False  # a narrowed base says nothing about the other targets
    return {str(t.id) for t in targets} <= {str(s.get("id")) for s in scope_targets}


@router.get("/reports", response_model=list[ReportOut])
def list_all_reports(
    user: Reader,
    db: DbSession,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[ReportOut]:
    """The reports of every project ``user`` can see, newest first (the Reports
    page). Each names its project."""
    project_ids = select(visible_projects(select(Project.id), user).subquery().c.id)
    reports = list(
        db.scalars(
            select(Report)
            .where(Report.project_id.in_(project_ids))
            .order_by(Report.created_at.desc())
            .limit(limit)
        )
    )
    if not reports:
        return []
    names = dict(
        db.execute(
            select(Project.id, Project.name).where(Project.id.in_({r.project_id for r in reports}))
        ).all()
    )
    current = {pid: freshness.current_findings(db, pid) for pid in names}
    out = []
    for r in reports:
        row = report_out(r, freshness.up_to_date(r, current.get(r.project_id, {})), viewer=user)
        row.project_name = names.get(r.project_id, "")
        out.append(row)
    return out


@router.get("/projects/{project_id}/reports", response_model=list[ReportOut])
def list_reports(project_id: uuid.UUID, user: Reader, db: DbSession) -> list[ReportOut]:
    get_project_or_404(db, user, project_id)
    stmt = select(Report).where(Report.project_id == project_id).order_by(Report.created_at.desc())
    reports = list(db.scalars(stmt))
    current = freshness.current_findings(db, project_id) if reports else {}
    return [report_out(r, freshness.up_to_date(r, current), viewer=user) for r in reports]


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
    ent: Annotated[Entitlements, require_feature(Feature.REPORTS)],
) -> ReportOut:
    eng = get_project_or_404(db, actor, project_id)

    targets = _selected_targets(db, eng, body.target_ids)

    base: Report | None = None
    if body.kind == ReportKind.DELTA:
        if body.base_report_id:
            base = db.get(Report, body.base_report_id)
            if base is None or base.project_id != eng.id:
                raise HTTPException(status.HTTP_404_NOT_FOUND, "Base report not found")
            if not _covers(base.scope_targets, targets):
                raise HTTPException(
                    status.HTTP_400_BAD_REQUEST,
                    "The base report does not cover every selected target",
                )
        else:
            # Diff against the most recent prior report that covers these targets.
            # One exception: a delta that still says what the findings say now
            # is this very delta, generated a minute ago in the other language
            # or as a Word file. It recorded today's state, so diffed against
            # it this rendition would read "no changes" where that one listed
            # them — it is given the same base instead.
            covering = [
                r
                for r in db.scalars(
                    select(Report)
                    .where(Report.project_id == eng.id)
                    .order_by(Report.created_at.desc())
                )
                if _covers(r.scope_targets, targets)
            ]
            current = freshness.current_findings(db, eng.id) if covering else {}
            for prior in covering:
                if prior.kind == ReportKind.DELTA and freshness.up_to_date(prior, current):
                    earlier = db.get(Report, prior.base_report_id) if prior.base_report_id else None
                    if earlier is not None and _covers(earlier.scope_targets, targets):
                        base = earlier
                        break
                    continue  # a delta with no base of its own: look further back
                base = prior
                break

    try:
        rendered = generate(
            db,
            eng,
            body.kind,
            body.format,
            body.lang,
            actor,
            base,
            targets,
            watermark=ent.watermark,
        )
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
        scope_targets=[{"id": str(t.id), "hostname": t.hostname} for t in targets or []],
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
            "targets": [t.hostname for t in targets] if targets else "all",
        },
    )
    db.commit()
    return report_out(report)


@router.get("/projects/{project_id}/audit-pack.zip")
def download_audit_pack(
    project_id: uuid.UUID,
    actor: Generator,
    db: DbSession,
    request: Request,
    ent: Annotated[Entitlements, require_feature(Feature.REPORTS)],
    lang: Annotated[str, Query(pattern="^(en|id)$")] = "en",
) -> Response:
    """One zip an auditor can be handed (app/reporting/audit_pack.py): that
    the test was authorized, who decided each step and when, what was
    tested, what was found and what became of it. Built now, not stored; its
    making is in the audit log with the hash of its manifest. It carries the
    project's audit entries, so it takes the permission to read those too."""
    if not has_permission(actor.role, Permission.AUDIT_READ):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "An audit pack holds the project's audit log: it takes the permission to read it",
        )
    eng = get_project_or_404(db, actor, project_id)
    body, manifest = audit_pack.build(db, eng, lang, actor)
    audit.record(
        db,
        actor=actor,
        action="project.audit_pack",
        entity_type="project",
        entity_id=eng.id,
        project_id=eng.id,
        ip=client_ip(request),
        details={
            "manifest_sha256": audit_pack.manifest_hash(manifest),
            "files": len(manifest["files"]),
            "bytes": len(body),
            "lang": lang,
            "audit_chain_verified": manifest["audit_chain"]["verified"],
        },
    )
    db.commit()
    name = re.sub(r"[^A-Za-z0-9._-]+", "-", eng.name).strip("-")[:60] or "project"
    return Response(
        content=body,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="audit-pack-{name}.zip"',
            "X-Content-Type-Options": "nosniff",
        },
    )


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
    report = _get_report(db, user, report_id)
    current = freshness.current_findings(db, report.project_id)
    return report_out(report, freshness.up_to_date(report, current), viewer=user)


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
