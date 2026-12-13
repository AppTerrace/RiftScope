"""Phase 6: reporting API. Generate, list and download reports — every one
rendered from the same stored findings (single source)."""

import base64
import json
import re
import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import case, func, select
from sqlalchemy.orm import undefer

from app import audit, evidence_integrity, practice, report_identity
from app.deps import DbSession, HumanOnly, client_ip, require
from app.entitlements import Entitlements, Feature, require_feature
from app.enums import ReportFormat, ReportKind
from app.models import Project, Report, Target, User
from app.rbac import Permission, has_permission
from app.reporting import audit_pack, export_schema, freshness, manifest
from app.reporting import release as releases
from app.reporting.generate import ReportFormatError, generate
from app.reporting.html import DOCUMENT_CSP
from app.reporting.pdf import PdfUnavailable
from app.schemas import ReportGenerateIn, ReportOut, ReportProjectOut
from app.scoping import get_project_or_404, is_restricted, visible_projects
from app.serializers import report_out

router = APIRouter(tags=["reports"])

Reader = Annotated[User, Depends(require(Permission.REPORTS_READ))]
# Generating stores a new deliverable and writes the audit log: it is a write,
# so the read-only roles (Developer, ClientViewer) may download but not create.
Generator = Annotated[User, Depends(require(Permission.REPORTS_GENERATE))]
# Releasing makes a draft what the client's side may read.
Releaser = Annotated[User, Depends(require(Permission.REPORTS_RELEASE))]
# The high part of the advisory lock that numbers a project's reports ("Rprt");
# the low part is taken from the project's id.
_REPORT_LOCK = 0x52707274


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


@router.get("/report-schemas")
def report_schemas(_user: Reader) -> list[dict[str, object]]:
    """The schemas of the JSON exports this release writes, each in every
    version it carries, and which version an export is written in now
    (app/reporting/export_schema.py)."""
    return [
        {
            "name": name,
            "version": version,
            "current": export_schema.CURRENT.get(name) == version,
            "href": f"/api/report-schemas/{name}/{version}",
        }
        for name, version in export_schema.available()
    ]


@router.get("/report-schemas/{name}/{version}")
def report_schema(name: str, version: str, _user: Reader) -> Response:
    """One schema, as a JSON Schema document: what a report's JSON export
    carries, key by key."""
    try:
        body = export_schema.read(name, version)
    except KeyError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such schema") from None
    return Response(
        content=body,
        media_type="application/schema+json",
        headers={
            "Content-Disposition": f'inline; filename="{export_schema.filename(name, version)}"'
        },
    )


@router.get("/reports/projects", response_model=list[ReportProjectOut])
def report_projects(user: Reader, db: DbSession) -> list[ReportProjectOut]:
    """Filter choices and totals across all visible reports, independent of paging."""
    stmt = (
        select(Project.id, Project.name, func.count(Report.id))
        .join(Report, Report.project_id == Project.id)
        .group_by(Project.id, Project.name)
        .order_by(func.lower(Project.name), Project.id)
    )
    rows = db.execute(releases.visible(visible_projects(stmt, user), user))
    return [ReportProjectOut(id=pid, name=name, count=count) for pid, name, count in rows]


# Match the labels shown in the Reports page, including for translated titles.
_KIND_NAMES = {
    ReportKind.EXECUTIVE: "Executive summary",
    ReportKind.TECHNICAL: "Technical report",
    ReportKind.TRACKER: "Tracker export",
    ReportKind.DELTA: "Delta report",
    ReportKind.CLOSURE: "Closure letter",
}


@router.get("/reports", response_model=list[ReportOut])
def list_all_reports(
    user: Reader,
    db: DbSession,
    response: Response,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    q: Annotated[str, Query(max_length=500)] = "",
    project_id: uuid.UUID | None = None,
    kind: ReportKind | None = None,
) -> list[ReportOut]:
    """Search visible reports before paging. X-Total-Count counts all matches."""
    stmt = select(Report, Project.name).join(Project, Project.id == Report.project_id)
    stmt = releases.visible(visible_projects(stmt, user), user)
    if project_id:
        stmt = stmt.where(Report.project_id == project_id)
    if kind:
        stmt = stmt.where(Report.kind == kind)
    if words := q.split():
        # Match only the name visible to the reader (serializers._generated_by).
        author = (
            User.name
            if is_restricted(user)
            else func.coalesce(func.nullif(User.name, ""), User.email)
        )
        stmt = stmt.join(User, User.id == Report.generated_by)
        text = func.concat_ws(
            " ",
            Report.title,
            Project.name,
            Report.filename,
            author,
            case(_KIND_NAMES, value=Report.kind),
        )
        for word in dict.fromkeys(words):
            stmt = stmt.where(text.icontains(word, autoescape=True))
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    response.headers["X-Total-Count"] = str(total)
    rows = db.execute(
        stmt.order_by(Report.created_at.desc(), Report.id.desc()).limit(limit).offset(offset)
    ).all()
    if not rows:
        return []
    reports = [r for r, _ in rows]
    current = freshness.for_projects(db, {r.project_id for r in reports})
    replaced = releases.superseded_ids(db, reports, user)
    separate = report_identity.requires_separate_releaser(db)
    out = []
    for r, name in rows:
        row = report_out(
            r,
            freshness.up_to_date(r, current.get(r.project_id, {})),
            viewer=user,
            superseded=r.id in replaced,
            separate_releaser=separate,
        )
        row.project_name = name
        out.append(row)
    return out


@router.get("/projects/{project_id}/reports", response_model=list[ReportOut])
def list_reports(project_id: uuid.UUID, user: Reader, db: DbSession) -> list[ReportOut]:
    get_project_or_404(db, user, project_id)
    stmt = select(Report).where(Report.project_id == project_id)
    reports = list(
        db.scalars(
            releases.visible(stmt, user).order_by(Report.created_at.desc(), Report.id.desc())
        )
    )
    current = freshness.current_findings(db, project_id) if reports else {}
    # Among what the reader is shown: a draft they cannot see replaces nothing
    # for them.
    replaced = releases.superseded_ids(db, reports, user)
    separate = report_identity.requires_separate_releaser(db)
    return [
        report_out(
            r,
            freshness.up_to_date(r, current),
            viewer=user,
            superseded=r.id in replaced,
            separate_releaser=separate,
        )
        for r in reports
    ]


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
    if eng.is_sample:
        raise HTTPException(status.HTTP_409_CONFLICT, practice.NO_REPORTS)
    # One report of a project is numbered at a time: two generated at the same
    # moment must not both become "version 2". An advisory lock of the
    # project's own, held to the end of the transaction: rendering takes
    # seconds, and nothing else of the project should wait for it.
    db.execute(select(func.pg_advisory_xact_lock((_REPORT_LOCK << 31) | (eng.id.int & 0x7FFFFFFF))))

    targets = _selected_targets(db, eng, body.target_ids)
    # Which version this is: one more than the newest of the same deliverable.
    previous = releases.newest_version(db, eng.id, body.kind, body.format, body.lang, targets)
    version = previous.version + 1 if previous is not None else 1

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
            version=version,
            replaces=previous,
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
        standards=rendered.standards,
        finding_count=rendered.finding_count,
        scope_targets=[{"id": str(t.id), "hostname": t.hostname} for t in targets or []],
        base_report_id=base.id if base else None,
        generated_by=actor.id,
        # A draft until a person releases it; until then a download is the
        # rendition marked "Draft".
        version=version,
        replaces_report_id=previous.id if previous is not None else None,
        draft_data=rendered.draft_body,
        # What these bytes are, from now on (app/evidence_integrity.py).
        **evidence_integrity.report_digests(rendered.body, rendered.draft_body),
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
            "version": version,
            "replaces": str(previous.id) if previous is not None else None,
            # The digests of the file as it will be released and of its
            # draft rendition: the log holds them beside the row.
            "sha256": report.sha256,
            "draft_sha256": report.draft_sha256,
        },
    )
    db.commit()
    return report_out(
        report,
        viewer=actor,
        separate_releaser=report_identity.requires_separate_releaser(db),
    )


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
    # A draft does not exist for the client's side: the same answer as for a
    # report that is not there.
    if not releases.is_visible(report, user):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Report not found")
    return report


def _one(db: DbSession, report: Report, user: User) -> ReportOut:
    current = freshness.current_findings(db, report.project_id)
    return report_out(
        report,
        freshness.up_to_date(report, current),
        viewer=user,
        superseded=report.id in releases.superseded_ids(db, [report], user),
        separate_releaser=report_identity.requires_separate_releaser(db),
    )


@router.get("/reports/{report_id}", response_model=ReportOut)
def get_report(report_id: uuid.UUID, user: Reader, db: DbSession) -> ReportOut:
    return _one(db, _get_report(db, user, report_id), user)


@router.post("/reports/{report_id}/release", response_model=ReportOut, dependencies=[HumanOnly])
def release_report(
    report_id: uuid.UUID, actor: Releaser, db: DbSession, request: Request
) -> ReportOut:
    """Release a draft: from now on the client's side can read it, and a
    download is the document without the draft mark. A person's act, recorded
    with who and when; an API token cannot. Only the newest version of a
    deliverable can be released, and — where the installation asks for it —
    not by the person who generated it."""
    report = _get_report(db, actor, report_id, with_data=True)
    # What is released is what was generated: a file changed since is not.
    _held_to_digest(db, actor, request, report, report.data, report.sha256, "release")
    try:
        releases.release(db, report, actor)
    except releases.ReleaseRefused as e:
        raise HTTPException(status.HTTP_409_CONFLICT, e.message) from e
    audit.record(
        db,
        actor=actor,
        action="report.release",
        entity_type="report",
        entity_id=report.id,
        project_id=report.project_id,
        ip=client_ip(request),
        details={
            "kind": report.kind.value,
            "format": report.format.value,
            "lang": report.lang.value,
            "version": report.version,
            "generated_by": str(report.generated_by),
            "sha256": report.sha256,
        },
    )
    db.commit()
    db.refresh(report)
    return _one(db, report, actor)


def _held_to_digest(
    db: DbSession,
    user: User,
    request: Request,
    report: Report,
    content: bytes,
    digest: str,
    doing: str,
) -> None:
    """Refuse to release or hand out a report's file that is not the one its
    digest was taken of, and write that to the audit log. A report from
    before digests that somehow has none is let through: there is nothing
    to hold it to."""
    if evidence_integrity.file_intact(content, digest) is not False:
        return
    audit.record(
        db,
        actor=user,
        action="report.changed",
        entity_type="report",
        entity_id=report.id,
        project_id=report.project_id,
        ip=client_ip(request),
        details={
            "version": report.version,
            "found_at": doing,
            "sha256_on_record": digest,
            "sha256_of_stored_file": evidence_integrity.file_digest(content),
        },
    )
    db.commit()
    raise HTTPException(
        status.HTTP_409_CONFLICT,
        "This report's stored file no longer matches the digest taken when it was "
        "generated: it was changed after it was stored. It is not handed out. "
        "Generate the report again.",
    )


@router.get("/reports/{report_id}/manifest")
def report_manifest(
    report_id: uuid.UUID, user: Reader, db: DbSession, request: Request
) -> Response:
    """This installation's signed statement about a released report: what it
    is, the SHA-256 of its file, who generated and released it, and the audit
    entries that recorded both (app/reporting/manifest.py). With the file and
    the installation's public key, anyone can check that the file is the one
    that was released. A draft has none."""
    report = _get_report(db, user, report_id, with_data=True)
    try:
        signed = manifest.build(db, report, report.data)
    except manifest.NotReleased:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "A draft has no manifest: release the report first.",
        ) from None
    except manifest.Changed as e:
        audit.record(
            db,
            actor=user,
            action="report.changed",
            entity_type="report",
            entity_id=report.id,
            project_id=report.project_id,
            ip=client_ip(request),
            details={
                "version": report.version,
                "found_at": e.found_at,
                "sha256_on_record": e.on_record,
                "sha256_found": e.found,
            },
        )
        db.commit()
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "This report is not what the audit log recorded when it was generated: its "
            "stored file or its digest was changed since. No manifest is signed for it.",
        ) from None
    audit.record_read(
        db,
        actor=user,
        action="report.manifest",
        entity_type="report",
        entity_id=report.id,
        project_id=report.project_id,
        ip=client_ip(request),
        details={"version": report.version, "sha256": report.sha256},
    )
    return Response(
        content=json.dumps(signed, indent=2, ensure_ascii=False),
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="{report.filename}.manifest.json"',
            "X-Content-Type-Options": "nosniff",
        },
    )


def _draft_name(filename: str) -> str:
    """A draft's file says so in its name: "….pdf" → "…-draft.pdf"."""
    stem, dot, ext = filename.partition(".")
    return f"{stem}-draft{dot}{ext}"


@router.get("/reports/{report_id}/download")
def download_report(
    report_id: uuid.UUID, user: Reader, db: DbSession, request: Request
) -> Response:
    """The report's file. Until it is released, a PDF, HTML or Word report is handed
    out with "Draft" on every page and in its name. Each download is written
    to the audit log: who took which version, and whether it was a draft."""
    report = _get_report(db, user, report_id, with_data=True)
    content, filename, digest = report.data, report.filename, report.sha256
    if report.released_at is None:
        marked = db.scalar(select(Report.draft_data).where(Report.id == report.id))
        if marked is not None:
            content, digest = marked, report.draft_sha256
        filename = _draft_name(filename)
    _held_to_digest(db, user, request, report, content, digest, "download")
    audit.record_read(
        db,
        actor=user,
        action="report.download",
        entity_type="report",
        entity_id=report.id,
        project_id=report.project_id,
        ip=client_ip(request),
        details={
            "kind": report.kind.value,
            "format": report.format.value,
            "lang": report.lang.value,
            "version": report.version,
            "draft": report.released_at is None,
            "filename": filename,
            # Of the bytes that were handed out.
            "sha256": digest,
        },
        every=None,
    )
    headers = {
        "Content-Disposition": f'attachment; filename="{filename}"',
        "X-Content-Type-Options": "nosniff",
    }
    if report.format == ReportFormat.HTML:
        # The document carries this policy in its own head, for wherever it
        # is opened later. Here it is said once more, with ``sandbox``: a
        # browser that showed the file from this address instead of saving
        # it would give it no script, no form and none of this site's origin.
        headers["Content-Security-Policy"] = f"sandbox; {DOCUMENT_CSP}"
    if digest:
        # RFC 9530: the digest of the representation, for whoever receives it.
        encoded = base64.b64encode(bytes.fromhex(digest)).decode("ascii")
        headers["Repr-Digest"] = f"sha-256=:{encoded}:"
    return Response(content=content, media_type=report.content_type, headers=headers)
