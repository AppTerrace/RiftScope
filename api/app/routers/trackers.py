"""Issue-tracker sync: a project's tracker connection, and a finding's issue.

Connecting a project needs ``projects:manage``; filing and syncing issues needs
``findings:triage``. The tracker's API token is write-only — the API says only
whether one is stored — and audit entries name the provider and where it points,
never the token.
"""

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from app import audit, crypto
from app.deps import CurrentUser, DbSession, client_ip, require
from app.entitlements import Feature, require_feature
from app.models import Finding, FindingIssueLink, TrackerConnection, User
from app.rbac import Permission, has_permission
from app.scoping import get_project_or_404, get_target_or_404
from app.trackers import service
from app.trackers.base import TrackerError

router = APIRouter(tags=["issue trackers"])

Manager = Annotated[User, Depends(require(Permission.PROJECTS_MANAGE))]
Triager = Annotated[User, Depends(require(Permission.FINDINGS_TRIAGE))]
Reader = Annotated[User, Depends(require(Permission.FINDINGS_READ))]


class TrackerIn(BaseModel):
    provider: Literal["jira", "github"]
    # Jira
    base_url: str = Field(default="", max_length=500)
    project_key: str = Field(default="", max_length=32)
    email: str = Field(default="", max_length=320)
    issue_type: str = Field(default="Bug", max_length=50)
    # GitHub
    repo: str = Field(default="", max_length=200)
    # Write-only. Required when connecting or changing provider; omit (or null)
    # afterwards to keep the stored token.
    token: str | None = Field(default=None, max_length=2000)


class TrackerOut(BaseModel):
    provider: str
    config: dict[str, Any]
    has_token: bool
    linked_findings: int
    created_at: datetime
    updated_at: datetime


class IssueCreateIn(BaseModel):
    # Off by default: evidence can hold response excerpts the tracker's
    # audience should not necessarily see.
    include_evidence: bool = False


class IssueLinkOut(BaseModel):
    provider: str
    external_key: str
    url: str
    state: str
    state_detail: str
    last_synced_at: datetime | None
    sync_error: str
    closed_comment_at: datetime | None
    created_at: datetime


class FindingIssueOut(BaseModel):
    # The provider this finding's project is connected to, if any.
    tracker: str | None
    link: IssueLinkOut | None


class TrackerSyncOut(BaseModel):
    links: int
    synced: int
    closed_externally: int
    moved_to_fix_claimed: int
    comments_posted: int
    errors: int


def _tracker_out(db: DbSession, conn: TrackerConnection) -> TrackerOut:
    linked = db.scalar(
        select(func.count())
        .select_from(FindingIssueLink)
        .where(FindingIssueLink.project_id == conn.project_id)
    )
    has_token = (
        db.scalar(
            select(TrackerConnection.secret_enc.is_not(None)).where(TrackerConnection.id == conn.id)
        )
        or False
    )
    return TrackerOut(
        provider=conn.provider,
        config=dict(conn.config or {}),
        has_token=bool(has_token),
        linked_findings=linked or 0,
        created_at=conn.created_at,
        updated_at=conn.updated_at,
    )


def _link_out(link: FindingIssueLink) -> IssueLinkOut:
    return IssueLinkOut(
        provider=link.provider,
        external_key=link.external_key,
        url=link.url,
        state=link.state,
        state_detail=link.state_detail,
        last_synced_at=link.last_synced_at,
        sync_error=link.sync_error,
        closed_comment_at=link.closed_comment_at,
        created_at=link.created_at,
    )


def _where(conn: TrackerConnection) -> str:
    """Where the connection points, for the audit log (never the token)."""
    cfg = conn.config or {}
    if conn.provider == "github":
        return str(cfg.get("repo", ""))
    host = urlsplit(str(cfg.get("base_url", ""))).hostname or ""
    return f"{host} / {cfg.get('project_key', '')}"


def _get_finding(db: DbSession, user: User, finding_id: uuid.UUID) -> Finding:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found")
    get_target_or_404(db, user, finding.target_id)  # scope check
    return finding


# ── Project connection ───────────────────────────────────────────────────────


@router.get("/projects/{project_id}/tracker", response_model=TrackerOut | None)
def get_tracker(project_id: uuid.UUID, user: CurrentUser, db: DbSession) -> TrackerOut | None:
    """The project's tracker connection (no token), or null. For the people who
    manage it or file issues through it."""
    if not (
        has_permission(user.role, Permission.PROJECTS_MANAGE)
        or has_permission(user.role, Permission.FINDINGS_TRIAGE)
    ):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            f"Missing permission: {Permission.PROJECTS_MANAGE} or {Permission.FINDINGS_TRIAGE}",
        )
    get_project_or_404(db, user, project_id)
    conn = service.connection_for(db, project_id)
    return _tracker_out(db, conn) if conn is not None else None


@router.put(
    "/projects/{project_id}/tracker",
    response_model=TrackerOut,
    dependencies=[require_feature(Feature.TRACKERS)],
)
def put_tracker(
    project_id: uuid.UUID, body: TrackerIn, actor: Manager, db: DbSession, request: Request
) -> TrackerOut:
    """Connect the project to one tracker, or change the connection."""
    get_project_or_404(db, actor, project_id)
    try:
        config = service.clean_config(body.provider, body.model_dump())
    except ValueError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e
    token = (body.token or "").strip()
    conn = service.connection_for(db, project_id)
    created = conn is None
    # A token for one tracker is not a token for another — nor for another
    # server. The stored token is write-only; kept across a change of address,
    # it would be sent to wherever the new address points.
    if (conn is None or conn.provider != body.provider) and not token:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, "An API token is required to connect"
        )
    if conn is not None and not token and service.destination_changed(conn, config):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "Enter the API token again: the saved one was given for another server",
        )
    if conn is None:
        conn = TrackerConnection(project_id=project_id, created_by=actor.id)
        db.add(conn)
    conn.provider = body.provider
    conn.config = config
    if token:
        conn.secret_enc = crypto.encrypt_json({"token": token})
    db.flush()
    audit.record(
        db,
        actor=actor,
        action="tracker.connect" if created else "tracker.update",
        entity_type="project",
        entity_id=project_id,
        project_id=project_id,
        ip=client_ip(request),
        details={
            "provider": conn.provider,
            "where": _where(conn),
            "token_changed": bool(token),
        },
    )
    db.commit()
    return _tracker_out(db, conn)


@router.delete("/projects/{project_id}/tracker", status_code=status.HTTP_204_NO_CONTENT)
def delete_tracker(project_id: uuid.UUID, actor: Manager, db: DbSession, request: Request) -> None:
    """Disconnect the tracker and forget its token. Existing issue links stay
    (as a record of where each finding was filed) but are no longer synced."""
    get_project_or_404(db, actor, project_id)
    conn = service.connection_for(db, project_id)
    if conn is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "This project has no tracker connection")
    audit.record(
        db,
        actor=actor,
        action="tracker.disconnect",
        entity_type="project",
        entity_id=project_id,
        project_id=project_id,
        ip=client_ip(request),
        details={"provider": conn.provider, "where": _where(conn)},
    )
    db.delete(conn)
    db.commit()


@router.post(
    "/projects/{project_id}/tracker/sync",
    response_model=TrackerSyncOut,
    dependencies=[require_feature(Feature.TRACKERS)],
)
def sync_project_issues(
    project_id: uuid.UUID, actor: Triager, db: DbSession, request: Request
) -> TrackerSyncOut:
    """Refresh every linked finding of the project from the tracker now."""
    get_project_or_404(db, actor, project_id)
    if service.connection_for(db, project_id) is None:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "This project is not connected to an issue tracker"
        )
    return TrackerSyncOut(
        **service.sync_project(db, project_id, actor=actor, ip=client_ip(request))
    )


# ── A finding's issue ────────────────────────────────────────────────────────


@router.get("/findings/{finding_id}/issue", response_model=FindingIssueOut)
def get_finding_issue(finding_id: uuid.UUID, user: Reader, db: DbSession) -> FindingIssueOut:
    finding = _get_finding(db, user, finding_id)
    conn = service.connection_for(db, finding.project_id)
    link = service.link_for(db, finding.id)
    return FindingIssueOut(
        tracker=conn.provider if conn is not None else None,
        link=_link_out(link) if link is not None else None,
    )


@router.post(
    "/findings/{finding_id}/issue",
    response_model=FindingIssueOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[require_feature(Feature.TRACKERS)],
)
def create_finding_issue(
    finding_id: uuid.UUID, body: IssueCreateIn, actor: Triager, db: DbSession, request: Request
) -> FindingIssueOut:
    """File this finding in the project's tracker: title, severity, description,
    remediation summary and a link back. Evidence only when asked for."""
    finding = _get_finding(db, actor, finding_id)
    try:
        link = service.create_issue(
            db, finding, actor, include_evidence=body.include_evidence, ip=client_ip(request)
        )
    except LookupError as e:
        raise HTTPException(status.HTTP_409_CONFLICT, str(e)) from e
    except TrackerError as e:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, f"Issue not created: {e}") from e
    db.commit()
    return FindingIssueOut(tracker=link.provider, link=_link_out(link))


@router.post(
    "/findings/{finding_id}/issue/sync",
    response_model=FindingIssueOut,
    dependencies=[require_feature(Feature.TRACKERS)],
)
def sync_finding_issue(
    finding_id: uuid.UUID, actor: Triager, db: DbSession, request: Request
) -> FindingIssueOut:
    """Refresh the linked issue's state now. If it has been closed and the
    finding is in remediation, the finding moves to fix-claimed."""
    finding = _get_finding(db, actor, finding_id)
    link = service.link_for(db, finding.id)
    if link is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "This finding has no linked issue")
    conn = service.connection_for(db, finding.project_id)
    if conn is None or conn.provider != link.provider:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"This project is no longer connected to {link.provider}; the link cannot be synced",
        )
    try:
        client = service.client_for(db, conn)
    except TrackerError as e:
        raise HTTPException(status.HTTP_409_CONFLICT, str(e)) from e
    result = service.sync_link(db, link, client, actor=actor, ip=client_ip(request))
    db.commit()
    if not result["synced"]:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, f"Sync failed: {link.sync_error}")
    return FindingIssueOut(tracker=conn.provider, link=_link_out(link))


@router.delete("/findings/{finding_id}/issue", status_code=status.HTTP_204_NO_CONTENT)
def unlink_finding_issue(
    finding_id: uuid.UUID, actor: Triager, db: DbSession, request: Request
) -> None:
    """Forget the link. The external issue itself is not touched."""
    finding = _get_finding(db, actor, finding_id)
    link = service.link_for(db, finding.id)
    if link is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "This finding has no linked issue")
    audit.record(
        db,
        actor=actor,
        action="finding.issue_unlink",
        entity_type="finding",
        entity_id=finding.id,
        project_id=finding.project_id,
        target_id=finding.target_id,
        ip=client_ip(request),
        details={"provider": link.provider, "key": link.external_key, "url": link.url},
    )
    db.delete(link)
    db.commit()
