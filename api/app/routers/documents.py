import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import or_, select
from sqlalchemy.orm import undefer

from app.deps import DbSession, require
from app.documents import content_disposition
from app.models import Authorization, Document, Project, Target, User
from app.rbac import Permission
from app.scoping import is_restricted, visible_projects

router = APIRouter(prefix="/documents", tags=["documents"])

# RoE and authorization letters are read by anyone who can read projects.
DocReader = Annotated[User, Depends(require(Permission.PROJECTS_READ))]


def _visible_to(db: DbSession, user: User, document_id: uuid.UUID) -> bool:
    """A document belongs to the project whose RoE it is, or whose targets it
    is the authorization letter for; it is readable where that project is."""
    owners = select(Project.id).where(
        or_(
            Project.roe_document_id == document_id,
            Project.id.in_(
                select(Target.project_id).where(Target.letter_document_id == document_id)
            ),
            # The document of a version of the project's authorization record,
            # the one in force or an earlier one.
            Project.id.in_(
                select(Authorization.project_id).where(Authorization.document_id == document_id)
            ),
        )
    )
    if db.scalar(visible_projects(owners, user).limit(1)) is not None:
        return True
    # A document no project points at any more (a replaced RoE or letter) has no
    # owner to scope it by, so an organization-pinned user cannot read it.
    # Staff can, as before; not one that belongs to a project closed to them.
    return not is_restricted(user) and db.scalar(owners.limit(1)) is None


@router.get("/{document_id}")
def download_document(document_id: uuid.UUID, user: DocReader, db: DbSession) -> Response:
    doc = (
        (
            db.query(Document)
            .options(undefer(Document.data))
            .filter(Document.id == document_id)
            .first()
        )
        if _visible_to(db, user, document_id)
        else None
    )
    # Same answer whether it does not exist or belongs to another organization.
    if doc is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Document not found")
    return Response(
        content=doc.data,
        media_type=doc.content_type,
        headers={
            "Content-Disposition": content_disposition(doc.filename),
            "X-Content-Type-Options": "nosniff",
        },
    )
