import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy.orm import undefer

from app.deps import DbSession, require
from app.models import Document, User
from app.rbac import Permission

router = APIRouter(prefix="/documents", tags=["documents"])

# RoE and authorization letters are read by anyone who can read engagements.
DocReader = Annotated[User, Depends(require(Permission.ENGAGEMENTS_READ))]


@router.get("/{document_id}")
def download_document(document_id: uuid.UUID, _: DocReader, db: DbSession) -> Response:
    doc = (
        db.query(Document)
        .options(undefer(Document.data))
        .filter(Document.id == document_id)
        .first()
    )
    if doc is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Document not found")
    return Response(
        content=doc.data,
        media_type=doc.content_type,
        headers={
            "Content-Disposition": f'attachment; filename="{doc.filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )
