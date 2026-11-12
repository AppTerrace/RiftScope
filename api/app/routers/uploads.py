"""A large file sent in pieces, ahead of the request that uses it.

``POST /uploads`` starts an upload of one kind of file (an APK, a Nuclei
templates archive, a content bundle — app/uploads.py lists them), ``PUT
/uploads/{id}`` adds the next piece, and the endpoint that takes that kind of
file is then given the upload's id in place of the file itself. The web app
sends every large file this way, so it gets through a reverse proxy that
limits how long or how big one request may be (app/staging.py says why).

Starting an upload takes the permission its kind of file takes. After that the
upload belongs to whoever started it: the pieces, and the request that uses
it, must come from the same user.
"""

from fastapi import APIRouter, HTTPException, Query, Request, Response, status

from app import entitlements, staging, uploads
from app.deps import CurrentUser, DbSession
from app.entitlements import Feature
from app.models import User
from app.rbac import has_permission
from app.schemas import UploadIn, UploadOut
from app.specs.parsers import clean_text

router = APIRouter(prefix="/uploads", tags=["uploads"])

MB = 1024 * 1024


def _out(up: staging.StagedUpload) -> UploadOut:
    return UploadOut(
        id=up.id,
        kind=up.kind,
        size=up.size,
        received=up.received,
        chunk_bytes=staging.CHUNK_BYTES,
    )


def _mine(upload_id: str, actor: User) -> staging.StagedUpload:
    try:
        return staging.get(upload_id, actor.id)
    except staging.UploadNotFound as e:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND, "This upload is not here any more. Upload the file again."
        ) from e


def _piece_too_large() -> HTTPException:
    return HTTPException(
        status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
        f"One piece may be at most {staging.MAX_CHUNK_BYTES // MB} MB",
    )


@router.post("", response_model=UploadOut, status_code=status.HTTP_201_CREATED)
def begin_upload(body: UploadIn, actor: CurrentUser, db: DbSession) -> UploadOut:
    """Start an upload that arrives in pieces. Who may send this kind of file,
    and how big it may be, is settled here — before anything is sent."""
    kind = uploads.KINDS.get(body.kind)
    if kind is None:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "Unknown kind of upload; one of: " + ", ".join(sorted(uploads.KINDS)),
        )
    if not has_permission(actor.role, kind.permission):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, f"Missing permission: {kind.permission.value}"
        )
    if kind.feature:
        entitlements.assert_feature(entitlements.current(db), Feature(kind.feature))
    if body.size > kind.max_bytes():
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, kind.too_large())
    filename = clean_text(body.filename).strip()[:255]
    return _out(staging.begin(actor.id, kind.name, filename, body.size))


@router.put("/{upload_id}", response_model=UploadOut)
async def send_piece(
    upload_id: str,
    request: Request,
    actor: CurrentUser,
    db: DbSession,
    offset: int = Query(ge=0),
) -> UploadOut:
    """The next piece of an upload: the request body is the bytes, ``offset``
    is where they go. A piece must start where the upload ends — when it does
    not (the answer to an earlier piece was lost, say) the 409 says how many
    bytes arrived, and the sender carries on from there."""
    staged = _mine(upload_id, actor)
    db.commit()  # no connection is held while the piece arrives
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > staging.MAX_CHUNK_BYTES:
        raise _piece_too_large()
    data = bytearray()
    async for part in request.stream():
        data += part
        if len(data) > staging.MAX_CHUNK_BYTES:
            raise _piece_too_large()
    if not data:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "This piece is empty")
    try:
        staging.append(staged, offset, bytes(data))
    except staging.OffsetMismatch as e:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            {
                "message": f"The upload has {e.received} bytes; this piece starts at {offset}",
                "received": e.received,
            },
        ) from e
    except staging.TooLarge as e:
        raise HTTPException(
            status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            f"This is more than the {staged.size} bytes the upload said it would be",
        ) from e
    except staging.UploadNotFound as e:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "This upload is not here any more") from e
    return _out(_mine(upload_id, actor))


@router.delete("/{upload_id}", status_code=status.HTTP_204_NO_CONTENT)
def cancel_upload(upload_id: str, actor: CurrentUser) -> Response:
    """Drop an upload that will not be finished."""
    staging.discard(_mine(upload_id, actor).id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
