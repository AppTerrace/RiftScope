"""Bounded reads of uploads, sent whole or in pieces.

``await file.read()`` loads the whole upload into memory before any size check
can run. These helpers refuse an oversized upload up front (the multipart
parser records the part's size) and then read in chunks, stopping at the limit,
so memory never holds more than the caller allowed.

A large file can also arrive in pieces before the request that uses it
(app/staging.py, served by app/routers/uploads.py). :func:`incoming` is what an
endpoint that takes a large file calls: it accepts the request's own ``file``
or the finished ``upload`` it names, and hands either over as a path on disk.
The kinds of file that may be sent in pieces, each with its size limit and the
permission it takes, are listed here (:data:`KINDS`).
"""

from __future__ import annotations

import contextlib
import os
import tempfile
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass

from fastapi import HTTPException, UploadFile, status

from app import staging, upload_scan
from app.config import get_settings
from app.models import User
from app.rbac import Permission
from app.specs.parsers import clean_text

MB = 1024 * 1024

_CHUNK = 256 * 1024


def _too_large(message: str) -> HTTPException:
    return HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, message)


async def read_bounded(
    file: UploadFile,
    limit: int,
    too_large: str,
    *,
    what: str = "upload",
    actor: User | None = None,
) -> bytes:
    """Read an upload into memory, raising 413 once it exceeds ``limit`` bytes.

    Where the operator configured a scanner, the file is passed to it before
    it is returned, and refused if it does not pass (app/upload_scan.py).
    ``what`` names the kind of upload and ``actor`` who sent it, for the
    entry a refusal leaves."""
    if file.size is not None and file.size > limit:
        raise _too_large(too_large)
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await file.read(_CHUNK)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise _too_large(too_large)
        chunks.append(chunk)
    data = b"".join(chunks)
    await upload_scan.check_bytes(data, what=what, actor=actor)
    return data


async def spool_bounded(file: UploadFile, limit: int, too_large: str, suffix: str = "") -> str:
    """Copy an upload to a private temporary file, raising 413 once it exceeds
    ``limit`` bytes. Returns the path; the caller removes it."""
    if file.size is not None and file.size > limit:
        raise _too_large(too_large)
    fd, path = tempfile.mkstemp(suffix=suffix)
    try:
        total = 0
        with os.fdopen(fd, "wb") as fh:
            while True:
                chunk = await file.read(_CHUNK)
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    raise _too_large(too_large)
                fh.write(chunk)
    except BaseException:
        if os.path.exists(path):
            os.unlink(path)
        raise
    return path


# ── Files that may be sent in pieces ─────────────────────────────────────────


@dataclass(frozen=True)
class UploadKind:
    """One kind of large file: who may send it and how big it may be."""

    name: str
    permission: Permission
    max_bytes: Callable[[], int]
    # What an oversized file is told, e.g. "APK exceeds 200 MB".
    noun: str
    # The license feature the endpoint that takes it needs (app/entitlements.py),
    # checked when the upload begins rather than after the file was sent.
    feature: str | None = None

    def too_large(self) -> str:
        return f"{self.noun} exceeds {self.max_bytes() // MB} MB"


APK = UploadKind(
    "apk",
    Permission.SCANS_RUN,
    lambda: get_settings().apk_max_mb * MB,
    "APK",
    feature="mobile",
)
# A generous cap: the full Nuclei template library is well under this.
MAX_TEMPLATES_BYTES = 300 * MB
# The compressed bundle. What it may expand to is bounded separately, by the
# sizes its signed manifest declares (see offline/bundle.py).
MAX_BUNDLE_BYTES = 2048 * MB

NUCLEI_TEMPLATES = UploadKind(
    "nuclei_templates",
    Permission.SYSTEM_MANAGE,
    lambda: MAX_TEMPLATES_BYTES,
    "Archive",
    feature="scan.nuclei",
)
BUNDLE = UploadKind(
    "bundle",
    Permission.SYSTEM_MANAGE,
    lambda: MAX_BUNDLE_BYTES,
    "Bundle",
    feature="content.updates",
)

# A browser's recording of a target's traffic (a HAR file), read for the
# functions it shows (app/specs/parsers.py). It is parsed in memory, whole.
MAX_HAR_BYTES = 40 * MB
HAR = UploadKind("har", Permission.SCANS_RUN, lambda: MAX_HAR_BYTES, "Recording", feature="focus")
KINDS: dict[str, UploadKind] = {k.name: k for k in (APK, NUCLEI_TEMPLATES, BUNDLE, HAR)}


@dataclass
class Incoming:
    """The file a request carries or names, before it is read."""

    filename: str  # as the sender named it, cleaned; "" when it gave none
    kind: UploadKind
    _file: UploadFile | None
    _staged: staging.StagedUpload | None
    _actor: User | None = None

    @contextlib.asynccontextmanager
    async def on_disk(self, suffix: str = "") -> AsyncIterator[str]:
        """The file as a private path ending in ``suffix``, removed afterwards
        whatever came of it. An upload sent in pieces is used up by this."""
        if self._staged is not None:
            try:
                path = staging.claim(self._staged, suffix)
            except staging.UploadNotFound as e:
                raise _upload_gone() from e
        elif self._file is not None:
            path = await spool_bounded(
                self._file, self.kind.max_bytes(), self.kind.too_large(), suffix=suffix
            )
        else:  # incoming() gives one of the two
            raise _upload_gone()
        try:
            # Before anything reads it: the scanner, where one is configured.
            await upload_scan.check_path(path, what=self.kind.name, actor=self._actor)
            yield path
        finally:
            with contextlib.suppress(OSError):
                os.unlink(path)


def _upload_gone() -> HTTPException:
    return HTTPException(
        status.HTTP_404_NOT_FOUND, "This upload is not here any more. Upload the file again."
    )


def incoming(
    file: UploadFile | None, upload_id: str | None, actor: User, kind: UploadKind
) -> Incoming:
    """The file of a request that takes it as ``file`` or as the ``upload`` it
    names — one of the two. Nothing is read or used up yet: an upload refused
    after this (the analyser is busy, say) is still there to be named again."""
    if file is not None and upload_id is None:
        return Incoming(clean_text(file.filename or "").strip()[:255], kind, file, None, actor)
    if upload_id is None or file is not None:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "Send the file as `file`, or name a finished upload as `upload` — one of the two",
        )
    try:
        staged = staging.get(upload_id, actor.id, kind.name)
    except staging.UploadNotFound as e:
        raise _upload_gone() from e
    if not staged.complete:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"This upload is not finished: {staged.received} of {staged.size} bytes arrived",
        )
    return Incoming(staged.filename, kind, None, staged, actor)
