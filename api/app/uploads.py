"""Bounded reads of multipart uploads.

``await file.read()`` loads the whole upload into memory before any size check
can run. These helpers refuse an oversized upload up front (the multipart
parser records the part's size) and then read in chunks, stopping at the limit,
so memory never holds more than the caller allowed.
"""

from __future__ import annotations

import os
import tempfile

from fastapi import HTTPException, UploadFile, status

_CHUNK = 256 * 1024


def _too_large(message: str) -> HTTPException:
    return HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, message)


async def read_bounded(file: UploadFile, limit: int, too_large: str) -> bytes:
    """Read an upload into memory, raising 413 once it exceeds ``limit`` bytes."""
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
    return b"".join(chunks)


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
