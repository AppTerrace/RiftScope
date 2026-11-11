"""A file uploaded in pieces, held on disk until the request that uses it.

A large file sent as one request has to get through everything in front of the
API in one go: a reverse proxy that gives a request body a minute to arrive
(Traefik's default), or one that refuses a body over 100 MB, ends the upload
before the API sees it. Sent in pieces, each request is a few megabytes and
done in seconds, so neither limit applies — and a piece that fails is sent
again instead of the whole file.

An upload is two files in a private directory: ``<id>.part`` (the bytes so
far) and ``<id>.json`` (who started it, what kind of file it is, its name and
the size it declared). Nothing is kept in memory, so it does not matter which
worker of the API gets which piece. The id is random and is the only way to
the file; it is also checked against the user who started the upload, and
against the kind: an upload begun as one kind of file is not accepted as
another.

The declared size is checked against that kind's limit before the first byte
is accepted (app/uploads.py) and never exceeded, so what an upload can put on
disk is known up front. One left unfinished is removed after
:data:`MAX_IDLE_SECONDS`.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import tempfile
import time
import uuid
from dataclasses import dataclass

MB = 1024 * 1024
# What the web client sends per request, and the most one request may carry.
CHUNK_BYTES = 4 * MB
MAX_CHUNK_BYTES = 8 * MB
# An upload nobody has added to for this long is abandoned.
MAX_IDLE_SECONDS = 3600.0
# Unfinished uploads one user may have; starting another drops the oldest.
MAX_OPEN_PER_USER = 3

_ID = re.compile(r"^[A-Za-z0-9_-]{32}$")


class UploadNotFound(Exception):
    """No such upload, or it is someone else's."""


class OffsetMismatch(Exception):
    """A piece did not start where the upload ends; ``received`` says where that is."""

    def __init__(self, received: int) -> None:
        super().__init__(f"the upload has {received} bytes")
        self.received = received


class TooLarge(Exception):
    """A piece would take the upload past the size it declared."""


@dataclass(frozen=True)
class StagedUpload:
    id: str
    user_id: str
    kind: str
    filename: str
    size: int  # as declared when the upload began
    received: int  # bytes on disk so far

    @property
    def complete(self) -> bool:
        return self.received == self.size

    @property
    def path(self) -> str:
        return _part(self.id)


def root() -> str:
    path = os.path.join(tempfile.gettempdir(), "riftscope-uploads")
    os.makedirs(path, mode=0o700, exist_ok=True)
    return path


def _part(upload_id: str) -> str:
    return os.path.join(root(), f"{upload_id}.part")


def _meta(upload_id: str) -> str:
    return os.path.join(root(), f"{upload_id}.json")


def _load(upload_id: str) -> StagedUpload | None:
    # The id becomes a file name, so nothing but the shape we issue is let in.
    if not _ID.match(upload_id):
        return None
    try:
        with open(_meta(upload_id), encoding="utf-8") as fh:
            meta = json.load(fh)
        received = os.path.getsize(_part(upload_id))
        return StagedUpload(
            id=upload_id,
            user_id=str(meta["user_id"]),
            kind=str(meta["kind"]),
            filename=str(meta["filename"]),
            size=int(meta["size"]),
            received=received,
        )
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _open_uploads() -> list[tuple[float, StagedUpload]]:
    """(last written, upload) for every upload on disk, oldest first."""
    found: list[tuple[float, StagedUpload]] = []
    for name in os.listdir(root()):
        if not name.endswith(".json"):
            continue
        upload = _load(name[: -len(".json")])
        if upload is None:
            continue
        try:
            found.append((os.path.getmtime(upload.path), upload))
        except OSError:
            continue
    return sorted(found, key=lambda pair: pair[0])


def discard(upload_id: str) -> None:
    """Remove an upload's files. Safe to call for one that is already gone."""
    if not _ID.match(upload_id):
        return
    for path in (_part(upload_id), _meta(upload_id)):
        with contextlib.suppress(OSError):
            os.unlink(path)


def sweep(now: float | None = None) -> None:
    """Remove uploads that were abandoned, and files left without their pair."""
    now = time.time() if now is None else now
    kept = set()
    for written, upload in _open_uploads():
        if now - written > MAX_IDLE_SECONDS:
            discard(upload.id)
        else:
            kept.add(upload.id)
    for name in os.listdir(root()):
        stem = name.rsplit(".", 1)[0]
        if stem in kept:
            continue
        path = os.path.join(root(), name)
        with contextlib.suppress(OSError):
            if now - os.path.getmtime(path) > MAX_IDLE_SECONDS:
                os.unlink(path)


def begin(user_id: uuid.UUID | str, kind: str, filename: str, size: int) -> StagedUpload:
    """Start an upload of ``size`` bytes for ``user_id``. The caller has already
    checked ``size`` against the limit for this ``kind`` of file."""
    sweep()
    mine = [u for _, u in _open_uploads() if u.user_id == str(user_id)]
    for old in mine[: max(0, len(mine) - MAX_OPEN_PER_USER + 1)]:
        discard(old.id)
    upload_id = secrets.token_urlsafe(24)  # 32 characters
    fd = os.open(_part(upload_id), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    fd = os.open(_meta(upload_id), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump({"user_id": str(user_id), "kind": kind, "filename": filename, "size": size}, fh)
    return StagedUpload(upload_id, str(user_id), kind, filename, size, 0)


def get(upload_id: str, user_id: uuid.UUID | str, kind: str | None = None) -> StagedUpload:
    """The upload, if ``user_id`` started it — and, when ``kind`` is given, as
    that kind of file. Raises :class:`UploadNotFound`."""
    upload = _load(upload_id)
    if upload is None or upload.user_id != str(user_id):
        raise UploadNotFound(upload_id)
    if kind is not None and upload.kind != kind:
        raise UploadNotFound(upload_id)
    return upload


def claim(upload: StagedUpload, suffix: str = "") -> str:
    """Take a finished upload out of the store: its bytes move to a file whose
    name ends in ``suffix`` (some readers tell a format by it) and the upload
    is gone. Returns the path; the caller removes it. Raises
    :class:`UploadNotFound` when the upload was taken or dropped meanwhile."""
    path = os.path.join(root(), f"{upload.id}.file{suffix}")
    try:
        os.replace(upload.path, path)
    except OSError as e:
        raise UploadNotFound(upload.id) from e
    with contextlib.suppress(OSError):
        os.unlink(_meta(upload.id))
    # From here it is a file being read, not an idle upload: the sweep counts
    # its hour from now.
    with contextlib.suppress(OSError):
        os.utime(path)
    return path


def append(upload: StagedUpload, offset: int, data: bytes) -> int:
    """Add ``data`` at ``offset``, which must be where the upload ends. Returns
    the bytes now on disk. Raises :class:`OffsetMismatch` when the piece does
    not start there (the caller sends from ``received`` instead) and
    :class:`TooLarge` when it would pass the declared size."""
    try:
        received = os.path.getsize(upload.path)
    except OSError as e:
        raise UploadNotFound(upload.id) from e
    if offset != received:
        raise OffsetMismatch(received)
    if received + len(data) > upload.size:
        raise TooLarge(upload.id)
    with open(upload.path, "ab") as fh:
        fh.write(data)
    return received + len(data)
