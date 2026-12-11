"""A cap on what one request may carry, applied before anything reads it.

FastAPI reads and parses a request body — a multipart file is written to a
temporary file in full — *before* it runs the route's dependencies. So the
limits the routes apply (who may upload, how large an APK may be) come after
the bytes are already here, and a caller with no session at all can make the
API take any amount: the request is answered 401 once it has been stored.

This middleware sits outside the application and counts. A request whose
``Content-Length`` is over the limit of its route is answered 413 without
being read; one that sends more than it declared (or declares nothing) is cut
off at the limit. A handful of routes take a file and have a limit of their
own; everything else is JSON and gets :data:`DEFAULT_LIMIT`.

The reverse proxy in front of the API has limits too (web/nginx.conf). These
are the ones that hold when the API is reached without it.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app import attachments, documents, staging, uploads
from app.config import get_settings


def _design_max() -> int:
    """The largest design document a target takes. Imported when it is asked:
    the design package reads the AI layer, which this module must not need."""
    from app.design import documents as design_documents

    return design_documents.MAX_BYTES


def _import_max() -> int:
    """The largest file of another tool's results an import takes. Imported
    when it is asked, as above: the importers read the scan engines."""
    from app.imports.common import MAX_BYTES

    return MAX_BYTES


MB = 1024 * 1024
# A JSON request: the largest are a bulk list of targets or probe-list entries.
DEFAULT_LIMIT = 2 * MB
# What a multipart envelope adds around a file (boundaries, part headers, the
# form's other fields).
_ENVELOPE = 1 * MB

_ID = r"[^/]+"

# (path, limit). First match wins; the limit is read when the request arrives,
# so a setting changed in a test or a restart is the one applied.
_RULES: tuple[tuple[re.Pattern[str], Callable[[], int]], ...] = (
    # One piece of an upload sent in pieces: the body is the bytes themselves.
    (re.compile(rf"^/api/uploads/{_ID}$"), lambda: staging.MAX_CHUNK_BYTES + 64 * 1024),
    # An APK as the `file` of one request.
    (
        re.compile(rf"^/api/(?:projects|targets)/{_ID}/apk$"),
        lambda: get_settings().apk_max_mb * MB + _ENVELOPE,
    ),
    (re.compile(r"^/api/system/bundles$"), lambda: uploads.MAX_BUNDLE_BYTES + _ENVELOPE),
    (
        re.compile(r"^/api/system/nuclei-templates$"),
        lambda: uploads.MAX_TEMPLATES_BYTES + _ENVELOPE,
    ),
    # Signed documents: the Rules of Engagement, the written permission of an
    # amendment to them (with its terms beside it) and ownership letters.
    (
        re.compile(rf"^/api/projects/{_ID}/(?:roe|authorization|verify/letter)$"),
        lambda: documents.MAX_BYTES + _ENVELOPE,
    ),
    (
        re.compile(rf"^/api/targets/{_ID}/verify/letter$"),
        lambda: documents.MAX_BYTES + _ENVELOPE,
    ),
    # A file attached to a finding, and another tool's results to import.
    (
        re.compile(rf"^/api/findings/{_ID}/attachments$"),
        lambda: attachments.MAX_BYTES + _ENVELOPE,
    ),
    # A retest a person did by hand, with the files that are its evidence.
    (
        re.compile(rf"^/api/findings/{_ID}/retests$"),
        lambda: attachments.MAX_RETEST_FILES * attachments.MAX_BYTES + _ENVELOPE,
    ),
    (
        re.compile(rf"^/api/targets/{_ID}/findings/import$"),
        lambda: _import_max() + _ENVELOPE,
    ),
    # An API specification, as a file or pasted (JSON escapes make text longer).
    (re.compile(rf"^/api/targets/{_ID}/specs(?:/text)?$"), lambda: 16 * MB + _ENVELOPE),
    # A design document, as a file or pasted (app/design/documents.py).
    (
        re.compile(rf"^/api/targets/{_ID}/design(?:/text)?$"),
        lambda: _design_max() + _ENVELOPE,
    ),
    # The whole scan configuration as one document, and the two pastes of many
    # lines at once (targets, probe-list entries).
    (re.compile(r"^/api/system/(?:scan-config/import|scan-wordlists/bulk)$"), lambda: 8 * MB),
    (re.compile(rf"^/api/projects/{_ID}/targets/bulk$"), lambda: 8 * MB),
    # A SAML identity provider's answer, posted by anyone's browser before a
    # sign-in: XML is read from it, so it gets far less than the default.
    (re.compile(r"^/api/auth/saml/acs$"), lambda: 512 * 1024),
)

_BODYLESS = frozenset({"GET", "HEAD", "OPTIONS"})


def limit_for(path: str) -> int:
    """The most bytes a request to ``path`` may carry."""
    for pattern, limit in _RULES:
        if pattern.match(path):
            return limit()
    return DEFAULT_LIMIT


def _too_large(limit: int) -> str:
    size = f"{limit // MB} MB" if limit >= MB else f"{limit // 1024} KB"
    return f"The request is larger than this endpoint accepts ({size})"


class BodyLimitMiddleware:
    """Pure ASGI, so it sees the body as it arrives rather than after it was read."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] in _BODYLESS:
            await self.app(scope, receive, send)
            return
        limit = limit_for(scope["path"])
        declared = dict(scope["headers"]).get(b"content-length", b"").decode("latin-1").strip()
        if declared.isdigit() and int(declared) > limit:
            response = JSONResponse({"detail": _too_large(limit)}, status_code=413)
            await response(scope, receive, send)
            return

        seen = 0
        started = False
        refused = False

        async def counted() -> Message:
            nonlocal seen, refused
            if refused:
                return {"type": "http.disconnect"}
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > limit:
                    # Answer here, then tell whoever is reading that the client
                    # has gone: it stops, and whatever it would have answered is
                    # dropped below. (An exception raised into the reader does
                    # not survive the framework's own middleware as itself.)
                    refused = True
                    if not started:
                        response = JSONResponse({"detail": _too_large(limit)}, status_code=413)
                        await response(scope, receive, send)
                    return {"type": "http.disconnect"}
            return message

        async def tracked(message: Message) -> None:
            nonlocal started
            if refused:
                return
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, counted, tracked)
        except Exception:
            # The reader giving up on a "disconnected" client is expected.
            if not refused:
                raise
