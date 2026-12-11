"""The signed manifest of a released report.

A report's digest shows that a file is the stored one. It does not show who
vouches for it. The manifest is this installation's signed statement about
one released report: what it is, the SHA-256 of its file, who generated and
who released it and when, and the audit entries that recorded both. Someone
who holds a file and the manifest, and knows the installation's public key,
can check that the file is the one that was released, without access to
the installation.

It is made when it is asked for, from the report's row and the audit log,
and signed then. Before it is signed the row is held against the log: the
digest the audit entry of the generation recorded must be the digest in the
row, and the stored file must have that digest. A row and its file changed
together pass the check at download (app/routers/reports.py); they do not
pass this one, because the audit entry still holds the first digest and is
itself held by the chain and its signed checkpoints.

Only a released report has one: a draft is not something the firm vouches
for. docs/guide/using.md shows how to check a manifest.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import evidence_integrity, installation_key
from app.models import AuditLog, Report, User

WHAT = "riftscope.report-release/v1"


class NotReleased(Exception):
    """A draft has no release manifest."""


class Changed(Exception):
    """The report's row or file is not what the audit log recorded."""

    def __init__(self, found_at: str, on_record: str, found: str) -> None:
        super().__init__(found_at)
        self.found_at, self.on_record, self.found = found_at, on_record, found


def _entry(db: Session, action: str, report: Report) -> AuditLog | None:
    return db.scalar(
        select(AuditLog)
        .where(
            AuditLog.action == action,
            AuditLog.entity_type == "report",
            AuditLog.entity_id == str(report.id),
        )
        .order_by(AuditLog.id)
        .limit(1)
    )


def _iso(when: datetime | None) -> str | None:
    return when.astimezone(UTC).isoformat() if when is not None else None


def _person(user: User | None) -> str:
    """A name, never an address: a manifest is handed to the client."""
    return (user.name or "") if user is not None else ""


def build(db: Session, report: Report, data: bytes, *, now: datetime | None = None) -> dict:
    """The manifest of ``report`` (its file is ``data``), signed. Raises
    :class:`NotReleased` for a draft and :class:`Changed` where the row, the
    file and the audit entry of the generation do not agree."""
    if report.released_at is None:
        raise NotReleased
    generated = _entry(db, "report.generate", report)
    released = _entry(db, "report.release", report)
    logged = (generated.details or {}).get("sha256") if generated is not None else None
    if logged and logged != report.sha256:
        raise Changed("manifest: the audit entry of the generation", logged, report.sha256)
    if evidence_integrity.file_intact(data, report.sha256) is False:
        raise Changed(
            "manifest: the stored file", report.sha256, evidence_integrity.file_digest(data)
        )

    replaced = db.get(Report, report.replaces_report_id) if report.replaces_report_id else None
    statement: dict[str, Any] = {
        "what": WHAT,
        "at": _iso(now or datetime.now(UTC)),
        "report": {
            "id": str(report.id),
            "project_id": str(report.project_id),
            "kind": report.kind.value,
            "format": report.format.value,
            "lang": report.lang.value,
            "title": report.title,
            "filename": report.filename,
            "content_type": report.content_type,
            "version": report.version,
            "size": report.size,
            "sha256": report.sha256,
            # When the digest was taken: as the report was generated, or at
            # an upgrade, after it was stored.
            "digest_origin": report.digest_origin,
            "generated_at": _iso(report.created_at),
            "generated_by": _person(report.generator),
            "released_at": _iso(report.released_at),
            "released_by": _person(report.releaser),
        },
        "replaces": (
            {
                "id": str(replaced.id),
                "version": replaced.version,
                "sha256": replaced.sha256,
            }
            if replaced is not None
            else None
        ),
        # The entries of the audit log that recorded it, with their hashes:
        # where an export or a forwarded copy of the log holds the same.
        "audit": {
            "generated": (
                {
                    "id": generated.id,
                    "hash": generated.hash,
                    # False: the entry is from before digests were recorded,
                    # so the row's digest has nothing in the log to be held to.
                    "recorded_the_digest": bool(logged),
                }
                if generated is not None
                else None
            ),
            "released": (
                {"id": released.id, "hash": released.hash} if released is not None else None
            ),
        },
        "alg": installation_key.ALG,
    }
    text = json.dumps(statement, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    signature, public_pem, fingerprint = installation_key.sign(text)
    return {
        "statement": text,
        "signature": signature,
        "alg": installation_key.ALG,
        "key_fingerprint": fingerprint,
        "public_key_pem": public_pem,
    }
