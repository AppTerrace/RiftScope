"""Risk-acceptance expiry.

A risk acceptance always has an end date (``risk_accepted_until``, the last day
it is valid). Nothing used to act on that date: an accepted risk stayed accepted
forever. :func:`sweep` enforces it — once the date has passed the finding
returns to ``open`` with the acceptance cleared and an audit entry — and gives a
week's notice beforehand. It is run hourly by ``app/sweeps.py`` and can be
called directly.

:func:`record` is this installation's signed statement of one acceptance
that stands: which finding, who accepted its risk and in what capacity, on
whose behalf as that was stated, until when, why, and the audit entry that
recorded it. It is made when asked for and held against that entry first,
as a released report's manifest is (app/reporting/manifest.py), and it is
checked the same way. What it is not: the client's own signature. It says
what an account of this installation recorded.
"""

from __future__ import annotations

import json
from datetime import UTC, date, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit, installation_key, notify
from app.enums import FindingStatus
from app.models import AuditLog, Finding, User

NOTICE_DAYS = 7
ACCEPTED = "finding.risk_accept"
WHAT = "riftscope.risk-acceptance/v1"


class NotAccepted(Exception):
    """The finding's risk is not accepted now: there is nothing to state."""


class Changed(Exception):
    """The finding's row and the audit entry of its acceptance do not agree.
    ``field`` is what differs."""

    def __init__(self, field: str, on_record: str, found: str) -> None:
        super().__init__(field)
        self.field, self.on_record, self.found = field, on_record, found


def entries(db: Session, finding_ids: list[Any]) -> dict[str, AuditLog]:
    """The audit entry of each finding's latest acceptance, by finding id."""
    if not finding_ids:
        return {}
    rows = db.scalars(
        select(AuditLog)
        .where(
            AuditLog.action == ACCEPTED,
            AuditLog.entity_type == "finding",
            AuditLog.entity_id.in_([str(i) for i in finding_ids]),
        )
        .order_by(AuditLog.id)
    )
    return {row.entity_id: row for row in rows}


def documents(db: Session, finding_ids: list[Any]) -> dict[str, list[dict[str, Any]]]:
    """The signed acceptances on file for each finding (attachments of kind
    ``acceptance``), oldest first: name, type, size, SHA-256 and when each
    was put on file. Never the bytes."""
    from app import attachments
    from app.models import FindingAttachment

    out: dict[str, list[dict[str, Any]]] = {}
    if not finding_ids:
        return out
    rows = db.execute(
        select(
            FindingAttachment.finding_id,
            FindingAttachment.filename,
            FindingAttachment.content_type,
            FindingAttachment.size,
            FindingAttachment.sha256,
            FindingAttachment.created_at,
        )
        .where(
            FindingAttachment.finding_id.in_(finding_ids),
            FindingAttachment.kind == attachments.ACCEPTANCE,
        )
        .order_by(FindingAttachment.created_at, FindingAttachment.id)
    )
    for row in rows:
        out.setdefault(str(row.finding_id), []).append(
            {
                "filename": row.filename,
                "content_type": row.content_type,
                "size": row.size,
                "sha256": row.sha256,
                "on_file_since": row.created_at.isoformat() if row.created_at else None,
            }
        )
    return out


def record(db: Session, finding: Finding, *, now: datetime | None = None) -> dict[str, str]:
    """The signed statement of ``finding``'s acceptance. Raises
    :class:`NotAccepted` where its risk is not accepted now, and
    :class:`Changed` where the row no longer says what the audit entry of
    the acceptance recorded."""
    if finding.status != FindingStatus.RISK_ACCEPTED or finding.risk_accepted_until is None:
        raise NotAccepted
    entry = entries(db, [finding.id]).get(str(finding.id))
    logged = (entry.details or {}) if entry is not None else {}
    until = finding.risk_accepted_until.isoformat()
    behalf = (finding.risk_accepted_on_behalf_of or "").strip()
    if entry is not None:
        if logged.get("until") != until:
            raise Changed("until", str(logged.get("until") or ""), until)
        if str(logged.get("on_behalf_of") or "") != behalf:
            raise Changed("on_behalf_of", str(logged.get("on_behalf_of") or ""), behalf)
    who = db.get(User, finding.risk_accepted_by) if finding.risk_accepted_by else None
    statement: dict[str, Any] = {
        "what": WHAT,
        "at": (now or datetime.now(UTC)).isoformat(),
        "finding": {
            "id": str(finding.id),
            "project_id": str(finding.project_id),
            "target_id": str(finding.target_id),
            "fingerprint": finding.fingerprint,
            "title": finding.shown_title,
            "severity": finding.severity.value,
            "cwe": finding.cwe,
        },
        "acceptance": {
            # The account that accepted here, and its role.
            "accepted_by": (who.name or who.email) if who is not None else "",
            "capacity": who.role.value if who is not None else "",
            # The client's person, as stated to that account: "" where none
            # was named. Not that person's own signature.
            "on_behalf_of": behalf,
            "until": until,
            "reason": str(logged.get("reason") or ""),
            "accepted_at": entry.created_at.isoformat() if entry is not None else None,
        },
        # The entry of the audit log that recorded it, with its hash: where
        # an export or a forwarded copy of the log holds the same. None for
        # an acceptance from before acceptances were logged.
        "audit": {"accepted": {"id": entry.id, "hash": entry.hash} if entry is not None else None},
        # The client's own signed acceptance, where one is on file: named by
        # digest, so that the document someone holds can be told to be the
        # one this statement was made about. This installation's signature
        # covers the digest; it says nothing of the signature in the document.
        "documents": documents(db, [finding.id]).get(str(finding.id), []),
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


def sweep(db: Session, today: date | None = None) -> dict[str, int]:
    """Expire acceptances whose date has passed and announce the ones about to.

    Returns ``{"expired": n, "expiring": m}``. Commits."""
    today = today or datetime.now(UTC).date()
    accepted = list(
        db.scalars(
            select(Finding)
            .where(
                Finding.status == FindingStatus.RISK_ACCEPTED,
                Finding.risk_accepted_until.is_not(None),
                Finding.risk_accepted_until <= today + timedelta(days=NOTICE_DAYS),
            )
            .order_by(Finding.risk_accepted_until)
            .with_for_update(of=Finding)
        )
    )
    expired = expiring = 0
    for finding in accepted:
        until = finding.risk_accepted_until
        if until is None:  # narrowed by the query; keeps the type checker honest
            continue
        if until < today:
            accepted_by = finding.risk_accepted_by
            finding.status = FindingStatus.OPEN
            finding.risk_accepted_until = None
            finding.risk_accepted_by = None
            finding.risk_expiry_notified_until = None
            audit.record(
                db,
                action="finding.risk_acceptance_expired",
                entity_type="finding",
                entity_id=finding.id,
                project_id=finding.project_id,
                target_id=finding.target_id,
                details={
                    "until": until.isoformat(),
                    "accepted_by": str(accepted_by) if accepted_by else None,
                    "from": FindingStatus.RISK_ACCEPTED.value,
                    "to": FindingStatus.OPEN.value,
                },
            )
            notify.risk_acceptance(db, notify.RISK_EXPIRED, finding, until)
            expired += 1
        elif finding.risk_expiry_notified_until != until:
            # Once per acceptance: a renewed (later) date is announced again.
            finding.risk_expiry_notified_until = until
            notify.risk_acceptance(db, notify.RISK_EXPIRING, finding, until)
            expiring += 1
    db.commit()
    return {"expired": expired, "expiring": expiring}
