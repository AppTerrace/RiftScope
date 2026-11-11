"""Risk-acceptance expiry.

A risk acceptance always has an end date (``risk_accepted_until``, the last day
it is valid). Nothing used to act on that date: an accepted risk stayed accepted
forever. :func:`sweep` enforces it — once the date has passed the finding
returns to ``open`` with the acceptance cleared and an audit entry — and gives a
week's notice beforehand. It is run hourly by ``app/sweeps.py`` and can be
called directly.
"""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit, notify
from app.enums import FindingStatus
from app.models import Finding

NOTICE_DAYS = 7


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
