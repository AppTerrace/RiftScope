"""Which findings each target's latest scan reported.

A scan stamps ``last_scan_id`` on every finding it produces or re-observes, so a
finding whose ``last_scan_id`` is older than its target's newest completed scan
was not reported by that run. The Results panel and the reports use this to
follow the latest scan instead of accumulating every run's findings.
"""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.orm import Session

from app.enums import ScanStatus
from app.models import Finding, Scan


def latest_scans(db: Session, target_ids: set[uuid.UUID]) -> dict[uuid.UUID, uuid.UUID]:
    """Each target's most recent completed scan."""
    if not target_ids:
        return {}
    stmt = (
        select(Scan.target_id, Scan.id)
        .where(Scan.target_id.in_(target_ids), Scan.status == ScanStatus.COMPLETED)
        .ext(distinct_on(Scan.target_id))
        .order_by(Scan.target_id, Scan.finished_at.desc().nulls_last(), Scan.created_at.desc())
    )
    return {target_id: scan_id for target_id, scan_id in db.execute(stmt)}


def in_latest_scan(f: Finding, latest: dict[uuid.UUID, uuid.UUID]) -> bool:
    """Reported by its target's latest completed scan. Manual findings, and
    targets with no completed scan, always count."""
    scan_id = latest.get(f.target_id)
    return f.is_manual or scan_id is None or f.last_scan_id == scan_id
