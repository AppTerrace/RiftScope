"""Which APK findings are current.

A finding from the APK analysis is not something a network scan looks for, so
"the target's latest scan did not report it" says nothing about it. It follows
the latest analysis of its own app instead: reported by that analysis, or not
something that analysis could have reported.

Kept apart from service.py so that app/findings_scope.py can use it without
importing the scan runner.
"""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.enums import ScanEngine
from app.models import ApkAnalysis, Finding


def looked(entry: dict | None, param: str = "") -> bool:
    """Did a check, by its coverage entry, look at everything it reports on?
    Not when it was incomplete, not when it was skipped for want of something
    to check against (no CVE feed), and not when it only ever reads a choice of
    the app (a code review): what such a check did not report is not gone.

    ``param`` is the key of one finding the check made before. A check that
    reports one kind of finding only up to a cap ("the first 25 exported
    activities") has not looked for the ones beyond it: which fall inside the
    cap changes with the build."""
    if not entry:
        return False
    if param and any(param.startswith(str(p)) for p in entry.get("capped") or []):
        return False
    return entry.get("complete") is True and not entry.get("skipped") and not entry.get("sampled")


class ApkScope:
    """For a set of targets: which APK findings the latest analysis of each app
    still reports. The counterpart of ``findings_scope.latest_scans`` for the
    one engine that is not a scan."""

    def __init__(self, db: Session, target_ids: set[uuid.UUID]) -> None:
        # finding id -> the (target, package) it was last reported for
        self._app_of: dict[str, tuple[uuid.UUID, str]] = {}
        # (target, package) -> its newest analysis
        self._latest: dict[tuple[uuid.UUID, str], ApkAnalysis] = {}
        if not target_ids:
            return
        rows = db.scalars(
            select(ApkAnalysis)
            .where(ApkAnalysis.target_id.in_(target_ids))
            .order_by(ApkAnalysis.created_at.desc())
        )
        for a in rows:
            key = (a.target_id, a.package)
            self._latest.setdefault(key, a)
            for fid in a.finding_ids or []:
                self._app_of.setdefault(str(fid), key)

    def is_current(self, f: Finding) -> bool:
        """Still reported by the latest analysis of its app — or that analysis
        could not have reported it (its check did not look at everything)."""
        if f.engine != ScanEngine.APK:
            return True
        key = self._app_of.get(str(f.id))
        latest = self._latest.get(key) if key is not None else None
        if latest is None:
            return True  # no analysis on record names it: nothing says it is gone
        if str(f.id) in {str(i) for i in (latest.finding_ids or [])}:
            return True
        if latest.created_at is not None and f.last_seen_at > latest.created_at:
            return True
        return not looked(latest.checks.get(f.test_class), f.param)
