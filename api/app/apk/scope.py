"""Which APK findings are current.

A finding from the APK analysis is not something a network scan looks for, so
"the target's latest scan did not report it" says nothing about it. It follows
the latest analysis of its own app instead: reported by that analysis, or not
something that analysis could have reported (*not checked*), or looked for
and no longer observed (:class:`app.enums.LatestRun`).

Kept apart from service.py so that app/findings_scope.py can use it without
importing the scan runner.
"""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.apk import rules as apk_rules
from app.enums import LatestRun, ScanEngine
from app.models import ApkAnalysis, Finding


def looked(entry: dict | None, param: str = "") -> bool:
    """Did a check, by its coverage entry, look at everything it reports on?
    Not when it was incomplete, not when it was skipped for want of something
    to check against (no CVE feed), not when it only ever reads a choice of
    the app (a code review), and not for a rule that was switched off: what
    such a check did not report is not gone.

    ``param`` is the key of one finding the check made before. A check that
    reports one kind of finding only up to a cap ("the first 25 exported
    activities") has not looked for the ones beyond it: which fall inside the
    cap changes with the build."""
    if not entry:
        return False
    if param and any(param.startswith(str(p)) for p in entry.get("capped") or []):
        return False
    # A rule that was switched off for this analysis reported nothing, whatever
    # is in the app: its earlier findings are not gone, they were not asked about.
    if param and apk_rules.rule_id(param) in (entry.get("disabled_rules") or []):
        return False
    return entry.get("complete") is True and not entry.get("skipped") and not entry.get("sampled")


class ApkScope:
    """For a set of targets: which APK findings the latest analysis of each app
    still reports. The counterpart of ``findings_scope.latest_scans`` for the
    one engine that is not a scan."""

    def __init__(self, db: Session, target_ids: set[uuid.UUID]) -> None:
        # finding id -> the (target, package) it was last reported for
        self._app_of: dict[str, tuple[uuid.UUID, str]] = {}
        # (target, package) -> its newest analysis, and the findings it names
        self._latest: dict[tuple[uuid.UUID, str], ApkAnalysis] = {}
        self._reported: dict[tuple[uuid.UUID, str], set[str]] = {}
        if not target_ids:
            return
        rows = db.scalars(
            select(ApkAnalysis)
            .where(ApkAnalysis.target_id.in_(target_ids))
            .order_by(ApkAnalysis.created_at.desc())
        )
        for a in rows:
            key = (a.target_id, a.package)
            if key not in self._latest:
                self._latest[key] = a
                self._reported[key] = {str(i) for i in a.finding_ids or []}
            for fid in a.finding_ids or []:
                self._app_of.setdefault(str(fid), key)

    def latest_run(self, f: Finding) -> LatestRun:
        """How ``f`` stands with the latest analysis of its app. *Reported*
        means named by that analysis — the build's own list, as its findings
        count shows it. What was seen since (an earlier build's stage that ran
        late, the review of an earlier build approved late) is news about that
        earlier build, not this one."""
        if f.engine != ScanEngine.APK:
            return LatestRun.REPORTED
        key = self._app_of.get(str(f.id))
        latest = self._latest.get(key) if key is not None else None
        if key is None or latest is None:
            return LatestRun.REPORTED  # no analysis on record names it: nothing says otherwise
        if str(f.id) in self._reported[key]:
            return LatestRun.REPORTED
        if looked((latest.checks or {}).get(f.test_class), f.param):
            return LatestRun.NO_LONGER_OBSERVED
        return LatestRun.NOT_CHECKED
