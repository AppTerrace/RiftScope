"""A finding a scan no longer saw does not come back because somebody then
scanned something else.

Only the target's latest scan decided whether a finding was current. A full
scan that looked for it and no longer saw it, followed by a narrow one — a
Quick scan, a round of input tests, a Focus scan of three functions — left
the finding "not checked", and so current again in every list and report.
What decides now is the newest scan that could have seen it
(app/findings_scope.py, ``latest_run``).
"""

from __future__ import annotations

from datetime import timedelta

from app.enums import LatestRun
from app.findings_scope import in_latest_scan, latest_run, latest_scans
from tests.test_scan_changes import _finding, _scan


def test_a_narrow_scan_after_the_one_that_no_longer_saw_it_changes_nothing(db, make_target) -> None:
    target = make_target(ready=True)
    first = _scan(db, target, finished_minutes_ago=300, checks=["open_redirect"])
    gone = _finding(db, target, first, "An open redirect", "open_redirect")
    gone.last_seen_at = first.finished_at
    # A full scan asks again and does not see it…
    _scan(db, target, finished_minutes_ago=200, checks=["security_headers", "open_redirect"])
    # …and a narrow one, later, does not ask at all.
    narrow = _scan(db, target, finished_minutes_ago=10, checks=["security_headers"])
    db.commit()

    latest = latest_scans(db, {target.id})
    assert latest[target.id].id == narrow.id
    assert latest_run(gone, latest) == LatestRun.NO_LONGER_OBSERVED
    assert not in_latest_scan(gone, latest)


def test_where_no_scan_since_looked_it_is_not_checked_as_before(db, make_target) -> None:
    """The twin: two narrow scans, neither of which asks about it."""
    target = make_target(ready=True)
    first = _scan(db, target, finished_minutes_ago=300, checks=["open_redirect"])
    kept = _finding(db, target, first, "An open redirect", "open_redirect")
    kept.last_seen_at = first.finished_at
    _scan(db, target, finished_minutes_ago=200, checks=["security_headers"])
    _scan(db, target, finished_minutes_ago=10, checks=["insecure_cookies"])
    db.commit()

    latest = latest_scans(db, {target.id})
    assert latest_run(kept, latest) == LatestRun.NOT_CHECKED
    assert in_latest_scan(kept, latest)


def test_a_scan_before_its_last_sighting_says_nothing(db, make_target) -> None:
    """Seen again since the scan that missed it — by a retest, or by a later
    scan: the older scan's silence is older news."""
    target = make_target(ready=True)
    first = _scan(db, target, finished_minutes_ago=300, checks=["open_redirect"])
    seen = _finding(db, target, first, "An open redirect", "open_redirect")
    missed = _scan(db, target, finished_minutes_ago=200, checks=["open_redirect"])
    # A retest saw it after that scan ended.
    seen.last_seen_at = missed.finished_at + timedelta(minutes=30)
    _scan(db, target, finished_minutes_ago=10, checks=["security_headers"])
    db.commit()

    latest = latest_scans(db, {target.id})
    assert latest_run(seen, latest) == LatestRun.NOT_CHECKED

    # And one the scan itself reported is reported, whatever came before.
    again = _scan(db, target, finished_minutes_ago=5, checks=["security_headers"])
    seen.last_scan_id, seen.last_seen_at = again.id, again.finished_at
    db.commit()
    assert latest_run(seen, latest_scans(db, {target.id})) == LatestRun.REPORTED


def test_a_scan_that_was_cut_short_did_not_look(db, make_target) -> None:
    target = make_target(ready=True)
    first = _scan(db, target, finished_minutes_ago=300, checks=["open_redirect"])
    kept = _finding(db, target, first, "An open redirect", "open_redirect")
    kept.last_seen_at = first.finished_at
    cut = _scan(db, target, finished_minutes_ago=200, checks=["open_redirect"])
    cut.engines = {"open_redirect": {"available": True, "complete": False, "findings": 0}}
    _scan(db, target, finished_minutes_ago=10, checks=["security_headers"])
    db.commit()

    assert latest_run(kept, latest_scans(db, {target.id})) == LatestRun.NOT_CHECKED
