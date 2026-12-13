"""Only synthetic, in-memory records. No work is started by this summary."""

import json
import uuid
from datetime import UTC, datetime, timedelta, timezone

import pytest

from app.enums import ScanStatus
from app.models import Scan
from app.round_quality import summarize

_DONE = {"available": True, "complete": True}
_START = datetime(2026, 12, 1, 12, tzinfo=UTC)


def _round(status=ScanStatus.COMPLETED, **fields) -> Scan:
    return Scan(id=uuid.uuid4(), status=status, **fields)


def test_empty_history_has_no_duration_or_implied_success() -> None:
    rows, summary = summarize([])
    assert not rows
    assert set(summary) == {"rounds", "checks", "timing"}
    assert set(summary["rounds"].values()) == set(summary["checks"].values()) == {0}
    assert summary["timing"] == {
        "samples": 0,
        "missing": 0,
        "invalid": 0,
        "median_seconds": None,
        "longest_seconds": None,
    }


def test_check_names_reconcile_across_saved_lists_without_leaking_details() -> None:
    scan = _round(
        test_classes=["a", "legacy", "a"],
        plan={
            "test_classes": ["a", "b", "c", "d", "e", "f", "g", "h", "crawl"],
            "destructive_classes": ["b", "extra", "extra"],
        },
        engines={
            "a": _DONE,
            "b": {"available": False, "failed": True},
            "c": {"failed": True, "partial": True},
            "d": {"partial": True, "complete": False},
            "e": {"complete": False, "detail": "STOPPED here"},
            "f": {"complete": False, "detail": " Not Run today"},
            "g": {"complete": False, "detail": "Stoppedness"},
            "h": {"available": True},
            "crawl": _DONE,
            "private check name": {"complete": False, "detail": "private note"},
        },
        partial_reason="private reason",
    )
    rows, summary = summarize([scan, scan])
    assert summary["rounds"]["total"] == summary["rounds"]["partial"] == 1
    assert (
        rows[scan.id]
        == summary["checks"]
        == {
            "total": 12,
            "done": 2,
            "partial": 1,
            "incomplete": 2,
            "failed": 1,
            "stopped": 1,
            "unavailable": 1,
            "not_run": 3,
            "unknown": 1,
        }
    )
    assert "private" not in json.dumps([summary, list(rows.values())])


@pytest.mark.parametrize(
    "entry",
    [
        None,
        "legacy",
        [],
        {},
        {"available": True},
        {"complete": True},
        {"available": 1, "complete": True},
        {**_DONE, "failed": "false"},
        {**_DONE, "partial": None},
    ],
)
def test_unusable_results_cannot_count_as_done(entry) -> None:
    scan = _round(engines={"a": entry}, plan={"test_classes": ["a"]})
    rows, summary = summarize([scan])
    assert rows[scan.id]["unknown"] == 1
    assert summary["checks"]["done"] == 0
    assert summary["rounds"]["partial"] == 1


def test_completed_status_alone_cannot_establish_a_complete_result() -> None:
    missing = _round(plan={"test_classes": ["missing", None, ""]})
    malformed = _round(plan={"test_classes": "wrong"}, engines=[])
    reason = _round(engines={"a": _DONE}, partial_reason="some results unavailable")
    old = _round(engines={"old": _DONE}, partial_reason="  ")
    rows, summary = summarize([missing, malformed, reason, old])
    assert rows[missing.id]["not_run"] == 1
    assert rows[malformed.id]["total"] == 0
    assert summary["checks"]["done"] == 2
    assert summary["rounds"]["partial"] == 3
    assert summary["rounds"]["completed"] == 1


def test_only_terminal_rounds_contribute_checks_and_times() -> None:
    scans = [
        _round(
            status,
            engines={"a": _DONE},
            started_at=_START,
            finished_at=_START + timedelta(seconds=3),
        )
        for status in ScanStatus
    ]
    rows, summary = summarize(scans)
    assert summary["rounds"] == {
        "total": len(ScanStatus),
        "completed": 1,
        "partial": 0,
        "failed": 1,
        "stopped": 2,
        "blocked": 1,
        "rejected": 1,
        "waiting": 5,
    }
    assert len(rows) == summary["checks"]["total"] == summary["timing"]["samples"] == 6
    assert all(scan.id not in rows for scan in scans if scan.status == ScanStatus.RUNNING)


def test_timing_separates_missing_invalid_and_unstarted_records() -> None:
    offset = timezone(timedelta(hours=7))
    scans = [
        _round(started_at=_START, finished_at=(_START + timedelta(seconds=n)).astimezone(offset))
        for n in (8, 0, 0.25, 1.5)
    ]
    scans.extend(
        [
            _round(ScanStatus.BLOCKED),
            _round(ScanStatus.REJECTED, finished_at=_START),
            _round(ScanStatus.BLOCKED, started_at=_START),
            _round(ScanStatus.FAILED),
            _round(ScanStatus.CANCELLED, finished_at=_START),
            _round(started_at=_START, finished_at=_START - timedelta(microseconds=1)),
            _round(started_at="bad", finished_at=_START),
            _round(started_at=_START, finished_at=_START.replace(tzinfo=None)),
        ]
    )
    _, summary = summarize(scans)
    assert summary["timing"] == {
        "samples": 4,
        "missing": 3,
        "invalid": 3,
        "median_seconds": 0.875,
        "longest_seconds": 8,
    }


def test_separate_plan_flags_count_even_with_no_record():
    scan = _round(plan={"crawl": True, "model_requests": True}, engines={"a": _DONE})
    rows, summary = summarize([scan])
    assert rows[scan.id]["total"] == 3
    assert rows[scan.id]["not_run"] == 2
    assert summary["rounds"]["partial"] == 1
