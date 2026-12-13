"""Count saved round outcomes. These counts measure the records, never test coverage."""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from statistics import median
from typing import TYPE_CHECKING, Any

from app.enums import TERMINAL_SCAN_STATUSES, ScanStatus

if TYPE_CHECKING:
    from app.models import Scan

_ROUNDS = ("total", "completed", "partial", "failed", "stopped", "blocked", "rejected", "waiting")
_CHECKS = (
    "total",
    "done",
    "partial",
    "incomplete",
    "failed",
    "stopped",
    "unavailable",
    "not_run",
    "unknown",
)


def check_state(entry: object) -> str:
    """An explicit negative result stands even if an older record lacks 'complete'."""
    if not isinstance(entry, dict):
        return "unknown"
    for flag in ("available", "failed", "partial", "complete"):
        if flag in entry and not isinstance(entry[flag], bool):
            return "unknown"
    if entry.get("available") is False:
        return "unavailable"
    if entry.get("failed"):
        return "failed"
    if entry.get("partial"):
        return "partial"
    if entry.get("complete") is False:
        # Only these two prefixes carry a state. Never return a detail or a check name.
        detail = entry.get("detail")
        if isinstance(detail, str):
            if re.match(r"^not run\b", detail.lstrip(), re.IGNORECASE):
                return "not_run"
            if re.match(r"^stopped\b", detail.lstrip(), re.IGNORECASE):
                return "stopped"
        return "incomplete"
    if entry.get("available") and entry.get("complete"):
        return "done"
    return "unknown"


def _checks(scan: Scan) -> dict[str, int]:
    # Historical records can have only the original list, only saved results,
    # or both. A check named in several places still counts once per round.
    plan = scan.plan if isinstance(scan.plan, dict) else {}
    entries = scan.engines if isinstance(scan.engines, dict) else {}
    names = {key for key in entries if isinstance(key, str) and key.strip()}
    for key in ("crawl", "model_requests"):
        if plan.get(key) is True:
            names.add(key)
    for source in (scan.test_classes, plan.get("test_classes"), plan.get("destructive_classes")):
        if isinstance(source, list):
            names.update(key for key in source if isinstance(key, str) and key.strip())
    counts = dict.fromkeys(_CHECKS, 0)
    counts["total"] = len(names)
    for name in names:
        state = check_state(entries[name]) if name in entries else "not_run"
        counts[state] += 1
    return counts


def _timing(terminal: list[Scan]) -> dict[str, int | float | None]:
    durations: list[float] = []
    missing = invalid = 0
    for scan in terminal:
        start, end = scan.started_at, scan.finished_at
        if any(t is not None and not isinstance(t, datetime) for t in (start, end)):
            invalid += 1
            continue
        if start is None or end is None:
            if start is not None or scan.status not in (ScanStatus.REJECTED, ScanStatus.BLOCKED):
                missing += 1
            continue
        try:
            # Compare instants across clock changes. Mixed naive and aware
            # timestamps have no unambiguous duration.
            if start.tzinfo is not None and end.tzinfo is not None:
                start, end = start.astimezone(UTC), end.astimezone(UTC)
            seconds = (end - start).total_seconds()
        except (TypeError, ValueError, OverflowError):
            invalid += 1
            continue
        if seconds < 0:
            invalid += 1
        else:
            durations.append(seconds)
    return {
        "samples": len(durations),
        "missing": missing,
        "invalid": invalid,
        "median_seconds": median(durations) if durations else None,
        "longest_seconds": max(durations, default=None),
    }


def summarize(scans: list[Scan]) -> tuple[dict[uuid.UUID, dict[str, int]], dict[str, Any]]:
    """Count each saved round once. Only terminal rounds contribute checks and times."""
    rows: dict[uuid.UUID, dict[str, int]] = {}
    rounds = dict.fromkeys(_ROUNDS, 0)
    checks = dict.fromkeys(_CHECKS, 0)
    terminal: list[Scan] = []
    for scan in {s.id: s for s in scans}.values():
        rounds["total"] += 1
        if scan.status not in TERMINAL_SCAN_STATUSES:
            rounds["waiting"] += 1
            continue
        terminal.append(scan)
        counts = rows[scan.id] = _checks(scan)
        for state, count in counts.items():
            checks[state] += count
        if scan.status == ScanStatus.COMPLETED:
            # With no recorded checks we cannot establish a complete result.
            reason = (scan.partial_reason or "").strip()
            partial = reason or not counts["total"] or counts["done"] != counts["total"]
            rounds["partial" if partial else "completed"] += 1
        elif scan.status in (ScanStatus.KILLED, ScanStatus.CANCELLED):
            rounds["stopped"] += 1
        else:
            rounds[scan.status] += 1
    return rows, {"rounds": rounds, "checks": checks, "timing": _timing(terminal)}
