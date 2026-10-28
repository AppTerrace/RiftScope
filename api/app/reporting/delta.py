"""Delta report: diff the current findings against a prior report's snapshot."""

from __future__ import annotations

from app import triage
from app.enums import FindingStatus
from app.reporting.dataset import RESOLVED_STATUSES


def build_snapshot(dataset: dict) -> dict:
    """The state we store on a report so a later delta can diff against it."""
    return {
        f["id"]: {
            "status": f["status"],
            "severity": f["severity"],
            "priority": f["priority"],
            "title": f["title"],
        }
        for f in dataset["findings"]
    }


def compute_delta(dataset: dict, base_snapshot: dict) -> dict:
    cur = {f["id"]: f for f in dataset["findings"]}
    new: list[dict] = []
    newly_resolved: list[dict] = []
    newly_accepted: list[dict] = []
    reopened: list[dict] = []
    still_open: list[dict] = []

    for fid, f in cur.items():
        base = base_snapshot.get(fid)
        status = FindingStatus(f["status"])
        if base is None:
            new.append(f)
            continue
        base_status = FindingStatus(base["status"])
        was_active = triage.is_active(base_status)
        now_active = triage.is_active(status)
        if was_active and status in RESOLVED_STATUSES:
            newly_resolved.append(f)
        elif base_status != FindingStatus.RISK_ACCEPTED and status == FindingStatus.RISK_ACCEPTED:
            newly_accepted.append(f)
        elif not was_active and now_active:
            reopened.append(f)
        elif now_active:
            still_open.append(f)

    # Active last time and still open, but the latest scan no longer reports them.
    no_longer_observed = [
        f
        for f in dataset.get("not_observed", [])
        if f["id"] in base_snapshot
        and triage.is_active(FindingStatus(base_snapshot[f["id"]]["status"]))
    ]

    counts = {
        "new": len(new),
        "no_longer_observed": len(no_longer_observed),
        "newly_resolved": len(newly_resolved),
        "newly_accepted": len(newly_accepted),
        "reopened": len(reopened),
        "still_open": len(still_open),
    }
    return {
        "new": new,
        "newly_resolved": newly_resolved,
        "newly_accepted": newly_accepted,
        "reopened": reopened,
        "still_open": still_open,
        "no_longer_observed": no_longer_observed,
        "counts": counts,
        "net_change": len(new) + len(reopened) - len(newly_resolved) - len(newly_accepted),
    }
