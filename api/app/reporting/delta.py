"""Delta report: diff the current findings against a prior report's snapshot.

A finding is *open* in a report when its status is active and the report lists
it in its body (``dataset["findings"]``): a finding the latest scan no longer
reports is set aside under ``not_observed`` and is not counted as open.

The net change is simply open-now minus open-then. Every finding that moved
across that line lands in exactly one group, so the groups always add up:

    net_change = new + reopened
                 - newly_resolved - newly_accepted - closed_other
                 - no_longer_observed - removed - now_leads

A lead (``dataset["leads"]``) is in no report's body, so it is not open in
this sense. A finding an earlier report counted as open and this one lists as
a lead — a report made before leads were set apart — is under ``now_leads``.
"""

from __future__ import annotations

from app import triage
from app.enums import FindingStatus
from app.reporting.dataset import RESOLVED_STATUSES

# Groups that explain the net change, in reading order: into the open set, then
# out of it. ``still_open`` and ``other_changes`` do not move the count.
INTO_OPEN = ("new", "reopened")
OUT_OF_OPEN = ("newly_resolved", "newly_accepted", "closed_other", "no_longer_observed")
GROUPS = (*INTO_OPEN, *OUT_OF_OPEN, "other_changes", "still_open")

# (i18n key, group) in the order the human reports show them. The first six are
# the ones that add up to the net change.
LABELLED_GROUPS = (
    ("delta.new", "new"),
    ("delta.reopened", "reopened"),
    ("delta.resolved", "newly_resolved"),
    ("delta.accepted", "newly_accepted"),
    ("delta.closed_other", "closed_other"),
    ("delta.no_longer_observed", "no_longer_observed"),
    ("delta.other_changes", "other_changes"),
    ("delta.still_open", "still_open"),
)


# The one key of a snapshot that is not a finding's id: what held the report
# back from release when it was generated (app/reporting/release.py).
GATE = "_gate"
# How many references of each kind a snapshot keeps; the counts are whole.
_GATE_REFS = 50


def build_snapshot(dataset: dict) -> dict:
    """The state we store on a report so a later delta can diff against it,
    and what a release is decided on: which findings of its body nobody had
    signed off, or had nothing behind them, when it was generated."""
    snapshot: dict = {
        f["id"]: {
            "status": f["status"],
            "severity": f["severity"],
            "priority": f["priority"],
            "title": f["title"],
            # Lets a later delta for some of the targets pick out their part.
            "target_id": f.get("target_id"),
            "awaiting": f.get("awaiting", ""),
        }
        for f in dataset["findings"]
    }
    body = [*dataset["findings"], *dataset.get("not_observed", [])]
    held: dict[str, list[str]] = {"sign_off": [], "evidence": []}
    for f in body:
        if f.get("awaiting") in held:
            held[f["awaiting"]].append(str(f.get("ref") or f["id"]))
    snapshot[GATE] = {
        "v": 1,
        "sign_off": len(held["sign_off"]),
        "evidence": len(held["evidence"]),
        "sign_off_refs": held["sign_off"][:_GATE_REFS],
        "evidence_refs": held["evidence"][:_GATE_REFS],
        # The findings the report prints outside its body's own entries
        # above: those not observed again, and the leads. What a person
        # wrote on them is printed too, and is read before a release
        # (app/reporting/wording.py).
        "printed": [
            str(f["id"]) for f in (*dataset.get("not_observed", []), *dataset.get("leads", []))
        ],
    }
    return snapshot


def printed_of(snapshot: dict | None) -> list[str]:
    """The ids of every finding a report prints: the entries of its snapshot
    and those its gate record lists beside them."""
    ids = [str(key) for key in (snapshot or {}) if key != GATE]
    gate = gate_of(snapshot)
    also = gate.get("printed") if gate else None
    if isinstance(also, list):
        ids += [str(i) for i in also if str(i) not in set(ids)]
    return ids


def gate_of(snapshot: dict | None) -> dict | None:
    """What held a report back when it was generated, from its snapshot;
    ``None`` for a report generated before that was recorded."""
    gate = (snapshot or {}).get(GATE)
    return gate if isinstance(gate, dict) and gate.get("v") == 1 else None


def restrict_snapshot(snapshot: dict, target_ids: set[str], target_of: dict[str, str]) -> dict:
    """The part of a stored snapshot that belongs to the given targets.

    Snapshots written before reports could be narrowed carry no ``target_id``;
    for those ``target_of`` (finding id -> target id, from the findings still on
    record) says where a finding belongs."""
    kept = {}
    for fid, entry in snapshot.items():
        if fid == GATE:
            continue
        tid = entry.get("target_id") if isinstance(entry, dict) else None
        if (tid or target_of.get(fid)) in target_ids:
            kept[fid] = entry
    return kept


def _status(value: object) -> FindingStatus | None:
    try:
        return FindingStatus(value) if isinstance(value, str) else None
    except ValueError:
        return None


def _base_status(base_snapshot: dict, fid: str) -> FindingStatus | None:
    entry = base_snapshot.get(fid)
    return _status(entry.get("status")) if isinstance(entry, dict) else None


def compute_delta(dataset: dict, base_snapshot: dict) -> dict:
    observed = {f["id"]: f for f in dataset["findings"]}
    unobserved = {f["id"]: f for f in dataset.get("not_observed", [])}
    groups: dict[str, list[dict]] = {name: [] for name in GROUPS}

    for fid, f in observed.items():
        status = _status(f["status"])
        base = _base_status(base_snapshot, fid)
        now_open = status is not None and triage.is_active(status)
        was_open = base is not None and triage.is_active(base)
        if now_open:
            if was_open:
                groups["still_open"].append(f)
            elif base is None:
                groups["new"].append(f)  # first reported since the base, and open
            else:
                groups["reopened"].append(f)  # closed in the base, open again
        elif was_open:
            if status in RESOLVED_STATUSES:
                groups["newly_resolved"].append(f)
            elif status == FindingStatus.RISK_ACCEPTED:
                groups["newly_accepted"].append(f)
            else:
                groups["closed_other"].append(f)  # false positive, or closed some other way
        elif base != status:
            # Never counted as open on either side: first reported and already
            # closed, or closed then and closed differently now.
            groups["other_changes"].append(f)

    # Still open by status, but the latest scan no longer reports them.
    for fid, f in unobserved.items():
        base = _base_status(base_snapshot, fid)
        if base is None:
            continue  # in neither report's body: nothing changed
        if triage.is_active(base):
            groups["no_longer_observed"].append(f)
        else:
            groups["other_changes"].append(f)

    # Open in the base and listed as a lead now.
    leads = {f["id"]: f for f in dataset.get("leads", [])}
    now_leads = [
        leads[fid]
        for fid in base_snapshot
        if fid in leads
        and (base := _base_status(base_snapshot, fid)) is not None
        and triage.is_active(base)
    ]

    # Open in the base and no longer on record at all. Findings are not normally
    # deleted, but the numbers must still add up if one is.
    removed = [
        {"id": fid, **{k: entry.get(k) for k in ("title", "severity", "priority", "status")}}
        for fid, entry in base_snapshot.items()
        if fid not in observed
        and fid not in unobserved
        and fid not in leads
        and (base := _base_status(base_snapshot, fid)) is not None
        and triage.is_active(base)
    ]

    open_now = len(groups["still_open"]) + sum(len(groups[g]) for g in INTO_OPEN)
    open_base = sum(
        1
        for fid in base_snapshot
        if (base := _base_status(base_snapshot, fid)) is not None and triage.is_active(base)
    )
    counts = {name: len(items) for name, items in groups.items()}
    counts["removed"] = len(removed)
    counts["now_leads"] = len(now_leads)
    return {
        **groups,
        "removed": removed,
        "now_leads": now_leads,
        "counts": counts,
        "open_base": open_base,
        "open_now": open_now,
        "net_change": open_now - open_base,
    }


def left_the_body(delta: dict) -> list[tuple[str, list[dict]]]:
    """Findings open in the base that are in neither list of this report: (the
    i18n key of the sentence that says so, the findings). They are counted
    with the other closures, so that the groups add up to the net change."""
    return [
        (key, items)
        for key, items in (
            ("delta.removed", delta.get("removed", [])),
            ("delta.now_leads", delta.get("now_leads", [])),
        )
        if items
    ]
