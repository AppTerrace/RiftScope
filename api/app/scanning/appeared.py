"""Something new appeared: what a completed scan saw that the target's
earlier scans had not.

A scan's change summary (app/scanning/changes.py) is about findings. This is
about what is *there*: a host that answers now and did not, a port that is
open now and was not, a call the pages make now and did not. It is read from
what each scan kept of itself (app/assets/snapshot.py), so it sends nothing
and asks nothing of a target.

What it is compared with
------------------------

Not the one scan before. A retest, a narrower profile or a run that was cut
short saw less, and everything the next full scan saw would read as new. The
scan is compared with what the target's last :data:`LOOK_BACK` completed
scans saw **together**, retests left out; a kind of thing none of them looked
for is not compared, and is named so. A target's first completed scan has
nothing to be compared with and says nothing: everything it found is new.

When it is worked out
---------------------

After the run is committed, as a finish hook (app/scanning/dispatch.py), not
inside the change summary: the open ports are read from the scan's request
log, and the last rows of that log are written after the runner returns.

What is kept is a part of the scan's summary, ``summary["appeared"]``::

    {"compared_scans": 3,
     "counts": {"hosts": 1, "ports": 2, "functions": 0},
     "hosts": ["10.20.30.5"], "ports": ["10.20.30.5:8080/tcp", …],
     "functions": [],
     "not_compared": ["functions"]}

Each list holds up to :data:`LISTED` names; the counts carry the totals.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.assets.snapshot import KINDS, AssetSnapshot, assets_as_of_scan, new_assets
from app.enums import ScanStatus
from app.models import Scan

# How many of the target's earlier completed scans are read together.
LOOK_BACK = 10
# Names kept of each kind; the count says how many there were.
LISTED = 50
_NAME = 200


def _is_retest(scan: Scan) -> bool:
    return bool((scan.plan or {}).get("retest_of"))


def earlier_scans(db: Session, scan: Scan) -> list[Scan]:
    """The target's completed scans before this one, newest first, retests
    left out, at most :data:`LOOK_BACK`."""
    rows = db.scalars(
        select(Scan)
        .where(
            Scan.target_id == scan.target_id,
            Scan.status == ScanStatus.COMPLETED,
            Scan.id != scan.id,
        )
        .order_by(Scan.finished_at.desc().nulls_last(), Scan.created_at.desc())
        # Retests are filtered here and not in the query: a target has few
        # scans, and the plan is a document.
        .limit(LOOK_BACK * 3)
    )
    return [s for s in rows if not _is_retest(s)][:LOOK_BACK]


def _together(scan: Scan, snapshots: list[AssetSnapshot]) -> AssetSnapshot:
    """What several scans saw, as one: a kind any of them looked for was
    looked for."""
    return AssetSnapshot(
        scan_id=scan.id,
        hosts=frozenset().union(*(s.hosts for s in snapshots)),
        ports=frozenset().union(*(s.ports for s in snapshots)),
        functions=frozenset().union(*(s.functions for s in snapshots)),
        looked_for=frozenset().union(*(s.looked_for for s in snapshots)),
    )


def _name(key: str) -> str:
    """A snapshot key without its kind: ``port:10.0.0.5:22/tcp`` is shown as
    ``10.0.0.5:22/tcp``."""
    return key.split(":", 1)[-1][:_NAME]


def compare(db: Session, scan: Scan) -> dict[str, Any] | None:
    """What ``scan`` saw that the target's earlier scans had not, or None
    where there is nothing to say: the scan did not complete, is a retest,
    or is the target's first."""
    if scan.status != ScanStatus.COMPLETED or _is_retest(scan):
        return None
    earlier = earlier_scans(db, scan)
    if not earlier:
        return None
    before = _together(scan, [assets_as_of_scan(db, s) for s in earlier])
    new = new_assets(assets_as_of_scan(db, scan), before)
    out: dict[str, Any] = {
        "compared_scans": len(earlier),
        "counts": {kind: len(new[kind]) for kind in KINDS},
        "not_compared": list(new["not_compared"]),
    }
    for kind in KINDS:
        out[kind] = [_name(key) for key in new[kind][:LISTED]]
    return out


def total(appeared: object) -> int:
    """How many things a stored comparison says appeared."""
    counts = appeared.get("counts") if isinstance(appeared, dict) else None
    if not isinstance(counts, dict):
        return 0
    return sum(n for kind in KINDS if isinstance(n := counts.get(kind), int) and n > 0)


def note(db: Session, scan: Scan) -> dict[str, Any] | None:
    """Work the comparison out, keep it with the scan's summary and tell the
    notification channels when something appeared. The caller commits."""
    appeared = compare(db, scan)
    if appeared is None:
        return None
    # Kept with the change summary where the run has one (a run whose summary
    # could not be made has none, and its readers expect a whole one). A new
    # document, so the change to the column is seen and saved.
    if isinstance(scan.summary, dict):
        scan.summary = {**scan.summary, "appeared": appeared}
        db.flush()
    if total(appeared) > 0:
        from app import notify

        notify.assets_appeared(db, scan, appeared)
    return appeared
