"""Facts about the target: what a scan learned, kept for what comes next.

A check that sees the target runs MySQL files a finding, or does not, and the
knowledge is gone: the next check guesses again, the next round starts from
nothing, and the report cannot say what led to what. A tester keeps notes.

A :class:`Fact` is one line of those notes: what kind of thing it is, what
it is, where it was seen. It is written by a check or a tactic at the moment
it sees it (app/scanning/tactics.py hands them over as it runs), kept for
the run, and stored with the target when the run ends (``target_facts``),
with the scan that first saw it and the one that saw it last.

    technology   a server, a framework, a template engine, a system
    database     the database an error named, or one that answered to its
                 own functions
    filter       something in front of the application that refuses a value
    reflects     a value is written back, and where (text, attribute, script)
    evaluates    a value is run: a template's syntax, a query operator
    redirects    a value decides where a visitor is sent
    endpoint     an address a script named that answered
    credential   a credential-shaped string in a script or a file: its kind
                 and where it stands — never the value
    proof        a fact read to show impact (app/scanning/proof.py)
    storage      a bucket or a container of a storage service that the
                 target's pages or scripts name (app/scanning/storage_names.py)

A value is what a person may read on a screen: it is masked by the run's
scrubber before it is stored, a credential is its kind and its place only,
and nothing here is a secret of the target's.

They are read by the follow-ups (app/scanning/followups.py), by the round
designer through what a round leaves behind, and by a person
(``GET /targets/{id}/facts``).
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

TECHNOLOGY = "technology"
DATABASE = "database"
FILTER = "filter"
REFLECTS = "reflects"
EVALUATES = "evaluates"
REDIRECTS = "redirects"
ENDPOINT = "endpoint"
CREDENTIAL = "credential"
PROOF = "proof"
STORAGE = "storage"
KINDS = (
    TECHNOLOGY, DATABASE, FILTER, REFLECTS, EVALUATES, REDIRECTS, ENDPOINT, CREDENTIAL, PROOF,
    STORAGE,
)  # fmt: skip

MAX_VALUE = 300
MAX_PLACE = 400
# Facts one run keeps, and one target holds.
MAX_PER_RUN = 300
MAX_PER_TARGET = 2000


@dataclass(frozen=True)
class Fact:
    kind: str
    value: str
    # Where it was seen: "GET /orders/{n} (cookie currency)"; "" for a fact
    # about the target as a whole.
    place: str = ""
    # The check or tactic that saw it.
    by: str = ""

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.kind, self.value, self.place)


class Notes:
    """The facts of one run, each kept once, in the order they were seen."""

    def __init__(self) -> None:
        self._kept: dict[tuple[str, str, str], Fact] = {}

    def add(self, kind: str, value: str, place: str = "", by: str = "") -> bool:
        value, place = (value or "").strip()[:MAX_VALUE], (place or "").strip()[:MAX_PLACE]
        if kind not in KINDS or not value or len(self._kept) >= MAX_PER_RUN:
            return False
        fact = Fact(kind, value, place, by[:80])
        if fact.key in self._kept:
            return False
        self._kept[fact.key] = fact
        return True

    def take(self, learned: Iterable[Any]) -> int:
        """Facts as a tactic hands them over (``tactics.Fact``: its place is
        a place's key)."""
        added = 0
        for f in learned:
            at = getattr(f, "at", None) or ("", "", "", "")
            where = ""
            if any(at):
                method, path, kind, name = at
                where = f"{method} {path} ({kind} {name})".strip()
            added += self.add(f.kind, f.value, where, getattr(f, "by", ""))
        return added

    def of(self, kind: str) -> list[Fact]:
        return [f for f in self._kept.values() if f.kind == kind]

    def known(self, kind: str) -> str:
        found = self.of(kind)
        return found[-1].value if found else ""

    def __iter__(self):
        return iter(self._kept.values())

    def __len__(self) -> int:
        return len(self._kept)

    def document(self, masked: Callable[[str], str] | None = None) -> list[dict[str, str]]:
        """The run's facts as they are stored: masked."""
        mask = masked or (lambda text: text)
        return [
            {"kind": f.kind, "value": mask(f.value), "place": mask(f.place), "by": f.by}
            for f in self._kept.values()
        ]


def store(db: Session, target_id: uuid.UUID, scan_id: uuid.UUID, document: list[dict]) -> int:
    """Keep a run's facts with its target: one that was known is seen again
    (its last scan and time move), one that is new is added. Returns how
    many are new. Never the reason a scan's results are lost: the caller
    commits, and a fact that cannot be stored is left out."""
    from app.models import TargetFact

    now = datetime.now(UTC)
    known = {
        (row.kind, row.value, row.place): row
        for row in db.scalars(select(TargetFact).where(TargetFact.target_id == target_id))
    }
    added = 0
    for item in document[:MAX_PER_RUN]:
        if not isinstance(item, dict) or item.get("kind") not in KINDS:
            continue
        key = (
            str(item["kind"]),
            str(item.get("value") or "")[:MAX_VALUE],
            str(item.get("place") or "")[:MAX_PLACE],
        )
        if not key[1]:
            continue
        row = known.get(key)
        if row is not None:
            row.last_scan_id, row.last_seen_at = scan_id, now
            continue
        if len(known) >= MAX_PER_TARGET:
            break
        row = TargetFact(
            target_id=target_id,
            kind=key[0],
            value=key[1],
            place=key[2],
            seen_by=str(item.get("by") or "")[:80],
            first_scan_id=scan_id,
            last_scan_id=scan_id,
            first_seen_at=now,
            last_seen_at=now,
        )
        db.add(row)
        known[key] = row
        added += 1
    return added


def of_target(db: Session, target_id: uuid.UUID) -> list[Any]:
    """What is known of a target, the latest seen first."""
    from app.models import TargetFact

    return list(
        db.scalars(
            select(TargetFact)
            .where(TargetFact.target_id == target_id)
            .order_by(TargetFact.last_seen_at.desc(), TargetFact.kind, TargetFact.value)
        )
    )
