"""What each stage of a running scan found, kept as the stage ends.

A run's findings were in the memory of the process running it until one write
at its end. A scan worker that was killed at minute 55 of an hour took every
one of them with it, and the scan read "failed, 0 findings".

So a run writes what a stage found as the stage ends — one row a stage, in a
transaction of its own, the way the request log is written. The findings are
as the store takes them: fitted to the scan's profile, masked with the run's
mask, their proof cut to size. Nothing here decides anything about them; they
are not yet folded with one another, and no finding row exists for them.

- A run that ends as it should stores its findings as it always did and
  clears its rows with that same write.
- A run that did not get to that write — its executor gone, its process
  killed, its own store failed — is closed out by whoever notices, with what
  the rows hold (``runner.salvage``): the same fold, the same store.

What a checkpoint does not hold: a picture the scan's browser took (bytes,
and large), and whatever the stage that was at work when the run ended had
found so far. A crash costs that one stage.
"""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import Callable
from datetime import datetime
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app import atrest
from app.enums import Confidence, ScanEngine, Severity
from app.models import ScanCheckpoint
from app.scanning.normalize import NormalizedFinding

log = logging.getLogger("riftscope.scan")

# The fields of a finding that are text as they stand.
_TEXT = (
    "fingerprint",
    "title",
    "description",
    "cwe",
    "owasp_category",
    "cvss_vector",
    "endpoint",
    "param",
    "evidence",
    "test_class",
    "cve",
    "remediation",
)


def _proof_out(record: dict[str, Any]) -> dict[str, Any]:
    """A proof record as JSON holds it: the time it was sent is a datetime in
    the run and text in a checkpoint."""
    sent = record.get("sent_at")
    return {**record, "sent_at": sent.isoformat()} if isinstance(sent, datetime) else dict(record)


def _proof_in(record: dict[str, Any]) -> dict[str, Any]:
    """The same record as the store takes it. A time that cannot be read is
    left out: the record is then stored as one whose send time is not known."""
    sent = record.get("sent_at")
    if not isinstance(sent, str):
        return record
    try:
        return {**record, "sent_at": datetime.fromisoformat(sent)}
    except ValueError:
        return {**record, "sent_at": None}


def _proof_records(held: Any) -> list[Any]:
    """The proof records of a checkpoint row: encrypted in one value, or a
    list as rows written before that hold them. What cannot be read is left
    out, and the finding is kept without its proof."""
    if isinstance(held, list):
        return held
    if not isinstance(held, str):
        return []
    try:
        records = json.loads(atrest.decrypt_text(held))
    except ValueError:
        return []
    return records if isinstance(records, list) else []


def to_json(n: NormalizedFinding) -> dict[str, Any]:
    """One finding as a checkpoint row holds it."""
    out: dict[str, Any] = {name: getattr(n, name) for name in _TEXT}
    out["severity"] = n.severity.value
    out["confidence"] = n.confidence.value
    out["engine"] = n.engine.value
    out["cvss_score"] = float(n.cvss_score)
    out["references"] = [str(r) for r in n.references]
    # The proof is requests and answers: encrypted here as it is in the rows
    # it ends up in (app/atrest.py), one value for the finding's records.
    proof = [_proof_out(p) for p in n.proof]
    out["proof"] = atrest.encrypt_text(json.dumps(proof, ensure_ascii=False)) if proof else []
    # ``extra`` carries the catalog function a Focus finding traces to (a UUID).
    out["extra"] = {k: str(v) if isinstance(v, uuid.UUID) else v for k, v in n.extra.items()}
    return out


def from_json(item: dict[str, Any]) -> NormalizedFinding:
    """The finding a checkpoint row holds, as the store takes it. Raises on a
    row that is not one (the caller leaves that finding out and says so)."""
    extra = dict(item.get("extra") or {})
    if extra.get("catalog_function_id"):
        extra["catalog_function_id"] = uuid.UUID(str(extra["catalog_function_id"]))

    def text(name: str) -> str:
        return str(item.get(name) or "")

    return NormalizedFinding(
        fingerprint=text("fingerprint"),
        title=text("title"),
        description=text("description"),
        cwe=text("cwe"),
        owasp_category=text("owasp_category"),
        cvss_vector=text("cvss_vector"),
        endpoint=text("endpoint"),
        param=text("param"),
        evidence=text("evidence"),
        test_class=text("test_class"),
        cve=text("cve"),
        remediation=text("remediation"),
        severity=Severity(item["severity"]),
        confidence=Confidence(item["confidence"]),
        engine=ScanEngine(item["engine"]),
        cvss_score=float(item.get("cvss_score") or 0.0),
        references=[str(r) for r in item.get("references") or []],
        extra=extra,
        proof=[_proof_in(p) for p in _proof_records(item.get("proof")) if isinstance(p, dict)],
    )


class Writer:
    """Writes one run's checkpoints, each in its own short transaction.

    ``write`` is how a row is stored (it gets the row; it commits). A failure
    to write one is logged and nothing else: a checkpoint is a safety net, and
    must never be why a scan broke."""

    def __init__(
        self,
        scan_id: uuid.UUID,
        write: Callable[[ScanCheckpoint], None],
        *,
        authenticated: bool = False,
    ) -> None:
        self.scan_id = scan_id
        self._write = write
        self.authenticated = authenticated
        self.seq = 0
        self.kept = 0

    def __call__(self, stage: str, findings: list[NormalizedFinding]) -> None:
        if not findings:
            return
        self.seq += 1
        try:
            self._write(
                ScanCheckpoint(
                    scan_id=self.scan_id,
                    seq=self.seq,
                    stage=stage[:64],
                    authenticated=self.authenticated,
                    findings=[to_json(n) for n in findings],
                )
            )
            self.kept += len(findings)
        except Exception:
            log.exception("could not checkpoint stage %s of scan %s", stage, self.scan_id)


def live_writer(sessionmaker) -> tuple[Callable[[ScanCheckpoint], None], Callable[[], None]]:
    """A ``write`` that commits each row in a session of its own, apart from
    the run's transaction (which is open, or long detached, while the run is
    at work). Returns (write, close)."""
    db = sessionmaker()

    def write(row: ScanCheckpoint) -> None:
        try:
            db.add(row)
            db.commit()
        except Exception:
            db.rollback()
            raise

    return write, db.close


class Kept:
    """What a scan's checkpoints hold: its findings in the order they were
    found, the stages they came from, whether the run carried a session, and
    how many rows could not be read."""

    def __init__(self) -> None:
        self.findings: list[NormalizedFinding] = []
        self.stages: list[str] = []
        self.authenticated = False
        self.unreadable = 0


def load(db: Session, scan_id: uuid.UUID) -> Kept:
    kept = Kept()
    rows = db.scalars(
        select(ScanCheckpoint).where(ScanCheckpoint.scan_id == scan_id).order_by(ScanCheckpoint.seq)
    ).all()
    for row in rows:
        kept.authenticated = kept.authenticated or bool(row.authenticated)
        if row.stage and row.stage not in kept.stages:
            kept.stages.append(row.stage)
        for item in row.findings or []:
            try:
                kept.findings.append(from_json(item))
            except (KeyError, TypeError, ValueError):
                kept.unreadable += 1
    return kept


def clear(db: Session, scan_id: uuid.UUID) -> None:
    """Take a scan's checkpoints away: its findings are stored, or it never
    will store any. Does not commit."""
    db.execute(delete(ScanCheckpoint).where(ScanCheckpoint.scan_id == scan_id))
