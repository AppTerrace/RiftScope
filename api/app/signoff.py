"""Evidence state and sign-off of a finding (docs/adr/0013-evidence-gate.md).

Two things are recorded on a finding, beside its status:

- **what stands behind it** (``evidence_state``): ``recorded`` where a request
  and its answer, a screenshot or a file a person attached is stored for it;
  ``described`` where there is only text — what the engine noted, or the
  steps a person wrote; ``none``;
- **who vouched for it** (``signed_off_by``, ``signed_off_at``): a person,
  signed in. An API token cannot sign a finding off, and neither can a model.

A report's body takes a finding with both. A draft shows the others, marked;
a report that has one is not released (app/reporting/release.py).

Signing off is its own act and not a status. Confirming a finding signs it
off; so does writing one by hand with evidence. The sign-off stays while the
finding is assigned, fixed, retested, closed and reopened, and is withdrawn
when a person takes the confirmation back or the finding is marked false.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from datetime import UTC, datetime

from fastapi import Request
from sqlalchemy import text
from sqlalchemy.orm import Session

from app import api_tokens
from app.enums import FindingStatus
from app.models import Finding, User

RECORDED, DESCRIBED, NONE = "recorded", "described", "none"

# Where a sign-off came from: given in the product by a person, or read from
# the audit log by migration 0084 for a finding confirmed before it.
PERSON, MIGRATION = "person", "migration"

# Why a finding in a report's body holds the report back.
NO_EVIDENCE, NO_SIGN_OFF = "evidence", "sign_off"

# The evidence state of finding ``f``, from what is stored. What a retest
# kept, and a file attached to a retest, is evidence of the retest — which
# may be that the finding was not seen again — not of the finding. A client's
# signed acceptance of the risk is not evidence of the finding either.
STATE_SQL = """
CASE
  WHEN EXISTS (SELECT 1 FROM finding_exchanges e
               WHERE e.finding_id = f.id AND e.role <> 'retest')
    OR EXISTS (SELECT 1 FROM finding_screenshots s WHERE s.finding_id = f.id)
    OR EXISTS (SELECT 1 FROM finding_attachments a
               WHERE a.finding_id = f.id AND a.retest_id IS NULL
                 AND a.kind = 'evidence')
  THEN 'recorded'
  WHEN btrim(f.evidence) <> '' OR btrim(f.steps_to_reproduce) <> '' THEN 'described'
  ELSE 'none'
END
"""

_REFRESH = text(
    f"UPDATE findings f SET evidence_state = {STATE_SQL} "  # noqa: S608 - constant text
    f"WHERE f.id = ANY(:ids) AND f.evidence_state IS DISTINCT FROM ({STATE_SQL}) "
    "RETURNING f.id"
)
_STATES = text(
    f"SELECT f.id, {STATE_SQL} FROM findings f WHERE f.project_id = ANY(:projects)"  # noqa: S608
)


class Refused(Exception):
    """Why a finding is not signed off, as the API says it."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


def by_person(request: Request) -> bool:
    """Whether the request was made by a signed-in person, not an API token."""
    return api_tokens.request_token(request) is None


def from_text(finding: Finding) -> str:
    """The evidence state of a finding nothing is stored for: by its text."""
    said = (finding.evidence or "").strip() or (finding.steps_to_reproduce or "").strip()
    return DESCRIBED if said else NONE


def refresh(db: Session, findings: Iterable[Finding]) -> None:
    """Read the evidence state of ``findings`` again from what is stored.
    Called wherever proof is written or removed, and before a sign-off."""
    rows = [f for f in findings if f.id is not None]
    if not rows:
        return
    db.flush()
    changed = set(db.execute(_REFRESH, {"ids": [f.id for f in rows]}).scalars())
    for f in rows:
        if f.id in changed:
            db.refresh(f, ["evidence_state"])


def refresh_ids(db: Session, ids: Iterable[uuid.UUID]) -> None:
    """As :func:`refresh`, for findings that are not loaded."""
    wanted = list(ids)
    if not wanted:
        return
    db.flush()
    db.execute(_REFRESH, {"ids": wanted})


def states(db: Session, project_id: uuid.UUID) -> dict[uuid.UUID, str]:
    """The evidence state of every finding of a project, read from what is
    stored now. What a report goes by, so that it never rests on a column
    that went stale — and reads only: building a report's data changes no
    finding and holds no lock on one."""
    return states_for_projects(db, {project_id})


def states_for_projects(db: Session, projects: set[uuid.UUID]) -> dict[uuid.UUID, str]:
    """Read the evidence behind a page of reports in one pass."""
    db.flush()
    return {row[0]: row[1] for row in db.execute(_STATES, {"projects": list(projects)})}


def sign(db: Session, finding: Finding, actor: User, *, now: datetime | None = None) -> None:
    """``actor`` vouches for ``finding``. The caller has made sure that a
    person is asking (:func:`by_person`), records it in the audit log and
    commits."""
    if finding.status == FindingStatus.FALSE_POSITIVE:
        raise Refused("A finding marked false positive is not signed off: open it again first")
    refresh(db, [finding])
    if finding.evidence_state == NONE:
        raise Refused(
            "Nothing is on record behind this finding. Attach a file or write the steps "
            "to reproduce it, then sign it off"
        )
    finding.signed_off_by = actor.id
    finding.signed_off_at = now or datetime.now(UTC)
    finding.signed_off_origin = PERSON


def withdraw(finding: Finding) -> bool:
    """Take the sign-off away: the confirmation was taken back, or the finding
    was marked false. Returns whether there was one."""
    had = finding.signed_off_at is not None
    finding.signed_off_by = None
    finding.signed_off_at = None
    finding.signed_off_origin = ""
    return had


def is_signed(finding: Finding) -> bool:
    return finding.signed_off_at is not None


def holding(status: FindingStatus | str, signed_off: bool, evidence_state: str) -> str:
    """Why a finding in a report's body holds the report back: ``"evidence"``
    (nothing is on record behind it), ``"sign_off"`` (nobody vouched for it)
    or ``""``. A finding marked false positive is listed as that and claims
    nothing."""
    if FindingStatus(status) == FindingStatus.FALSE_POSITIVE:
        return ""
    if evidence_state == NONE:
        return NO_EVIDENCE
    return "" if signed_off else NO_SIGN_OFF
