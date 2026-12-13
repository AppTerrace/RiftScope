"""The approval an engine retest runs under.

A scan sends nothing before a person has approved its plan
(app/scanning/approval.py): never an API token, and a second person where
the approval policy asks for one. The engine's own retest of a finding — its
check run again where the finding was seen (app/scanning/retest.py), one
finding or a round of them (app/retests.py) — sends requests to the target
too, and used to start at one call of anybody who may run scans, an API
token included, whatever the approval policy said.

It is held to the same rule now. What it sends is fixed by the finding (one
check, one place, a request ceiling), so there is no plan to write; what is
approved is put on record instead (:func:`approved`): the check and its
version, the impact classes its requests fall under
(app/scanning/impact.py), who asked and who approved.

  - The classes an engine retest carries are safe mode's: ``reads``,
    ``probes`` and, where the target has a login or the check asks as an
    account, ``signs_in``. A finding of a class that changes the target is
    not retested by the engine at all: its retest is a scan plan
    (app/scanning/retest_plans.py), approved like any plan.
  - **A person approves.** A person's call is their approval, where the
    policy lets one person both ask and approve. An API token's call is a
    request: it is put on record, nothing is sent, and a person's call
    for the same finding approves it.
  - **A second person, where the policy asks for one for every plan**
    (``second_approver`` = ``always``): the first person's call is the
    request, and the call of somebody else approves it. The one who asked
    cannot approve it — an API token's request counts as its owner's.

A request stands for :data:`REQUEST_STANDS`. It is kept in the audit log
and nowhere else: the log is where an approval is on record already, it is
chained, and nothing new has to be stored for something that is over once
it is approved. A round is the same with the round as the thing approved:
made by the first call, its engine part started by the approving one.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.enums import ACCOUNT_TEST_CLASSES, TargetAuthKind, TestClass
from app.models import AuditLog, Finding, RetestRound, Target, User
from app.scanning import impact
from app.scanning import settings as scan_settings

REQUEST_ACTION = "finding.retest_request"
START_ACTION = "finding.retest_start"
ROUND_START_ACTION = "retest_round.start"
ROUND_APPROVE_ACTION = "retest_round.approve"

# How long a request waits for its approval. The finding may have moved on,
# and so may the target: after this it is asked for again.
REQUEST_STANDS = timedelta(days=7)

A_PERSON = "an API token asked: a retest sends requests to the target, and a person approves that"
SECOND_PERSON = (
    "the approval policy asks for a second person: someone other than the one who asked approves it"
)


def classes_of(finding: Finding, target: Target) -> list[str]:
    """The impact classes the engine's retest of ``finding`` carries, least
    first: its check's class in a scan without the destructive authorization
    (a retest never holds it), reading, and signing in where the target has
    a login or the check asks as an account."""
    try:
        check = TestClass(finding.test_class or "")
    except ValueError:
        check = None
    signs_in = target.auth_kind != TargetAuthKind.NONE or check in ACCOUNT_TEST_CLASSES
    return impact.carried([finding.test_class or ""], keys=False, signs_in=signs_in)


def second_person_asked(db: Session) -> bool:
    """Whether the approval policy asks for a second person for a plan that
    holds no destructive class, which is what an engine retest is."""
    return scan_settings.load(db).needs_second_approver(destructive=False)


@dataclass(frozen=True)
class Request:
    """A retest asked for and not yet approved."""

    by: uuid.UUID | None
    at: datetime
    verify: bool
    by_token: bool


def pending(db: Session, finding: Finding, *, now: datetime | None = None) -> Request | None:
    """The request for an engine retest of ``finding`` that waits for its
    approval, if one does: the last thing on record about retesting it is a
    request, and it is not older than :data:`REQUEST_STANDS`."""
    last = db.scalar(
        select(AuditLog)
        .where(
            AuditLog.entity_type == "finding",
            AuditLog.entity_id == str(finding.id),
            AuditLog.action.in_([REQUEST_ACTION, START_ACTION]),
        )
        .order_by(AuditLog.id.desc())
        .limit(1)
    )
    if last is None or last.action != REQUEST_ACTION:
        return None
    if (now or datetime.now(UTC)) - last.created_at > REQUEST_STANDS:
        return None
    details = last.details or {}
    return Request(
        by=last.actor_id,
        at=last.created_at,
        verify=bool(details.get("verify")),
        by_token=bool(details.get("by_token")),
    )


@dataclass(frozen=True)
class Decision:
    """What a call to start an engine retest is: the approval (``starts``),
    or a request that waits (``why`` says for whom)."""

    starts: bool
    why: str = ""
    # Whose request this call approves, where it approves somebody else's.
    asked_by: uuid.UUID | None = None


def decide(
    db: Session,
    actor: User,
    *,
    by_token: bool,
    asked_by: uuid.UUID | None,
    asked: bool,
) -> Decision:
    """What ``actor``'s call is, given the request that waits (``asked``,
    by ``asked_by``) if one does."""
    if by_token:
        return Decision(False, A_PERSON)
    if not second_person_asked(db):
        return Decision(True, asked_by=asked_by if asked else None)
    if asked and asked_by is not None and asked_by != actor.id:
        return Decision(True, asked_by=asked_by)
    return Decision(False, SECOND_PERSON)


def approved(finding: Finding, target: Target, actor: User, decision: Decision) -> dict[str, Any]:
    """What an approval's audit entry says was approved, and by whom."""
    return {
        "check_id": finding.check_id or finding.test_class or "",
        "check_version": finding.check_version or "",
        "impact_classes": classes_of(finding, target),
        "approved_by": str(actor.id),
        "requested_by": str(decision.asked_by or actor.id),
    }


def round_approved(db: Session, round_: RetestRound) -> bool:
    """Whether the engine part of ``round_`` has been approved: at its start
    (by the person who started it, where one person may) or since."""
    return (
        db.scalar(
            select(AuditLog.id)
            .where(
                AuditLog.entity_type == "retest_round",
                AuditLog.entity_id == str(round_.id),
                AuditLog.action == ROUND_APPROVE_ACTION,
            )
            .limit(1)
        )
        is not None
    )


def round_asked_by_token(db: Session, round_: RetestRound) -> bool:
    """Whether ``round_`` was started by an API token (its start says so)."""
    start = db.scalar(
        select(AuditLog)
        .where(
            AuditLog.entity_type == "retest_round",
            AuditLog.entity_id == str(round_.id),
            AuditLog.action == ROUND_START_ACTION,
        )
        .order_by(AuditLog.id)
        .limit(1)
    )
    return bool(start is not None and (start.details or {}).get("by_token"))


def round_classes(db: Session, round_: RetestRound) -> list[str]:
    """The impact classes the engine part of ``round_`` carries: those of
    the retests of its findings the engine takes, least first."""
    from app.models import RetestRoundItem

    have: set[str] = set()
    rows = db.execute(
        select(Finding, Target)
        .join(RetestRoundItem, RetestRoundItem.finding_id == Finding.id)
        .join(Target, Target.id == Finding.target_id)
        .where(RetestRoundItem.round_id == round_.id, RetestRoundItem.kind == "engine")
    ).all()
    for finding, target in rows:
        have.update(classes_of(finding, target))
    return [i.value for i in impact.ORDER if i.value in have]


def round_decide(db: Session, round_: RetestRound, actor: User, *, by_token: bool) -> Decision:
    """What ``actor``'s call to let the engine part of ``round_`` run is: at
    its start (``round_.started_by`` is the actor) or on taking it up."""
    if by_token:
        return Decision(False, A_PERSON)
    asked_by = round_.started_by
    theirs = asked_by == actor.id
    if second_person_asked(db) and theirs:
        return Decision(False, SECOND_PERSON)
    return Decision(True, asked_by=asked_by)
