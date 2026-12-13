"""An engagement: the limits of a pentest, approved once.

A pentest is a chain of rounds, and a person approved each one. That is the
right rule for a round that does something new, and a slow one for the tenth
round of a pentest whose every round does what the first was approved to do.
A tester who has agreed the scope with a client works inside it without
asking again each morning.

An engagement states that scope for one pentest, and a person approves it —
once, in person, never through an API token:

  - **how far**: the most rounds, and the most requests in all (the engines'
    included: a round's own budget is a plan's, as ever);
  - **how deep**: whether a round may carry both keys (the project's
    destructive authorization is still its own, and still needed), and
    which families a round may hold (none named: whichever the round
    designer proposes and the tier allows);
  - **how much AI**: the most a model does for the round designer here
    (never above the project's or the installation's level);
  - **when it stops by itself**: a Critical finding proven; the day it ends.

Inside those limits the next round is designed and started by the system
(:func:`advance`): the round designer proposes — a model, or its built-in
form where the AI level says so or no model is set — and the proposal and
the plan it makes are approved *as the person who approved the engagement*,
by the same two functions a person's click calls
(``ai.service.approve``, ``scanning.approval.approve``). So every round is
still an ordinary scan: the gate is asked again, the license, the
destructive grant, the approval policy, the queue, the kill switch. Nothing
is skipped; one decision is made ahead of time.

A round that needs anything the engagement was not given **pauses** it, with
the reason, and a person decides: a family that is not in it, both keys
where it has none, a second approver the policy asks for, a gate that is
shut. Changing an engagement's limits clears its approval, as changing a
schedule clears its standing approval.

The target's addresses are kept when the engagement is approved. Where the
name resolves to others later, the engagement pauses before anything is
sent: what was approved was a pentest of *that* host.
"""

from __future__ import annotations

import logging
import socket
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from app import audit, pentests
from app.ai import levels
from app.ai.agents.base import AgentError
from app.ai.types import AgentKind
from app.enums import Confidence, ScanStatus, Severity
from app.models import Engagement, Finding, Pentest, Scan, Target, User
from app.scanning import approval, families, killswitch

log = logging.getLogger("riftscope.engagement")

DRAFT = "draft"  # stated, not approved: nothing is started
APPROVED = "approved"  # rounds are designed and started inside it
PAUSED = "paused"  # a round needed something it was not given: a person decides
DONE = "done"  # its limits are used, or nothing is left to test inside them
CANCELLED = "cancelled"
STATES = (DRAFT, APPROVED, PAUSED, DONE, CANCELLED)
# The states in which an engagement is a pentest's current one.
CURRENT = (DRAFT, APPROVED, PAUSED)

MAX_ROUNDS = 20
MAX_REQUESTS = 2_000_000


class Refused(ValueError):
    """What was asked of an engagement cannot be done; the message says why."""


def lets_a_model_write(eng: Engagement) -> bool:
    """Whether a round of this engagement may hold requests a model writes
    (app/ai/composer.py): only where the engagement names that family — an
    engagement that names none takes whichever the designer proposes of the
    engine's own — and does not hold models below the Full level."""
    named = families.MODEL_REQUESTS in (eng.families or [])
    return named and eng.ai_level in (None, "", levels.AiLevel.FULL.value)


def of_pentest(db: Session, pentest_id: uuid.UUID) -> Engagement | None:
    """The pentest's engagement: the current one, or the last that ended."""
    return db.scalar(
        select(Engagement)
        .where(Engagement.pentest_id == pentest_id)
        .order_by(Engagement.status.in_(CURRENT).desc(), Engagement.created_at.desc())
        .limit(1)
    )


def _locked_current(db: Session, pentest_id: uuid.UUID) -> list[Engagement]:
    """After locking the parent, refresh all current rows before taking the audit lock.

    Older concurrent edits could have left more than one current engagement.
    A close must revoke every one, even those hidden by of_pentest().
    """
    return list(
        db.scalars(
            select(Engagement)
            .where(Engagement.pentest_id == pentest_id, Engagement.status.in_(CURRENT))
            .order_by(Engagement.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    )


def _editable(db: Session, pentest_id: uuid.UUID) -> Engagement | None:
    if pentests.lock_status(db, pentest_id) != pentests.OPEN:
        raise Refused("This pentest is closed: an engagement is for one that runs")
    current = _locked_current(db, pentest_id)
    if len(current) > 1:
        raise Refused(
            "Multiple current engagements exist. Cancel them before editing or approving."
        )
    return current[0] if current else None


def _addresses(hostname: str) -> list[str]:
    """What the target's name resolves to now, sorted ([] = it does not)."""
    try:
        return sorted({str(info[4][0]) for info in socket.getaddrinfo(hostname, None)})
    except OSError:
        return []


def state_limits(
    db: Session,
    pentest: Pentest,
    actor: User,
    *,
    max_rounds: int,
    max_requests: int,
    both_keys: bool,
    family_keys: list[str],
    ai_level: str | None,
    stop_on_critical: bool,
    expires_at: datetime | None,
    ip: str = "",
) -> Engagement:
    """State, or state anew, the limits of a pentest's engagement. It is a
    draft from here: what was approved before was another set of limits.
    Flushes; the caller commits."""
    eng = _editable(db, pentest.id)
    if not 1 <= max_rounds <= MAX_ROUNDS:
        raise Refused(f"An engagement has 1 to {MAX_ROUNDS} rounds")
    if not 1 <= max_requests <= MAX_REQUESTS:
        raise Refused(f"An engagement sends 1 to {MAX_REQUESTS:,} requests in all")
    known = [f.key for f in families.known(list(family_keys))]
    unknown = sorted(set(family_keys) - set(known))
    if unknown:
        raise Refused(f"Not a family of tests: {', '.join(unknown)[:200]}")
    if ai_level is not None and ai_level not in {v.value for v in levels.AiLevel}:
        raise Refused(f"There is no AI level named {ai_level!r}")
    if expires_at is not None and expires_at.utcoffset() is None:
        raise Refused("The engagement expiry needs a timezone")
    if expires_at is not None and expires_at <= datetime.now(UTC):
        raise Refused("An engagement ends in the future")
    if eng is None:
        eng = Engagement(
            pentest_id=pentest.id,
            project_id=pentest.project_id,
            target_id=pentest.target_id,
            created_by=actor.id,
        )
        db.add(eng)
    eng.max_rounds, eng.max_requests = max_rounds, max_requests
    eng.both_keys, eng.families = both_keys, known
    eng.ai_level, eng.stop_on_critical, eng.expires_at = ai_level, stop_on_critical, expires_at
    # Stated anew: whatever was approved was approved for other limits.
    eng.status, eng.paused_reason = DRAFT, ""
    eng.approved_by = eng.approved_at = None
    eng.resolved_ips = []
    db.flush()
    audit.record(
        db,
        actor=actor,
        action="engagement.state",
        entity_type="engagement",
        entity_id=eng.id,
        project_id=eng.project_id,
        target_id=eng.target_id,
        ip=ip,
        details=limits_of(eng),
    )
    return eng


def limits_of(eng: Engagement) -> dict[str, Any]:
    return {
        "max_rounds": eng.max_rounds,
        "max_requests": eng.max_requests,
        "both_keys": eng.both_keys,
        "families": list(eng.families or []),
        "ai_level": eng.ai_level,
        "stop_on_critical": eng.stop_on_critical,
        "expires_at": eng.expires_at.isoformat() if eng.expires_at else None,
    }


def approve(db: Session, eng: Engagement, actor: User, *, ip: str = "") -> Engagement:
    """Approve the engagement's limits as ``actor``: from here the next
    round is designed and started inside them. Flushes; the caller commits."""
    # Capture the request's version before populate_existing refreshes it.
    observed = eng.id, eng.updated_at, eng.status, limits_of(eng)
    current = _editable(db, eng.pentest_id)
    if current is None or observed != (
        current.id,
        current.updated_at,
        current.status,
        limits_of(current),
    ):
        raise Refused("This engagement changed. Review its limits again before approving.")
    eng = current
    if eng.status not in (DRAFT, PAUSED):
        raise Refused(f"This engagement is {eng.status}: there is nothing to approve")
    if eng.expires_at is not None and eng.expires_at <= datetime.now(UTC):
        raise Refused("This engagement has expired")
    target = db.get(Target, eng.target_id)
    if target is None:
        raise Refused("The engagement's target no longer exists")
    if eng.both_keys and not target.project.allow_destructive:
        raise Refused(
            "This engagement lets a round carry both keys, and the project has no "
            "destructive authorization: grant that first, or take both keys out of it"
        )
    ips = _addresses(target.hostname or "")
    if not ips:
        raise Refused(
            "The target's name does not resolve: an engagement is of a host that is there"
        )
    eng.status, eng.paused_reason = APPROVED, ""
    eng.approved_by, eng.approved_at = actor.id, datetime.now(UTC)
    eng.resolved_ips = ips
    db.flush()
    audit.record(
        db,
        actor=actor,
        action="engagement.approve",
        entity_type="engagement",
        entity_id=eng.id,
        project_id=eng.project_id,
        target_id=eng.target_id,
        ip=ip,
        details={**limits_of(eng), "resolved_ips": ips},
    )
    return eng


def cancel(db: Session, eng: Engagement, actor: User, *, ip: str = "") -> Engagement:
    # Allow revocation even for a legacy engagement on an already closed parent.
    pentests.lock_status(db, eng.pentest_id)
    for current in _locked_current(db, eng.pentest_id):
        if current.id == eng.id:
            _cancel(db, current, actor, ip=ip)
            return current
    raise Refused("This engagement has already ended")


def cancel_on_close(db: Session, pentest: Pentest, actor: User, *, ip: str = "") -> int:
    """The caller holds the pentest lock and commits the closure and revocations together."""
    current = _locked_current(db, pentest.id)
    for eng in current:
        _cancel(db, eng, actor, ip=ip, reason="the pentest was closed")
    return len(current)


def _cancel(db: Session, eng: Engagement, actor: User, *, ip: str, reason: str = "") -> None:
    eng.status = CANCELLED
    if reason:
        eng.paused_reason = reason
    db.flush()
    audit.record(
        db,
        actor=actor,
        action="engagement.cancel",
        entity_type="engagement",
        entity_id=eng.id,
        project_id=eng.project_id,
        target_id=eng.target_id,
        ip=ip,
        details={"why": reason} if reason else {},
    )


# ── going on by itself ───────────────────────────────────────────────────────


def used(db: Session, eng: Engagement) -> dict[str, int]:
    """What the engagement has used: the rounds it started, and what they sent."""
    rows = db.execute(
        select(func.count(), func.coalesce(func.sum(Scan.requests_made), 0)).where(
            Scan.engagement_id == eng.id
        )
    ).one()
    return {"rounds": int(rows[0]), "requests": int(rows[1])}


def _end(db: Session, eng: Engagement, status: str, why: str) -> str:
    # A concurrent cancellation or edit may have committed since the last
    # decision. Never turn a terminal engagement back into an approvable one.
    revision = eng.updated_at
    parent = pentests.lock_status(db, eng.pentest_id)
    current = _locked_current(db, eng.pentest_id)
    fresh = next((row for row in current if row.id == eng.id), None)
    if fresh is None or fresh.status != APPROVED or fresh.updated_at != revision:
        db.rollback()
        return ""
    eng = fresh
    if parent != pentests.OPEN:
        status, why = DONE, "the pentest was closed"
    eng.status, eng.paused_reason = status, why[:500]
    audit.record(
        db,
        actor=None,
        action=f"engagement.{status}",
        entity_type="engagement",
        entity_id=eng.id,
        project_id=eng.project_id,
        target_id=eng.target_id,
        details={"why": why[:500]},
    )
    db.commit()
    return why


def advance(db: Session, eng: Engagement) -> str:
    """Take the engagement one step: design and start its next round, or end
    or pause it. Returns what was done, in a sentence ("" = nothing to do
    yet: a round is still out). Commits."""
    from app.ai import service

    if eng.status != APPROVED:
        return ""
    pentest = db.get(Pentest, eng.pentest_id)
    target = db.get(Target, eng.target_id)
    approver = db.get(User, eng.approved_by) if eng.approved_by else None
    if pentest is None or target is None or pentest.status != "open":
        return _end(db, eng, DONE, "the pentest was closed")
    if approver is None or not approver.is_active:
        return _end(db, eng, PAUSED, "whoever approved this engagement is no longer an active user")
    if killswitch.is_halted():
        return ""  # nothing starts while scanning is halted; nothing is decided either
    rounds = pentests.rounds(db, pentest.id)
    if pentests.unfinished(rounds) is not None:
        return ""
    if eng.expires_at is not None and eng.expires_at <= datetime.now(UTC):
        return _end(db, eng, DONE, "the engagement's last day has passed")
    spent = used(db, eng)
    if spent["rounds"] >= eng.max_rounds:
        return _end(db, eng, DONE, f"its {eng.max_rounds} round(s) are used")
    if spent["requests"] >= eng.max_requests:
        return _end(db, eng, DONE, f"its {eng.max_requests:,} request(s) are used")
    if eng.stop_on_critical:
        proven = db.scalar(
            select(Finding.title)
            .where(
                Finding.target_id == eng.target_id,
                Finding.severity == Severity.CRITICAL,
                Finding.confidence == Confidence.HIGH,
                Finding.created_at >= eng.approved_at,
            )
            .limit(1)
        )
        if proven:
            return _end(db, eng, PAUSED, f"a Critical finding was proven: {proven[:200]}")
    now = _addresses(target.hostname or "")
    if set(now) != set(eng.resolved_ips or []):
        return _end(
            db,
            eng,
            PAUSED,
            "the target's name resolves to other addresses than when this engagement was "
            f"approved ({', '.join(now) or 'none'}): what was approved was that host",
        )

    # The next round, as its designer proposes it — a model, or its built-in
    # form where the level says so.
    try:
        proposal = service.propose(
            db, AgentKind.ROUND_DESIGNER, pentest.id, approver, level_cap=eng.ai_level
        )
    except AgentError as e:
        db.rollback()
        return _end(db, eng, DONE, f"nothing is left to test inside it ({str(e)[:200]})")
    except Exception as e:  # a model that does not answer is not the end of a pentest
        db.rollback()
        log.exception("engagement %s: the round designer failed", eng.id)
        return _end(db, eng, PAUSED, f"the next round could not be designed ({type(e).__name__})")
    proposed = proposal.proposed or {}
    asked = [str((c or {}).get("family") or "") for c in proposed.get("families") or []]
    if families.MODEL_REQUESTS in asked and not lets_a_model_write(eng):
        # Requests a model writes are in an engagement only where it names
        # them: "whichever the designer proposes" never meant those. The
        # round is designed without them — narrower than proposed, never
        # wider — and where nothing else is left, the engagement is done.
        kept = [
            c
            for c in proposed.get("families") or []
            if str((c or {}).get("family") or "") != families.MODEL_REQUESTS
        ]
        if not kept:
            service.reject(
                db,
                proposal,
                approver,
                "outside the engagement: it names no requests a model writes",
            )
            return _end(db, eng, DONE, "nothing is left to test inside it")
        proposal.proposed = {**proposed, "families": kept}
        db.flush()
        proposed = proposal.proposed
        asked = [str((c or {}).get("family") or "") for c in kept]
    outside = [k for k in asked if eng.families and k not in eng.families]
    why = ""
    if outside:
        why = f"the next round holds {', '.join(outside)[:200]}, which this engagement does not"
    elif proposed.get("destructive") and not eng.both_keys:
        why = "the next round needs both keys, which this engagement does not allow"
    if why:
        service.reject(db, proposal, approver, f"outside the engagement: {why}"[:300])
        return _end(db, eng, PAUSED, why)
    try:
        proposal = service.approve(db, proposal, approver)
    except AgentError as e:
        db.rollback()
        return _end(db, eng, PAUSED, f"the next round's plan could not be made ({str(e)[:200]})")
    scan = db.get(Scan, uuid.UUID(proposal.apply_ref.split(":", 1)[1]))
    if scan is None:
        return _end(db, eng, PAUSED, "the next round's scan no longer exists")
    left = eng.max_requests - spent["requests"]
    if int((scan.plan or {}).get("max_requests") or 0) > left:
        # A round sends no more than the engagement has left.
        scan.plan = {**scan.plan, "max_requests": left}
    scan.engagement_id = eng.id
    db.flush()
    try:
        approval.approve(db, scan, approver, note=f"inside engagement {eng.id}")
    except approval.Refused as e:
        said = e.detail
        detail = str(said.get("message") if isinstance(said, dict) else said)
        return _end(db, eng, PAUSED, f"round {scan.round} was not started: {detail[:300]}")
    audit.record(
        db,
        actor=approver,
        action="engagement.round",
        entity_type="engagement",
        entity_id=eng.id,
        project_id=eng.project_id,
        target_id=eng.target_id,
        details={"scan_id": str(scan.id), "round": scan.round, "families": asked},
    )
    db.commit()
    return f"round {scan.round} started"


def tick(sm: sessionmaker[Session]) -> list[str]:
    """Take every approved engagement one step. What each did, where it did
    anything. Never raises: one engagement's trouble is not another's."""
    done: list[str] = []
    with sm() as db:
        ids = list(db.scalars(select(Engagement.id).where(Engagement.status == APPROVED)))
    for eng_id in ids:
        with sm() as db:
            try:
                eng = db.get(Engagement, eng_id)
                said = advance(db, eng) if eng is not None else ""
            except Exception:
                db.rollback()
                log.exception("engagement %s could not be advanced", eng_id)
                continue
            if said:
                done.append(f"{eng_id}: {said}")
    return done


def is_inside(scan: Scan) -> bool:
    return scan.engagement_id is not None and scan.status != ScanStatus.REJECTED
