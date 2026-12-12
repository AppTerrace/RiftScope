"""Retests on record: who retests a finding, a retest a person did by hand,
and a retest round.

**Who retests a finding** (:func:`how`). Every finding can be retested; how
depends on what found it:

  - the **engine**, by itself: a finding of a read-only built-in check, of a
    check that asks as an account, of a Nuclei template, or a passive ZAP
    alert one of the built-in checks covers (app/scanning/retest.py);
  - a **plan** a person approves: a finding of a class that changes the
    target (app/scanning/retest_plans.py);
  - a **person**, by hand: a finding a person wrote or imported, and every
    finding the two above have no way to ask again for — each says why.

**A retest by hand** (:func:`record_by_hand`) is a record of its own
(``finding_retests``): who, when, the outcome (fixed, still there, could not
tell), what was done in words, and files attached to the finding as the
retest's evidence. Any finding takes one. Its outcome moves the finding as
an engine's retest does — fixed, closed; still there, reopened — but only
along the transitions a person is held to (app/triage.py): a finding nobody
has claimed a fix for is not closed by a retest, by hand or otherwise typed.
A person retested: an API token records none.

**A retest round** (:func:`start_round`) is the findings a person chose —
those of a project or of a target in the states named (by default "fix
claimed"), those a report listed that are still open, or a hand-picked set —
with who started it and when. The engine
retests each finding it can retest by itself, one after the other, within
the rules a single retest keeps (one activity a target: it waits while a
scan runs there). Each finding that needs a plan gets its plan made, which
then waits for approval like any plan. Each that only a person can retest is
listed as theirs to do. An item is ``waiting``, ``running``, ``fixed``,
``still_there``, ``inconclusive``, ``needs_plan`` or ``needs_person``.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session
from sqlalchemy.orm import sessionmaker as _sessionmaker

from app import attachments, audit, finding_text, notify, triage
from app.enums import TERMINAL_SCAN_STATUSES, FindingStatus, ScanStatus
from app.models import (
    Finding,
    FindingAttachment,
    FindingRetest,
    Project,
    Report,
    RetestRound,
    RetestRoundItem,
    Scan,
    Target,
    User,
)
from app.scanning import killswitch, retest_plans, runner
from app.scanning import retest as engine_retest

log = logging.getLogger("riftscope.retest")

SessionFactory = _sessionmaker[Session]

ENGINE, PLAN, PERSON = "engine", "plan", "person"
FIXED, STILL_THERE, INCONCLUSIVE = "fixed", "still_there", "inconclusive"
OUTCOMES = (FIXED, STILL_THERE, INCONCLUSIVE)
WAITING, RUNNING, NEEDS_PLAN, NEEDS_PERSON = "waiting", "running", "needs_plan", "needs_person"
STATES = (WAITING, RUNNING, FIXED, STILL_THERE, INCONCLUSIVE, NEEDS_PLAN, NEEDS_PERSON)

BY_HAND_ACTION = "finding.retest_by_hand"
ROUND_ACTION = "retest_round.start"

# Findings one round takes, and the words of one retest by hand.
MAX_ROUND_FINDINGS = 200
MAX_NOTE = 4000
MIN_NOTE = 10
MAX_FILES = attachments.MAX_RETEST_FILES
# How long a round waits for a scan of a target to end before it gives up on
# the findings of that target, and how often it looks.
BUSY_WAIT_SECONDS = 30 * 60.0
BUSY_POLL_SECONDS = 2.0


class Refused(Exception):
    """Not done. ``status_code`` and ``detail`` are what the API answers with."""

    def __init__(self, status_code: int, detail: object) -> None:
        super().__init__(str(detail))
        self.status_code = status_code
        self.detail = detail


# ── Who retests a finding ────────────────────────────────────────────────────


def how(finding: Finding) -> tuple[str, str]:
    """Who retests ``finding``, and — where it is a person — why the engine
    cannot: ``("engine", "")``, ``("plan", "")`` or ``("person", why)``."""
    why = engine_retest.why_not(finding)
    if not why:
        return ENGINE, ""
    if engine_retest.is_two_key(finding):
        no_plan = retest_plans.why_not(finding)
        return (PLAN, "") if not no_plan else (PERSON, no_plan)
    return PERSON, why


# ── A retest a person did by hand ────────────────────────────────────────────


def _goal(current: FindingStatus, outcome: str) -> FindingStatus | None:
    """Where a person's retest moves a finding (None: it stays). Along the
    transitions a person is held to, the step through "retest" included."""
    if outcome == INCONCLUSIVE:
        return None
    goal = FindingStatus.CLOSED if outcome == FIXED else FindingStatus.REOPENED
    if current == goal:
        return None
    through_retest = triage.can_transition(current, FindingStatus.RETEST) and triage.can_transition(
        FindingStatus.RETEST, goal
    )
    if triage.can_transition(current, goal) or through_retest:
        return goal
    if outcome == STILL_THERE and triage.is_active(current):
        return None  # it is open as it is: seen again, and nothing to move
    if outcome == FIXED:
        raise Refused(
            409,
            f"A retest cannot close a finding that is {current.value.replace('_', ' ')}: a "
            "fix is claimed for it first (Fix claimed), as when a person moves it",
        )
    raise Refused(
        409,
        f"A retest cannot reopen a finding that is {current.value.replace('_', ' ')}: move "
        "it back to Open first",
    )


def record_by_hand(
    db: Session,
    finding: Finding,
    actor: User,
    outcome: str,
    note: str,
    files: Sequence[FindingAttachment] = (),
    *,
    ip: str = "",
    round_id: uuid.UUID | None = None,
) -> FindingRetest:
    """Record a retest ``actor`` did by hand, move the finding by its outcome
    and tie ``files`` to it as its evidence. ``finding`` is locked by the
    caller. Flushes; the caller commits. Raises :class:`Refused`."""
    if outcome not in OUTCOMES:
        raise Refused(422, "The outcome is fixed, still_there or inconclusive")
    # Stored as a person's other words on a finding are: secrets masked.
    note = finding_text.mask(note).strip()
    if len(note) < MIN_NOTE:
        raise Refused(422, f"Say what was done to retest it (at least {MIN_NOTE} characters)")
    before = finding.status
    goal = _goal(before, outcome)
    now = datetime.now(UTC)
    if goal is not None:
        if before == FindingStatus.RISK_ACCEPTED:
            finding.risk_accepted_until = None
            finding.risk_accepted_by = None
        finding.status = goal
    finding.triaged_by = actor.id
    finding.last_retest_at = now
    finding.retest_reproduced = None if outcome == INCONCLUSIVE else outcome == STILL_THERE
    # What an engine's retest saw is not what this one saw.
    finding.retest_evidence = ""
    if outcome != INCONCLUSIVE:
        finding.triage_note = engine_retest._without_note(finding.triage_note)
    if outcome == STILL_THERE:
        finding.times_seen += 1
        finding.last_seen_at = now
        finding.feed_matched_at = None  # a person saw it: not from the feed alone
    record = FindingRetest(
        finding_id=finding.id,
        kind=PERSON,
        outcome=outcome,
        note=note[:MAX_NOTE],
        performed_by=actor.id,
        status_before=before.value,
        status_after=finding.status.value,
        finished_at=now,
    )
    db.add(record)
    db.flush()
    for row in files:
        row.finding_id = finding.id
        row.retest_id = record.id
        db.add(row)
    item = _open_item(db, finding.id, round_id)
    if round_id is not None and item is None:
        raise Refused(409, "That retest round does not wait for a retest of this finding")
    if item is not None:
        record.round_id = item.round_id
        item.state = outcome
        item.reason = ""
        item.retest_id = record.id
        item.updated_at = now
    db.flush()
    audit.record(
        db,
        actor=actor,
        action=BY_HAND_ACTION,
        entity_type="finding",
        entity_id=finding.id,
        project_id=finding.project_id,
        target_id=finding.target_id,
        ip=ip,
        details={
            "retest_id": str(record.id),
            "outcome": outcome,
            "from": before.value,
            "to": finding.status.value,
            "reason": note[:600],
            "files": [{"filename": f.filename, "sha256": f.sha256} for f in files],
            **({"round_id": str(record.round_id)} if record.round_id else {}),
        },
    )
    if outcome == STILL_THERE and goal == FindingStatus.REOPENED:
        notify.finding_reopened(db, finding)
    return record


def _open_item(
    db: Session, finding_id: uuid.UUID, round_id: uuid.UUID | None
) -> RetestRoundItem | None:
    """The round item a retest by hand of this finding settles: the one of
    the round named, or the newest that waits for a person. Never one whose
    retest is under way."""
    stmt = select(RetestRoundItem).where(RetestRoundItem.finding_id == finding_id)
    if round_id is not None:
        stmt = stmt.where(
            RetestRoundItem.round_id == round_id,
            RetestRoundItem.state.in_((NEEDS_PERSON, INCONCLUSIVE, WAITING)),
        )
    else:
        stmt = stmt.where(RetestRoundItem.state == NEEDS_PERSON)
    return db.scalar(stmt.order_by(RetestRoundItem.updated_at.desc()).limit(1).with_for_update())


# ── A retest round ───────────────────────────────────────────────────────────

# Rounds a worker of this process is going through.
_WORKING: set[uuid.UUID] = set()
_WORKING_LOCK = threading.Lock()
_THREADS: set[threading.Thread] = set()


def _chosen(
    db: Session,
    project: Project,
    target_id: uuid.UUID | None,
    report_id: uuid.UUID | None,
    finding_ids: Sequence[uuid.UUID],
    statuses: Sequence[FindingStatus],
) -> tuple[str, list[Finding]]:
    """How a round's findings were chosen, and the findings."""
    stmt = select(Finding).where(Finding.project_id == project.id)
    if finding_ids:
        wanted = list(dict.fromkeys(finding_ids))
        found = list(db.scalars(stmt.where(Finding.id.in_(wanted))))
        if len(found) != len(wanted):
            raise Refused(422, "Every finding of a round is a finding of its project")
        order = {fid: n for n, fid in enumerate(wanted)}
        return "findings", sorted(found, key=lambda f: order[f.id])
    scope = "project"
    if report_id is not None:
        # The findings the report listed (its snapshot), those still on record.
        report = db.get(Report, report_id)
        if report is None or report.project_id != project.id:
            raise Refused(422, "That report is not one of this project's")
        listed: list[uuid.UUID] = []
        for key in report.snapshot or {}:
            try:
                listed.append(uuid.UUID(str(key)))
            except ValueError:
                continue
        stmt = stmt.where(Finding.id.in_(listed))
        scope = "report"
    if target_id is not None:
        target = db.get(Target, target_id)
        if target is None or target.project_id != project.id:
            raise Refused(422, "That target is not one of this project's")
        stmt = stmt.where(Finding.target_id == target_id)
        scope = "target" if scope == "project" else scope
    stmt = stmt.where(Finding.status.in_(list(statuses)))
    return scope, list(db.scalars(stmt.order_by(Finding.created_at, Finding.id)))


def default_statuses(report_id: uuid.UUID | None) -> tuple[FindingStatus, ...]:
    """The states a round takes its findings in where none are named: those
    whose fix is claimed — or, over a report, every finding of it still
    open."""
    if report_id is not None:
        return tuple(s for s in FindingStatus if triage.is_active(s))
    return (FindingStatus.FIX_CLAIMED,)


def start_round(
    db: Session,
    project: Project,
    actor: User,
    *,
    name: str = "",
    target_id: uuid.UUID | None = None,
    report_id: uuid.UUID | None = None,
    finding_ids: Sequence[uuid.UUID] = (),
    statuses: Sequence[FindingStatus] | None = None,
    ip: str = "",
    by_token: bool = False,
) -> RetestRound:
    """Make a round of the findings chosen: each sorted by who retests it,
    the plans made for those that need one. Commits. The caller then starts
    the engine's part (:func:`launch_round`). Raises :class:`Refused`.

    ``statuses`` None: :func:`default_statuses`."""
    if killswitch.is_halted():
        raise Refused(409, "Scanning is halted by the kill switch")
    if statuses is None:
        statuses = default_statuses(report_id)
    scope, findings = _chosen(db, project, target_id, report_id, finding_ids, statuses)
    if not findings:
        of = {"target": "target", "report": "report"}.get(scope, "project")
        raise Refused(
            422,
            f"No finding to retest: none of this {of}'s findings is "
            + " or ".join(s.value.replace("_", " ") for s in statuses),
        )
    if len(findings) > MAX_ROUND_FINDINGS:
        raise Refused(
            422,
            f"A round takes {MAX_ROUND_FINDINGS} findings and {len(findings)} were chosen: "
            "choose a target, or fewer findings",
        )
    round_ = RetestRound(
        project_id=project.id,
        target_id=target_id if scope in ("target", "report") else None,
        report_id=report_id if scope == "report" else None,
        name=" ".join(name.split())[:200],
        scope=scope,
        statuses=[] if scope == "findings" else [s.value for s in statuses],
        started_by=actor.id,
    )
    db.add(round_)
    db.flush()
    counts = {ENGINE: 0, PLAN: 0, PERSON: 0}
    for position, finding in enumerate(findings):
        kind, why = how(finding)
        state, scan_id = WAITING, None
        if kind != PERSON and not triage.is_active(finding.status):
            kind, why = (
                PERSON,
                (
                    f"it is {finding.status.value.replace('_', ' ')}: the engine retests open "
                    "findings only"
                ),
            )
        if kind == PLAN:
            waiting = retest_plans.pending(db, finding.id)
            if waiting is not None:
                # A plan of it is on its way already: the round follows that one.
                state, scan_id = NEEDS_PLAN, waiting.scan_id
                waiting.round_id = waiting.round_id or round_.id
            else:
                try:
                    with db.begin_nested():
                        scan = retest_plans.make(db, finding, actor, ip=ip, round_id=round_.id)
                    state, scan_id = NEEDS_PLAN, scan.id
                except retest_plans.Refused as e:
                    detail = e.detail
                    kind, why = (
                        PERSON,
                        (str(detail.get("message")) if isinstance(detail, dict) else str(detail)),
                    )
        if kind == PERSON:
            state = NEEDS_PERSON
        counts[kind] += 1
        db.add(
            RetestRoundItem(
                round_id=round_.id,
                finding_id=finding.id,
                position=position,
                kind=kind,
                state=state,
                reason=why[:1000],
                status_before=finding.status.value,
                scan_id=scan_id,
            )
        )
    db.flush()
    audit.record(
        db,
        actor=actor,
        action=ROUND_ACTION,
        entity_type="retest_round",
        entity_id=round_.id,
        project_id=project.id,
        target_id=round_.target_id,
        ip=ip,
        details={
            "name": round_.name,
            "scope": scope,
            "findings": len(findings),
            **counts,
            **({"report_id": str(report_id)} if round_.report_id else {}),
            # A token's start is a request (app/scanning/retest_approval.py).
            **({"by_token": True} if by_token else {}),
        },
    )
    db.commit()
    return round_


_DONE, _BUSY = "done", "busy"


def _take(
    sessionmaker: SessionFactory, round_id: uuid.UUID, actor_id: uuid.UUID | None
) -> tuple[uuid.UUID, uuid.UUID, FindingStatus] | str:
    """The round's next finding for the engine, moved to "retest": (item,
    finding, the state it was in). ``_BUSY`` where every finding left is of a
    target a scan is running on; ``_DONE`` where none is left."""
    with sessionmaker() as db:
        waiting = list(
            db.scalars(
                select(RetestRoundItem)
                .where(
                    RetestRoundItem.round_id == round_id,
                    RetestRoundItem.kind == ENGINE,
                    RetestRoundItem.state == WAITING,
                )
                .order_by(RetestRoundItem.position)
                .with_for_update()
            )
        )
        busy = False
        for item in waiting:
            db.execute(select(Finding.id).where(Finding.id == item.finding_id).with_for_update())
            finding = db.get(Finding, item.finding_id)
            if finding is not None:
                db.refresh(finding)
            now = datetime.now(UTC)
            if finding is None or not triage.is_active(finding.status):
                item.state, item.updated_at = INCONCLUSIVE, now
                item.reason = "it was decided about before the round got to it"
                continue
            if finding.status == FindingStatus.RETEST:
                item.state, item.updated_at = INCONCLUSIVE, now
                item.reason = "another retest of it was under way"
                continue
            if engine_retest.busy_reason(db, finding.target_id):
                busy = True
                continue
            prior = finding.status
            finding.status = FindingStatus.RETEST
            finding.triaged_by = actor_id or finding.triaged_by
            item.state, item.updated_at = RUNNING, now
            audit.record(
                db,
                actor=db.get(User, actor_id) if actor_id else None,
                action="finding.retest_start",
                entity_type="finding",
                entity_id=finding.id,
                project_id=finding.project_id,
                target_id=finding.target_id,
                details={
                    "test_class": finding.test_class,
                    "endpoint": finding.endpoint,
                    "round_id": str(round_id),
                },
            )
            db.commit()
            return item.id, finding.id, prior
        db.commit()
        return _BUSY if busy else _DONE


def _settle_item(
    sessionmaker: SessionFactory,
    item_id: uuid.UUID,
    done: dict[str, Any],
    actor_id: uuid.UUID | None,
) -> None:
    """Write what the engine's retest of one finding came to on its item."""
    verdict = str(done.get("verdict") or "inconclusive")
    with sessionmaker() as db:
        item = db.get(RetestRoundItem, item_id)
        if item is None:
            return
        state = {"fixed": FIXED, "reproduced": STILL_THERE}.get(verdict, INCONCLUSIVE)
        reason = str(done.get("reason") or "")
        if not done.get("applied"):
            state = INCONCLUSIVE
            moved = done.get("decided_meanwhile")
            reason = (
                f"a person moved it to {str(moved).replace('_', ' ')} while the retest ran"
                if moved
                else reason or "the retest could not be recorded"
            )
        item.state, item.reason, item.updated_at = state, reason[:1000], datetime.now(UTC)
        recorded = done.get("retest_id")
        if recorded:
            item.retest_id = uuid.UUID(str(recorded))
        finding = db.get(Finding, item.finding_id)
        if finding is not None:
            audit.record(
                db,
                actor=db.get(User, actor_id) if actor_id else None,
                action="finding.retest_done",
                entity_type="finding",
                entity_id=finding.id,
                project_id=finding.project_id,
                target_id=finding.target_id,
                details={
                    "reproduced": {FIXED: False, STILL_THERE: True}.get(state),
                    "status": finding.status.value,
                },
            )
            if state == STILL_THERE:
                notify.finding_reopened(db, finding)
        db.commit()


def _work(round_id: uuid.UUID, sessionmaker: SessionFactory, actor_id: uuid.UUID | None) -> None:
    """The engine's part of a round: its findings one after the other."""
    waited_since: float | None = None
    while not (killswitch.is_halted() or runner.shutting_down()):
        taken = _take(sessionmaker, round_id, actor_id)
        if taken == _DONE:
            return
        if isinstance(taken, str):
            # A scan is running on every target that is left: one activity a
            # target, so the round waits — for so long.
            waited_since = waited_since or time.monotonic()
            if time.monotonic() - waited_since > BUSY_WAIT_SECONDS:
                break
            time.sleep(BUSY_POLL_SECONDS)
            continue
        waited_since = None
        item_id, finding_id, prior = taken
        done = engine_retest.run(
            finding_id, prior, sessionmaker, started_by=actor_id, round_id=round_id
        )
        _settle_item(sessionmaker, item_id, done, actor_id)
        try:
            # A scan of that target that was approved meanwhile waited.
            from app.scanning import dispatch

            dispatch.kick(sessionmaker)
        except Exception:
            log.exception("dispatch after a retest of round %s failed", round_id)
    _give_up(sessionmaker, round_id)


def _give_up(sessionmaker: SessionFactory, round_id: uuid.UUID) -> None:
    """What the engine did not get to is said to be so, with why."""
    halted = killswitch.is_halted() or runner.shutting_down()
    why = (
        "scanning was halted before the round got to it"
        if halted
        else "a scan was still running on its target: retest it when the scan has finished"
    )
    with sessionmaker() as db:
        for item in db.scalars(
            select(RetestRoundItem).where(
                RetestRoundItem.round_id == round_id,
                RetestRoundItem.kind == ENGINE,
                RetestRoundItem.state == WAITING,
            )
        ):
            item.state, item.reason, item.updated_at = INCONCLUSIVE, why, datetime.now(UTC)
        db.commit()


def launch_round(
    round_id: uuid.UUID, sessionmaker: SessionFactory, actor_id: uuid.UUID | None
) -> threading.Thread | None:
    """Start the engine's part of a round in the background. Nothing where
    this process is at it already."""
    with _WORKING_LOCK:
        if round_id in _WORKING:
            return None
        _WORKING.add(round_id)

    def job() -> None:
        try:
            _work(round_id, sessionmaker, actor_id)
        except Exception:
            log.exception("retest round %s stopped on an internal error", round_id)
        finally:
            with _WORKING_LOCK:
                _WORKING.discard(round_id)
            _THREADS.discard(threading.current_thread())

    thread = threading.Thread(target=job, daemon=True, name=f"retest-round-{round_id}")
    _THREADS.add(thread)
    thread.start()
    return thread


def resume_round(
    db: Session, round_: RetestRound, sessionmaker: SessionFactory, actor: User
) -> int:
    """Take a round up again where the engine stopped before its end: the
    service restarted in the middle of it, the kill switch halted it, or a
    scan of a target ran too long. A finding left "running" by a worker that
    is gone goes back to waiting (and to the state it was in), and so does
    one the engine gave up on before retesting it (no retest on record);
    then the engine's part starts again. Returns how many findings wait.
    Commits. Raises :class:`Refused` while scanning is halted."""
    if killswitch.is_halted():
        raise Refused(409, "Scanning is halted by the kill switch")
    with _WORKING_LOCK:
        working = round_.id in _WORKING
    if not working:
        for item in db.scalars(
            select(RetestRoundItem)
            .where(
                RetestRoundItem.round_id == round_.id,
                RetestRoundItem.kind == ENGINE,
                or_(
                    RetestRoundItem.state == RUNNING,
                    and_(
                        RetestRoundItem.state == INCONCLUSIVE,
                        RetestRoundItem.retest_id.is_(None),
                    ),
                ),
            )
            .with_for_update()
        ):
            finding = db.get(Finding, item.finding_id)
            if (
                item.state == RUNNING
                and finding is not None
                and finding.status == FindingStatus.RETEST
            ):
                finding.status = FindingStatus(item.status_before)
            item.state, item.reason, item.updated_at = WAITING, "", datetime.now(UTC)
    left = int(
        db.scalar(
            select(func.count())
            .select_from(RetestRoundItem)
            .where(
                RetestRoundItem.round_id == round_.id,
                RetestRoundItem.kind == ENGINE,
                RetestRoundItem.state == WAITING,
            )
        )
        or 0
    )
    db.commit()
    if left:
        launch_round(round_.id, sessionmaker, actor.id)
    return left


def wait_idle(timeout: float = 15.0) -> bool:
    """Wait for the rounds this process is working on to end (tests)."""
    deadline = time.monotonic() + timeout
    for thread in list(_THREADS):
        thread.join(max(0.0, deadline - time.monotonic()))
    return not any(t.is_alive() for t in _THREADS)


# ── Reading a round ──────────────────────────────────────────────────────────


def shown_state(item: RetestRoundItem, scan: Scan | None) -> str:
    """The state an item is shown in. One that waits for a plan follows its
    plan: waiting for approval — needs a plan; approved — waiting; running —
    running; ended and not yet written down — running still."""
    if item.state != NEEDS_PLAN or scan is None:
        return item.state
    if scan.status == ScanStatus.AWAITING_APPROVAL:
        return NEEDS_PLAN
    if scan.status == ScanStatus.RUNNING or scan.status in TERMINAL_SCAN_STATUSES:
        return RUNNING
    return WAITING


def is_over(states: Sequence[str]) -> bool:
    """Whether nothing of a round is left to do."""
    return all(state in OUTCOMES for state in states)
