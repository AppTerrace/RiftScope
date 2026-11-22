"""The flows of a target: kept, shown, reviewed, and handed to a plan.

A flow is recorded by a person, learned by a scan that walks it, reviewed by
a person and then tested by a scan (app/scanning/flows.py says what each of
those is). This module is what stands between the stored row and the rest:
what a person is shown of a flow, what a plan carries of it, and what a run
is handed when it starts.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Scan, TargetFlow
from app.scanning import flow_steps, flows

RECORDED, LEARNED, APPROVED = "recorded", "learned", "approved"
# Flows one target holds.
MAX_FLOWS = 20


def for_target(db: Session, target_id: uuid.UUID) -> list[TargetFlow]:
    return list(
        db.scalars(
            select(TargetFlow).where(TargetFlow.target_id == target_id).order_by(TargetFlow.name)
        )
    )


def shown(flow: TargetFlow) -> dict[str, Any]:
    """A flow as a person reads it: the recording in outline, the chain
    request by request, what was said of it, and the tests that would run."""
    chain = flows.read_chain(flow.chain)
    marks = _marks(flow, chain)
    tests, left = flows.tests_of(chain, marks) if chain else ([], [])
    return {
        "id": flow.id,
        "target_id": flow.target_id,
        "name": flow.name,
        "status": flow.status,
        "recording": flow_steps.summary(flow_steps.stored(flow.steps)),
        "chain": flows.describe(chain),
        "shows": flow.shows,
        "marks": marks,
        "tests": [
            {
                "kind": t["kind"],
                "title": t["title"],
                "sends": t["sends"],
                "then_if_not_through": t["finish_sends"],
            }
            for t in tests
        ],
        "left_out": left,
        "learned_at": flow.learned_at,
        "approved_at": flow.approved_at,
        "approved_by": flow.approved_by,
        "created_at": flow.created_at,
    }


def _marks(flow: TargetFlow, chain: list[dict[str, Any]]) -> dict[str, Any]:
    try:
        return flows.clean_marks(chain, flow.marks)
    except ValueError:
        return flows.clean_marks(chain, {})


def learn_plan(flow: TargetFlow) -> dict[str, Any]:
    """What a plan carries of a flow it walks."""
    steps = flow_steps.stored(flow.steps)
    return {
        "id": str(flow.id),
        "name": flow.name,
        "mode": flows.LEARN,
        "steps": len(steps),
        "starts_at": flow_steps.summary(steps)["starts_at"],
    }


def test_plan(flow: TargetFlow) -> dict[str, Any]:
    """What a plan carries of a flow it tests: every request of every test,
    and the print of the chain and the review it was made for."""
    chain = flows.read_chain(flow.chain)
    marks = flows.clean_marks(chain, flow.marks)
    tests, left = flows.tests_of(chain, marks)
    return {
        "id": str(flow.id),
        "name": flow.name,
        "mode": flows.TEST,
        "fingerprint": flows.fingerprint(chain, marks),
        "success": marks["success"],
        "tests": tests,
        "left_out": left,
    }


def for_run(db: Session, plan: Any) -> dict[str, Any] | None:
    """What a run is handed of its plan's flow, read before it sends
    anything: the steps to walk, or the chain and what was said of it. Raises
    ``RuntimeError`` where the flow is no longer what the plan was made for."""
    if not isinstance(plan, dict) or not plan.get("id"):
        return None
    try:
        flow = db.get(TargetFlow, uuid.UUID(str(plan["id"])))
    except ValueError:
        flow = None
    if flow is None:
        raise RuntimeError("the flow this plan was made for is gone; plan the scan again")
    if plan.get("mode") == flows.LEARN:
        return {"id": flow.id, "mode": flows.LEARN, "steps": flow_steps.stored(flow.steps)}
    chain = flows.read_chain(flow.chain)
    try:
        marks = flows.clean_marks(chain, flow.marks)
    except ValueError as e:
        raise RuntimeError(f"the flow's review no longer fits its chain ({e})") from e
    if flow.status != APPROVED or flows.fingerprint(chain, marks) != plan.get("fingerprint"):
        raise RuntimeError(
            "the flow was learned again, reviewed again or its approval taken back after this "
            "plan was made; plan the scan again"
        )
    return {
        "id": flow.id,
        "mode": flows.TEST,
        "chain": chain,
        "marks": marks,
        "tests": flows.read_tests(plan.get("tests"), chain),
    }


def learned(db: Session, scan: Scan, result: dict[str, Any]) -> None:
    """Keep what a walk learned: the chain replaces the flow's earlier one,
    and what was said and approved of that one goes with it."""
    flow = db.get(TargetFlow, result.get("id"))
    if flow is None or flow.target_id != scan.target_id:
        return
    flow.chain = list(result.get("chain") or [])
    flow.shows = str(result.get("shows") or "")[:600]
    flow.marks = {}
    flow.status = LEARNED if flow.chain else RECORDED
    flow.learned_at = datetime.now(UTC)
    flow.learned_by_scan = scan.id
    flow.approved_at = None
    flow.approved_by = None
