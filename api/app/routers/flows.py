"""Flows of a target: recorded, reviewed and approved here; walked and tested
by a scan (``POST /targets/{id}/scans`` with ``flow_id``)."""

import uuid
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError

from app import audit, flows
from app.deps import DbSession, HumanOnly, client_ip, require
from app.entitlements import Feature, require_feature
from app.enums import TargetType
from app.models import TargetFlow, User
from app.rbac import Permission
from app.scanning import flow_steps
from app.scanning import flows as engine
from app.scanning.policy import normalize_host
from app.scoping import get_target_or_404

router = APIRouter(tags=["flows"])

Reader = Annotated[User, Depends(require(Permission.TARGETS_READ))]
Manager = Annotated[User, Depends(require(Permission.TARGETS_MANAGE))]
# Saying what a flow's tests may rest on is the reviewer's work, as approving
# a scan's plan is: whoever may run scans.
Reviewer = Annotated[User, Depends(require(Permission.SCANS_RUN))]


class FlowIn(BaseModel):
    name: str = Field(min_length=1, max_length=flow_steps.MAX_NAME)
    # A Chrome DevTools Recorder export (JSON).
    recording: str = Field(min_length=2, max_length=200_000)


class FlowReviewIn(BaseModel):
    # Requests of the chain, by their place in it (0 is the first).
    must: list[int] = Field(default_factory=list, max_length=engine.MAX_STEPS)
    once: list[int] = Field(default_factory=list, max_length=engine.MAX_STEPS)
    values: list[dict[str, Any]] = Field(default_factory=list, max_length=20)
    success: str = Field(default="", max_length=engine.MAX_SUCCESS)


class FlowOut(BaseModel):
    id: uuid.UUID
    target_id: uuid.UUID
    name: str
    status: str
    recording: dict[str, Any]
    chain: list[dict[str, Any]]
    shows: str
    marks: dict[str, Any]
    tests: list[dict[str, Any]]
    left_out: list[str]
    learned_at: datetime | None
    approved_at: datetime | None
    approved_by: uuid.UUID | None
    created_at: datetime


def _flow_or_404(db: DbSession, user: User, flow_id: uuid.UUID) -> TargetFlow:
    flow = db.get(TargetFlow, flow_id)
    if flow is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Flow not found")
    get_target_or_404(db, user, flow.target_id)  # 404 for one the user may not see
    return flow


@router.get("/targets/{target_id}/flows", response_model=list[FlowOut])
def list_flows(target_id: uuid.UUID, user: Reader, db: DbSession) -> list[dict[str, Any]]:
    target = get_target_or_404(db, user, target_id)
    return [flows.shown(f) for f in flows.for_target(db, target.id)]


@router.post(
    "/targets/{target_id}/flows",
    response_model=FlowOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[require_feature(Feature.SCAN_DESTRUCTIVE)],
)
def record_flow(
    target_id: uuid.UUID, body: FlowIn, actor: Manager, db: DbSession, request: Request
) -> dict[str, Any]:
    """Keep a recorded flow: a Chrome DevTools Recorder export, reduced to
    the plain steps the scan's browser repeats. Nothing is sent: a scan
    walks it, once its plan is approved."""
    target = get_target_or_404(db, actor, target_id)
    if target.type == TargetType.NETWORK_RANGE or not target.base_url:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, "A flow is an application's: this target has none"
        )
    if len(flows.for_target(db, target.id)) >= flows.MAX_FLOWS:
        raise HTTPException(
            status.HTTP_409_CONFLICT, f"A target holds at most {flows.MAX_FLOWS} flows"
        )
    try:
        steps = flow_steps.from_recording(
            body.recording, frozenset({normalize_host(target.hostname or "")})
        )
    except flow_steps.RecordingRefused as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e
    flow = TargetFlow(
        project_id=target.project_id,
        target_id=target.id,
        name=" ".join(body.name.split()),
        steps=steps,
        created_by=actor.id,
    )
    db.add(flow)
    try:
        db.flush()
    except IntegrityError as e:
        db.rollback()
        raise HTTPException(
            status.HTTP_409_CONFLICT, "This target already has a flow of that name"
        ) from e
    audit.record(
        db,
        actor=actor,
        action="flow.record",
        entity_type="target",
        entity_id=target.id,
        project_id=target.project_id,
        target_id=target.id,
        ip=client_ip(request),
        # How long it is and where it starts: never what was typed.
        details={"flow": str(flow.id), "name": flow.name, "steps": len(steps)},
    )
    db.commit()
    return flows.shown(flow)


@router.get("/flows/{flow_id}", response_model=FlowOut)
def get_flow(flow_id: uuid.UUID, user: Reader, db: DbSession) -> dict[str, Any]:
    return flows.shown(_flow_or_404(db, user, flow_id))


@router.put(
    "/flows/{flow_id}/review",
    response_model=FlowOut,
    dependencies=[require_feature(Feature.SCAN_DESTRUCTIVE)],
)
def review_flow(
    flow_id: uuid.UUID, body: FlowReviewIn, actor: Reviewer, db: DbSession, request: Request
) -> dict[str, Any]:
    """Say what the tests of a learned flow may rest on: which request is a
    step that must not be left out, which may happen only once, which value
    an earlier step settled, and what success looks like. Saying it again
    takes an approval back."""
    flow = _flow_or_404(db, actor, flow_id)
    chain = engine.read_chain(flow.chain)
    if not chain:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "This flow has not been learned: run a scan that walks it first",
        )
    try:
        marks = engine.clean_marks(chain, body.model_dump())
    except ValueError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(e)) from e
    flow.marks = marks
    flow.status, flow.approved_at, flow.approved_by = flows.LEARNED, None, None
    audit.record(
        db,
        actor=actor,
        action="flow.review",
        entity_type="target",
        entity_id=flow.target_id,
        project_id=flow.project_id,
        target_id=flow.target_id,
        ip=client_ip(request),
        details={"flow": str(flow.id), "name": flow.name, **marks},
    )
    db.commit()
    return flows.shown(flow)


@router.post(
    "/flows/{flow_id}/approve",
    response_model=FlowOut,
    dependencies=[HumanOnly, require_feature(Feature.SCAN_DESTRUCTIVE)],
)
def approve_flow(
    flow_id: uuid.UUID, actor: Reviewer, db: DbSession, request: Request
) -> dict[str, Any]:
    """Approve a reviewed flow for testing. A signed-in person's, never a
    token's: the tests that follow do what the flow does, several times."""
    flow = _flow_or_404(db, actor, flow_id)
    chain = engine.read_chain(flow.chain)
    try:
        marks = engine.clean_marks(chain, flow.marks)
    except ValueError as e:
        raise HTTPException(status.HTTP_409_CONFLICT, str(e)) from e
    tests, _left = engine.tests_of(chain, marks)
    if not chain or not tests:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "There is nothing to approve: the flow is not learned, or nothing of its chain "
            "was marked",
        )
    flow.status, flow.approved_at, flow.approved_by = flows.APPROVED, datetime.now(UTC), actor.id
    audit.record(
        db,
        actor=actor,
        action="flow.approve",
        entity_type="target",
        entity_id=flow.target_id,
        project_id=flow.project_id,
        target_id=flow.target_id,
        ip=client_ip(request),
        details={
            "flow": str(flow.id),
            "name": flow.name,
            "fingerprint": engine.fingerprint(chain, marks),
            "tests": [t["title"] for t in tests],
        },
    )
    db.commit()
    return flows.shown(flow)


@router.delete("/flows/{flow_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_flow(flow_id: uuid.UUID, actor: Manager, db: DbSession, request: Request) -> None:
    flow = _flow_or_404(db, actor, flow_id)
    audit.record(
        db,
        actor=actor,
        action="flow.delete",
        entity_type="target",
        entity_id=flow.target_id,
        project_id=flow.project_id,
        target_id=flow.target_id,
        ip=client_ip(request),
        details={"flow": str(flow.id), "name": flow.name},
    )
    db.delete(flow)
    db.commit()
