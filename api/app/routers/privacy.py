"""Retention periods (app/retention.py; matrix row E7a)."""

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field

from app import retention
from app.config import get_settings
from app.deps import DbSession, HumanOnly, StepUp, client_ip, require
from app.models import User
from app.rbac import Permission

router = APIRouter(tags=["privacy"])

SystemManager = Annotated[User, Depends(require(Permission.SYSTEM_MANAGE))]

Days = Annotated[int, Field(ge=0, le=retention.MAX_DAYS)]


class RetentionIn(BaseModel):
    """Days each class is kept after its project was closed (``ai_log``:
    after it was written). 0 keeps the class for good."""

    proof: Days
    report: Days
    finding: Days
    ai_log: Days


class RetentionOut(BaseModel):
    proof: int
    report: int
    finding: int
    ai_log: int
    updated_at: datetime | None
    # A change is acted on a day after it was made; null where nothing waits.
    in_force_at: datetime | None
    # Set outside this screen, shown beside it.
    request_log_days: int
    # What the next sweep would remove under the periods as they stand,
    # counted: {class: {kind of record: rows}}.
    due: dict[str, dict[str, int]]


def _out(db: DbSession) -> RetentionOut:
    held = retention.periods(db)
    return RetentionOut(
        proof=held.proof,
        report=held.report,
        finding=held.finding,
        ai_log=held.ai_log,
        updated_at=held.updated_at,
        in_force_at=held.in_force_at() if held.any else None,
        request_log_days=get_settings().scan_request_log_days,
        due=retention.due(db, held),
    )


@router.get("/system/retention", response_model=RetentionOut)
def get_retention(_: SystemManager, db: DbSession) -> RetentionOut:
    """How long each class of data is kept, and what is past its period now."""
    return _out(db)


@router.get("/system/retention/preview", response_model=dict[str, dict[str, int]])
def preview_retention(
    _: SystemManager,
    db: DbSession,
    proof: Annotated[int, Query(ge=0, le=retention.MAX_DAYS)] = 0,
    report: Annotated[int, Query(ge=0, le=retention.MAX_DAYS)] = 0,
    finding: Annotated[int, Query(ge=0, le=retention.MAX_DAYS)] = 0,
    ai_log: Annotated[int, Query(ge=0, le=retention.MAX_DAYS)] = 0,
) -> dict[str, dict[str, int]]:
    """What a sweep would remove under these periods, counted and not
    touched: for seeing what a number does before it is saved."""
    return retention.due(
        db, retention.Periods(proof=proof, report=report, finding=finding, ai_log=ai_log)
    )


@router.put("/system/retention", response_model=RetentionOut, dependencies=[HumanOnly, StepUp])
def set_retention(
    body: RetentionIn, actor: SystemManager, db: DbSession, request: Request
) -> RetentionOut:
    """Set the periods. Nothing is removed for a day after a change, so a
    mistyped number can be put right; after that the hourly sweep removes
    what is past its period and writes what it removed to the audit log.

    Setting how long records are kept is a person's decision, confirmed
    with a recent sign-in: an API token is refused."""
    retention.set_periods(db, actor, body.model_dump(), client_ip(request))
    db.commit()
    return _out(db)
