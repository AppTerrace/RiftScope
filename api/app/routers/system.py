from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi import status as http_status

from app import audit
from app.deps import DbSession, client_ip, require
from app.models import User
from app.rbac import Permission
from app.scanning import killswitch
from app.schemas import KillSwitchIn, SystemStateOut
from app.serializers import system_state_out

router = APIRouter(prefix="/system", tags=["system"])

Operator = Annotated[User, Depends(require(Permission.SCANS_RUN))]
Reader = Annotated[User, Depends(require(Permission.TARGETS_READ))]


@router.get("/scan-state", response_model=SystemStateOut)
def scan_state(_: Reader, db: DbSession) -> SystemStateOut:
    return system_state_out(killswitch.get_state(db))


@router.post("/kill-switch", response_model=SystemStateOut, status_code=http_status.HTTP_200_OK)
def engage_kill_switch(
    body: KillSwitchIn, actor: Operator, db: DbSession, request: Request
) -> SystemStateOut:
    """Halt ALL scanning immediately. Running scans abort at their next request."""
    state = killswitch.halt(db, actor, body.reason)
    audit.record(
        db,
        actor=actor,
        action="killswitch.engage",
        entity_type="system",
        entity_id="1",
        ip=client_ip(request),
        details={"reason": body.reason},
    )
    db.commit()
    return system_state_out(state)


@router.post("/resume", response_model=SystemStateOut)
def resume_scanning(actor: Operator, db: DbSession, request: Request) -> SystemStateOut:
    state = killswitch.resume(db, actor)
    audit.record(
        db,
        actor=actor,
        action="killswitch.resume",
        entity_type="system",
        entity_id="1",
        ip=client_ip(request),
        details={},
    )
    db.commit()
    return system_state_out(state)
