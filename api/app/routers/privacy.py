"""Retention periods, handing over what is held about a person, erasing an
account and deleting a client organization (app/retention.py,
app/privacy.py; matrix rows E7a, E7b and E7c)."""

import json
import uuid
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field

from app import audit, privacy, retention
from app.config import get_settings
from app.deps import CurrentUser, DbSession, HumanOnly, StepUp, client_ip, require
from app.models import Organization, User
from app.rbac import Permission
from app.schemas import UserRowOut
from app.serializers import user_row_out

router = APIRouter(tags=["privacy"])

SystemManager = Annotated[User, Depends(require(Permission.SYSTEM_MANAGE))]
UserManager = Annotated[User, Depends(require(Permission.USERS_MANAGE))]
OrgManager = Annotated[User, Depends(require(Permission.ORGS_MANAGE))]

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


# ── A person ─────────────────────────────────────────────────────────────────


def _file(document: dict[str, Any], name: str) -> Response:
    return Response(
        json.dumps(document, indent=2, ensure_ascii=False, default=str),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )


@router.get("/auth/personal-data", dependencies=[HumanOnly])
def my_personal_data(user: CurrentUser, db: DbSession, request: Request) -> Response:
    """What this installation holds about the person who is signed in, as a
    JSON file (app/privacy.py ``personal_data``). Written to the audit log."""
    document = privacy.personal_data(db, user, own=True)
    audit.record(
        db,
        actor=user,
        action="user.personal_data_export",
        entity_type="user",
        entity_id=user.id,
        ip=client_ip(request),
        details={"own": True},
    )
    db.commit()
    return _file(document, "my-personal-data.json")


def _account(db: DbSession, user_id: uuid.UUID) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")
    return user


@router.get("/users/{user_id}/personal-data", dependencies=[HumanOnly])
def personal_data_of(
    user_id: uuid.UUID, actor: UserManager, db: DbSession, request: Request
) -> Response:
    """The same file for another account, for whoever manages accounts: what
    is handed to a person who asks what is held about them. It counts that
    person's conversations with the AI layer and does not hold them: those
    are read by their owner alone."""
    user = _account(db, user_id)
    document = privacy.personal_data(db, user, own=user.id == actor.id)
    audit.record(
        db,
        actor=actor,
        action="user.personal_data_export",
        entity_type="user",
        entity_id=user.id,
        ip=client_ip(request),
        details={"own": user.id == actor.id},
    )
    db.commit()
    return _file(document, f"personal-data-{user.id}.json")


class EraseIn(BaseModel):
    # The account's address, typed: this cannot be taken back.
    confirm: str = Field(min_length=1, max_length=320)


class EraseOut(BaseModel):
    user: UserRowOut
    removed: dict[str, int]
    rewritten: dict[str, int]
    kept: dict[str, int]
    # Where the address can still be read: table, column, rows.
    address_still_found: list[dict[str, Any]]
    not_searched: list[str]
    # What new audit entries carry in place of the address (app/audit.py).
    pseudonym: str


@router.post("/users/{user_id}/erase", response_model=EraseOut, dependencies=[HumanOnly, StepUp])
def erase_user(
    user_id: uuid.UUID, body: EraseIn, actor: UserManager, db: DbSession, request: Request
) -> EraseOut:
    """Erase an account's personal data (app/privacy.py ``erase_account``).
    The row stays, because work records refer to it by id; it stops being
    about a person and can never sign in again. The answer says what was
    removed, what is kept and why, and where the address can still be read.

    It cannot be taken back: the account's address is typed to confirm, the
    sign-in must be recent, and an API token is refused."""
    user = _account(db, user_id)
    if body.confirm.strip().lower() != user.email.lower():
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "Type the account's address to confirm: erasing cannot be taken back",
        )
    result = privacy.erase_account(db, user, actor, client_ip(request))
    db.commit()
    db.refresh(user)
    return EraseOut(user=user_row_out(user), **result)


# ── A client organization ────────────────────────────────────────────────────


class OrganizationDeleteIn(BaseModel):
    # The organization's name, typed.
    confirm: str = Field(min_length=1, max_length=200)


class OrganizationDeletedOut(BaseModel):
    projects: int
    erased_accounts_unpinned: int


@router.post(
    "/organizations/{org_id}/delete",
    response_model=OrganizationDeletedOut,
    dependencies=[HumanOnly, StepUp],
)
def delete_organization(
    org_id: uuid.UUID,
    body: OrganizationDeleteIn,
    actor: Annotated[User, Depends(require(Permission.PROJECTS_DELETE))],
    _: OrgManager,
    db: DbSession,
    request: Request,
) -> OrganizationDeletedOut:
    """Delete a client organization and every project of it
    (app/privacy.py ``remove_organization``). Each project goes as deleting
    it alone removes it; the authorization records and the documents
    recorded with them are kept, as they are then. Refused while a scan of
    one of its projects is under way, and while an account that was not
    erased is pinned to it.

    For whoever may delete projects and manage organizations; the name is
    typed to confirm, the sign-in must be recent, and an API token is
    refused. A POST, because it carries the confirmation."""
    org = db.get(Organization, org_id)
    if org is None or org.is_sample:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Organization not found")
    if body.confirm.strip() != org.name:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "Type the organization's name to confirm: deleting cannot be taken back",
        )
    result = privacy.remove_organization(db, org, actor, client_ip(request))
    db.commit()
    return OrganizationDeletedOut(**result)
