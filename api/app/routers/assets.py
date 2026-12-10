"""Assets and the map (app/assets): what a project's runs have found, and how
a target stands place by place.

Two reads, in every edition. Nothing on these routes plans, approves or
sends anything, and neither stores anything: each answer is assembled from
what the scans already kept.

Who may read them is who may read scans and their coverage: a holder of
``targets:read`` (Admin, Lead, Tester, Developer), within the organization
they are pinned to. A client viewer reads findings and reports, not scans,
and so not these. The map lists findings by title, so it asks for
``findings:read`` beside it.
"""

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends

from app import assets
from app.deps import DbSession, require
from app.models import User
from app.rbac import Permission
from app.scoping import get_project_or_404, get_target_or_404

router = APIRouter(tags=["assets"])

Reader = Annotated[User, Depends(require(Permission.TARGETS_READ))]
FindingsReader = Depends(require(Permission.FINDINGS_READ))


@router.get("/projects/{project_id}/assets", response_model=assets.AssetsOut)
def list_project_assets(project_id: uuid.UUID, user: Reader, db: DbSession) -> assets.AssetsOut:
    """Everything the project's scans and analyses have found, one row each:
    its registered targets, the hosts and services around them, the API an
    application's pages call, the storage addresses its pages name. Each
    with when it was first and last seen and by which run, the technology
    the facts name, its open findings by severity, and whether it is a
    registered target, inside one, or seen and not in scope."""
    project = get_project_or_404(db, user, project_id)  # scope check
    return assets.project_assets(db, project.id)


@router.get(
    "/targets/{target_id}/map",
    response_model=assets.MapOut,
    # A map is thousands of small nodes, most of whose fields are empty: a
    # field left out of the answer stands at its default.
    response_model_exclude_defaults=True,
    dependencies=[FindingsReader],
)
def get_target_map(target_id: uuid.UUID, user: Reader, db: DbSession) -> assets.MapOut:
    """The target as a tree: its origin, the pages and API functions under
    it, the places a value can be put in, and its open findings — each place
    with how the newest pentest (or, without one, the newest completed scan)
    left it, and each finding a follow-up reached with what led to it.

    A field that stands at its default (an empty text, no children, a count
    of zero) is left out of the answer."""
    target = get_target_or_404(db, user, target_id)  # scope check
    return assets.target_map(db, target)
