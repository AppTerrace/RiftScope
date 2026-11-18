"""Focus-scan scoping: map approved spec functions to scanned endpoints.

A Focus scan is restricted to functions a human approved in the Function
Catalog. Each scoped endpoint carries its catalog_function_id so every finding
produced on it traces back to the function (and thus its spec section).
"""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.enums import CatalogFunctionStatus
from app.models import CatalogFunction, Target

# Parameters of one path a plan carries.
MAX_PARAMS = 40
_METHOD_ORDER = {"GET": 0, "HEAD": 1, "OPTIONS": 2, "POST": 3, "PUT": 4, "PATCH": 5, "DELETE": 6}


def focus_scope_endpoints(db: Session, target: Target, function_ids: list[uuid.UUID]) -> list[dict]:
    """Resolve approved catalog functions for this target into scoped endpoints.

    Only APPROVED functions belonging to the target are scoped; anything else
    (pending, excluded, another target's, or an unknown id) is dropped.
    """
    if not function_ids:
        return []
    rows = db.scalars(
        select(CatalogFunction).where(
            CatalogFunction.id.in_(function_ids),
            CatalogFunction.target_id == target.id,
            CatalogFunction.status == CatalogFunctionStatus.APPROVED,
        )
    ).all()
    scoped: list[dict] = []
    by_path: dict[str, dict] = {}
    # In one order whatever order the rows came in: a plan is a pure function
    # of what was approved.
    for fn in sorted(rows, key=lambda f: (f.path, _METHOD_ORDER.get(f.method, 9), str(f.id))):
        entry = by_path.get(fn.path)
        if entry is None:
            entry = by_path[fn.path] = {
                "function_id": str(fn.id),
                "path": fn.path,
                "method": fn.method,
                "name": fn.name,
                # What the destructive classes need to attack the function as
                # an API's (scanning/api_attacks.py): every approved method of
                # the path, its parameters, and who the specification says it
                # is for.
                "methods": [],
                "params": [],
                "role": fn.role_required or "",
            }
            scoped.append(entry)
        if fn.method not in entry["methods"]:
            entry["methods"].append(fn.method)
        for p in fn.params or []:
            if not isinstance(p, dict) or not p.get("name"):
                continue
            param = {"name": str(p["name"]), "in": str(p.get("in") or "query")}
            if param not in entry["params"] and len(entry["params"]) < MAX_PARAMS:
                entry["params"].append(param)
    return scoped
