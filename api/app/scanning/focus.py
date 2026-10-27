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


def focus_scope_endpoints(
    db: Session, target: Target, function_ids: list[uuid.UUID]
) -> list[dict]:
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
    seen: set[str] = set()
    for fn in rows:
        if fn.path in seen:
            continue
        seen.add(fn.path)
        scoped.append(
            {
                "function_id": str(fn.id),
                "path": fn.path,
                "method": fn.method,
                "name": fn.name,
            }
        )
    return scoped
