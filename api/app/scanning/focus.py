"""Focus-scan scoping: map approved spec functions to endpoints.

Phase 4 populates the Function Catalog and implements this mapping. In Phase 3
no catalog exists, so a Focus scan carries no scoped endpoints and behaves like
a Full scan over the target's base URL.
"""

from __future__ import annotations

import uuid

from sqlalchemy.orm import Session

from app.models import Target


def focus_scope_endpoints(db: Session, target: Target, function_ids: list[uuid.UUID]) -> list[str]:
    return []
