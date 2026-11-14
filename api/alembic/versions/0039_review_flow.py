"""what a schedule's standing approval was given for

``scan_schedules.approved_basis``: with a standing approval, the fingerprint of
everything a run's plan is made from besides the schedule's own fields (Scan
configuration, the probe lists, the target's settings and credentials, the
Nuclei templates) and the plan's request estimate. A firing whose plan no
longer matches clears the approval (app/scanning/schedules.py). NULL for a
schedule approved before this was kept: its next firing records it.

Revision ID: 0039_flow
Revises: 0038
Create Date: 2026-11-13 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0039_flow"
down_revision: str | None = "0038"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "scan_schedules",
        sa.Column("approved_basis", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("scan_schedules", "approved_basis")
