"""reports can be narrowed to some of a project's targets

Adds reports.scope_targets: the targets a report covers, as [{id, hostname}]
captured when it was generated. Empty (every report made before this) means the
whole project.

Revision ID: 0026
Revises: 0025
Create Date: 2026-11-11 12:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0026"
down_revision: str | None = "0025"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "reports",
        sa.Column(
            "scope_targets",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default="[]",
        ),
    )


def downgrade() -> None:
    op.drop_column("reports", "scope_targets")
