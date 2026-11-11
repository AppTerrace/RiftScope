"""engine settings; partial runs and regressions on scans

Adds scan_settings: a single-row store for the engine settings an admin changed
(request rates, timeout, request budget, User-Agent, disabled checks, approval
policy). See app/scanning/settings.py.

Adds two columns to scans:
  - findings_reopened: findings closed as fixed that the run observed again;
  - partial_reason: why a run's results are incomplete (kill switch, request
    budget, a failed check). A halted or capped run now keeps what it found.

Revision ID: 0021
Revises: 0020
Create Date: 2026-11-10 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0021"
down_revision: str | None = "0020"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "scan_settings",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column(
            "values",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default="{}",
        ),
        sa.Column("updated_by", sa.UUID(), nullable=True),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(["updated_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.add_column(
        "scans",
        sa.Column("findings_reopened", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column(
        "scans", sa.Column("partial_reason", sa.Text(), nullable=False, server_default="")
    )


def downgrade() -> None:
    op.drop_column("scans", "partial_reason")
    op.drop_column("scans", "findings_reopened")
    op.drop_table("scan_settings")
