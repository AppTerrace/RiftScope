"""the other addresses one finding stands for

A weakness that is a property of an answer — a wildcard CORS header, a
missing header, a cookie's flags, a page served without no-store — was filed
once for every address a scan read it at: one fact, sixty findings. A run now
keeps one finding for it and lists the other addresses here
(app/scanning/runner.py, ``_grouped``).

Revision ID: 0074
Revises: 0073
Create Date: 2026-11-28 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0074"
down_revision: str | None = "0073"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "findings",
        sa.Column("affected", postgresql.JSONB(), nullable=False, server_default="[]"),
    )


def downgrade() -> None:
    op.drop_column("findings", "affected")
