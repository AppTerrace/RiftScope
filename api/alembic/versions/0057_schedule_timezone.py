"""scan_schedules: the time zone a schedule's time of day is in

Adds ``scan_schedules.timezone``, an IANA name ("Asia/Jakarta"). A daily or
weekly schedule's ``time_of_day`` and ``weekdays`` are read in it; until now
they were UTC, and every schedule there is keeps meaning that ("UTC").

Revision ID: 0057
Revises: 0056
Create Date: 2026-11-26 00:00:02.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0057"
down_revision: str | None = "0056"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "scan_schedules",
        sa.Column("timezone", sa.String(64), nullable=False, server_default="UTC"),
    )


def downgrade() -> None:
    op.drop_column("scan_schedules", "timezone")
