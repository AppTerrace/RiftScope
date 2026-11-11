"""license clock high-water mark

Adds system_state.clock_high_water: the latest calendar date this install has
ever observed. License expiry is evaluated against max(today, clock_high_water),
so setting the system clock back does not revive an expired license. See
app/offline/service.py.

Revision ID: 0023
Revises: 0021
Create Date: 2026-11-11 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0023"
down_revision: str | None = "0021"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("system_state", sa.Column("clock_high_water", sa.Date(), nullable=True))


def downgrade() -> None:
    op.drop_column("system_state", "clock_high_water")
