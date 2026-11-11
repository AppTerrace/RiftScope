"""license clock high-water mark; the subject state an AI proposal was made from

Adds system_state.clock_high_water: the latest calendar date this install has
ever observed. License expiry is evaluated against max(today, clock_high_water),
so setting the system clock back does not revive an expired license. See
app/offline/service.py.

Adds ai_proposals.subject_state: the facts about a proposal's subject (a
finding's status and rating, a spec's approval) at the time it was proposed.
Approving a proposal whose subject has since changed is refused. See
app/ai/service.py.

Revision ID: 0024
Revises: 0023
Create Date: 2026-11-11 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0024"
down_revision: str | None = "0023"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("system_state", sa.Column("clock_high_water", sa.Date(), nullable=True))
    op.add_column(
        "ai_proposals",
        sa.Column("subject_state", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("ai_proposals", "subject_state")
    op.drop_column("system_state", "clock_high_water")
