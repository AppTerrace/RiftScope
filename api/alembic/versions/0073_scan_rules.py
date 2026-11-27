"""what a run said of the rules of the target's design

A run that is handed the rules a design document states (app/design/rules.py)
asks the ones about who may reach what of the target
(app/scanning/design_checks.py) and says of each how it ended: held, broken,
tested in part, or not tested and why. Kept with the scan; the rule ledger
of a target is read from these.

Revision ID: 0073
Revises: 0072
Create Date: 2026-11-27 00:00:06.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0073"
down_revision: str | None = "0072"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("scans", sa.Column("rules", postgresql.JSONB(), nullable=True))
    # The agent that plans from the approved rules (app/ai/agents/brief.py).
    op.execute("ALTER TYPE ai_agent_kind ADD VALUE IF NOT EXISTS 'design_brief'")


def downgrade() -> None:
    op.drop_column("scans", "rules")
