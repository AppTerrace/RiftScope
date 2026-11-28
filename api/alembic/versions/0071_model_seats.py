"""a model for each kind of work: the run seat, the role table, prices, a cap in money

One model answered every role, with a second for the three that read
findings (``ai_settings.bulk_model``). Now there are three seats
(app/ai/routing.py): planning (``model``), run (``run_model``, new) and
reading (``bulk_model``, its older name kept). An administrator may move a
role to another seat (``roles``), set a model's price (``prices``, US dollars
a million tokens) and cap what a calendar month may cost
(``monthly_cost_cap``). Every stored answer says which seat's model gave it.

Revision ID: 0071
Revises: 0070
Create Date: 2026-11-27 00:00:04.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0071"
down_revision: str | None = "0070"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("ai_settings", sa.Column("run_model", sa.String(120), nullable=True))
    op.add_column("ai_settings", sa.Column("roles", postgresql.JSONB(), nullable=True))
    op.add_column("ai_settings", sa.Column("prices", postgresql.JSONB(), nullable=True))
    op.add_column("ai_settings", sa.Column("monthly_cost_cap", sa.Numeric(12, 2), nullable=True))
    for table in ("ai_proposals", "ai_decisions", "ai_steps"):
        op.add_column(
            table, sa.Column("seat", sa.String(16), nullable=False, server_default="")
        )


def downgrade() -> None:
    for table in ("ai_steps", "ai_decisions", "ai_proposals"):
        op.drop_column(table, "seat")
    op.drop_column("ai_settings", "monthly_cost_cap")
    op.drop_column("ai_settings", "prices")
    op.drop_column("ai_settings", "roles")
    op.drop_column("ai_settings", "run_model")
