"""scans: the coverage ledger — what became of every place a run knew

A run knows the places of a target a value can be put in (scans.places). The
ledger says, for each family of tests and each place it is tried at, how that
ended: a finding, clean, asked with its page, cut short, or never sent and
why (app/scanning/ledger.py). Counts, and the gaps with their reasons.

Revision ID: 0069
Revises: 0068
Create Date: 2026-11-27 00:00:02.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0069"
down_revision: str | None = "0068"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("scans", sa.Column("ledger", postgresql.JSONB(), nullable=True))


def downgrade() -> None:
    op.drop_column("scans", "ledger")
