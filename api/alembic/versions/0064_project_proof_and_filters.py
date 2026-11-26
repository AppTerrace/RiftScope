"""projects: proof of impact, and filters in scope

Two things a project's Rules of Engagement may allow beside what a scan with
both keys already does, each off unless a person switches it on:

- ``allow_proof``: where a weakness is proven, one harmless fact is read to
  show it — a database's version (app/scanning/proof.py).
- ``filters_in_scope``: a value a filter in front of the application refuses
  is tried in a few other spellings (app/scanning/filters.py).

Revision ID: 0064
Revises: 0063
Create Date: 2026-11-26 00:00:09.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0064"
down_revision: str | None = "0063"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "projects",
        sa.Column("allow_proof", sa.Boolean(), nullable=False, server_default="false"),
    )
    op.add_column(
        "projects",
        sa.Column("filters_in_scope", sa.Boolean(), nullable=False, server_default="false"),
    )


def downgrade() -> None:
    op.drop_column("projects", "filters_in_scope")
    op.drop_column("projects", "allow_proof")
