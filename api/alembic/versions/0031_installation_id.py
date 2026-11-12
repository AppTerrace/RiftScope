"""installation id

Adds ``system_state.instance_id``: this installation's id ("rsi_" + 32 hex
digits). It is made the first time it is needed and never changes; a license can
be bound to it (docs/licensing.md).

Revision ID: 0031
Revises: 0030
Create Date: 2026-11-12 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0031"
down_revision: str | None = "0030"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("system_state", sa.Column("instance_id", sa.String(length=40), nullable=True))


def downgrade() -> None:
    op.drop_column("system_state", "instance_id")
