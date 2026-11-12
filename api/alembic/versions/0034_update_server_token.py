"""update server token

Adds ``system_state.update_token_enc``: the instance token the vendor's Update
Server gave this installation when it activated its license online, encrypted.
Registering again (for a renewed license) needs it.

Revision ID: 0034
Revises: 0033
Create Date: 2026-11-12 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0034"
down_revision: str | None = "0033"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("system_state", sa.Column("update_token_enc", sa.LargeBinary(), nullable=True))


def downgrade() -> None:
    op.drop_column("system_state", "update_token_enc")
