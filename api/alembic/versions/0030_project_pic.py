"""project person in charge

Adds ``projects.pic``: the project's person in charge (PIC), as free text —
a name, a title, a way to reach them. Existing projects get an empty value.

Revision ID: 0030
Revises: 0029
Create Date: 2026-11-12 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0030"
down_revision: str | None = "0029"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "projects",
        sa.Column("pic", sa.String(length=200), nullable=False, server_default=""),
    )


def downgrade() -> None:
    op.drop_column("projects", "pic")
