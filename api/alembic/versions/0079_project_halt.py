"""a project's testing can be halted, and the halt lifted

The kill switch halts every scan of the installation; Stop ends one scan.
Neither fits the call that comes during an engagement: "stop testing us, we
have an incident". This is that control (matrix row A4): a halt on one
project, with who set it, when and why, that the gate reads like everything
else it reads, and that a Lead, an Admin or whoever set it lifts again.

Revision ID: 0079
Revises: 0078
Create Date: 2026-12-11 11:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0079"
down_revision: str | None = "0078"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("projects", sa.Column("halted_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "projects",
        sa.Column(
            "halted_by",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", name="fk_projects_halted_by_users"),
            nullable=True,
        ),
    )
    op.add_column(
        "projects",
        sa.Column("halted_by_name", sa.String(200), nullable=False, server_default=""),
    )
    op.add_column(
        "projects", sa.Column("halt_reason", sa.Text(), nullable=False, server_default="")
    )


def downgrade() -> None:
    op.drop_column("projects", "halt_reason")
    op.drop_column("projects", "halted_by_name")
    op.drop_constraint("fk_projects_halted_by_users", "projects", type_="foreignkey")
    op.drop_column("projects", "halted_by")
    op.drop_column("projects", "halted_at")
