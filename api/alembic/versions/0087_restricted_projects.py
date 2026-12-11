"""a project can be restricted to its named members

Every member of staff could open every client's project (matrix row E1a).
Roadmap decision 5, migration M7: an optional restriction. A project that is
restricted is opened only by the people named as its members and by
administrators; everyone else is answered as if it did not exist.

  - ``projects.restricted``: false for every project that exists and for
    every new one, so nothing changes until someone restricts a project.
  - ``project_members``: who may open a restricted project, who added them
    and when. A member who is removed from the installation, and a project
    that is deleted, take their rows with them.

The downgrade drops the table and the column: every project is open to all
staff again, as before. Who the members were is then gone (the audit log
keeps the entries that named them).

Revision ID: 0087
Revises: 0086
Create Date: 2026-12-12 01:10:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0087"
down_revision: str | None = "0086"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "projects",
        sa.Column("restricted", sa.Boolean(), nullable=False, server_default=sa.text("false")),
    )
    op.create_table(
        "project_members",
        sa.Column(
            "project_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column(
            "user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column(
            "added_by",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index("ix_project_members_user_id", "project_members", ["user_id"])


def downgrade() -> None:
    op.drop_index("ix_project_members_user_id", table_name="project_members")
    op.drop_table("project_members")
    op.drop_column("projects", "restricted")
