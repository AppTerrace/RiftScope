"""agent access: the switch, and a finding drafted through an agent

``agent_access_settings`` is one row: whether an outside agent may read and
propose through the Model Context Protocol endpoint (app/agent_access.py).
No row is the same as off.

``finding_drafts`` holds what a tester found by hand and had an agent write
down. A draft is not a finding and is read by nothing that lists or counts
findings; its owner confirms it into a manual finding or discards it
(app/routers/finding_drafts.py).

Revision ID: 0076a
Revises: 0075e
Create Date: 2026-12-10 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0076a"
down_revision: str | None = "0075e"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _ref(name: str, table: str, ondelete: str, *, nullable: bool) -> sa.Column:
    return sa.Column(
        name,
        postgresql.UUID(as_uuid=True),
        sa.ForeignKey(f"{table}.id", ondelete=ondelete),
        nullable=nullable,
    )


def _now(name: str) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now())


def upgrade() -> None:
    op.create_table(
        "agent_access_settings",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        _ref("updated_by", "users", "SET NULL", nullable=True),
        _now("updated_at"),
        sa.CheckConstraint("id = 1", name="ck_agent_access_settings_single"),
    )
    op.create_table(
        "finding_drafts",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        _ref("project_id", "projects", "CASCADE", nullable=False),
        _ref("target_id", "targets", "CASCADE", nullable=False),
        _ref("owner_id", "users", "CASCADE", nullable=False),
        sa.Column("via_token", sa.String(16), nullable=False, server_default=""),
        sa.Column("front", sa.String(16), nullable=False, server_default="mcp"),
        sa.Column("payload", postgresql.JSONB(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="pending"),
        _ref("finding_id", "findings", "SET NULL", nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        _now("created_at"),
    )
    for column in ("project_id", "target_id", "owner_id", "status"):
        op.create_index(f"ix_finding_drafts_{column}", "finding_drafts", [column])


def downgrade() -> None:
    op.drop_table("finding_drafts")
    op.drop_table("agent_access_settings")
