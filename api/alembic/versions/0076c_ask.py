"""ask: the conversations a person had with the installation's model

``ai_conversations`` is one conversation of Ask (app/ai/ask): what one person
asked about one project, or one target of it. ``ai_messages`` holds its
questions and what came of each: the answer as code let it through, the
records it rests on, and which model answered, where, at what cost.

A conversation is its owner's and goes with the project, the target and the
user's row.

Revision ID: 0076c
Revises: 0076e
Create Date: 2026-12-10 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0076c"
down_revision: str | None = "0076e"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _ref(name: str, table: str, *, nullable: bool) -> sa.Column:
    return sa.Column(
        name,
        postgresql.UUID(as_uuid=True),
        sa.ForeignKey(f"{table}.id", ondelete="CASCADE"),
        nullable=nullable,
    )


def _now(name: str) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now())


def _text(name: str, length: int) -> sa.Column:
    return sa.Column(name, sa.String(length), nullable=False, server_default="")


def _count(name: str) -> sa.Column:
    return sa.Column(name, sa.Integer(), nullable=False, server_default="0")


def _json(name: str, empty: str) -> sa.Column:
    return sa.Column(name, postgresql.JSONB(), nullable=False, server_default=empty)


def upgrade() -> None:
    op.create_table(
        "ai_conversations",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        _ref("project_id", "projects", nullable=False),
        _ref("target_id", "targets", nullable=True),
        _ref("user_id", "users", nullable=False),
        _text("title", 200),
        _now("created_at"),
        _now("updated_at"),
    )
    for column in ("project_id", "target_id", "user_id"):
        op.create_index(f"ix_ai_conversations_{column}", "ai_conversations", [column])
    op.create_table(
        "ai_messages",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        _ref("conversation_id", "ai_conversations", nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("role", sa.String(12), nullable=False),
        sa.Column("text", sa.Text(), nullable=False, server_default=""),
        _text("status", 12),
        _text("note", 400),
        _json("records", "[]"),
        _json("suggestions", "[]"),
        _count("left_out"),
        _count("records_read"),
        _count("withheld"),
        _text("mode", 20),
        _text("model", 120),
        _text("seat", 16),
        _text("level", 8),
        sa.Column(
            "left_installation", sa.Boolean(), nullable=False, server_default=sa.text("false")
        ),
        _json("redaction", "{}"),
        _json("usage", "{}"),
        _count("tool_calls"),
        _now("created_at"),
        sa.UniqueConstraint("conversation_id", "position", name="uq_ai_message_position"),
        sa.CheckConstraint("role IN ('user', 'assistant')", name="ck_ai_message_role"),
    )
    op.create_index("ix_ai_messages_conversation_id", "ai_messages", ["conversation_id"])
    op.create_index("ix_ai_messages_created_at", "ai_messages", ["created_at"])


def downgrade() -> None:
    op.drop_table("ai_messages")
    op.drop_table("ai_conversations")
