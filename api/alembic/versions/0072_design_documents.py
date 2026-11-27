"""design documents: what an application is meant to do, read into rules

A design document of a target's application (an FSD) is uploaded, split into
sections by code, and read section by section (app/design). What is read is
kept as items — a function, a role, who may do what, whose an object is,
what a field may hold, a flow, a limit, an integration, a technology — each
with the sentence it came from. A person approves an item before a scan is
steered by it. Whether such a document may be read by a model outside the
installation is the project's switch (off by default).

Revision ID: 0072
Revises: 0071
Create Date: 2026-11-27 00:00:05.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0072"
down_revision: str | None = "0071"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _stamps() -> list[sa.Column]:
    return [
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    ]


def upgrade() -> None:
    op.add_column(
        "projects",
        sa.Column(
            "allow_design_to_model", sa.Boolean(), nullable=False, server_default=sa.false()
        ),
    )
    op.create_table(
        "design_documents",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "project_id",
            sa.Uuid(),
            sa.ForeignKey("projects.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "target_id", sa.Uuid(), sa.ForeignKey("targets.id", ondelete="RESTRICT"), nullable=False
        ),
        sa.Column("filename", sa.String(255), nullable=False),
        sa.Column("content_type", sa.String(100), nullable=False, server_default=""),
        sa.Column("source_format", sa.String(16), nullable=False, server_default="text"),
        sa.Column("size", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("sha256", sa.String(64), nullable=False, server_default=""),
        sa.Column("data", sa.LargeBinary(), nullable=False),
        sa.Column("pages", sa.Integer(), nullable=False, server_default="0"),
        sa.Column(
            "replaces_id",
            sa.Uuid(),
            sa.ForeignKey("design_documents.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("read_state", sa.String(16), nullable=False, server_default="none"),
        sa.Column("reader", sa.String(16), nullable=False, server_default=""),
        sa.Column("reader_note", sa.String(400), nullable=False, server_default=""),
        sa.Column("note", sa.String(400), nullable=False, server_default=""),
        sa.Column("read_owner", sa.String(64), nullable=False, server_default=""),
        sa.Column("read_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("uploaded_by", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False),
        *_stamps(),
    )
    op.create_index("ix_design_documents_project_id", "design_documents", ["project_id"])
    op.create_index("ix_design_documents_target_id", "design_documents", ["target_id"])
    op.create_table(
        "design_sections",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "document_id",
            sa.Uuid(),
            sa.ForeignKey("design_documents.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("position", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("title", sa.String(300), nullable=False, server_default=""),
        sa.Column("page", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("text", sa.Text(), nullable=False, server_default=""),
        sa.Column("chars", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("sha256", sa.String(64), nullable=False, server_default=""),
        sa.Column("state", sa.String(16), nullable=False, server_default="pending"),
        sa.Column("by", sa.String(16), nullable=False, server_default=""),
        sa.Column("mode", sa.String(32), nullable=False, server_default=""),
        sa.Column("model", sa.String(120), nullable=False, server_default=""),
        sa.Column("seat", sa.String(16), nullable=False, server_default=""),
        sa.Column("usage", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("kept", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("dropped", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("fell_back", sa.String(300), nullable=False, server_default=""),
        sa.Column("read_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_design_sections_document_id", "design_sections", ["document_id"])
    op.create_table(
        "design_items",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "project_id",
            sa.Uuid(),
            sa.ForeignKey("projects.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column(
            "target_id", sa.Uuid(), sa.ForeignKey("targets.id", ondelete="RESTRICT"), nullable=False
        ),
        sa.Column(
            "document_id",
            sa.Uuid(),
            sa.ForeignKey("design_documents.id", ondelete="CASCADE"),
            nullable=True,
        ),
        sa.Column(
            "section_id",
            sa.Uuid(),
            sa.ForeignKey("design_sections.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("number", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("statement", sa.String(500), nullable=False, server_default=""),
        sa.Column("quote", sa.Text(), nullable=False, server_default=""),
        sa.Column("section_title", sa.String(300), nullable=False, server_default=""),
        sa.Column("page", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("attributes", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("links", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("status", sa.String(16), nullable=False, server_default="pending"),
        sa.Column("source", sa.String(16), nullable=False, server_default="model"),
        sa.Column("stale", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("decided_by", sa.Uuid(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        *_stamps(),
    )
    op.create_index("ix_design_items_project_id", "design_items", ["project_id"])
    op.create_index("ix_design_items_target_id", "design_items", ["target_id"])
    op.create_index("ix_design_items_document_id", "design_items", ["document_id"])
    op.create_index("ix_design_items_status", "design_items", ["status"])


def downgrade() -> None:
    op.drop_table("design_items")
    op.drop_table("design_sections")
    op.drop_table("design_documents")
    op.drop_column("projects", "allow_design_to_model")
