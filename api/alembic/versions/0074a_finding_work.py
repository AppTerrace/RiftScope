"""what a person adds to a finding, and where an imported one came from

A person works on a finding: writes how to see it again, what it means for
the business and how to fix it, names references and the testing-guide case it
belongs to, gives an engine's finding a title of their own, rates it with a
CVSS 3.1 vector, and attaches files (app/routers/finding_work.py). Results of
other tools are imported as a person's entries (app/imports/): which tool,
who imported them, and which tools reported a finding the target already had.

Revision ID: 0074a
Revises: 0074c
Create Date: 2026-11-27 12:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0074a"
down_revision: str | None = "0074c"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TEXTS = ("steps_to_reproduce", "impact", "tester_remediation")


def upgrade() -> None:
    op.add_column(
        "findings",
        sa.Column("title_override", sa.String(300), nullable=False, server_default=""),
    )
    for name in _TEXTS:
        op.add_column("findings", sa.Column(name, sa.Text(), nullable=False, server_default=""))
    op.add_column(
        "findings",
        sa.Column("tester_references", postgresql.JSONB(), nullable=False, server_default="[]"),
    )
    op.add_column(
        "findings", sa.Column("test_case_id", sa.String(32), nullable=False, server_default="")
    )
    op.add_column(
        "findings",
        sa.Column("person_cvss3_vector", sa.String(100), nullable=False, server_default=""),
    )
    op.add_column(
        "findings",
        sa.Column("person_cvss3_score", sa.Float(), nullable=False, server_default="0"),
    )
    op.add_column(
        "findings", sa.Column("source_tool", sa.String(16), nullable=False, server_default="")
    )
    op.add_column(
        "findings",
        sa.Column(
            "imported_by",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )
    op.add_column(
        "findings",
        sa.Column("also_reported_by", postgresql.JSONB(), nullable=False, server_default="[]"),
    )
    op.create_table(
        "finding_attachments",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "finding_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("findings.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("filename", sa.String(255), nullable=False),
        sa.Column("content_type", sa.String(100), nullable=False),
        sa.Column("size", sa.Integer(), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("caption", sa.String(300), nullable=False, server_default=""),
        sa.Column("data", sa.LargeBinary(), nullable=False),
        sa.Column(
            "uploaded_by",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    )
    op.create_index(
        "ix_finding_attachments_finding_id", "finding_attachments", ["finding_id"], unique=False
    )


def downgrade() -> None:
    op.drop_index("ix_finding_attachments_finding_id", table_name="finding_attachments")
    op.drop_table("finding_attachments")
    for name in (
        "also_reported_by",
        "imported_by",
        "source_tool",
        "person_cvss3_score",
        "person_cvss3_vector",
        "test_case_id",
        "tester_references",
        *reversed(_TEXTS),
        "title_override",
    ):
        op.drop_column("findings", name)
