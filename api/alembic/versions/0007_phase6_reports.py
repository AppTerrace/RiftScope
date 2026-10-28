"""phase6 reporting — generated reports (single source)

Revision ID: 0007
Revises: 0006
Create Date: 2026-10-27 16:30:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    kind = sa.Enum("executive", "technical", "tracker", "delta", "closure", name="report_kind")
    fmt = sa.Enum("pdf", "docx", "sarif", "json", "csv", "xlsx", "jira", name="report_format")
    lang = sa.Enum("en", "id", name="report_lang")
    kind.create(bind, checkfirst=True)
    fmt.create(bind, checkfirst=True)
    lang.create(bind, checkfirst=True)

    op.create_table(
        "reports",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("engagement_id", sa.UUID(), nullable=False),
        sa.Column("kind", postgresql.ENUM(name="report_kind", create_type=False), nullable=False),
        sa.Column(
            "format", postgresql.ENUM(name="report_format", create_type=False), nullable=False
        ),
        sa.Column(
            "lang",
            postgresql.ENUM(name="report_lang", create_type=False),
            nullable=False,
            server_default="en",
        ),
        sa.Column("title", sa.String(length=300), nullable=False, server_default=""),
        sa.Column("filename", sa.String(length=255), nullable=False),
        sa.Column("content_type", sa.String(length=100), nullable=False),
        sa.Column("size", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("data", sa.LargeBinary(), nullable=False),
        sa.Column("snapshot", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("finding_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("base_report_id", sa.UUID(), nullable=True),
        sa.Column("generated_by", sa.UUID(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(["engagement_id"], ["engagements.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["base_report_id"], ["reports.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["generated_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_reports_engagement_id", "reports", ["engagement_id"])


def downgrade() -> None:
    op.drop_index("ix_reports_engagement_id", table_name="reports")
    op.drop_table("reports")
    sa.Enum(name="report_lang").drop(op.get_bind(), checkfirst=True)
    sa.Enum(name="report_format").drop(op.get_bind(), checkfirst=True)
    sa.Enum(name="report_kind").drop(op.get_bind(), checkfirst=True)
