"""phase4 focus scan — spec documents and function catalog

Revision ID: 0005
Revises: 0004
Create Date: 2026-10-27 13:30:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # New enum types, created explicitly before any column uses them.
    spec_format = sa.Enum("markdown", "openapi", "postman", "docx", "pdf", name="spec_format")
    data_sensitivity = sa.Enum(
        "public", "internal", "confidential", "restricted", name="data_sensitivity"
    )
    catalog_status = sa.Enum("pending", "approved", "excluded", name="catalog_function_status")
    bind = op.get_bind()
    spec_format.create(bind, checkfirst=True)
    data_sensitivity.create(bind, checkfirst=True)
    catalog_status.create(bind, checkfirst=True)

    op.create_table(
        "spec_documents",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("engagement_id", sa.UUID(), nullable=False),
        sa.Column("target_id", sa.UUID(), nullable=False),
        sa.Column("filename", sa.String(length=255), nullable=False),
        sa.Column("content_type", sa.String(length=100), nullable=False, server_default=""),
        sa.Column(
            "source_format",
            postgresql.ENUM(name="spec_format", create_type=False),
            nullable=False,
        ),
        sa.Column("size", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("sha256", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("data", sa.LargeBinary(), nullable=False),
        sa.Column("uploaded_by", sa.UUID(), nullable=False),
        sa.Column("approved_by", sa.UUID(), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(["engagement_id"], ["engagements.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["target_id"], ["targets.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["uploaded_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["approved_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_spec_documents_engagement_id", "spec_documents", ["engagement_id"])
    op.create_index("ix_spec_documents_target_id", "spec_documents", ["target_id"])

    op.create_table(
        "catalog_functions",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("spec_document_id", sa.UUID(), nullable=False),
        sa.Column("engagement_id", sa.UUID(), nullable=False),
        sa.Column("target_id", sa.UUID(), nullable=False),
        sa.Column("name", sa.String(length=300), nullable=False, server_default=""),
        sa.Column("method", sa.String(length=10), nullable=False, server_default="GET"),
        sa.Column("path", sa.String(length=2048), nullable=False),
        sa.Column("params", postgresql.JSONB(), nullable=False, server_default="[]"),
        sa.Column("role_required", sa.String(length=100), nullable=False, server_default=""),
        sa.Column(
            "data_sensitivity",
            postgresql.ENUM(name="data_sensitivity", create_type=False),
            nullable=False,
            server_default="internal",
        ),
        sa.Column("business_rules", sa.Text(), nullable=False, server_default=""),
        sa.Column("source_section", sa.String(length=500), nullable=False, server_default=""),
        sa.Column(
            "status",
            postgresql.ENUM(name="catalog_function_status", create_type=False),
            nullable=False,
            server_default="pending",
        ),
        sa.Column("decided_by", sa.UUID(), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(["spec_document_id"], ["spec_documents.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["engagement_id"], ["engagements.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["target_id"], ["targets.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["decided_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "spec_document_id", "method", "path", name="uq_catalog_fn_spec_endpoint"
        ),
    )
    op.create_index(
        "ix_catalog_functions_spec_document_id", "catalog_functions", ["spec_document_id"]
    )
    op.create_index("ix_catalog_functions_engagement_id", "catalog_functions", ["engagement_id"])
    op.create_index("ix_catalog_functions_target_id", "catalog_functions", ["target_id"])

    # A Focus-scan finding traces back to its spec function.
    op.add_column(
        "findings",
        sa.Column("catalog_function_id", sa.UUID(), nullable=True),
    )
    op.create_foreign_key(
        "fk_findings_catalog_function",
        "findings",
        "catalog_functions",
        ["catalog_function_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index("ix_findings_catalog_function_id", "findings", ["catalog_function_id"])


def downgrade() -> None:
    op.drop_index("ix_findings_catalog_function_id", table_name="findings")
    op.drop_constraint("fk_findings_catalog_function", "findings", type_="foreignkey")
    op.drop_column("findings", "catalog_function_id")

    op.drop_index("ix_catalog_functions_target_id", table_name="catalog_functions")
    op.drop_index("ix_catalog_functions_engagement_id", table_name="catalog_functions")
    op.drop_index("ix_catalog_functions_spec_document_id", table_name="catalog_functions")
    op.drop_table("catalog_functions")

    op.drop_index("ix_spec_documents_target_id", table_name="spec_documents")
    op.drop_index("ix_spec_documents_engagement_id", table_name="spec_documents")
    op.drop_table("spec_documents")

    sa.Enum(name="catalog_function_status").drop(op.get_bind(), checkfirst=True)
    sa.Enum(name="data_sensitivity").drop(op.get_bind(), checkfirst=True)
    sa.Enum(name="spec_format").drop(op.get_bind(), checkfirst=True)
