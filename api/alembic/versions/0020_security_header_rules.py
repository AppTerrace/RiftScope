"""editable security-header rules

Adds security_header_rules: the operator-editable form of the built-in
"missing security header" checks. One row per response header overrides the
built-in rule's title/severity/CWE/OWASP/CVSS/description, disables it, or adds
a new rule. See app/scanning/header_rules.py.

Revision ID: 0020
Revises: 0019
Create Date: 2026-10-29 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0020"
down_revision: str | None = "0019"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# The finding_severity enum already exists (created in the Phase 2 migration).
_SEVERITY = postgresql.ENUM(
    "info", "low", "medium", "high", "critical", name="finding_severity", create_type=False
)


def upgrade() -> None:
    op.create_table(
        "security_header_rules",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("header", sa.String(length=128), nullable=False),
        sa.Column("title", sa.String(length=300), nullable=False, server_default=""),
        sa.Column("severity", _SEVERITY, nullable=False, server_default="low"),
        sa.Column("cwe", sa.String(length=32), nullable=False, server_default=""),
        sa.Column("owasp", sa.String(length=32), nullable=False, server_default=""),
        sa.Column("cvss", sa.String(length=128), nullable=False, server_default=""),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("requires_https", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("created_by", sa.UUID(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("header", name="uq_header_rule_header"),
    )
    op.create_index(
        "ix_security_header_rules_header", "security_header_rules", ["header"], unique=False
    )


def downgrade() -> None:
    op.drop_index("ix_security_header_rules_header", table_name="security_header_rules")
    op.drop_table("security_header_rules")
