"""phase5 triage & remediation — lifecycle, ratings, resolution library

Revision ID: 0006
Revises: 0005
Create Date: 2026-10-27 15:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# New finding_status lifecycle values (Alembic does not autogenerate these).
_NEW_STATUS = ("assigned", "in_progress", "fix_claimed", "retest", "closed", "reopened")


def upgrade() -> None:
    bind = op.get_bind()

    # New enum types.
    priority = sa.Enum("p1", "p2", "p3", "p4", name="finding_priority")
    stack = sa.Enum(
        "generic",
        "node",
        "python",
        "java",
        "dotnet",
        "php",
        "go",
        "ruby",
        name="resolution_stack",
    )
    priority.create(bind, checkfirst=True)
    stack.create(bind, checkfirst=True)

    # New lifecycle values on the existing finding_status enum.
    for value in _NEW_STATUS:
        op.execute(f"ALTER TYPE finding_status ADD VALUE IF NOT EXISTS '{value}'")

    # Target technology stack.
    op.add_column(
        "targets",
        sa.Column(
            "tech_stack",
            postgresql.ENUM(name="resolution_stack", create_type=False),
            nullable=False,
            server_default="generic",
        ),
    )

    # Finding triage / remediation columns.
    op.add_column(
        "findings",
        sa.Column("cvss4_vector", sa.String(length=120), nullable=False, server_default=""),
    )
    op.add_column(
        "findings", sa.Column("cvss4_score", sa.Float(), nullable=False, server_default="0")
    )
    op.add_column(
        "findings",
        sa.Column(
            "cvss4_proposed_vector", sa.String(length=120), nullable=False, server_default=""
        ),
    )
    op.add_column(
        "findings",
        sa.Column("severity_confirmed", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.add_column("findings", sa.Column("severity_confirmed_by", sa.UUID(), nullable=True))
    op.add_column(
        "findings",
        sa.Column(
            "priority", postgresql.ENUM(name="finding_priority", create_type=False), nullable=True
        ),
    )
    op.add_column("findings", sa.Column("assignee_id", sa.UUID(), nullable=True))
    op.add_column("findings", sa.Column("fix_note", sa.Text(), nullable=False, server_default=""))
    op.add_column(
        "findings", sa.Column("test_class", sa.String(length=50), nullable=False, server_default="")
    )
    op.add_column(
        "findings", sa.Column("is_manual", sa.Boolean(), nullable=False, server_default=sa.false())
    )
    op.add_column(
        "findings", sa.Column("last_retest_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column("findings", sa.Column("retest_reproduced", sa.Boolean(), nullable=True))
    op.add_column("findings", sa.Column("risk_accepted_until", sa.Date(), nullable=True))
    op.add_column("findings", sa.Column("risk_accepted_by", sa.UUID(), nullable=True))
    op.create_foreign_key(
        "fk_findings_assignee", "findings", "users", ["assignee_id"], ["id"], ondelete="SET NULL"
    )
    op.create_foreign_key(
        "fk_findings_sev_confirmed_by", "findings", "users", ["severity_confirmed_by"], ["id"]
    )
    op.create_foreign_key(
        "fk_findings_risk_approver", "findings", "users", ["risk_accepted_by"], ["id"]
    )
    op.create_index("ix_findings_assignee_id", "findings", ["assignee_id"])

    # A manually entered finding has no originating scan.
    op.alter_column("findings", "first_scan_id", existing_type=sa.UUID(), nullable=True)
    op.alter_column("findings", "last_scan_id", existing_type=sa.UUID(), nullable=True)

    # Resolution library.
    op.create_table(
        "resolution_guides",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("cwe", sa.String(length=32), nullable=False),
        sa.Column(
            "stack", postgresql.ENUM(name="resolution_stack", create_type=False), nullable=False
        ),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False, server_default=""),
        sa.Column("short_term", sa.Text(), nullable=False, server_default=""),
        sa.Column("permanent_fix", sa.Text(), nullable=False, server_default=""),
        sa.Column("code_example", sa.Text(), nullable=False, server_default=""),
        sa.Column("code_language", sa.String(length=32), nullable=False, server_default=""),
        sa.Column("references", postgresql.JSONB(), nullable=False, server_default="[]"),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("cwe", "stack", name="uq_resolution_cwe_stack"),
    )
    op.create_index("ix_resolution_guides_cwe", "resolution_guides", ["cwe"])


def downgrade() -> None:
    op.drop_index("ix_resolution_guides_cwe", table_name="resolution_guides")
    op.drop_table("resolution_guides")

    op.drop_index("ix_findings_assignee_id", table_name="findings")
    op.drop_constraint("fk_findings_risk_approver", "findings", type_="foreignkey")
    op.drop_constraint("fk_findings_sev_confirmed_by", "findings", type_="foreignkey")
    op.drop_constraint("fk_findings_assignee", "findings", type_="foreignkey")
    for col in (
        "risk_accepted_by",
        "risk_accepted_until",
        "retest_reproduced",
        "last_retest_at",
        "is_manual",
        "test_class",
        "fix_note",
        "assignee_id",
        "priority",
        "severity_confirmed_by",
        "severity_confirmed",
        "cvss4_proposed_vector",
        "cvss4_score",
        "cvss4_vector",
    ):
        op.drop_column("findings", col)

    op.drop_column("targets", "tech_stack")

    # Note: enum VALUES added to finding_status are not removed (Postgres cannot
    # drop enum values); the new finding_priority / resolution_stack types are.
    sa.Enum(name="finding_priority").drop(op.get_bind(), checkfirst=True)
    sa.Enum(name="resolution_stack").drop(op.get_bind(), checkfirst=True)
