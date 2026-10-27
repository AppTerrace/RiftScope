"""phase3 scan workflow and kill switch

Revision ID: 0004
Revises: 0003
Create Date: 2026-10-27 12:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# New enum values added to existing types (Alembic does not autogenerate these).
_NEW_STATUS = (
    "awaiting_approval",
    "approved",
    "awaiting_triage",
    "rejected",
    "cancelled",
    "killed",
)


def upgrade() -> None:
    # New scan_status lifecycle values and the 'active' intensity.
    for value in _NEW_STATUS:
        op.execute(f"ALTER TYPE scan_status ADD VALUE IF NOT EXISTS '{value}'")
    op.execute("ALTER TYPE scan_intensity ADD VALUE IF NOT EXISTS 'active'")

    # Create the new scan_profile type explicitly before any column uses it.
    sa.Enum("quick", "full", "focus", name="scan_profile").create(op.get_bind(), checkfirst=True)

    op.create_table(
        "system_state",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("scanning_halted", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("halted_by", sa.UUID(), nullable=True),
        sa.Column("halted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("halt_reason", sa.Text(), nullable=False, server_default=""),
        sa.ForeignKeyConstraint(["halted_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )

    op.add_column(
        "scans",
        sa.Column(
            "profile",
            postgresql.ENUM(name="scan_profile", create_type=False),
            nullable=False,
            server_default="full",
        ),
    )
    op.add_column(
        "scans",
        sa.Column(
            "severity_floor",
            postgresql.ENUM(name="finding_severity", create_type=False),
            nullable=False,
            server_default="info",
        ),
    )
    op.add_column(
        "scans",
        sa.Column(
            "plan", postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default="{}"
        ),
    )
    op.add_column("scans", sa.Column("approved_by", sa.UUID(), nullable=True))
    op.add_column("scans", sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("scans", sa.Column("decided_by", sa.UUID(), nullable=True))
    op.add_column("scans", sa.Column("decision_note", sa.Text(), nullable=False, server_default=""))
    op.create_foreign_key("fk_scans_decided_by", "scans", "users", ["decided_by"], ["id"])
    op.create_foreign_key("fk_scans_approved_by", "scans", "users", ["approved_by"], ["id"])


def downgrade() -> None:
    op.drop_constraint("fk_scans_approved_by", "scans", type_="foreignkey")
    op.drop_constraint("fk_scans_decided_by", "scans", type_="foreignkey")
    op.drop_column("scans", "decision_note")
    op.drop_column("scans", "decided_by")
    op.drop_column("scans", "approved_at")
    op.drop_column("scans", "approved_by")
    op.drop_column("scans", "plan")
    op.drop_column("scans", "severity_floor")
    op.drop_column("scans", "profile")
    op.drop_table("system_state")
    sa.Enum(name="scan_profile").drop(op.get_bind(), checkfirst=True)
    # Note: enum *values* added to scan_status / scan_intensity are not removed
    # (PostgreSQL cannot drop enum values); they are harmless if unused.
