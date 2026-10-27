"""phase2 scans and findings

Revision ID: 0003
Revises: 0002
Create Date: 2026-10-27 10:58:23.877921
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "scans",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("engagement_id", sa.UUID(), nullable=False),
        sa.Column("target_id", sa.UUID(), nullable=False),
        sa.Column("requested_by", sa.UUID(), nullable=False),
        sa.Column(
            "status",
            sa.Enum("queued", "running", "completed", "failed", "blocked", name="scan_status"),
            nullable=False,
        ),
        sa.Column(
            "intensity",
            sa.Enum("passive", "safe", "thorough", name="scan_intensity"),
            nullable=False,
        ),
        sa.Column("test_classes", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("engines", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("requests_made", sa.Integer(), nullable=False),
        sa.Column("requests_blocked", sa.Integer(), nullable=False),
        sa.Column("findings_new", sa.Integer(), nullable=False),
        sa.Column("findings_total", sa.Integer(), nullable=False),
        sa.Column("blocked_reasons", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("error", sa.Text(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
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
        sa.ForeignKeyConstraint(["engagement_id"], ["engagements.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["requested_by"],
            ["users.id"],
        ),
        sa.ForeignKeyConstraint(["target_id"], ["targets.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(op.f("ix_scans_engagement_id"), "scans", ["engagement_id"], unique=False)
    op.create_index(op.f("ix_scans_target_id"), "scans", ["target_id"], unique=False)
    op.create_table(
        "findings",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("engagement_id", sa.UUID(), nullable=False),
        sa.Column("target_id", sa.UUID(), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column(
            "severity",
            sa.Enum("info", "low", "medium", "high", "critical", name="finding_severity"),
            nullable=False,
        ),
        sa.Column(
            "confidence",
            sa.Enum("low", "medium", "high", name="finding_confidence"),
            nullable=False,
        ),
        sa.Column("cvss_vector", sa.String(length=100), nullable=False),
        sa.Column("cvss_score", sa.Float(), nullable=False),
        sa.Column("owasp_category", sa.String(length=32), nullable=False),
        sa.Column("cwe", sa.String(length=32), nullable=False),
        sa.Column("endpoint", sa.String(length=2048), nullable=False),
        sa.Column("param", sa.String(length=200), nullable=False),
        sa.Column("evidence", sa.Text(), nullable=False),
        sa.Column(
            "engine", sa.Enum("baseline", "nuclei", "zap", name="scan_engine"), nullable=False
        ),
        sa.Column(
            "status",
            sa.Enum(
                "open",
                "confirmed",
                "false_positive",
                "remediated",
                "risk_accepted",
                name="finding_status",
            ),
            nullable=False,
        ),
        sa.Column("first_scan_id", sa.UUID(), nullable=False),
        sa.Column("last_scan_id", sa.UUID(), nullable=False),
        sa.Column("times_seen", sa.Integer(), nullable=False),
        sa.Column(
            "last_seen_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("triaged_by", sa.UUID(), nullable=True),
        sa.Column("triage_note", sa.Text(), nullable=False),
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
        sa.ForeignKeyConstraint(["engagement_id"], ["engagements.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["first_scan_id"],
            ["scans.id"],
        ),
        sa.ForeignKeyConstraint(
            ["last_scan_id"],
            ["scans.id"],
        ),
        sa.ForeignKeyConstraint(["target_id"], ["targets.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["triaged_by"],
            ["users.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("target_id", "fingerprint", name="uq_finding_target_fingerprint"),
    )
    op.create_index(op.f("ix_findings_engagement_id"), "findings", ["engagement_id"], unique=False)
    op.create_index(op.f("ix_findings_target_id"), "findings", ["target_id"], unique=False)
    op.add_column(
        "engagements",
        sa.Column("allow_private_ips", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.add_column(
        "engagements",
        sa.Column("allow_metadata_ip", sa.Boolean(), nullable=False, server_default=sa.false()),
    )


def downgrade() -> None:
    op.drop_column("engagements", "allow_metadata_ip")
    op.drop_column("engagements", "allow_private_ips")
    op.drop_index(op.f("ix_findings_target_id"), table_name="findings")
    op.drop_index(op.f("ix_findings_engagement_id"), table_name="findings")
    op.drop_table("findings")
    op.drop_index(op.f("ix_scans_target_id"), table_name="scans")
    op.drop_index(op.f("ix_scans_engagement_id"), table_name="scans")
    op.drop_table("scans")
    for enum_name in (
        "scan_status",
        "scan_intensity",
        "scan_engine",
        "finding_severity",
        "finding_confidence",
        "finding_status",
    ):
        sa.Enum(name=enum_name).drop(op.get_bind(), checkfirst=True)
