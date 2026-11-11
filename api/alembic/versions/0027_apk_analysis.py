"""APK static analysis

Adds:
  - the value 'apk' to the scan_engine enum, so a finding can say it came from
    the static analysis of an uploaded Android app;
  - apk_analyses: one row per analysed APK (app/apk/). The uploaded file is not
    stored — only its hash, what the app is, per-check coverage and the ids of
    the findings the analysis produced.

Findings need no new column: an APK finding is an ordinary row with
engine = 'apk' and a test_class of apk_manifest / apk_network / apk_signing /
apk_secrets / apk_code.

Revision ID: 0027
Revises: 0026
Create Date: 2026-11-11 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0027"
down_revision: str | None = "0026"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _ts(name: str) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False)


def _jsonb(name: str, default: str | None) -> sa.Column:
    return sa.Column(
        name,
        postgresql.JSONB(astext_type=sa.Text()),
        nullable=default is None,
        server_default=default,
    )


def upgrade() -> None:
    op.execute("ALTER TYPE scan_engine ADD VALUE IF NOT EXISTS 'apk'")
    op.create_table(
        "apk_analyses",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("project_id", sa.UUID(), nullable=False),
        sa.Column("target_id", sa.UUID(), nullable=False),
        sa.Column("filename", sa.String(length=255), nullable=False),
        sa.Column("size", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("package", sa.String(length=255), nullable=False),
        sa.Column("app_label", sa.String(length=200), nullable=False, server_default=""),
        sa.Column("version_name", sa.String(length=100), nullable=False, server_default=""),
        sa.Column("version_code", sa.String(length=32), nullable=False, server_default=""),
        sa.Column("min_sdk", sa.Integer(), nullable=True),
        sa.Column("target_sdk", sa.Integer(), nullable=True),
        _jsonb("report", "{}"),
        _jsonb("checks", "{}"),
        sa.Column("partial_reason", sa.Text(), nullable=False, server_default=""),
        _jsonb("finding_ids", "[]"),
        sa.Column("findings_new", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("findings_total", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("findings_reopened", sa.Integer(), nullable=False, server_default="0"),
        _jsonb("summary", None),
        sa.Column("uploaded_by", sa.UUID(), nullable=False),
        _ts("created_at"),
        _ts("updated_at"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["target_id"], ["targets.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["uploaded_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_apk_analyses_project_id", "apk_analyses", ["project_id"])
    op.create_index("ix_apk_analyses_target_id", "apk_analyses", ["target_id"])
    op.create_index("ix_apk_analyses_target_package", "apk_analyses", ["target_id", "package"])


def downgrade() -> None:
    op.drop_table("apk_analyses")
    # PostgreSQL cannot drop a value from an enum. The rows that use it go, so
    # the older code, which does not know 'apk', never reads one; the unused
    # value stays in the type.
    op.execute("DELETE FROM findings WHERE engine::text = 'apk'")
