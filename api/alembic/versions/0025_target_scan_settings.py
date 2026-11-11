"""per-target scan settings

Adds two columns to targets:
  - scan_settings: JSON holding the target's own scan settings — excluded path
    prefixes, a request-rate ceiling, extra request headers and "accept this
    target's certificate". Only values that differ from the defaults are stored.
    See app/scanning/target_settings.py.
  - scan_settings_updated_at: when they were last changed (who is in the audit log).

The new built-in checks (TLS certificate, well-known files, page content, API
exposure) need no schema change: findings.test_class is a plain string.

Revision ID: 0025
Revises: 0024
Create Date: 2026-11-11 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0025"
down_revision: str | None = "0024"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "targets",
        sa.Column(
            "scan_settings",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default="{}",
        ),
    )
    op.add_column(
        "targets",
        sa.Column("scan_settings_updated_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("targets", "scan_settings_updated_at")
    op.drop_column("targets", "scan_settings")
