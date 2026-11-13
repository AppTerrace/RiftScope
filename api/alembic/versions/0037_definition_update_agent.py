"""definition update agent

Adds what an automatic check for definitions needs to be switched on, to run in
exactly one process at a time, and to say afterwards what it did:

- ``definition_update_state``: one row. The mode (off / manual / automatic) and
  the interval an administrator chose, when the next automatic check is due,
  and the time, outcome and error of the last check.
- ``definition_package_status``: per package, the last check, the last success
  and the last error.

A check nobody pressed a button for has no user behind it, so
``definition_packages.installed_by`` and ``license_records.installed_by`` may
now be empty: the release, or the renewed license, arrived with an automatic
check (app/offline/agent.py).

Revision ID: 0037
Revises: 0036
Create Date: 2026-11-13 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0037"
down_revision: str | None = "0036"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "definition_update_state",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=False),
        # What existed before this table: a check when an administrator asks.
        sa.Column("mode", sa.String(16), nullable=False, server_default="manual"),
        sa.Column("interval_hours", sa.Integer(), nullable=False, server_default="6"),
        sa.Column("changed_by", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id")),
        sa.Column("changed_at", sa.DateTime(timezone=True)),
        sa.Column("next_check_at", sa.DateTime(timezone=True)),
        sa.Column("failures", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_check_at", sa.DateTime(timezone=True)),
        sa.Column("last_trigger", sa.String(16), nullable=False, server_default=""),
        sa.Column("last_outcome", sa.String(16), nullable=False, server_default=""),
        sa.Column("last_error", sa.Text(), nullable=False, server_default=""),
        sa.Column("last_success_at", sa.DateTime(timezone=True)),
        sa.Column(
            "last_summary",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default="{}",
        ),
        sa.CheckConstraint("id = 1", name="ck_definition_update_state_single"),
        sa.CheckConstraint(
            "mode IN ('off', 'manual', 'automatic')", name="ck_definition_update_state_mode"
        ),
    )
    op.create_table(
        "definition_package_status",
        sa.Column("package", sa.String(41), primary_key=True),
        sa.Column("last_check_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_success_at", sa.DateTime(timezone=True)),
        sa.Column("last_error_at", sa.DateTime(timezone=True)),
        sa.Column("last_error_code", sa.String(32), nullable=False, server_default=""),
        sa.Column("last_error", sa.Text(), nullable=False, server_default=""),
        sa.Column("offered_version", sa.String(32), nullable=False, server_default=""),
        sa.Column("offered_sequence", sa.Integer()),
    )
    op.alter_column("definition_packages", "installed_by", nullable=True)
    op.alter_column("license_records", "installed_by", nullable=True)


def downgrade() -> None:
    # Rows an automatic check left name nobody; the columns cannot go back to
    # NOT NULL while they exist. Give them to the administrator who last
    # changed the update settings, or to the first user there is.
    op.execute(
        """
        UPDATE definition_packages SET installed_by = COALESCE(
            (SELECT changed_by FROM definition_update_state WHERE id = 1),
            (SELECT id FROM users ORDER BY created_at LIMIT 1))
        WHERE installed_by IS NULL
        """
    )
    op.execute(
        """
        UPDATE license_records SET installed_by = COALESCE(
            (SELECT changed_by FROM definition_update_state WHERE id = 1),
            (SELECT id FROM users ORDER BY created_at LIMIT 1))
        WHERE installed_by IS NULL
        """
    )
    op.alter_column("license_records", "installed_by", nullable=False)
    op.alter_column("definition_packages", "installed_by", nullable=False)
    op.drop_table("definition_package_status")
    op.drop_table("definition_update_state")
