"""scan queue and worker, schedules, presets, per-scan change summary

Adds to scans:
  - stop_requested: a stop asked for through the API, persisted so a separate
    worker process can observe it;
  - claimed_by: which executor is running the scan (so a restart only closes
    out the scans that process owned);
  - schedule_id: the schedule that created the run, if any;
  - summary: what changed against the target's previous completed scan.

Adds scan_schedules (recurring scans under a standing approval) and
scan_presets (named, reusable scan configurations).

Revision ID: 0025
Revises: 0021
Create Date: 2026-11-11 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0025"
down_revision: str | None = "0021"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _timestamps() -> list[sa.Column]:
    return [
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    ]


def _what_to_run() -> list[sa.Column]:
    return [
        sa.Column(
            "profile", postgresql.ENUM(name="scan_profile", create_type=False), nullable=False
        ),
        sa.Column(
            "intensity", postgresql.ENUM(name="scan_intensity", create_type=False), nullable=False
        ),
        sa.Column("checks", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("rate_per_second", sa.Float(), nullable=True),
        sa.Column("use_nuclei", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column(
            "options",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default="{}",
        ),
    ]


def upgrade() -> None:
    op.create_table(
        "scan_schedules",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("project_id", sa.UUID(), nullable=False),
        sa.Column("target_id", sa.UUID(), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        *_what_to_run(),
        sa.Column("cadence", sa.String(length=16), nullable=False),
        sa.Column("interval_hours", sa.Integer(), nullable=True),
        sa.Column("time_of_day", sa.String(length=5), nullable=True),
        sa.Column("weekdays", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default="true"),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_result", sa.String(length=16), nullable=False, server_default=""),
        sa.Column("last_detail", sa.Text(), nullable=False, server_default=""),
        sa.Column("created_by", sa.UUID(), nullable=False),
        sa.Column("changed_by", sa.UUID(), nullable=False),
        sa.Column("approved_by", sa.UUID(), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        *_timestamps(),
        sa.CheckConstraint(
            "cadence IN ('interval', 'daily', 'weekly')", name="ck_scan_schedules_cadence"
        ),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["target_id"], ["targets.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["changed_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["approved_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_scan_schedules_project_id", "scan_schedules", ["project_id"])
    op.create_index("ix_scan_schedules_target_id", "scan_schedules", ["target_id"])
    # The scheduler's "what is due" lookup.
    op.create_index(
        "ix_scan_schedules_due",
        "scan_schedules",
        ["next_run_at"],
        postgresql_where=sa.text("enabled AND approved_at IS NOT NULL"),
    )

    op.create_table(
        "scan_presets",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        *_what_to_run(),
        sa.Column("created_by", sa.UUID(), nullable=True),
        sa.Column("updated_by", sa.UUID(), nullable=True),
        *_timestamps(),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["updated_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("name", name="uq_scan_presets_name"),
    )

    op.add_column(
        "scans",
        sa.Column("stop_requested", sa.Boolean(), nullable=False, server_default="false"),
    )
    op.add_column("scans", sa.Column("claimed_by", sa.String(length=64), nullable=True))
    op.add_column("scans", sa.Column("schedule_id", sa.UUID(), nullable=True))
    op.add_column(
        "scans", sa.Column("summary", postgresql.JSONB(astext_type=sa.Text()), nullable=True)
    )
    op.create_foreign_key(
        "fk_scans_schedule_id",
        "scans",
        "scan_schedules",
        ["schedule_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index("ix_scans_schedule_id", "scans", ["schedule_id"])
    # The dispatcher asks "what is waiting / running" on every pass; without
    # this it would read the whole scan history each time. Not a partial index:
    # its predicate would name scan_status values that earlier migrations add
    # in the same transaction, which PostgreSQL refuses.
    op.create_index("ix_scans_status_approved_at", "scans", ["status", "approved_at"])


def downgrade() -> None:
    op.drop_index("ix_scans_status_approved_at", table_name="scans")
    op.drop_index("ix_scans_schedule_id", table_name="scans")
    op.drop_constraint("fk_scans_schedule_id", "scans", type_="foreignkey")
    op.drop_column("scans", "summary")
    op.drop_column("scans", "schedule_id")
    op.drop_column("scans", "claimed_by")
    op.drop_column("scans", "stop_requested")
    op.drop_table("scan_presets")
    op.drop_index("ix_scan_schedules_due", table_name="scan_schedules")
    op.drop_index("ix_scan_schedules_target_id", table_name="scan_schedules")
    op.drop_index("ix_scan_schedules_project_id", table_name="scan_schedules")
    op.drop_table("scan_schedules")
