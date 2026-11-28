"""a retest on record, by hand or by the engine, and a round of them

Every retest of a finding leaves a row (``finding_retests``): the engine's,
a plan's (a scan a person approved, aimed at the finding's place) and a
person's, done by hand with files attached as its evidence
(``finding_attachments.retest_id``). A retest round (``retest_rounds``) is
the findings a person chose to have looked at again together (those of a
project, of a target, of a report, or a hand-picked set), each with where its
retest stands (``retest_round_items``). See app/retests.py.

Revision ID: 0075e
Revises: 0074a
Create Date: 2026-11-28 09:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0075e"
down_revision: str | None = "0074a"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _ref(name: str, table: str, ondelete: str, *, nullable: bool = True) -> sa.Column:
    return sa.Column(
        name,
        postgresql.UUID(as_uuid=True),
        sa.ForeignKey(f"{table}.id", ondelete=ondelete),
        nullable=nullable,
    )


def _now(name: str) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False)


def upgrade() -> None:
    op.create_table(
        "retest_rounds",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        _ref("project_id", "projects", "CASCADE", nullable=False),
        _ref("target_id", "targets", "SET NULL"),
        _ref("report_id", "reports", "SET NULL"),
        sa.Column("name", sa.String(200), nullable=False, server_default=""),
        sa.Column("scope", sa.String(16), nullable=False, server_default="project"),
        sa.Column("statuses", postgresql.JSONB(), nullable=False, server_default="[]"),
        _ref("started_by", "users", "SET NULL"),
        _now("created_at"),
    )
    op.create_index("ix_retest_rounds_project_id", "retest_rounds", ["project_id"])
    op.create_table(
        "finding_retests",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        _ref("finding_id", "findings", "CASCADE", nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("outcome", sa.String(16), nullable=False, server_default=""),
        sa.Column("note", sa.Text(), nullable=False, server_default=""),
        _ref("performed_by", "users", "SET NULL"),
        _ref("round_id", "retest_rounds", "SET NULL"),
        _ref("scan_id", "scans", "SET NULL"),
        sa.Column("status_before", sa.String(20), nullable=False, server_default=""),
        sa.Column("status_after", sa.String(20), nullable=False, server_default=""),
        _now("created_at"),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_finding_retests_finding_id", "finding_retests", ["finding_id"])
    op.create_index("ix_finding_retests_round_id", "finding_retests", ["round_id"])
    op.create_index("ix_finding_retests_scan_id", "finding_retests", ["scan_id"])
    op.create_table(
        "retest_round_items",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        _ref("round_id", "retest_rounds", "CASCADE", nullable=False),
        _ref("finding_id", "findings", "CASCADE", nullable=False),
        sa.Column("position", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False, server_default=""),
        sa.Column("status_before", sa.String(20), nullable=False, server_default=""),
        _ref("scan_id", "scans", "SET NULL"),
        _ref("retest_id", "finding_retests", "SET NULL"),
        _now("updated_at"),
        sa.UniqueConstraint("round_id", "finding_id", name="uq_retest_round_item_finding"),
    )
    op.create_index("ix_retest_round_items_round_id", "retest_round_items", ["round_id"])
    op.create_index("ix_retest_round_items_finding_id", "retest_round_items", ["finding_id"])
    op.add_column("finding_attachments", _ref("retest_id", "finding_retests", "SET NULL"))
    op.create_index("ix_finding_attachments_retest_id", "finding_attachments", ["retest_id"])


def downgrade() -> None:
    op.drop_index("ix_finding_attachments_retest_id", table_name="finding_attachments")
    op.drop_column("finding_attachments", "retest_id")
    op.drop_index("ix_retest_round_items_finding_id", table_name="retest_round_items")
    op.drop_index("ix_retest_round_items_round_id", table_name="retest_round_items")
    op.drop_table("retest_round_items")
    op.drop_index("ix_finding_retests_scan_id", table_name="finding_retests")
    op.drop_index("ix_finding_retests_round_id", table_name="finding_retests")
    op.drop_index("ix_finding_retests_finding_id", table_name="finding_retests")
    op.drop_table("finding_retests")
    op.drop_index("ix_retest_rounds_project_id", table_name="retest_rounds")
    op.drop_table("retest_rounds")
