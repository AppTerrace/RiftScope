"""finding proof: the request and the answer that showed a finding

Adds ``finding_exchanges``: per finding, up to three requests a scan sent with
the answers it got — the one that showed the weakness, and what it was
compared with — masked before they are written and cut to size
(app/scanning/exchanges.py). A retest keeps its own.

Adds ``finding_screenshots``: one picture a finding, of the page the scan's
browser was on when it witnessed it.

Adds ``projects.keep_screenshots``: whether a project keeps those pictures.
Off by default — a picture cannot be masked the way text is.

Revision ID: 0051
Revises: 0050
Create Date: 2026-11-21 00:00:05.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0051"
down_revision: str | None = "0050"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    jsonb = postgresql.JSONB(astext_type=sa.Text())
    op.create_table(
        "finding_exchanges",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("scan_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("position", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("role", sa.String(length=16), nullable=False),
        sa.Column("who", sa.String(length=60), nullable=False, server_default=""),
        sa.Column("method", sa.String(length=10), nullable=False),
        sa.Column("url", sa.Text(), nullable=False),
        sa.Column("request_headers", jsonb, nullable=False, server_default="[]"),
        sa.Column("request_body", sa.Text(), nullable=False, server_default=""),
        sa.Column("request_body_bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("request_body_cut", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("status", sa.Integer(), nullable=False),
        sa.Column("response_headers", jsonb, nullable=False, server_default="[]"),
        sa.Column("response_body", sa.Text(), nullable=False, server_default=""),
        sa.Column("response_body_bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("response_body_cut", sa.Boolean(), nullable=False, server_default="false"),
        sa.Column("elapsed_ms", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("note", sa.String(length=300), nullable=False, server_default=""),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_finding_exchanges_finding_id", "finding_exchanges", ["finding_id"])
    op.create_table(
        "finding_screenshots",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("finding_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("scan_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("content_type", sa.String(length=40), nullable=False),
        sa.Column("size", sa.Integer(), nullable=False),
        sa.Column("data", sa.LargeBinary(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("finding_id", name="uq_finding_screenshot_finding"),
    )
    op.add_column(
        "projects",
        sa.Column("keep_screenshots", sa.Boolean(), nullable=False, server_default="false"),
    )


def downgrade() -> None:
    op.drop_column("projects", "keep_screenshots")
    op.drop_table("finding_screenshots")
    op.drop_index("ix_finding_exchanges_finding_id", table_name="finding_exchanges")
    op.drop_table("finding_exchanges")
