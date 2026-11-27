"""target facts, and the next steps a scan was not allowed to take

What a scan learned about its target was gone when the scan ended: the next
check guessed again and the next round started from nothing.

- ``target_facts``: one line of a tester's notes each — a technology, the
  database an error named, a filter in front, where a value is written back
  or run, where a credential stands (its kind and place, never its value) —
  with the scan that first saw it and the one that saw it last
  (app/scanning/facts.py).
- ``scans.next_steps``: what the run's facts made due and the run did not
  take, each with what it would need (app/scanning/followups.py).

Revision ID: 0065
Revises: 0064
Create Date: 2026-11-26 00:00:10.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0065"
down_revision: str | None = "0064"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "target_facts",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "target_id", sa.Uuid(), sa.ForeignKey("targets.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("kind", sa.String(32), nullable=False),
        sa.Column("value", sa.String(300), nullable=False),
        sa.Column("place", sa.String(400), nullable=False, server_default=""),
        sa.Column("seen_by", sa.String(80), nullable=False, server_default=""),
        sa.Column(
            "first_scan_id",
            sa.Uuid(),
            sa.ForeignKey("scans.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "last_scan_id", sa.Uuid(), sa.ForeignKey("scans.id", ondelete="SET NULL"), nullable=True
        ),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("target_id", "kind", "value", "place", name="uq_target_fact"),
    )
    op.create_index("ix_target_facts_target_id", "target_facts", ["target_id"])
    op.add_column("scans", sa.Column("next_steps", postgresql.JSONB(), nullable=True))


def downgrade() -> None:
    op.drop_column("scans", "next_steps")
    op.drop_index("ix_target_facts_target_id", table_name="target_facts")
    op.drop_table("target_facts")
