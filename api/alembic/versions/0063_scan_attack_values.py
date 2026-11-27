"""scan attack values: what an administrator added to what the attack classes send

The strings the SQL-injection and command-injection classes write after a
value were constants. They are values now (app/scanning/attack_values.py):
the built-in ones, those of an installed definition package
(``AttackValueSet``), and an administrator's own — this table. Each passes
the lint of its tactic when it is saved and again when a run loads it.

Revision ID: 0063
Revises: 0062
Create Date: 2026-11-26 00:00:08.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0063"
down_revision: str | None = "0062"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "scan_attack_values",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("tactic", sa.String(32), nullable=False),
        sa.Column("text", sa.String(300), nullable=False),
        sa.Column("pair", sa.String(300), nullable=False, server_default=""),
        sa.Column("context", sa.String(16), nullable=False, server_default=""),
        sa.Column("database", sa.String(32), nullable=False, server_default=""),
        sa.Column("system", sa.String(16), nullable=False, server_default=""),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default="true"),
        sa.Column("created_by", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.UniqueConstraint("tactic", "text", name="uq_attack_value_tactic_text"),
    )
    op.create_index("ix_scan_attack_values_tactic", "scan_attack_values", ["tactic"])


def downgrade() -> None:
    op.drop_index("ix_scan_attack_values_tactic", table_name="scan_attack_values")
    op.drop_table("scan_attack_values")
