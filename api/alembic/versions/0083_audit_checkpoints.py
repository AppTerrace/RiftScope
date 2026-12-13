"""signed checkpoints of the audit log

Part of the approved migration M3 ("a table of signed audit checkpoints").
One new table, append-only by the same kind of trigger as the audit log.
Nothing existing is changed. The downgrade drops the table, and with it the
checkpoints written so far: their signatures stay in the audit log, as the
details of the ``audit.checkpoint`` entries.

Revision ID: 0083
Revises: 0082
Create Date: 2026-12-11 20:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0083"
down_revision: str | None = "0082"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "audit_checkpoints",
        sa.Column("seq", sa.BigInteger(), autoincrement=False, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("through_id", sa.BigInteger(), nullable=False),
        sa.Column("scope", sa.String(length=16), nullable=False),
        sa.Column("chain_ok", sa.Boolean(), nullable=False),
        sa.Column("statement", sa.Text(), nullable=False),
        sa.Column("signature", sa.Text(), nullable=False),
        sa.Column("public_key", sa.Text(), nullable=False),
        sa.Column("key_fingerprint", sa.String(length=64), nullable=False),
        sa.PrimaryKeyConstraint("seq", name=op.f("pk_audit_checkpoints")),
    )
    op.execute(
        """
        CREATE OR REPLACE FUNCTION riftscope_audit_checkpoint_block() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'audit_checkpoints is append-only: % is not permitted', TG_OP
                USING ERRCODE = 'integrity_constraint_violation';
        END;
        $$ LANGUAGE plpgsql;
        """
    )
    for name, when in (
        ("update", "BEFORE UPDATE ON audit_checkpoints FOR EACH ROW"),
        ("delete", "BEFORE DELETE ON audit_checkpoints FOR EACH ROW"),
        ("truncate", "BEFORE TRUNCATE ON audit_checkpoints FOR EACH STATEMENT"),
    ):
        op.execute(
            f"CREATE TRIGGER audit_checkpoints_no_{name} {when} "
            "EXECUTE FUNCTION riftscope_audit_checkpoint_block()"
        )


def downgrade() -> None:
    for name in ("truncate", "delete", "update"):
        op.execute(f"DROP TRIGGER IF EXISTS audit_checkpoints_no_{name} ON audit_checkpoints")
    op.execute("DROP FUNCTION IF EXISTS riftscope_audit_checkpoint_block()")
    op.drop_table("audit_checkpoints")
