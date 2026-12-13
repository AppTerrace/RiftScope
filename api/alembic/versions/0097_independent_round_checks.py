"""Optional second-person checks of saved reviews. No historical checks are inferred.

Downgrading removes independent checks but keeps the original reviews.
"""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "0097"
down_revision = "0096"
branch_labels = None
depends_on = None

TABLE = "pentest_round_reviews"


def upgrade() -> None:
    op.add_column(TABLE, sa.Column("verified_by", postgresql.UUID(as_uuid=True)))
    op.add_column(TABLE, sa.Column("verified_at", sa.DateTime(timezone=True)))
    op.add_column(TABLE, sa.Column("verification_decision", sa.String(8)))
    op.add_column(TABLE, sa.Column("verification_note", sa.Text()))
    op.create_foreign_key(
        "fk_round_review_verifier", TABLE, "users", ["verified_by"], ["id"], ondelete="SET NULL"
    )
    op.create_check_constraint(
        "ck_round_review_verifier",
        TABLE,
        "verified_by IS NULL OR reviewer_id IS NULL OR verified_by <> reviewer_id",
    )
    op.create_check_constraint(
        "ck_round_review_verification",
        TABLE,
        "(verification_decision IS NULL AND verified_at IS NULL AND verified_by IS NULL "
        "AND verification_note IS NULL) OR "
        "(verification_decision IS NOT NULL AND verification_decision IN ('agree','return') "
        "AND verified_at IS NOT NULL AND verification_note IS NOT NULL "
        "AND length(btrim(verification_note)) > 0)",
    )


def downgrade() -> None:
    op.drop_constraint("ck_round_review_verification", TABLE, type_="check")
    op.drop_constraint("ck_round_review_verifier", TABLE, type_="check")
    op.drop_constraint("fk_round_review_verifier", TABLE, type_="foreignkey")
    for column in ("verification_note", "verification_decision", "verified_at", "verified_by"):
        op.drop_column(TABLE, column)
