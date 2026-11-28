"""more ways a scan signs in, and a code a person types on its way to a run

Adds ``digest`` and ``certificate`` to ``target_auth_kind``: HTTP Digest
credentials answered per challenge (app/scanning/digest.py), and a client
certificate that is a target's whole credential (app/scanning/client_cert.py).
What else a login may now carry — a client certificate beside its kind, a
signing rule, a refresh address — lives in the columns a login already has:
its settings in ``auth_config``, its secrets in ``auth_secret_enc``.

Adds ``scan_code_offers``: a code a person typed for a scan that waits for one
at its sign-in, encrypted, for the seconds until the executor that runs the
scan reads it and deletes the row (app/scanning/code_wait.py).

Revision ID: 0075f
Revises: 0075r
Create Date: 2026-11-28 00:00:01.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0075f"
down_revision: str | None = "0075r"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("ALTER TYPE target_auth_kind ADD VALUE IF NOT EXISTS 'digest'")
    op.execute("ALTER TYPE target_auth_kind ADD VALUE IF NOT EXISTS 'certificate'")
    op.create_table(
        "scan_code_offers",
        sa.Column(
            "scan_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("scans.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("code_enc", sa.LargeBinary(), nullable=False),
        sa.Column("offered_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("scan_code_offers")
    # PostgreSQL cannot drop a value from an enum; 'digest' and 'certificate'
    # stay, unused.
