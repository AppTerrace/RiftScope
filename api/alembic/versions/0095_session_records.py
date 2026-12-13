"""a record for each session, so that one can be listed and ended (M12)

A session was a signed token and nothing else: the server kept no record of
it, so it could not be listed, could not be ended by itself (signing out
ended every session of the account), and could not end for want of use.
OWASP ASVS 5.0.0 V7.3.1 asks for an inactivity timeout, V7.5.2 for a list a
person can end sessions from, V7.4.5 for an administrator to end a user's,
V7.2.4 for the earlier session to end when a new one is issued.

  - ``user_sessions``: one row for each session that is issued, named by the
    ``sid`` claim of its token. When it began and how (``method``), from
    which address and browser, when it was last used, when it ends at the
    latest, and when and why it was ended. ``session_version`` is the
    account's at the time: raising the account's (a new password, a changed
    role, a disabled account) still ends every session at once.

No row is made for a session that exists: its token names no record, and a
token without one is refused from this version on. **Everyone signs in again
once** after the upgrade (the owner's decision, roadmap M12).

The address and the browser are personal data of the account's holder: the
rows go with the account (ON DELETE CASCADE), are removed when the account
is erased, and a row is removed 30 days after its session ended (app/sessions.py).

The downgrade drops the table. The application of the version before takes
no session issued since, ended or not: every token of this version names an
audience (app/keys.py, ``read_note``), which that version's reader asked for
none of and so refuses (tests/test_token_kinds.py). Everyone signs in again
after a downgrade as well; there is nothing to do for it.

Revision ID: 0095
Revises: 0094
Create Date: 2026-12-12 10:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0095"
down_revision: str | None = "0094"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "user_sessions",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("session_version", sa.Integer(), nullable=False),
        sa.Column("method", sa.String(length=20), nullable=False),
        sa.Column("ip", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("user_agent", sa.String(length=300), nullable=False, server_default=""),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ended_reason", sa.String(length=40), nullable=True),
    )
    op.create_index("ix_user_sessions_user_id", "user_sessions", ["user_id"])


def downgrade() -> None:
    op.drop_index("ix_user_sessions_user_id", table_name="user_sessions")
    op.drop_table("user_sessions")
