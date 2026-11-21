"""browser login: a login the scan's own browser signs in to

Adds ``browser`` to ``target_auth_kind``: a login that needs a real browser —
a page built by script, single sign-on on another host — is signed in to by
the scan's Chromium, and the session it is given is what the scan then
carries (app/scanning/auth.py, render_page.cjs ``login``).

Revision ID: 0050
Revises: 0049
Create Date: 2026-11-21 00:00:04.000000
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0050"
down_revision: str | None = "0049"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("ALTER TYPE target_auth_kind ADD VALUE IF NOT EXISTS 'browser'")


def downgrade() -> None:
    # PostgreSQL cannot drop a value from an enum; 'browser' stays, unused.
    pass
