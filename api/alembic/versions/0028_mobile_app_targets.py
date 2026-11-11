"""mobile app targets

Adds the value 'mobile_app' to the target_type enum. An Android app is now a
target of its own in a project, created by uploading its APK, instead of a
file attached to a web or API target.

No rows are rewritten: an analysis made before this, attached to a web or API
target, stays where it is with its findings.

Revision ID: 0028
Revises: 0027
Create Date: 2026-11-11 00:00:00.000000
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0028"
down_revision: str | None = "0027"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("ALTER TYPE target_type ADD VALUE IF NOT EXISTS 'mobile_app'")


def downgrade() -> None:
    # PostgreSQL cannot drop a value from an enum, and the older code does not
    # know 'mobile_app'. The mobile app targets go, with what hangs off them;
    # the unused value stays in the type.
    mobile = "(SELECT id FROM targets WHERE type::text = 'mobile_app')"
    for table in ("findings", "apk_analyses", "verification_attempts"):
        op.execute(f"DELETE FROM {table} WHERE target_id IN {mobile}")  # noqa: S608
    op.execute("DELETE FROM targets WHERE type::text = 'mobile_app'")
