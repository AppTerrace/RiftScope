"""authenticated scanning: per-target login credentials

Adds a target's authenticated-scan configuration:
  - targets.auth_kind (none | header | cookie | api_key | form);
  - targets.auth_config (non-secret fields: header/field names, login URL,
    username, logged-in check, logout markers);
  - targets.auth_secret_enc (the encrypted secret values);
  - targets.auth_updated_at / auth_updated_by (who last set them).

Revision ID: 0019
Revises: 0018
Create Date: 2026-10-29 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0019"
down_revision: str | None = "0018"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_AUTH_KIND = sa.Enum("none", "header", "cookie", "api_key", "form", name="target_auth_kind")


def upgrade() -> None:
    bind = op.get_bind()
    _AUTH_KIND.create(bind, checkfirst=True)
    op.add_column(
        "targets",
        sa.Column(
            "auth_kind",
            _AUTH_KIND,
            nullable=False,
            server_default="none",
        ),
    )
    op.add_column(
        "targets",
        sa.Column(
            "auth_config",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
    )
    op.add_column("targets", sa.Column("auth_secret_enc", sa.LargeBinary(), nullable=True))
    op.add_column(
        "targets", sa.Column("auth_updated_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column("targets", sa.Column("auth_updated_by", sa.UUID(), nullable=True))
    op.create_foreign_key(
        "fk_targets_auth_updated_by", "targets", "users", ["auth_updated_by"], ["id"]
    )


def downgrade() -> None:
    op.drop_constraint("fk_targets_auth_updated_by", "targets", type_="foreignkey")
    op.drop_column("targets", "auth_updated_by")
    op.drop_column("targets", "auth_updated_at")
    op.drop_column("targets", "auth_secret_enc")
    op.drop_column("targets", "auth_config")
    op.drop_column("targets", "auth_kind")
    _AUTH_KIND.drop(op.get_bind(), checkfirst=True)
