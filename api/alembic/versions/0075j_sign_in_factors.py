"""sign-in to RiftScope itself: a second factor, groups to roles, SAML

An account that signs in with a password may add a code from an
authenticator app (RFC 6238). Its shared secret is kept encrypted (as target
credentials are), with the secret of an enrolment that was started and not yet
confirmed beside it, and the last 30-second step a code was taken for, so a
code is never taken twice. Its ten recovery codes are kept as hashes, each
used once.

An administrator may give roles by the groups the identity provider names:
one row of settings. A SAML identity is linked to an account the way an
OpenID Connect one is, by issuer and subject. An assertion that was taken is
remembered until it would have expired anyway, so it is taken once.

Revision ID: 0075j
Revises: 0074h
Create Date: 2026-11-28 00:00:10.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0075j"
down_revision: str | None = "0074h"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("users", sa.Column("totp_secret_enc", sa.LargeBinary(), nullable=True))
    op.add_column("users", sa.Column("totp_pending_enc", sa.LargeBinary(), nullable=True))
    op.add_column("users", sa.Column("totp_enabled_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("users", sa.Column("totp_last_step", sa.BigInteger(), nullable=True))
    op.add_column("users", sa.Column("saml_issuer", sa.String(500), nullable=True))
    op.add_column("users", sa.Column("saml_subject", sa.String(255), nullable=True))
    op.create_unique_constraint("uq_users_saml", "users", ["saml_issuer", "saml_subject"])

    op.create_table(
        "user_recovery_codes",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
            index=True,
        ),
        sa.Column("code_hash", sa.String(64), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.UniqueConstraint("user_id", "code_hash", name="uq_user_recovery_codes_hash"),
    )

    op.create_table(
        "sign_in_settings",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("group_mapping_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("group_claim", sa.String(200), nullable=False, server_default="groups"),
        sa.Column("group_roles", postgresql.JSONB(), nullable=False, server_default="[]"),
        sa.Column("updated_by", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id")),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    )

    op.create_table(
        "saml_replay",
        sa.Column("key", sa.String(300), primary_key=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False, index=True),
    )


def downgrade() -> None:
    op.drop_table("saml_replay")
    op.drop_table("sign_in_settings")
    op.drop_table("user_recovery_codes")
    op.drop_constraint("uq_users_saml", "users", type_="unique")
    for column in (
        "saml_subject",
        "saml_issuer",
        "totp_last_step",
        "totp_enabled_at",
        "totp_pending_enc",
        "totp_secret_enc",
    ):
        op.drop_column("users", column)
