"""platform features: notifications, API tokens, config history, FP rules, trackers

Adds:
  - notification_channels / notification_deliveries (app/notify.py);
  - api_tokens: personal tokens for CI, stored as a SHA-256 hash (app/api_tokens.py);
  - scan_config_versions: the scan configuration after each change
    (app/scan_config_history.py);
  - suppression_rules and findings.suppressed_by_rule_id: false-positive memory
    (app/suppressions.py);
  - tracker_connections / finding_issue_links: Jira and GitHub Issues sync
    (app/trackers/);
  - findings.risk_expiry_notified_until: which acceptance the "expiring soon"
    notice was sent for (app/risk_acceptance.py).

Revision ID: 0026
Revises: 0021
Create Date: 2026-11-11 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0026"
down_revision: str | None = "0025"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _ts(name: str, **kw) -> sa.Column:
    return sa.Column(
        name, sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False, **kw
    )


def _jsonb(name: str, default: str) -> sa.Column:
    return sa.Column(
        name, postgresql.JSONB(astext_type=sa.Text()), nullable=False, server_default=default
    )


def upgrade() -> None:
    op.create_table(
        "notification_channels",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("url", sa.String(length=2048), nullable=False, server_default=""),
        _jsonb("recipients", "[]"),
        sa.Column("secret_enc", sa.LargeBinary(), nullable=True),
        sa.Column("has_secret", sa.Boolean(), nullable=False, server_default=sa.false()),
        _jsonb("events", "[]"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_by", sa.UUID(), nullable=False),
        _ts("created_at"),
        _ts("updated_at"),
        sa.CheckConstraint("kind IN ('webhook', 'email')", name="ck_notification_channel_kind"),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_table(
        "notification_deliveries",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("channel_id", sa.UUID(), nullable=False),
        sa.Column("event", sa.String(length=64), nullable=False),
        _jsonb("payload", "{}"),
        sa.Column("status", sa.String(length=16), nullable=False, server_default="pending"),
        sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("response_status", sa.Integer(), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=False, server_default=""),
        _ts("created_at"),
        _ts("next_attempt_at"),
        sa.Column("last_attempt_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("delivered_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "status IN ('pending', 'delivered', 'failed')", name="ck_notification_delivery_status"
        ),
        sa.ForeignKeyConstraint(["channel_id"], ["notification_channels.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_notification_deliveries_channel_id", "notification_deliveries", ["channel_id"]
    )
    op.create_index(
        "ix_notification_deliveries_created_at", "notification_deliveries", ["created_at"]
    )
    op.create_index(
        "ix_notification_deliveries_due", "notification_deliveries", ["status", "next_attempt_at"]
    )

    op.create_table(
        "api_tokens",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("user_id", sa.UUID(), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("prefix", sa.String(length=16), nullable=False),
        sa.Column("read_only", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        _ts("created_at"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token_hash", name="uq_api_tokens_token_hash"),
    )
    op.create_index("ix_api_tokens_user_id", "api_tokens", ["user_id"])

    op.create_table(
        "scan_config_versions",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=True), nullable=False),
        _ts("created_at"),
        sa.Column("actor_id", sa.UUID(), nullable=True),
        sa.Column("actor_email", sa.String(length=320), nullable=False, server_default=""),
        sa.Column("action", sa.String(length=100), nullable=False),
        _jsonb("summary", "[]"),
        _jsonb("details", "{}"),
        sa.Column("document", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.ForeignKeyConstraint(["actor_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "suppression_rules",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("organization_id", sa.UUID(), nullable=False),
        sa.Column("test_class", sa.String(length=50), nullable=False, server_default=""),
        sa.Column("cwe", sa.String(length=32), nullable=False, server_default=""),
        sa.Column("param", sa.String(length=200), nullable=False, server_default=""),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("expires_on", sa.Date(), nullable=True),
        sa.Column("source_finding_id", sa.UUID(), nullable=True),
        sa.Column("created_by", sa.UUID(), nullable=False),
        _ts("created_at"),
        _ts("updated_at"),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_suppression_rules_organization_id", "suppression_rules", ["organization_id"]
    )
    op.add_column("findings", sa.Column("suppressed_by_rule_id", sa.UUID(), nullable=True))
    op.create_foreign_key(
        "fk_findings_suppressed_by_rule",
        "findings",
        "suppression_rules",
        ["suppressed_by_rule_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index("ix_findings_suppressed_by_rule_id", "findings", ["suppressed_by_rule_id"])
    op.add_column("findings", sa.Column("risk_expiry_notified_until", sa.Date(), nullable=True))

    op.create_table(
        "tracker_connections",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("project_id", sa.UUID(), nullable=False),
        sa.Column("provider", sa.String(length=16), nullable=False),
        _jsonb("config", "{}"),
        sa.Column("secret_enc", sa.LargeBinary(), nullable=True),
        sa.Column("created_by", sa.UUID(), nullable=False),
        _ts("created_at"),
        _ts("updated_at"),
        sa.CheckConstraint("provider IN ('jira', 'github')", name="ck_tracker_provider"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("project_id", name="uq_tracker_connection_project"),
    )
    op.create_index("ix_tracker_connections_project_id", "tracker_connections", ["project_id"])
    op.create_table(
        "finding_issue_links",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("finding_id", sa.UUID(), nullable=False),
        sa.Column("project_id", sa.UUID(), nullable=False),
        sa.Column("provider", sa.String(length=16), nullable=False),
        sa.Column("external_key", sa.String(length=100), nullable=False),
        sa.Column("url", sa.String(length=2048), nullable=False, server_default=""),
        sa.Column("state", sa.String(length=16), nullable=False, server_default="open"),
        sa.Column("state_detail", sa.String(length=100), nullable=False, server_default=""),
        sa.Column("last_synced_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("sync_error", sa.Text(), nullable=False, server_default=""),
        sa.Column("closed_comment_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("closed_comment_attempts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_by", sa.UUID(), nullable=False),
        _ts("created_at"),
        _ts("updated_at"),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("finding_id", name="uq_finding_issue_link_finding"),
    )
    op.create_index("ix_finding_issue_links_finding_id", "finding_issue_links", ["finding_id"])
    op.create_index("ix_finding_issue_links_project_id", "finding_issue_links", ["project_id"])


def downgrade() -> None:
    op.drop_table("finding_issue_links")
    op.drop_table("tracker_connections")
    op.drop_column("findings", "risk_expiry_notified_until")
    op.drop_index("ix_findings_suppressed_by_rule_id", table_name="findings")
    op.drop_constraint("fk_findings_suppressed_by_rule", "findings", type_="foreignkey")
    op.drop_column("findings", "suppressed_by_rule_id")
    op.drop_table("suppression_rules")
    op.drop_table("scan_config_versions")
    op.drop_table("api_tokens")
    op.drop_table("notification_deliveries")
    op.drop_table("notification_channels")
