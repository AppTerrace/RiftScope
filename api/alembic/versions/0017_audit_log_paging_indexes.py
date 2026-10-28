"""audit log paging and search indexes

The audit page now pages and filters on the server. Every list query is
``ORDER BY id DESC LIMIT n``, so the filterable columns get composite
``(column, id)`` indexes that serve both the filter and the order without a
sort. The free-text search matches substrings, which a btree can't, so it gets
a pg_trgm GIN index over the same expression ``app.audit.search_text`` builds.

Revision ID: 0017
Revises: 0016
Create Date: 2026-10-28 00:00:00.000000
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0017"
down_revision: str | None = "0016"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Must stay identical to app.audit.search_text, or the planner won't use the index.
_SEARCH_EXPR = (
    "(action || ' ' || actor_email || ' ' || entity_type || ' ' || entity_id"
    " || ' ' || details::text)"
)


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
    # (action, id) covers everything the single-column action index did.
    op.drop_index("ix_audit_log_action", table_name="audit_log")
    op.create_index("ix_audit_log_action_id", "audit_log", ["action", "id"])
    op.create_index("ix_audit_log_entity_type_id", "audit_log", ["entity_type", "id"])
    op.create_index("ix_audit_log_actor_email_id", "audit_log", ["actor_email", "id"])
    op.create_index("ix_audit_log_created_at", "audit_log", ["created_at"])
    op.execute(
        f"CREATE INDEX ix_audit_log_search ON audit_log USING gin ({_SEARCH_EXPR} gin_trgm_ops)"
    )


def downgrade() -> None:
    op.drop_index("ix_audit_log_search", table_name="audit_log")
    op.drop_index("ix_audit_log_created_at", table_name="audit_log")
    op.drop_index("ix_audit_log_actor_email_id", table_name="audit_log")
    op.drop_index("ix_audit_log_entity_type_id", table_name="audit_log")
    op.drop_index("ix_audit_log_action_id", table_name="audit_log")
    op.create_index("ix_audit_log_action", "audit_log", ["action"])
    # pg_trgm is left installed: other objects may have come to depend on it.
