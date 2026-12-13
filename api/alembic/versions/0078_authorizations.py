"""authorization records: what the client's signatory authorized, in versions

Until now a project's own row said what its Rules of Engagement allow: the
window, the switches, a free-text line for who signed. The row could be
changed on an active project, and nothing tied a change to a document
(docs/adr/0005, matrix rows A1a, A1b, A10).

- ``authorizations``: one row per version of a project's authorization. Who
  approved it, the window and the hours of the day, the hosts in scope and
  the ones that must not be touched, the techniques permitted, a rate
  ceiling, who to call when something goes wrong, how data is handled, and
  the signed document with its hash. Rows are never changed or removed: a
  change is the next version. ``project_id`` is kept by value, with the
  project's and the organization's names, so the record is still there when
  the project has been deleted.
- ``projects.authorization_id``: the version in force.
- Every active or closed project that has its Rules of Engagement on file
  gets version 1 from the fields it has today, marked as recorded at this
  migration. What those fields never held (an emergency contact, data
  handling, hosts out of scope, hours of the day, a rate ceiling) is empty
  in that version, and is asked for at the next amendment.

Revision ID: 0078
Revises: 0077b
Create Date: 2026-12-11 09:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0078"
down_revision: str | None = "0077b"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


# Version 1 of every project that is, or was, tested under a document, from the
# fields the project has. (Kept as a constant: tests/test_authorization.py runs
# it over rows it prepared.)
BACKFILL = """
INSERT INTO authorizations (
    id, project_id, version, origin, project_name, organization_name,
    approver_name, signed_on, window_start, window_end, timezone,
    scope, techniques, document_id, document_sha256, document_filename, note
)
SELECT
    gen_random_uuid(), p.id, 1, 'migration', p.name, o.name,
    p.roe_signed_by, p.roe_signed_on, p.window_start, p.window_end, p.timezone,
    COALESCE(
        (
            SELECT jsonb_agg(
                jsonb_build_object(
                    'target_id', t.id::text, 'type', t.type::text,
                    'hostname', t.hostname, 'base_url', t.base_url
                )
                ORDER BY t.created_at, t.id
            )
            FROM targets t
            WHERE t.project_id = p.id
        ),
        '[]'::jsonb
    ),
    jsonb_build_object(
        'private_addresses', p.allow_private_ips,
        'metadata_address', p.allow_metadata_ip,
        'port_scan', p.allow_port_scan,
        'proof', p.allow_proof,
        'filters', p.filters_in_scope,
        'model_requests', p.allow_model_requests,
        'design_to_model', p.allow_design_to_model,
        'destructive', p.allow_destructive
    ),
    d.id, d.sha256, d.filename,
    'Recorded from the project''s own fields when authorization records were '
    'introduced. Nobody was asked again: it says what the project said on that day.'
FROM projects p
JOIN organizations o ON o.id = p.organization_id
JOIN documents d ON d.id = p.roe_document_id
WHERE p.status IN ('active', 'closed') AND NOT p.is_sample
  AND p.authorization_id IS NULL __ONLY__
"""
POINT_PROJECTS = (
    "UPDATE projects p SET authorization_id = a.id FROM authorizations a "
    "WHERE a.project_id = p.id AND a.version = 1 AND p.authorization_id IS NULL"
)


def upgrade() -> None:
    op.create_table(
        "authorizations",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        # By value: the record outlives the project.
        sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("origin", sa.String(16), nullable=False),
        sa.Column("project_name", sa.String(200), nullable=False, server_default=""),
        sa.Column("organization_name", sa.String(200), nullable=False, server_default=""),
        sa.Column("approver_name", sa.String(200), nullable=False, server_default=""),
        sa.Column("approver_title", sa.String(200), nullable=False, server_default=""),
        sa.Column("approver_organization", sa.String(200), nullable=False, server_default=""),
        sa.Column("approver_contact", sa.String(200), nullable=False, server_default=""),
        sa.Column("signed_on", sa.Date(), nullable=True),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("timezone", sa.String(64), nullable=False, server_default="UTC"),
        sa.Column("daily_hours", postgresql.JSONB(), nullable=True),
        sa.Column("scope", postgresql.JSONB(), nullable=False, server_default="[]"),
        sa.Column("out_of_scope", postgresql.JSONB(), nullable=False, server_default="[]"),
        sa.Column("sign_in_hosts", postgresql.JSONB(), nullable=False, server_default="[]"),
        sa.Column("techniques", postgresql.JSONB(), nullable=False, server_default="{}"),
        sa.Column("rate_ceiling", sa.Integer(), nullable=True),
        sa.Column("emergency_contact", sa.String(400), nullable=False, server_default=""),
        sa.Column("data_handling", sa.Text(), nullable=False, server_default=""),
        sa.Column(
            "document_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("documents.id", ondelete="RESTRICT"),
            nullable=True,
        ),
        sa.Column("document_sha256", sa.String(64), nullable=False, server_default=""),
        sa.Column("document_filename", sa.String(255), nullable=False, server_default=""),
        sa.Column("note", sa.Text(), nullable=False, server_default=""),
        # By value, as the audit log keeps its actors: no later change to an
        # account reaches a record.
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_by_name", sa.String(200), nullable=False, server_default=""),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.UniqueConstraint("project_id", "version", name="uq_authorization_project_version"),
        sa.CheckConstraint("version >= 1", name="ck_authorization_version"),
        sa.CheckConstraint("window_end > window_start", name="ck_authorization_window_order"),
        sa.CheckConstraint(
            "origin IN ('activation', 'amendment', 'migration')", name="ck_authorization_origin"
        ),
        sa.CheckConstraint(
            "rate_ceiling IS NULL OR rate_ceiling >= 1", name="ck_authorization_rate_ceiling"
        ),
    )
    op.create_index("ix_authorizations_project_id", "authorizations", ["project_id"])
    op.add_column(
        "projects",
        sa.Column(
            "authorization_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("authorizations.id", ondelete="RESTRICT"),
            nullable=True,
        ),
    )

    op.execute(BACKFILL.replace("__ONLY__", ""))
    op.execute(POINT_PROJECTS)

    # A record is evidence: no row is changed or removed, by anybody. The same
    # guard as the audit log's.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION authorizations_append_only() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'authorizations is append-only: % is not permitted', TG_OP
                USING ERRCODE = 'restrict_violation';
        END;
        $$ LANGUAGE plpgsql;
        """
    )
    op.execute(
        "CREATE TRIGGER authorizations_no_update BEFORE UPDATE ON authorizations "
        "FOR EACH ROW EXECUTE FUNCTION authorizations_append_only()"
    )
    op.execute(
        "CREATE TRIGGER authorizations_no_delete BEFORE DELETE ON authorizations "
        "FOR EACH ROW EXECUTE FUNCTION authorizations_append_only()"
    )
    op.execute(
        "CREATE TRIGGER authorizations_no_truncate BEFORE TRUNCATE ON authorizations "
        "FOR EACH STATEMENT EXECUTE FUNCTION authorizations_append_only()"
    )


def downgrade() -> None:
    # The older schema has no place for a record: the projects keep the fields
    # they had (the columns of ``projects`` were never taken away), and the
    # versions, with what only they held, go.
    op.drop_column("projects", "authorization_id")
    op.execute("DROP TRIGGER IF EXISTS authorizations_no_truncate ON authorizations")
    op.execute("DROP TRIGGER IF EXISTS authorizations_no_delete ON authorizations")
    op.execute("DROP TRIGGER IF EXISTS authorizations_no_update ON authorizations")
    op.drop_index("ix_authorizations_project_id", table_name="authorizations")
    op.drop_table("authorizations")
    op.execute("DROP FUNCTION IF EXISTS authorizations_append_only()")
