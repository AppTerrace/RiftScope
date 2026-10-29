"""rename engagement to project

"Engagement" is now "Project" throughout: the engagements table, every
engagement_id column, the engagement_status type, and every constraint and
index whose name carries the old word. Renames are metadata-only, so this is
quick and doesn't rewrite rows; in particular renaming audit_log's column does
not fire its append-only row triggers.

The audit hash chain is unaffected: app.audit keeps hashing that column under
its original key, "engagement_id", so existing rows still verify. Historical
audit actions ("engagement.create", ...) are rows and stay as written; the UI
labels them as Project.

Revision ID: 0018
Revises: 0017
Create Date: 2026-10-28 00:00:00.000000
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0018"
down_revision: str | None = "0017"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Tables that reference a project. Listed, not discovered, so the downgrade
# touches exactly what the upgrade did.
_CHILD_TABLES = (
    "targets",
    "scans",
    "findings",
    "spec_documents",
    "catalog_functions",
    "reports",
    "ai_proposals",
    "audit_log",
)


def _rename_names(old: str, new: str) -> None:
    """Rename constraints, then any remaining indexes, whose name contains ``old``.

    Constraint names come first: renaming a primary-key or unique constraint
    renames its backing index too, so the index pass only sees the plain ones.
    """
    sql = """
        DO $$
        DECLARE r record;
        BEGIN
            FOR r IN
                SELECT c.conrelid::regclass AS tbl, c.conname
                FROM pg_constraint c
                JOIN pg_namespace n ON n.oid = c.connamespace
                WHERE n.nspname = current_schema() AND c.conname LIKE '%OLD%'
            LOOP
                EXECUTE format('ALTER TABLE %s RENAME CONSTRAINT %I TO %I',
                               r.tbl, r.conname, replace(r.conname, 'OLD', 'NEW'));
            END LOOP;
            FOR r IN
                SELECT indexname FROM pg_indexes
                WHERE schemaname = current_schema() AND indexname LIKE '%OLD%'
            LOOP
                EXECUTE format('ALTER INDEX %I RENAME TO %I',
                               r.indexname, replace(r.indexname, 'OLD', 'NEW'));
            END LOOP;
        END $$;
        """
    # old/new are the literals passed below, never user input.
    op.execute(sql.replace("OLD", old).replace("NEW", new))


def upgrade() -> None:
    op.rename_table("engagements", "projects")
    op.execute("ALTER TYPE engagement_status RENAME TO project_status")
    for table in _CHILD_TABLES:
        op.alter_column(table, "engagement_id", new_column_name="project_id")
    _rename_names("engagement", "project")
    op.execute("UPDATE ai_proposals SET subject_type = 'project' WHERE subject_type = 'engagement'")


def downgrade() -> None:
    op.execute("UPDATE ai_proposals SET subject_type = 'engagement' WHERE subject_type = 'project'")
    _rename_names("project", "engagement")
    for table in _CHILD_TABLES:
        op.alter_column(table, "project_id", new_column_name="engagement_id")
    op.execute("ALTER TYPE project_status RENAME TO engagement_status")
    op.rename_table("projects", "engagements")
