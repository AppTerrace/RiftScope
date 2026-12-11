"""the sign-in hosts of existing logins go into the authorization record

From this release a host that a login signs in at (single sign-on, a token's
refresh address) must be named in the project's authorization on record
(matrix row A2c). Projects activated before it have logins whose sign-in
hosts no record names, and their targets would stop being testable at the
upgrade.

So every active project whose logins use a sign-in host its record does not
name gets one more version, marked as recorded at this migration: the version
in force, with those hosts added. Nothing else changes in it, and nobody was
asked again: it says what the logins said on that day. A record is never
changed, which is why this is a new version and not an edit.

No table or column changes. Going back leaves the versions where they are:
they are records, and they are true.

Revision ID: 0080
Revises: 0079
Create Date: 2026-12-11 13:00:00.000000
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0080"
down_revision: str | None = "0079"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NOTE = (
    "Recorded when authorization records began to name sign-in hosts: the hosts the "
    "project's logins signed in at on that day were added. Nobody was asked again."
)

# The names (lower-case, no port) the logins of a project's targets and of
# their further accounts sign in at. (Kept as constants:
# tests/test_sign_in_hosts.py runs them over rows it prepared.)
_USED = """
SELECT DISTINCT lower(split_part(h, ':', 1)) AS name
FROM (
    SELECT jsonb_array_elements_text(t.auth_config->'sign_in_hosts') AS h
    FROM targets t
    WHERE t.project_id = p.id AND jsonb_typeof(t.auth_config->'sign_in_hosts') = 'array'
    UNION ALL
    SELECT jsonb_array_elements_text(i.auth_config->'sign_in_hosts')
    FROM target_identities i
    WHERE i.project_id = p.id AND jsonb_typeof(i.auth_config->'sign_in_hosts') = 'array'
) logins
WHERE split_part(h, ':', 1) <> ''
"""
NEXT_VERSION = """
INSERT INTO authorizations (
    id, project_id, version, origin, project_name, organization_name,
    approver_name, approver_title, approver_organization, approver_contact, signed_on,
    window_start, window_end, timezone, daily_hours, scope, out_of_scope, sign_in_hosts,
    techniques, rate_ceiling, emergency_contact, data_handling,
    document_id, document_sha256, document_filename, note
)
SELECT
    gen_random_uuid(), a.project_id,
    (SELECT max(b.version) + 1 FROM authorizations b WHERE b.project_id = a.project_id),
    'migration', a.project_name, a.organization_name,
    a.approver_name, a.approver_title, a.approver_organization, a.approver_contact, a.signed_on,
    a.window_start, a.window_end, a.timezone, a.daily_hours, a.scope, a.out_of_scope,
    (
        SELECT jsonb_agg(name ORDER BY name)
        FROM (
            SELECT jsonb_array_elements_text(a.sign_in_hosts) AS name
            UNION
            __USED__
        ) every
    ),
    a.techniques, a.rate_ceiling, a.emergency_contact, a.data_handling,
    a.document_id, a.document_sha256, a.document_filename, :note
FROM projects p
JOIN authorizations a ON a.id = p.authorization_id
WHERE p.status = 'active' AND NOT p.is_sample
  AND EXISTS (
      SELECT 1 FROM (__USED__) used
      WHERE NOT a.sign_in_hosts ? used.name
  )
"""
NEXT_VERSION = NEXT_VERSION.replace("__USED__", _USED)  # a constant of this file
POINT_PROJECTS = """
UPDATE projects p SET authorization_id = a.id
FROM authorizations a
WHERE a.project_id = p.id AND a.origin = 'migration' AND a.note = :note
  AND a.version = (SELECT max(b.version) FROM authorizations b WHERE b.project_id = p.id)
"""


def upgrade() -> None:
    import sqlalchemy as sa

    bind = op.get_bind()
    bind.execute(sa.text(NEXT_VERSION), {"note": NOTE})
    bind.execute(sa.text(POINT_PROJECTS), {"note": NOTE})


def downgrade() -> None:
    # The versions stay: a record is not removed.
    pass
