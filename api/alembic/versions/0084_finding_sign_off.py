"""a finding records its evidence state and who signed it off

Nothing recorded that a person had looked at a finding and vouched for it, or
whether anything stood behind it: a report's body took whatever an engine was
sure of, and an imported finding counted as established (matrix rows B2 and
C3, which name the standards they are read against). Each finding now has:

  - ``evidence_state``: ``recorded`` where a request and its answer, a
    screenshot or a file a person attached is stored for it (what a retest
    kept is evidence of the retest, and does not count); ``described``
    where there is only text (what the engine noted, or the steps a person
    wrote); ``none``;
  - ``signed_off_by`` and ``signed_off_at``: the person who vouched for it,
    and when;
  - ``signed_off_origin``: ``person`` for a sign-off given in the product,
    ``migration`` for one this migration read from the audit log.

What this migration fills in, for the findings already here:

  - the evidence state, from what is stored now;
  - a sign-off for a finding that stands confirmed or was taken further
    (assigned, being fixed, in retest, closed, reopened, risk accepted): the
    newest entry of the audit log that moved it to "confirmed" names who and
    when. A finding in one of those states with no such entry stays without
    a sign-off;
  - a sign-off for an open finding a person typed in (not an imported one)
    that has evidence: the audit entry of its creation names who and when.

Until this version the audit log did not say whether an entry was made with
an API token, so a sign-off read here says ``migration``, not ``person``.

The downgrade drops the four columns. The audit log keeps its entries.

Revision ID: 0084
Revises: 0083
Create Date: 2026-12-11 22:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0084"
down_revision: str | None = "0083"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# The same reading app/signoff.py makes (``STATE_SQL``); written out here so
# that a later change there does not change what this migration did.
_STATE = """
CASE
  WHEN EXISTS (SELECT 1 FROM finding_exchanges e
               WHERE e.finding_id = f.id AND e.role <> 'retest')
    OR EXISTS (SELECT 1 FROM finding_screenshots s WHERE s.finding_id = f.id)
    OR EXISTS (SELECT 1 FROM finding_attachments a
               WHERE a.finding_id = f.id AND a.retest_id IS NULL)
  THEN 'recorded'
  WHEN btrim(f.evidence) <> '' OR btrim(f.steps_to_reproduce) <> '' THEN 'described'
  ELSE 'none'
END
"""


def upgrade() -> None:
    op.add_column(
        "findings",
        sa.Column("evidence_state", sa.String(12), nullable=False, server_default="none"),
    )
    op.add_column(
        "findings",
        sa.Column("signed_off_by", sa.Uuid(), sa.ForeignKey("users.id"), nullable=True),
    )
    op.add_column("findings", sa.Column("signed_off_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "findings",
        sa.Column("signed_off_origin", sa.String(12), nullable=False, server_default=""),
    )
    fill_in(op.get_bind())


def fill_in(bind: sa.Connection) -> None:
    """The evidence state and the sign-offs of the findings already here."""
    bind.execute(sa.text(f"UPDATE findings f SET evidence_state = {_STATE}"))  # noqa: S608
    # Confirmed, or taken further: whoever last moved it to "confirmed".
    bind.execute(
        sa.text(
            """
            UPDATE findings f
            SET signed_off_by = c.actor_id, signed_off_at = c.created_at,
                signed_off_origin = 'migration'
            FROM (
              SELECT DISTINCT ON (a.entity_id) a.entity_id, a.actor_id, a.created_at
              FROM audit_log a
              JOIN users u ON u.id = a.actor_id
              WHERE a.action = 'finding.update' AND a.entity_type = 'finding'
                AND a.details ->> 'to' = 'confirmed'
                AND a.details ->> 'from' IS DISTINCT FROM 'confirmed'
              ORDER BY a.entity_id, a.id DESC
            ) c
            WHERE c.entity_id = f.id::text
              AND f.status::text NOT IN ('open', 'false_positive')
            """
        )
    )
    # Typed in by a person, with evidence, and still open: whoever wrote it.
    bind.execute(
        sa.text(
            """
            UPDATE findings f
            SET signed_off_by = c.actor_id, signed_off_at = c.created_at,
                signed_off_origin = 'migration'
            FROM (
              SELECT DISTINCT ON (a.entity_id) a.entity_id, a.actor_id, a.created_at
              FROM audit_log a
              JOIN users u ON u.id = a.actor_id
              WHERE a.action = 'finding.manual_create' AND a.entity_type = 'finding'
              ORDER BY a.entity_id, a.id
            ) c
            WHERE c.entity_id = f.id::text
              AND f.signed_off_at IS NULL
              AND f.is_manual AND f.source_tool = ''
              AND f.status::text <> 'false_positive'
              AND f.evidence_state <> 'none'
            """
        )
    )


def downgrade() -> None:
    op.drop_column("findings", "signed_off_origin")
    op.drop_column("findings", "signed_off_at")
    op.drop_column("findings", "signed_off_by")
    op.drop_column("findings", "evidence_state")
