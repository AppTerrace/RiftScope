"""What the installation holds about a person: handing it over, and erasing it
(matrix rows E7b and E7c; roadmap package P0-13).

The people this is about are the installation's own accounts: the testing
firm's staff and the client's people who were given a sign-in. Personal data
of a target's users that a scan captured is evidence, and is handled as
evidence: masked when captured (app/redaction.py), encrypted when stored,
and removed by the retention periods (app/retention.py).

Erasing an account
------------------
An account that has done work cannot be deleted: findings, scans, approvals
and reports refer to it by id, and those records have to keep saying that
*someone* did what they record. So the row stays and stops being about a
person: its address and name are replaced by placeholders, everything it
signed in with is removed, and what was the person's own goes (API tokens,
recovery codes, conversations with the AI layer, unconfirmed drafts,
membership and tester entries). It is marked ``erased_at`` and can never
sign in or be enabled again.

What erasing does not reach, and says so in its answer:

  - Audit entries written before migration 0088 name their actor by address
    and are kept: an entry cannot be rewritten without breaking the chain
    that shows the log was not rewritten (roadmap decision 7). Entries
    written since carry the account's id and a keyed pseudonym.
  - Authorization records name who recorded each version, by value, and the
    database refuses any change to them: they are the engagement's record
    that testing was permitted.
  - Stored reports are documents as they were issued, and encrypted: one
    that named the person as a tester still does, until the retention
    period for reports removes it.
  - Free text people wrote (a finding's notes, a comment) is not searched
    for names. The address is searched for everywhere it could be read
    (``leftovers``), and where it is still found is reported.

Whether an entry that names a person may be kept after that person asked to
be erased is a legal question (UU PDP Pasal 43 and 44 name the cases, and
both end "sesuai dengan ketentuan peraturan perundang-undangan"); the
product makes it visible and leaves the answer to the operator's counsel.
"""

from __future__ import annotations

import argparse
import sys
import time
import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import JSON, String, Text, cast, delete, func, or_, select, text, update
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app import audit
from app.db import Base
from app.models import (
    AiConversation,
    ApiToken,
    AuditLog,
    Finding,
    FindingDraft,
    Organization,
    Project,
    ProjectMember,
    ProjectTester,
    RecoveryCode,
    ScanConfigVersion,
    User,
    UserSession,
)
from app.rbac import Role

FORMAT = "riftscope.personal-data.v1"
# Audit entries one export holds; the count says how many there are in all.
EXPORT_AUDIT_ENTRIES = 5000
# How long the search for an address may spend in one column, and in all:
# the columns it did not reach are named in its answer.
_SEARCH_MS = 5000
_SEARCH_ALL_S = 60.0
# Tables the search for an address leaves out: the audit log is reported by
# itself (its earlier entries are kept by decision), and the account's own
# row is what erasing rewrites.
_NOT_SEARCHED = frozenset({"audit_log", "users", "alembic_version"})


def placeholder_address(user_id: uuid.UUID) -> str:
    return f"erased-{user_id}@erased.invalid"


# ── Where an account is referred to ──────────────────────────────────────────


def references(db: Session, user: User) -> list[dict[str, Any]]:
    """Every column that refers to an account, with how many rows refer to
    this one: read from the schema, so a table added later is counted
    without being listed here."""
    out = []
    for table in Base.metadata.sorted_tables:
        for column in table.columns:
            if not any(fk.column.table.name == "users" for fk in column.foreign_keys):
                continue
            rows = int(
                db.scalar(select(func.count()).select_from(table).where(column == user.id)) or 0
            )
            if rows:
                out.append({"table": table.name, "column": column.name, "rows": rows})
    return out


def leftovers(db: Session, address: str) -> dict[str, list[Any]]:
    """Where the address can still be read: every text and JSON column of
    every table but the audit log and the accounts themselves, searched for
    it. ``found`` lists table, column and how many rows; ``not_searched``
    the columns whose search did not end in time, or was not begun because
    the whole search had taken its time. Encrypted columns are
    bytes and cannot be searched: evidence, stored reports and documents
    are not covered by this, and the erasure's answer says so."""
    found: list[dict[str, Any]] = []
    skipped: list[str] = []
    needle = address.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    until = time.monotonic() + _SEARCH_ALL_S
    for table in Base.metadata.sorted_tables:
        if table.name in _NOT_SEARCHED:
            continue
        for column in table.columns:
            if not isinstance(column.type, (String, Text, JSON, JSONB)):
                continue
            if time.monotonic() > until:
                skipped.append(f"{table.name}.{column.name}")
                continue
            query = (
                select(func.count())
                .select_from(table)
                .where(cast(column, Text).ilike(f"%{needle}%", escape="\\"))
            )
            try:
                with db.begin_nested():
                    db.execute(text(f"SET LOCAL statement_timeout = {_SEARCH_MS}"))
                    rows = int(db.scalar(query) or 0)
                    db.execute(text("SET LOCAL statement_timeout = 0"))
            except DBAPIError:
                skipped.append(f"{table.name}.{column.name}")
                continue
            if rows:
                found.append({"table": table.name, "column": column.name, "rows": rows})
    return {"found": found, "not_searched": skipped}


def _entries_about(user: User, address: str) -> Any:
    """Audit entries by this account or about it, under its id or the
    address earlier entries were written with."""
    return or_(
        AuditLog.actor_id == user.id,
        AuditLog.actor_email == address,
        (AuditLog.entity_type == "user") & (AuditLog.entity_id == str(user.id)),
    )


# ── Handing it over ──────────────────────────────────────────────────────────


def _when(value: datetime | None) -> str | None:
    return value.astimezone(UTC).isoformat() if value is not None else None


def personal_data(db: Session, user: User, *, own: bool) -> dict[str, Any]:
    """What the installation holds about one account, as one JSON document:
    the account, how it signs in (never a secret), its tokens by name, the
    projects it is named in, every record that refers to it (counted, by
    table and column), its conversations with the AI layer, and the audit
    entries by it or about it.

    ``own``: the person asked for their own file. Only then does it hold
    what they asked the AI layer and what it answered: a conversation is
    its owner's, and no role reads another person's (app/ai/ask). The file
    an administrator takes for someone says how many there are.

    UU PDP Pasal 13(1) gives a person the right to their data "dalam bentuk
    yang sesuai dengan struktur dan/atau format yang lazim digunakan atau
    dapat dibaca oleh sistem elektronik"; JSON is that here."""
    organization = db.get(Organization, user.organization_id) if user.organization_id else None
    tokens = db.scalars(select(ApiToken).where(ApiToken.user_id == user.id)).all()
    names = dict(db.execute(select(Project.id, Project.name)).all())
    testers = db.scalars(select(ProjectTester).where(ProjectTester.user_id == user.id)).all()
    member_of = db.scalars(
        select(ProjectMember.project_id).where(ProjectMember.user_id == user.id)
    ).all()
    conversations = db.scalars(
        select(AiConversation)
        .where(AiConversation.user_id == user.id)
        .order_by(AiConversation.created_at)
    ).all()
    about = _entries_about(user, user.email)
    entries = db.scalars(
        select(AuditLog).where(about).order_by(AuditLog.id).limit(EXPORT_AUDIT_ENTRIES)
    ).all()
    return {
        "format": FORMAT,
        "generated_at": _when(datetime.now(UTC)),
        "account": {
            "id": str(user.id),
            "email": user.email,
            "name": user.name,
            "role": user.role.value,
            "organization": organization.name if organization is not None else None,
            "active": user.is_active,
            "created_at": _when(user.created_at),
            "last_sign_in_at": _when(user.last_login_at),
            "erased_at": _when(user.erased_at),
        },
        "sign_in": {
            "password": user.password_hash is not None,
            "must_change_password": user.must_change_password,
            "second_factor_since": _when(user.totp_enabled_at),
            "openid_connect": (
                {"issuer": user.oidc_issuer, "subject": user.oidc_subject}
                if user.oidc_subject
                else None
            ),
            "saml": (
                {"issuer": user.saml_issuer, "subject": user.saml_subject}
                if user.saml_subject
                else None
            ),
            "failed_sign_ins": user.failed_logins,
            "locked_until": _when(user.locked_until),
        },
        "api_tokens": [
            {
                "name": t.name,
                "prefix": t.prefix,
                "read_only": t.read_only,
                "created_at": _when(t.created_at),
                "last_used_at": _when(t.last_used_at),
                "expires_at": _when(t.expires_at),
                "revoked_at": _when(t.revoked_at),
            }
            for t in tokens
        ],
        "sessions": [
            {
                "began_at": _when(s.created_at),
                "method": s.method,
                "address": s.ip,
                "browser": s.user_agent,
                "last_used_at": _when(s.last_seen_at),
                "ended_at": _when(s.ended_at),
                "ended_because": s.ended_reason,
            }
            for s in db.scalars(
                select(UserSession)
                .where(UserSession.user_id == user.id)
                .order_by(UserSession.created_at)
            )
        ],
        "member_of_restricted_projects": [
            {"project_id": str(p), "project": names.get(p, "")} for p in member_of
        ],
        "named_as_tester": [
            {
                "project_id": str(t.project_id),
                "project": names.get(t.project_id, ""),
                "role_in_test": t.role_in_test,
                "qualifications": t.qualifications,
            }
            for t in testers
        ],
        "records_that_refer_to_the_account": references(db, user),
        "ai_conversations": {
            "in_all": len(conversations),
            "conversations": [
                {
                    "project_id": str(c.project_id),
                    "project": names.get(c.project_id, ""),
                    "title": c.title,
                    "created_at": _when(c.created_at),
                    "messages": [
                        {"role": m.role, "text": m.text, "at": _when(m.created_at)}
                        for m in sorted(c.messages, key=lambda m: m.position)
                    ],
                }
                for c in conversations
            ]
            if own
            else [],
        },
        "audit": {
            "entries_in_all": int(
                db.scalar(select(func.count()).select_from(AuditLog).where(about)) or 0
            ),
            "entries": [audit.export_line(e) for e in entries],
        },
        "not_in_this_file": [
            "Evidence, stored reports and uploaded documents are encrypted and are not "
            "searched for a person's name or address.",
            "Free text written by the person (notes, comments, finding text) is part of "
            "the records counted above, by table, and is not copied here.",
            *(
                []
                if own
                else [
                    "The person's conversations with the AI layer are counted and not "
                    "copied: only their owner reads them. Signed in, the person takes the "
                    "file that holds them under Account."
                ]
            ),
        ],
    }


# ── Erasing ──────────────────────────────────────────────────────────────────


def _active_admins(db: Session) -> int:
    return int(
        db.scalar(
            select(func.count())
            .select_from(User)
            .where(User.role == Role.ADMIN, User.is_active.is_(True))
        )
        or 0
    )


def erase_account(db: Session, user: User, actor: User, ip: str = "") -> dict[str, Any]:
    """Erase an account's personal data; the caller commits. Returns what
    was removed, what is kept and why, and where the address can still be
    read. See the module's text for what this reaches and what it does not."""
    if user.erased_at is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "This account was erased already")
    if user.id == actor.id:
        raise HTTPException(status.HTTP_409_CONFLICT, "You cannot erase your own account")
    if user.role == Role.ADMIN and user.is_active and _active_admins(db) <= 1:
        raise HTTPException(status.HTTP_409_CONFLICT, "Cannot erase the last active admin")

    address = user.email
    named = audit.pseudonym(address)

    def gone(statement: Any) -> int:
        return int(getattr(db.execute(statement), "rowcount", 0) or 0)

    removed = {
        "api_tokens": gone(delete(ApiToken).where(ApiToken.user_id == user.id)),
        "recovery_codes": gone(delete(RecoveryCode).where(RecoveryCode.user_id == user.id)),
        # Each holds an address and a browser.
        "sessions": gone(delete(UserSession).where(UserSession.user_id == user.id)),
        "ai_conversations": gone(delete(AiConversation).where(AiConversation.user_id == user.id)),
        "unconfirmed_drafts": gone(
            delete(FindingDraft).where(
                FindingDraft.owner_id == user.id, FindingDraft.status != "confirmed"
            )
        ),
        "project_memberships": gone(delete(ProjectMember).where(ProjectMember.user_id == user.id)),
        "tester_entries": gone(delete(ProjectTester).where(ProjectTester.user_id == user.id)),
    }
    # Copies of the name and address kept beside an id, where the record is
    # the installation's to change.
    rewritten = {
        "halted_by_name": gone(
            update(Project)
            .where(Project.halted_by == user.id, Project.halted_by_name != "")
            .values(halted_by_name=audit.ERASED)
        ),
        "scan_config_versions": gone(
            update(ScanConfigVersion)
            .where(ScanConfigVersion.actor_id == user.id, ScanConfigVersion.actor_email != "")
            .values(actor_email="")
        ),
        # Nobody works a finding from an account that cannot sign in.
        "finding_assignments": gone(
            update(Finding).where(Finding.assignee_id == user.id).values(assignee_id=None)
        ),
    }

    user.email = placeholder_address(user.id)
    user.name = audit.ERASED
    user.is_active = False
    user.password_hash = None
    user.must_change_password = False
    user.oidc_issuer = user.oidc_subject = None
    user.saml_issuer = user.saml_subject = None
    user.totp_secret_enc = user.totp_pending_enc = None
    user.totp_enabled_at = None
    user.totp_last_step = None
    user.failed_logins = 0
    user.locked_until = None
    user.last_login_at = None
    user.session_version += 1
    user.erased_at = datetime.now(UTC)
    db.flush()

    earlier_entries = int(
        db.scalar(select(func.count()).select_from(AuditLog).where(AuditLog.actor_email == address))
        or 0
    )
    left = leftovers(db, address)
    kept = {
        "records_that_refer_to_the_account": sum(r["rows"] for r in references(db, user)),
        "earlier_audit_entries_with_the_address": earlier_entries,
    }
    audit.record(
        db,
        actor=actor,
        action="user.erase",
        entity_type="user",
        entity_id=user.id,
        ip=ip,
        # The address is not written here either: its pseudonym is, so that
        # whoever holds the key and the address can find this entry.
        details={
            "account": named,
            "removed": removed,
            "rewritten": rewritten,
            "kept": kept,
            "address_still_found_in": [f"{f['table']}.{f['column']}" for f in left["found"]],
            "not_searched": left["not_searched"],
        },
    )
    return {
        "removed": removed,
        "rewritten": rewritten,
        "kept": kept,
        "address_still_found": left["found"],
        "not_searched": left["not_searched"],
        "pseudonym": named,
    }


# ── A client organization ────────────────────────────────────────────────────


def remove_organization(db: Session, org: Organization, actor: User, ip: str = "") -> dict:
    """Delete a client organization with every project of it; the caller
    commits. Each project goes as ``DELETE /projects/{id}`` removes it, with
    its own audit entry, and what that keeps is kept here too: the
    authorization records and the documents recorded with them.

    Refused while an account that was not erased is pinned to the
    organization: those are people, and what becomes of each is decided one
    by one (erase it, or pin it elsewhere). Erased accounts lose the pin."""
    from app.routers.projects import remove_project

    if org.is_sample:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Organization not found")
    pinned = int(
        db.scalar(
            select(func.count())
            .select_from(User)
            .where(User.organization_id == org.id, User.erased_at.is_(None))
        )
        or 0
    )
    if pinned:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"{pinned} account(s) are pinned to this organization: erase each, or change its "
            "organization, first",
        )
    projects = list(db.scalars(select(Project).where(Project.organization_id == org.id)))
    names = [p.name for p in projects]
    for project in projects:
        remove_project(db, project, actor, ip)
    unpinned = int(
        getattr(
            db.execute(
                update(User).where(User.organization_id == org.id).values(organization_id=None)
            ),
            "rowcount",
            0,
        )
        or 0
    )
    name, org_id = org.name, org.id
    # remove_project deletes an organization that was only the sample's; a
    # client's is still here.
    db.flush()
    still = db.get(Organization, org_id)
    if still is not None:
        db.delete(still)
        db.flush()
    audit.record(
        db,
        actor=actor,
        action="organization.delete",
        entity_type="organization",
        entity_id=org_id,
        ip=ip,
        details={"name": name, "projects": names, "erased_accounts_unpinned": unpinned},
    )
    return {"projects": len(names), "erased_accounts_unpinned": unpinned}


# ── Command line ─────────────────────────────────────────────────────────────


def main(argv: list[str] | None = None) -> int:
    """``python -m app.privacy pseudonym <address>``: the pseudonym new
    audit entries carry for an address, under every data key this process
    holds (the one in use first). It is how someone who holds the key finds
    a person's entries, or shows that there are none, after the account's
    address is gone from everything else."""
    parser = argparse.ArgumentParser(prog="python -m app.privacy")
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("pseudonym", help="the audit pseudonym of an address")
    one.add_argument("address")
    args = parser.parse_args(argv)
    held = audit.pseudonyms(args.address)
    if not held:
        print("This process holds no data key (RS_DATA_KEY).", file=sys.stderr)
        return 1
    for value in held:
        print(value)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
