import uuid
from datetime import date, datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    Enum,
    ForeignKey,
    Identity,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, deferred, mapped_column, relationship

from app.db import Base, TimestampMixin
from app.enums import (
    Criticality,
    DocumentKind,
    EngagementStatus,
    TargetStatus,
    TargetType,
    VerificationMethod,
    VerificationStatus,
)
from app.rbac import Role


def pg_enum(enum: type[StrEnum], name: str) -> Enum:
    return Enum(enum, name=name, values_callable=lambda e: [m.value for m in e])


def uuid_pk() -> Mapped[uuid.UUID]:
    return mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)


class Organization(TimestampMixin, Base):
    __tablename__ = "organizations"

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(String(200), unique=True, nullable=False)
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")


class User(TimestampMixin, Base):
    __tablename__ = "users"
    __table_args__ = (UniqueConstraint("oidc_issuer", "oidc_subject", name="uq_users_oidc"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True, nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    role: Mapped[Role] = mapped_column(
        pg_enum(Role, "user_role"), nullable=False, default=Role.TESTER
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    # Client viewers only see engagements for this organization.
    organization_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=True
    )

    # Null for SSO-only accounts.
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    failed_logins: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    oidc_issuer: Mapped[str | None] = mapped_column(String(500), nullable=True)
    oidc_subject: Mapped[str | None] = mapped_column(String(255), nullable=True)

    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Bumped on password change / deactivation to revoke outstanding sessions.
    session_version: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class Document(Base):
    """Uploaded evidence (RoE, authorization letters). Immutable once written."""

    __tablename__ = "documents"

    id: Mapped[uuid.UUID] = uuid_pk()
    kind: Mapped[DocumentKind] = mapped_column(
        pg_enum(DocumentKind, "document_kind"), nullable=False
    )
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    content_type: Mapped[str] = mapped_column(String(100), nullable=False)
    size: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    data: Mapped[bytes] = deferred(mapped_column(LargeBinary, nullable=False))
    uploaded_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    uploaded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class Engagement(TimestampMixin, Base):
    __tablename__ = "engagements"
    __table_args__ = (
        CheckConstraint("window_end > window_start", name="ck_engagement_window_order"),
        CheckConstraint(
            "status <> 'active' OR roe_document_id IS NOT NULL", name="ck_engagement_active_has_roe"
        ),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    status: Mapped[EngagementStatus] = mapped_column(
        pg_enum(EngagementStatus, "engagement_status"),
        nullable=False,
        default=EngagementStatus.DRAFT,
    )
    criticality: Mapped[Criticality] = mapped_column(
        pg_enum(Criticality, "criticality"), nullable=False, default=Criticality.MEDIUM
    )
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    roe_document_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("documents.id"), nullable=True
    )
    roe_signed_by: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    roe_signed_on: Mapped[date | None] = mapped_column(Date, nullable=True)

    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    organization: Mapped[Organization] = relationship(lazy="joined")
    roe_document: Mapped[Document | None] = relationship(lazy="joined")


class Target(TimestampMixin, Base):
    __tablename__ = "targets"
    __table_args__ = (
        UniqueConstraint("engagement_id", "base_url", name="uq_target_engagement_url"),
        # The core Phase 1 invariant: nothing is 'ready' unless ownership is verified.
        CheckConstraint(
            "status <> 'ready' OR verification_status = 'verified'", name="ck_target_ready_verified"
        ),
        CheckConstraint(
            "verification_status <> 'verified' OR "
            "(verified_at IS NOT NULL AND verification_method IS NOT NULL)",
            name="ck_target_verified_evidence",
        ),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    engagement_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("engagements.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    type: Mapped[TargetType] = mapped_column(pg_enum(TargetType, "target_type"), nullable=False)
    label: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    base_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    hostname: Mapped[str] = mapped_column(String(253), nullable=False, index=True)

    status: Mapped[TargetStatus] = mapped_column(
        pg_enum(TargetStatus, "target_status"), nullable=False, default=TargetStatus.DRAFT
    )
    verification_status: Mapped[VerificationStatus] = mapped_column(
        pg_enum(VerificationStatus, "verification_status"),
        nullable=False,
        default=VerificationStatus.UNVERIFIED,
    )
    verification_method: Mapped[VerificationMethod | None] = mapped_column(
        pg_enum(VerificationMethod, "verification_method"), nullable=True
    )
    verification_token: Mapped[str | None] = mapped_column(String(64), nullable=True)
    letter_document_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("documents.id"), nullable=True
    )
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    verified_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)

    engagement: Mapped[Engagement] = relationship(lazy="joined")
    letter_document: Mapped[Document | None] = relationship(lazy="joined")


class VerificationAttempt(Base):
    """Every ownership check, submission, approval and revocation. Append-only."""

    __tablename__ = "verification_attempts"

    id: Mapped[uuid.UUID] = uuid_pk()
    target_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("targets.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    method: Mapped[VerificationMethod] = mapped_column(
        pg_enum(
            VerificationMethod,
            "verification_method",
        ),
        nullable=False,
    )
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    detail: Mapped[str] = mapped_column(Text, nullable=False, default="")
    actor_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class AuditLog(Base):
    """Append-only, hash-chained record of privileged actions.

    UPDATE, DELETE and TRUNCATE are rejected by database triggers. Each row's
    hash covers its content and the previous row's hash, so any tampering
    that bypasses the triggers is detectable with /api/audit/verify.
    """

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), nullable=True, index=True
    )
    actor_email: Mapped[str] = mapped_column(String(320), nullable=False, default="")
    action: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    entity_type: Mapped[str] = mapped_column(String(50), nullable=False)
    entity_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    engagement_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), nullable=True, index=True
    )
    target_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), nullable=True, index=True
    )
    ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
