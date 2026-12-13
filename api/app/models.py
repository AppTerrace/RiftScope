import uuid
from datetime import date, datetime
from decimal import Decimal
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Identity,
    Index,
    Integer,
    LargeBinary,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    func,
    literal_column,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, deferred, mapped_column, relationship, validates

from app import cvss_version
from app.ai.types import AgentKind, ProposalStatus
from app.atrest import EncryptedBytes, EncryptedJSON, EncryptedText
from app.db import Base, TimestampMixin
from app.enums import (
    CatalogFunctionStatus,
    Confidence,
    Criticality,
    DataSensitivity,
    DocumentKind,
    FindingStatus,
    Priority,
    ProjectStatus,
    ReportFormat,
    ReportKind,
    ReportLang,
    ResolutionStack,
    ScanEngine,
    ScanIntensity,
    ScanProfile,
    ScanStatus,
    Severity,
    SpecFormat,
    TargetAuthKind,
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
    # The organization of the sample project (app/practice.py): no client, and
    # not counted against the license.
    is_sample: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )


class User(TimestampMixin, Base):
    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("oidc_issuer", "oidc_subject", name="uq_users_oidc"),
        UniqueConstraint("saml_issuer", "saml_subject", name="uq_users_saml"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True, nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    role: Mapped[Role] = mapped_column(
        pg_enum(Role, "user_role"), nullable=False, default=Role.TESTER
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    # Client viewers only see projects for this organization.
    organization_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=True
    )
    organization: Mapped[Organization | None] = relationship(lazy="select")

    # Null for SSO-only accounts.
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    failed_logins: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    oidc_issuer: Mapped[str | None] = mapped_column(String(500), nullable=True)
    oidc_subject: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # A SAML identity, linked as the OpenID Connect one is (app/federation.py).
    saml_issuer: Mapped[str | None] = mapped_column(String(500), nullable=True)
    saml_subject: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # The second factor of a password sign-in: the shared secret of an
    # authenticator app (RFC 6238), encrypted (app/crypto.py); the secret of an
    # enrolment started and not yet confirmed by a code; when it was set up;
    # and the last 30-second step a code was taken for — a code is never taken
    # for that step or an earlier one again (app/second_factor.py).
    totp_secret_enc: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    totp_pending_enc: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    totp_enabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    totp_last_step: Mapped[int | None] = mapped_column(BigInteger, nullable=True)

    # The password was made for this account by someone else (the first
    # administrator's, generated; one an administrator typed or had generated).
    # Until its owner changes it, a session can do that and nothing else
    # (app/deps.py; ASVS 5.0.0 V6.4.1).
    must_change_password: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )

    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Bumped on password change / deactivation to revoke outstanding sessions.
    session_version: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # When this account's personal data was erased (app/privacy.py). The row
    # stays, because work records refer to it by id; its address and name are
    # placeholders, and it cannot sign in or be enabled again.
    erased_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class RecoveryCode(Base):
    """One of an account's recovery codes: its hash only, used once. Shown to
    the person once, when made (app/second_factor.py)."""

    __tablename__ = "user_recovery_codes"
    __table_args__ = (UniqueConstraint("user_id", "code_hash", name="uq_user_recovery_codes_hash"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    code_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class SignInSettingsRow(Base):
    """Single-row store for how a sign-in through an identity provider gives
    a role: switched on, the claim (or SAML attribute) that lists the person's
    groups, and an ordered list of group → role (and, for a client viewer or a
    pinned developer, organization). See app/sign_in_settings.py."""

    __tablename__ = "sign_in_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    group_mapping_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    group_claim: Mapped[str] = mapped_column(
        String(200), nullable=False, default="groups", server_default="groups"
    )
    group_roles: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, nullable=False, default=list, server_default="[]"
    )
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class SamlReplay(Base):
    """An assertion id, or a request id, a SAML sign-in has used: kept until
    the assertion would have expired anyway, so neither is taken twice."""

    __tablename__ = "saml_replay"

    key: Mapped[str] = mapped_column(String(300), primary_key=True)
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )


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
    data: Mapped[bytes] = deferred(mapped_column(EncryptedBytes, nullable=False))
    uploaded_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    uploaded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class Authorization(Base):
    """One version of what a project's signatory authorized (app/authorization.py).

    The ceiling the gate holds a project to: its window and the hours of the
    day, the hosts in scope and the ones not to be touched, the techniques
    permitted, and the signed document with its hash. A row is never changed
    or removed (the database refuses both): a change is the next version, with
    its own document and the person who recorded it. ``project_id`` and the
    names are kept by value, so the record is still there when the project
    has been deleted.
    """

    __tablename__ = "authorizations"
    __table_args__ = (
        UniqueConstraint("project_id", "version", name="uq_authorization_project_version"),
        CheckConstraint("version >= 1", name="ck_authorization_version"),
        CheckConstraint("window_end > window_start", name="ck_authorization_window_order"),
        CheckConstraint(
            "origin IN ('activation', 'amendment', 'migration')", name="ck_authorization_origin"
        ),
        CheckConstraint(
            "rate_ceiling IS NULL OR rate_ceiling >= 1", name="ck_authorization_rate_ceiling"
        ),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False, index=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    # "activation": the first version, made when the project was activated.
    # "amendment": a later one. "migration": made from a project's own fields
    # when records were introduced; nobody was asked again.
    origin: Mapped[str] = mapped_column(String(16), nullable=False)
    project_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    organization_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    # Who gave the permission, on the client's side.
    approver_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    approver_title: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    approver_organization: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    approver_contact: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    signed_on: Mapped[date | None] = mapped_column(Date, nullable=True)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    timezone: Mapped[str] = mapped_column(String(64), nullable=False, default="UTC")
    # The hours of the day testing is allowed in, in ``timezone``:
    # {"from": "22:00", "to": "05:00", "days": [1, …, 7]} (ISO weekdays of the
    # hour a period starts in). None: any hour inside the window.
    daily_hours: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    # The targets in scope, by value: [{target_id, type, hostname, base_url}].
    scope: Mapped[list[dict[str, str]]] = mapped_column(JSONB, nullable=False, default=list)
    # Hosts, addresses and networks nothing may be sent to, whatever else says.
    out_of_scope: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    sign_in_hosts: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    # {technique: bool}, the keys of ``app.authorization.TECHNIQUES``.
    techniques: Mapped[dict[str, bool]] = mapped_column(JSONB, nullable=False, default=dict)
    # Requests a second to one host, at most. None: the installation's cap.
    rate_ceiling: Mapped[int | None] = mapped_column(Integer, nullable=True)
    emergency_contact: Mapped[str] = mapped_column(String(400), nullable=False, default="")
    data_handling: Mapped[str] = mapped_column(Text, nullable=False, default="")
    document_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("documents.id", ondelete="RESTRICT"), nullable=True
    )
    # The document's hash when this version was recorded, kept beside the
    # document's own: the gate compares the two, and the stored bytes.
    document_sha256: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    document_filename: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_by: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    created_by_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    document: Mapped[Document | None] = relationship(lazy="joined")


class ProjectMember(Base):
    """Someone who may open a restricted project (app/scoping.py). The rows
    of a project that is not restricted are kept and mean nothing until it
    is."""

    __tablename__ = "project_members"

    project_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True, index=True
    )
    added_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class Project(TimestampMixin, Base):
    __tablename__ = "projects"
    __table_args__ = (
        CheckConstraint("window_end > window_start", name="ck_project_window_order"),
        # The sample project (app/practice.py) is the one exception: it has no
        # client and no RoE, and the gate lets it act on one address only, the
        # practice target the install is configured with.
        CheckConstraint(
            "status <> 'active' OR roe_document_id IS NOT NULL OR is_sample",
            name="ck_project_active_has_roe",
        ),
        # At most one sample project in an install.
        Index(
            "uq_project_one_sample", "is_sample", unique=True, postgresql_where=text("is_sample")
        ),
        # Destructive testing is the second, higher-risk authorization: it can only
        # be granted once a signed RoE is on file. Enforced at the DB level so no
        # code path can set the flag without the paperwork.
        CheckConstraint(
            "NOT allow_destructive OR roe_document_id IS NOT NULL",
            name="ck_project_destructive_requires_roe",
        ),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # The project's person in charge (PIC), as free text: a name, a title, a way to reach them.
    pic: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    status: Mapped[ProjectStatus] = mapped_column(
        pg_enum(ProjectStatus, "project_status"),
        nullable=False,
        default=ProjectStatus.DRAFT,
    )
    criticality: Mapped[Criticality] = mapped_column(
        pg_enum(Criticality, "criticality"), nullable=False, default=Criticality.MEDIUM
    )
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    # The zone the window was agreed in (IANA, "Asia/Jakarta"): how its two
    # moments are entered and shown. The moments themselves are instants; the
    # gate compares them with the clock and never reads this.
    timezone: Mapped[str] = mapped_column(
        String(64), nullable=False, default="UTC", server_default="UTC"
    )
    # The sample project: made by the system around the install's practice
    # target, never by a request's body. See app/practice.py for what it may
    # and may not do.
    is_sample: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )

    # Restricted: only the people named in ``project_members`` and
    # administrators can open it; to everyone else it does not exist
    # (app/scoping.py). False unless someone restricts it.
    restricted: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )

    # The RoE may authorize otherwise-blocked destinations; default deny.
    allow_private_ips: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    allow_metadata_ip: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # The RoE authorizes a port scan of the targets' hosts (and, for a target
    # that is a network range, finding the hosts in it), not only tests of the
    # applications named. Default deny; a scan must still ask for one.
    allow_port_scan: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    # The RoE allows proof of impact: where a weakness is proven, one harmless
    # fact is read to show it — a database's version (app/scanning/proof.py).
    # Default deny; it needs both keys beside it.
    allow_proof: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    # The RoE puts the filters in front of the application in scope: a value
    # a filter refuses is then tried in other spellings
    # (app/scanning/filters.py). Default deny.
    filters_in_scope: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    # The RoE lets a model write requests for this project's targets
    # (app/ai/composer.py): where a round asks for it, a model names a place,
    # a value and what would prove something; the engine screens it, sends
    # it and says what the answer showed. An excerpt of the answers to its
    # own requests is shown to the model, which is target content at the
    # model's provider. Default deny; it needs the Full AI level beside it.
    allow_model_requests: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    # A design document of this project's targets (app/design) may be read
    # by a model outside the installation: a hosted one, or a self-hosted
    # one at a public address. It is the customer's document, so it leaves
    # only where they agreed to that. Default deny; a model inside the
    # network may read it either way, and so may the built-in reader.
    allow_design_to_model: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    # How much of the AI layer's work a model does for this project
    # (app/ai/levels.py): NULL follows the installation's level, and a value
    # above it is read as it. A project may spend less on models than the
    # installation allows, never more.
    ai_level: Mapped[str | None] = mapped_column(String(8), nullable=True)
    # A finding the scan's browser witnessed keeps a picture of the page
    # (finding_screenshots). Off unless switched on: a picture cannot be
    # masked the way text is, and a page may show personal data.
    keep_screenshots: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    # The compliance frameworks this engagement is held to (app/compliance.py):
    # what a finding may be mapped to, and what a report lists. Empty = the
    # four the catalog has always carried.
    compliance_frameworks: Mapped[list[Any]] = mapped_column(
        JSONB, nullable=False, default=list, server_default="[]"
    )
    # The edition of the OWASP Top 10 this project's reports count findings
    # by (app/top10.py): "2021" for the projects there were before it could
    # be chosen, "2025" for one created since.
    owasp_top10: Mapped[str] = mapped_column(
        String(4), nullable=False, default="2021", server_default="2021"
    )
    roe_document_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("documents.id"), nullable=True
    )
    roe_signed_by: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    roe_signed_on: Mapped[date | None] = mapped_column(Date, nullable=True)
    # The version of its authorization in force (app/authorization.py): made
    # at activation, replaced by each amendment. Empty on a draft, and on the
    # sample project, which has no client to authorize anything.
    authorization_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("authorizations.id", ondelete="RESTRICT"), nullable=True
    )

    # Second authorization: destructive testing. Off by default; granted only when
    # the RoE explicitly authorizes it (see ck_project_destructive_requires_roe),
    # and recorded with who granted it and when.
    allow_destructive: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    destructive_authorized_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id"), nullable=True
    )
    destructive_authorized_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # Testing of this project halted (app/gate.py refuses while it is set):
    # by whom, when and why. Lifted by clearing it; the audit log keeps both.
    halted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    halted_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", name="fk_projects_halted_by_users"), nullable=True
    )
    halted_by_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    halt_reason: Mapped[str] = mapped_column(Text, nullable=False, default="")

    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    organization: Mapped[Organization] = relationship(lazy="joined")
    roe_document: Mapped[Document | None] = relationship(lazy="joined")
    authorization: Mapped[Authorization | None] = relationship(lazy="joined")


class Target(TimestampMixin, Base):
    __tablename__ = "targets"
    __table_args__ = (
        UniqueConstraint("project_id", "base_url", name="uq_target_project_url"),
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
    project_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("projects.id", ondelete="RESTRICT"), nullable=False, index=True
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

    # Phase 5: the target's technology stack, for CWE × stack resolution guidance.
    tech_stack: Mapped[ResolutionStack] = mapped_column(
        pg_enum(ResolutionStack, "resolution_stack"),
        nullable=False,
        default=ResolutionStack.GENERIC,
    )

    # Authenticated scanning: how the scanner logs in before probing the
    # target's authenticated surface. Only non-secret fields live in
    # auth_config (header names, login URL, field names, username); the secret
    # values (token, cookie, API key, password) are encrypted in
    # auth_secret_enc (deferred so they're never loaded unless explicitly used).
    auth_kind: Mapped[TargetAuthKind] = mapped_column(
        pg_enum(TargetAuthKind, "target_auth_kind"),
        nullable=False,
        default=TargetAuthKind.NONE,
    )
    auth_config: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    auth_secret_enc: Mapped[bytes | None] = deferred(mapped_column(LargeBinary, nullable=True))
    auth_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    auth_updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)

    # Per-target scan settings (excluded paths, a rate ceiling, extra request
    # headers, "accept this target's certificate"): only the values that differ
    # from the defaults. Validated by app/scanning/target_settings.py.
    scan_settings: Mapped[dict] = mapped_column(
        JSONB, nullable=False, default=dict, server_default="{}"
    )
    scan_settings_updated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    project: Mapped[Project] = relationship(lazy="joined")
    letter_document: Mapped[Document | None] = relationship(lazy="joined")

    @property
    def is_sample(self) -> bool:
        """Whether this is the practice target of the sample project."""
        return bool(self.project is not None and self.project.is_sample)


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


def _audit_search_index() -> Index:
    # Same tree as migration 0017 and audit.search_text. PostgreSQL reflects
    # explicit casts and left grouping, which Alembic compares as strings.
    expr = "action::text"
    for field in ("actor_email", "entity_type", "entity_id", "details"):
        expr = f"(({expr} || ' '::text) || {field}::text)"
    return Index(
        "ix_audit_log_search",
        literal_column(expr).label("audit_search"),
        postgresql_using="gin",
        postgresql_ops={"audit_search": "gin_trgm_ops"},
    )


class AuditLog(Base):
    """Append-only, hash-chained record of privileged actions.

    UPDATE, DELETE and TRUNCATE are rejected by database triggers. Each row's
    hash covers its content and the previous row's hash, so any tampering
    that bypasses the triggers is detectable with /api/audit/verify.
    """

    __tablename__ = "audit_log"
    # The list endpoint always orders by id DESC, so filter columns pair with id.
    # Match the existing expression and operator class from migration 0017.
    __table_args__ = (
        Index("ix_audit_log_action_id", "action", "id"),
        Index("ix_audit_log_entity_type_id", "entity_type", "id"),
        Index("ix_audit_log_actor_email_id", "actor_email", "id"),
        _audit_search_index(),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    actor_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), nullable=True, index=True
    )
    # Entries written before migration 0088 name their actor by address here
    # and keep it: an entry is never rewritten. Newer ones leave it empty and
    # carry ``actor_pseudonym``, a keyed pseudonym of the address
    # (app/audit.py ``pseudonym``): with ``actor_id`` it says who acted
    # without the log holding the address.
    actor_email: Mapped[str] = mapped_column(String(320), nullable=False, default="")
    actor_pseudonym: Mapped[str] = mapped_column(
        String(64), nullable=False, default="", server_default=""
    )
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    entity_type: Mapped[str] = mapped_column(String(50), nullable=False)
    entity_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    project_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), nullable=True, index=True
    )
    target_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), nullable=True, index=True
    )
    ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)


class Scan(TimestampMixin, Base):
    """One engine run against one target. The gate is checked before it starts."""

    __tablename__ = "scans"
    __table_args__ = (Index("ix_scans_status_approved_at", "status", "approved_at"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("projects.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    target_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("targets.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    requested_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    status: Mapped[ScanStatus] = mapped_column(
        pg_enum(ScanStatus, "scan_status"), nullable=False, default=ScanStatus.QUEUED
    )
    intensity: Mapped[ScanIntensity] = mapped_column(
        pg_enum(ScanIntensity, "scan_intensity"), nullable=False, default=ScanIntensity.ACTIVE
    )
    profile: Mapped[ScanProfile] = mapped_column(
        pg_enum(ScanProfile, "scan_profile"), nullable=False, default=ScanProfile.FULL
    )
    severity_floor: Mapped[Severity] = mapped_column(
        pg_enum(Severity, "finding_severity"), nullable=False, default=Severity.INFO
    )
    test_classes: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    # Per-scan opt-in to destructive checks. Only honored when the project also
    # carries allow_destructive (the two-key rule); enforced at scan creation.
    destructive: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    plan: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    approved_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    decided_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    decision_note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    engines: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    # Ids of the findings this run produced or re-observed (its findings report).
    finding_ids: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    requests_made: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    requests_blocked: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    findings_new: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    findings_total: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # Findings a human had closed as fixed that this run observed again (regressions).
    findings_reopened: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    blocked_reasons: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # Why this run's results are incomplete (kill switch, request budget, a check
    # that failed); empty for a run that did everything in its plan.
    partial_reason: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Queue and worker (migration 0022). A stop asked for through the API; the
    # process running the scan may be a different one, so it is persisted.
    stop_requested: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    # Which executor claimed the run ("api" when embedded, else the worker's id),
    # so a restarting process only closes out the scans it owned.
    claimed_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Set when a schedule created this run under its standing approval.
    schedule_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("scan_schedules.id", ondelete="SET NULL"), nullable=True, index=True
    )
    # What changed against the target's previous completed scan (None until the
    # run completes) — see app/scanning/changes.py.
    summary: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    # The stages the run went through, in order, each with when it began, how
    # long it took, what it sent and how it ended — see app/scanning/stages.py.
    timeline: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, nullable=False, default=list, server_default="[]"
    )
    # The input inventory of a run that crawled: every control its pages ask
    # a visitor to fill in (app/scanning/inputs.py), as ``{"entries": […],
    # "truncated": bool}``. NULL for a run that did not crawl. It can be a few
    # hundred entries, and is read by few: loaded only when asked for.
    inputs: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True, deferred=True)
    # A round of a pentest (app/pentests.py): which pentest, and which round
    # of it. NULL for a scan that is nobody's round.
    pentest_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("pentests.id", ondelete="SET NULL", name="fk_scans_pentest_id"),
        nullable=True,
        index=True,
    )
    round: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # The pages a run's crawl fetched, each as it was asked for (query
    # included), with its answer and the parameters read off it:
    # ``{"pages": [{"url", "path", "status", "params"}]}``. What a later round
    # goes back to. NULL for a run that did not crawl; loaded only when asked.
    site_map: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True, deferred=True)
    # The description of its own API the target served this run's API-exposure
    # check (``{"path", "text", "sha256"}``): what a person can send to the
    # Function Catalog. NULL when none was found; loaded only when asked.
    found_spec: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True, deferred=True)
    # The calls the scan's browser saw the pages' scripts make to the
    # application's own API: a recording without its values
    # (app/scanning/seen_api.py). A person sends them to the Function Catalog.
    seen_api: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True, deferred=True)
    # Every place of the target a value can be put in, as the run knew them
    # (app/scanning/places.py): ``{"places": […], "by_kind": {…}, "left_out":
    # n}`` — where each is and what kind of value was seen there, never a
    # value. NULL for a run that knew none. Loaded only when asked for.
    places: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True, deferred=True)
    # What became of each of those places, by family of tests
    # (app/scanning/ledger.py): ``{"places", "tested", "not_tested",
    # "families": {family: {"label", "places", "finding", "clean",
    # "with_page", "cut_short", "not_sent"}}, "why_not": {reason: n},
    # "gaps": [{"method", "path", "kind", "name", "verdict", "family",
    # "why"}, …], "gaps_left_out": n}``. NULL for a run that knew no place,
    # and for a scan made before the ledger. Loaded only when asked for.
    ledger: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True, deferred=True)
    # What this run's checks said of the rules of the target's design
    # (app/scanning/design_checks.py), by the rule's id: ``{id: {"verdict":
    # broken|held|partly|not_tested, "number", "why", "where"}}``. NULL for
    # a run that asked none. The rule ledger is read from these
    # (app/design/rules.py).
    rules: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    # The engagement this round was started inside (app/engagements.py);
    # NULL for a scan a person approved by itself.
    engagement_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("engagements.id", ondelete="SET NULL"), nullable=True, index=True
    )
    # What the run's facts made due and the run did not take
    # (app/scanning/followups.py): ``[{"rule", "then", "place", "because",
    # "tier", "family", "needs"}, …]``. NULL for a run that had none, and for
    # a scan made before follow-ups.
    next_steps: Mapped[list[dict[str, Any]] | None] = mapped_column(
        JSONB, nullable=True, deferred=True
    )

    target: Mapped[Target] = relationship(lazy="joined")


class OobHit(Base):
    """One request the callback listener received for a token of ours
    (app/oast): proof that something fetched an address a probe handed it."""

    __tablename__ = "oob_hits"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    token: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    # Who asked, as the listener saw the connection.
    remote_addr: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    method: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    path: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    user_agent: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    # How it came: a request ("http") or a lookup of the token's name ("dns").
    kind: Mapped[str] = mapped_column(
        String(8), nullable=False, default="http", server_default="http"
    )
    # Whether the pass that files late callbacks (app/oast/late.py) has
    # looked at it. A hit of a run that is still going is the run's to read.
    checked: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false", index=True
    )


class OobProbe(Base):
    """What one callback token was for: the scan, the target, the check, the
    place the address was handed over at and when (app/oast/session.py). Kept
    for as long as callbacks are (app/oast/store.py), so that a callback that
    arrives after its run has ended still belongs to something
    (app/oast/late.py). No value a probe carried is here beside the callback
    address itself, and what is written is masked as the request log is."""

    __tablename__ = "oob_probes"

    token: Mapped[str] = mapped_column(String(64), primary_key=True)
    target_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # None: planted by a retest, which is not a scan.
    scan_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("scans.id", ondelete="SET NULL"), nullable=True, index=True
    )
    # Which test planted it ("" = the out-of-band check).
    owner: Mapped[str] = mapped_column(String(40), nullable=False, default="")
    endpoint: Mapped[str] = mapped_column(String(2048), nullable=False, default="")
    param: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    # How the probe carried the address, in words, for the evidence.
    sent: Mapped[str] = mapped_column(Text, nullable=False, default="")
    sent_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    # The addresses the target answered the run from, as the run knew them
    # when it asked what was heard: a callback from one of them came from the
    # target itself.
    target_ips: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default="[]"
    )
    # The strongest callback a finding has been filed for: "" none yet, "dns"
    # a lookup of the name, "http" a request.
    filed: Mapped[str] = mapped_column(String(8), nullable=False, default="", server_default="")


class OobListener(Base):
    """The callback listener, as it last reported itself: one row. A scan
    plants no callback address while nobody is there to hear it."""

    __tablename__ = "oob_listener"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    port: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # The port its DNS responder answers at (app/oast/dns.py); 0: it answers
    # no DNS, and a probe is handed the listener's own address.
    dns_port: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    # Written with the database's clock, and compared against it.
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class ScanExecutor(Base):
    """A process that executes scans, as it last reported itself.

    Whichever process runs scans (the API when embedded, each ``app.worker``
    otherwise) writes its row on every poll. That is what lets anything else
    tell a scan that is running from one whose executor has gone: a row that
    is "running" and claimed by an executor nobody has heard from is closed
    out instead of waiting for ever. See app/scanning/monitor.py."""

    __tablename__ = "scan_executors"

    # The name scans are claimed under (``Scan.claimed_by``).
    owner: Mapped[str] = mapped_column(String(64), primary_key=True)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)  # "embedded" | "worker"
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    pid: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    # Written with the database's clock, and compared against it.
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    poll_seconds: Mapped[float] = mapped_column(Float, nullable=False, default=2.0)
    # Scans it was running when it last reported.
    running: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # It said it was shutting down: silence after that is a stop, not a loss.
    stopped: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    # What it found of its host once it had started: whether the scan's
    # browser starts there, and the engines its image has
    # (app/system_check.py, ``executor_environment``). NULL until it has looked.
    environment: Mapped[dict | None] = mapped_column(JSONB, nullable=True)


class ScanLiveProgress(Base):
    """What a running scan is doing right now — the check at work, or an
    engine's own counters — as the process running it last saw it.

    Live progress is kept in the memory of the process that runs the scan. A
    separate worker (``RS_SCAN_WORKER=external``) shares none with the API, so
    its executor copies it here on every poll and the API reads it back. The
    row goes when the run ends; one left behind by a worker that died is
    ignored once it is stale."""

    __tablename__ = "scan_live_progress"

    scan_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), primary_key=True
    )
    progress: Mapped[dict] = mapped_column(JSONB, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class ScanCodeOffer(Base):
    """A code a person typed for a scan that waits for one at its sign-in, on
    its way to the run (app/scanning/code_wait.py).

    Only for a scan run by another process than the one that took the code:
    the executor's poll reads the row, hands the code to the run and deletes
    it. The code is encrypted while it stands here — for the seconds between
    two polls — and is kept nowhere else: not in the audit log, not in the
    request log. A row nobody took goes when the scan ends, and after a
    quarter of an hour whatever became of the scan."""

    __tablename__ = "scan_code_offers"

    scan_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), primary_key=True
    )
    code_enc: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    offered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class ScanCheckpoint(Base):
    """What one stage of a running scan found, written as the stage ends.

    A run stores its findings in one write at its end. Until then these rows
    are the only copy outside the memory of the process running it: a run
    whose executor is gone, or whose own store failed, is closed out with what
    they hold (app/scanning/checkpoints.py). A run that ends as it should
    takes its rows away with that last write.

    ``findings`` are findings as the store takes them — fitted to the scan's
    profile, masked, their proof cut to size — not yet folded with one
    another: that is done once, over all of them."""

    __tablename__ = "scan_checkpoints"
    __table_args__ = (UniqueConstraint("scan_id", "seq", name="uq_scan_checkpoint_seq"),)

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    scan_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    seq: Mapped[int] = mapped_column(Integer, nullable=False)
    stage: Mapped[str] = mapped_column(String(64), nullable=False, default="", server_default="")
    # Whether the run carried a session: what a finding seen in it is told.
    authenticated: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    findings: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, nullable=False, default=list, server_default="[]"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class ScanRequest(Base):
    """One HTTP request a scan sent (or the egress policy refused), in order."""

    __tablename__ = "scan_requests"
    __table_args__ = (UniqueConstraint("scan_id", "seq", name="uq_scan_request_seq"),)

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    scan_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    seq: Mapped[int] = mapped_column(Integer, nullable=False)
    check: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    method: Mapped[str] = mapped_column(String(16), nullable=False)
    url: Mapped[str] = mapped_column(Text, nullable=False)
    allowed: Mapped[bool] = mapped_column(Boolean, nullable=False)
    status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    reasons: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    elapsed_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class ScanWordlistEntry(Base):
    """An operator-managed probe list entry. Extends (enabled) or trims (disabled,
    matching a built-in default) the directory / sensitive-file / redirect-param /
    reflection-param lists the deterministic checks use. See scanning/wordlists.py."""

    __tablename__ = "scan_wordlist_entries"
    __table_args__ = (UniqueConstraint("category", "value", name="uq_wordlist_category_value"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    category: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    value: Mapped[str] = mapped_column(String(2048), nullable=False)
    # Only meaningful for sensitive_file: a body substring required to flag a hit.
    signature: Mapped[str | None] = mapped_column(String(256), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class ScanAttackValue(Base):
    """A value an administrator added to what an attack class writes after
    the value under test (app/scanning/attack_values.py): a pause in another
    database's syntax, another way a shell ends a value. Each passed the lint
    of its tactic when it was saved, and passes it again every time a run
    loads it. A *disabled* row is kept and not sent."""

    __tablename__ = "scan_attack_values"
    __table_args__ = (UniqueConstraint("tactic", "text", name="uq_attack_value_tactic_text"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    tactic: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    text: Mapped[str] = mapped_column(String(300), nullable=False)
    # For a condition: the same condition made false.
    pair: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    context: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    database: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    system: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class SecurityHeaderRule(Base):
    """An operator-managed security-header check — the editable form of the
    built-in "missing security header" rules (see scanning/header_rules.py).

    One row per response header. An *enabled* row overrides the built-in rule
    with that header (or adds a brand-new one); a *disabled* row turns the
    built-in check off. Deleting the row reverts to the built-in default."""

    __tablename__ = "security_header_rules"
    __table_args__ = (UniqueConstraint("header", name="uq_header_rule_header"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    header: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    severity: Mapped[Severity] = mapped_column(
        pg_enum(Severity, "finding_severity"), nullable=False, default=Severity.LOW
    )
    cwe: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    owasp: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    cvss: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    requires_https: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    # The vendor's rule for this header as it stood when the operator last saved
    # this row (scanning/header_rules.py): a field that still equals it was not
    # changed by the operator, and follows the vendor. Null for a rule the
    # operator added, and for a row from before this column, whose base was the
    # rule built into the code.
    base: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class Finding(TimestampMixin, Base):
    """A normalized, deduplicated finding. One row per (target, fingerprint)."""

    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("target_id", "fingerprint", name="uq_finding_target_fingerprint"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("projects.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    target_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("targets.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)

    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    severity: Mapped[Severity] = mapped_column(
        pg_enum(Severity, "finding_severity"), nullable=False
    )
    confidence: Mapped[Confidence] = mapped_column(
        pg_enum(Confidence, "finding_confidence"), nullable=False
    )
    cvss_vector: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    cvss_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    # The CVSS version ``cvss_vector`` is written in, as the vector declares
    # it: "3.1", "3.0", and "2.0" or "4.0" where a source gave such a vector;
    # "" with no vector. Written with the vector, never apart from it
    # (``_version_of_vector`` below, app/cvss_version.py).
    cvss_version: Mapped[str] = mapped_column(
        String(8), nullable=False, default="", server_default=""
    )
    owasp_category: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    cwe: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    # CVE ids ("CVE-2021-41773, …") from Nuclei templates or version-banner matches.
    cve: Mapped[str] = mapped_column(String(200), nullable=False, default="", server_default="")
    endpoint: Mapped[str] = mapped_column(String(2048), nullable=False, default="")
    param: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    evidence: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # The engine's own fix advice and reference links (e.g. a Nuclei template's
    # remediation), used when the resolution library has no guide for the CWE.
    remediation: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    reference_links: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default="[]"
    )
    # The other addresses this finding stands for: where a scan read the same
    # property of an answer (a header, a cookie's flags, a CORS grant) at
    # several addresses, it files one finding at one of them and lists the
    # rest here, as paths (app/scanning/runner.py, ``_grouped``). The newest
    # scan that reported the finding says what the list is.
    affected: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default="[]"
    )
    # The compliance controls this finding bears on, as a person approved them:
    # ``{"framework", "control"}`` references into app/compliance.py. Empty
    # until someone has.
    compliance: Mapped[list[dict[str, str]]] = mapped_column(
        JSONB, nullable=False, default=list, server_default="[]"
    )
    engine: Mapped[ScanEngine] = mapped_column(pg_enum(ScanEngine, "scan_engine"), nullable=False)
    status: Mapped[FindingStatus] = mapped_column(
        pg_enum(FindingStatus, "finding_status"), nullable=False, default=FindingStatus.OPEN
    )

    # Nullable since Phase 5: a manually entered finding has no originating scan.
    first_scan_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("scans.id"), nullable=True)
    last_scan_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("scans.id"), nullable=True)
    times_seen: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    triaged_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    triage_note: Mapped[str] = mapped_column(Text, nullable=False, default="")

    # Phase 4: a Focus-scan finding traces back to the spec function it was found on.
    catalog_function_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("catalog_functions.id", ondelete="SET NULL"), nullable=True, index=True
    )
    catalog_function: Mapped["CatalogFunction | None"] = relationship(lazy="joined")

    # Phase 5: triage ratings, remediation lifecycle and retest.
    # Severity is a confirmed CVSS 4.0 rating; the engine proposes the vector.
    cvss4_vector: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    cvss4_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    cvss4_proposed_vector: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    severity_confirmed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # The severity the engine gave it the last time it reported it. ``severity``
    # is a person's once confirmed; a scan's severity floor is applied to this
    # one. Null on a manual finding, and on one no scan has seen since the
    # column was added (its ``severity`` is then the best guess).
    engine_severity: Mapped[Severity | None] = mapped_column(
        pg_enum(Severity, "finding_severity"), nullable=True
    )
    severity_confirmed_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id"), nullable=True
    )
    priority: Mapped[Priority | None] = mapped_column(
        pg_enum(Priority, "finding_priority"), nullable=True
    )
    # One of its CVEs is known to be exploited (the CVE feed's ``kev`` mark,
    # app/scanning/cve_feed.py), as of the last run that reported it. It is
    # why the proposed priority is a band higher than the rating alone gives.
    known_exploited: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    # Beside the flag, where the feed carries CISA's catalogue itself: the day
    # CISA added the CVE (the earliest, of several), and the version and
    # release day of the catalogue that was read (app/exploitation.py). Empty
    # where the finding is not flagged, and where the mark came from a feed
    # without the catalogue.
    kev_added_on: Mapped[date | None] = mapped_column(Date, nullable=True)
    kev_catalog_version: Mapped[str] = mapped_column(
        String(40), nullable=False, default="", server_default=""
    )
    kev_catalog_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    # EPSS as it stood when the finding was last stored with its CVEs: the
    # score and percentile (0 to 1; the highest score, of several CVEs), the
    # model version that made them ("v2026.06.15") and the day of the scores.
    # Null where no feed scored its CVEs: "not known", never zero.
    epss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_percentile: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_model_version: Mapped[str] = mapped_column(
        String(40), nullable=False, default="", server_default=""
    )
    epss_scored_on: Mapped[date | None] = mapped_column(Date, nullable=True)
    # Set when no run saw this finding: a newer CVE feed was held against a
    # version RiftScope already had on record (a library of an app's newest
    # build, a banner the newest scan noted), with no request to the target
    # (app/scanning/rematch.py). Cleared the first time a scan or a build
    # reports it, which makes it an observation like any other.
    feed_matched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    fix_note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # Which check produced this finding — retest re-runs only this one.
    test_class: Mapped[str] = mapped_column(String(50), nullable=False, default="")
    # The registered check that filed it (app/scanning/check_registry.yaml),
    # that check's version, and the version of the registry file it was filed
    # under: what the newest run that reported it says. A finding from before
    # the registry carries its stage and "before registry"; one a person
    # wrote carries none.
    check_id: Mapped[str] = mapped_column(
        String(120), nullable=False, default="", server_default="", index=True
    )
    check_version: Mapped[str] = mapped_column(
        String(40), nullable=False, default="", server_default=""
    )
    definitions_version: Mapped[str] = mapped_column(
        String(40), nullable=False, default="", server_default=""
    )
    is_manual: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # What stands behind it, and the person who vouched for it (app/signoff.py,
    # ADR 0013). ``evidence_state``: "recorded" (a kept request and answer, a
    # screenshot, or a file a person attached), "described" (text only) or
    # "none". ``signed_off_origin``: "person" for a sign-off given in the
    # product, "migration" for one read from the audit log by migration 0084.
    evidence_state: Mapped[str] = mapped_column(
        String(12), nullable=False, default="none", server_default="none"
    )
    signed_off_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    signed_off_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    signed_off_origin: Mapped[str] = mapped_column(
        String(12), nullable=False, default="", server_default=""
    )
    last_retest_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    retest_reproduced: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    # What the last retest saw, where it keeps that: for a Nuclei finding the
    # request its template made and the answer, credentials masked.
    retest_evidence: Mapped[str] = mapped_column(
        Text, nullable=False, default="", server_default=""
    )
    # Risk acceptance requires an expiry and an approver.
    risk_accepted_until: Mapped[date | None] = mapped_column(Date, nullable=True)
    risk_accepted_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id"), nullable=True
    )
    # The client's person on whose behalf the risk was accepted, as stated to
    # whoever recorded it; "" where none was named. Written with each
    # acceptance and read only while the finding stands accepted: it is what a
    # letter quotes when it says who accepted (app/reporting/firm.py).
    risk_accepted_on_behalf_of: Mapped[str] = mapped_column(
        String(200), nullable=False, default="", server_default=""
    )
    # The acceptance date the "expiring soon" notice was last sent for, so the
    # hourly sweep announces each acceptance once (app/risk_acceptance.py).
    risk_expiry_notified_until: Mapped[date | None] = mapped_column(Date, nullable=True)
    # True while only scans that carried a session have reported it: a scan
    # without one cannot say it is gone. False once an anonymous scan has seen
    # it; null when no scan has said (an APK finding, a manual one, an old row).
    seen_authenticated: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    # Set when a false-positive rule (app/suppressions.py) marked this finding.
    suppressed_by_rule_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("suppression_rules.id", ondelete="SET NULL"), nullable=True, index=True
    )

    # What a person adds to a finding (app/routers/finding_work.py). On an
    # engine's finding these stand beside what the engine observed, which
    # nobody rewrites: its title, evidence and proof stay as they were filed.
    # A title a person gives an engine's finding; "" shows the engine's own.
    title_override: Mapped[str] = mapped_column(
        String(300), nullable=False, default="", server_default=""
    )
    steps_to_reproduce: Mapped[str] = mapped_column(
        Text, nullable=False, default="", server_default=""
    )
    impact: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    # A fix a tester wrote. Where set, reports print it in place of the
    # generated advice and say who it is by (app/reporting/mitigation.py).
    tester_remediation: Mapped[str] = mapped_column(
        Text, nullable=False, default="", server_default=""
    )
    # ``{"title", "url"}`` each; a short list.
    tester_references: Mapped[list[dict[str, str]]] = mapped_column(
        JSONB, nullable=False, default=list, server_default="[]"
    )
    # The testing-guide case it belongs to: an id of app/methodology.py's
    # CATALOG ("WSTG-INPV-05"), or "".
    test_case_id: Mapped[str] = mapped_column(
        String(32), nullable=False, default="", server_default=""
    )
    # A CVSS 3.1 rating a person gave it. The engine's own vector
    # (``cvss_vector``) follows the engine and is left as it is.
    person_cvss3_vector: Mapped[str] = mapped_column(
        String(100), nullable=False, default="", server_default=""
    )
    person_cvss3_score: Mapped[float] = mapped_column(
        Float, nullable=False, default=0.0, server_default="0"
    )
    # An imported finding (app/imports/): the tool whose result it is ("burp",
    # "zap", "nuclei", "nessus") and who imported it. It is a person's entry
    # (``is_manual``), never one the engine established.
    source_tool: Mapped[str] = mapped_column(
        String(16), nullable=False, default="", server_default=""
    )
    imported_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    # Other tools whose imported results named this same finding:
    # ``{"tool", "at", "by"}`` each, one entry a tool.
    also_reported_by: Mapped[list[dict[str, str]]] = mapped_column(
        JSONB, nullable=False, default=list, server_default="[]"
    )

    assignee: Mapped["User | None"] = relationship(lazy="joined", foreign_keys=[assignee_id])

    @validates("cvss_vector")
    def _version_of_vector(self, _key: str, vector: str) -> str:
        """Whoever writes the vector, its version is written with it."""
        self.cvss_version = cvss_version.declared(vector)[: cvss_version.MAX]
        return vector

    @property
    def shown_title(self) -> str:
        """The title a reader is shown: a person's, where they gave one."""
        return self.title_override or self.title

    @property
    def cvss3_shown_vector(self) -> str:
        """The vector beside ``cvss3_shown_score``."""
        return self.person_cvss3_vector or self.cvss_vector

    @property
    def cvss3_shown_version(self) -> str:
        """The CVSS version of that rating: 3.1 for a person's (the only one a
        person can give, app/cvss31.py), else what the engine's vector
        declares."""
        return "3.1" if self.person_cvss3_vector else self.cvss_version

    @property
    def cvss3_shown_score(self) -> float:
        """The CVSS 3.x score a reader is shown: a person's, where they rated it."""
        return self.person_cvss3_score if self.person_cvss3_vector else self.cvss_score


class FindingMapping(Base):
    """One mapping a finding was issued under: an item of one version of a
    standard, and where it came from (app/mappings.py). Written when the
    finding is filed and when its own weakness or category changes; a change
    to a mapping table does not move it."""

    __tablename__ = "finding_mappings"
    __table_args__ = (
        UniqueConstraint("finding_id", "standard", "version", "item", name="uq_finding_mapping"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    finding_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # ``owasp_top10``, ``owasp_api_top10``, or a framework of app/compliance.py.
    standard: Mapped[str] = mapped_column(String(32), nullable=False)
    # ``2021``, ``4.0.1``; a regulator's instruments by number and year.
    version: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    # ``A03:2021``, ``API5:2023``, a control's identifier.
    item: Mapped[str] = mapped_column(String(64), nullable=False)
    # Where it came from: how it was arrived at, and from what.
    origin: Mapped[str] = mapped_column(String(16), nullable=False)
    basis: Mapped[str] = mapped_column(String(64), nullable=False, default="", server_default="")
    issued_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class FindingAttachment(Base):
    """A file a person attached to a finding: as evidence (a screenshot, a
    document, a recording of traffic), or the client's signed acceptance of
    its risk. Stored as the project's documents are (bytes and their
    SHA-256), never changed once written."""

    __tablename__ = "finding_attachments"

    __table_args__ = (
        CheckConstraint("kind IN ('evidence', 'acceptance')", name="ck_finding_attachment_kind"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    finding_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True
    )
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    content_type: Mapped[str] = mapped_column(String(100), nullable=False)
    size: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    caption: Mapped[str] = mapped_column(String(300), nullable=False, default="", server_default="")
    data: Mapped[bytes] = deferred(mapped_column(EncryptedBytes, nullable=False))
    uploaded_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    # The retest a person did by hand that this file is evidence of
    # (``finding_retests``); null: the finding's own evidence.
    retest_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("finding_retests.id", ondelete="SET NULL"), nullable=True, index=True
    )
    # What the file is (app/attachments.py): ``evidence`` of the finding, or
    # ``acceptance``, a document in which the client accepts its risk. An
    # acceptance is kept on file and is not evidence that the finding exists.
    kind: Mapped[str] = mapped_column(
        String(20), nullable=False, default="evidence", server_default="evidence"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class RetestRound(Base):
    """A retest round: findings a person chose to have looked at again
    together, with who started it and when (app/retests.py). What became of
    each finding is in its items."""

    __tablename__ = "retest_rounds"

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # The one target a round was started for; null: a project's findings, or
    # a hand-picked set.
    target_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("targets.id", ondelete="SET NULL"), nullable=True
    )
    # The report a round was started over: its findings are the report's.
    report_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("reports.id", ondelete="SET NULL"), nullable=True
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    # project | target | report | findings: how its findings were chosen.
    scope: Mapped[str] = mapped_column(String(16), nullable=False, default="project")
    # The states its findings were chosen by ([] for a hand-picked set).
    statuses: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default="[]"
    )
    started_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class FindingRetest(Base):
    """One retest of one finding, on record: the engine's (its check run
    again), a plan's (a scan a person approved, aimed at the finding's place)
    or a person's (done by hand, with what was done in words and files
    attached to the finding as its evidence). ``outcome`` is "" until it is
    known: a plan's, while its scan has not ended."""

    __tablename__ = "finding_retests"

    id: Mapped[uuid.UUID] = uuid_pk()
    finding_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # engine | plan | person
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    # "" (not yet known) | fixed | still_there | inconclusive
    outcome: Mapped[str] = mapped_column(String(16), nullable=False, default="", server_default="")
    # A person's: what was done, in words. The engine's and a plan's: why
    # there was no verdict, where there was none.
    note: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    # Who started it, or — a person's — who retested.
    performed_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    round_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("retest_rounds.id", ondelete="SET NULL"), nullable=True, index=True
    )
    # A plan's: the scan that is the retest.
    scan_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("scans.id", ondelete="SET NULL"), nullable=True, index=True
    )
    # The finding's state before the retest and after it ("" while not known).
    status_before: Mapped[str] = mapped_column(
        String(20), nullable=False, default="", server_default=""
    )
    status_after: Mapped[str] = mapped_column(
        String(20), nullable=False, default="", server_default=""
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class RetestRoundItem(Base):
    """One finding of a retest round, and where its retest stands."""

    __tablename__ = "retest_round_items"
    __table_args__ = (
        UniqueConstraint("round_id", "finding_id", name="uq_retest_round_item_finding"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    round_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("retest_rounds.id", ondelete="CASCADE"), nullable=False, index=True
    )
    finding_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True
    )
    position: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    # Who retests it: engine | plan | person.
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    # waiting | running | fixed | still_there | inconclusive | needs_plan |
    # needs_person
    state: Mapped[str] = mapped_column(String(16), nullable=False)
    # Why it needs a person, or why its retest gave no verdict.
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    # The finding's state when the round began.
    status_before: Mapped[str] = mapped_column(
        String(20), nullable=False, default="", server_default=""
    )
    # The plan made for it, and the record of its retest once there is one.
    scan_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("scans.id", ondelete="SET NULL"), nullable=True
    )
    retest_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("finding_retests.id", ondelete="SET NULL"), nullable=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class FindingExchange(Base):
    """A request a scan sent and the answer it got, kept as proof of a finding
    (app/scanning/exchanges.py): masked before it is written, and cut to size.

    The newest scan that reported the finding supersedes what an earlier one
    kept (``superseded_at``; nothing is deleted); a retest keeps its own
    (role ``retest``) beside them, and a newer retest supersedes that."""

    __tablename__ = "finding_exchanges"
    __table_args__ = (
        Index(
            "ix_finding_exchanges_current",
            "finding_id",
            postgresql_where=text("superseded_at IS NULL"),
        ),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    finding_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scan_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("scans.id", ondelete="SET NULL"), nullable=True
    )
    position: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # proof | compared | observed | retest
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    # Who it was sent as: "" the scan's own session, "anonymous", an account's label.
    who: Mapped[str] = mapped_column(String(60), nullable=False, default="")
    method: Mapped[str] = mapped_column(String(10), nullable=False)
    url: Mapped[str] = mapped_column(Text, nullable=False)
    # Headers as [name, value] pairs, in the order they were sent.
    request_headers: Mapped[list[list[str]]] = mapped_column(
        EncryptedJSON, nullable=False, default=list
    )
    request_body: Mapped[str] = mapped_column(EncryptedText, nullable=False, default="")
    request_body_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    request_body_cut: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    status: Mapped[int] = mapped_column(Integer, nullable=False)
    response_headers: Mapped[list[list[str]]] = mapped_column(
        EncryptedJSON, nullable=False, default=list
    )
    response_body: Mapped[str] = mapped_column(EncryptedText, nullable=False, default="")
    # How long the answer was, before it was cut to what is kept.
    response_body_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    response_body_cut: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    elapsed_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    note: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    # When the row was stored — which is when the finding was, not when the
    # request was sent: that is ``sent_at``.
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    # When the request was sent, by this installation's clock. None where
    # nobody recorded it: a row from before it was kept, an engine's own
    # request, an imported finding.
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # SHA-256 of the row as stored, in a canonical form, the name of that
    # form, and where it was taken: "capture", or "migration" for a row that
    # was here before digests were (app/evidence_integrity.py).
    digest: Mapped[str] = mapped_column(String(64), nullable=False, default="", server_default="")
    digest_alg: Mapped[str] = mapped_column(
        String(20), nullable=False, default="", server_default=""
    )
    digest_origin: Mapped[str] = mapped_column(
        String(12), nullable=False, default="", server_default=""
    )
    # Set when a newer scan (or, for a retest's, a newer retest) stored proof
    # of the same finding: the row is kept, and is no longer the current one.
    superseded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class FindingScreenshot(Base):
    """What the scan's browser showed when it witnessed a finding: one current
    picture a finding, kept only where the project keeps screenshots. A newer
    scan's picture supersedes it; the older one is kept."""

    __tablename__ = "finding_screenshots"
    __table_args__ = (
        Index(
            "uq_finding_screenshot_current",
            "finding_id",
            unique=True,
            postgresql_where=text("superseded_at IS NULL"),
        ),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    finding_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("scans.id", ondelete="SET NULL"), nullable=True
    )
    content_type: Mapped[str] = mapped_column(String(40), nullable=False)
    size: Mapped[int] = mapped_column(Integer, nullable=False)
    data: Mapped[bytes] = deferred(mapped_column(EncryptedBytes, nullable=False))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    # SHA-256 of ``data``, and the rest as for a kept exchange.
    digest: Mapped[str] = mapped_column(String(64), nullable=False, default="", server_default="")
    digest_alg: Mapped[str] = mapped_column(
        String(20), nullable=False, default="", server_default=""
    )
    digest_origin: Mapped[str] = mapped_column(
        String(12), nullable=False, default="", server_default=""
    )
    superseded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ResolutionGuide(TimestampMixin, Base):
    """Remediation guidance keyed by CWE × stack: a short-term mitigation and a
    permanent fix with a code example. GENERIC guidance applies to any stack."""

    __tablename__ = "resolution_guides"
    __table_args__ = (UniqueConstraint("cwe", "stack", name="uq_resolution_cwe_stack"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    cwe: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    stack: Mapped[ResolutionStack] = mapped_column(
        pg_enum(ResolutionStack, "resolution_stack"), nullable=False
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    short_term: Mapped[str] = mapped_column(Text, nullable=False, default="")
    permanent_fix: Mapped[str] = mapped_column(Text, nullable=False, default="")
    code_example: Mapped[str] = mapped_column(Text, nullable=False, default="")
    code_language: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    references: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)


class SpecDocument(TimestampMixin, Base):
    """An ingested specification (Markdown/DOCX/PDF/OpenAPI/Postman) for a target.

    The original bytes are kept for provenance; parsing produces a Function
    Catalog a human reviews and approves before a Focus scan uses it.
    """

    __tablename__ = "spec_documents"

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("projects.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    target_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("targets.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    content_type: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    source_format: Mapped[SpecFormat] = mapped_column(
        pg_enum(SpecFormat, "spec_format"), nullable=False
    )
    size: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    data: Mapped[bytes] = deferred(mapped_column(EncryptedBytes, nullable=False))
    uploaded_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    approved_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # What reading it came to (app/routers/specs.py): how many functions it
    # holds, how many were kept and dropped, and what a person should know
    # about them (``{"parsed", "kept", "dropped", "more", "warnings"}``).
    # None for a description read before this was written down.
    ingest: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)

    functions: Mapped[list["CatalogFunction"]] = relationship(
        back_populates="spec", cascade="all, delete-orphan", order_by="CatalogFunction.created_at"
    )


class DesignDocument(TimestampMixin, Base):
    """A design document of a target's application (an FSD, a design
    specification): what the application is meant to do, in its owner's
    words. It is split into sections by code and read section by section
    (app/design); what is read becomes :class:`DesignItem` rows a person
    reviews. The bytes are kept for provenance. It is untrusted data, like a
    page of the target: nothing in it widens a scope or turns a switch."""

    __tablename__ = "design_documents"

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("projects.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    target_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("targets.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    content_type: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    # markdown, docx, pdf or text.
    source_format: Mapped[str] = mapped_column(String(16), nullable=False, default="text")
    size: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    data: Mapped[bytes] = deferred(mapped_column(EncryptedBytes, nullable=False))
    pages: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # The document this one is a newer version of, where it is one.
    replaces_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("design_documents.id", ondelete="SET NULL"), nullable=True
    )
    # none (nothing to read), queued, reading, read, failed.
    read_state: Mapped[str] = mapped_column(String(16), nullable=False, default="none")
    # Who reads it: "model" or "built-in", and — where a model is configured
    # and the built-in reader answers all the same — why.
    reader: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    reader_note: Mapped[str] = mapped_column(String(400), nullable=False, default="")
    # What of the document is not in its sections, where not all of it is.
    note: Mapped[str] = mapped_column(String(400), nullable=False, default="")
    read_owner: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    uploaded_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)

    sections: Mapped[list["DesignSection"]] = relationship(
        back_populates="document",
        cascade="all, delete-orphan",
        order_by="DesignSection.position",
    )


class DesignSection(Base):
    """One section of a design document, as code split it by its headings:
    the unit a reader is handed, and what a re-read of a newer version
    compares (by the hash of its text)."""

    __tablename__ = "design_sections"

    id: Mapped[uuid.UUID] = uuid_pk()
    document_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("design_documents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    position: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    title: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    page: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    text: Mapped[str] = deferred(mapped_column(Text, nullable=False, default=""))
    chars: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    # pending, read, failed, or carried (the same text as in the version
    # before: its items were carried over, and nothing was read again).
    state: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    # Who read it ("model" / "built-in"), with which model and seat, what it
    # took, how many items it gave, and how many were dropped because their
    # sentence is not in the section.
    by: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    mode: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    model: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    seat: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    usage: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    kept: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    dropped: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    fell_back: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    document: Mapped[DesignDocument] = relationship(back_populates="sections")


class DesignItem(TimestampMixin, Base):
    """One thing a design document says: a function, a role, who may do
    what, whose an object is, what a field may hold, a flow, a limit, an
    integration, a technology (app/design/items.py). Each carries the
    sentence it came from, word for word, with its section and page. A
    person approves it before any scan is steered by it; one a person typed
    counts the same."""

    __tablename__ = "design_items"

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("projects.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    target_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("targets.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    document_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("design_documents.id", ondelete="CASCADE"), nullable=True, index=True
    )
    section_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("design_sections.id", ondelete="SET NULL"), nullable=True
    )
    # The rule's number for this target: how a person, a brief and a report
    # name it ("rule 12").
    number: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    statement: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    quote: Mapped[str] = mapped_column(Text, nullable=False, default="")
    section_title: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    page: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # What the item says, in parts a check can use: role, method, path,
    # function, field, rule, value (app/design/items.py).
    attributes: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    # What it was matched to: catalog functions, an account of the target.
    links: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    # pending, approved or excluded.
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending", index=True)
    # model, built-in or person.
    source: Mapped[str] = mapped_column(String(16), nullable=False, default="model")
    # Its sentence is no longer in the newest version of its document.
    stale: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    decided_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class CatalogFunction(TimestampMixin, Base):
    """One function extracted from a spec: endpoint, params, role, data sensitivity,
    business rules and the source section it came from. A human approves it before
    it scopes a Focus scan."""

    __tablename__ = "catalog_functions"
    __table_args__ = (
        UniqueConstraint("spec_document_id", "method", "path", name="uq_catalog_fn_spec_endpoint"),
        # A function the engine does not send (gRPC, GraphQL) is never
        # approved: whatever a Focus scan may be scoped to is HTTP. Held by
        # the database, so that no code path can forget it.
        CheckConstraint(
            "status <> 'approved' OR transport = 'http'", name="ck_catalog_fn_approved_is_http"
        ),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    spec_document_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("spec_documents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("projects.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    target_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("targets.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    method: Mapped[str] = mapped_column(String(10), nullable=False, default="GET")
    path: Mapped[str] = mapped_column(String(2048), nullable=False)
    params: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)
    role_required: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    data_sensitivity: Mapped[DataSensitivity] = mapped_column(
        pg_enum(DataSensitivity, "data_sensitivity"),
        nullable=False,
        default=DataSensitivity.INTERNAL,
    )
    business_rules: Mapped[str] = mapped_column(Text, nullable=False, default="")
    source_section: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    status: Mapped[CatalogFunctionStatus] = mapped_column(
        pg_enum(CatalogFunctionStatus, "catalog_function_status"),
        nullable=False,
        default=CatalogFunctionStatus.PENDING,
    )
    decided_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # A person's word that this function, though it is sent by POST, only
    # reads (a search, a filter, a login-free lookup): the read-only probes
    # may then send it a body without the project's destructive
    # authorization. False for every function nobody said it of; meaningless
    # for a function that is not a POST.
    reads_only: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    reads_only_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    reads_only_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # How the function is spoken to: "http" (a request the engine can send),
    # or "grpc" / "graphql" — a function the catalog lists and the engine does
    # not send as a function of a Focus scan (app/specs/parsers.py). One that
    # is not "http" is never approved, so no scan is scoped to it.
    transport: Mapped[str] = mapped_column(
        String(16), nullable=False, default="http", server_default="http"
    )
    # The security schemes its description asks for: ``[{"name", "kind"}]``.
    security: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, nullable=False, default=list, server_default="[]"
    )
    # What its request is made of beside its parameters, where the
    # description says: the media type of its body, a template of an XML body
    # with a placeholder for each field, headers it must carry (a SOAPAction).
    request: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default="{}"
    )
    # A person's word that this function hands what it is sent to a language
    # model (a chat, an assistant, a "summarize this"): a scan that carries
    # both keys then sends it three fixed instructions that ask for a made-up
    # word and nothing else (app/scanning/prompt_canary.py). False for every
    # function nobody said it of.
    takes_prompt: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    takes_prompt_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    takes_prompt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    spec: Mapped[SpecDocument] = relationship(back_populates="functions")


class AiDecision(Base):
    """One decision of a run's director (app/ai/director.py): which of the
    run's allowed moves came first, who said so — the engine's own order or
    a model — and, where a model was asked, what it was shown and what it
    answered. Kept so that a decision can be read again."""

    __tablename__ = "ai_decisions"

    id: Mapped[uuid.UUID] = uuid_pk()
    scan_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    position: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    family: Mapped[str] = mapped_column(String(64), nullable=False)
    tier: Mapped[str] = mapped_column(String(16), nullable=False)
    # "model", or "built-in" where a model was to be asked and the engine's
    # own order stood (``fell_back`` says why).
    by: Mapped[str] = mapped_column(String(16), nullable=False)
    fell_back: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    candidates: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    chosen: Mapped[list[int]] = mapped_column(JSONB, nullable=False, default=list)
    why: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    mode: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    model: Mapped[str] = mapped_column(String(80), nullable=False, default="")
    seat: Mapped[str] = mapped_column(String(16), nullable=False, default="", server_default="")
    usage: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    # What the model was shown (shapes and facts, masked: no value of the
    # target's) and what it answered, with the hash of the whole prompt.
    prompt: Mapped[str] = mapped_column(Text, nullable=False, default="")
    prompt_sha256: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    answer: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # The version of the role's prompt that asked (app/ai/prompt_versions.py:
    # "<version>@<first characters of its digest>"; "" before versions were
    # recorded), and the account that asked for the scan it was asked in.
    prompt_version: Mapped[str] = mapped_column(
        String(40), nullable=False, default="", server_default=""
    )
    triggered_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class AiStep(Base):
    """One step of a run's composer (app/ai/composer.py): what a model was
    shown, what it wrote, and what the engine did with it — sent or refused
    and why, which oracle read the answer and what it said. Kept so that
    every request a model wrote can be read again."""

    __tablename__ = "ai_steps"

    id: Mapped[uuid.UUID] = uuid_pk()
    scan_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    position: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    case_no: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    step_no: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # The case in the engine's words: "POST /api/basket" (masked).
    about: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    # How it ended (app/scanning/composed.py): finding, lead, not_shown,
    # refused, unavailable, no_answer, looked, note, done — "" where no model
    # answered (``fell_back`` says why).
    end: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    oracle: Mapped[str] = mapped_column(String(40), nullable=False, default="")
    refused: Mapped[str] = mapped_column(String(400), nullable=False, default="")
    said: Mapped[str] = mapped_column(String(400), nullable=False, default="")
    requests: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    finding: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # The move as the model wrote it, masked.
    asked: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    fell_back: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    mode: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    model: Mapped[str] = mapped_column(String(80), nullable=False, default="")
    seat: Mapped[str] = mapped_column(String(16), nullable=False, default="", server_default="")
    usage: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    prompt: Mapped[str] = mapped_column(Text, nullable=False, default="")
    prompt_sha256: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    answer: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # The version of the role's prompt that asked (app/ai/prompt_versions.py:
    # "<version>@<first characters of its digest>"; "" before versions were
    # recorded), and the account that asked for the scan it was asked in.
    prompt_version: Mapped[str] = mapped_column(
        String(40), nullable=False, default="", server_default=""
    )
    triggered_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class Engagement(TimestampMixin, Base):
    """The limits of a pentest, approved once (app/engagements.py): how many
    rounds, how many requests in all, whether a round may carry both keys,
    which families, how much AI, when it stops by itself. Inside them the
    next round is designed and started by the system; a round that needs
    anything outside them pauses the engagement."""

    __tablename__ = "engagements"
    __table_args__ = (
        CheckConstraint(
            "status IN ('draft', 'approved', 'paused', 'done', 'cancelled')",
            name="ck_engagement_status",
        ),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    pentest_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("pentests.id", ondelete="CASCADE"), nullable=False, index=True
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    target_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), nullable=False
    )
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="draft", server_default="draft"
    )
    # Why it is paused, or how it ended.
    paused_reason: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    max_rounds: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    max_requests: Mapped[int] = mapped_column(Integer, nullable=False, default=20000)
    both_keys: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # The families a round may hold; [] = whichever the tier allows.
    families: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    ai_level: Mapped[str | None] = mapped_column(String(8), nullable=True)
    stop_on_critical: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # The target's addresses when it was approved: what was approved was that host.
    resolved_ips: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    approved_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Report(TimestampMixin, Base):
    """A generated report. Immutable once written: the rendered bytes are stored,
    along with a snapshot of finding states so a later delta report can diff
    against it. Every report derives from the same stored findings (single source)."""

    __tablename__ = "reports"

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("projects.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    kind: Mapped[ReportKind] = mapped_column(pg_enum(ReportKind, "report_kind"), nullable=False)
    format: Mapped[ReportFormat] = mapped_column(
        pg_enum(ReportFormat, "report_format"), nullable=False
    )
    lang: Mapped[ReportLang] = mapped_column(
        pg_enum(ReportLang, "report_lang"), nullable=False, default=ReportLang.EN
    )
    title: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    content_type: Mapped[str] = mapped_column(String(100), nullable=False)
    size: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    data: Mapped[bytes] = deferred(mapped_column(EncryptedBytes, nullable=False))
    # {finding_id: {status, severity, priority, title}} at generation time.
    snapshot: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    # The standards manifest: every standard and version the report was
    # issued under, with where each list was read (app/mappings.py). Null on
    # a report generated before that was recorded.
    standards: Mapped[list[dict[str, Any]] | None] = mapped_column(JSONB, nullable=True)
    finding_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # The targets the report was narrowed to, as [{id, hostname}] at generation
    # time (kept by value: a target can be renamed or deleted later). Empty means
    # the whole project.
    scope_targets: Mapped[list[dict[str, str]]] = mapped_column(
        JSONB, nullable=False, default=list, server_default="[]"
    )
    base_report_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("reports.id", ondelete="SET NULL"), nullable=True
    )
    generated_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    # Which issue of its deliverable this is (app/reporting/release.py): the
    # same kind, format, language and targets, generated again, is the next
    # version, and names the one it replaces.
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default="1")
    replaces_report_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("reports.id", ondelete="SET NULL"), nullable=True
    )
    # A report is a draft until a person releases it. ``released_by`` is empty
    # on a report from before releases were recorded.
    released_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    released_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    # The same document with "Draft" across every page: what a download gets
    # until the report is released. Empty for a data export, which is never
    # marked, and dropped at release.
    draft_data: Mapped[bytes | None] = deferred(mapped_column(EncryptedBytes, nullable=True))
    # SHA-256 of ``data`` (the document as released) and of ``draft_data``
    # ("" where there is none), taken when the report was generated — or, for
    # a report older than digests, by the migration ("migration").
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, default="", server_default="")
    draft_sha256: Mapped[str] = mapped_column(
        String(64), nullable=False, default="", server_default=""
    )
    digest_origin: Mapped[str] = mapped_column(
        String(12), nullable=False, default="", server_default=""
    )

    generator: Mapped["User"] = relationship(lazy="joined", foreign_keys=[generated_by])
    releaser: Mapped["User | None"] = relationship(lazy="joined", foreign_keys=[released_by])


class RetentionSettingsRow(Base):
    """Single-row store for how long each class of data is kept after its
    project was closed (AI logs: after they were written), in days
    (app/retention.py). 0 keeps a class for good, which is where every
    installation starts: nothing is removed until an administrator sets a
    period."""

    __tablename__ = "retention_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    # Requests and answers that prove a finding, screenshots, attached files.
    proof_days: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    # Stored reports and their drafts.
    report_days: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    # Findings, with everything that hangs from them.
    finding_days: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    # What the AI layer was asked and answered, by age.
    ai_log_days: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    updated_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ReportSettingsRow(Base):
    """Single-row store for whose reports these are: the testing firm's name,
    logo, contact line, confidentiality marking, signatories and cover text,
    set by an administrator (app/report_identity.py). One installation is one
    testing firm. An empty name follows the license's; a report made with
    nothing set names no author at all."""

    __tablename__ = "report_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    firm_name: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    contact_line: Mapped[str] = mapped_column(String(400), nullable=False, default="")
    # {"en": …, "id": …}: the words are the firm's, in each language it writes in.
    confidentiality: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default="{}"
    )
    cover_text: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default="{}"
    )
    # [{"name": …, "title": …}], in the order they sign.
    signatories: Mapped[list[dict[str, str]]] = mapped_column(
        JSONB, nullable=False, default=list, server_default="[]"
    )
    logo: Mapped[bytes | None] = deferred(mapped_column(LargeBinary, nullable=True))
    logo_content_type: Mapped[str] = mapped_column(
        String(20), nullable=False, default="", server_default=""
    )
    # Whether the person who releases a report must be another than the one
    # who generated it. Off unless an administrator turns it on.
    require_separate_releaser: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class ProjectReportText(TimestampMixin, Base):
    """What a person wrote for a project's reports: its executive summary,
    conclusion or limitations, in one language. Kept with the project, so a
    report generated again carries it. One row per (project, section,
    language); the last person to save it is the one the report names."""

    __tablename__ = "project_report_texts"
    __table_args__ = (
        UniqueConstraint("project_id", "section", "lang", name="uq_project_report_text"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    section: Mapped[str] = mapped_column(String(32), nullable=False)
    lang: Mapped[str] = mapped_column(String(8), nullable=False)
    text: Mapped[str] = mapped_column(Text, nullable=False, default="")
    written_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    # The approved AI draft the text was started from, where it was: a record
    # of where the words began, not of who answers for them.
    from_proposal_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("ai_proposals.id", ondelete="SET NULL"), nullable=True
    )

    writer: Mapped["User"] = relationship(lazy="joined", foreign_keys=[written_by])


class ProjectTester(TimestampMixin, Base):
    """A person who tested in a project: an account of the installation, what
    they did in the test, and their qualifications as the firm states them.
    The technical report's "Testers" section is this list."""

    __tablename__ = "project_testers"
    __table_args__ = (UniqueConstraint("project_id", "user_id", name="uq_project_tester"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    role_in_test: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    qualifications: Mapped[str] = mapped_column(Text, nullable=False, default="")
    added_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)

    user: Mapped["User"] = relationship(lazy="joined", foreign_keys=[user_id])


class OfflineBundle(TimestampMixin, Base):
    """A verified, imported content bundle (NVD CVE feeds, Nuclei templates,
    CWE/OWASP mappings). Signature and version were checked on import."""

    __tablename__ = "offline_bundles"

    id: Mapped[uuid.UUID] = uuid_pk()
    bundle_version: Mapped[str] = mapped_column(String(64), nullable=False)
    bundle_date: Mapped[date] = mapped_column(Date, nullable=False)
    key_id: Mapped[str] = mapped_column(String(32), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    counts: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    kinds: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    imported_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)


class DefinitionPackage(TimestampMixin, Base):
    """One installed release of a definition package (``cve-db``, ``web-rules``,
    ``probe-lists``, ``apk-rules``, ``nuclei-templates``), as the Update Server
    signed it (app/offline/packages.py). Its files live under
    ``offline_data_dir/packages/<package>/<sequence>/``.

    At most one release of a package is active. Rows are kept after a newer
    release replaces them: the highest sequence ever installed is what an
    older file is refused against, and a withdrawn release falls back to the
    newest one still on disk."""

    __tablename__ = "definition_packages"
    __table_args__ = (
        UniqueConstraint("package", "sequence", name="uq_definition_package_sequence"),
        Index(
            "uq_definition_package_active",
            "package",
            unique=True,
            postgresql_where=text("active"),
        ),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    package: Mapped[str] = mapped_column(String(41), nullable=False)
    version: Mapped[str] = mapped_column(String(32), nullable=False)
    sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    released_at: Mapped[date] = mapped_column(Date, nullable=False)
    key_id: Mapped[str] = mapped_column(String(32), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    counts: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # Withdrawn by the vendor (a signed revocation in a later bundle).
    revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    revoked_reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # The administrator who imported the bundle or pressed Check for updates.
    # Empty: the release arrived with an automatic check (app/offline/agent.py).
    installed_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)


class AuditCheckpoint(Base):
    """Where the audit chain stood at a moment, signed with a key that is not
    in the database (app/audit_checkpoints.py). Append-only, like the log:
    UPDATE, DELETE and TRUNCATE are rejected by triggers (migration 0083).

    ``statement`` is the exact text that was signed (compact JSON with sorted
    keys); the other columns repeat parts of it for queries and are checked
    against it. ``signature`` is base64 of an Ed25519 signature;
    ``public_key`` the PEM of the key it was made with, and
    ``key_fingerprint`` the SHA-256 of that key's raw bytes."""

    __tablename__ = "audit_checkpoints"

    seq: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    # The newest audit entry the checkpoint covers.
    through_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    # "full": the whole chain was walked; "since_last": from the entry the
    # checkpoint before this one signed.
    scope: Mapped[str] = mapped_column(String(16), nullable=False)
    chain_ok: Mapped[bool] = mapped_column(Boolean, nullable=False)
    statement: Mapped[str] = mapped_column(Text, nullable=False)
    signature: Mapped[str] = mapped_column(Text, nullable=False)
    public_key: Mapped[str] = mapped_column(Text, nullable=False)
    key_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)


class AuditForwardState(Base):
    """How far the audit log has been pushed to the operator's collector
    (app/audit_forward.py). One row.

    ``last_id`` is the newest entry the collector took; it moves only after
    the collector answered 2xx, so an entry is sent at least once and in
    order. ``destination`` is a hash of the collector's address, never the
    address (which can hold a key): another address starts again."""

    __tablename__ = "audit_forward_state"
    __table_args__ = (CheckConstraint("id = 1", name="ck_audit_forward_state_single"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1, autoincrement=False)
    destination: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    last_id: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    sent: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    # Pushes that failed in a row: what the wait before the next one grows with.
    failures: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    next_try_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_try_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_ok_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    failing_since: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str] = mapped_column(Text, nullable=False, default="")


class DefinitionUpdateState(Base):
    """How this install checks the vendor's Update Server for definitions, and
    what the last check did (app/offline/agent.py). One row.

    ``mode`` is what an administrator chose: ``off`` (bundle files only),
    ``manual`` (a check when an administrator asks; what a new install does) or
    ``automatic`` (also a check every ``interval_hours``). An install that is
    air-gapped or has no Update Server configured is ``off`` whatever is
    stored here."""

    __tablename__ = "definition_update_state"
    __table_args__ = (
        CheckConstraint("id = 1", name="ck_definition_update_state_single"),
        CheckConstraint(
            "mode IN ('off', 'manual', 'automatic')", name="ck_definition_update_state_mode"
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1, autoincrement=False)
    mode: Mapped[str] = mapped_column(String(16), nullable=False, default="manual")
    interval_hours: Mapped[int] = mapped_column(Integer, nullable=False, default=6)
    # Who last changed the mode or the interval. An automatic check has no
    # user of its own: its audit entries name this administrator as the one
    # who switched it on.
    changed_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    changed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # When the next automatic check is due. Moved on before a check starts, so
    # a check that takes its process down with it is not started again at once.
    next_check_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Automatic checks that failed in a row: what the back-off grows with.
    failures: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_check_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_trigger: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    # ok | partial (a package was refused) | failed (the check could not be made)
    last_outcome: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    last_error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Counts of the last check that reached the catalog: offered, installed,
    # refused, withdrawn; its channel and the state of the update subscription.
    last_summary: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)


class DefinitionPackageStatus(Base):
    """What the checks of the Update Server last said of one package: when it
    was last looked at, when that last went well, and the last refusal."""

    __tablename__ = "definition_package_status"

    package: Mapped[str] = mapped_column(String(41), primary_key=True)
    last_check_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error_code: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    last_error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # The release the catalog last listed for this license and engine.
    offered_version: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    offered_sequence: Mapped[int | None] = mapped_column(Integer, nullable=True)


class DefinitionRevocation(TimestampMixin, Base):
    """A release the vendor withdrew, as a signed revocation list said (a v2
    bundle's index, or the Update Server's catalog). Kept whether or not the
    release was ever installed here: a withdrawn release must not install
    later from an older file, and a v1 bundle made from it is no longer used."""

    __tablename__ = "definition_revocations"
    __table_args__ = (
        UniqueConstraint("package", "sequence", name="uq_definition_revocation_sequence"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    package: Mapped[str] = mapped_column(String(41), nullable=False)
    sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="")


class LicenseRecord(TimestampMixin, Base):
    """An installed, signature-verified license. The most recent is authoritative."""

    __tablename__ = "license_records"

    id: Mapped[uuid.UUID] = uuid_pk()
    license_id: Mapped[str] = mapped_column(String(100), nullable=False)
    org: Mapped[str] = mapped_column(String(200), nullable=False)
    target_cap: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    modules: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    issued_at: Mapped[date] = mapped_column(Date, nullable=False)
    expires_at: Mapped[date] = mapped_column(Date, nullable=False)
    grace_days: Mapped[int] = mapped_column(Integer, nullable=False, default=14)
    key_id: Mapped[str] = mapped_column(String(32), nullable=False)
    raw: Mapped[str] = deferred(mapped_column(Text, nullable=False))
    # Empty: a renewal that arrived with an automatic check for definitions.
    installed_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)


class AiProposal(TimestampMixin, Base):
    """A propose-only AI suggestion awaiting a human decision.

    The AI never acts: it writes a proposal here, a human approves or rejects, and
    approval applies the suggestion through the same gated, deterministic mutations the
    rest of RiftScope uses. ``redaction`` records (by kind, never values) what was
    stripped from evidence before any model saw it.
    """

    __tablename__ = "ai_proposals"

    id: Mapped[uuid.UUID] = uuid_pk()
    agent: Mapped[AgentKind] = mapped_column(pg_enum(AgentKind, "ai_agent_kind"), nullable=False)
    status: Mapped[ProposalStatus] = mapped_column(
        pg_enum(ProposalStatus, "ai_proposal_status"),
        nullable=False,
        default=ProposalStatus.PENDING,
    )
    subject_type: Mapped[str] = mapped_column(String(40), nullable=False)
    subject_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False, index=True)
    project_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("projects.id"), nullable=True, index=True
    )
    title: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    proposed: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    rationale: Mapped[str] = mapped_column(Text, nullable=False, default="")
    mode: Mapped[str] = mapped_column(String(20), nullable=False, default="heuristic")
    model: Mapped[str] = mapped_column(String(80), nullable=False, default="")
    redaction: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    usage: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    # The AI level in force when it was made ("" before levels existed), and —
    # where a model is configured and the built-in form answered all the same
    # — why: the level leaves this role out, or a cap was reached.
    level: Mapped[str] = mapped_column(String(8), nullable=False, default="", server_default="")
    note: Mapped[str] = mapped_column(String(400), nullable=False, default="", server_default="")
    # Which seat's model answered (app/ai/routing.py): planning, run or
    # reading. "" where the built-in form did, or before there were seats.
    seat: Mapped[str] = mapped_column(String(16), nullable=False, default="", server_default="")
    # What the model was sent, after the step that masks secrets and personal
    # data (app/ai/boundary.py), what it answered, the digest of the whole
    # prompt, and the version of the agent's prompt that asked
    # (app/ai/prompt_versions.py). All "" where the built-in form answered or
    # the proposal was stored before these were. The two texts are not
    # loaded with the row: they are read where someone asks for them, and
    # emptied when the AI log's retention period has passed (app/retention.py).
    prompt: Mapped[str] = deferred(
        mapped_column(Text, nullable=False, default="", server_default="")
    )
    answer: Mapped[str] = deferred(
        mapped_column(Text, nullable=False, default="", server_default="")
    )
    prompt_sha256: Mapped[str] = mapped_column(
        String(64), nullable=False, default="", server_default=""
    )
    prompt_version: Mapped[str] = mapped_column(
        String(40), nullable=False, default="", server_default=""
    )
    apply_ref: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    reviewed_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    decision_note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # The facts about the subject this proposal was made from (its agent's
    # ``subject_state``). Approval is refused when they no longer hold. NULL on
    # proposals made before this was recorded, and for advisory agents.
    subject_state: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)

    creator: Mapped["User"] = relationship(lazy="joined", foreign_keys=[created_by])
    reviewer: Mapped["User | None"] = relationship(lazy="joined", foreign_keys=[reviewed_by])


class ScanSettingsRow(Base):
    """Single-row store for the engine settings an admin changed (rates, timeout,
    request budget, User-Agent, disabled checks, approval policy). Absent keys
    fall back to the built-in defaults — see app/scanning/settings.py."""

    __tablename__ = "scan_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    values: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default="{}"
    )
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class AiSettingsRow(Base):
    """Single-row store for what an administrator set for the AI layer on the
    Admin screen: the mode, the model, and the hosted model's API key. The key
    is encrypted at rest (app/crypto.py) and never returned by the API; its last
    characters are kept beside it so a person can tell which key is saved. A
    column left NULL follows the environment (RS_AI_*) — see app/ai/settings.py."""

    __tablename__ = "ai_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    mode: Mapped[str | None] = mapped_column(String(16), nullable=True)
    model: Mapped[str | None] = mapped_column(String(120), nullable=True)
    api_key_enc: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    api_key_hint: Mapped[str] = mapped_column(
        String(8), nullable=False, default="", server_default=""
    )
    # How much of the layer's work a model does (app/ai/levels.py), a second
    # model for the roles that read findings, and the most tokens a calendar
    # month may spend. NULL follows the environment, as the mode does.
    level: Mapped[str | None] = mapped_column(String(8), nullable=True)
    bulk_model: Mapped[str | None] = mapped_column(String(120), nullable=True)
    monthly_token_cap: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    # A model for each kind of work (app/ai/routing.py): ``model`` is the
    # planning seat's, ``bulk_model`` the reading seat's (its older name),
    # and this the run seat's. ``roles`` holds the roles an administrator
    # moved; ``prices`` the prices they set, US dollars a million tokens;
    # ``monthly_cost_cap`` the most a calendar month may cost (0 = no cap).
    run_model: Mapped[str | None] = mapped_column(String(120), nullable=True)
    roles: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    prices: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    monthly_cost_cap: Mapped[Decimal | None] = mapped_column(Numeric(12, 2), nullable=True)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class AgentAccessSettingsRow(Base):
    """Single-row store for the Agent access switch (app/agent_access.py):
    whether an outside agent may read and propose through the Model Context
    Protocol endpoint, and who set it last. No row is the same as off."""

    __tablename__ = "agent_access_settings"
    __table_args__ = (CheckConstraint("id = 1", name="ck_agent_access_settings_single"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1, autoincrement=False)
    enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    updated_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )


class FindingDraft(Base):
    """Something a tester found by hand, written down through an agent
    (app/agent_tools, ``draft_finding``). It is not a finding: no list,
    count, report or notification reads this table. Its owner reads it and
    confirms it, which makes the manual finding a person would have typed, or
    discards it (app/routers/finding_drafts.py).

    ``payload`` is the body a manual finding takes (``ManualFindingIn``),
    checked when the draft was written."""

    __tablename__ = "finding_drafts"

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    target_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Whose draft it is: the person whose token the agent used.
    owner_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # The display prefix of that token (never the token), and which front
    # of the tool layer wrote it.
    via_token: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    front: Mapped[str] = mapped_column(String(16), nullable=False, default="mcp")
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    # pending | confirmed | discarded
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending", index=True)
    # The finding it became, once confirmed.
    finding_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("findings.id", ondelete="SET NULL"), nullable=True
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class AiConversation(Base):
    """One conversation of Ask (app/ai/ask): the questions one person asked
    about one project, or about one target of it, with the answers. It is
    its owner's: no route shows it to anybody else, whatever their role. It
    goes with the project, with the target it was asked on, and with the
    user's row."""

    __tablename__ = "ai_conversations"

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # The target whose page it was asked on (NULL: the project's page). What
    # may be read is the project either way.
    target_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), nullable=True, index=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # The start of its first question, as its owner's list shows it.
    title: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    messages: Mapped[list["AiMessage"]] = relationship(
        back_populates="conversation",
        cascade="all, delete-orphan",
        order_by="AiMessage.position",
    )


class AiMessage(Base):
    """One message of a conversation: a question (``role`` "user") or what
    came of it ("assistant").

    An answer's ``text`` is what code let through: a claim about a record no
    tool returned is not in it (``left_out`` counts them). ``records`` are
    the records the tools returned and the answer rests on; ``suggestions``
    the proposals the panel may offer. Beside them stands what the oversight
    record and the month's spend are made from: which model answered, where,
    how much was masked before it read anything, and what it cost."""

    __tablename__ = "ai_messages"
    __table_args__ = (
        UniqueConstraint("conversation_id", "position", name="uq_ai_message_position"),
        CheckConstraint("role IN ('user', 'assistant')", name="ck_ai_message_role"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    conversation_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("ai_conversations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    position: Mapped[int] = mapped_column(Integer, nullable=False)
    role: Mapped[str] = mapped_column(String(12), nullable=False)
    text: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    # An answer only, from here on. answered; stopped (a cap ended the
    # reading before the model answered); or failed (the model was asked and
    # did not answer: an error, a refusal).
    status: Mapped[str] = mapped_column(String(12), nullable=False, default="", server_default="")
    # Why nothing was answered, or why the reading stopped early, in
    # RiftScope's own words.
    note: Mapped[str] = mapped_column(String(400), nullable=False, default="", server_default="")
    records: Mapped[list[Any]] = mapped_column(
        JSONB, nullable=False, default=list, server_default="[]"
    )
    suggestions: Mapped[list[Any]] = mapped_column(
        JSONB, nullable=False, default=list, server_default="[]"
    )
    left_out: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    # How many records the tools returned in all (``records`` holds the
    # cited ones and the first of the rest).
    records_read: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    # How many things the design document says were held back from the model
    # (projects.allow_design_to_model).
    withheld: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    mode: Mapped[str] = mapped_column(String(20), nullable=False, default="", server_default="")
    model: Mapped[str] = mapped_column(String(120), nullable=False, default="", server_default="")
    seat: Mapped[str] = mapped_column(String(16), nullable=False, default="", server_default="")
    level: Mapped[str] = mapped_column(String(8), nullable=False, default="", server_default="")
    left_installation: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    # How many values were masked before the model read them, by kind.
    redaction: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default="{}"
    )
    usage: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default="{}"
    )
    tool_calls: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True
    )

    conversation: Mapped[AiConversation] = relationship(back_populates="messages")


class SystemState(Base):
    """Single-row operational state. Currently the global scanning kill switch."""

    __tablename__ = "system_state"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    scanning_halted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    halted_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    halted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    halt_reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # The latest calendar date this install has ever observed. License expiry is
    # judged against max(today, this), so turning the clock back does not help.
    clock_high_water: Mapped[date | None] = mapped_column(Date, nullable=True)
    # This installation's id ("rsi_" + 32 hex digits), made once. A license can be
    # bound to it (docs/licensing.md).
    instance_id: Mapped[str | None] = mapped_column(String(40), nullable=True)
    # The token the vendor's Update Server gave this installation when it
    # activated online, encrypted (app/crypto.py). Registering again needs it.
    update_token_enc: Mapped[bytes | None] = deferred(mapped_column(LargeBinary, nullable=True))


class ScanSchedule(TimestampMixin, Base):
    """A recurring scan of one target. It never runs destructive checks, and it
    only runs while a human's standing approval is recorded on it; changing what
    or when it runs clears that approval. See app/scanning/schedules.py."""

    __tablename__ = "scan_schedules"
    __table_args__ = (
        Index(
            "ix_scan_schedules_due",
            "next_run_at",
            postgresql_where=text("enabled AND approved_at IS NOT NULL"),
        ),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    target_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    # What to run.
    profile: Mapped[ScanProfile] = mapped_column(
        pg_enum(ScanProfile, "scan_profile"), nullable=False, default=ScanProfile.FULL
    )
    intensity: Mapped[ScanIntensity] = mapped_column(
        pg_enum(ScanIntensity, "scan_intensity"), nullable=False, default=ScanIntensity.ACTIVE
    )
    checks: Mapped[list[str] | None] = mapped_column(JSONB, nullable=True)
    rate_per_second: Mapped[float | None] = mapped_column(Float, nullable=True)
    use_nuclei: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # Options added later (e.g. crawl) live here, so they need no migration.
    options: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default="{}"
    )
    # When to run: "interval" (every interval_hours), "daily" (time_of_day) or
    # "weekly" (weekdays 0=Monday..6=Sunday at time_of_day), in ``timezone``.
    cadence: Mapped[str] = mapped_column(String(16), nullable=False)
    interval_hours: Mapped[int | None] = mapped_column(Integer, nullable=True)
    time_of_day: Mapped[str | None] = mapped_column(String(5), nullable=True)
    weekdays: Mapped[list[int] | None] = mapped_column(JSONB, nullable=True)
    # The IANA zone time_of_day and weekdays are in ("Asia/Jakarta"); "UTC"
    # for every schedule made before a zone could be chosen.
    timezone: Mapped[str] = mapped_column(
        String(64), nullable=False, default="UTC", server_default="UTC"
    )
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # How the last firing went: "started", "skipped" or "disabled", and why.
    last_result: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    last_detail: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    # Who last changed what or when it runs — the "requester" for four eyes.
    changed_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    approved_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # What the standing approval was given for, beyond the fields above: the
    # fingerprint of everything a run's plan is made from and the plan's
    # request estimate (app/scanning/plan_basis.py). A firing whose plan no
    # longer matches clears the approval. None: approved before this was kept.
    approved_basis: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    # The Watch recipe that made this schedule (app/scanning/watch.py); None
    # for one a person made by hand. Switching Watch off removes the schedules
    # that carry it and no other.
    watch: Mapped[str | None] = mapped_column(String(40), nullable=True)

    target: Mapped[Target] = relationship()


class ScanPreset(TimestampMixin, Base):
    """A named, reusable scan configuration picked in the Run-scan dialog."""

    __tablename__ = "scan_presets"

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    profile: Mapped[ScanProfile] = mapped_column(
        pg_enum(ScanProfile, "scan_profile"), nullable=False, default=ScanProfile.FULL
    )
    intensity: Mapped[ScanIntensity] = mapped_column(
        pg_enum(ScanIntensity, "scan_intensity"), nullable=False, default=ScanIntensity.ACTIVE
    )
    checks: Mapped[list[str] | None] = mapped_column(JSONB, nullable=True)
    rate_per_second: Mapped[float | None] = mapped_column(Float, nullable=True)
    use_nuclei: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # Options this version does not know yet (e.g. crawl) are kept as given.
    options: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default="{}"
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), nullable=True)


# ── Platform features (migration 0023): notifications, API tokens, scan ──────
# configuration history, false-positive rules and issue-tracker sync.


class NotificationChannel(TimestampMixin, Base):
    """Where notifications go: a webhook URL or a list of email recipients, and
    the events it wants. A webhook's signing secret is encrypted at rest
    (app/crypto.py) and never returned by the API."""

    __tablename__ = "notification_channels"

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)  # webhook | email
    # How a webhook's body is laid out: "plain" (RiftScope's own document,
    # signed when the channel has a secret), "slack" or "teams" (the body
    # those services' incoming webhooks display). See app/notify.py.
    format: Mapped[str] = mapped_column(
        String(16), nullable=False, default="plain", server_default="plain"
    )
    url: Mapped[str] = mapped_column(String(2048), nullable=False, default="")
    recipients: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    secret_enc: Mapped[bytes | None] = deferred(mapped_column(LargeBinary, nullable=True))
    has_secret: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    events: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)


class NotificationDelivery(Base):
    """One notification for one channel: the payload, and how sending it went.
    The background sender retries a failed attempt a bounded number of times."""

    __tablename__ = "notification_deliveries"
    __table_args__ = (Index("ix_notification_deliveries_due", "status", "next_attempt_at"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    channel_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("notification_channels.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event: Mapped[str] = mapped_column(String(64), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    response_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True
    )
    next_attempt_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    last_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    channel: Mapped[NotificationChannel] = relationship(lazy="joined")


class ApiToken(Base):
    """A personal API token for CI. Only its SHA-256 hash is stored; the token
    itself is shown once, at creation. It authenticates as its user, with that
    user's current role (GET only when read_only)."""

    __tablename__ = "api_tokens"

    id: Mapped[uuid.UUID] = uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    # The first characters of the token, to tell tokens apart in lists and logs.
    prefix: Mapped[str] = mapped_column(String(16), nullable=False)
    read_only: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    user: Mapped[User] = relationship(lazy="joined")


class UserSession(Base):
    """One session of an account: a row for each one that is issued, named by
    the ``sid`` claim of its token (app/sessions.py; migration 0095). A token
    whose row is gone, ended or unused for too long is refused, so a session
    can be listed, ended by itself, and ends for want of use."""

    __tablename__ = "user_sessions"

    id: Mapped[uuid.UUID] = uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # The account's session version when this began: raising the account's
    # ends every session at once, as before.
    session_version: Mapped[int] = mapped_column(Integer, nullable=False)
    # How its holder proved who they are: password, sso, saml, then
    # "confirmed" for one issued by a confirmation or a change of password
    # or second factor.
    method: Mapped[str] = mapped_column(String(20), nullable=False)
    ip: Mapped[str] = mapped_column(String(64), nullable=False, default="", server_default="")
    user_agent: Mapped[str] = mapped_column(
        String(300), nullable=False, default="", server_default=""
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ended_reason: Mapped[str | None] = mapped_column(String(40), nullable=True)


class ScanConfigVersion(Base):
    """The whole scan configuration as it stood after one change — exactly the
    export document — with who changed it, when and how. See
    app/scan_config_history.py."""

    __tablename__ = "scan_config_versions"

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    actor_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    actor_email: Mapped[str] = mapped_column(String(320), nullable=False, default="")
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    # What changed relative to the version before it, as short sentences.
    summary: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    document: Mapped[dict[str, Any]] = deferred(mapped_column(JSONB, nullable=False))


class SuppressionRule(TimestampMixin, Base):
    """False-positive memory: findings within the rule's scope (one target, one
    project or the whole organization) that match on check, CWE, parameter and
    title are marked false positive. See app/suppressions.py."""

    __tablename__ = "suppression_rules"
    __table_args__ = (
        CheckConstraint(
            "scope IN ('target', 'project', 'organization')", name="ck_suppression_rule_scope"
        ),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # How far the rule reaches: "target" (``target_id``), "project"
    # (``project_id``) or "organization". A rule from before scopes existed
    # reaches the organization, as it always did.
    scope: Mapped[str] = mapped_column(
        String(16), nullable=False, default="organization", server_default="organization"
    )
    project_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE", name="fk_suppression_rules_project"),
        nullable=True,
    )
    target_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE", name="fk_suppression_rules_target"),
        nullable=True,
    )
    # Only findings whose endpoint starts with this ("" = any endpoint).
    endpoint_prefix: Mapped[str] = mapped_column(
        String(2048), nullable=False, default="", server_default=""
    )
    test_class: Mapped[str] = mapped_column(String(50), nullable=False, default="")
    cwe: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    param: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    # Last day the rule applies; null = until it is disabled or deleted.
    expires_on: Mapped[date | None] = mapped_column(Date, nullable=True)
    # The finding the rule was made from (no foreign key: informational only).
    source_finding_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)

    organization: Mapped[Organization] = relationship(lazy="joined")
    creator: Mapped[User] = relationship(lazy="joined", foreign_keys=[created_by])


class TrackerConnection(TimestampMixin, Base):
    """A project's link to one issue tracker (Jira or GitHub Issues). Only
    non-secret settings live in ``config``; the API token is encrypted in
    ``secret_enc`` and never returned."""

    __tablename__ = "tracker_connections"
    __table_args__ = (UniqueConstraint("project_id", name="uq_tracker_connection_project"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    provider: Mapped[str] = mapped_column(String(16), nullable=False)  # jira | github
    config: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    secret_enc: Mapped[bytes | None] = deferred(mapped_column(LargeBinary, nullable=True))
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)


class MethodologyMark(TimestampMixin, Base):
    """What a person recorded about one test case of a target's coverage
    matrix (app/methodology.py): that they tested it by hand, or that it does
    not apply here — with a note, and the finding it led to if any. One row a
    case; what scans say of a case is not stored, it is read each time."""

    __tablename__ = "methodology_marks"
    __table_args__ = (
        UniqueConstraint("target_id", "item_id", name="uq_methodology_mark_target_item"),
        CheckConstraint(
            "status IN ('tested', 'not_applicable')", name="ck_methodology_mark_status"
        ),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    target_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # The case's identifier in the catalog ("WSTG-INPV-05", "API1:2023").
    item_id: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    note: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    finding_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("findings.id", ondelete="SET NULL"), nullable=True
    )
    marked_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    marker: Mapped["User | None"] = relationship(lazy="joined")


class CveFeedRematch(Base):
    """One pass of a CVE feed over the versions already on record
    (app/scanning/rematch.py): which feed, when, and what it came to. A feed
    is passed once: its row is what says so, and a pass that has not reached
    its end (``finished_at`` is null) is taken up where it stopped
    (``counts["after"]``: the last target done)."""

    __tablename__ = "cve_feed_rematches"

    id: Mapped[uuid.UUID] = uuid_pk()
    # Which feed: "cve-db:<sequence>" for the package's release, or
    # "bundle:<id>" for a v1 bundle's file.
    feed_key: Mapped[str] = mapped_column(String(120), nullable=False, unique=True)
    feed_label: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # What the pass came to: targets looked at, versions held against the
    # feed, new matches filed, and what could not be matched exactly.
    counts: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default="{}"
    )


class TargetFact(Base):
    """Something a scan learned about a target (app/scanning/facts.py): a
    technology, the database an error named, a filter in front, where a
    value is written back or run, an address a script named that answered,
    where a credential stands. Kept from run to run, with the scan that
    first saw it and the one that saw it last. ``value`` is masked and is
    never a secret: a credential is its kind and its place."""

    __tablename__ = "target_facts"
    __table_args__ = (
        UniqueConstraint("target_id", "kind", "value", "place", name="uq_target_fact"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    target_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    value: Mapped[str] = mapped_column(String(300), nullable=False)
    place: Mapped[str] = mapped_column(String(400), nullable=False, default="")
    seen_by: Mapped[str] = mapped_column(String(80), nullable=False, default="")
    first_scan_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("scans.id", ondelete="SET NULL"), nullable=True
    )
    last_scan_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("scans.id", ondelete="SET NULL"), nullable=True
    )
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class TargetIdentity(TimestampMixin, Base):
    """A further account of a target's application, beside the one its scans
    sign in with (the ``auth_*`` columns of :class:`Target`): another role,
    or another user of the same role. Kept the same way — settings as plain
    configuration, the secret encrypted — and used only to ask as someone
    else (app/target_identities.py). ``rank`` orders the target's accounts
    by what they may do: a higher number is more."""

    __tablename__ = "target_identities"
    __table_args__ = (
        UniqueConstraint("target_id", "label", name="uq_target_identity_label"),
        CheckConstraint("rank >= 0 AND rank <= 1000", name="ck_target_identity_rank"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    target_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # What it is called in plans, logs and findings ("customer", "auditor").
    label: Mapped[str] = mapped_column(String(40), nullable=False)
    rank: Mapped[int] = mapped_column(Integer, nullable=False, default=50, server_default="50")
    auth_kind: Mapped[TargetAuthKind] = mapped_column(
        pg_enum(TargetAuthKind, "target_auth_kind"),
        nullable=False,
        default=TargetAuthKind.NONE,
        server_default=TargetAuthKind.NONE.value,
    )
    auth_config: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default="{}"
    )
    auth_secret_enc: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    auth_updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    auth_updated_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )


class TargetFlow(TimestampMixin, Base):
    """A flow of a target's application — a purchase, a transfer, an
    approval — recorded once by a person, learned by walking it, reviewed,
    and then tested by running it again with one thing wrong each time
    (app/scanning/flows.py). ``steps`` are the recording's plain steps;
    ``chain`` the requests the walk was made of, with the values an earlier
    answer gave kept as where they came from; ``marks`` what a reviewer said
    the tests may rest on. ``status`` is ``recorded`` → ``learned`` →
    ``approved``; learning it again, or saying something else of it, takes
    the approval back."""

    __tablename__ = "target_flows"
    __table_args__ = (UniqueConstraint("target_id", "name", name="uq_target_flow_name"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    target_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="recorded", server_default="recorded"
    )
    steps: Mapped[list[Any]] = mapped_column(
        JSONB, nullable=False, default=list, server_default="[]"
    )
    chain: Mapped[list[Any]] = mapped_column(
        JSONB, nullable=False, default=list, server_default="[]"
    )
    # What the last page said when the flow was walked, masked: for whoever
    # says what its success looks like.
    shows: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    marks: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default="{}"
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    learned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    learned_by_scan: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("scans.id", ondelete="SET NULL"), nullable=True
    )
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    approved_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )


class Pentest(TimestampMixin, Base):
    """A pentest of one target: a chain of scans, its rounds
    (``Scan.pentest_id``, ``Scan.round``). The first round looks at the
    target; each later one is designed from what the earlier ones found, and
    is approved by a person like any scan. A target has one open at a time."""

    __tablename__ = "pentests"
    __table_args__ = (
        CheckConstraint("status IN ('open', 'closed')", name="ck_pentest_status"),
        Index(
            "uq_pentests_open_target",
            "target_id",
            unique=True,
            postgresql_where=text("status = 'open'"),
        ),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    target_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="open", server_default="open"
    )
    started_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    closed_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # What whoever closed it had to say: what was left for a person, or why
    # it ends here.
    note: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")

    target: Mapped[Target] = relationship(lazy="joined")


class PentestRoundReview(Base):
    """One human decision about a saved round, independent of its result."""

    __tablename__ = "pentest_round_reviews"
    __table_args__ = (
        CheckConstraint(
            "outcome IN ('reviewed', 'follow_up', 'inconclusive')",
            name="ck_pentest_round_review_outcome",
        ),
        CheckConstraint(
            "verified_by IS NULL OR reviewer_id IS NULL OR verified_by <> reviewer_id",
            name="ck_round_review_verifier",
        ),
        CheckConstraint(
            "(verification_decision IS NULL AND verified_at IS NULL AND verified_by IS NULL "
            "AND verification_note IS NULL) OR "
            "(verification_decision IS NOT NULL AND verification_decision IN ('agree','return') "
            "AND verified_at IS NOT NULL AND verification_note IS NOT NULL "
            "AND length(btrim(verification_note)) > 0)",
            name="ck_round_review_verification",
        ),
    )

    scan_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), primary_key=True
    )
    pentest_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("pentests.id", ondelete="CASCADE"), nullable=False, index=True
    )
    reviewer_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    reviewed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revision: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    result_revision: Mapped[str] = mapped_column(String(64), nullable=False)
    verified_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", name="fk_round_review_verifier", ondelete="SET NULL")
    )
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    verification_decision: Mapped[str | None] = mapped_column(String(8))
    verification_note: Mapped[str | None] = mapped_column(Text)

    outcome: Mapped[str] = mapped_column(String(16), nullable=False)
    note: Mapped[str] = mapped_column(Text, nullable=False)


class FindingIssueLink(TimestampMixin, Base):
    """The external issue filed for a finding, and its last known state."""

    __tablename__ = "finding_issue_links"
    __table_args__ = (UniqueConstraint("finding_id", name="uq_finding_issue_link_finding"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    finding_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True
    )
    project_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True
    )
    provider: Mapped[str] = mapped_column(String(16), nullable=False)
    external_key: Mapped[str] = mapped_column(String(100), nullable=False)
    url: Mapped[str] = mapped_column(String(2048), nullable=False, default="")
    # open | closed | unknown, plus the tracker's own wording ("In Review").
    state: Mapped[str] = mapped_column(String(16), nullable=False, default="open")
    state_detail: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    sync_error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # When the "closed in RiftScope" comment was posted (best effort), and how
    # many times posting it has failed.
    closed_comment_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    closed_comment_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)


class ApkAnalysis(TimestampMixin, Base):
    """One static analysis of an uploaded Android app (APK) for a target — the
    mobile client of that target. The file itself is not kept beyond the
    analysis: only its hash, what the app is (``report``) and what the checks
    and the deep-analysis stages found. Findings go into
    ``findings`` like any engine's, with ``engine = 'apk'``. See app/apk/."""

    __tablename__ = "apk_analyses"
    __table_args__ = (Index("ix_apk_analyses_target_package", "target_id", "package"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("projects.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    target_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("targets.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    size: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    package: Mapped[str] = mapped_column(String(255), nullable=False)
    # "android" (an APK) or "ios" (an IPA, whose ``package`` is its bundle
    # identifier and whose SDK levels are empty).
    platform: Mapped[str] = mapped_column(
        String(8), nullable=False, default="android", server_default="android"
    )
    app_label: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    version_name: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    version_code: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    min_sdk: Mapped[int | None] = mapped_column(Integer, nullable=True)
    target_sdk: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Components, permissions, signing certificates, hosts — what the page shows.
    report: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    # Per check: findings kept, whether it looked at everything, and why not.
    checks: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    # Why the results are incomplete ("" = every check looked at everything).
    partial_reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # Ids of the findings this analysis produced or re-observed.
    finding_ids: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    findings_new: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    findings_total: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    findings_reopened: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # What changed against the previous analysis of the same app on this
    # target: new, reopened and no-longer-observed findings (None for the first).
    summary: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    uploaded_by: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), nullable=False)
    # The deep analysis that follows the built-in checks (app/apk/pipeline.py):
    # none | queued | running | done, the executor that claimed it, and how
    # often it was started (a job that keeps killing its executor is given up).
    job_status: Mapped[str] = mapped_column(String(16), nullable=False, default="none", index=True)
    job_owner: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    job_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # Per stage (mobsf, decompile, ai_review): status, detail, times, counts.
    stages: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    # The URLs and API paths the app names, by host (app/apk/endpoints.py).
    endpoints: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    # Decompiled code chosen for review: bounded, secrets masked. What the AI
    # layer is given; not part of what a list or a detail returns.
    code_excerpts: Mapped[list[dict[str, Any]]] = deferred(
        mapped_column(JSONB, nullable=False, default=list)
    )

    uploader: Mapped["User"] = relationship(lazy="joined", foreign_keys=[uploaded_by])
    target: Mapped[Target] = relationship(lazy="joined")
