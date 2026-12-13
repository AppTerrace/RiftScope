import uuid
from datetime import UTC, datetime
from typing import Annotated, Any, ClassVar, Literal

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    ValidationInfo,
    field_validator,
    model_validator,
)

from app.rbac import Permission, Role
from app.security import MIN_PASSWORD_LENGTH


def _normalise_email(v: str) -> str:
    # Deliberately permissive: internal domains (.local, .corp) are common for
    # assessment teams, and the IdP or an admin is the authority on addresses.
    v = v.strip().lower()
    local, sep, domain = v.partition("@")
    if not sep or not local or not domain or " " in v:
        raise ValueError("Enter a valid email address")
    return v


Email = Annotated[str, Field(max_length=320), AfterValidator(_normalise_email)]


def _storable_instant(v: datetime) -> datetime:
    """An instant the database and every clock comparison can hold.

    A timestamp at the edge of the calendar with an offset ("9999-12-31T23:59
    -01:00") is valid where it is written and has no UTC form: stored, it made
    the row unreadable. Authorizations are for this century, so the range is
    kept well inside what anything can represent."""
    try:
        utc = v.astimezone(UTC)
    except (OverflowError, ValueError) as e:
        raise ValueError("The date is outside the supported range") from e
    if not 2000 <= utc.year <= 2200:
        raise ValueError("The date must be between the years 2000 and 2200")
    return utc


# A moment an authorization starts or ends: timezone-aware, normalised to UTC.
Instant = Annotated[AwareDatetime, AfterValidator(_storable_instant)]


def _known_zone(name: str) -> str:
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

    try:
        ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError, OSError) as e:
        raise ValueError(
            "Not a time zone the server knows (an IANA name, e.g. Asia/Jakarta)"
        ) from e
    return name


# The zone a window is entered and shown in: an IANA name the server knows.
ZoneName = Annotated[str, Field(min_length=1, max_length=64), AfterValidator(_known_zone)]


def _installed_edition(value: str) -> str:
    from app import top10

    if value not in top10.editions():
        raise ValueError(f"not an edition of the Top 10 that is installed: {value}")
    return value


# An edition of the OWASP Top 10: one of those the registry holds
# (app/standards_registry.py), so that a list that was added can be chosen.
Top10Edition = Annotated[str, Field(max_length=4), AfterValidator(_installed_edition)]


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: Email
    name: str
    role: Role
    is_active: bool
    has_password: bool
    sso_linked: bool
    last_login_at: datetime | None
    created_at: datetime
    # The one organization a client viewer may see; null for staff roles.
    organization_id: uuid.UUID | None = None
    organization_name: str | None = None
    # A code from an authenticator app is asked after the password.
    second_factor: bool = False


class MeOut(UserOut):
    permissions: list[Permission]
    # The installation requires a second factor and this account has not set
    # one up: it can do nothing else until it has (app/second_factor.py).
    must_enrol_second_factor: bool = False
    # Not required, but this account runs scans or manages the installation
    # and has no second factor: the web app suggests one.
    second_factor_suggested: bool = False
    # The password was made for this account by someone else: it can do
    # nothing but change it until it has (POST /api/auth/password).
    must_change_password: bool = False
    recovery_codes_left: int = 0


class LoginIn(BaseModel):
    email: Email
    password: str = Field(min_length=1, max_length=1024)


class SecondStepOut(BaseModel):
    """The password was right and the account has a second factor: no session
    yet. Send a code to POST /api/auth/login/second-factor within a few
    minutes."""

    second_step: Literal["code"] = "code"


class CodeIn(BaseModel):
    # Six digits from the authenticator app, or a recovery code.
    code: str = Field(min_length=1, max_length=64)


class SecondFactorStartIn(BaseModel):
    password: str = Field(min_length=1, max_length=1024)


class SecondFactorStartOut(BaseModel):
    """The shared secret of an enrolment, shown this once: as the address an
    authenticator app takes, and as text to type. It counts once a code from
    the app is confirmed."""

    secret: str
    secret_grouped: str
    uri: str


class RecoveryCodesOut(BaseModel):
    """Ten single-use recovery codes, shown this once; only their hashes are kept."""

    recovery_codes: list[str]


class StepUpIn(BaseModel):
    """Confirming who is signed in, before an action that asks for it: a code
    (from the app, or a recovery code) where the account has a second
    factor, its password where it has none."""

    code: str | None = Field(default=None, min_length=1, max_length=64)
    password: str | None = Field(default=None, min_length=1, max_length=1024)


class SecondFactorChangeIn(BaseModel):
    """Turning the factor off or making new recovery codes: the password and
    a code (from the app, or a recovery code)."""

    password: str = Field(min_length=1, max_length=1024)
    code: str = Field(min_length=1, max_length=64)


class SessionOut(BaseModel):
    """One open session of an account: how and where it began, when it was
    last used, when it ends at the latest, and whether it is the one asking."""

    id: uuid.UUID
    method: str
    ip: str
    user_agent: str
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime
    current: bool = False


class SessionsEndedOut(BaseModel):
    ended: int


class PasswordChangeIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=1024)
    new_password: str = Field(min_length=MIN_PASSWORD_LENGTH, max_length=1024)


class UserCreateIn(BaseModel):
    email: Email
    name: str = Field(default="", max_length=200)
    role: Role
    # Omit for SSO-only accounts.
    password: str | None = Field(default=None, min_length=MIN_PASSWORD_LENGTH, max_length=1024)
    # Required for a ClientViewer (the organization whose data they may see);
    # optional for a Developer (none: every organization); refused otherwise.
    organization_id: uuid.UUID | None = None


class UserUpdateIn(BaseModel):
    name: str | None = Field(default=None, max_length=200)
    role: Role | None = None
    is_active: bool | None = None
    # Moves a client viewer or a developer to another organization (null: a
    # developer sees every organization). Leaving it out keeps the current one;
    # changing the role to one that is never pinned clears it.
    organization_id: uuid.UUID | None = None


class AuthConfigOut(BaseModel):
    password_login_enabled: bool
    oidc_enabled: bool
    oidc_provider_name: str
    saml_enabled: bool = False
    saml_provider_name: str = "SAML"


class RoleOut(BaseModel):
    role: Role
    permissions: list[Permission]


# ── Phase 1: projects & authorization ────────────────────────────────────

import uuid as _uuid  # noqa: E402
from datetime import date, datetime  # noqa: E402

from app.enums import (  # noqa: E402
    Criticality,
    DocumentKind,
    ProjectStatus,
    ResolutionStack,
    TargetAuthKind,
    TargetStatus,
    TargetType,
    VerificationMethod,
    VerificationStatus,
)


class SampleOut(BaseModel):
    """The sample project of this install (app/practice.py): whether one can
    be made, and the one there is."""

    # The install is configured with a practice target.
    available: bool
    # Why the configured practice target is not used; null where none is
    # configured or it is fine. For an Admin.
    problem: str | None = None
    project_id: _uuid.UUID | None = None
    target_id: _uuid.UUID | None = None


class OrganizationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: _uuid.UUID
    name: str
    notes: str
    created_at: datetime


class OrganizationCreateIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    notes: str = Field(default="", max_length=5000)


class OrganizationUpdateIn(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    notes: str | None = Field(default=None, max_length=5000)


class DocumentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: _uuid.UUID
    kind: DocumentKind
    filename: str
    content_type: str
    size: int
    sha256: str
    uploaded_at: datetime


class DailyHoursIO(BaseModel):
    """The hours of the day testing is allowed in, in the project's time
    zone. A period that runs past midnight belongs to the day it starts on.
    ``days``: ISO weekdays, 1 (Monday) to 7; empty means every day."""

    model_config = ConfigDict(populate_by_name=True)

    start: str = Field(alias="from", pattern=r"^([01]\d|2[0-3]):[0-5]\d$")
    end: str = Field(alias="to", pattern=r"^([01]\d|2[0-3]):[0-5]\d$")
    days: list[int] = Field(default_factory=list, max_length=7)


class AuthorizationScopeOut(BaseModel):
    target_id: str
    type: str = ""
    hostname: str = ""
    base_url: str = ""


class AuthorizationOut(BaseModel):
    """One version of a project's authorization record (app/authorization.py):
    what the client's signatory permitted, and the document that says so."""

    id: _uuid.UUID
    project_id: _uuid.UUID
    version: int
    # "activation", "amendment", or "migration" for a version made from the
    # project's own fields when records were introduced.
    origin: str
    in_force: bool = False
    project_name: str = ""
    organization_name: str = ""
    # False once the project has been deleted: the record is what remains.
    project_exists: bool = True
    approver_name: str
    approver_title: str
    approver_organization: str
    approver_contact: str
    signed_on: date | None
    window_start: datetime
    window_end: datetime
    timezone: str
    daily_hours: DailyHoursIO | None = None
    scope: list[AuthorizationScopeOut]
    out_of_scope: list[str]
    sign_in_hosts: list[str]
    techniques: dict[str, bool]
    rate_ceiling: int | None
    emergency_contact: str
    data_handling: str
    document_id: _uuid.UUID | None
    document_sha256: str
    document_filename: str
    note: str
    created_by_name: str
    created_at: datetime


class AuthorizationTermsIn(BaseModel):
    """What an activation records beside the project's own fields. Every
    field is optional: what is not said is recorded as empty, and the
    project's page lists it as missing."""

    model_config = ConfigDict(extra="forbid")

    approver_name: str | None = Field(default=None, max_length=200)
    approver_title: str | None = Field(default=None, max_length=200)
    approver_organization: str | None = Field(default=None, max_length=200)
    approver_contact: str | None = Field(default=None, max_length=200)
    signed_on: date | None = None
    out_of_scope: list[str] | None = Field(default=None, max_length=200)
    sign_in_hosts: list[str] | None = Field(default=None, max_length=50)
    daily_hours: DailyHoursIO | None = None
    rate_ceiling: int | None = Field(default=None, ge=1, le=1000)
    emergency_contact: str | None = Field(default=None, max_length=400)
    data_handling: str | None = Field(default=None, max_length=5000)
    # What the document permits, by technique (the keys of
    # ``app.authorization.TECHNIQUES``). Not named: as the project's switch
    # stands (activation), or as the version before had it (amendment).
    techniques: dict[str, bool] = Field(default_factory=dict)


class AuthorizationAmendIn(AuthorizationTermsIn):
    """An amendment: the next version. What it does not name stays as the
    version in force has it. ``note`` says what changed and why, and the
    upload beside it is the signatory's written permission."""

    note: str = Field(min_length=3, max_length=2000)
    window_start: Instant | None = None
    window_end: Instant | None = None
    # The targets the new version puts in scope: all of the project's, unless
    # named.
    target_ids: list[_uuid.UUID] | None = Field(default=None, max_length=2000)
    clear_daily_hours: bool = False
    clear_rate_ceiling: bool = False


class ProjectOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: _uuid.UUID
    organization_id: _uuid.UUID
    organization_name: str
    name: str
    description: str
    pic: str
    status: ProjectStatus
    criticality: Criticality
    window_start: datetime
    window_end: datetime
    timezone: str = "UTC"
    # The sample project (app/practice.py): around the install's practice
    # target, with no RoE, no client and no report.
    is_sample: bool = False
    # Only its named members and administrators open it (app/scoping.py).
    restricted: bool = False
    roe_document: DocumentOut | None
    roe_signed_by: str
    roe_signed_on: date | None
    allow_private_ips: bool
    allow_metadata_ip: bool
    allow_port_scan: bool = False
    # The RoE allows proof of impact (one harmless fact read where a weakness
    # is proven), and puts filters in front of the application in scope.
    allow_proof: bool = False
    filters_in_scope: bool = False
    # The RoE lets a model write requests, where a round asks for it.
    allow_model_requests: bool = False
    # A design document may be read by a model outside the installation.
    allow_design_to_model: bool = False
    keep_screenshots: bool = False
    # How much of the AI layer's work a model does for this project: its own
    # choice (null: the installation's), which is never more than the
    # installation allows (see GET /api/ai/settings, or /api/ai for anyone).
    ai_level: Literal["none", "less", "half", "full"] | None = None
    # The compliance frameworks this project is held to, in the catalog's
    # order (the default four where it chose none), and every one there is.
    compliance_frameworks: list[str] = Field(default_factory=list)
    # The edition of the OWASP Top 10 its reports count findings by.
    owasp_top10: str = "2021"
    allow_destructive: bool
    destructive_authorized_by: _uuid.UUID | None
    destructive_authorized_at: datetime | None
    window_open: bool
    created_at: datetime
    # The version of its authorization record in force: none on a draft and
    # on the sample project.
    authorization: AuthorizationOut | None = None
    # Set while the project's testing is halted: the gate opens for none of
    # its targets until the halt is lifted.
    halted_at: datetime | None = None
    halted_by: uuid.UUID | None = None
    halted_by_name: str = ""
    halt_reason: str = ""


class ProjectHaltIn(BaseModel):
    """Why testing of the project stops now: read by everyone who finds its
    scans stopped, and kept in the audit log."""

    reason: str = Field(min_length=3, max_length=500)


class ProjectAiLevelIn(BaseModel):
    """A project's own AI level. Null follows the installation's."""

    level: Literal["none", "less", "half", "full"] | None = None


class ProjectAccessIn(BaseModel):
    """Who may open a project. ``member_ids`` is the whole list, not a change
    to it; it is kept while the project is not restricted and means nothing
    until it is."""

    restricted: bool
    member_ids: list[_uuid.UUID] = Field(default_factory=list, max_length=500)


class ProjectPersonOut(BaseModel):
    id: _uuid.UUID
    name: str
    email: str
    role: Role


class ProjectAccessOut(BaseModel):
    restricted: bool
    members: list[ProjectPersonOut]
    # Every account that could be named: active, and not pinned to another
    # client. Members included.
    candidates: list[ProjectPersonOut]


class ProjectCreateIn(BaseModel):
    organization_id: _uuid.UUID
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=5000)
    pic: str = Field(default="", max_length=200, description="Person in charge")
    criticality: Criticality = Criticality.MEDIUM
    # The authorization window is compared with the clock, so it must carry a
    # UTC offset; a naive timestamp is rejected rather than guessed at.
    window_start: Instant
    window_end: Instant
    # The zone the two moments were entered in; they are instants either way.
    timezone: ZoneName = "UTC"


class ProjectUpdateIn(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=5000)
    pic: str | None = Field(default=None, max_length=200, description="Person in charge")
    criticality: Criticality | None = None
    window_start: Instant | None = None
    window_end: Instant | None = None
    timezone: ZoneName | None = None
    roe_signed_by: str | None = Field(default=None, max_length=200)
    roe_signed_on: date | None = None
    allow_private_ips: bool | None = None
    allow_metadata_ip: bool | None = None
    # The RoE authorizes a port scan of the targets' hosts.
    allow_port_scan: bool | None = None
    # The RoE allows proof of impact; the RoE puts filters in scope.
    allow_proof: bool | None = None
    filters_in_scope: bool | None = None
    # The RoE lets a model write requests (app/ai/composer.py).
    allow_model_requests: bool | None = None
    allow_design_to_model: bool | None = None
    # Keep a picture of the page for a finding the scan's browser witnessed.
    # A picture cannot be masked the way text is: off unless switched on.
    keep_screenshots: bool | None = None
    # The compliance frameworks this project is held to: keys of the catalog
    # (GET /api/compliance/frameworks). A bank is not a payment provider: a
    # mapping to rules that do not bind the client is noise.
    compliance_frameworks: list[str] | None = Field(default=None, max_length=12)
    # The edition of the OWASP Top 10 its reports count findings by. A
    # finding shows its category of both whichever is chosen.
    owasp_top10: Top10Edition | None = None

    # Leaving a field out keeps its value. An explicit null is only meaningful
    # for the one column that can be empty; for the rest it is a client error,
    # not something to write into a NOT NULL column.
    _NULLABLE: ClassVar[frozenset[str]] = frozenset({"roe_signed_on"})

    @model_validator(mode="after")
    def _no_explicit_nulls(self) -> "ProjectUpdateIn":
        nulls = sorted(
            f for f in self.model_fields_set - self._NULLABLE if getattr(self, f) is None
        )
        if nulls:
            raise ValueError(f"{', '.join(nulls)} cannot be null; omit a field to keep its value")
        return self


class TargetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: _uuid.UUID
    project_id: _uuid.UUID
    type: TargetType
    label: str
    base_url: str
    hostname: str
    status: TargetStatus
    verification_status: VerificationStatus
    verification_method: VerificationMethod | None
    verified_at: datetime | None
    # The practice target of the sample project.
    is_sample: bool = False
    # The signed letter submitted for (or that verified) this target; one letter
    # can cover several targets of a project.
    letter_document_id: _uuid.UUID | None
    created_at: datetime
    # How the scanner authenticates to this target (``none`` = anonymous scans).
    auth_kind: TargetAuthKind = TargetAuthKind.NONE
    tech_stack: ResolutionStack = ResolutionStack.GENERIC
    # The target's own scan settings, holding only what differs from the
    # defaults: excluded_paths, max_rate_per_second, extra_headers,
    # accept_invalid_certificate (see app/scanning/target_settings.py).
    scan_settings: dict = Field(default_factory=dict)
    scan_settings_updated_at: datetime | None = None


class TargetCreateIn(BaseModel):
    type: TargetType
    label: str = Field(default="", max_length=200)
    base_url: str = Field(min_length=1, max_length=2048)


# Most targets one paste may add; bigger scopes go in several pastes.
MAX_BULK_TARGETS = 256


class TargetBulkIn(BaseModel):
    """Pasted lines, each a target (URL, IP, IP:port or hostname) and optional label."""

    type: TargetType
    default_scheme: Literal["https", "http"] = "https"
    # Blank and "#" lines don't count toward MAX_BULK_TARGETS, so allow some slack here.
    lines: list[Annotated[str, Field(max_length=2300)]] = Field(max_length=MAX_BULK_TARGETS * 4)
    dry_run: bool = False


TargetBulkOutcome = Literal["ok", "created", "duplicate", "exists", "invalid"]


class TargetBulkRowOut(BaseModel):
    line: int  # 1-based position in the paste, blank lines included
    input: str
    base_url: str | None
    hostname: str | None
    label: str
    outcome: TargetBulkOutcome
    message: str = ""
    warning: str | None = None
    target_id: _uuid.UUID | None = None


class VerifyIn(BaseModel):
    """What goes with an act that verifies a target."""

    # Ready to scan in the same act, unless it is switched off: verifying is
    # nearly always done in order to scan, and a target left "verified, not
    # ready" is the commonest reason a scan cannot be planned.
    mark_ready: bool = True


class TargetBulkOut(BaseModel):
    rows: list[TargetBulkRowOut]
    created: int


class TargetUpdateIn(BaseModel):
    label: str | None = Field(default=None, max_length=200)
    type: TargetType | None = None
    # The technology the target is built on; picks stack-specific remediation
    # guidance and code examples for its findings.
    tech_stack: ResolutionStack | None = None


# ── Authenticated scanning ───────────────────────────────────────────────────


class ClientCertificateIn(BaseModel):
    """A client certificate for a login (mutual TLS): the certificate (PEM,
    with any intermediates after it), its private key (PEM) and — where the
    key is encrypted — its passphrase. All three unset keeps the stored one;
    ``passphrase`` alone replaces the stored passphrase."""

    certificate: str | None = Field(default=None, max_length=65_536)
    key: str | None = Field(default=None, max_length=65_536)
    passphrase: str | None = Field(default=None, max_length=1024)


class SigningIn(BaseModel):
    """A signing rule for a login: every request to the target's own origin
    is signed with it (app/scanning/signing.py holds the menu). ``secret`` is
    the key; unset on an edit keeps the stored one."""

    algorithm: Literal["hmac-sha256", "hmac-sha512"] = "hmac-sha256"
    parts: list[Literal["method", "path", "query", "body_hash", "timestamp", "nonce"]] = Field(
        default_factory=list, max_length=6
    )
    separator: Literal["newline", "none", "pipe", "colon", "ampersand", "space"] = "newline"
    header: str = Field(default="", max_length=128)
    encoding: Literal["hex", "base64"] = "hex"
    prefix: str = Field(default="", max_length=200)
    timestamp_header: str = Field(default="", max_length=128)
    timestamp_format: Literal["unix", "unix_ms", "iso8601"] = "unix"
    nonce_header: str = Field(default="", max_length=128)
    body_hash_header: str = Field(default="", max_length=128)
    secret_encoding: Literal["text", "hex", "base64"] = "text"  # noqa: S105
    secret: str | None = Field(default=None, max_length=4096)


class TargetAuthIn(BaseModel):
    """Set (or replace) a target's authenticated-scan credentials.

    ``secret`` is the one sensitive value, interpreted by ``kind``: the header
    value (HEADER), the Cookie string (COOKIE), the key (API_KEY) or the
    password (FORM). On an edit, leave it unset to keep the stored secret. All
    other fields are non-secret configuration.
    """

    kind: TargetAuthKind
    secret: str | None = Field(default=None, max_length=8192)

    # HEADER
    header_name: str | None = Field(default=None, max_length=128)
    # API_KEY
    name: str | None = Field(default=None, max_length=128)
    location: Literal["header", "query"] = "header"
    # FORM
    login_url: str | None = Field(default=None, max_length=2048)
    # With GET the fields are sent in the query, as a browser sends a GET form.
    login_method: Literal["POST", "GET"] = "POST"
    # How the credentials are sent: an HTML form's body, or the JSON an API
    # login (the call a JavaScript sign-in page makes) expects.
    login_format: Literal["form", "json"] = "form"
    username_field: str = Field(default="username", max_length=128)
    password_field: str = Field(default="password", max_length=128)
    username: str = Field(default="", max_length=320)
    # The logged-in check, for every kind: a URL only a signed-in user is
    # served and, optionally, text that page then holds. It is asked before a
    # scan and by Test login; without it the session stands unverified.
    logged_in_url: str | None = Field(default=None, max_length=2048)
    logged_in_contains: str = Field(default="", max_length=512)
    # Fetch the login page first to pick up hidden fields (CSRF tokens) + cookies.
    prefetch_login: bool = True
    extra_fields: dict[str, str] = Field(default_factory=dict)
    # A login in two pages: the username first, the password in the form the
    # answer shows.
    two_page_login: bool = False
    # Where the password is sent in that second step, when the page after the
    # username does not say (always, for a JSON login).
    password_url: str | None = Field(default=None, max_length=2048)
    # A second factor (TOTP). ``totp_field`` names the field the code goes in
    # and switches it on; ``totp_secret`` is the shared secret of the
    # enrolment (base32, or the otpauth:// address) — like ``secret``, leave
    # it unset on an edit to keep the stored one. The code is sent with the
    # password or in the form on the page after it; ``totp_url`` says where
    # that form posts when the page does not (always, for a JSON login).
    totp_field: str = Field(default="", max_length=128)
    totp_secret: str | None = Field(default=None, max_length=512)
    totp_step: Literal["with_password", "next"] = "next"
    totp_url: str | None = Field(default=None, max_length=2048)
    totp_digits: Literal[6, 8] = 6
    logout_markers: list[str] = Field(default_factory=list, max_length=32)
    logged_out_statuses: list[int] = Field(default_factory=list, max_length=16)
    # A login the scan's browser signs in to (kind "browser"). It uses
    # ``login_url``, ``username``, ``secret`` (the password) and, where
    # ``totp_field`` is set (to anything), ``totp_secret``.
    # The hosts beside the target's own the browser may reach while it signs
    # in — an identity provider. Exact names; a password is sent there.
    sign_in_hosts: list[str] = Field(default_factory=list, max_length=5)
    # A recorded login to repeat (a Chrome DevTools Recorder export, as
    # text): None keeps the stored one, "" removes it.
    recorded_login: str | None = Field(default=None, max_length=200_000)
    # Where this account signs out: an address of the target a GET ends the
    # session at. The scan never asks for it as itself; the session checks
    # sign a spare session out there (app/scanning/session_checks.py). Left
    # empty, a logout link a crawl comes across is used.
    logout_url: str | None = Field(default=None, max_length=2048)
    # What the account may do, against the target's other accounts: a higher
    # number is more (app/target_identities.py). Unset keeps what is stored.
    rank: int | None = Field(default=None, ge=0, le=1000)
    # Where a login's one-time code comes from: computed from the shared
    # secret ("totp"), or typed by a person on the scan's page while the scan
    # waits ("person": a code sent by SMS or e-mail). With "person" no
    # ``totp_secret`` is kept.
    code_source: Literal["totp", "person"] = "totp"
    # Renewing the session without signing in again (a form or JSON login, or
    # a pasted header): where a refresh token is exchanged for a new access
    # token, how the exchange is sent, the name the refresh token goes under,
    # further fields the address expects (a client id) — and, for a pasted
    # header, the refresh token: a secret; unset keeps the stored one, ""
    # removes it. An address on another host needs that host named in
    # ``sign_in_hosts``.
    refresh_url: str | None = Field(default=None, max_length=2048)
    refresh_format: Literal["form", "json"] = "form"
    refresh_field: str = Field(default="refresh_token", max_length=64)
    refresh_fields: dict[str, str] = Field(default_factory=dict)
    refresh_token: str | None = Field(default=None, max_length=8192)
    # A client certificate presented on every connection to the target's own
    # origin. None: the login has none (a stored one is removed). Kind
    # "certificate" is a login that is this and nothing else.
    client_certificate: ClientCertificateIn | None = None
    # A rule every request to the target's own origin is signed by. None: the
    # login has none.
    signing: SigningIn | None = None


class TargetAuthOut(BaseModel):
    """A target's auth configuration with every secret value withheld."""

    kind: TargetAuthKind
    config: dict = Field(default_factory=dict)
    secret_set: bool = False
    updated_at: datetime | None = None
    rank: int = 100


_ACCOUNT_LABEL = r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$"


class TargetIdentityCreateIn(BaseModel):
    """A further account of a target, before it has a login: what it is
    called in plans, logs and findings, and its rank."""

    label: str = Field(min_length=1, max_length=40, pattern=_ACCOUNT_LABEL)
    rank: int = Field(default=50, ge=0, le=1000)


class TargetIdentityIn(TargetAuthIn):
    """The login of a further account: the same shapes as the target's own."""

    label: str | None = Field(default=None, min_length=1, max_length=40, pattern=_ACCOUNT_LABEL)


class TargetIdentityOut(TargetAuthOut):
    id: _uuid.UUID
    label: str


class TargetAuthTestOut(BaseModel):
    ok: bool
    detail: str


class VerificationInstructionsOut(BaseModel):
    method: VerificationMethod
    token: str
    dns_record_name: str | None = None
    dns_record_value: str | None = None
    well_known_url: str | None = None
    well_known_body: str | None = None
    # A letter's approval: whether it takes a second person (the approval
    # policy), and how many other people could be that person. None of them
    # and a letter cannot be approved, which is worth knowing before upload.
    letter_second_approver: bool = True
    letter_other_reviewers: int = 0


class VerificationAttemptOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: _uuid.UUID
    method: VerificationMethod
    outcome: str
    detail: str
    created_at: datetime


class GateDecisionOut(BaseModel):
    actionable: bool
    reasons: list[str]


class AuditLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
    actor_id: _uuid.UUID | None = None
    # The address the entry was written with (entries from before migration
    # 0088), else the account's as it is now; "" for no actor, for an account
    # that is gone and for one whose personal data was erased.
    actor_email: str
    # A keyed pseudonym of the actor's address (app/audit.py); "" on the
    # entries that carry the address itself.
    actor_pseudonym: str = ""
    action: str
    entity_type: str
    entity_id: str
    project_id: _uuid.UUID | None
    target_id: _uuid.UUID | None
    details: dict
    hash: str
    # Names for the ids above, looked up when the log is read (``GET /audit``):
    # the log itself keeps ids. "" when unknown or gone (a deleted target
    # keeps its entries, not its name); "Erased account" for an actor whose
    # personal data was erased.
    actor_name: str = ""
    entity_name: str = ""
    target_name: str = ""
    project_name: str = ""


class AuditPageOut(BaseModel):
    items: list[AuditLogOut]
    total: int
    limit: int
    offset: int


class AuditFacetsOut(BaseModel):
    """The distinct values present in the log, for the filter dropdowns."""

    actions: list[str]
    entity_types: list[str]
    actors: list[str]


class AuditGapOut(BaseModel):
    """A stretch without a signed checkpoint."""

    after: datetime
    before: datetime


class AuditCheckpointsOut(BaseModel):
    """How the signed checkpoints stand against the log
    (app/audit_checkpoints.py)."""

    ok: bool
    count: int
    newest_seq: int | None = None
    newest_at: datetime | None = None
    newest_through_id: int | None = None
    # Entries after the newest checkpoint: the chain alone covers them.
    entries_after: int = 0
    # SHA-256 of the key checkpoints are signed with now.
    key_fingerprint: str = ""
    problems: list[str] = []
    gaps: list[AuditGapOut] = []


class AuditVerifyOut(BaseModel):
    # The chain verifies and every checkpoint holds.
    ok: bool
    # The chain alone: every entry has the hash its content and the entry
    # before it give.
    chain_ok: bool = True
    entries: int
    first_bad_id: int | None
    checkpoints: AuditCheckpointsOut | None = None


class AuditCheckpointOut(BaseModel):
    seq: int
    created_at: datetime
    through_id: int
    scope: str
    chain_ok: bool
    key_fingerprint: str
    # What was signed, exactly, and the signature (base64, Ed25519).
    statement: str
    signature: str


class AuditCheckpointKeyOut(BaseModel):
    alg: str
    fingerprint: str
    public_key_pem: str


class TargetRowOut(TargetOut):
    project_name: str
    project_status: ProjectStatus
    window_open: bool
    actionable: bool
    gate_reasons: list[str]
    # What the RoE must cover before this target can be tested at all
    # (app/gate.py roe_needs: port_scans, private_addresses, metadata_address),
    # and which of those the project does not record its RoE as covering.
    roe_needs: list[str] = Field(default_factory=list)
    roe_gaps: list[str] = Field(default_factory=list)
    # For whoever reads it: who uploaded the signed letter under review (or
    # that verified it), and whether the reader may approve it now: a holder
    # of targets:verify who neither uploaded it nor registered the target.
    letter_uploaded_by_name: str | None = None
    can_approve_letter: bool = False


# ── Phase 2: scans & findings ────────────────────────────────────────────────

from app.enums import (  # noqa: E402
    BASELINE_TEST_CLASSES,
    CatalogFunctionStatus,
    Confidence,
    DataSensitivity,
    FindingStatus,
    LatestRun,
    Priority,
    ScanEngine,
    ScanIntensity,
    ScanProfile,
    ScanStatus,
    Severity,
    SpecFormat,
    TestClass,
)


class ScanStartIn(BaseModel):
    profile: ScanProfile = ScanProfile.FULL
    intensity: ScanIntensity = ScanIntensity.ACTIVE
    # Phase 4: restrict a Focus scan to these approved spec functions.
    function_ids: list[_uuid.UUID] = Field(default_factory=list)
    # Opt in to destructive checks. Honored only when the project is also
    # authorized for destructive testing; rejected otherwise at scan creation.
    destructive: bool = False
    # Opt in to the Nuclei template engine. Honored only when Nuclei is runnable
    # (binary installed and templates imported); silently ignored otherwise.
    use_nuclei: bool = False
    # Opt in to ZAP's passive scan (its spider, then what ZAP reads in the
    # responses). Honored only when ZAP is installed; silently ignored otherwise.
    use_zap: bool = False
    # ZAP attacks, with its vetted rules, the pages, forms and functions the
    # run hands it — instead of reading passively. Needs ``use_zap`` and
    # ``destructive`` (and the project's grant): refused otherwise.
    zap_active: bool = False
    # Run only these built-in checks instead of the intensity's preset. Checks
    # switched off in Scan configuration are still not run.
    checks: list[TestClass] | None = None
    # Requests per second for this scan, instead of the intensity's configured rate.
    rate_per_second: float | None = Field(default=None, ge=0.1, le=50.0)
    # A Focus scan stays on its approved functions: the base address is not
    # checked, the checks that ask addresses of their own choosing are left
    # out, and nothing is taken from the forms and links of a page. False
    # lets it look around them as it did (ignored for the other profiles).
    focus_only: bool = True
    # A bounded, same-origin crawl (GET only) before the checks: the per-page
    # checks then run on every page it discovers. Left unsaid, a Full scan
    # crawls and a Quick scan does not (``RS_SCAN_FULL_CRAWLS``); true and
    # false are a person's own choice either way. Never for a Focus scan,
    # whose scope is the approved functions.
    crawl: bool | None = None
    # With a crawl: also render each page in a browser, so that links and
    # requests a page only makes from its scripts are found (a single-page
    # app). Left unsaid, a scan that crawls renders. Honored only when a
    # browser is installed; ignored without a crawl.
    render: bool | None = None
    # Opt in to a port scan of the target's host (its network services).
    # Honored only when the project's Rules of Engagement authorize one;
    # rejected otherwise at scan creation. A target that is a network range
    # is scanned this way whatever is said here.
    port_scan: bool = False
    # The ports: a preset (``common``, ``extended``) or a list such as
    # ``22,80,8000-8100``. Nothing = ``common``.
    ports: str | None = Field(default=None, max_length=4000)
    # Run again the input tests a person approved for an earlier scan of this
    # target (app/scanning/input_tests.py) — those and nothing else: the
    # checks, crawl, engines and port scan asked for here are not added. Its
    # POST forms still need ``destructive`` (and the project's grant).
    input_tests_from: _uuid.UUID | None = None
    # Walk a recorded flow of this target once to learn its requests
    # (``flow_mode`` "learn"), or run the tests of one that was reviewed and
    # approved ("test") — that and nothing else: the checks, crawl, engines
    # and port scan asked for here are not added. Both do what the flow
    # does: they need ``destructive`` (and the project's grant).
    flow_id: _uuid.UUID | None = None
    flow_mode: Literal["learn", "test"] | None = None

    @field_validator("ports")
    @classmethod
    def _port_list(cls, v: str | None) -> str | None:
        from app.scanning import netscan

        try:
            netscan.parse_ports(v)
        except netscan.InvalidPorts as e:
            raise ValueError(str(e)) from e
        return v

    @field_validator("checks")
    @classmethod
    def _baseline_checks(cls, v: list[TestClass] | None) -> list[TestClass] | None:
        if v is None:
            return None
        extra = [c.value for c in v if c not in BASELINE_TEST_CLASSES]
        if extra:
            raise ValueError(f"Not a built-in check: {', '.join(extra)}")
        return v


class ScanDecisionIn(BaseModel):
    note: str = Field(default="", max_length=2000)


class ScanSignInCodeIn(BaseModel):
    """The code a scan waits for at its sign-in, as a person types it."""

    code: str = Field(min_length=1, max_length=24)


class KillSwitchIn(BaseModel):
    reason: str = Field(default="", max_length=500)


class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: _uuid.UUID
    project_id: _uuid.UUID
    target_id: _uuid.UUID
    # Who planned it — the approval policy may require a different approver.
    requested_by: _uuid.UUID
    status: ScanStatus
    profile: ScanProfile
    intensity: ScanIntensity
    severity_floor: Severity
    test_classes: list[str]
    destructive: bool
    plan: dict
    engines: dict
    requests_made: int
    requests_blocked: int
    findings_new: int
    findings_total: int
    # Findings closed as fixed that this run observed again.
    findings_reopened: int = 0
    blocked_reasons: list[str]
    error: str
    # Why the results are incomplete (kill switch, request budget, a failed check).
    partial_reason: str = ""
    approved_at: datetime | None
    decision_note: str
    started_at: datetime | None
    finished_at: datetime | None
    created_at: datetime
    # While running: the check or engine at work, and an engine's own counters.
    progress: dict | None = None
    # Queue, schedules and the change summary (migration 0022).
    approved_by: _uuid.UUID | None = None
    # A stop was asked for; a running scan ends at its next request.
    stop_requested: bool = False
    # 1-based place in line while the scan waits for a free slot.
    queue_position: int | None = None
    # The schedule that created this run under its standing approval, if any.
    schedule_id: _uuid.UUID | None = None
    # What changed against the target's previous completed scan (completed runs).
    summary: dict | None = None
    # The stages the run went through: when each began, how long it took, what
    # it sent and how it ended. While running, the live list is in ``progress``.
    timeline: list[dict] = Field(default_factory=list)
    # Which executor claimed the run ("api", or a worker's id).
    claimed_by: str | None = None
    # A round of a pentest: which pentest, and which round of it.
    pentest_id: _uuid.UUID | None = None
    round: int | None = None


class ScanRowOut(ScanOut):
    target_hostname: str
    # Who asked for the scan, by name only: a tester sees it without reading /users.
    requested_by_name: str = ""
    # For a round of a pentest: how many findings its rounds reported between
    # them, each counted once (a finding two rounds report is one finding).
    pentest_findings: int | None = None
    # Who decided the plan: approved it, or rejected it (none, and "", while it
    # waits for a decision). The approver alone is also ``approved_by``.
    decided_by: _uuid.UUID | None = None
    decided_by_name: str = ""


class ScanInputsOut(BaseModel):
    """A scan's input inventory (app/scanning/inputs.py): every control its
    crawl saw a visitor asked to fill in. ``tests`` names, per input key, the
    tests of the catalog that apply to it — none for one the engine does not
    send, or leaves to another class."""

    inputs: list[dict]
    truncated: bool = False
    tests: dict[str, list[str]] = Field(default_factory=dict)
    # Per input key, why an input a form of the target sends has no test.
    untested: dict[str, str] = Field(default_factory=dict)


class AttackValueIn(BaseModel):
    """A value an administrator adds to what an attack class writes after the
    value under test. It is held to its tactic's lint before it is saved."""

    tactic: str = Field(max_length=32)
    text: str = Field(max_length=300)
    pair: str = Field(default="", max_length=300)
    context: str = Field(default="", max_length=16)
    database: str = Field(default="", max_length=32)
    system: str = Field(default="", max_length=16)


class AttackValueOut(BaseModel):
    """One value of the set a run uses. ``id`` is set for an administrator's
    own (which can be switched off or removed); a built-in or a vendor's has
    none."""

    id: _uuid.UUID | None = None
    tactic: str
    text: str
    pair: str = ""
    context: str = ""
    database: str = ""
    system: str = ""
    source: str
    enabled: bool = True


class AttackValuesOut(BaseModel):
    values: list[AttackValueOut]
    tactics: list[str]
    # Values that are stored or installed and are not sent, each with why
    # (a value written before a rule of the lint was tightened).
    refused: list[dict] = Field(default_factory=list)
    # How many values of a tactic one place is sent at most, whatever the set holds.
    per_place: dict[str, int] = Field(default_factory=dict)
    digest: str


class AiStepOut(BaseModel):
    """One step of a run's composer (app/ai/composer.py): what a model was
    shown, what it wrote, and what the engine did with it."""

    model_config = ConfigDict(from_attributes=True)

    id: _uuid.UUID
    scan_id: _uuid.UUID
    position: int
    case_no: int
    step_no: int
    about: str = ""
    end: str = ""
    oracle: str = ""
    refused: str = ""
    said: str = ""
    requests: int = 0
    finding: str = ""
    note: str = ""
    asked: dict = Field(default_factory=dict)
    fell_back: str = ""
    mode: str = ""
    model: str = ""
    seat: str = ""
    usage: dict[str, int] = Field(default_factory=dict)
    prompt: str = ""
    prompt_sha256: str = ""
    answer: str = ""
    # Which version of the role's prompt asked ("" before versions were
    # recorded), and the account that asked for the scan.
    prompt_version: str = ""
    triggered_by: _uuid.UUID | None = None
    created_at: datetime


class AiDecisionOut(BaseModel):
    """One decision of a run's director (app/ai/director.py), with what a
    model was shown and what it answered."""

    model_config = ConfigDict(from_attributes=True)

    id: _uuid.UUID
    scan_id: _uuid.UUID
    position: int
    family: str
    tier: str
    by: str
    fell_back: str = ""
    candidates: int = 0
    chosen: list[int] = Field(default_factory=list)
    why: str = ""
    mode: str = ""
    model: str = ""
    seat: str = ""
    usage: dict[str, int] = Field(default_factory=dict)
    prompt: str = ""
    prompt_sha256: str = ""
    answer: str = ""
    # Which version of the role's prompt asked ("" before versions were
    # recorded), and the account that asked for the scan.
    prompt_version: str = ""
    triggered_by: _uuid.UUID | None = None
    created_at: datetime


class TargetFactOut(BaseModel):
    """Something a scan learned about a target (app/scanning/facts.py)."""

    model_config = ConfigDict(from_attributes=True)

    id: _uuid.UUID
    kind: str
    value: str
    place: str = ""
    seen_by: str = ""
    first_scan_id: _uuid.UUID | None = None
    last_scan_id: _uuid.UUID | None = None
    first_seen_at: datetime
    last_seen_at: datetime


class NextStepOut(BaseModel):
    """A follow-up a scan's facts made due and the scan did not take
    (app/scanning/followups.py)."""

    rule: str
    then: str
    place: str = ""
    because: str = ""
    tier: str
    family: str
    # What it would take: a key, a check in the plan, a second account.
    needs: str = ""


class ScanNextStepsOut(BaseModel):
    steps: list[NextStepOut] = Field(default_factory=list)


class ScanPlacesOut(BaseModel):
    """Every place of the target a value can be put in, as a scan knew them
    (app/scanning/places.py): a query parameter, a form field, a JSON field,
    a path segment, a request header, a cookie. Their shape only: where each
    is, how it was learned and what kind of value was seen there — no value."""

    places: list[dict] = Field(default_factory=list)
    by_kind: dict[str, int] = Field(default_factory=dict)
    # Places past the cap of one run, which were not kept.
    left_out: int = 0


class ScanLedgerOut(BaseModel):
    """What became of every place a scan knew (app/scanning/ledger.py): how
    many were asked at, by family of tests how each place ended, and the
    places no test got through at, each with why. Shapes only — no value."""

    places: int = 0
    tested: int = 0
    not_tested: int = 0
    # family -> {"label", "places", "finding", "clean", "with_page",
    # "cut_short", "not_sent"}
    families: dict[str, dict] = Field(default_factory=dict)
    # reason -> how many places were not tested for it
    why_not: dict[str, int] = Field(default_factory=dict)
    gaps: list[dict] = Field(default_factory=list)
    # Gaps past the number one scan lists; the counts hold them.
    gaps_left_out: int = 0


class ScanRequestOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    seq: int
    check: str
    method: str
    url: str
    allowed: bool
    status: int | None
    reasons: list[str]
    elapsed_ms: int | None
    created_at: datetime


class SystemStateOut(BaseModel):
    scanning_halted: bool
    halted_at: datetime | None
    halt_reason: str
    # Who pressed the kill switch, by name ("" when nobody or unknown).
    halted_by_name: str = ""
    # Whether the person reading may resume: a Lead or Admin, or whoever halted.
    can_resume: bool = False


class ScanExecutorOut(BaseModel):
    owner: str
    kind: str  # "embedded" (the API) | "worker"
    hostname: str
    pid: int
    started_at: datetime
    last_seen_at: datetime
    silent_seconds: float
    poll_seconds: float
    running: int
    state: str  # alive | late | lost | stopped


class ScanMonitorRunningOut(BaseModel):
    id: _uuid.UUID
    project_id: _uuid.UUID
    target_id: _uuid.UUID
    target_hostname: str
    profile: str
    intensity: str
    claimed_by: str | None
    # How the executor that claimed it stands; None when it never reported.
    executor_state: str | None
    started_at: datetime | None
    running_seconds: float | None
    stop_requested: bool
    # False when nothing has been published about this run lately.
    reporting: bool
    phase: str | None
    stage: str | None
    step: int | None
    steps: int | None
    sent: int | None
    budget: int | None
    # Seconds since the run last did anything it reports.
    silent_seconds: float | None
    stalled: bool


class ScanMonitorAlertOut(BaseModel):
    level: str  # danger | warning
    code: str
    message: str
    executor: str | None = None
    scan_id: str | None = None


class ScanMonitorOut(BaseModel):
    """Whether scanning is healthy right now, and what it is doing."""

    generated_at: datetime
    # False when something needs attention now (an alert of level "danger").
    ok: bool
    mode: str  # "embedded" | "external"
    halted: bool
    concurrency: dict[str, int]
    executors: list[ScanExecutorOut]
    queue: dict[str, float | int | None]
    running: list[ScanMonitorRunningOut]
    # Running scans of restricted projects the reader is not a member of:
    # counted in ``concurrency``, not listed.
    running_withheld: int = 0
    # Scans that ended in the last ``hours``, by how they ended.
    recent: dict[str, int]
    alerts: list[ScanMonitorAlertOut]


class SystemCheckItemOut(BaseModel):
    key: str
    label: str
    state: str  # ok | warning | problem | off
    says: str
    fix: str = ""
    # The process it is about, where it is about one.
    where: str = ""


class SystemCheckOut(BaseModel):
    """Whether this installation can do what it is asked to (app/system_check.py)."""

    generated_at: datetime
    # False while a check stands at "problem".
    ok: bool
    counts: dict[str, int]
    checks: list[SystemCheckItemOut]


class WordlistEntryIn(BaseModel):
    category: str
    value: str = Field(max_length=4096)
    signature: str | None = Field(default=None, max_length=1024)
    enabled: bool = True


class WordlistBulkIn(BaseModel):
    """Add many entries to one list at once (one per line in the UI)."""

    category: str
    values: list[str] = Field(min_length=1, max_length=2000)


class WordlistBulkOut(BaseModel):
    added: int
    # Already in the list (as a built-in or an earlier entry) — left as they were.
    skipped: list[str]
    # Rejected, with the reason.
    invalid: list[dict[str, str]]


class WordlistDefaultToggleIn(BaseModel):
    """Turn a built-in entry off (enabled=false) or back on (enabled=true)."""

    category: str
    value: str = Field(max_length=4096)
    enabled: bool


class WordlistEntryPatch(BaseModel):
    enabled: bool


class WordlistEntryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: _uuid.UUID
    category: str
    value: str
    signature: str | None
    enabled: bool
    created_at: datetime


class DefinitionSourceOut(BaseModel):
    """The release of a definition package a part of the scan configuration
    comes from. Where one is expected and absent, that part is built in."""

    package: str
    version: str
    released_at: date


class WordlistCategoryOut(BaseModel):
    category: str
    label: str
    hint: str = ""
    # The base entries: the vendor's (see ``vendor``) or the built-in ones.
    defaults: list[str]
    effective: list[str]
    entries: list[WordlistEntryOut]
    # The base entries of this category come from the installed package.
    vendor: bool = False


class WordlistsOut(BaseModel):
    categories: list[WordlistCategoryOut]
    # The probe-lists release in use; None = every list is built in.
    source: DefinitionSourceOut | None = None


# ── Editable security-header rules (Scan configuration) ──────────────────────


class HeaderRuleValues(BaseModel):
    """The editable fields of one security-header check."""

    header: str = Field(min_length=1, max_length=128)
    title: str = Field(default="", max_length=300)
    severity: Severity = Severity.LOW
    cwe: str = Field(default="", max_length=32)
    owasp: str = Field(default="", max_length=32)
    cvss: str = Field(default="", max_length=128)
    # As long as a vendor's rule may be (the definitions schema allows 4000).
    description: str = Field(default="", max_length=4000)
    requires_https: bool = False


class HeaderRuleIn(BaseModel):
    """Create or override the rule for one header (the header comes from the path)."""

    title: str = Field(default="", max_length=300)
    severity: Severity = Severity.LOW
    cwe: str = Field(default="", max_length=32)
    owasp: str = Field(default="", max_length=32)
    cvss: str = Field(default="", max_length=128)
    description: str = Field(default="", max_length=4000)
    requires_https: bool = False
    enabled: bool = True


class HeaderRuleDrift(BaseModel):
    """A field the operator changed that the vendor has changed since: the
    vendor's value when the override was made, the vendor's value now, and the
    operator's, which stays in force until they decide."""

    field: str
    was: str | bool | None = None
    now: str | bool | None = None
    mine: str | bool | None = None


class HeaderRuleOut(HeaderRuleValues):
    enabled: bool = True
    # builtin = a base rule, unchanged (the base is the vendor's package when
    # HeaderRulesOut.source is set, else what is built in); overridden = a base
    # rule with edited fields; disabled = a base rule turned off; custom = an
    # operator-added rule; retired = an override of a rule the vendor has
    # removed, kept but not used.
    origin: Literal["builtin", "overridden", "disabled", "custom", "retired"]
    # The base values for this header, when there is one (for "reset" + compare).
    default: HeaderRuleValues | None = None
    drift: list[HeaderRuleDrift] = Field(default_factory=list)


class ScanSettingsOut(BaseModel):
    """The effective engine settings, the built-in defaults beside them, and
    the checks an admin can switch off."""

    settings: dict
    defaults: dict
    checks: list[dict[str, str]]
    updated_at: datetime | None = None


class ScanConfigExport(BaseModel):
    """The whole scan configuration as one portable document: move it between
    instances, keep it in version control, or restore it after a rebuild."""

    version: int = 1
    settings: dict = Field(default_factory=dict)
    wordlists: list[dict] = Field(default_factory=list, max_length=20000)
    header_rules: list[dict] = Field(default_factory=list, max_length=2000)
    # Scan presets. None = the document predates presets (or leaves them out):
    # an import then keeps the presets that are there.
    presets: list[dict] | None = Field(default=None, max_length=200)
    # The definition packages the document was made over, package -> version
    # (only the rule packages: web-rules, probe-lists, apk-rules). The
    # document holds the operator's layer alone, so over other releases the
    # same edits can give different rules. None = made over what is built in,
    # or by a build from before packages.
    based_on: dict[str, str] | None = None


class ScanConfigImportOut(BaseModel):
    settings_changed: int
    wordlist_entries: int
    header_rules: int


class HeaderRulesOut(BaseModel):
    rules: list[HeaderRuleOut]
    # The web-rules release the base rules come from; None = built in.
    source: DefinitionSourceOut | None = None


class FindingTraceOut(BaseModel):
    """Traces a Focus-scan finding back to its spec function and section."""

    function_id: _uuid.UUID
    function_name: str
    method: str
    path: str
    source_section: str
    spec_document_id: _uuid.UUID
    spec_filename: str


class AssigneeOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: _uuid.UUID
    name: str
    # Withheld (null) from a client viewer: the client is told who is working
    # on a finding by name, not handed the assessment team's addresses and roles.
    email: Email | None
    role: Role | None


class ComplianceControlOut(BaseModel):
    """One control a finding is mapped to, with what a reader needs beside the
    identifier (app/compliance.py)."""

    framework: str
    framework_label: str
    framework_short: str
    control: str
    title: str


class RunRefOut(BaseModel):
    """A scan a finding points to: the run that first reported it, or the
    latest run that reported it. Enough to say "found by pentest round 2" or
    "full scan, Nov 24" and to link to that run."""

    scan_id: _uuid.UUID
    profile: ScanProfile
    intensity: ScanIntensity
    pentest_id: _uuid.UUID | None = None
    round: int | None = None
    finished_at: datetime | None = None


def _http_url(value: str) -> str:
    value = value.strip()
    if not value.lower().startswith(("http://", "https://")) or any(c.isspace() for c in value):
        raise ValueError("A reference's address starts with http:// or https://")
    return value


class FindingReference(BaseModel):
    """A reference a person names for a finding: a title and an address."""

    title: str = Field(default="", max_length=200)
    url: str = Field(min_length=1, max_length=2048)

    @field_validator("url")
    @classmethod
    def _address(cls, v: str) -> str:
        return _http_url(v)

    @field_validator("title")
    @classmethod
    def _one_line(cls, v: str) -> str:
        return " ".join(v.split())


class AlsoReportedOut(BaseModel):
    """Another tool whose imported result named a finding the target had."""

    tool: str
    at: str = ""


class FindingEpssNowOut(BaseModel):
    """What the vulnerability feed in use says of the finding's CVEs today,
    given only where that is not what the finding keeps."""

    # The CVE scored: the highest of those the finding names.
    cve: str
    score: float
    percentile: float
    scored_on: date | None = None
    model_version: str = ""


class FindingEpssOut(BaseModel):
    """EPSS (FIRST) for a finding that names a CVE: the score the finding
    keeps, as it stood when the finding was last stored (app/exploitation.py).
    ``known`` is False when it keeps none — no feed scored its CVEs then:
    "not known", not zero."""

    known: bool
    # The CVE scored: the one the finding names, or, of several, the one the
    # feed in use gives that same score to. "" where the feed has moved on
    # since: the score is the highest of theirs, and which is not on record.
    cve: str = ""
    # The probability of exploitation activity in the next 30 days, 0 to 1.
    score: float | None = None
    # The share of all scored CVEs at or below it, 0 to 1.
    percentile: float | None = None
    # The day of the scores it came from ("as of"), and how many days ago
    # that was.
    scored_on: date | None = None
    # The version of the EPSS model that made it ("v2026.06.15").
    model_version: str = ""
    age_days: int | None = None
    # Older than EPSS_STALE_DAYS.
    stale: bool = False
    stale_after_days: int = 30
    # The feed in use today, where it says something else; None where it says
    # the same or nothing.
    now: FindingEpssNowOut | None = None


class FindingMappingOut(BaseModel):
    """One mapping a finding was issued under (app/mappings.py)."""

    standard: str
    version: str
    item: str
    # filed, cwe, continued, ours, person, ai_approved, migration; or
    # computed: not on record, worked out from today's tables.
    origin: str
    basis: str = ""
    issued_at: str = ""
    # An ATT&CK technique's name; "" for every other mapping.
    title: str = ""
    # For a Top 10 category that is not what the other edition would lead a
    # reader to expect: why (app/top10.py, ``explain``). "" otherwise.
    note: str = ""


class MappingMoveOut(BaseModel):
    """One finding today's tables file otherwise than it is on record."""

    id: _uuid.UUID
    title: str
    before: list[str]
    after: list[str]


class MappingDriftOut(BaseModel):
    """What today's mapping tables would move in a project, or did."""

    findings: int = 0
    moved: int = 0
    # Findings with no mapping on record that today's tables give one.
    never_issued: int = 0
    # The first hundred of ``moved``.
    moves: list[MappingMoveOut] = []


class CweListedOut(BaseModel):
    """A weakness identifier as the installed CWE list holds it."""

    # The list's own name of it; "" where the list does not hold it.
    name: str = ""
    # none, malformed, unknown, grouping, view, deprecated, prohibited,
    # discouraged, allowed_with_review or allowed.
    state: str = ""
    # Which version of the list said so.
    list_version: str = ""
    # Why it does not classify a vulnerability, in the list's words; "" where
    # it does.
    why_not: str = ""


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: _uuid.UUID
    project_id: _uuid.UUID
    target_id: _uuid.UUID
    fingerprint: str
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    cvss_vector: str
    cvss_score: float
    # The CVSS version ``cvss_vector`` is written in ("3.1", "3.0", "2.0",
    # "4.0"), as the vector declares it; "" with no vector.
    cvss_version: str = ""
    owasp_category: str
    # Its category of the Top 10 of 2021 and of 2025, and — on a target that
    # is an API — of the API Security Top 10 of 2023 (app/top10.py): worked
    # out from what it stores and from its weakness. "" where none applies.
    owasp_2021: str = ""
    owasp_2025: str = ""
    owasp_api: str = ""
    # Every mapping it was issued under, with the standard's version and
    # where each came from (app/mappings.py).
    mappings: list[FindingMappingOut] = []
    cwe: str
    # What the installed CWE list says of ``cwe`` (app/cwe.py).
    cwe_listed: CweListedOut | None = None
    cve: str
    endpoint: str
    param: str
    evidence: str
    engine: ScanEngine
    status: FindingStatus
    times_seen: int
    # The other addresses this finding stands for (paths): the same property
    # of an answer, read at each of them by the scan that last reported it.
    affected: list[str] = Field(default_factory=list)
    last_seen_at: datetime
    triage_note: str
    created_at: datetime
    # Phase 4: present when the finding was found on a scoped spec function.
    catalog_function_id: _uuid.UUID | None = None
    trace: FindingTraceOut | None = None
    # Phase 5: CVSS 4.0 severity, priority, remediation lifecycle and retest.
    cvss4_vector: str
    cvss4_score: float
    cvss4_proposed_vector: str
    severity_confirmed: bool
    priority: Priority | None
    # One of its CVEs is known to be exploited: why the priority is a band higher.
    known_exploited: bool = False
    # Where the feed carried CISA's catalogue: the day CISA added the CVE (the
    # earliest, of several), and the version and release day of the catalogue
    # that was read. As of the last time the finding was stored.
    kev_added_on: date | None = None
    kev_catalog_version: str = ""
    kev_catalog_date: date | None = None
    # When a newer CVE feed matched a version on record and filed it, with no
    # request sent (app/scanning/rematch.py); null once a scan, a build or a
    # retest has seen it, and for every finding that was observed.
    feed_matched_at: datetime | None = None
    # EPSS for a finding that names a CVE, as the finding keeps it; None when
    # it names none. It changes neither severity nor priority.
    epss: FindingEpssOut | None = None
    assignee: AssigneeOut | None
    fix_note: str
    test_class: str
    # The registered check that filed it, that check's version, and the
    # version of the check registry it was filed under (docs/checks.md).
    # "before registry" marks a finding older than the registry.
    check_id: str = ""
    check_version: str = ""
    definitions_version: str = ""
    is_manual: bool
    last_retest_at: datetime | None
    retest_reproduced: bool | None
    # What the last retest saw (a Nuclei finding's request and answer), or "".
    retest_evidence: str = ""
    # Who retests it (app/retests.py ``how``): "engine" at the press of a
    # button, "plan" a person approves, or "person" by hand — and, for a
    # person's, why the engine cannot.
    retest_kind: str = ""
    retest_reason: str = ""
    risk_accepted_until: date | None
    risk_accepted_by: _uuid.UUID | None
    # The client's person the risk was accepted on behalf of, as stated to
    # whoever recorded it; "" where none was named.
    risk_accepted_on_behalf_of: str = ""
    # Set while a false-positive rule (not a person) holds this finding as
    # false positive; see app/suppressions.py.
    suppressed_by_rule_id: _uuid.UUID | None = None
    # A lead, not yet a finding (app/triage.py, is_lead).
    lead: bool = False
    # What stands behind it ("recorded", "described" or "none") and the person
    # who vouched for it (app/signoff.py). ``signed_off_origin``: "person", or
    # "migration" for a sign-off read from the audit log when sign-offs began
    # to be recorded. ``awaiting``: why a report with this finding in its body
    # is not released — "evidence", "sign_off" or "".
    evidence_state: str = "none"
    signed_off_at: datetime | None = None
    signed_off_by: _uuid.UUID | None = None
    signed_off_by_name: str = ""
    signed_off_origin: str = ""
    awaiting: str = ""
    allowed_transitions: list[FindingStatus] = Field(default_factory=list)
    # Where it is and which runs report it (GET /findings/{id} fills these).
    target_label: str = ""
    target_hostname: str = ""
    found_by: RunRefOut | None = None
    last_seen_by: RunRefOut | None = None
    latest_run: LatestRun | None = None
    # The compliance controls a person mapped this finding to (empty until
    # someone has), resolved against the catalog.
    compliance: list[ComplianceControlOut] = Field(default_factory=list)
    # What a person added (app/routers/finding_work.py). ``title`` stays the
    # title the finding was filed under; ``title_override`` is the one a
    # person gave an engine's finding, shown in its place where set.
    title_override: str = ""
    steps_to_reproduce: str = ""
    impact: str = ""
    tester_remediation: str = ""
    tester_references: list[FindingReference] = Field(default_factory=list)
    # The testing-guide case it belongs to (app/methodology.py), or "".
    test_case_id: str = ""
    # A CVSS 3.1 rating a person gave it; ``cvss_vector`` is the engine's own.
    person_cvss3_vector: str = ""
    person_cvss3_score: float = 0.0
    # An imported finding: the tool whose result it is, and who imported it
    # (a name; "" for a client viewer).
    source_tool: str = ""
    imported_by_name: str = ""
    # Other tools whose imported results named this finding too.
    also_reported_by: list[AlsoReportedOut] = Field(default_factory=list)
    # Which of its text a person with the right to may change
    # (PATCH /findings/{id}/text): everything a person wrote, or only what a
    # person adds to an engine's finding.
    editable_fields: list[str] = Field(default_factory=list)

    @field_validator("compliance", mode="before")
    @classmethod
    def _resolve_compliance(cls, value: object) -> object:
        from app import compliance

        return compliance.resolve(value)


class FindingSummaryOut(BaseModel):
    """Counts of the findings that pass a filter (GET /findings/summary)."""

    total: int
    by_severity: dict[Severity, int]
    by_status: dict[FindingStatus, int]
    # How many of them are leads (app/triage.py, is_lead).
    leads: int = 0


class FindingExchangeOut(BaseModel):
    """A request a scan sent and its answer, kept as proof of a finding:
    masked before it was stored, and cut to size."""

    model_config = ConfigDict(from_attributes=True)

    id: _uuid.UUID
    scan_id: _uuid.UUID | None
    # proof (it showed the weakness) | compared (what the proof was held
    # against) | observed (the check's last request at this address; the
    # check named no proof) | retest
    role: str
    # Who it was sent as: "" the scan's own session, "anonymous", or the
    # label of another account of the target.
    who: str
    method: str
    url: str
    request_headers: list[list[str]]
    request_body: str
    request_body_bytes: int
    request_body_cut: bool
    status: int
    response_headers: list[list[str]]
    response_body: str
    response_body_bytes: int
    response_body_cut: bool
    elapsed_ms: int
    note: str
    # When the row was stored, and when the request was sent (None: not
    # recorded — an older row, an engine's own request, an import).
    created_at: datetime
    sent_at: datetime | None = None
    # SHA-256 of the stored record, the name of its canonical form, and where
    # it was taken: "capture", or "migration" for a row older than digests.
    digest: str = ""
    digest_alg: str = ""
    digest_origin: str = ""
    # Whether the stored record still matches its digest, checked as this
    # was read. None: it has no digest to be held to.
    intact: bool | None = None
    # Set on a record a newer scan or retest superseded.
    superseded_at: datetime | None = None
    # The same request as a command to send it again. A session is masked in
    # it: whoever replays it puts their own in its place.
    curl: str = ""


class FindingScreenshotOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    content_type: str
    size: int
    created_at: datetime
    digest: str = ""
    digest_alg: str = ""
    digest_origin: str = ""
    intact: bool | None = None


class FindingProofOut(BaseModel):
    exchanges: list[FindingExchangeOut]
    screenshot: FindingScreenshotOut | None = None
    # What a newer scan or retest superseded, newest first: kept, not shown
    # as the finding's proof.
    earlier: list[FindingExchangeOut] = []
    # How many of these records (the screenshot among them) no longer match
    # the digest taken when they were stored.
    changed: int = 0


class FindingStepOut(BaseModel):
    n: int
    says: str
    role: str
    curl: str
    status: int


class FindingStepsOut(BaseModel):
    """Steps to see a finding again, made from the requests kept as its
    proof (app/scanning/exchanges.py). Empty where none was kept."""

    steps: list[FindingStepOut] = Field(default_factory=list)


class FindingRowOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: _uuid.UUID
    project_id: _uuid.UUID
    target_id: _uuid.UUID
    title: str
    severity: Severity
    confidence: Confidence
    cvss_score: float
    cvss4_score: float
    severity_confirmed: bool
    priority: Priority | None
    known_exploited: bool = False
    # From the CVE feed, not observed yet (see FindingOut).
    feed_matched_at: datetime | None = None
    cwe: str
    cve: str
    owasp_category: str
    # Its category of the 2025 list, from its weakness (app/top10.py).
    owasp_2025: str = ""
    endpoint: str
    param: str
    engine: ScanEngine
    status: FindingStatus
    is_manual: bool
    # A lead (app/triage.py, is_lead): reported by an engine that was not
    # sure, and not yet looked at by a person. Reports list it apart from the
    # findings and count it in nothing until it is confirmed.
    lead: bool = False
    # As on a finding (app/signoff.py).
    evidence_state: str = "none"
    signed_off: bool = False
    awaiting: str = ""
    last_seen_at: datetime
    target_hostname: str
    # Still current as of its target's latest completed scan (or, for an app,
    # its latest build): false once a newer run looked for it and no longer
    # observes it. What reports count as current.
    in_latest_scan: bool = True
    # How it stands with that run (app/findings_scope.py): ``reported`` by it
    # (manual findings always are), ``not_checked`` (the run could not have
    # reported it — not reported, and not taken as fixed), or
    # ``no_longer_observed``. The Results panel's "Latest" shows what was reported.
    latest_run: LatestRun = LatestRun.REPORTED
    target_label: str = ""
    assignee_id: _uuid.UUID | None = None
    assignee_name: str = ""
    found_by: RunRefOut | None = None
    last_seen_by: RunRefOut | None = None
    # The latest retest of a claimed fix: when, and whether it still saw the
    # issue (null: never retested, or no verdict).
    last_retest_at: datetime | None = None
    retest_reproduced: bool | None = None
    # A title a person gave an engine's finding ("" shows ``title``), and the
    # tool an imported finding came from ("" = not imported).
    title_override: str = ""
    source_tool: str = ""


class FindingViewsOut(BaseModel):
    """How many findings each saved view of the queue holds (GET /findings/views)."""

    open: int
    triage: int
    retest: int
    developers: int
    mine: int
    not_retested: int
    closed: int
    all: int


class FindingTriageIn(BaseModel):
    """General lifecycle update: status transition, priority, assignee, notes."""

    status: FindingStatus | None = None
    priority: Priority | None = None
    assignee_id: _uuid.UUID | None = None
    triage_note: str | None = Field(default=None, max_length=2000)
    fix_note: str | None = Field(default=None, max_length=4000)


class SeverityConfirmIn(BaseModel):
    """Confirm (and optionally edit) the proposed CVSS 4.0 vector."""

    cvss4_vector: str = Field(min_length=1, max_length=120)


class RiskAcceptIn(BaseModel):
    until: date
    # Why the risk is accepted, on record with the approver: never left blank.
    reason: str = Field(min_length=1, max_length=2000)
    # The client's person on whose behalf the risk is accepted — their name
    # and position, as stated to whoever records it. Optional: left out, the
    # record says only who accepted here, and no letter says "the client".
    on_behalf_of: str = Field(default="", max_length=200)

    @field_validator("reason")
    @classmethod
    def _reason_said(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("Say why the risk is accepted")
        return v

    @field_validator("on_behalf_of")
    @classmethod
    def _one_line(cls, v: str) -> str:
        return " ".join(v.split())


class ManualFindingIn(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    description: str = Field(default="", max_length=5000)
    severity: Severity = Severity.MEDIUM
    confidence: Confidence = Confidence.MEDIUM
    cwe: str = Field(default="", max_length=32)
    # One or more CVE ids, comma- or space-separated.
    cve: str = Field(default="", max_length=200)
    owasp_category: str = Field(default="", max_length=32)
    endpoint: str = Field(default="", max_length=2048)
    param: str = Field(default="", max_length=200)
    evidence: str = Field(default="", max_length=5000)
    cvss4_vector: str = Field(default="", max_length=120)
    # What a person writes beside the description (optional at creation; the
    # same fields as FindingEditIn).
    steps_to_reproduce: str = Field(default="", max_length=10000)
    impact: str = Field(default="", max_length=5000)
    tester_remediation: str = Field(default="", max_length=5000)
    tester_references: list[FindingReference] = Field(default_factory=list, max_length=20)
    test_case_id: str = Field(default="", max_length=32)


class FindingEditIn(BaseModel):
    """A change to a finding's text (PATCH /findings/{id}/text). Only the
    fields sent are changed.

    The first group is what a person wrote and may rewrite: accepted for a
    finding a person entered by hand or imported, refused for one an engine
    filed. The second group is what a person adds to any finding."""

    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, min_length=1, max_length=300)
    description: str | None = Field(default=None, max_length=5000)
    evidence: str | None = Field(default=None, max_length=5000)
    cwe: str | None = Field(default=None, max_length=32)
    cve: str | None = Field(default=None, max_length=200)
    owasp_category: str | None = Field(default=None, max_length=32)
    endpoint: str | None = Field(default=None, max_length=2048)
    param: str | None = Field(default=None, max_length=200)
    severity: Severity | None = None

    # An engine's finding only: a title shown in place of the engine's.
    title_override: str | None = Field(default=None, max_length=300)
    steps_to_reproduce: str | None = Field(default=None, max_length=10000)
    impact: str | None = Field(default=None, max_length=5000)
    tester_remediation: str | None = Field(default=None, max_length=5000)
    tester_references: list[FindingReference] | None = Field(default=None, max_length=20)
    test_case_id: str | None = Field(default=None, max_length=32)

    @field_validator("title", "title_override")
    @classmethod
    def _title_is_one_line(cls, v: str | None, info: ValidationInfo) -> str | None:
        if v is None:
            return None
        v = " ".join(v.split())
        if not v and info.field_name == "title":
            raise ValueError("A finding has a title")
        return v


class FindingRemoveIn(BaseModel):
    # Why the finding is removed, on record: never left blank.
    reason: str = Field(min_length=1, max_length=2000)

    @field_validator("reason")
    @classmethod
    def _reason_said(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("Say why the finding is removed")
        return v


class Cvss31In(BaseModel):
    """A CVSS 3.1 base vector a person rates a finding with; "" takes the
    rating back."""

    vector: str = Field(default="", max_length=100)


class Cvss31Out(BaseModel):
    """What a CVSS 3.1 base vector scores (POST /cvss31/score)."""

    vector: str
    score: float
    severity: Severity


class FindingAttachmentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: _uuid.UUID
    finding_id: _uuid.UUID
    filename: str
    content_type: str
    size: int
    sha256: str
    caption: str
    created_at: datetime
    # Who attached it, by name ("" for a client viewer).
    uploaded_by_name: str = ""
    # The retest by hand this file is evidence of (null: the finding's own).
    retest_id: _uuid.UUID | None = None
    # "evidence" of the finding, or "acceptance": the client's signed
    # acceptance of its risk, which is not evidence.
    kind: str = "evidence"
    # In the answer to an upload that asked for masking: how many values
    # were masked in the file before it was stored. Null everywhere else.
    masked: int | None = None


class ImportExampleOut(BaseModel):
    """One result of an imported file, named: its title, where it is and, for
    one that was not imported, why."""

    title: str
    where: str = ""
    why: str = ""
    finding_id: _uuid.UUID | None = None


class FindingImportOut(BaseModel):
    """What an import did (POST /targets/{id}/findings/import): how many
    results the file held and where each went, with up to twenty examples of
    each kind."""

    tool: str
    filename: str
    sha256: str
    parsed: int
    imported: int
    already_known: int
    not_this_target: int
    refused: int
    imported_examples: list[ImportExampleOut] = Field(default_factory=list)
    already_known_examples: list[ImportExampleOut] = Field(default_factory=list)
    not_this_target_examples: list[ImportExampleOut] = Field(default_factory=list)
    refused_examples: list[ImportExampleOut] = Field(default_factory=list)
    # The hosts the file named that are not this target's, most frequent first.
    other_hosts: list[str] = Field(default_factory=list)


# ── Phase 4: Focus Scan — spec ingest & Function Catalog ─────────────────────


class SpecTextIn(BaseModel):
    """Ingest a pasted description (Markdown, OpenAPI, Postman, a WSDL, a
    GraphQL schema, a ``.proto``) without a file upload."""

    filename: str = Field(min_length=1, max_length=255)
    content: str = Field(min_length=1, max_length=5_000_000)


class CatalogFunctionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: _uuid.UUID
    spec_document_id: _uuid.UUID
    target_id: _uuid.UUID
    name: str
    method: str
    path: str
    params: list[dict]
    role_required: str
    data_sensitivity: DataSensitivity
    business_rules: str
    source_section: str
    status: CatalogFunctionStatus
    # A person said this function, sent by POST, only reads.
    reads_only: bool = False
    # How it is spoken to: "http", or "grpc" / "graphql" for a function that
    # is listed and that the engine does not send as a function.
    transport: str = "http"
    # The security schemes its description asks for: [{"name", "kind"}].
    security: list[dict] = Field(default_factory=list)
    # What its request is made of beside its parameters (an XML body's
    # template, a SOAPAction).
    request: dict = Field(default_factory=dict)
    # A person said this function hands what it is sent to a language model.
    takes_prompt: bool = False
    created_at: datetime


class SpecDocumentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: _uuid.UUID
    project_id: _uuid.UUID
    target_id: _uuid.UUID
    filename: str
    source_format: SpecFormat
    size: int
    sha256: str
    function_count: int
    approved_count: int
    approved_at: datetime | None
    created_at: datetime
    # What reading the description came to: how many functions it holds, how
    # many the catalog kept and dropped, and what a person should know (a
    # host that is not the target's, a base path that does not fit). None of
    # the counts is known for a description read before they were kept.
    parsed_count: int | None = None
    kept_count: int | None = None
    dropped_count: int | None = None
    warnings: list[str] = Field(default_factory=list)
    # Functions the catalog lists and the engine does not send (gRPC, GraphQL).
    not_sent_count: int = 0


class SpecDocumentDetailOut(SpecDocumentOut):
    functions: list[CatalogFunctionOut]


class UploadIn(BaseModel):
    """A large file about to be sent in pieces: what kind of file it is (see
    app/uploads.py), its name and its size in bytes."""

    kind: str = Field(min_length=1, max_length=40)
    filename: str = Field(default="", max_length=1024)
    size: int = Field(ge=1)


class UploadOut(BaseModel):
    id: str
    kind: str
    size: int
    # Bytes that have arrived; the next piece starts here.
    received: int
    # The piece size the server suggests.
    chunk_bytes: int


class ApkRuleIn(BaseModel):
    """What to set on one APK rule. A field left out (or null) returns to the
    rule's built-in value."""

    cwe: str | None = Field(default=None, max_length=32)
    owasp: str | None = Field(default=None, max_length=32)
    enabled: bool = True


class ApkRuleOut(BaseModel):
    """One APK rule as it applies now, beside its built-in classification."""

    id: str
    check: str
    title: str
    cwe: str
    owasp: str
    enabled: bool
    default_cwe: str
    default_owasp: str
    # builtin | overridden | disabled
    origin: str
    # The apk-rules release that classifies this rule; None = built in.
    source: DefinitionSourceOut | None = None


class ApkAnalysisOut(BaseModel):
    """One static analysis of an uploaded app: an Android APK or an iOS IPA."""

    id: _uuid.UUID
    project_id: _uuid.UUID
    target_id: _uuid.UUID
    # The target the app belongs to, for a list that spans targets.
    target_hostname: str
    target_label: str
    project_name: str
    filename: str
    size: int
    sha256: str
    # An APK's application id, or an IPA's bundle identifier.
    package: str
    # "android" or "ios".
    platform: str = "android"
    app_label: str
    version_name: str
    version_code: str
    min_sdk: int | None
    target_sdk: int | None
    # Why the results are incomplete ("" = every check looked at everything).
    partial_reason: str
    findings_new: int
    findings_total: int
    findings_reopened: int
    uploaded_by_name: str
    created_at: datetime
    # The deep analysis that follows the built-in checks: none (nothing to
    # run), queued, running or done.
    job_status: str = "none"


class ApkAnalysisDetailOut(ApkAnalysisOut):
    # What the app is: flags, components, permissions, signing, hosts.
    report: dict
    # Per check: findings kept, whether it looked at everything, and why not.
    checks: dict
    # What changed against the previous analysis of the same app (None = first).
    summary: dict | None
    finding_ids: list[str]
    # Per deep-analysis stage (mobsf, decompile, ai_review): status, detail,
    # times and what it counted.
    stages: dict = Field(default_factory=dict)
    # The URLs and API paths the app names, by host; a host that is one of the
    # project's own targets carries that target's id.
    endpoints: dict = Field(default_factory=dict)


class ApkEndpointsImportIn(BaseModel):
    """Send the paths an app names to the Function Catalog of one of the
    project's own targets, to be approved there like any other spec."""

    target_id: _uuid.UUID
    # The host whose paths to take, as the analysis lists it. Omitted: the
    # host that is this target.
    host: str | None = Field(default=None, max_length=300)
    # Also the paths with no host of their own (an API client's relative paths).
    include_relative: bool = False
    # False: only those relative paths, none of a host's.
    include_host: bool = True


class CatalogFunctionUpdateIn(BaseModel):
    """Refine a function before approving the catalog."""

    name: str | None = Field(default=None, max_length=300)
    role_required: str | None = Field(default=None, max_length=100)
    data_sensitivity: DataSensitivity | None = None
    business_rules: str | None = Field(default=None, max_length=5000)
    status: CatalogFunctionStatus | None = None
    # A person's word that a function sent by POST only reads: the read-only
    # probes may then send it a body without the destructive authorization.
    reads_only: bool | None = None
    # A person's word that a function takes a prompt: a scan with both keys
    # then sends it the fixed instructions of app/scanning/prompt_canary.py.
    takes_prompt: bool | None = None


class CatalogApproveIn(BaseModel):
    """Approve the catalog: the listed functions become APPROVED, the rest EXCLUDED.

    Omit the list to approve every parsed function. An empty list is taken at
    its word — nothing is approved, everything is excluded — so unticking every
    function can never widen a Focus scan's scope to all of them.
    """

    approved_function_ids: list[_uuid.UUID] | None = None
    note: str = Field(default="", max_length=2000)


# ── Phase 5: remediation resolution library ──────────────────────────────────


class ResolutionGuideOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: _uuid.UUID
    cwe: str
    stack: ResolutionStack
    title: str
    summary: str
    short_term: str
    permanent_fix: str
    code_example: str
    code_language: str
    references: list[str]


class VerifyStepOut(BaseModel):
    """One way to confirm a fix: a command (empty for a step done in the app)
    and what it shows once the fix is live."""

    run: str
    expect: str


class FindingRemediationOut(BaseModel):
    """Remediation advice tailored to one finding (see reporting.mitigation)."""

    # header | component | playbook | library | engine | informational | generic
    source: str
    source_label: str
    title: str
    summary: str
    short_term: str
    permanent_fix: str
    code_example: str
    code_language: str
    # The stack the code example is written for, and the target's own.
    stack: ResolutionStack
    target_stack: ResolutionStack
    verify: list[VerifyStepOut]
    references: list[str]
    # The one-line recommendation, as used in report summary tables.
    action: str
    # The scan engine's own advice, when a more specific source was chosen.
    engine_advice: str


# ── Phase 6: reporting ───────────────────────────────────────────────────────

from app.enums import ReportFormat, ReportKind, ReportLang  # noqa: E402


class ReportGenerateIn(BaseModel):
    kind: ReportKind
    format: ReportFormat
    lang: ReportLang = ReportLang.EN
    # Delta reports diff against this prior report (defaults to the latest one
    # that covers the same targets).
    base_report_id: _uuid.UUID | None = None
    # Narrow the report to these targets of the project. Omitted, null or empty:
    # every target registered in the project.
    target_ids: list[_uuid.UUID] | None = Field(default=None, max_length=1000)


class ReportProjectOut(BaseModel):
    """One project with reports visible to the current reader."""

    id: _uuid.UUID
    name: str
    count: int


class ReportTargetOut(BaseModel):
    id: _uuid.UUID
    hostname: str


class ReportHeldOut(BaseModel):
    sign_off: int = 0
    evidence: int = 0
    regenerate: bool = False


class ReportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: _uuid.UUID
    project_id: _uuid.UUID
    kind: ReportKind
    format: ReportFormat
    lang: ReportLang
    title: str
    filename: str
    content_type: str
    size: int
    finding_count: int
    # The targets the report was narrowed to; empty = the whole project.
    targets: list[ReportTargetOut]
    base_report_id: _uuid.UUID | None
    generated_by_name: str
    created_at: datetime
    # Set where reports of several projects are listed together (GET /reports).
    project_name: str = ""
    # The findings it lists, and their status, severity and priority, are still
    # what a report of the same scope would list now (app/reporting/freshness.py).
    up_to_date: bool = True
    # Which issue of its deliverable it is, and the one it replaces
    # (app/reporting/release.py). ``superseded``: a later version exists.
    version: int = 1
    replaces_report_id: _uuid.UUID | None = None
    superseded: bool = False
    # "draft" until a person releases it, then "released" with who and when.
    # ``released_by_name`` is empty on a report from before releases were
    # recorded. ``releasable``: the reader may release it now.
    status: Literal["draft", "released"] = "draft"
    released_at: datetime | None = None
    released_by_name: str = ""
    releasable: bool = False
    # SHA-256 of the file a download gets now: the document once released,
    # the rendition marked "Draft" until then. ``digest_origin``: "capture"
    # (taken when it was generated) or "migration" (a report older than
    # digests, hashed at an upgrade). "" where there is none.
    sha256: str = ""
    digest_origin: str = ""
    # Every standard and version the report used (app/mappings.py); null for
    # a report generated before that was recorded.
    standards: list[dict[str, Any]] | None = None
    # What holds a draft back from release, as it was generated
    # (app/reporting/release.py): how many findings of its body nobody had
    # signed off, and how many had nothing on record behind them;
    # ``regenerate`` for a draft generated before that was recorded. Null
    # where nothing holds it, and for a released report.
    held: ReportHeldOut | None = None


class SignatoryIO(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    title: str = Field(default="", max_length=120)

    @field_validator("name", "title")
    @classmethod
    def _one_line(cls, v: str) -> str:
        return " ".join(v.split())

    @field_validator("name")
    @classmethod
    def _named(cls, v: str) -> str:
        if not v:
            raise ValueError("A signatory has a name")
        return v


class PerLanguage(BaseModel):
    """A text the firm writes in each language its reports come in."""

    en: str = Field(default="", max_length=400)
    id: str = Field(default="", max_length=400)

    @field_validator("en", "id")
    @classmethod
    def _trimmed(cls, v: str) -> str:
        return v.strip()


class ReportIdentityIn(BaseModel):
    """Whose reports these are (app/report_identity.py)."""

    # Empty follows the name the license was issued to.
    firm_name: str = Field(default="", max_length=200)
    contact_line: str = Field(default="", max_length=400)
    # Empty in a language keeps the built-in word (CONFIDENTIAL / RAHASIA).
    confidentiality: PerLanguage = Field(default_factory=PerLanguage)
    cover_text: PerLanguage = Field(default_factory=PerLanguage)
    signatories: list[SignatoryIO] = Field(default_factory=list, max_length=4)
    require_separate_releaser: bool = False

    @field_validator("firm_name", "contact_line")
    @classmethod
    def _one_line(cls, v: str) -> str:
        return " ".join(v.split())

    @field_validator("confidentiality")
    @classmethod
    def _short_marking(cls, v: PerLanguage) -> PerLanguage:
        if len(v.en) > 60 or len(v.id) > 60:
            raise ValueError("A confidentiality marking is at most 60 characters")
        return v


class ReportIdentityOut(BaseModel):
    firm_name: str
    # What the name falls back to: the organization of the installed license.
    license_name: str
    contact_line: str
    confidentiality: PerLanguage
    cover_text: PerLanguage
    signatories: list[SignatoryIO]
    has_logo: bool
    logo_content_type: str
    require_separate_releaser: bool
    updated_at: datetime | None
    updated_by_name: str


class ReportTextIn(BaseModel):
    # Omit only for a new text. Edits and removals echo the version read.
    revision: str | None = Field(default=None, max_length=64)
    # Empty removes the text: the generated one, where there is one, stands again.
    text: str = Field(default="", max_length=20000)
    # The approved AI draft the text was started from, where it was.
    from_proposal_id: _uuid.UUID | None = None


class ReportTextOut(BaseModel):
    revision: str
    section: str
    lang: ReportLang
    text: str
    written_by_name: str
    updated_at: datetime
    from_proposal_id: _uuid.UUID | None = None


class ReportDraftOut(BaseModel):
    """The reporter agent's approved draft, as a text to start from."""

    proposal_id: _uuid.UUID
    text: str
    approved_by_name: str
    approved_at: datetime | None
    # "heuristic" where the built-in form wrote it, else the model's mode.
    mode: str


class ProjectTesterIn(BaseModel):
    user_id: _uuid.UUID
    role_in_test: str = Field(default="", max_length=120)
    qualifications: str = Field(default="", max_length=1000)

    @field_validator("role_in_test")
    @classmethod
    def _one_line(cls, v: str) -> str:
        return " ".join(v.split())

    @field_validator("qualifications")
    @classmethod
    def _trimmed(cls, v: str) -> str:
        return v.strip()


class ProjectTesterUpdate(BaseModel):
    role_in_test: str = Field(default="", max_length=120)
    qualifications: str = Field(default="", max_length=1000)

    @field_validator("role_in_test")
    @classmethod
    def _one_line(cls, v: str) -> str:
        return " ".join(v.split())

    @field_validator("qualifications")
    @classmethod
    def _trimmed(cls, v: str) -> str:
        return v.strip()


class ProjectTesterOut(BaseModel):
    id: _uuid.UUID
    user_id: _uuid.UUID
    name: str
    account_role: str
    role_in_test: str
    qualifications: str


class TesterCandidateOut(BaseModel):
    id: _uuid.UUID
    name: str
    role: str


# ── Phase 7: on-prem & offline ───────────────────────────────────────────────


class LicenseStatusOut(BaseModel):
    installed: bool
    state: str  # valid | grace | expired | invalid | unlicensed
    org: str | None = None
    license_id: str | None = None
    # The edition in force: community without a license in force (docs/licensing.md).
    edition: str = "community"
    edition_label: str = "Community"
    term: str | None = None  # subscription | perpetual | trial | engagement
    add_ons: list[str] = Field(default_factory=list)
    limits: dict[str, int] = Field(default_factory=dict)  # 0 = unlimited
    instance: str | None = None  # the installation the license is bound to
    # none | not_required | pending | overdue | activated (docs/licensing.md §8)
    activation: str = "none"
    activation_days_left: int | None = None
    target_cap: int | None = None
    targets_used: int = 0  # active targets: in projects that are not closed
    modules: list[str] = Field(default_factory=list)
    issued_at: date | None = None
    expires_at: date | None = None
    updates_until: date | None = None
    days_to_expiry: int | None = None
    grace_days_left: int | None = None
    message: str = ""


class LimitUsageOut(BaseModel):
    used: int
    max: int  # 0 = unlimited


class EntitlementsOut(BaseModel):
    """What the license in force allows (GET /system/entitlements)."""

    edition: str
    edition_label: str
    term: str | None
    state: str  # unlicensed | valid | grace | expired | invalid | unactivated
    licensed: bool
    activation: str  # none | not_required | pending | overdue | activated
    activation_days_left: int | None
    features: list[str]
    limits: dict[str, LimitUsageOut]
    # The first edition that includes each feature, for "needs Professional" labels.
    needs: dict[str, str]
    watermark: str | None
    message: str
    expires_at: date | None
    updates_until: date | None
    days_to_expiry: int | None
    grace_days_left: int | None


class OfflineBundleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: _uuid.UUID
    bundle_version: str
    bundle_date: date
    key_id: str
    sha256: str
    counts: dict
    kinds: list[str]
    active: bool
    created_at: datetime


class DefinitionPackageOut(BaseModel):
    """One release of a definition package this install has taken."""

    model_config = ConfigDict(from_attributes=True)

    id: _uuid.UUID
    package: str
    title: str = ""
    version: str
    sequence: int
    released_at: date
    key_id: str
    sha256: str
    counts: dict
    notes: str = ""
    active: bool
    revoked: bool
    revoked_reason: str = ""
    # Its files are still here: an earlier release kept to fall back to.
    on_disk: bool = True
    created_at: datetime


class PackageResultOut(BaseModel):
    """What happened to one package of an imported v2 bundle."""

    package: str
    title: str = ""
    version: str
    sequence: int
    outcome: Literal["installed", "unchanged", "refused"]
    # Why it was refused: unsupported | signature | hash | revoked | engine |
    # entitlement | downgrade | schema | validation
    code: str = ""
    message: str = ""
    # Kinds of definition it carries that this RiftScope does not read yet.
    unused: list[str] = Field(default_factory=list)


class PackageWithdrawnOut(BaseModel):
    """A release that was in use and the vendor withdrew."""

    package: str
    version: str
    reason: str = ""
    # The version in use now; None = what is built in.
    now: str | None = None


class DefinitionsImportOut(BaseModel):
    """The result of importing a v2 bundle: each package on its own."""

    format: Literal["v2"] = "v2"
    license_id: str
    created_at: str
    packages: list[PackageResultOut]
    withdrawn: list[PackageWithdrawnOut] = Field(default_factory=list)


class DefinitionsCheckOut(DefinitionsImportOut):
    """The result of checking the Update Server: what its catalog offered, each
    package on its own, as a bundle import answers."""

    source: Literal["online"] = "online"
    channel: str = ""
    # "active": the license receives new releases; "ended": only those from
    # before its update subscription ended.
    updates_state: str = ""
    updates_until: date | None = None
    # A newer document of the license came with the check and was installed.
    license_refreshed: bool = False
    # Why the license the vendor's server sent was not installed, when it was not.
    license_note: str = ""
    # The Update Server took this install's status report.
    reported: bool = False


class ActivationOut(BaseModel):
    """Binding the installed license to this installation (docs/licensing.md §8)."""

    status: str  # none | not_required | pending | overdue | activated
    days_left: int | None = None
    # The RSR1-… request to send the vendor, when the license needs activating here.
    request: str | None = None
    installation_id: str
    license_id: str | None = None
    # Activate online is available: an Update Server is configured and this
    # install is not air-gapped.
    online: bool = False


class VendorKeyOut(BaseModel):
    key_id: str
    source: str  # built_in | configured | development (app/offline/trust.py)
    # A revocation list this installation has seen names the key: nothing it
    # signed is accepted any more (app/offline/hierarchy.py).
    revoked: bool = False
    # The signature scheme the key is of, read from the key
    # (app/offline/schemes.py): ed25519 | ml-dsa-65.
    scheme: str = "ed25519"


class RoleKeyOut(BaseModel):
    """A key a vendor key endorsed for some roles, seen here with something it signed."""

    key_id: str
    roles: list[str]  # license | bundle | package | catalog | release
    endorsed_by: str
    not_after: date | None = None
    revoked: bool = False
    scheme: str = "ed25519"  # its own and its root's: a root endorses its own scheme


class UpdateSettingsIn(BaseModel):
    """How this install checks the Update Server for definitions."""

    mode: Literal["off", "manual", "automatic"]
    # Hours between automatic checks.
    interval_hours: int = Field(default=6, ge=1, le=168)


class PackageUpdateStatusOut(BaseModel):
    """What the checks of the Update Server last said of one package."""

    package: str
    title: str = ""
    last_check_at: datetime
    last_success_at: datetime | None = None
    last_error_at: datetime | None = None
    last_error_code: str = ""
    last_error: str = ""
    # The release the catalog last listed, and whether it is newer than the
    # one in use (it was refused, or could not be downloaded).
    offered_version: str = ""
    update_available: bool = False


class UpdateStatusOut(BaseModel):
    """The update settings, and what the last check for definitions did."""

    # The mode in force. "off" whatever was chosen when this install is
    # air-gapped or has no Update Server: ``forced_off`` says which.
    mode: Literal["off", "manual", "automatic"]
    configured_mode: Literal["off", "manual", "automatic"]
    forced_off: Literal["", "air_gapped", "no_server"] = ""
    interval_hours: int
    changed_by: str = ""  # the administrator who last changed the settings
    changed_at: datetime | None = None
    # When the next automatic check is due (automatic mode only).
    next_check_at: datetime | None = None
    # That time passed a while ago and no process made the check: the one
    # that executes scans is not running, or is not set up to reach the vendor.
    overdue: bool = False
    # Automatic checks that failed in a row; each one pushes the next further away.
    failures: int = 0
    last_check_at: datetime | None = None
    last_trigger: Literal["", "manual", "automatic"] = ""
    # ok | partial (a package was refused) | failed (the check could not be made)
    last_outcome: Literal["", "ok", "partial", "failed"] = ""
    last_error: str = ""
    last_success_at: datetime | None = None
    # Of the last check that reached the catalog: offered, installed, refused,
    # withdrawn, channel, updates_state.
    last_summary: dict = Field(default_factory=dict)
    packages: list[PackageUpdateStatusOut] = Field(default_factory=list)


class OfflineStatusOut(BaseModel):
    air_gapped: bool
    vendor_key_id: str  # the first trusted key; "" when none is trusted
    vendor_keys: list[VendorKeyOut] = Field(default_factory=list)
    dev_vendor_key: bool
    installation_id: str  # quote it to the vendor to bind an offline license
    license: LicenseStatusOut
    active_bundle: OfflineBundleOut | None = None
    # The vendor's Update Server can be reached from here: one is configured
    # and this install is not air-gapped. Activate online depends on it.
    online_updates: bool = False
    # How definitions are checked for: off | manual | automatic
    # (app/offline/agent.py). "off" whenever online_updates is false.
    update_mode: Literal["off", "manual", "automatic"] = "off"
    # Hours between automatic checks.
    update_interval_hours: int = 6
    # The vendor's revocation list (app/offline/hierarchy.py): the number of
    # the newest one seen here (0: none), and what the lists revoke.
    revocation_list: int = 0
    revoked_keys: list[str] = Field(default_factory=list)
    revoked_licenses: list[str] = Field(default_factory=list)
    role_keys: list[RoleKeyOut] = Field(default_factory=list)
    # The schemes a license, bundle or package must each carry a valid
    # signature of (RS_SIGNATURE_SCHEMES), and those among them that no
    # trusted vendor key is of: while there is one, nothing verifies.
    signature_schemes: list[str] = Field(default_factory=list)
    signature_schemes_without_key: list[str] = Field(default_factory=list)


# ── Phase 8: AI layer (propose-only) ─────────────────────────────────────────

from app.ai.types import AgentKind, ProposalStatus  # noqa: E402


class AiStatusOut(BaseModel):
    enabled: bool
    mode: str  # heuristic | self_hosted | hosted | disabled | misconfigured
    configured_mode: str
    model_label: str
    offline: bool
    air_gapped: bool
    redact_pii: bool
    base_url_set: bool
    models_licensed: bool = True
    # How much of the layer's work a model does on this installation
    # (none | less | half | full): the most a project may choose.
    level: str = "less"
    error: str | None = None


class AiModeChoiceOut(BaseModel):
    value: str
    # Why this mode cannot be chosen on this installation; "" when it can.
    unavailable: str = ""


class AiEnvironmentOut(BaseModel):
    """What the server's environment (RS_AI_*) says, which a setting left
    unsaved follows. Never a key: only whether there is one."""

    mode: str
    model: str
    has_key: bool
    base_url_set: bool


class AiMonthOut(BaseModel):
    """What models were asked this calendar month (UTC): the proposals a model
    answered, the tokens they took in and gave out — in all and by the kind
    of role that asked — and how that stands against the month's cap."""

    since: datetime
    proposals: int = 0
    tokens: int = 0
    by_role: dict[str, int] = Field(default_factory=dict)
    cap: int = 0
    # The same in money (US dollars), at each model's price: in all, by role
    # and by seat; the month's cap in money (0 = none); and the models that
    # were asked and have no price, whose tokens count as nothing here.
    cost: float = 0
    cost_by_role: dict[str, float] = Field(default_factory=dict)
    cost_by_seat: dict[str, float] = Field(default_factory=dict)
    cost_cap: float = 0
    unpriced: list[str] = Field(default_factory=list)
    reached: bool = False
    # The caps one project is held to in a month (0 = none), set on the
    # server (RS_AI_PROJECT_MONTHLY_TOKEN_CAP, RS_AI_PROJECT_MONTHLY_COST_CAP):
    # every project the same figure.
    project_cap: int = 0
    project_cost_cap: float = 0


class AiSeatOut(BaseModel):
    """One of the three seats (app/ai/routing.py) and the model in it."""

    seat: Literal["planning", "run", "reading"]
    title: str
    does: str
    # What was put in it ("" = the planning seat's model answers it).
    own: str = ""
    model: str = ""
    # The reading seat has an address of its own on this server.
    own_address: bool = False


class AiRoleOut(BaseModel):
    """One role of the table: where it sits, and where the table puts it."""

    role: str
    title: str
    often: str
    seat: Literal["planning", "run", "reading"]
    effort: str = ""
    default_seat: Literal["planning", "run", "reading"]
    default_effort: str = ""
    moved: bool = False
    model: str = ""


class AiPresetOut(BaseModel):
    key: str
    title: str
    does: str
    planning: str = ""
    run: str = ""
    reading: str = ""


class AiPriceOut(BaseModel):
    """A model's price, US dollars a million tokens, and where it comes from."""

    model: str
    input: float = 0
    output: float = 0
    cache_read: float = 0
    cache_write: float = 0
    source: Literal["saved", "built-in", "none"] = "none"
    in_use: bool = False


class AiSettingsOut(BaseModel):
    """The AI settings screen. The API key is write-only: this says whether one
    is saved and shows its last characters, never the key."""

    mode: str
    mode_source: Literal["saved", "environment"]
    model: str
    model_source: Literal["saved", "environment"]
    has_saved_key: bool
    key_hint: str = ""
    # A key is stored that can no longer be read (RS_SECRET_KEY changed).
    key_unreadable: bool = False
    key_source: Literal["saved", "environment", "none"]
    environment: AiEnvironmentOut
    enabled: bool
    air_gapped: bool
    models_licensed: bool
    modes: list[AiModeChoiceOut]
    hosted_models: list[str]
    # The backend the hosted mode asks (a provider's name, as data), the
    # version of the model catalog in force (app/ai/catalog.yaml) and
    # whether it is the installation's own file (RS_AI_CATALOG_FILE).
    hosted_backend: str = ""
    catalog_version: str = ""
    catalog_own: bool = False
    # How much of the layer's work a model does (app/ai/levels.py), where the
    # choice comes from, the second model for the roles that read findings
    # ("" = the one model answers all), the month's token cap (0 = none), and
    # what models were asked this calendar month.
    level: Literal["none", "less", "half", "full"] = "less"
    level_source: Literal["saved", "environment"] = "environment"
    bulk_model: str = ""
    monthly_token_cap: int = 0
    # A model for each kind of work: the three seats, the role table, the
    # presets on offer, each model's price, and the month's cap in money.
    seats: list[AiSeatOut] = Field(default_factory=list)
    roles: list[AiRoleOut] = Field(default_factory=list)
    presets: list[AiPresetOut] = Field(default_factory=list)
    prices: list[AiPriceOut] = Field(default_factory=list)
    monthly_cost_cap: float = 0
    month: AiMonthOut
    status: AiStatusOut
    updated_at: datetime | None = None
    updated_by_name: str | None = None


class AiLevelIn(BaseModel):
    """How much of the AI layer's work a model does. ``level`` null gives it
    back to the server's environment (RS_AI_LEVEL)."""

    level: Literal["none", "less", "half", "full"] | None = None
    # "" = the one model answers all; omitted (null) = as it is.
    bulk_model: str | None = Field(default=None, max_length=120)
    # 0 = no cap; null gives it back to the environment.
    monthly_token_cap: int | None = Field(default=None, ge=0)


class AiRoleIn(BaseModel):
    seat: Literal["planning", "run", "reading"] | None = None
    effort: Literal["", "low", "medium", "high", "xhigh", "max"] | None = None


class AiPriceIn(BaseModel):
    input: float = Field(ge=0, le=10_000)
    output: float = Field(ge=0, le=10_000)
    cache_read: float | None = Field(default=None, ge=0, le=10_000)
    cache_write: float | None = Field(default=None, ge=0, le=10_000)


class AiModelsIn(BaseModel):
    """A model for each kind of work. A member left out (null) keeps what is
    saved. The planning seat's model is the one chosen with the mode."""

    # "" = the planning seat's model answers this seat.
    run_model: str | None = Field(default=None, max_length=120)
    reading_model: str | None = Field(default=None, max_length=120)
    # The roles that sit elsewhere than the table puts them, whole: {} gives
    # every role back to the table.
    roles: dict[str, AiRoleIn] | None = None
    # Prices of one's own, whole: {} keeps the built-in ones only.
    prices: dict[str, AiPriceIn] | None = None
    # US dollars a calendar month; 0 = no cap.
    monthly_cost_cap: float | None = Field(default=None, ge=0, le=10_000_000)


class AiSettingsIn(BaseModel):
    # None: the mode and the model follow the server's environment again.
    # "anthropic" is the hosted mode's older name: still taken, stored as
    # "hosted".
    mode: Literal["heuristic", "hosted", "anthropic", "self_hosted", "disabled"] | None = None
    model: str | None = Field(default=None, max_length=120)
    # Omit (or null) to keep the saved key. Write-only. Its length is checked
    # where it is saved (app/ai/settings.py), not here: a validation error
    # here would answer with the value that was sent.
    api_key: str | None = None
    clear_api_key: bool = False


class AiSettingsTestOut(BaseModel):
    ok: bool
    message: str


class AiAgentOut(BaseModel):
    kind: AgentKind
    title: str
    description: str
    subject_type: str
    # Whether it can propose for every eligible subject of a project at once.
    batchable: bool = False
    # Minutes of a person's work one accepted proposal is taken to stand in for.
    minutes_saved: int = 0


class AiProposeIn(BaseModel):
    agent: AgentKind
    subject_id: _uuid.UUID


class AiPromoteIn(BaseModel):
    """Promote an approved remediation proposal to the shared resolution library."""

    # Must be set to overwrite a library entry that already exists.
    replace: bool = False


class AiRejectIn(BaseModel):
    note: str = Field(default="", max_length=2000)


class AiApproveAndStartIn(BaseModel):
    """Approve a proposal and the scan plan it makes, in one step. The digest
    names the plan the person read (``GET /ai/proposals/{id}/plan``): a plan
    that is not that one is not started."""

    plan_digest: str = Field(min_length=64, max_length=64, pattern="^[0-9a-f]{64}$")
    note: str = Field(default="", max_length=2000)


class AiExchangeOut(BaseModel):
    """What a model was sent for one proposal and what it answered
    (``GET /ai/proposals/{id}/exchange``). ``prompt`` is the text after the
    step that masks secrets and personal data; ``prompt_sha256`` is the
    digest of the whole prompt, the rules included. ``held`` false: the
    built-in form answered, the proposal is older than this record, or the
    AI log's retention period has emptied the texts (``removed``)."""

    held: bool
    removed: bool = False
    prompt: str = ""
    answer: str = ""
    prompt_sha256: str = ""
    prompt_version: str = ""
    mode: str = ""
    model: str = ""
    seat: str = ""


class AiProposalOut(BaseModel):
    id: _uuid.UUID
    agent: AgentKind
    status: ProposalStatus
    subject_type: str
    subject_id: _uuid.UUID
    project_id: _uuid.UUID | None = None
    title: str
    summary: str
    proposed: dict
    rationale: str
    # As modes are named today: a proposal stored before the hosted mode was
    # renamed still says its older name, and is shown under the current one.
    mode: str
    model: str
    # Which seat's model answered (planning, run, reading); "" where none did.
    seat: str = ""
    # The version of the agent's prompt in force when it was made
    # (app/ai/prompt_versions.py; "" before versions were recorded), and
    # whether what the model was shown and what it answered are still held
    # (they are read at ``GET /ai/proposals/{id}/exchange``).
    prompt_version: str = ""
    has_exchange: bool = False
    # The AI level in force when it was made ("" before levels existed), and
    # why the built-in form answered where a model is configured ("" where a
    # model did, or none is).
    level: str = ""
    note: str = ""
    redaction: dict
    usage: dict
    apply_ref: str
    created_by_name: str
    reviewed_by_name: str | None = None
    reviewed_at: datetime | None = None
    decision_note: str
    created_at: datetime
    # The object it is about, named when read (app/ai/subjects.py): a finding's
    # title, a target's or a project's name. The target it belongs to links it.
    subject_name: str = ""
    subject_target_id: _uuid.UUID | None = None
    subject_target_name: str = ""
    project_name: str = ""
    # What the subject holds now that the proposal is about (a finding's
    # rating, whether it has a fix note, its compliance mapping), and what it
    # held when the proposal was made.
    subject_now: dict = Field(default_factory=dict)
    subject_before: dict = Field(default_factory=dict)
    # Approving would change nothing: the finding already has what it proposes.
    no_change: bool = False


class AiPreviewOut(BaseModel):
    """What a proposal would hand a model — redacted and fenced, as it would be
    sent. Nothing was sent and nothing was stored to produce it."""

    agent: AgentKind
    mode: str
    # False with the built-in proposer: it computes on this installation.
    model_called: bool
    # The model is outside the installation: a hosted one, or a self-hosted
    # one at a public address.
    leaves_installation: bool
    system: str
    user: str
    # Model calls the proposal would take; ``system``/``user`` are the first.
    calls: int
    redaction: dict[str, int]
    # Why the built-in proposer would answer although a model is configured
    # (the AI level, a month's cap that is used up); "" where it is not so.
    note: str = ""


class AiBatchIn(BaseModel):
    agent: AgentKind
    project_id: _uuid.UUID
    limit: int = Field(default=25, ge=1, le=50)


class AiBatchEligibleOut(BaseModel):
    eligible: int


class AiBatchFailureOut(BaseModel):
    subject_id: _uuid.UUID
    error: str


class AiBatchOut(BaseModel):
    created: list[AiProposalOut]
    failed: list[AiBatchFailureOut]
    # Eligible when the batch started, and still without a proposal after it.
    eligible: int
    remaining: int
    # Why the batch ended early ("" when it did not).
    stopped: str = ""


class AiAgentStatsOut(BaseModel):
    kind: AgentKind
    proposed: int
    pending: int
    accepted: int
    rejected: int
    acceptance_rate: float | None = None  # accepted / decided; None before any decision
    minutes_each: int
    minutes_saved: int


class AiStatsOut(BaseModel):
    days: int
    since: datetime
    proposed: int
    pending: int
    accepted: int
    rejected: int
    acceptance_rate: float | None = None
    median_decision_minutes: float | None = None
    # Secrets, credentials and personal data masked before any model saw them.
    masked: int
    # Proposals answered on this installation, and by a hosted model.
    kept_local: int
    sent_hosted: int
    input_tokens: int
    output_tokens: int
    # An estimate: accepted proposals x each agent's ``minutes_each``.
    minutes_saved: int
    agents: list[AiAgentStatsOut]


class AiOversightRowOut(BaseModel):
    """One row of the oversight record: a proposal of a propose-only agent
    (``source`` "proposal"), an answer an agent tool gave to an outside
    agent (``source`` "agent_access", app/agent_tools/record.py), or a
    question a model was asked in words (``source`` "ask", app/ai/ask)."""

    # A proposal's id, or "agent-" (for a question, "ask-") and the audit
    # line's number.
    id: str
    source: str = "proposal"
    created_at: datetime
    # The propose-only agent, the tool that was called, or "ask".
    agent: str
    subject_type: str
    subject_id: str
    project: str
    title: str
    mode: str
    model: str
    left_installation: bool
    masked: int
    masked_kinds: str
    requested_by: str
    # The display prefix of the API token an agent came through ("" for a
    # proposal asked for in RiftScope).
    via_token: str = ""
    # A proposal's status; "read" or "proposed" for an agent tool's answer;
    # "answered", "stopped" or "failed" for a question.
    status: str
    decided_by: str
    decided_at: datetime | None = None
    minutes_to_decision: float | None = None
    decision_note: str
    applied_as: str


# ── Ask (app/ai/ask) ─────────────────────────────────────────────────────────


class AskStatusOut(BaseModel):
    """Whether a question about a project would be answered now, by which
    model — and, where not, why and which setting would change it."""

    # ready, disabled, misconfigured, no_model, not_licensed, level,
    # project_level or cap (app/ai/ask/rules.py).
    state: str
    says: str = ""
    setting: str = ""
    mode: str = ""
    model: str = ""
    level: str = ""
    # The model is outside the installation: a hosted one, or a self-hosted
    # one at a public address.
    leaves_installation: bool = False
    # What the target's design document says is held back from this model
    # (the project's "allow the design to be read by a model" is off).
    design_withheld: bool = False
    # The caps of one question, and of one person's hour.
    turns_at_most: int
    tool_calls_at_most: int
    seconds_at_most: int
    questions_an_hour: int
    question_chars: int


class AskIn(BaseModel):
    project_id: _uuid.UUID
    # The target whose page the question is asked on. The answer still reads
    # the target's whole project.
    target_id: _uuid.UUID | None = None
    # The conversation it continues; none starts a new one.
    conversation_id: _uuid.UUID | None = None
    question: str = Field(min_length=1, max_length=2_000)

    @field_validator("question")
    @classmethod
    def _not_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("Ask a question")
        return v


class AskRecordOut(BaseModel):
    """A record a tool returned for a question, as a link."""

    kind: Literal["finding", "scan", "target", "pentest", "project"]
    id: _uuid.UUID
    label: str = ""
    # The answer names it (the others were read and not named).
    cited: bool = False
    # A pentest's target: a pentest has no page of its own, it is on that one.
    target_id: _uuid.UUID | None = None


class AskSuggestionOut(BaseModel):
    """A proposal an answer suggests. Nothing is proposed until a person asks
    for it (``POST /ai/proposals`` with this agent and subject)."""

    agent: AgentKind
    subject_type: str
    subject_id: _uuid.UUID
    label: str = ""
    target_id: _uuid.UUID | None = None


class AskMessageOut(BaseModel):
    id: _uuid.UUID
    role: Literal["user", "assistant"]
    # A question as it was sent (masked), or the answer as the citation check
    # let it through.
    text: str
    created_at: datetime
    # An answer only, from here on: answered, stopped (a cap ended the
    # reading first) or failed.
    status: str = ""
    note: str = ""
    records: list[AskRecordOut] = Field(default_factory=list)
    # How many records were read in all; ``records`` holds the first of them.
    records_read: int = 0
    suggestions: list[AskSuggestionOut] = Field(default_factory=list)
    # Claims removed for naming a record no tool returned.
    left_out: int = 0
    # Parts of the design document held back from the model.
    withheld: int = 0
    mode: str = ""
    model: str = ""
    left_installation: bool = False
    # Values masked before the model read them.
    masked: int = 0
    tool_calls: int = 0


class AskConversationRowOut(BaseModel):
    id: _uuid.UUID
    project_id: _uuid.UUID
    target_id: _uuid.UUID | None = None
    title: str
    questions: int
    created_at: datetime
    updated_at: datetime


class AskConversationOut(AskConversationRowOut):
    messages: list[AskMessageOut]


class AskPreviewIn(BaseModel):
    project_id: _uuid.UUID
    target_id: _uuid.UUID | None = None
    conversation_id: _uuid.UUID | None = None
    question: str = Field(default="", max_length=2_000)


class AskToolOut(BaseModel):
    name: str
    description: str


class AskTurnOut(BaseModel):
    role: str
    text: str


class AskPreviewOut(BaseModel):
    """What a question would hand a model, and where it would go: the first
    message of the exchange, as it would be sent. Nothing was sent and
    nothing was stored to produce it. What the model reads after it is what
    its tools return, which depends on what it asks for."""

    state: str
    says: str = ""
    setting: str = ""
    model_called: bool
    mode: str = ""
    model: str = ""
    leaves_installation: bool = False
    design_withheld: bool = False
    system: str
    # The earlier questions and answers of the conversation, as handed back.
    history: list[AskTurnOut]
    user: str
    tools: list[AskToolOut]
    turns_at_most: int
    tool_calls_at_most: int
    redaction: dict[str, int]


class TargetSummaryOut(TargetRowOut):
    """A project's target with what the overview shows about it."""

    # Findings still needing work (OPEN_FINDING_STATUSES), by severity; every
    # severity is present, zero when there are none.
    open_findings: dict[Severity, int]
    last_scan_at: datetime | None
    last_scan_status: ScanStatus | None
    # The newest run of any kind: a scan, a round of a pentest, or (for a
    # mobile app) a build analysed. None when nothing has run.
    last_run: "TargetLastRunOut | None" = None
    # Where the target's watch stands (app/scanning/watch.py):
    # awaiting_approval, active or paused; None when it is not watched.
    watch: str | None = None


# ── Area F (UX review 2): users, about ───────────────────────────────────────


class UserRowOut(UserOut):
    """A user as the Users page lists them. ``locked_until`` is set while too
    many failed sign-ins keep the account locked, and null otherwise.
    ``erased_at`` is set once the account's personal data was erased
    (app/privacy.py): the row is then a placeholder."""

    locked_until: datetime | None = None
    erased_at: datetime | None = None


class PasswordResetOut(BaseModel):
    """A new password an admin set for someone. It is returned this once and
    stored only as a hash; the person's sessions were ended."""

    password: str
    # It is temporary: refused at sign-in when not used within this many hours.
    valid_hours: int = 0


class AboutEngineOut(BaseModel):
    key: str
    name: str
    available: bool


class AboutOut(BaseModel):
    """This installation, as a person quotes it when asking for help."""

    version: str
    # What the image was built from (RS_BUILD), "" when not recorded.
    build: str
    engines: list[AboutEngineOut]


# ── Area A: authorization letters waiting for a second reviewer ─────────────


class LetterTargetOut(BaseModel):
    """A target a letter in review covers."""

    id: _uuid.UUID
    type: TargetType
    label: str
    hostname: str
    base_url: str
    # Who added it: they may not approve its letter.
    registered_by_name: str


class LetterReviewOut(BaseModel):
    """One signed authorization letter waiting for review, with every target of
    its project it covers. Approving it verifies them all at once."""

    document_id: _uuid.UUID
    filename: str
    uploaded_at: datetime
    uploaded_by_name: str
    project_id: _uuid.UUID
    project_name: str
    organization_name: str
    window_end: datetime
    targets: list[LetterTargetOut]
    # Whether the reader may approve it: not whoever uploaded the letter, nor
    # whoever added a target it covers (the four-eyes rule of targets.py).
    can_approve: bool
    # Why not, in a sentence ("" when they may).
    cannot_approve_reason: str = ""


# ── Area B (UX review 2): the projects list ─────────────────────────────────


class ProjectRowOut(ProjectOut):
    """A row of the projects list (GET /projects): the project, and what the
    list says of it, counted for every project at once rather than with a
    request per project."""

    # Findings still needing work (OPEN_FINDING_STATUSES), by severity; every
    # severity is present, zero when there are none.
    open_findings: dict[Severity, int]
    # For whoever may read targets and scans, null for anyone else (a client
    # viewer): how many targets the project has; how many of its network
    # targets are not verified yet (a mobile app and a retired target need no
    # verification); and how many scan plans wait for approval.
    target_count: int | None = None
    unverified_targets: int | None = None
    plans_waiting: int | None = None


# ── Area D (Scans): a plan read before it is made, the note that goes with it,
#    and one scan as its own page shows it ─────────────────────────────────────


class ScanPlanIn(ScanStartIn):
    """A plan asked for, with what the person asking says to whoever approves it."""

    note: str = Field(default="", max_length=2000)


class ScanPlanPreviewOut(BaseModel):
    """The plan a scan of a target would get now, read before it is made:
    nothing is saved, nothing waits for approval, nobody is told."""

    plan: dict
    destructive: bool


class ScanPageOut(ScanRowOut):
    """One scan as its page shows it: its target, project and people by name
    (never an address), so a tester need not read /users."""

    target_label: str = ""
    target_base_url: str = ""
    project_name: str = ""
    organization_name: str = ""
    approved_by_name: str = ""
    # Who decided the plan: approved it, or rejected it (as a scan row says it).
    decided_by: _uuid.UUID | None = None
    decided_by_name: str = ""


# ── Area E: findings ─────────────────────────────────────────────────────────


class FindingHistoryEntryOut(BaseModel):
    """One change to a finding, as its History tab shows it to anyone who may
    read the finding (GET /findings/{id}/history): what moved and who moved it,
    by name. Never an address, a token, or the rest of the audit log."""

    id: int
    created_at: datetime
    action: str
    # The person who made the change, by name; "" when RiftScope made it
    # itself (a retest's result, a rule, an expiry).
    actor_name: str
    # What changed: the statuses it moved between, the fields changed, a
    # score, a reason, an expiry. Only what the History tab says.
    details: dict[str, object]


# ── Area C: targets ──────────────────────────────────────────────────────────


class TargetLastRunOut(BaseModel):
    """A target's newest run, as its lists show it: what it was, how it stands
    and what it reported."""

    kind: Literal["scan", "round", "build"]
    id: _uuid.UUID
    status: ScanStatus
    profile: ScanProfile | None = None
    round: int | None = None
    # A build's version ("3.4.1 (341)"); empty for a scan.
    version: str = ""
    created_at: datetime
    finished_at: datetime | None = None
    findings_total: int = 0
    findings_new: int = 0
    findings_reopened: int = 0


TargetSummaryOut.model_rebuild()


# ── design documents (app/design) ────────────────────────────────────────────


class DesignDocumentOut(BaseModel):
    """A design document of a target: states and counts. Never its text."""

    id: uuid.UUID
    target_id: uuid.UUID
    filename: str
    source_format: str
    size: int
    pages: int = 0
    replaces_id: uuid.UUID | None = None
    # none, queued, reading, read, failed.
    read_state: str
    # Who reads it ("model" / "built-in" / "" before it is read) and, where
    # a model is configured and the built-in reader answers, why.
    reader: str = ""
    reader_note: str = ""
    note: str = ""
    read_at: datetime | None = None
    created_at: datetime
    uploaded_by_name: str = ""
    sections: int = 0
    sections_read: int = 0
    sections_carried: int = 0
    sections_by_model: int = 0
    sections_fell_back: int = 0
    items: int = 0
    items_pending: int = 0
    items_approved: int = 0
    items_excluded: int = 0
    # Items a reader gave whose sentence is not in the section: not kept.
    dropped: int = 0


class DesignTextIn(BaseModel):
    filename: str = Field(default="design.md", max_length=255)
    text: str = Field(min_length=1, max_length=2_500_000)
    replaces_id: uuid.UUID | None = None


class DesignItemOut(BaseModel):
    """One thing a design document says, with the sentence it came from."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    target_id: uuid.UUID
    document_id: uuid.UUID | None = None
    number: int
    kind: str
    statement: str
    quote: str = ""
    section_title: str = ""
    page: int = 0
    attributes: dict[str, Any] = Field(default_factory=dict)
    links: dict[str, Any] = Field(default_factory=dict)
    status: Literal["pending", "approved", "excluded"]
    source: Literal["model", "built-in", "person"]
    stale: bool = False
    decided_at: datetime | None = None


class DesignItemIn(BaseModel):
    """An item a person writes."""

    kind: str = Field(max_length=20)
    statement: str = Field(min_length=1, max_length=400)
    quote: str = Field(default="", max_length=800)
    attributes: dict[str, str] = Field(default_factory=dict)
    status: Literal["pending", "approved"] = "approved"


class DesignItemUpdateIn(BaseModel):
    kind: str | None = Field(default=None, max_length=20)
    statement: str | None = Field(default=None, min_length=1, max_length=400)
    attributes: dict[str, str] | None = None
    status: Literal["pending", "approved", "excluded"] | None = None
    # For a role: the account that stands for it ("" = none), which a
    # person confirms by setting it. For any item: the catalog functions it
    # is about, chosen by a person.
    account: str | None = Field(default=None, max_length=40)
    function_ids: list[uuid.UUID] | None = Field(default=None, max_length=20)


class DesignDecideIn(BaseModel):
    """Approve or exclude several items at once: the ones named, or every
    pending one of the target (of one kind, where a kind is given)."""

    status: Literal["approved", "excluded", "pending"]
    ids: list[uuid.UUID] | None = Field(default=None, max_length=2000)
    kind: str | None = Field(default=None, max_length=20)


class DesignAccountOut(BaseModel):
    label: str
    title: str
    rank: int = 0


class DesignOverviewOut(BaseModel):
    """What a target's Design screen opens with."""

    documents: list[DesignDocumentOut] = Field(default_factory=list)
    # By kind and by status: {"permission": {"pending": 3, "approved": 9}}.
    counts: dict[str, dict[str, int]] = Field(default_factory=dict)
    accounts: list[DesignAccountOut] = Field(default_factory=list)
    # Who would read a document uploaded now, and why not a model where one
    # is configured; whether what is read would leave the installation.
    reader: str = "built-in"
    reader_note: str = ""
    leaves_installation: bool = False
    allow_design_to_model: bool = False
    kinds: list[str] = Field(default_factory=list)
    rules: dict[str, list[str]] = Field(default_factory=dict)


class DesignRuleOut(BaseModel):
    """One approved rule of a target's design and how it stands."""

    id: str
    number: int
    kind: str
    rule: str = ""
    statement: str
    quote: str = ""
    section: str = ""
    page: int = 0
    role: str = ""
    account: str = ""
    field: str = ""
    value: str = ""
    functions: list[dict[str, str]] = Field(default_factory=list)
    stale: bool = False
    # broken, held, partly, not_tested or for_person — and, where it was not
    # tested, why.
    verdict: Literal["broken", "held", "partly", "not_tested", "for_person"]
    why: str = ""
    where: str = ""
    finding_ids: list[str] = Field(default_factory=list)


class DesignRuleLedgerOut(BaseModel):
    """The rule ledger of a target: what its design states, and what the
    scans so far showed of each rule."""

    rules: list[DesignRuleOut] = Field(default_factory=list)
    total: int = 0
    tested: int = 0
    counts: dict[str, int] = Field(default_factory=dict)


class DesignCatalogOut(BaseModel):
    """What the approved items of a design would fill in of the Function
    Catalog (or, after applying, what they did)."""

    functions: list[dict[str, Any]] = Field(default_factory=list)
    new: list[dict[str, Any]] = Field(default_factory=list)
    functions_changed: int = 0
    functions_added: int = 0


class DesignCompareOut(BaseModel):
    """The design beside what was seen of the target."""

    # Documented, and neither in the catalog nor come across by a scan.
    never_seen: list[dict[str, Any]] = Field(default_factory=list)
    # In the catalog or come across by a scan, and in no item of the design.
    undocumented: list[dict[str, str]] = Field(default_factory=list)
    undocumented_left_out: int = 0
    # Roles the design names for which no account was confirmed, each with
    # the rules that cannot be tested without one.
    roles_without_account: list[dict[str, Any]] = Field(default_factory=list)
    scanned: bool = False


# ── Retests on record, and retest rounds (app/retests.py) ────────────────────


class RetestOptionsOut(BaseModel):
    """How one finding is retested: by the engine at the press of a button,
    by a plan a person approves, or by a person."""

    # engine | plan | person
    kind: str
    # Why the engine cannot, where it is a person's ("" otherwise).
    reason: str = ""
    # The finding's retest plan that has not ended, where it has one.
    pending_scan_id: _uuid.UUID | None = None
    # An engine retest that was asked for and waits for its approval: when
    # it was asked, by whom ("" for a client viewer), whether only to look
    # again (verify), and what it waits for. Nothing was sent.
    requested_at: datetime | None = None
    requested_by_name: str = ""
    requested_verify: bool = False
    waits_for: str = ""
    # Whether a retest by hand may close it, and reopen it, from where it is.
    can_close: bool = False
    can_reopen: bool = False


class RetestOut(BaseModel):
    """One retest of one finding, as it is on record."""

    id: _uuid.UUID
    finding_id: _uuid.UUID
    # engine | plan | person
    kind: str
    # "" (a plan whose scan has not ended) | fixed | still_there | inconclusive
    outcome: str
    # A person's: what was done. Otherwise: why there was no verdict.
    note: str = ""
    # Who retested, or started it, by name ("" for a client viewer).
    performed_by_name: str = ""
    round_id: _uuid.UUID | None = None
    scan_id: _uuid.UUID | None = None
    status_before: str = ""
    status_after: str = ""
    created_at: datetime
    finished_at: datetime | None = None
    attachments: list[FindingAttachmentOut] = Field(default_factory=list)


class RetestRoundIn(BaseModel):
    """Which findings a round is of: a hand-picked set, or those of the
    project (of one target of it, of one report of it) in the states named.
    Named no states, a round takes the findings whose fix is claimed — over a
    report, every finding of it still open (app/retests.py
    ``default_statuses``)."""

    name: str = Field(default="", max_length=200)
    target_id: _uuid.UUID | None = None
    report_id: _uuid.UUID | None = None
    finding_ids: list[_uuid.UUID] = Field(default_factory=list, max_length=200)
    statuses: list[FindingStatus] | None = Field(default=None, min_length=1, max_length=11)


class RetestRoundItemOut(BaseModel):
    finding_id: _uuid.UUID
    target_id: _uuid.UUID
    target_label: str = ""
    title: str
    severity: Severity
    cwe: str = ""
    endpoint: str = ""
    param: str = ""
    # engine | plan | person
    kind: str
    # waiting | running | fixed | still_there | inconclusive | needs_plan |
    # needs_person
    state: str
    # Why it needs a person, or why its retest gave no verdict.
    reason: str = ""
    # The finding's state when the round began, and now.
    status_before: str = ""
    status_now: str = ""
    # The plan made for it, where it needs one.
    scan_id: _uuid.UUID | None = None
    scan_status: str = ""
    # The record of its retest, once there is one.
    retest: RetestOut | None = None
    # When its state last changed.
    updated_at: datetime | None = None


class RetestRoundRowOut(BaseModel):
    id: _uuid.UUID
    project_id: _uuid.UUID
    target_id: _uuid.UUID | None = None
    target_label: str = ""
    # The report it was started over, where it was: its title and date.
    report_id: _uuid.UUID | None = None
    report_title: str = ""
    report_created_at: datetime | None = None
    name: str = ""
    # project | target | report | findings
    scope: str
    statuses: list[str] = Field(default_factory=list)
    # Who started it, by name ("" for a client viewer), and when.
    started_by_name: str = ""
    created_at: datetime
    # How many findings stand in each state, and whether nothing is left to do.
    counts: dict[str, int] = Field(default_factory=dict)
    total: int = 0
    over: bool = False
    # When the last of its findings was settled, once nothing is left to do.
    ended_at: datetime | None = None
    # Whether the engine's part waits for its approval: a round an API token
    # started, or one started where the approval policy asks for a second
    # person. Nothing is sent before a person takes it up (``/resume``).
    awaiting_approval: bool = False


class RetestRoundOut(RetestRoundRowOut):
    """A round with everything a report of it needs."""

    project_name: str = ""
    items: list[RetestRoundItemOut] = Field(default_factory=list)
