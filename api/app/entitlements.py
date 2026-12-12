"""What the installed license allows: edition, features and limits.

docs/licensing.md is the contract with the Update Server, which issues licenses.
Like rbac.py, the matrix lives here so it can be reviewed in one place; the web
app reads it from GET /api/system/entitlements rather than keeping a copy.

How it is applied:

- A route that starts gated work declares it: ``dependencies=[require_feature(…)]``.
  Routes whose feature depends on the request body check in the handler and are
  listed in HANDLER_GATED; routes that are never gated are listed in ALWAYS_ON.
  tests/test_entitlements.py fails when a route that changes state is in none
  of the three.
- Limits are checked where capacity is added (``assert_limit``), never against
  what already exists: an install over a limit keeps everything it has.
- Work that starts later is checked again when it starts (``plan_refusal``):
  an approved scan when the dispatcher takes it, a schedule when it fires.

With no license, an expired one or one that does not verify, the install runs
as Community. Safety controls and signing in are never gated.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from datetime import date
from enum import StrEnum
from typing import Annotated, Any

from fastapi import Depends, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.deps import CurrentUser, DbSession
from app.enums import ProjectStatus, ScanProfile, ScanStatus, TargetAuthKind
from app.models import Organization, Project, Scan, Target, User
from app.rbac import Permission, Role, permissions_for


class Edition(StrEnum):
    COMMUNITY = "community"
    STANDARD = "standard"
    PROFESSIONAL = "professional"
    ENTERPRISE = "enterprise"
    # A license issued before editions: its modules and target cap decide.
    LEGACY = "legacy"


class Term(StrEnum):
    SUBSCRIPTION = "subscription"
    PERPETUAL = "perpetual"
    TRIAL = "trial"
    ENGAGEMENT = "engagement"


class Feature(StrEnum):
    SCAN = "scan"
    REPORTS = "reports"
    REPORTS_UNWATERMARKED = "reports.unwatermarked"
    SCAN_AUTHENTICATED = "scan.authenticated"
    SCAN_NUCLEI = "scan.nuclei"
    SCAN_ZAP = "scan.zap"
    SCAN_DESTRUCTIVE = "scan.destructive"
    SCAN_SCHEDULES = "scan.schedules"
    API_TOKENS = "api_tokens"
    # An outside agent reading and proposing through the Model Context
    # Protocol endpoint (app/agent_access.py). It rests on API tokens.
    AGENT_ACCESS = "agent_access"
    NOTIFICATIONS = "notifications"
    CONTENT_UPDATES = "content.updates"
    FOCUS = "focus"
    TRACKERS = "trackers"
    AI_MODELS = "ai.models"
    SSO_PROVISIONING = "sso.provisioning"
    CLIENT_PORTAL = "client_portal"
    MOBILE = "mobile"


class Limit(StrEnum):
    SEATS = "seats"
    ACTIVE_TARGETS = "active_targets"
    CONCURRENT_SCANS = "concurrent_scans"
    ORGANIZATIONS = "organizations"


EDITION_LABELS: dict[Edition, str] = {
    Edition.COMMUNITY: "Community",
    Edition.STANDARD: "Standard",
    Edition.PROFESSIONAL: "Professional",
    Edition.ENTERPRISE: "Enterprise",
    Edition.LEGACY: "Licensed",
}

FEATURE_LABELS: dict[Feature, str] = {
    Feature.SCAN: "Scanning",
    Feature.REPORTS: "Reports",
    Feature.REPORTS_UNWATERMARKED: "Reports without a watermark",
    Feature.SCAN_AUTHENTICATED: "Authenticated scanning",
    Feature.SCAN_NUCLEI: "The Nuclei engine",
    Feature.SCAN_ZAP: "ZAP passive scans",
    Feature.SCAN_DESTRUCTIVE: "Destructive testing",
    Feature.SCAN_SCHEDULES: "Scheduled scans",
    Feature.API_TOKENS: "API tokens",
    Feature.AGENT_ACCESS: "Agent access",
    Feature.NOTIFICATIONS: "Notifications",
    Feature.CONTENT_UPDATES: "Definition updates",
    Feature.FOCUS: "Focus scans and function catalogs",
    Feature.TRACKERS: "Issue-tracker sync",
    Feature.AI_MODELS: "Model-backed AI proposals",
    Feature.SSO_PROVISIONING: "Creating users on their first SSO sign-in",
    Feature.CLIENT_PORTAL: "Client viewer accounts",
    Feature.MOBILE: "Mobile app analysis",
}

LIMIT_LABELS: dict[Limit, str] = {
    Limit.SEATS: "tester seats",
    Limit.ACTIVE_TARGETS: "active targets",
    Limit.CONCURRENT_SCANS: "concurrent scans",
    Limit.ORGANIZATIONS: "organizations",
}

_COMMUNITY = frozenset({Feature.SCAN, Feature.REPORTS})
_STANDARD = _COMMUNITY | {
    Feature.REPORTS_UNWATERMARKED,
    Feature.SCAN_AUTHENTICATED,
    Feature.SCAN_NUCLEI,
    Feature.SCAN_ZAP,
    Feature.SCAN_DESTRUCTIVE,
    Feature.SCAN_SCHEDULES,
    Feature.API_TOKENS,
    Feature.AGENT_ACCESS,
    Feature.NOTIFICATIONS,
    Feature.CONTENT_UPDATES,
}
_PROFESSIONAL = _STANDARD | {
    Feature.FOCUS,
    Feature.TRACKERS,
    Feature.AI_MODELS,
    Feature.SSO_PROVISIONING,
    Feature.CLIENT_PORTAL,
}
_ENTERPRISE = _PROFESSIONAL | {Feature.MOBILE}

EDITION_FEATURES: dict[Edition, frozenset[Feature]] = {
    Edition.COMMUNITY: _COMMUNITY,
    Edition.STANDARD: frozenset(_STANDARD),
    Edition.PROFESSIONAL: frozenset(_PROFESSIONAL),
    Edition.ENTERPRISE: frozenset(_ENTERPRISE),
    Edition.LEGACY: frozenset(Feature),  # narrowed by the license's modules
}

# 0 = unlimited. A license's own `limits` override these.
EDITION_LIMITS: dict[Edition, dict[Limit, int]] = {
    Edition.COMMUNITY: {
        Limit.SEATS: 2,
        Limit.ACTIVE_TARGETS: 5,
        Limit.CONCURRENT_SCANS: 1,
        Limit.ORGANIZATIONS: 1,
    },
    Edition.STANDARD: {
        Limit.SEATS: 5,
        Limit.ACTIVE_TARGETS: 50,
        Limit.CONCURRENT_SCANS: 2,
        Limit.ORGANIZATIONS: 1,
    },
    Edition.PROFESSIONAL: {
        Limit.SEATS: 10,
        Limit.ACTIVE_TARGETS: 250,
        Limit.CONCURRENT_SCANS: 4,
        Limit.ORGANIZATIONS: 0,
    },
    Edition.ENTERPRISE: {limit: 0 for limit in Limit},
    Edition.LEGACY: {limit: 0 for limit in Limit},
}

# Features a license issued before editions gets from each of its modules (an
# empty module list means every feature). APK analysis was part of scanning.
_LEGACY_MODULES: dict[str, frozenset[Feature]] = {
    "scanning": frozenset(
        {
            Feature.SCAN,
            Feature.SCAN_AUTHENTICATED,
            Feature.SCAN_NUCLEI,
            Feature.SCAN_ZAP,
            Feature.SCAN_DESTRUCTIVE,
            Feature.SCAN_SCHEDULES,
            Feature.API_TOKENS,
            Feature.AGENT_ACCESS,
            Feature.NOTIFICATIONS,
            Feature.CONTENT_UPDATES,
            Feature.TRACKERS,
            Feature.AI_MODELS,
            Feature.SSO_PROVISIONING,
            Feature.CLIENT_PORTAL,
            Feature.MOBILE,
        }
    ),
    "focus": frozenset({Feature.FOCUS}),
    "reporting": frozenset({Feature.REPORTS, Feature.REPORTS_UNWATERMARKED}),
}

# The roles that take a tester seat: those that can run scans.
SEAT_ROLES: frozenset[Role] = frozenset(
    r for r in Role if Permission.SCANS_RUN in permissions_for(r)
)

COMMUNITY_WATERMARK = "RiftScope Community edition"
TRIAL_WATERMARK = "Trial license — not for distribution"

# The edition an install without a license in force runs as. Tests replace it.
_UNLICENSED = Edition.COMMUNITY

_PAID = (Edition.STANDARD, Edition.PROFESSIONAL, Edition.ENTERPRISE)


def needed_edition(feature: Feature) -> Edition:
    """The first edition that includes a feature (mobile: Enterprise, or the
    add-on to Standard and Professional)."""
    for edition in (Edition.COMMUNITY, *_PAID):
        if feature in EDITION_FEATURES[edition]:
            return edition
    return Edition.ENTERPRISE


ADD_ONS: frozenset[Feature] = frozenset({Feature.MOBILE})


@dataclass(frozen=True)
class Entitlements:
    edition: Edition
    state: str  # unlicensed | valid | grace | expired | invalid
    features: frozenset[Feature]
    limits: dict[Limit, int]  # 0 = unlimited
    term: Term | None = None
    watermark: str | None = None
    message: str = ""
    license_id: str | None = None
    org: str | None = None
    add_ons: tuple[str, ...] = ()
    expires_at: date | None = None
    updates_until: date | None = None
    days_to_expiry: int | None = None
    grace_days_left: int | None = None
    instance: str | None = None
    # Binding to this installation (offline/service.py Activation): none,
    # not_required, pending, overdue or activated.
    activation: str = "none"
    activation_days_left: int | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def licensed(self) -> bool:
        return self.state in ("valid", "grace") and self.edition is not Edition.COMMUNITY

    @property
    def label(self) -> str:
        return EDITION_LABELS[self.edition]

    def has(self, feature: Feature) -> bool:
        return feature in self.features

    def limit(self, limit: Limit) -> int:
        return self.limits.get(limit, 0)


def _watermark(features: frozenset[Feature], term: Term | None) -> str | None:
    if Feature.REPORTS_UNWATERMARKED in features:
        return None
    return TRIAL_WATERMARK if term is Term.TRIAL else COMMUNITY_WATERMARK


def community(state: str = "unlicensed", message: str = "") -> Entitlements:
    edition = _UNLICENSED
    features = EDITION_FEATURES[edition]
    return Entitlements(
        edition=edition,
        state=state,
        features=features,
        limits=dict(EDITION_LIMITS[edition]),
        watermark=_watermark(features, None),
        message=message,
    )


def from_license(lic: Any, state: str, message: str = "", **status: Any) -> Entitlements:
    """The entitlements of a license in force (valid or in grace)."""
    try:
        edition = Edition(lic.edition) if lic.edition else Edition.LEGACY
    except ValueError:
        edition = Edition.LEGACY  # an edition newer than this build: read it as v1
    if edition in (Edition.COMMUNITY, Edition.LEGACY):
        edition = Edition.LEGACY
    try:
        term: Term | None = Term(lic.term)
    except ValueError:
        term = Term.SUBSCRIPTION

    known = {f.value for f in Feature}
    if edition is Edition.LEGACY:
        if lic.modules:
            features = frozenset().union(
                *(_LEGACY_MODULES.get(m, frozenset()) for m in lic.modules)
            )
        else:
            features = frozenset(Feature)
        limits = dict(EDITION_LIMITS[Edition.LEGACY])
        limits[Limit.ACTIVE_TARGETS] = lic.target_cap
    else:
        features = EDITION_FEATURES[edition] | {
            Feature(a) for a in lic.add_ons if a in known and Feature(a) in ADD_ONS
        }
        limits = dict(EDITION_LIMITS[edition])
        for key, value in lic.limits.items():
            try:
                limits[Limit(key)] = value
            except ValueError:
                continue  # a limit this build does not know
    if term is Term.TRIAL:
        features = features - {Feature.REPORTS_UNWATERMARKED}

    updates_until = lic.updates_until or (None if lic.perpetual else lic.expires_at)
    return Entitlements(
        edition=edition,
        state=state,
        features=frozenset(features),
        limits=limits,
        term=term,
        watermark=_watermark(frozenset(features), term),
        message=message,
        license_id=lic.license_id,
        org=lic.org,
        add_ons=tuple(sorted(lic.add_ons)),
        expires_at=None if lic.perpetual else date.fromisoformat(lic.expires_at),
        updates_until=date.fromisoformat(updates_until) if updates_until else None,
        days_to_expiry=status.get("days_to_expiry"),
        grace_days_left=status.get("grace_days_left"),
        instance=lic.instance,
    )


def current(db: Session) -> Entitlements:
    """The entitlements in force now, from the installed license as verified
    against the vendor key, the clock high-water mark and this installation."""
    from app.offline import service as offline_service
    from app.offline.license import ACTIVATION_GRACE_DAYS, LicenseState

    status_ = offline_service.license_status(db)
    if status_ is None:
        return community()
    lic = status_.license
    if status_.state in (LicenseState.VALID, LicenseState.GRACE) and lic is not None:
        act = offline_service.activation(db, status_)
        if act.status == "overdue":
            # A license that must be bound and was not, within its window: the
            # install runs as Community until the vendor's activation key is in.
            return replace(
                community(
                    "unactivated",
                    "This license must be activated on this installation, and its "
                    f"{ACTIVATION_GRACE_DAYS} days without activation "
                    "are over. Running as Community edition until it is activated.",
                ),
                license_id=lic.license_id,
                org=lic.org,
                activation="overdue",
                activation_days_left=0,
            )
        return replace(
            from_license(
                lic,
                status_.state.value,
                status_.message,
                days_to_expiry=status_.days_to_expiry,
                grace_days_left=status_.grace_days_left,
            ),
            activation=act.status,
            activation_days_left=act.days_left,
        )
    # The license's own message (it may explain the clock) and what happens now.
    ent = community(status_.state.value, f"{status_.message}. Running as Community edition.")
    if lic is not None:
        return Entitlements(
            **{
                **ent.__dict__,
                "license_id": lic.license_id,
                "org": lic.org,
                "expires_at": None if lic.perpetual else date.fromisoformat(lic.expires_at),
            }
        )
    return ent


# ── Usage ────────────────────────────────────────────────────────────────────


def usage(db: Session, limit: Limit) -> int:
    if limit is Limit.SEATS:
        stmt = (
            select(func.count())
            .select_from(User)
            .where(User.is_active.is_(True), User.role.in_(SEAT_ROLES))
        )
    elif limit is Limit.ACTIVE_TARGETS:
        stmt = (
            select(func.count())
            .select_from(Target)
            .join(Project, Target.project_id == Project.id)
            # The sample project's practice target is no client's (app/practice.py).
            .where(Project.status != ProjectStatus.CLOSED, Project.is_sample.is_(False))
        )
    elif limit is Limit.CONCURRENT_SCANS:
        stmt = select(func.count()).select_from(Scan).where(Scan.status == ScanStatus.RUNNING)
    else:
        stmt = (
            select(func.count()).select_from(Organization).where(Organization.is_sample.is_(False))
        )
    return db.scalar(stmt) or 0


def usage_all(db: Session) -> dict[Limit, int]:
    return {limit: usage(db, limit) for limit in Limit}


# ── Refusals ─────────────────────────────────────────────────────────────────


def _feature_message(ent: Entitlements, feature: Feature) -> str:
    if ent.edition is Edition.LEGACY:
        # A license from before editions names modules, not an edition.
        return f"{FEATURE_LABELS[feature]} is not included in this license"
    edition = needed_edition(feature)
    if feature in ADD_ONS:
        where = "Enterprise, or the Mobile add-on for Standard and Professional"
    else:
        where = f"the {EDITION_LABELS[edition]} edition or above"
    now = "Community" if ent.edition is Edition.COMMUNITY else ent.label
    return f"{FEATURE_LABELS[feature]} needs {where}; this install runs {now}"


def feature_block(ent: Entitlements, feature: Feature) -> Exception:
    from app.offline.service import LicenseBlock

    return LicenseBlock(
        _feature_message(ent, feature),
        "feature",
        feature=feature.value,
        edition=needed_edition(feature).value,
    )


def assert_feature(ent: Entitlements, *features: Feature) -> None:
    for feature in features:
        if feature not in ent.features:
            raise feature_block(ent, feature)


def assert_limit(
    db: Session, limit: Limit, adding: int = 1, ent: Entitlements | None = None
) -> None:
    """Refuse to add ``adding`` more of something past the license's limit."""
    from app.offline.service import LicenseBlock

    ent = ent or current(db)
    cap = ent.limit(limit)
    if cap <= 0 or adding <= 0:
        return
    used = usage(db, limit)
    if used + adding > cap:
        raise LicenseBlock(
            f"This install's {ent.label} edition allows {cap} {LIMIT_LABELS[limit]}, "
            f"and {used} are in use",
            "limit",
            limit=limit.value,
            max=cap,
            used=used,
        )


def assert_user_change(
    db: Session,
    *,
    role: Role,
    active: bool,
    was_role: Role | None = None,
    was_active: bool = False,
) -> None:
    """Refuse a user change that adds a tester seat past the limit, or a client
    viewer without the client portal. Staying the same never counts."""
    if not active:
        return
    ent = current(db)
    if role in SEAT_ROLES and not (was_active and was_role in SEAT_ROLES):
        assert_limit(db, Limit.SEATS, ent=ent)
    if role == Role.CLIENT_VIEWER and not (was_active and was_role == Role.CLIENT_VIEWER):
        assert_feature(ent, Feature.CLIENT_PORTAL)


def concurrency_cap(ent: Entitlements, configured: int) -> int:
    """How many scans may run at once: Scan configuration's value, held to the
    license's limit."""
    cap = ent.limit(Limit.CONCURRENT_SCANS)
    return min(configured, cap) if cap > 0 else configured


def plan_features(
    profile: ScanProfile,
    test_classes: Iterable[str],
    destructive: bool,
    target: Target,
) -> list[Feature]:
    """The features a scan needs, from what its plan will do."""
    classes = {str(c) for c in test_classes}
    needed = [Feature.SCAN]
    if profile == ScanProfile.FOCUS:
        needed.append(Feature.FOCUS)
    if "nuclei" in classes:
        needed.append(Feature.SCAN_NUCLEI)
    if "zap" in classes:
        needed.append(Feature.SCAN_ZAP)
    if destructive:
        needed.append(Feature.SCAN_DESTRUCTIVE)
    if target.auth_kind not in (None, TargetAuthKind.NONE):
        needed.append(Feature.SCAN_AUTHENTICATED)
    return needed


def target_features(target: Target) -> list[Feature]:
    """The features any traffic to this target needs (a retest, a test login)."""
    needed = [Feature.SCAN]
    if target.auth_kind not in (None, TargetAuthKind.NONE):
        needed.append(Feature.SCAN_AUTHENTICATED)
    return needed


def scan_features(scan: Scan) -> list[Feature]:
    return plan_features(
        scan.profile,
        (scan.plan or {}).get("test_classes", []),
        scan.destructive,
        scan.target,
    )


def plan_refusal(ent: Entitlements, needed: Iterable[Feature]) -> list[str]:
    """Why a scan needing these features may not run under this license ([] = it may)."""
    return [_feature_message(ent, f) for f in needed if f not in ent.features]


# ── Routes ───────────────────────────────────────────────────────────────────


def require_feature(*features: Feature) -> Any:
    """A route dependency: refuse unless the license includes every feature.
    Use as ``dependencies=[require_feature(Feature.FOCUS)]``. Signing in comes
    first, so an anonymous request learns nothing about the license."""

    def checker(db: DbSession, _: CurrentUser) -> Entitlements:
        ent = current(db)
        assert_feature(ent, *features)
        return ent

    checker.__rs_features__ = features  # type: ignore[attr-defined]
    return Depends(checker)


def declares(*features: Feature) -> Callable[[Any], Any]:
    """Mark a dependency that asks for these features itself, where
    :func:`require_feature` cannot be used: the agent endpoint signs a token
    in by its own rule (a read-only token may post to it). The coverage test
    reads the mark as it reads ``require_feature``'s."""

    def mark(checker: Any) -> Any:
        checker.__rs_features__ = features
        return checker

    return mark


def _current_dep(db: DbSession, _: CurrentUser) -> Entitlements:
    return current(db)


CurrentEntitlements = Annotated[Entitlements, Depends(_current_dep)]


def staff_only(user: CurrentUser) -> User:
    if user.role == Role.CLIENT_VIEWER:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Not available to client viewers")
    return user


StaffUser = Annotated[User, Depends(staff_only)]

# Routes that change state but are never gated: core work, safety controls,
# signing in, removing things, and configuration. (method, path), paths as the
# routers declare them, without the /api prefix.
ALWAYS_ON: frozenset[tuple[str, str]] = frozenset(
    {
        ("POST", "/auth/login"),
        ("POST", "/auth/logout"),
        ("POST", "/auth/password"),
        # Confirming who is signed in before a sensitive action.
        ("POST", "/auth/step-up"),
        # The second step of a sign-in, a SAML provider's answer, and a
        # person's own second factor: signing in, never gated.
        ("POST", "/auth/login/second-factor"),
        ("POST", "/auth/saml/acs"),
        ("POST", "/auth/second-factor/enrol"),
        ("POST", "/auth/second-factor/confirm"),
        ("POST", "/auth/second-factor/recovery-codes"),
        ("POST", "/auth/second-factor/disable"),
        # Account recovery by an admin, as a new password is.
        ("POST", "/users/{user_id}/second-factor/reset"),
        # Ending sessions, one's own or (an administrator) another account's:
        # signing out, never gated.
        ("POST", "/auth/sessions/end-others"),
        ("POST", "/auth/sessions/{session_id}/end"),
        ("POST", "/users/{user_id}/sessions/end"),
        ("POST", "/users/sessions/end-all"),
        # Configuration: which groups give which role. Creating an account at
        # a first sign-in stays gated where it happens (app/federation.py).
        ("PUT", "/sign-in/group-mapping"),
        ("POST", "/ai/proposals/{proposal_id}/promote"),
        ("POST", "/ai/proposals/{proposal_id}/reject"),
        # What a question would send (it sends nothing, and says where the
        # licence would refuse the question), and deleting one's own
        # conversation. Asking itself declares ai.models.
        ("POST", "/ai/ask/preview"),
        ("DELETE", "/ai/ask/conversations/{conversation_id}"),
        ("DELETE", "/tokens/{token_id}"),
        ("DELETE", "/users/{user_id}"),  # only ever frees a seat
        # Account recovery by an admin: it takes no seat and turns on nothing.
        ("POST", "/users/{user_id}/reset-password"),
        ("PUT", "/system/apk-rules/{rule_id}"),
        ("DELETE", "/system/apk-rules/{rule_id}"),
        ("PATCH", "/findings/{finding_id}"),
        ("POST", "/findings/{finding_id}/confirm-severity"),
        ("POST", "/findings/{finding_id}/risk-accept"),
        ("POST", "/targets/{target_id}/findings"),
        # A finding a person works on, and other tools' results imported as a
        # person's entries: triage, in every edition.
        ("PATCH", "/findings/{finding_id}/text"),
        ("DELETE", "/findings/{finding_id}"),
        ("PUT", "/findings/{finding_id}/cvss31"),
        ("POST", "/findings/{finding_id}/attachments"),
        ("DELETE", "/findings/{finding_id}/attachments/{attachment_id}"),
        ("POST", "/targets/{target_id}/findings/import"),
        # A retest a person did by hand, on record: triage, in every edition.
        ("POST", "/findings/{finding_id}/retests"),
        # A person's sign-off of a finding, and filing a project's findings
        # again under the mapping tables of the release in use: how findings
        # are held to their evidence and to a standard, in every edition.
        ("POST", "/findings/{finding_id}/sign-off"),
        ("POST", "/projects/{project_id}/mappings/reissue"),
        # What a person records of their own testing, like a manual finding.
        ("PUT", "/targets/{target_id}/methodology/{item_id}"),
        ("DELETE", "/targets/{target_id}/methodology/{item_id}"),
        # Bookkeeping: it plans nothing and sends nothing.
        ("POST", "/pentests/{pentest_id}/close"),
        # Removing credentials never needs the edition (as clearing a target's).
        ("DELETE", "/targets/{target_id}/identities/{identity_id}"),
        ("DELETE", "/flows/{flow_id}"),
        ("DELETE", "/notifications/channels/{channel_id}"),
        ("POST", "/system/license"),
        ("POST", "/system/license/activate-online"),
        # Off and manual are always allowed; automatic asks for content.updates
        # itself (app/offline/agent.py).
        ("PUT", "/system/definitions/updates"),
        ("PATCH", "/organizations/{org_id}"),
        ("POST", "/projects"),
        ("PATCH", "/projects/{project_id}"),
        ("PUT", "/projects/{project_id}/roe"),
        ("POST", "/projects/{project_id}/activate"),
        # The record of what was authorized, and its amendments: a legal
        # safeguard, in every edition. What an amendment permits is still
        # asked of the license where the scan is planned (plan_refusal), and
        # destructive testing keeps its own gated grant.
        ("POST", "/projects/{project_id}/authorization"),
        # Stopping a project's testing is a safety control, never gated;
        # lifting the stop starts nothing by itself.
        ("POST", "/projects/{project_id}/halt"),
        ("DELETE", "/projects/{project_id}/halt"),
        ("POST", "/projects/{project_id}/close"),
        ("DELETE", "/projects/{project_id}"),
        # The sample project around the install's practice target: every
        # edition has it, and it is not counted (app/practice.py).
        ("POST", "/sample"),
        ("DELETE", "/sample"),
        ("DELETE", "/projects/{project_id}/destructive-authorization"),
        ("POST", "/system/scan-config/history/{version_id}/revert"),
        ("POST", "/system/scan-presets"),
        ("PUT", "/system/scan-presets/{preset_id}"),
        ("DELETE", "/system/scan-presets/{preset_id}"),
        ("POST", "/scans/{scan_id}/reject"),
        ("POST", "/scans/{scan_id}/stop"),
        # The code a scan that is already running waits for at its sign-in:
        # it starts nothing the approval did not.
        ("POST", "/scans/{scan_id}/sign-in-code"),
        ("DELETE", "/schedules/{schedule_id}"),
        # Stopping a watch removes the schedules it made, like the line above.
        ("DELETE", "/targets/{target_id}/watch"),
        ("POST", "/schedules/{schedule_id}/disable"),
        ("POST", "/findings/{finding_id}/false-positive-rule"),
        ("PATCH", "/suppression-rules/{rule_id}"),
        ("DELETE", "/suppression-rules/{rule_id}"),
        ("DELETE", "/system/nuclei-templates"),
        ("PUT", "/system/scan-header-rules/{header}"),
        ("DELETE", "/system/scan-header-rules/{header}"),
        ("PUT", "/system/scan-settings"),
        ("DELETE", "/system/scan-settings"),
        ("POST", "/system/scan-wordlists"),
        ("POST", "/system/scan-wordlists/bulk"),
        ("PATCH", "/system/scan-wordlists/{entry_id}"),
        ("DELETE", "/system/scan-wordlists/{entry_id}"),
        ("PUT", "/system/scan-wordlists/default"),
        ("POST", "/system/scan-config/import"),
        ("POST", "/system/kill-switch"),
        ("POST", "/system/resume"),
        ("PATCH", "/targets/{target_id}"),
        ("DELETE", "/targets/{target_id}"),
        ("DELETE", "/targets/{target_id}/auth"),
        ("PUT", "/targets/{target_id}/scan-settings"),
        ("POST", "/targets/{target_id}/preflight"),
        ("POST", "/targets/{target_id}/ready"),
        ("POST", "/targets/{target_id}/verify/dns"),
        ("POST", "/targets/{target_id}/verify/well-known"),
        ("PUT", "/targets/{target_id}/verify/letter"),
        ("POST", "/targets/{target_id}/verify/letter/approve"),
        ("PUT", "/projects/{project_id}/verify/letter"),
        ("POST", "/projects/{project_id}/verify/letter/{document_id}/approve"),
        ("POST", "/targets/{target_id}/verification/revoke"),
        ("DELETE", "/findings/{finding_id}/issue"),
        ("DELETE", "/projects/{project_id}/tracker"),
        ("PUT", "/uploads/{upload_id}"),
        ("DELETE", "/uploads/{upload_id}"),
        # Which model is configured and how much of the work it does are
        # settings; whether a model answers is asked when it would
        # (ai.service: the license's ai.models, then the level, then the cap).
        ("PUT", "/ai/settings"),
        ("PUT", "/ai/settings/level"),
        ("PUT", "/ai/settings/models"),
        ("POST", "/ai/settings/test"),
        ("PUT", "/projects/{project_id}/ai-level"),
        # Who may open a project is the installation's own access control.
        ("PUT", "/projects/{project_id}/access"),
        # Keeping no more than is needed, and erasing on request, are the
        # installation's duties whatever its edition.
        ("PUT", "/system/retention"),
        ("POST", "/users/{user_id}/erase"),
        ("POST", "/organizations/{org_id}/delete"),
        # The values a tactic sends are scan configuration, like wordlists.
        ("POST", "/system/attack-values"),
        ("PATCH", "/system/attack-values/{value_id}"),
        ("DELETE", "/system/attack-values/{value_id}"),
        # An engagement's limits, and ending one. Approving one is below.
        ("PUT", "/pentests/{pentest_id}/engagement"),
        ("POST", "/pentests/{pentest_id}/engagement/cancel"),
        # Whose reports these are, what a person writes for a project's
        # reports, who tested, and releasing a report that exists: settings
        # and bookkeeping. Generating a report asks for the feature itself.
        ("PUT", "/system/report-identity"),
        ("PUT", "/system/report-identity/logo"),
        ("DELETE", "/system/report-identity/logo"),
        ("PUT", "/projects/{project_id}/report-texts/{section}/{lang}"),
        ("POST", "/projects/{project_id}/testers"),
        ("PATCH", "/projects/{project_id}/testers/{tester_id}"),
        ("DELETE", "/projects/{project_id}/testers/{tester_id}"),
        ("POST", "/reports/{report_id}/release"),
        # A draft written through an agent, confirmed into the manual finding
        # a person may always write, or thrown away.
        ("POST", "/finding-drafts/{draft_id}/confirm"),
        ("POST", "/finding-drafts/{draft_id}/discard"),
    }
)

# Routes whose feature or limit depends on the request; the handler checks.
HANDLER_GATED: frozenset[tuple[str, str]] = frozenset(
    {
        # Turning agent access on asks for agent_access; off is always
        # reachable. The endpoint itself declares the feature.
        ("PUT", "/system/agent-access"),
        ("POST", "/ai/proposals"),  # model-backed only with ai.models
        ("POST", "/ai/batch"),  # the same proposals, several at once
        ("POST", "/ai/proposals/{proposal_id}/approve"),  # a planned scan's features
        ("POST", "/ai/proposals/{proposal_id}/approve-and-start"),  # the same, and the scan's
        ("POST", "/targets/{target_id}/pentests"),  # the first round's features
        ("POST", "/pentests/{pentest_id}/rounds"),  # that round's features
        # Each round it starts is planned and approved by the functions above,
        # which ask for that round's features when it is its turn.
        ("POST", "/pentests/{pentest_id}/engagement/approve"),
        ("POST", "/targets/{target_id}/scans"),
        ("POST", "/targets/{target_id}/scans/preview"),  # what the plan asks for, as above
        ("POST", "/scans/{scan_id}/approve"),
        ("POST", "/scans/{scan_id}/resume"),  # the features of the checks left
        ("POST", "/findings/{finding_id}/retest"),
        ("POST", "/findings/{finding_id}/verify"),
        # A retest that is a plan asks for the plan's features when it is
        # made; a round asks for each retest's when its turn comes.
        ("POST", "/findings/{finding_id}/retest-plan"),
        ("POST", "/projects/{project_id}/retest-rounds"),
        ("POST", "/retest-rounds/{round_id}/resume"),
        ("POST", "/projects/{project_id}/targets"),
        ("POST", "/projects/{project_id}/targets/bulk"),
        ("POST", "/organizations"),
        ("POST", "/users"),
        ("PATCH", "/users/{user_id}"),
        ("POST", "/uploads"),
    }
)


def route_features(dependant: Any) -> set[Feature]:
    """The features a route declares through require_feature (for the coverage test)."""
    found: set[Feature] = set()
    for dep in getattr(dependant, "dependencies", []) or []:
        call: Callable[..., Any] | None = getattr(dep, "call", None)
        found.update(getattr(call, "__rs_features__", ()))
        found |= route_features(dep)
    return found
