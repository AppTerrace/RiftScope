"""Role-based access control.

Roles are coarse; permissions are what code checks. Keep the matrix here so it
can be reviewed in one place and mirrored (read-only) by the frontend.
"""

from enum import StrEnum


class Role(StrEnum):
    ADMIN = "Admin"
    LEAD = "Lead"
    TESTER = "Tester"
    DEVELOPER = "Developer"
    CLIENT_VIEWER = "ClientViewer"


class Permission(StrEnum):
    USERS_READ = "users:read"
    USERS_MANAGE = "users:manage"
    ORGS_MANAGE = "orgs:manage"
    ENGAGEMENTS_READ = "engagements:read"
    ENGAGEMENTS_MANAGE = "engagements:manage"
    TARGETS_READ = "targets:read"
    TARGETS_MANAGE = "targets:manage"
    TARGETS_VERIFY = "targets:verify"
    SCANS_RUN = "scans:run"
    FINDINGS_READ = "findings:read"
    FINDINGS_WRITE = "findings:write"
    FINDINGS_TRIAGE = "findings:triage"
    REPORTS_READ = "reports:read"
    AUDIT_READ = "audit:read"
    SYSTEM_MANAGE = "system:manage"  # licenses, offline bundles (Admin only)


_ALL = frozenset(Permission)

ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.ADMIN: _ALL,
    Role.LEAD: frozenset(
        {
            Permission.USERS_READ,
            Permission.ENGAGEMENTS_READ,
            Permission.ENGAGEMENTS_MANAGE,
            Permission.TARGETS_READ,
            Permission.TARGETS_MANAGE,
            Permission.TARGETS_VERIFY,
            Permission.SCANS_RUN,
            Permission.FINDINGS_READ,
            Permission.FINDINGS_WRITE,
            Permission.FINDINGS_TRIAGE,
            Permission.REPORTS_READ,
            Permission.AUDIT_READ,
        }
    ),
    Role.TESTER: frozenset(
        {
            Permission.ENGAGEMENTS_READ,
            Permission.TARGETS_READ,
            Permission.SCANS_RUN,
            Permission.FINDINGS_READ,
            Permission.FINDINGS_WRITE,
            Permission.REPORTS_READ,
        }
    ),
    Role.DEVELOPER: frozenset(
        {
            Permission.ENGAGEMENTS_READ,
            Permission.TARGETS_READ,
            Permission.FINDINGS_READ,
            Permission.FINDINGS_TRIAGE,
            Permission.REPORTS_READ,
        }
    ),
    Role.CLIENT_VIEWER: frozenset(
        {
            Permission.ENGAGEMENTS_READ,
            Permission.FINDINGS_READ,
            Permission.REPORTS_READ,
        }
    ),
}


def permissions_for(role: Role) -> frozenset[Permission]:
    return ROLE_PERMISSIONS[role]


def has_permission(role: Role, permission: Permission) -> bool:
    return permission in ROLE_PERMISSIONS[role]
