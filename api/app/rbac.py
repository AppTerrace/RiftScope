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
    PROJECTS_READ = "projects:read"
    PROJECTS_MANAGE = "projects:manage"
    # Delete a project and everything recorded under it. Not in any role's set
    # but Admin's: a Lead can open and close projects, never erase one.
    PROJECTS_DELETE = "projects:delete"
    TARGETS_READ = "targets:read"
    TARGETS_MANAGE = "targets:manage"
    TARGETS_VERIFY = "targets:verify"
    SCANS_RUN = "scans:run"
    # Resuming scanning after the kill switch; whoever halted it may also resume.
    SCANS_RESUME = "scans:resume"
    FINDINGS_READ = "findings:read"
    FINDINGS_WRITE = "findings:write"
    FINDINGS_TRIAGE = "findings:triage"
    # The person fixing a finding: start fixing, claim the fix and write the fix
    # note, on findings assigned to them only. Triage covers everything else.
    FINDINGS_FIX = "findings:fix"
    # Accepting a finding's risk is a lead's call, with a reason on record.
    FINDINGS_ACCEPT_RISK = "findings:accept_risk"
    # Removing a finding a person wrote, with a reason on record: a lead's
    # call too. An engine's finding is never removed (it is marked false).
    FINDINGS_DELETE = "findings:delete"
    REPORTS_READ = "reports:read"
    REPORTS_GENERATE = "reports:generate"  # create a report (stored and audited)
    # Release a report: a draft becomes what a client may read. A person's
    # act, never an API token's; whoever generates may also release, unless
    # the installation asks for another person (app/report_identity.py).
    REPORTS_RELEASE = "reports:release"
    AUDIT_READ = "audit:read"
    SYSTEM_MANAGE = "system:manage"  # licenses, offline bundles (Admin only)
    AI_PROPOSE = "ai:propose"  # request an AI proposal (read + model call)
    AI_APPROVE = "ai:approve"  # approve/reject a proposal (applies the change)


_ALL = frozenset(Permission)

ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.ADMIN: _ALL,
    Role.LEAD: frozenset(
        {
            Permission.USERS_READ,
            Permission.PROJECTS_READ,
            Permission.PROJECTS_MANAGE,
            Permission.TARGETS_READ,
            Permission.TARGETS_MANAGE,
            Permission.TARGETS_VERIFY,
            Permission.SCANS_RUN,
            Permission.SCANS_RESUME,
            Permission.FINDINGS_READ,
            Permission.FINDINGS_WRITE,
            Permission.FINDINGS_TRIAGE,
            Permission.FINDINGS_ACCEPT_RISK,
            Permission.FINDINGS_DELETE,
            Permission.REPORTS_READ,
            Permission.REPORTS_GENERATE,
            Permission.REPORTS_RELEASE,
            Permission.AUDIT_READ,
            Permission.AI_PROPOSE,
            Permission.AI_APPROVE,
        }
    ),
    Role.TESTER: frozenset(
        {
            Permission.PROJECTS_READ,
            Permission.TARGETS_READ,
            Permission.SCANS_RUN,
            Permission.FINDINGS_READ,
            Permission.FINDINGS_WRITE,
            Permission.FINDINGS_TRIAGE,
            Permission.REPORTS_READ,
            Permission.REPORTS_GENERATE,
            Permission.REPORTS_RELEASE,
            Permission.AI_PROPOSE,
        }
    ),
    Role.DEVELOPER: frozenset(
        {
            Permission.PROJECTS_READ,
            Permission.TARGETS_READ,
            Permission.FINDINGS_READ,
            Permission.FINDINGS_FIX,
            Permission.REPORTS_READ,
            Permission.AI_PROPOSE,
        }
    ),
    Role.CLIENT_VIEWER: frozenset(
        {
            Permission.PROJECTS_READ,
            Permission.FINDINGS_READ,
            Permission.REPORTS_READ,
        }
    ),
}


def permissions_for(role: Role) -> frozenset[Permission]:
    return ROLE_PERMISSIONS[role]


def has_permission(role: Role, permission: Permission) -> bool:
    return permission in ROLE_PERMISSIONS[role]
