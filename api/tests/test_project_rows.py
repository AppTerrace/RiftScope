"""The projects list says what each project needs (UX review 2, area B).

GET /projects carries, for every row, its open findings by severity and, for
whoever may read targets and scans, how many targets it has, how many are not
verified yet and how many scan plans wait for approval: counted for every
project at once, so the list needs no request per project.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import select

from app.enums import (
    FindingStatus,
    ProjectStatus,
    ScanStatus,
    Severity,
    TargetStatus,
    TargetType,
    VerificationMethod,
    VerificationStatus,
)
from app.models import Scan, User
from app.rbac import Role
from tests.test_suppressions import _finding as _any_finding
from tests.test_suppressions import _other_org_target, _target


def _finding(db, target, *, severity: Severity, status=FindingStatus.OPEN):
    f = _any_finding(db, target, status=status)
    f.severity = severity
    db.commit()
    return f


def _scan(db, target, status: ScanStatus) -> Scan:
    asker = db.scalars(select(User)).first()
    scan = Scan(
        project_id=target.project_id,
        target_id=target.id,
        requested_by=asker.id,
        status=status,
    )
    db.add(scan)
    db.commit()
    return scan


def _row(client, project_id) -> dict:
    rows = client.get("/api/projects").json()
    return next(r for r in rows if r["id"] == str(project_id))


def test_a_row_counts_open_findings_targets_and_what_waits(
    client, db, make_user, login, make_project
) -> None:
    lead = make_user(Role.LEAD)
    project = make_project(status=ProjectStatus.ACTIVE)
    shop = _target(db, project, "shop.example.test")
    api = _target(db, project, "api.example.test")
    api.verification_status = VerificationStatus.VERIFIED
    api.verification_method = VerificationMethod.SIGNED_LETTER
    api.verified_at = datetime.now(UTC)
    api.verified_by = lead.id
    # Neither needs verifying: an app is analysed from its file, a retired
    # target is no longer tested.
    app = _target(db, project, "com.example.app")
    app.type = TargetType.MOBILE_APP
    old = _target(db, project, "old.example.test")
    old.status = TargetStatus.RETIRED
    db.commit()

    _finding(db, shop, severity=Severity.CRITICAL)
    _finding(db, shop, severity=Severity.HIGH, status=FindingStatus.CONFIRMED)
    _finding(db, api, severity=Severity.HIGH, status=FindingStatus.FIX_CLAIMED)
    # Done with: not open.
    _finding(db, api, severity=Severity.MEDIUM, status=FindingStatus.CLOSED)
    _finding(db, api, severity=Severity.LOW, status=FindingStatus.FALSE_POSITIVE)
    _scan(db, shop, ScanStatus.AWAITING_APPROVAL)
    _scan(db, api, ScanStatus.AWAITING_APPROVAL)
    _scan(db, api, ScanStatus.COMPLETED)

    login(lead)
    row = _row(client, project.id)
    assert row["name"] == project.name
    assert row["open_findings"] == {"critical": 1, "high": 2, "medium": 0, "low": 0, "info": 0}
    assert row["target_count"] == 4
    assert row["unverified_targets"] == 1
    assert row["plans_waiting"] == 2


def test_an_empty_project_counts_zero(client, make_user, login, make_project) -> None:
    login(make_user(Role.TESTER))
    project = make_project()
    row = _row(client, project.id)
    assert row["open_findings"] == dict.fromkeys(("critical", "high", "medium", "low", "info"), 0)
    assert (row["target_count"], row["unverified_targets"], row["plans_waiting"]) == (0, 0, 0)


def test_counts_stay_with_their_project(client, db, make_user, login, make_project) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    _finding(db, _target(db, project, "own.example.test"), severity=Severity.HIGH)
    foreign = _other_org_target(db)
    _finding(db, foreign, severity=Severity.CRITICAL)
    _scan(db, foreign, ScanStatus.AWAITING_APPROVAL)

    login(make_user(Role.LEAD))
    own = _row(client, project.id)
    other = _row(client, foreign.project_id)
    assert own["open_findings"]["high"] == 1 and own["open_findings"]["critical"] == 0
    assert own["plans_waiting"] == 0
    assert other["open_findings"]["critical"] == 1 and other["plans_waiting"] == 1


def test_a_client_viewer_gets_findings_but_no_target_counts(
    client, db, make_user, login, make_project, org
) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    target = _target(db, project, "shop.example.test")
    _finding(db, target, severity=Severity.MEDIUM)
    _scan(db, target, ScanStatus.AWAITING_APPROVAL)
    # Another client's project is not listed at all.
    _other_org_target(db)

    login(make_user(Role.CLIENT_VIEWER, organization_id=org.id))
    rows = client.get("/api/projects").json()
    assert [r["id"] for r in rows] == [str(project.id)]
    assert rows[0]["open_findings"]["medium"] == 1
    # Targets and scans are not theirs to read, so nothing is said of them.
    assert rows[0]["target_count"] is None
    assert rows[0]["unverified_targets"] is None
    assert rows[0]["plans_waiting"] is None


def test_one_project_is_read_as_before(client, make_user, login, make_project) -> None:
    """The project's own page reads it alone, without the list's counts."""
    login(make_user(Role.LEAD))
    project = make_project()
    body = client.get(f"/api/projects/{project.id}").json()
    assert body["id"] == str(project.id)
    assert "open_findings" not in body
