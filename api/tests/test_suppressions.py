"""False-positive memory: a rule made from one finding marks the matching
findings of the same organization — the open ones now, new ones as scans
create them — with an audit entry for each."""

import hashlib
import time
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app import suppressions
from app.enums import (
    Confidence,
    FindingStatus,
    ProjectStatus,
    ScanEngine,
    ScanStatus,
    Severity,
    TargetStatus,
    VerificationMethod,
    VerificationStatus,
)
from app.models import (
    AuditLog,
    Finding,
    Organization,
    Project,
    Scan,
    SuppressionRule,
    Target,
    User,
)
from app.rbac import Role

HEADER = {
    "title": "Missing security header: x-frame-options",
    "test_class": "security_headers",
    "cwe": "CWE-1021",
    "param": "x-frame-options",
}


def _finding(db, target, *, status=FindingStatus.OPEN, **over) -> Finding:
    fields = {"endpoint": "/", **HEADER, **over}
    f = Finding(
        project_id=target.project_id,
        target_id=target.id,
        fingerprint=hashlib.sha256(uuid.uuid4().bytes).hexdigest(),
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        engine=ScanEngine.BASELINE,
        status=status,
        **fields,
    )
    db.add(f)
    db.commit()
    return f


def _target(db, project, host: str) -> Target:
    creator = db.scalars(select(User)).first()
    t = Target(
        project_id=project.id,
        type="web_app",
        label=host,
        base_url=f"https://{host}",
        hostname=host,
        verification_token="x",
        created_by=creator.id,
    )
    db.add(t)
    db.commit()
    return t


def _other_org_target(db) -> Target:
    creator = db.scalars(select(User)).first()
    org = Organization(name="Globex", notes="")
    db.add(org)
    db.flush()
    now = datetime.now(UTC)
    project = Project(
        organization_id=org.id,
        name="Globex assessment",
        window_start=now - timedelta(hours=1),
        window_end=now + timedelta(days=7),
        created_by=creator.id,
    )
    db.add(project)
    db.commit()
    return _target(db, project, "www.globex.test")


def _remember(client, finding_id, **body):
    # These tests are about a rule for the whole organization. That is no
    # longer what a rule is unless asked for (the default is the finding's own
    # target, see tests/test_review_store.py), so they ask.
    return client.post(
        f"/api/findings/{finding_id}/false-positive-rule",
        json={
            "reason": "Framing is blocked by the CDN for every site",
            "scope": "organization",
            **body,
        },
    )


def test_rule_marks_the_organizations_open_matches_and_audits_each(
    client, db, make_user, login, make_project
) -> None:
    lead = make_user(Role.LEAD)
    project = make_project(status=ProjectStatus.ACTIVE)
    a = _target(db, project, "a.example.test")
    b = _target(db, project, "b.example.test")
    source = _finding(db, a)
    same_open = _finding(db, b)  # same kind, another target, untriaged
    confirmed = _finding(db, b, status=FindingStatus.CONFIRMED, endpoint="/app")
    other_title = _finding(db, b, title="Missing security header: content-security-policy")
    other_param = _finding(db, b, param="x-content-type-options")
    other_cwe = _finding(db, b, cwe="CWE-693")
    other_check = _finding(db, b, test_class="insecure_cookies")
    foreign = _finding(db, _other_org_target(db))  # same kind, another organization

    login(lead)
    r = _remember(client, source.id)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["also_marked"] == 1
    assert body["finding"]["status"] == "false_positive"
    assert body["finding"]["triage_note"] == "Framing is blocked by the CDN for every site"
    # The source was judged by a person; only the others are "suppressed by rule".
    assert body["finding"]["suppressed_by_rule_id"] is None
    rule = body["rule"]
    assert (rule["test_class"], rule["cwe"], rule["param"], rule["title"]) == (
        HEADER["test_class"],
        HEADER["cwe"],
        HEADER["param"],
        HEADER["title"],
    )
    assert rule["organization_name"] == "Acme Corp" and rule["active"] is True
    assert rule["source_finding_id"] == str(source.id) and rule["suppressed_findings"] == 1

    marked = client.get(f"/api/findings/{same_open.id}").json()
    assert marked["status"] == "false_positive"
    assert marked["suppressed_by_rule_id"] == rule["id"]
    assert HEADER["title"] in marked["triage_note"] and rule["id"][:8] in marked["triage_note"]
    assert "Framing is blocked by the CDN" in marked["triage_note"]

    # Untouched: a finding a person already confirmed, anything that differs in
    # check, CWE, parameter or title, and other organizations.
    db.expire_all()
    for untouched, expected in (
        (confirmed, FindingStatus.CONFIRMED),
        (other_title, FindingStatus.OPEN),
        (other_param, FindingStatus.OPEN),
        (other_cwe, FindingStatus.OPEN),
        (other_check, FindingStatus.OPEN),
        (foreign, FindingStatus.OPEN),
    ):
        row = db.get(Finding, untouched.id)
        assert row.status == expected and row.suppressed_by_rule_id is None

    # Audited: the human's decision, the rule, and each finding the rule marked.
    entries = {
        e.action: e
        for e in db.scalars(select(AuditLog).where(AuditLog.actor_id == lead.id))
        if e.action != "auth.login"
    }
    assert entries["finding.update"].entity_id == str(source.id)
    assert entries["finding.update"].details["remembered"] is True
    assert entries["suppression_rule.create"].details["reason"].startswith("Framing is blocked")
    per_finding = list(
        db.scalars(select(AuditLog).where(AuditLog.action == "finding.suppressed_by_rule"))
    )
    assert [e.entity_id for e in per_finding] == [str(same_open.id)]
    assert per_finding[0].details == {
        "rule_id": rule["id"],
        "rule_title": HEADER["title"],
        "from": "open",
        "to": "false_positive",
        "scan_id": None,
    }
    assert client.get("/api/audit/verify").json()["ok"] is True


def test_rule_creation_rules(client, db, make_user, login, make_project) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    target = _target(db, project, "a.example.test")
    finding = _finding(db, target)
    closed = _finding(db, target, status=FindingStatus.CLOSED, title="Something else")
    login(make_user(Role.LEAD))

    # The reason is required; the expiry cannot be in the past.
    assert (
        client.post(f"/api/findings/{finding.id}/false-positive-rule", json={}).status_code == 422
    )
    assert _remember(client, finding.id, reason="  x ").status_code == 422
    yesterday = (datetime.now(UTC).date() - timedelta(days=1)).isoformat()
    assert _remember(client, finding.id, expires_on=yesterday).status_code == 422
    # Only from a status that may become false positive.
    assert _remember(client, closed.id).status_code == 409
    assert _remember(client, uuid.uuid4()).status_code == 404
    assert db.scalars(select(SuppressionRule)).all() == []
    assert db.get(Finding, finding.id).status == FindingStatus.OPEN

    assert _remember(client, finding.id).status_code == 201
    # One rule per kind of finding and organization.
    again = _finding(db, target, endpoint="/other")
    r = _remember(client, again.id)
    assert r.status_code == 409 and "already exists" in r.json()["detail"]

    # A finding already marked false positive by hand can still be remembered.
    by_hand = _finding(db, target, status=FindingStatus.FALSE_POSITIVE, title="Verbose error")
    r = _remember(client, by_hand.id)
    assert r.status_code == 201 and r.json()["finding"]["status"] == "false_positive"


def test_rules_need_triage_permission_and_are_scoped_to_the_organization(
    client, db, make_user, login, make_project, org
) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    finding = _finding(db, _target(db, project, "a.example.test"))
    foreign = _finding(db, _other_org_target(db), title="Verbose error")

    login(make_user(Role.DEVELOPER))  # no findings:triage
    assert _remember(client, finding.id).status_code == 403
    assert client.get("/api/suppression-rules").status_code == 403
    client.post("/api/auth/logout")

    # A tester triages, but a rule for the whole organization or project is a Lead's.
    login(make_user(Role.TESTER))
    assert _remember(client, finding.id).status_code == 403
    assert _remember(client, finding.id, scope="project").status_code == 403
    client.post("/api/auth/logout")

    login(make_user(Role.LEAD))
    rule_id = _remember(client, finding.id).json()["rule"]["id"]
    foreign_rule = _remember(client, foreign.id).json()["rule"]["id"]
    assert {r["id"] for r in client.get("/api/suppression-rules").json()} == {rule_id, foreign_rule}
    client.post("/api/auth/logout")

    # Someone pinned to one organization sees and manages only its rules.
    pinned = make_user(Role.LEAD, email="pinned-lead@example.test", organization_id=org.id)
    login(pinned)
    assert [r["id"] for r in client.get("/api/suppression-rules").json()] == [rule_id]
    assert (
        client.patch(f"/api/suppression-rules/{foreign_rule}", json={"enabled": False}).status_code
        == 404
    )
    assert client.delete(f"/api/suppression-rules/{foreign_rule}").status_code == 404
    assert _remember(client, foreign.id).status_code == 404
    assert (
        client.patch(f"/api/suppression-rules/{rule_id}", json={"enabled": False}).status_code
        == 200
    )


def _scan_row(db, target) -> Scan:
    scan = Scan(
        project_id=target.project_id,
        target_id=target.id,
        requested_by=db.scalars(select(User)).first().id,
        status=ScanStatus.RUNNING,
    )
    db.add(scan)
    db.commit()
    return scan


def _new(target, **over) -> Finding:
    return Finding(
        project_id=target.project_id,
        target_id=target.id,
        fingerprint=hashlib.sha256(uuid.uuid4().bytes).hexdigest(),
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        engine=ScanEngine.BASELINE,
        endpoint="/",
        **{**HEADER, **over},
    )


def test_disable_expire_and_delete(client, db, make_user, login, make_project) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    a = _target(db, project, "a.example.test")
    b = _target(db, project, "b.example.test")
    source = _finding(db, a)
    marked = _finding(db, b)
    login(make_user(Role.LEAD))
    rule_id = _remember(client, source.id).json()["rule"]["id"]
    scan = _scan_row(db, b)

    def applies() -> bool:
        db.expire_all()
        candidate = _new(b)
        applied = suppressions.apply_to_new(db, scan, candidate) is not None
        db.rollback()
        return applied

    assert applies() is True

    # Disabled: stops matching; what it marked stays marked.
    r = client.patch(f"/api/suppression-rules/{rule_id}", json={"enabled": False})
    assert r.status_code == 200 and r.json()["active"] is False
    assert applies() is False
    assert client.get(f"/api/findings/{marked.id}").json()["status"] == "false_positive"
    assert client.patch(f"/api/suppression-rules/{rule_id}", json={"enabled": True}).json()[
        "active"
    ]
    assert applies() is True

    # An expiry date: valid through that day, not after.
    today = datetime.now(UTC).date()
    r = client.patch(f"/api/suppression-rules/{rule_id}", json={"expires_on": today.isoformat()})
    assert r.json()["expires_on"] == today.isoformat() and r.json()["active"] is True
    assert applies() is True
    rule = db.get(SuppressionRule, uuid.UUID(rule_id))
    rule.expires_on = today - timedelta(days=1)
    db.commit()
    assert applies() is False
    assert client.get("/api/suppression-rules").json()[0]["active"] is False
    r = client.patch(f"/api/suppression-rules/{rule_id}", json={"expires_on": None})
    assert r.json()["expires_on"] is None and r.json()["active"] is True
    assert (
        client.patch(
            f"/api/suppression-rules/{rule_id}",
            json={"expires_on": (today - timedelta(days=2)).isoformat()},
        ).status_code
        == 422
    )

    # Deleted: findings already marked are not changed (only unlinked).
    assert client.get("/api/suppression-rules").json()[0]["suppressed_findings"] == 1
    assert client.delete(f"/api/suppression-rules/{rule_id}").status_code == 204
    assert client.get("/api/suppression-rules").json() == []
    after = client.get(f"/api/findings/{marked.id}").json()
    assert after["status"] == "false_positive" and after["suppressed_by_rule_id"] is None
    assert HEADER["title"] in after["triage_note"]  # the note still names the rule
    assert applies() is False

    actions = [
        e.action
        for e in db.scalars(select(AuditLog).order_by(AuditLog.id))
        if e.action.startswith("suppression_rule.")
    ]
    assert actions == [
        "suppression_rule.create",
        "suppression_rule.update",
        "suppression_rule.update",
        "suppression_rule.update",
        "suppression_rule.update",
        "suppression_rule.delete",
    ]
    deleted = db.scalars(select(AuditLog).where(AuditLog.action == "suppression_rule.delete")).one()
    assert deleted.details["findings_kept_false_positive"] == 1


def test_rule_does_not_cross_organizations(client, db, make_user, login, make_project) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    source = _finding(db, _target(db, project, "a.example.test"))
    foreign_target = _other_org_target(db)
    login(make_user(Role.LEAD))
    assert _remember(client, source.id).status_code == 201

    scan = _scan_row(db, foreign_target)
    candidate = _new(foreign_target)
    assert suppressions.apply_to_new(db, scan, candidate) is None
    assert candidate.status is None and candidate.suppressed_by_rule_id is None
    db.rollback()


# ── End to end: a scan creates the finding already suppressed ────────────────


def _scannable(db, project, base_url: str, hostname: str) -> Target:
    creator = db.scalars(select(User)).first()
    t = Target(
        project_id=project.id,
        type="web_app",
        label=hostname,
        base_url=base_url,
        hostname=hostname,
        verification_token="x",
        created_by=creator.id,
        verification_status=VerificationStatus.VERIFIED,
        verification_method=VerificationMethod.SIGNED_LETTER,
        verified_at=datetime.now(UTC),
        verified_by=creator.id,
        status=TargetStatus.READY,
    )
    db.add(t)
    db.commit()
    return t


def _run_scan(client, target_id) -> dict:
    r = client.post(
        f"/api/targets/{target_id}/scans", json={"profile": "full", "intensity": "thorough"}
    )
    assert r.status_code == 201, r.text
    scan = r.json()
    assert client.post(f"/api/scans/{scan['id']}/approve", json={}).status_code == 200
    deadline = time.time() + 30
    while time.time() < deadline:
        s = client.get(f"/api/scans/{scan['id']}").json()
        if s["status"] in ("completed", "failed", "killed", "cancelled"):
            return s
        time.sleep(0.2)
    raise AssertionError("scan did not finish")


def test_scan_creates_matching_findings_as_false_positive(
    client, db, make_user, login, make_project, vuln_server
) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    project.allow_private_ips = True
    db.commit()
    first = _scannable(db, project, f"http://localhost:{vuln_server}", "localhost")
    second = _scannable(db, project, f"http://127.0.0.1:{vuln_server}", "127.0.0.1")
    login(make_user(Role.ADMIN))

    assert _run_scan(client, first.id)["status"] == "completed"
    rows = client.get(f"/api/targets/{first.id}/findings").json()
    header = next(r for r in rows if "security header" in r["title"].lower())
    r = _remember(client, header["id"], reason="Handled at the edge for the whole estate")
    assert r.status_code == 201, r.text
    rule_id = r.json()["rule"]["id"]

    # The same server under another target of the same organization.
    scan = _run_scan(client, second.id)
    assert scan["status"] == "completed", scan
    found = client.get(f"/api/targets/{second.id}/findings").json()
    twins = [f for f in found if f["title"] == header["title"]]
    assert len(twins) == 1
    twin = client.get(f"/api/findings/{twins[0]['id']}").json()
    assert twin["status"] == "false_positive"
    assert twin["suppressed_by_rule_id"] == rule_id
    assert "Handled at the edge" in twin["triage_note"] and rule_id[:8] in twin["triage_note"]
    # It is still part of the run (counted and listed), just already triaged…
    assert scan["findings_new"] == len(found)
    # …and nothing else was suppressed.
    others = [f for f in found if f["id"] != twin["id"]]
    assert others and all(f["status"] == "open" for f in others)

    entry = db.scalars(
        select(AuditLog).where(AuditLog.action == "finding.suppressed_by_rule")
    ).one()
    assert entry.entity_id == twin["id"] and entry.actor_id is None
    assert entry.details["scan_id"] == scan["id"] and entry.details["rule_id"] == rule_id
    assert entry.details["from"] == "open" and entry.target_id == second.id

    # A person overrules the rule for this one finding; later scans respect that.
    r = client.patch(f"/api/findings/{twin['id']}", json={"status": "open"})
    assert r.status_code == 200 and r.json()["suppressed_by_rule_id"] is None
    assert _run_scan(client, second.id)["status"] == "completed"
    assert client.get(f"/api/findings/{twin['id']}").json()["status"] == "open"
    assert (
        len(
            db.scalars(
                select(AuditLog).where(AuditLog.action == "finding.suppressed_by_rule")
            ).all()
        )
        == 1
    )
    assert client.get("/api/audit/verify").json()["ok"] is True
