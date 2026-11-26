"""Whether a target can be tested now, said honestly and to whoever reads it:
the gate counts what the Rules of Engagement must cover (port scans for a
network range, private addresses for a target at one), a target says who
uploaded its letter and whether the reader may approve it, and the lists of
targets carry their open findings and their newest run of any kind."""

import io
import uuid
from datetime import UTC, datetime, timedelta

from app.enums import (
    Confidence,
    FindingStatus,
    ProjectStatus,
    ScanEngine,
    ScanStatus,
    Severity,
    TargetStatus,
    TargetType,
    VerificationMethod,
    VerificationStatus,
)
from app.gate import (
    METADATA_ADDRESS,
    PORT_SCANS,
    PRIVATE_ADDRESSES,
    ROE_REASONS,
    evaluate_target,
    roe_gaps,
    roe_needs,
)
from app.models import ApkAnalysis, Finding, Pentest, Scan, Target, User
from app.rbac import Role
from app.urls import normalize_base_url


def _target(db, project, *, type=TargetType.HOST, address: str, created_by=None) -> Target:
    """A verified target, marked ready, at ``address`` (a URL, or a range)."""
    creator = created_by or db.query(User).first()
    range_ = type == TargetType.NETWORK_RANGE
    base_url, host = (address, address) if range_ else normalize_base_url(address)
    target = Target(
        project_id=project.id,
        type=type,
        label="",
        base_url=base_url,
        hostname=host,
        verification_token="x",
        created_by=creator.id,
        verification_status=VerificationStatus.VERIFIED,
        verification_method=VerificationMethod.SIGNED_LETTER,
        verified_at=datetime.now(UTC),
        verified_by=creator.id,
        status=TargetStatus.READY,
    )
    db.add(target)
    db.commit()
    return target


# ── The gate counts what the RoE covers ──────────────────────────────────────


def test_a_range_is_not_ready_until_the_roe_covers_port_scans(db, make_project) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    project.allow_private_ips = True
    db.commit()
    target = _target(db, project, type=TargetType.NETWORK_RANGE, address="10.20.30.0/24")

    assert roe_needs(target) == [PORT_SCANS, PRIVATE_ADDRESSES]
    assert roe_gaps(target) == [PORT_SCANS]
    decision = evaluate_target(target)
    assert not decision.actionable
    assert decision.reasons == [ROE_REASONS[PORT_SCANS]]

    project.allow_port_scan = True
    db.commit()
    assert evaluate_target(target).actionable


def test_a_private_range_needs_private_addresses_as_well(db, make_project) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    target = _target(db, project, type=TargetType.NETWORK_RANGE, address="10.40.12.0/24")
    assert evaluate_target(target).reasons == [
        ROE_REASONS[PORT_SCANS],
        ROE_REASONS[PRIVATE_ADDRESSES],
    ]
    # A public range needs the port scans only.
    public = _target(db, project, type=TargetType.NETWORK_RANGE, address="8.8.8.0/24")
    assert roe_needs(public) == [PORT_SCANS]


def test_a_host_at_a_private_address_needs_the_roe_to_cover_one(db, make_project) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    for address in ("http://10.0.0.5", "http://127.0.0.1:8101", "http://[::1]:8080"):
        target = _target(db, project, address=address)
        assert roe_needs(target) == [PRIVATE_ADDRESSES], address
        assert evaluate_target(target).reasons == [ROE_REASONS[PRIVATE_ADDRESSES]], address

    project.allow_private_ips = True
    db.commit()
    assert evaluate_target(target).actionable


def test_the_metadata_address_needs_its_own_grant(db, make_project) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    project.allow_private_ips = True
    db.commit()
    target = _target(db, project, address="http://169.254.169.254")
    assert roe_needs(target) == [METADATA_ADDRESS]
    assert evaluate_target(target).reasons == [ROE_REASONS[METADATA_ADDRESS]]


def test_a_name_or_a_public_address_needs_nothing_more(
    db, make_project, make_target, make_app
) -> None:
    # What a name resolves to is checked at scan time, by the egress policy.
    assert roe_needs(make_target(ready=True)) == []
    assert evaluate_target(make_target(ready=True)).actionable
    project = make_project(status=ProjectStatus.ACTIVE)
    assert roe_needs(_target(db, project, address="https://8.8.8.8")) == []
    # An app is never sent anything.
    assert roe_needs(make_app()) == []


def test_a_target_says_what_its_roe_must_cover_and_a_scan_of_it_is_refused(
    client, make_user, login, make_project, db
) -> None:
    project = make_project(status=ProjectStatus.ACTIVE)
    target = _target(db, project, address="http://10.0.0.5")
    login(make_user(Role.TESTER))
    body = client.get(f"/api/targets/{target.id}").json()
    assert body["roe_needs"] == ["private_addresses"]
    assert body["roe_gaps"] == ["private_addresses"]
    assert body["actionable"] is False
    assert body["gate_reasons"] == [ROE_REASONS[PRIVATE_ADDRESSES]]

    r = client.post(f"/api/targets/{target.id}/scans", json={})
    assert r.status_code == 409
    assert r.json()["detail"]["reasons"] == [ROE_REASONS[PRIVATE_ADDRESSES]]


# ── Who may approve a signed letter, as each reader sees it ──────────────────


def test_a_letter_under_review_names_its_uploader_and_who_may_approve_it(
    client, make_user, login, make_target, db
) -> None:
    registrar = make_user(Role.LEAD, email="registrar@example.test")
    uploader = make_user(Role.LEAD, email="uploader@example.test")
    uploader.name = "Uma Uploader"
    reviewer = make_user(Role.LEAD, email="reviewer@example.test")
    tester = make_user(Role.TESTER, email="tester@example.test")
    db.commit()
    target = make_target(created_by=registrar)

    login(uploader)
    r = client.put(
        f"/api/targets/{target.id}/verify/letter",
        files={"file": ("letter.pdf", io.BytesIO(b"%PDF-1.4 signed"), "application/pdf")},
    )
    assert r.status_code == 200, r.text

    def seen_by(user: User) -> dict:
        login(user)
        return client.get(f"/api/targets/{target.id}").json()

    for who, may in ((uploader, False), (registrar, False), (tester, False), (reviewer, True)):
        body = seen_by(who)
        assert body["verification_status"] == "pending_review"
        assert body["letter_uploaded_by_name"] == "Uma Uploader"
        assert body["can_approve_letter"] is may, who.email

    # The lists say the same to the reviewer, and the API agrees with them.
    login(reviewer)
    [row] = [t for t in client.get("/api/targets").json() if t["id"] == str(target.id)]
    assert row["can_approve_letter"] is True
    [row] = client.get(f"/api/projects/{target.project_id}/targets").json()
    assert row["can_approve_letter"] is True and row["letter_uploaded_by_name"] == "Uma Uploader"
    login(uploader)
    assert client.post(f"/api/targets/{target.id}/verify/letter/approve").status_code == 403
    login(reviewer)
    assert client.post(f"/api/targets/{target.id}/verify/letter/approve").status_code == 200

    # Approved: the letter still names who sent it, and nobody approves it again.
    body = seen_by(reviewer)
    assert body["verification_status"] == "verified"
    assert body["letter_uploaded_by_name"] == "Uma Uploader"
    assert body["can_approve_letter"] is False


def test_a_target_without_a_letter_names_nobody(client, make_user, login, make_target) -> None:
    login(make_user(Role.LEAD))
    body = client.get(f"/api/targets/{make_target().id}").json()
    assert body["letter_uploaded_by_name"] is None and body["can_approve_letter"] is False


# ── The lists: open findings and the newest run of any kind ──────────────────


def _finding(db, target: Target, severity: Severity, status=FindingStatus.OPEN) -> Finding:
    f = Finding(
        project_id=target.project_id,
        target_id=target.id,
        fingerprint="fp-" + uuid.uuid4().hex[:10],
        title="A finding",
        description="",
        severity=severity,
        confidence=Confidence.MEDIUM,
        engine=ScanEngine.BASELINE,
        cwe="CWE-79",
        endpoint="/",
        evidence="",
        test_class="input_reflection",
        status=status,
    )
    db.add(f)
    db.commit()
    return f


def _scan(db, target: Target, *, at: datetime, **over) -> Scan:
    scan = Scan(
        project_id=target.project_id,
        target_id=target.id,
        requested_by=db.query(User).first().id,
        status=over.pop("status", ScanStatus.COMPLETED),
        created_at=at,
        finished_at=at + timedelta(minutes=5),
        **over,
    )
    db.add(scan)
    db.commit()
    return scan


def test_every_target_is_listed_with_its_open_findings_and_newest_run(
    client, make_user, login, make_target, make_app, db
) -> None:
    lead = make_user(Role.LEAD)
    web = make_target(ready=True)
    _finding(db, web, Severity.CRITICAL)
    _finding(db, web, Severity.HIGH)
    _finding(db, web, Severity.HIGH, status=FindingStatus.CLOSED)
    now = datetime.now(UTC)
    _scan(db, web, at=now - timedelta(days=2), findings_total=9)
    pentest = Pentest(
        project_id=web.project_id, target_id=web.id, status="open", started_by=lead.id
    )
    db.add(pentest)
    db.commit()
    rnd = _scan(
        db,
        web,
        at=now - timedelta(days=1),
        pentest_id=pentest.id,
        round=2,
        findings_total=21,
        findings_new=8,
    )

    app = make_app()
    db.add(
        ApkAnalysis(
            project_id=app.project_id,
            target_id=app.id,
            filename="app.apk",
            sha256="0" * 64,
            package="com.example.app",
            version_name="3.4.1",
            version_code="341",
            findings_total=9,
            findings_new=9,
            uploaded_by=lead.id,
        )
    )
    db.commit()
    idle = make_target()
    idle.base_url, idle.hostname = "https://idle.example.test", "idle.example.test"
    db.commit()

    login(lead)
    rows = {r["id"]: r for r in client.get("/api/targets").json()}
    row = rows[str(web.id)]
    assert row["open_findings"] == {"critical": 1, "high": 1, "medium": 0, "low": 0, "info": 0}
    # The newest run is the pentest's round, not the older full scan.
    assert row["last_run"]["kind"] == "round"
    assert row["last_run"]["id"] == str(rnd.id)
    assert row["last_run"]["round"] == 2
    assert row["last_run"]["findings_total"] == 21 and row["last_run"]["findings_new"] == 8
    assert row["last_scan_status"] == "completed"

    build = rows[str(app.id)]["last_run"]
    assert build["kind"] == "build" and build["version"] == "3.4.1 (341)"
    assert build["status"] == "completed" and build["findings_total"] == 9
    assert rows[str(idle.id)]["last_run"] is None

    # The project's own list says the same.
    by_id = {r["id"]: r for r in client.get(f"/api/projects/{web.project_id}/targets").json()}
    assert by_id[str(web.id)]["last_run"]["kind"] == "round"


def test_a_plan_waiting_for_approval_is_the_newest_run(
    client, make_user, login, make_target, db
) -> None:
    web = make_target(ready=True)
    now = datetime.now(UTC)
    _scan(db, web, at=now - timedelta(days=1), findings_total=3)
    waiting = _scan(db, web, at=now, status=ScanStatus.AWAITING_APPROVAL)
    waiting.finished_at = None
    db.commit()
    login(make_user(Role.TESTER))
    [row] = [r for r in client.get("/api/targets").json() if r["id"] == str(web.id)]
    assert row["last_run"]["status"] == "awaiting_approval"
    assert row["last_run"]["kind"] == "scan" and row["last_run"]["finished_at"] is None
