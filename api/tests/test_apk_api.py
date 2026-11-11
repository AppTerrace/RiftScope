"""APK analysis through the API: upload, findings, re-analysis of the next
build, and who may do what."""

from __future__ import annotations

import io
import uuid

import pytest
from sqlalchemy import select

from app.enums import FindingStatus, ProjectStatus, ScanEngine, Severity
from app.models import ApkAnalysis, AuditLog, Finding, Organization
from app.rbac import Role
from tests import apk_builder as b

STRIPE = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"


def build(*, debuggable=True, service=True, secret=False, version="1.0.0", code=1, **kw) -> bytes:
    """A small app with up to three known problems, each behind a switch."""
    components = [b.launcher_activity()]
    if service:
        components.append(b.el("service", name=".Sync", exported=True))
    files = {"assets/config.json": f'{{"key": "{STRIPE}"}}'.encode()} if secret else {}
    return b.apk(
        b.manifest(
            application={"debuggable": debuggable},
            components=components,
            version_name=version,
            version_code=code,
            **kw,
        ),
        files=files,
    )


def upload(client, target, data: bytes, filename: str = "app-release.apk"):
    return client.post(
        f"/api/targets/{target.id}/apk",
        files={"file": (filename, io.BytesIO(data), "application/vnd.android.package-archive")},
    )


@pytest.fixture
def tester(make_user, login):
    user = make_user(Role.TESTER)
    return login(user)


def apk_findings(db, target) -> dict[str, Finding]:
    db.expire_all()
    rows = db.scalars(select(Finding).where(Finding.target_id == target.id))
    return {f.param: f for f in rows}


# ── Upload ───────────────────────────────────────────────────────────────────


def test_upload_analyses_the_app_and_files_its_findings(tester, db, make_target):
    target = make_target()
    r = upload(tester, target, build(secret=True))
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["package"] == "com.example.app"
    assert (body["version_name"], body["version_code"]) == ("1.0.0", "1")
    assert (body["min_sdk"], body["target_sdk"]) == (26, 34)
    assert body["filename"] == "app-release.apk"
    assert len(body["sha256"]) == 64 and body["size"] > 0
    assert (body["findings_total"], body["findings_new"], body["findings_reopened"]) == (3, 3, 0)
    assert body["partial_reason"] == "" and body["summary"] is None
    assert body["checks"]["apk_manifest"] == {
        "findings": 2,
        "complete": True,
        "detail": "",
        "notes": [],
    }
    assert body["checks"]["apk_secrets"]["findings"] == 1
    assert body["report"]["signing"]["schemes"] == ["v1", "v2"]
    assert body["uploaded_by_name"] == "Tester"

    found = apk_findings(db, target)
    assert set(found) == {
        "debuggable",
        "exported:service:com.example.app.Sync",
        "secret:stripe_secret_key",
    }
    f = found["debuggable"]
    assert f.engine == ScanEngine.APK and f.test_class == "apk_manifest"
    assert f.project_id == target.project_id
    assert f.first_scan_id is None and f.last_scan_id is None and not f.is_manual
    assert f.status == FindingStatus.OPEN and f.priority is not None
    assert f.cvss_score > 0 and f.cvss4_vector.startswith("CVSS:4.0/")
    assert f.remediation and f.reference_links
    assert STRIPE not in found["secret:stripe_secret_key"].evidence
    assert sorted(body["finding_ids"]) == sorted(str(x.id) for x in found.values())


def test_the_file_itself_is_not_stored_only_its_hash(tester, db, make_target):
    import hashlib

    target = make_target()
    data = build()
    body = upload(tester, target, data).json()
    assert body["sha256"] == hashlib.sha256(data).hexdigest()
    row = db.get(ApkAnalysis, uuid.UUID(body["id"]))
    assert not any(isinstance(getattr(row, c.name), bytes) for c in ApkAnalysis.__table__.columns)


def test_upload_is_audited(tester, db, make_target):
    target = make_target()
    body = upload(tester, target, build()).json()
    entry = db.scalar(select(AuditLog).where(AuditLog.action == "apk.analyze"))
    assert entry is not None and entry.entity_id == body["id"]
    assert entry.target_id == target.id
    assert entry.details["package"] == "com.example.app"
    assert entry.details["findings_new"] == 2


def test_no_scan_gate_is_needed_because_nothing_is_sent(tester, make_target, make_project):
    # An unverified target in a draft project: a scan is refused, an upload is not.
    target = make_target(project=make_project(status=ProjectStatus.DRAFT))
    assert upload(tester, target, build()).status_code == 201


def test_findings_appear_with_the_targets_other_findings(tester, make_target):
    target = make_target()
    analysis = upload(tester, target, build()).json()
    rows = tester.get(f"/api/targets/{target.id}/findings").json()
    assert {r["engine"] for r in rows} == {"apk"}
    assert all(r["in_latest_scan"] for r in rows)
    assert {r["endpoint"] for r in rows} == {"apk://com.example.app/AndroidManifest.xml"}
    own = tester.get(f"/api/apk/{analysis['id']}/findings").json()
    assert {r["id"] for r in own} == {r["id"] for r in rows}


def test_list_and_detail(tester, make_target):
    target = make_target()
    first = upload(tester, target, build(version="1.0.0", code=1)).json()
    second = upload(tester, target, build(version="1.1.0", code=2)).json()
    listed = tester.get(f"/api/targets/{target.id}/apk").json()
    assert [a["id"] for a in listed] == [second["id"], first["id"]]
    assert "report" not in listed[0]
    detail = tester.get(f"/api/apk/{first['id']}").json()
    assert detail["report"]["components"] and detail["checks"]
    assert tester.get(f"/api/apk/{uuid.uuid4()}").status_code == 404


def test_the_list_across_targets_names_each_apps_target(tester, db, make_target, make_project):
    project = make_project(status=ProjectStatus.ACTIVE)
    first = make_target(project=project)
    second = make_target_other(db, project, first)
    a = upload(tester, first, build(package="com.example.app")).json()
    b2 = upload(tester, second, build(package="com.example.admin")).json()

    listed = tester.get("/api/apk").json()
    assert [x["id"] for x in listed] == [b2["id"], a["id"]]  # newest first
    assert [x["target_hostname"] for x in listed] == ["second.example.test", "api.example.test"]
    assert listed[0]["target_label"] == "Second"
    assert listed[0]["project_name"] == project.name
    assert "report" not in listed[0]
    # The same three fields come with a single analysis.
    assert tester.get(f"/api/apk/{a['id']}").json()["target_hostname"] == "api.example.test"


# ── What is refused ──────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("data", "status", "says"),
    [
        (b"", 400, "empty"),
        (b"MZ\x90\x00 not an apk at all", 422, "not a ZIP"),
        (b.string_pool(["x"]), 422, "not a ZIP"),
    ],
)
def test_a_file_that_is_not_an_apk_is_refused(tester, db, make_target, data, status, says):
    target = make_target()
    r = upload(tester, target, data)
    assert r.status_code == status and says in r.json()["detail"]
    assert db.scalar(select(ApkAnalysis)) is None
    assert apk_findings(db, target) == {}


def test_an_oversized_upload_is_refused(tester, make_target, monkeypatch):
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "apk_max_mb", 1)
    r = upload(tester, make_target(), b"PK" + b"\x00" * (1024 * 1024 + 10))
    assert r.status_code == 413 and "1 MB" in r.json()["detail"]


def test_a_third_analysis_at_once_is_turned_away(tester, make_target):
    from app.routers import apk as apk_router

    target = make_target()
    held = [apk_router._SLOTS.acquire(blocking=False) for _ in range(apk_router.MAX_CONCURRENT)]
    try:
        assert all(held)
        r = upload(tester, target, build())
        assert r.status_code == 429
    finally:
        for _ in held:
            apk_router._SLOTS.release()
    assert upload(tester, target, build()).status_code == 201  # the slot came back


def test_a_failed_analysis_gives_its_slot_back(tester, make_target):
    from app.routers import apk as apk_router

    target = make_target()
    for _ in range(apk_router.MAX_CONCURRENT + 2):
        assert upload(tester, target, b"not a zip").status_code == 422
    assert upload(tester, target, build()).status_code == 201


# ── Who may ──────────────────────────────────────────────────────────────────


def test_a_developer_can_read_analyses_but_not_upload(make_user, login, make_target, client):
    target = make_target()
    tester = login(make_user(Role.TESTER))
    analysis = upload(tester, target, build()).json()
    tester.post("/api/auth/logout")

    dev = login(make_user(Role.DEVELOPER))
    assert upload(dev, target, build()).status_code == 403
    assert dev.get(f"/api/targets/{target.id}/apk").status_code == 200
    assert dev.get(f"/api/apk/{analysis['id']}").status_code == 200
    assert dev.get(f"/api/apk/{analysis['id']}/findings").status_code == 200


def test_another_organizations_analysis_is_not_found(make_user, login, make_target, db):
    target = make_target()
    tester = login(make_user(Role.TESTER))
    analysis = upload(tester, target, build()).json()
    tester.post("/api/auth/logout")

    other = Organization(name="Other Corp", notes="")
    db.add(other)
    db.commit()
    outsider = login(
        make_user(Role.TESTER, email="outsider@example.test", organization_id=other.id)
    )
    assert outsider.get(f"/api/apk/{analysis['id']}").status_code == 404
    assert outsider.get(f"/api/apk/{analysis['id']}/findings").status_code == 404
    assert outsider.get(f"/api/targets/{target.id}/apk").status_code == 404
    assert outsider.get("/api/apk").json() == []  # and it is not in their list
    assert upload(outsider, target, build()).status_code == 404


def test_a_client_viewer_reads_the_findings_but_not_the_analysis(
    make_user, login, make_target, org
):
    target = make_target()
    tester = login(make_user(Role.TESTER))
    analysis = upload(tester, target, build()).json()
    tester.post("/api/auth/logout")

    viewer = login(make_user(Role.CLIENT_VIEWER, organization_id=org.id))
    assert viewer.get(f"/api/apk/{analysis['id']}").status_code == 403
    assert viewer.get("/api/apk").status_code == 403
    assert viewer.get(f"/api/apk/{analysis['id']}/findings").status_code == 200
    assert upload(viewer, target, build()).status_code == 403


def test_upload_needs_a_session(client, make_target):
    assert upload(client, make_target(), build()).status_code == 401


# ── The next build ───────────────────────────────────────────────────────────


def test_the_same_build_again_duplicates_nothing(tester, db, make_target):
    target = make_target()
    upload(tester, target, build())
    before = {k: f.id for k, f in apk_findings(db, target).items()}
    again = upload(tester, target, build()).json()
    assert (again["findings_total"], again["findings_new"]) == (2, 0)
    after = apk_findings(db, target)
    assert {k: f.id for k, f in after.items()} == before
    assert all(f.times_seen == 2 for f in after.values())
    counts = again["summary"]["counts"]
    assert counts == {
        "new": 0,
        "reopened": 0,
        "no_longer_observed": 0,
        "unchanged": 2,
        "not_checked": 0,
    }


def test_a_fixed_build_lists_what_is_gone_and_closes_nothing(tester, db, make_target):
    target = make_target()
    upload(tester, target, build(version="1.0.0"))
    fixed = upload(tester, target, build(debuggable=False, secret=True, version="1.1.0")).json()

    summary = fixed["summary"]
    assert summary["previous_version_name"] == "1.0.0"
    assert summary["counts"] == {
        "new": 1,
        "reopened": 0,
        "no_longer_observed": 1,
        "unchanged": 1,
        "not_checked": 0,
    }
    assert [f["title"] for f in summary["no_longer_observed"]] == ["Android app is debuggable"]
    assert [f["title"] for f in summary["new"]] == ["Hardcoded Stripe live secret key in the app"]

    # Closing is a person's call: the finding stays open, marked as not seen.
    found = apk_findings(db, target)
    assert found["debuggable"].status == FindingStatus.OPEN
    rows = {r["param"]: r for r in tester.get(f"/api/targets/{target.id}/findings").json()}
    assert rows["debuggable"]["in_latest_scan"] is False
    assert rows["exported:service:com.example.app.Sync"]["in_latest_scan"] is True
    assert rows["secret:stripe_secret_key"]["in_latest_scan"] is True


def test_a_finding_closed_as_fixed_that_is_back_is_reopened(tester, db, make_target):
    target = make_target()
    upload(tester, target, build())
    f = apk_findings(db, target)["debuggable"]
    f.status = FindingStatus.CLOSED
    db.commit()

    again = upload(tester, target, build(version="1.0.1", code=2)).json()
    assert again["findings_reopened"] == 1
    assert [x["title"] for x in again["summary"]["reopened"]] == ["Android app is debuggable"]
    assert apk_findings(db, target)["debuggable"].status == FindingStatus.REOPENED


def test_a_human_confirmed_severity_survives_the_next_build(tester, db, make_target):
    target = make_target()
    upload(tester, target, build())
    f = apk_findings(db, target)["debuggable"]
    f.severity = Severity.LOW
    f.severity_confirmed = True
    db.commit()
    upload(tester, target, build(version="1.0.1", code=2))
    assert apk_findings(db, target)["debuggable"].severity == Severity.LOW


def test_two_apps_on_one_target_are_tracked_apart(tester, db, make_target):
    target = make_target()
    upload(tester, target, build(package="com.example.app"))
    other = upload(tester, target, build(package="com.example.admin", debuggable=False)).json()
    assert other["summary"] is None  # the first analysis of *this* app
    rows = tester.get(f"/api/targets/{target.id}/findings").json()
    # The second app not being debuggable says nothing about the first.
    assert all(r["in_latest_scan"] for r in rows)
    assert {r["endpoint"].split("/")[2] for r in rows} == {"com.example.app", "com.example.admin"}


def test_an_incomplete_check_does_not_make_its_findings_look_fixed(
    tester, db, make_target, monkeypatch
):
    from app.routers import apk as apk_router

    target = make_target()
    upload(tester, target, build(secret=True))

    real = apk_router.apk_engine.analyze

    def limited(path, **kw):
        # The asset that holds the key is too large to read this time.
        return real(
            path,
            target_host=kw["target_host"],
            limits=apk_router.apk_engine.Limits(max_entry_bytes=3000),
        )

    monkeypatch.setattr(apk_router.apk_engine, "analyze", limited)
    padded = b.apk(
        b.manifest(
            application={"debuggable": True},
            components=[b.launcher_activity(), b.el("service", name=".Sync", exported=True)],
        ),
        files={"assets/config.json": (f'{{"key": "{STRIPE}"}}' + " " * 5000).encode()},
    )
    second = upload(tester, target, padded).json()
    assert second["checks"]["apk_secrets"]["complete"] is False
    assert "apk_secrets" in second["partial_reason"]
    assert second["summary"]["counts"]["no_longer_observed"] == 0
    assert second["summary"]["counts"]["not_checked"] == 1
    rows = {r["param"]: r for r in tester.get(f"/api/targets/{target.id}/findings").json()}
    assert rows["secret:stripe_secret_key"]["in_latest_scan"] is True


# ── Fitting in with the rest ─────────────────────────────────────────────────


def test_remediation_is_the_apk_checks_own_advice(tester, db, make_target):
    target = make_target()
    upload(tester, target, build())
    f = apk_findings(db, target)["debuggable"]
    r = tester.get(f"/api/findings/{f.id}/remediation")
    assert r.status_code == 200, r.text
    advice = r.json()
    assert advice["source"] == "engine"
    assert "release build" in advice["permanent_fix"]
    assert any("developer.android.com" in ref for ref in advice["references"])


def test_an_apk_finding_cannot_be_retested_over_the_network(make_user, login, db, make_target):
    target = make_target(ready=True)
    lead = login(make_user(Role.LEAD, email="lead2@example.test"))
    upload(lead, target, build())
    f = apk_findings(db, target)["debuggable"]
    r = lead.post(f"/api/findings/{f.id}/retest")
    assert r.status_code == 400 and "no automated check" in r.json()["detail"]


def test_a_network_scan_does_not_retire_apk_findings(db, make_target, make_user):
    """The target's latest *scan* never looked inside the app."""
    from datetime import UTC, datetime, timedelta

    from app.apk.scope import ApkScope
    from app.enums import Confidence, ScanStatus
    from app.findings_scope import in_latest_scan, latest_scans
    from app.models import Scan

    target = make_target()
    user = make_user(Role.TESTER, email="scope@example.test")
    finding = Finding(
        project_id=target.project_id,
        target_id=target.id,
        fingerprint="f" * 64,
        title="Android app is debuggable",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        engine=ScanEngine.APK,
        test_class="apk_manifest",
        last_seen_at=datetime.now(UTC) - timedelta(days=2),
    )
    scan = Scan(
        project_id=target.project_id,
        target_id=target.id,
        requested_by=user.id,
        status=ScanStatus.COMPLETED,
        test_classes=["security_headers"],
        finished_at=datetime.now(UTC),
    )
    db.add_all([finding, scan])
    db.commit()
    latest = latest_scans(db, {target.id})
    assert latest[target.id].id == scan.id
    assert in_latest_scan(finding, latest, ApkScope(db, {target.id})) is True
    assert in_latest_scan(finding, latest) is True


def test_reports_follow_the_latest_build(tester, db, make_target):
    from app.models import Project, User
    from app.reporting.dataset import build_dataset

    target = make_target()
    upload(tester, target, build(version="1.0.0"))
    upload(tester, target, build(debuggable=False, version="1.1.0", code=2))
    db.expire_all()
    author = db.scalar(select(User).where(User.role == Role.TESTER))
    data = build_dataset(db, db.get(Project, target.project_id), "en", author)
    current = {f["title"] for f in data["findings"]}
    gone = {f["title"] for f in data["not_observed"]}
    assert "Android app is debuggable" in gone and "Android app is debuggable" not in current
    assert any(t.startswith("Exported service") for t in current)
    assert all(f["engine"] == "apk" for f in data["findings"])


def test_deleting_the_target_removes_its_analyses(make_user, login, db, make_target):
    target = make_target()
    lead = login(make_user(Role.LEAD, email="lead3@example.test"))
    assert upload(lead, target, build()).status_code == 201
    r = lead.delete(f"/api/targets/{target.id}")
    assert r.status_code == 204, r.text
    assert db.scalar(select(ApkAnalysis)) is None
    assert db.scalar(select(Finding)) is None
    entry = db.scalar(select(AuditLog).where(AuditLog.action == "target.delete"))
    assert entry.details["removed"]["apk_analyses"] == 1


def test_false_positive_memory_applies_to_apk_findings(
    make_user, login, db, make_target, make_project
):
    from app import suppressions

    admin = make_user(Role.ADMIN, email="adm@example.test")
    lead = login(make_user(Role.LEAD, email="lead4@example.test"))
    project = make_project(status=ProjectStatus.ACTIVE)
    first = make_target(project=project)
    upload(lead, first, build(debuggable=False))
    f = apk_findings(db, first)["exported:service:com.example.app.Sync"]
    suppressions.create_rule(db, f, admin, reason="the sync service is public by design")
    db.commit()

    second = make_target_other(db, project, first)
    upload(lead, second, build(debuggable=False))
    again = apk_findings(db, second)["exported:service:com.example.app.Sync"]
    assert again.status == FindingStatus.FALSE_POSITIVE
    assert again.suppressed_by_rule_id is not None


def make_target_other(db, project, like):
    from app.models import Target

    t = Target(
        project_id=project.id,
        type="web_app",
        label="Second",
        base_url="https://second.example.test",
        hostname="second.example.test",
        verification_token="t2",
        created_by=like.created_by,
    )
    db.add(t)
    db.commit()
    return t
