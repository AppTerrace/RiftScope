"""APK analysis through the API: a mobile app as a target of a project, its
findings, re-analysis of the next build, and who may do what."""

from __future__ import annotations

import io
import uuid

import pytest
from sqlalchemy import select

from app.enums import FindingStatus, ProjectStatus, ScanEngine, Severity, TargetType
from app.models import ApkAnalysis, AuditLog, Finding, Organization, Target, User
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


def _file(data: bytes, filename: str = "app-release.apk") -> dict:
    return {"file": (filename, io.BytesIO(data), "application/vnd.android.package-archive")}


def upload(client, target, data: bytes, filename: str = "app-release.apk"):
    """A build for a mobile app target that exists."""
    return client.post(f"/api/targets/{target.id}/apk", files=_file(data, filename))


def add_app(client, project, data: bytes, filename: str = "app-release.apk"):
    """An APK added to a project: it becomes (or updates) the app's own target."""
    return client.post(f"/api/projects/{project.id}/apk", files=_file(data, filename))


@pytest.fixture
def make_app(db, make_project, make_user):
    """A mobile app target, as adding its APK to a project leaves it."""

    def _make(*, project=None, package: str = "com.example.app") -> Target:
        project = project or make_project(status=ProjectStatus.ACTIVE)
        creator = db.query(User).first() or make_user(Role.LEAD, email="creator@example.test")
        t = Target(
            project_id=project.id,
            type=TargetType.MOBILE_APP,
            label="Example",
            base_url=f"android://{package}",
            hostname=package,
            created_by=creator.id,
        )
        db.add(t)
        db.commit()
        return t

    return _make


@pytest.fixture
def tester(make_user, login):
    user = make_user(Role.TESTER)
    return login(user)


def apk_findings(db, target) -> dict[str, Finding]:
    db.expire_all()
    rows = db.scalars(select(Finding).where(Finding.target_id == target.id))
    return {f.param: f for f in rows}


# ── Upload ───────────────────────────────────────────────────────────────────


def test_upload_analyses_the_app_and_files_its_findings(tester, db, make_app):
    target = make_app()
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


def test_the_file_itself_is_not_stored_only_its_hash(tester, db, make_app):
    import hashlib

    target = make_app()
    data = build()
    body = upload(tester, target, data).json()
    assert body["sha256"] == hashlib.sha256(data).hexdigest()
    row = db.get(ApkAnalysis, uuid.UUID(body["id"]))
    assert not any(isinstance(getattr(row, c.name), bytes) for c in ApkAnalysis.__table__.columns)


def test_upload_is_audited(tester, db, make_app):
    target = make_app()
    body = upload(tester, target, build()).json()
    entry = db.scalar(select(AuditLog).where(AuditLog.action == "apk.analyze"))
    assert entry is not None and entry.entity_id == body["id"]
    assert entry.target_id == target.id
    assert entry.details["package"] == "com.example.app"
    assert entry.details["findings_new"] == 2


def test_no_scan_gate_is_needed_because_nothing_is_sent(tester, make_app, make_project):
    # An app in a draft project, unverified as an app always is: an upload works.
    target = make_app(project=make_project(status=ProjectStatus.DRAFT))
    assert upload(tester, target, build()).status_code == 201


def test_findings_appear_with_the_targets_other_findings(tester, make_app):
    target = make_app()
    analysis = upload(tester, target, build()).json()
    rows = tester.get(f"/api/targets/{target.id}/findings").json()
    assert {r["engine"] for r in rows} == {"apk"}
    assert all(r["in_latest_scan"] for r in rows)
    assert {r["endpoint"] for r in rows} == {"apk://com.example.app/AndroidManifest.xml"}
    own = tester.get(f"/api/apk/{analysis['id']}/findings").json()
    assert {r["id"] for r in own} == {r["id"] for r in rows}


def test_list_and_detail(tester, make_app):
    target = make_app()
    first = upload(tester, target, build(version="1.0.0", code=1)).json()
    second = upload(tester, target, build(version="1.1.0", code=2)).json()
    listed = tester.get(f"/api/targets/{target.id}/apk").json()
    assert [a["id"] for a in listed] == [second["id"], first["id"]]
    assert "report" not in listed[0]
    detail = tester.get(f"/api/apk/{first['id']}").json()
    assert detail["report"]["components"] and detail["checks"]
    assert tester.get(f"/api/apk/{uuid.uuid4()}").status_code == 404


def test_the_list_across_targets_names_each_apps_target(tester, make_app, make_project):
    project = make_project(status=ProjectStatus.ACTIVE)
    shop = make_app(project=project, package="com.example.app")
    admin = make_app(project=project, package="com.example.admin")
    a = upload(tester, shop, build(package="com.example.app")).json()
    b2 = upload(tester, admin, build(package="com.example.admin")).json()

    listed = tester.get("/api/apk").json()
    assert [x["id"] for x in listed] == [b2["id"], a["id"]]  # newest first
    assert [x["target_hostname"] for x in listed] == ["com.example.admin", "com.example.app"]
    assert listed[0]["target_label"] == "Example"
    assert listed[0]["project_name"] == project.name
    assert "report" not in listed[0]
    # The same three fields come with a single analysis.
    assert tester.get(f"/api/apk/{a['id']}").json()["target_hostname"] == "com.example.app"


# ── What is refused ──────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("data", "status", "says"),
    [
        (b"", 400, "empty"),
        (b"MZ\x90\x00 not an apk at all", 422, "not a ZIP"),
        (b.string_pool(["x"]), 422, "not a ZIP"),
    ],
)
def test_a_file_that_is_not_an_apk_is_refused(tester, db, make_app, data, status, says):
    target = make_app()
    r = upload(tester, target, data)
    assert r.status_code == status and says in r.json()["detail"]
    assert db.scalar(select(ApkAnalysis)) is None
    assert apk_findings(db, target) == {}


def test_an_oversized_upload_is_refused(tester, make_app, monkeypatch):
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "apk_max_mb", 1)
    r = upload(tester, make_app(), b"PK" + b"\x00" * (1024 * 1024 + 10))
    assert r.status_code == 413 and "1 MB" in r.json()["detail"]


def test_a_third_analysis_at_once_is_turned_away(tester, make_app):
    from app.routers import apk as apk_router

    target = make_app()
    held = [apk_router._SLOTS.acquire(blocking=False) for _ in range(apk_router.MAX_CONCURRENT)]
    try:
        assert all(held)
        r = upload(tester, target, build())
        assert r.status_code == 429
    finally:
        for _ in held:
            apk_router._SLOTS.release()
    assert upload(tester, target, build()).status_code == 201  # the slot came back


def test_a_failed_analysis_gives_its_slot_back(tester, make_app):
    from app.routers import apk as apk_router

    target = make_app()
    for _ in range(apk_router.MAX_CONCURRENT + 2):
        assert upload(tester, target, b"not a zip").status_code == 422
    assert upload(tester, target, build()).status_code == 201


# ── An APK sent in pieces ────────────────────────────────────────────────────


@pytest.fixture(autouse=True)
def _staging_dir(tmp_path, monkeypatch):
    """Uploads in progress are kept under the test's own directory."""
    from app.apk import staging

    root = tmp_path / "apk-uploads"
    root.mkdir()
    monkeypatch.setattr(staging, "root", lambda: str(root))
    return root


def begin(client, data: bytes, filename: str = "app-release.apk"):
    return client.post("/api/apk/uploads", json={"filename": filename, "size": len(data)})


def piece(client, upload_id: str, offset: int, data: bytes):
    return client.put(
        f"/api/apk/uploads/{upload_id}",
        params={"offset": offset},
        content=data,
        headers={"content-type": "application/octet-stream"},
    )


def send_in_pieces(client, data: bytes, size: int = 700, filename: str = "app-release.apk") -> str:
    """Send ``data`` as the web app does; returns the finished upload's id."""
    r = begin(client, data, filename)
    assert r.status_code == 201, r.text
    upload_id = r.json()["id"]
    for offset in range(0, len(data), size):
        r = piece(client, upload_id, offset, data[offset : offset + size])
        assert r.status_code == 200, r.text
    assert r.json()["received"] == len(data)
    return upload_id


def test_an_apk_sent_in_pieces_is_analysed_like_one_sent_whole(tester, db, make_app, _staging_dir):
    data = build(secret=True)
    whole = upload(tester, make_app(package="com.example.app"), data).json()

    target = make_app(project=None, package="com.example.app")
    upload_id = send_in_pieces(tester, data, filename="shop-2.apk")
    assert len(list(_staging_dir.iterdir())) == 2  # the bytes, and whose they are
    r = tester.post(f"/api/targets/{target.id}/apk", data={"upload": upload_id})
    assert r.status_code == 201, r.text
    body = r.json()
    assert (body["sha256"], body["size"]) == (whole["sha256"], len(data))
    assert body["filename"] == "shop-2.apk"
    assert body["findings_total"] == whole["findings_total"] > 0
    # The file is not kept, and the upload cannot be analysed twice.
    assert list(_staging_dir.iterdir()) == []
    again = tester.post(f"/api/targets/{target.id}/apk", data={"upload": upload_id})
    assert again.status_code == 404


def test_an_apk_sent_in_pieces_adds_the_app_to_a_project(lead, db, make_project):
    project = make_project(status=ProjectStatus.ACTIVE)
    upload_id = send_in_pieces(lead, build())
    r = lead.post(f"/api/projects/{project.id}/apk", data={"upload": upload_id})
    assert r.status_code == 201, r.text
    target = db.scalar(select(Target).where(Target.project_id == project.id))
    assert target.type == TargetType.MOBILE_APP and target.hostname == "com.example.app"


def test_an_upload_too_large_is_refused_before_anything_is_sent(tester, monkeypatch, _staging_dir):
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "apk_max_mb", 1)
    r = tester.post("/api/apk/uploads", json={"filename": "big.apk", "size": 1024 * 1024 + 1})
    assert r.status_code == 413 and "1 MB" in r.json()["detail"]
    assert list(_staging_dir.iterdir()) == []
    assert tester.post("/api/apk/uploads", json={"filename": "x.apk", "size": 0}).status_code == 422


def test_a_piece_must_start_where_the_upload_ends(tester, make_app):
    data = build()
    upload_id = begin(tester, data).json()["id"]
    assert piece(tester, upload_id, 0, data[:500]).json()["received"] == 500
    # The same piece again (its answer was lost): told where the upload is…
    r = piece(tester, upload_id, 0, data[:500])
    assert r.status_code == 409 and r.json()["detail"]["received"] == 500
    # …and a piece that skips ahead is refused the same way.
    assert piece(tester, upload_id, 900, data[900:]).status_code == 409
    # Carrying on from there finishes it.
    assert piece(tester, upload_id, 500, data[500:]).json()["received"] == len(data)
    r = tester.post(f"/api/targets/{make_app().id}/apk", data={"upload": upload_id})
    assert r.status_code == 201, r.text


def test_an_upload_takes_no_more_than_it_declared(tester, monkeypatch):
    from app.apk import staging

    upload_id = begin(tester, b"x" * 100).json()["id"]
    r = piece(tester, upload_id, 0, b"x" * 101)
    assert r.status_code == 413 and "100 bytes" in r.json()["detail"]
    assert piece(tester, upload_id, 0, b"").status_code == 400
    # One request carries one piece, not the whole file.
    monkeypatch.setattr(staging, "MAX_CHUNK_BYTES", 50)
    r = piece(tester, upload_id, 0, b"x" * 51)
    assert r.status_code == 413 and "One piece" in r.json()["detail"]


def test_an_unfinished_upload_is_not_analysed_and_stays(tester, make_app):
    data = build()
    target = make_app()
    upload_id = begin(tester, data).json()["id"]
    piece(tester, upload_id, 0, data[:300])
    r = tester.post(f"/api/targets/{target.id}/apk", data={"upload": upload_id})
    assert r.status_code == 409 and f"300 of {len(data)} bytes" in r.json()["detail"]
    assert piece(tester, upload_id, 300, data[300:]).status_code == 200
    assert (
        tester.post(f"/api/targets/{target.id}/apk", data={"upload": upload_id}).status_code == 201
    )


def test_the_apk_is_a_file_or_an_upload_not_both_or_neither(tester, make_app):
    target = make_app()
    upload_id = send_in_pieces(tester, build())
    r = tester.post(f"/api/targets/{target.id}/apk")
    assert r.status_code == 422 and "one of the two" in r.json()["detail"]
    r = tester.post(
        f"/api/targets/{target.id}/apk", files=_file(build()), data={"upload": upload_id}
    )
    assert r.status_code == 422
    r = tester.post(f"/api/targets/{target.id}/apk", data={"upload": "../../etc/passwd"})
    assert r.status_code == 404


def test_a_busy_analyser_leaves_the_upload_to_be_tried_again(tester, make_app):
    from app.routers import apk as apk_router

    target = make_app()
    upload_id = send_in_pieces(tester, build())
    held = [apk_router._SLOTS.acquire(blocking=False) for _ in range(apk_router.MAX_CONCURRENT)]
    try:
        r = tester.post(f"/api/targets/{target.id}/apk", data={"upload": upload_id})
        assert r.status_code == 429
    finally:
        for _ in held:
            apk_router._SLOTS.release()
    r = tester.post(f"/api/targets/{target.id}/apk", data={"upload": upload_id})
    assert r.status_code == 201, r.text  # without sending the file again


def test_an_upload_that_is_not_an_apk_is_refused_and_removed(tester, make_app, _staging_dir):
    upload_id = send_in_pieces(tester, b"MZ\x90\x00 not an apk at all")
    r = tester.post(f"/api/targets/{make_app().id}/apk", data={"upload": upload_id})
    assert r.status_code == 422 and "not a ZIP" in r.json()["detail"]
    assert list(_staging_dir.iterdir()) == []


def test_an_upload_can_be_cancelled(tester, _staging_dir):
    upload_id = send_in_pieces(tester, build())
    assert tester.delete(f"/api/apk/uploads/{upload_id}").status_code == 204
    assert list(_staging_dir.iterdir()) == []
    assert tester.delete(f"/api/apk/uploads/{upload_id}").status_code == 404


def test_an_upload_belongs_to_whoever_started_it(make_user, login, make_app):
    target = make_app()
    data = build()
    first = login(make_user(Role.TESTER, email="first@example.test"))
    upload_id = begin(first, data).json()["id"]
    piece(first, upload_id, 0, data[:300])
    first.post("/api/auth/logout")

    second = login(make_user(Role.TESTER, email="second@example.test"))
    assert piece(second, upload_id, 300, data[300:]).status_code == 404
    assert second.delete(f"/api/apk/uploads/{upload_id}").status_code == 404
    r = second.post(f"/api/targets/{target.id}/apk", data={"upload": upload_id})
    assert r.status_code == 404
    second.post("/api/auth/logout")

    dev = login(make_user(Role.DEVELOPER))  # may read analyses, may not upload
    assert begin(dev, data).status_code == 403
    dev.post("/api/auth/logout")
    assert begin(dev, data).status_code == 401


def test_abandoned_uploads_are_removed_and_one_user_holds_only_a_few(_staging_dir):
    import os
    import time

    from app.apk import staging

    old = staging.begin("user-1", "old.apk", 10)
    staging.append(old, 0, b"12345")
    stale = time.time() - staging.MAX_IDLE_SECONDS - 60
    os.utime(old.path, (stale, stale))
    (_staging_dir / "stray.part").write_bytes(b"x")
    os.utime(_staging_dir / "stray.part", (stale, stale))

    kept = [staging.begin("user-1", f"{n}.apk", 10) for n in range(staging.MAX_OPEN_PER_USER + 1)]
    other = staging.begin("user-2", "theirs.apk", 10)
    with pytest.raises(staging.UploadNotFound):
        staging.get(old.id, "user-1")  # not added to for an hour
    assert not (_staging_dir / "stray.part").exists()
    with pytest.raises(staging.UploadNotFound):
        staging.get(kept[0].id, "user-1")  # the oldest made way for the newest
    assert [staging.get(u.id, "user-1").filename for u in kept[1:]] == ["1.apk", "2.apk", "3.apk"]
    assert staging.get(other.id, "user-2").received == 0


# ── Who may ──────────────────────────────────────────────────────────────────


def test_a_developer_can_read_analyses_but_not_upload(make_user, login, make_app, client):
    target = make_app()
    tester = login(make_user(Role.TESTER))
    analysis = upload(tester, target, build()).json()
    tester.post("/api/auth/logout")

    dev = login(make_user(Role.DEVELOPER))
    assert upload(dev, target, build()).status_code == 403
    assert dev.get(f"/api/targets/{target.id}/apk").status_code == 200
    assert dev.get(f"/api/apk/{analysis['id']}").status_code == 200
    assert dev.get(f"/api/apk/{analysis['id']}/findings").status_code == 200


def test_another_organizations_analysis_is_not_found(make_user, login, make_app, db):
    target = make_app()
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


def test_a_client_viewer_reads_the_findings_but_not_the_analysis(make_user, login, make_app, org):
    target = make_app()
    tester = login(make_user(Role.TESTER))
    analysis = upload(tester, target, build()).json()
    tester.post("/api/auth/logout")

    viewer = login(make_user(Role.CLIENT_VIEWER, organization_id=org.id))
    assert viewer.get(f"/api/apk/{analysis['id']}").status_code == 403
    assert viewer.get("/api/apk").status_code == 403
    assert viewer.get(f"/api/apk/{analysis['id']}/findings").status_code == 200
    assert upload(viewer, target, build()).status_code == 403


def test_upload_needs_a_session(client, make_app):
    assert upload(client, make_app(), build()).status_code == 401


# ── The next build ───────────────────────────────────────────────────────────


def test_the_same_build_again_duplicates_nothing(tester, db, make_app):
    target = make_app()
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


def test_a_fixed_build_lists_what_is_gone_and_closes_nothing(tester, db, make_app):
    target = make_app()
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


def test_a_finding_closed_as_fixed_that_is_back_is_reopened(tester, db, make_app):
    target = make_app()
    upload(tester, target, build())
    f = apk_findings(db, target)["debuggable"]
    f.status = FindingStatus.CLOSED
    db.commit()

    again = upload(tester, target, build(version="1.0.1", code=2)).json()
    assert again["findings_reopened"] == 1
    assert [x["title"] for x in again["summary"]["reopened"]] == ["Android app is debuggable"]
    assert apk_findings(db, target)["debuggable"].status == FindingStatus.REOPENED


def test_a_human_confirmed_severity_survives_the_next_build(tester, db, make_app):
    target = make_app()
    upload(tester, target, build())
    f = apk_findings(db, target)["debuggable"]
    f.severity = Severity.LOW
    f.severity_confirmed = True
    db.commit()
    upload(tester, target, build(version="1.0.1", code=2))
    assert apk_findings(db, target)["debuggable"].severity == Severity.LOW


def test_another_apps_build_is_refused_on_this_apps_target(tester, db, make_app):
    target = make_app(package="com.example.app")
    r = upload(tester, target, build(package="com.example.admin"))
    assert r.status_code == 422
    assert "com.example.admin, not com.example.app" in r.json()["detail"]
    assert db.scalar(select(ApkAnalysis)) is None


def test_an_incomplete_check_does_not_make_its_findings_look_fixed(
    tester, db, make_app, monkeypatch
):
    from app.routers import apk as apk_router

    target = make_app()
    upload(tester, target, build(secret=True))

    real = apk_router.apk_engine.analyze

    def limited(path, **kw):
        # The asset that holds the key is too large to read this time.
        return real(
            path,
            target_hosts=kw["target_hosts"],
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


def test_remediation_is_the_apk_checks_own_advice(tester, db, make_app):
    target = make_app()
    upload(tester, target, build())
    f = apk_findings(db, target)["debuggable"]
    r = tester.get(f"/api/findings/{f.id}/remediation")
    assert r.status_code == 200, r.text
    advice = r.json()
    assert advice["source"] == "engine"
    assert "release build" in advice["permanent_fix"]
    assert any("developer.android.com" in ref for ref in advice["references"])


def test_an_apk_finding_cannot_be_retested_over_the_network(make_user, login, db, make_app):
    target = make_app()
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


def test_reports_follow_the_latest_build(tester, db, make_app):
    from app.models import Project, User
    from app.reporting.dataset import build_dataset

    target = make_app()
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
    # The app's builds stand where another target's scans would.
    (row,) = data["coverage"]["targets"]
    assert (row["hostname"], row["scans"], row["latest_profile"]) == ("com.example.app", 2, "apk")
    assert row["latest_checks"] == 6 and row["last_scan_at"]
    assert data["coverage"]["last_scan_at"] == row["last_scan_at"]


def test_deleting_the_target_removes_its_analyses(make_user, login, db, make_app):
    target = make_app()
    lead = login(make_user(Role.LEAD, email="lead3@example.test"))
    assert upload(lead, target, build()).status_code == 201
    r = lead.delete(f"/api/targets/{target.id}")
    assert r.status_code == 204, r.text
    assert db.scalar(select(ApkAnalysis)) is None
    assert db.scalar(select(Finding)) is None
    entry = db.scalar(select(AuditLog).where(AuditLog.action == "target.delete"))
    assert entry.details["removed"]["apk_analyses"] == 1


def test_false_positive_memory_applies_to_apk_findings(
    make_user, login, db, make_app, make_project
):
    from app import suppressions

    admin = make_user(Role.ADMIN, email="adm@example.test")
    lead = login(make_user(Role.LEAD, email="lead4@example.test"))
    first = make_app(project=make_project(status=ProjectStatus.ACTIVE))
    upload(lead, first, build(debuggable=False))
    f = apk_findings(db, first)["exported:service:com.example.app.Sync"]
    suppressions.create_rule(db, f, admin, reason="the sync service is public by design")
    db.commit()

    # The same app in another project of the same organization.
    second = make_app(project=make_project(status=ProjectStatus.ACTIVE))
    upload(lead, second, build(debuggable=False))
    again = apk_findings(db, second)["exported:service:com.example.app.Sync"]
    assert again.status == FindingStatus.FALSE_POSITIVE
    assert again.suppressed_by_rule_id is not None


# ── A mobile app is a target ─────────────────────────────────────────────────


@pytest.fixture
def lead(make_user, login):
    return login(make_user(Role.LEAD, email="lead-app@example.test"))


def test_adding_an_apk_to_a_project_creates_the_apps_target(lead, db, make_project):
    project = make_project(status=ProjectStatus.ACTIVE)
    r = add_app(lead, project, build(package="com.acme.shop"))
    assert r.status_code == 201, r.text
    body = r.json()
    target = db.get(Target, uuid.UUID(body["target_id"]))
    assert target.type == TargetType.MOBILE_APP
    assert (target.project_id, target.hostname) == (project.id, "com.acme.shop")
    assert target.base_url == "android://com.acme.shop"
    assert target.label == "Example"  # the app's own label
    assert body["target_hostname"] == "com.acme.shop"
    assert set(apk_findings(db, target)) == {"debuggable", "exported:service:com.acme.shop.Sync"}

    created = db.scalar(select(AuditLog).where(AuditLog.action == "target.create"))
    assert created.target_id == target.id
    assert created.details == {
        "base_url": "android://com.acme.shop",
        "type": "mobile_app",
        "from": "apk",
    }
    assert db.scalar(select(AuditLog).where(AuditLog.action == "apk.analyze")) is not None


def test_the_next_build_added_to_the_project_goes_to_the_same_target(lead, db, make_project):
    project = make_project(status=ProjectStatus.ACTIVE)
    first = add_app(lead, project, build(version="1.0.0", code=1)).json()
    second = add_app(lead, project, build(version="1.1.0", code=2, debuggable=False)).json()
    assert second["target_id"] == first["target_id"]
    assert second["summary"]["previous_version_name"] == "1.0.0"
    assert second["summary"]["counts"]["no_longer_observed"] == 1
    targets = db.scalars(select(Target).where(Target.project_id == project.id)).all()
    assert len(targets) == 1


def test_two_apps_in_one_project_are_two_targets(lead, db, make_project):
    project = make_project(status=ProjectStatus.ACTIVE)
    shop = add_app(lead, project, build(package="com.acme.shop")).json()
    admin = add_app(lead, project, build(package="com.acme.admin", debuggable=False)).json()
    assert shop["target_id"] != admin["target_id"]
    assert admin["summary"] is None  # the first build of *this* app
    # The second app not being debuggable says nothing about the first.
    rows = lead.get(f"/api/projects/{project.id}/findings").json()
    assert {r["target_hostname"] for r in rows} == {"com.acme.shop", "com.acme.admin"}
    assert all(r["in_latest_scan"] for r in rows)


def test_a_tester_adds_builds_but_not_a_new_app(make_user, login, db, make_project, make_app):
    project = make_project(status=ProjectStatus.ACTIVE)
    existing = make_app(project=project, package="com.example.app")
    tester = login(make_user(Role.TESTER))
    # The app is already a target: a build for it is scans:run.
    r = add_app(tester, project, build(package="com.example.app"))
    assert r.status_code == 201 and r.json()["target_id"] == str(existing.id)
    # A new app would be a new target: targets:manage.
    r = add_app(tester, project, build(package="com.example.other"))
    assert r.status_code == 403 and "targets:manage" in r.json()["detail"]
    assert db.scalar(select(Target).where(Target.hostname == "com.example.other")) is None


def test_an_app_cannot_be_added_to_a_closed_project(lead, db, make_project):
    project = make_project(status=ProjectStatus.ACTIVE)
    project.status = ProjectStatus.CLOSED
    db.commit()
    r = add_app(lead, project, build())
    assert r.status_code == 409 and "closed project" in r.json()["detail"]


def test_a_package_that_is_not_an_application_id_is_refused(lead, db, make_project):
    project = make_project(status=ProjectStatus.ACTIVE)
    for package in ("nodots", "com.example/../../etc", "com.exa mple.app", "com." + "a" * 300):
        r = add_app(lead, project, build(package=package))
        assert r.status_code == 422, package
        assert "not a valid Android application id" in r.json()["detail"]
    assert db.scalar(select(Target)) is None


def test_an_apk_is_not_attached_to_a_web_target(lead, make_target):
    r = upload(lead, make_target(), build())
    assert r.status_code == 409 and "mobile app target of its own" in r.json()["detail"]


def test_the_projects_own_backends_are_recognised_in_the_app(lead, db, make_project, make_target):
    project = make_project(status=ProjectStatus.ACTIVE)
    make_target(project=project)  # https://api.example.test
    data = b.apk(
        b.manifest(components=[b.launcher_activity()]),
        dex_files=[b.dex(strings=["http://api.example.test/v1/login"])],
    )
    body = add_app(lead, project, data).json()
    target = db.get(Target, uuid.UUID(body["target_id"]))
    f = apk_findings(db, target)["cleartext_urls"]
    assert f.severity == Severity.MEDIUM
    assert "this project's own targets (api.example.test)" in f.description


def test_a_mobile_app_target_is_never_scanned_or_verified(lead, db, make_app):
    target = make_app()
    gate = lead.get(f"/api/targets/{target.id}/gate").json()
    assert gate["actionable"] is False
    assert gate["reasons"] == [
        "A mobile app is analysed from its APK; it is not scanned over the network"
    ]
    row = lead.get(f"/api/targets/{target.id}").json()
    assert row["type"] == "mobile_app" and row["actionable"] is False

    not_for_apps = [
        ("post", f"/api/targets/{target.id}/verify/dns", None),
        ("post", f"/api/targets/{target.id}/verify/well-known", None),
        ("post", f"/api/targets/{target.id}/ready", None),
        ("put", f"/api/targets/{target.id}/scan-settings", {"excluded_paths": ["/x"]}),
        ("put", f"/api/targets/{target.id}/auth", {"kind": "none"}),
        ("post", f"/api/targets/{target.id}/preflight", None),
    ]
    for method, path, body in not_for_apps:
        r = (
            getattr(lead, method)(path, json=body)
            if body is not None
            else getattr(lead, method)(path)
        )
        assert r.status_code == 409, (path, r.status_code, r.text)
    letter = {"file": ("letter.pdf", io.BytesIO(b"%PDF-1.4 letter"), "application/pdf")}
    assert lead.put(f"/api/targets/{target.id}/verify/letter", files=letter).status_code == 409
    scan = lead.post(f"/api/targets/{target.id}/scans", json={"profile": "quick"})
    assert scan.status_code == 409, scan.text
    spec = lead.post(
        f"/api/targets/{target.id}/specs/text", json={"filename": "s.md", "content": "GET /a - x"}
    )
    assert spec.status_code == 409, spec.text
    db.expire_all()
    assert db.get(Target, target.id).verification_status.value == "unverified"


def test_a_mobile_app_is_not_made_from_an_address_or_a_type_change(
    lead, make_project, make_target, make_app
):
    project = make_project(status=ProjectStatus.ACTIVE)
    r = lead.post(
        f"/api/projects/{project.id}/targets",
        json={"type": "mobile_app", "base_url": "https://app.example.test", "label": ""},
    )
    assert r.status_code == 422 and "uploading its APK" in r.json()["detail"]
    r = lead.post(
        f"/api/projects/{project.id}/targets/bulk",
        json={"type": "mobile_app", "default_scheme": "https", "lines": ["a.example.test"]},
    )
    assert r.status_code == 422
    web = make_target(project=project)
    assert lead.patch(f"/api/targets/{web.id}", json={"type": "mobile_app"}).status_code == 422
    app = make_app(project=project)
    assert lead.patch(f"/api/targets/{app.id}", json={"type": "web_app"}).status_code == 409
    # Its label can still be edited.
    assert lead.patch(f"/api/targets/{app.id}", json={"label": "Shop"}).status_code == 200


def test_the_projects_target_list_shows_an_apps_last_analysis(lead, make_project):
    project = make_project(status=ProjectStatus.ACTIVE)
    add_app(lead, project, build())
    (row,) = lead.get(f"/api/projects/{project.id}/targets").json()
    assert row["type"] == "mobile_app" and row["hostname"] == "com.example.app"
    assert row["last_scan_status"] == "completed" and row["last_scan_at"]
    assert row["open_findings"]["high"] == 1 and row["open_findings"]["medium"] == 1


# ── Rules an admin can edit ──────────────────────────────────────────────────


@pytest.fixture
def admin(make_user, login):
    return login(make_user(Role.ADMIN, email="admin-rules@example.test"))


def _rules(client) -> dict:
    r = client.get("/api/system/apk-rules")
    assert r.status_code == 200, r.text
    return {x["id"]: x for x in r.json()}


def test_the_rules_are_listed_with_their_built_in_classification(admin):
    listed = _rules(admin)
    assert len(listed) >= 30
    assert listed["debuggable"] == {
        "id": "debuggable",
        "check": "apk_manifest",
        "title": "App is debuggable",
        "cwe": "CWE-489",
        "owasp": "M8:2024",
        "enabled": True,
        "default_cwe": "CWE-489",
        "default_owasp": "M8:2024",
        "origin": "builtin",
    }
    assert listed["secret:stripe_secret_key"]["check"] == "apk_secrets"


def test_changing_a_rules_cwe_keeps_the_finding_and_its_history(admin, db, make_app):
    target = make_app()
    upload(admin, target, build())
    before = apk_findings(db, target)["debuggable"]
    before.status = FindingStatus.CONFIRMED
    before.triage_note = "confirmed on the release build"
    db.commit()
    old_fingerprint = before.fingerprint

    r = admin.put("/api/system/apk-rules/debuggable", json={"cwe": "cwe-215", "owasp": "M7:2024"})
    assert r.status_code == 200, r.text
    assert r.json() == {**_rules(admin)["debuggable"]}
    assert (r.json()["cwe"], r.json()["owasp"], r.json()["origin"]) == (
        "CWE-215",
        "M7:2024",
        "overridden",
    )

    again = upload(admin, target, build(version="1.0.1", code=2)).json()
    assert (again["findings_total"], again["findings_new"]) == (2, 0)  # no duplicate
    after = apk_findings(db, target)["debuggable"]
    assert after.id == before.id
    assert (after.cwe, after.owasp_category) == ("CWE-215", "M7:2024")
    assert after.fingerprint != old_fingerprint
    assert (after.status, after.triage_note) == (
        FindingStatus.CONFIRMED,
        "confirmed on the release build",
    )
    assert len(db.scalars(select(Finding).where(Finding.target_id == target.id)).all()) == 2


def test_a_rule_can_be_switched_off_and_reset(admin, db, make_app):
    target = make_app()
    r = admin.put("/api/system/apk-rules/exported", json={"enabled": False})
    assert (r.json()["enabled"], r.json()["origin"]) == (False, "disabled")
    upload(admin, target, build())
    assert set(apk_findings(db, target)) == {"debuggable"}

    r = admin.delete("/api/system/apk-rules/exported")
    assert r.status_code == 200 and r.json()["origin"] == "builtin"
    upload(admin, target, build(version="1.0.1", code=2))
    assert set(apk_findings(db, target)) == {"debuggable", "exported:service:com.example.app.Sync"}


def test_only_an_admin_edits_rules_and_bad_values_are_refused(admin, make_user, login):
    assert admin.put("/api/system/apk-rules/no_such_rule", json={"cwe": "CWE-1"}).status_code == 404
    assert admin.delete("/api/system/apk-rules/no_such_rule").status_code == 404
    for bad in ({"cwe": "489"}, {"cwe": "CWE-12345678"}, {"owasp": "<b>"}):
        r = admin.put("/api/system/apk-rules/debuggable", json=bad)
        assert r.status_code == 422, (bad, r.text)
    assert _rules(admin)["debuggable"]["origin"] == "builtin"
    admin.post("/api/auth/logout")

    tester = login(make_user(Role.TESTER))
    assert tester.get("/api/system/apk-rules").status_code == 200  # who runs analyses can read
    assert (
        tester.put("/api/system/apk-rules/debuggable", json={"cwe": "CWE-215"}).status_code == 403
    )
    assert tester.delete("/api/system/apk-rules/debuggable").status_code == 403


def test_a_rule_change_is_audited_and_versioned_and_survives_other_settings(admin, db):
    admin.put("/api/system/apk-rules/weak_cipher", json={"cwe": "CWE-326"})
    entry = db.scalar(select(AuditLog).where(AuditLog.action == "scan_settings.apk_rule"))
    assert entry.details == {
        "rule": "weak_cipher",
        "changed": {"cwe": {"from": "CWE-327", "to": "CWE-326"}},
    }
    # Setting it to what it already is changes nothing, and says nothing.
    admin.put("/api/system/apk-rules/weak_cipher", json={"cwe": "CWE-326"})
    audited = db.scalars(select(AuditLog).where(AuditLog.action == "scan_settings.apk_rule")).all()
    assert len(audited) == 1

    versions = admin.get("/api/system/scan-config/history").json()
    assert versions[0]["action"] == "scan_settings.apk_rule"

    # Saving or resetting the engine settings leaves the rules as they are.
    current = admin.get("/api/system/scan-settings").json()["settings"]
    assert current["apk_rules"] == {
        "weak_cipher": {"cwe": "CWE-326", "owasp": None, "enabled": True}
    }
    engine_only = {k: v for k, v in current.items() if k != "apk_rules"}
    assert (
        admin.put("/api/system/scan-settings", json={**engine_only, "rate_active": 3}).status_code
        == 200
    )
    assert _rules(admin)["weak_cipher"]["cwe"] == "CWE-326"
    assert admin.delete("/api/system/scan-settings").status_code == 200
    assert _rules(admin)["weak_cipher"]["cwe"] == "CWE-326"

    # They travel with the configuration export, and an import puts them back.
    exported = admin.get("/api/system/scan-config/export").json()
    assert exported["settings"]["apk_rules"]["weak_cipher"]["cwe"] == "CWE-326"
    admin.delete("/api/system/apk-rules/weak_cipher")
    assert _rules(admin)["weak_cipher"]["cwe"] == "CWE-327"
    r = admin.post("/api/system/scan-config/import", json=exported)
    assert r.status_code == 200, r.text
    assert _rules(admin)["weak_cipher"]["cwe"] == "CWE-326"


# ── Known CVEs in bundled libraries ──────────────────────────────────────────

OKHTTP_CVE = {
    "product": "okhttp",
    "cve": "CVE-2099-1001",
    "severity": "high",
    "cwe": "CWE-295",
    "cvss": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "summary": "Certificates are not checked against the host name in some cases.",
    "version_end_excluding": "4.9.2",
}


def with_okhttp(version: str, **kw) -> bytes:
    return b.apk(
        b.manifest(components=[b.launcher_activity()], **kw),
        dex_files=[b.dex(strings=[f"okhttp/{version}"])],
    )


@pytest.fixture
def feed(monkeypatch):
    """Import (or remove) a CVE feed, as an offline bundle would."""
    from app.routers import apk as apk_router
    from app.scanning.cve_feed import CveFeed

    def _set(entries: list[dict] | None):
        loaded = CveFeed(entries) if entries is not None else None
        monkeypatch.setattr(apk_router.cve_feed, "load_active", lambda db: loaded)

    return _set


def test_a_bundled_library_with_a_known_cve_is_a_finding(tester, db, make_app, feed):
    feed([OKHTTP_CVE])
    target = make_app()
    body = upload(tester, target, with_okhttp("4.9.0")).json()
    assert body["checks"]["apk_components"] == {
        "findings": 1,
        "complete": True,
        "detail": "",
        "notes": [],
    }
    assert {"name": "OkHttp", "version": "4.9.0", "source": "classes.dex"} in body["report"][
        "libraries"
    ]
    (f,) = apk_findings(db, target).values()
    assert f.title == "Known-vulnerable library: OkHttp 4.9.0 (CVE-2099-1001)"
    assert (f.cve, f.cwe, f.severity) == ("CVE-2099-1001", "CWE-295", Severity.HIGH)
    assert (f.test_class, f.engine, f.owasp_category) == (
        "apk_components",
        ScanEngine.APK,
        "M2:2024",
    )
    assert f.endpoint == "apk://com.example.app/libraries"
    assert "4.9.2 is the first that is not affected" in f.remediation
    # The advice is the check's own, not the web "upgrade this server" playbook.
    advice = tester.get(f"/api/findings/{f.id}/remediation").json()
    assert advice["source"] == "engine" and "Upgrade OkHttp" in advice["permanent_fix"]


def test_upgrading_the_library_shows_the_cve_as_gone(tester, db, make_app, feed):
    feed([OKHTTP_CVE])
    target = make_app()
    upload(tester, target, with_okhttp("4.9.0", version_name="1.0.0"))
    fixed = upload(
        tester, target, with_okhttp("4.9.2", version_name="1.1.0", version_code=2)
    ).json()
    assert fixed["findings_total"] == 0
    assert [x["title"] for x in fixed["summary"]["no_longer_observed"]] == [
        "Known-vulnerable library: OkHttp 4.9.0 (CVE-2099-1001)"
    ]
    (row,) = tester.get(f"/api/targets/{target.id}/findings").json()
    assert row["in_latest_scan"] is False


def test_a_new_cve_arrives_with_a_newer_feed_not_with_new_code(tester, db, make_app, feed):
    target = make_app()
    feed([])  # a feed that knows nothing about this library yet
    assert upload(tester, target, with_okhttp("4.9.0")).json()["findings_total"] == 0
    feed([OKHTTP_CVE])  # the next bundle import carries the new CVE
    again = upload(tester, target, with_okhttp("4.9.0")).json()
    assert (again["findings_total"], again["findings_new"]) == (1, 1)
    assert apk_findings(db, target).popitem()[1].cve == "CVE-2099-1001"


def test_without_a_feed_the_check_is_skipped_and_nothing_looks_fixed(tester, db, make_app, feed):
    feed([OKHTTP_CVE])
    target = make_app()
    upload(tester, target, with_okhttp("4.9.0"))
    feed(None)  # the bundle was removed
    second = upload(
        tester, target, with_okhttp("4.9.0", version_name="1.0.1", version_code=2)
    ).json()
    check = second["checks"]["apk_components"]
    assert check["skipped"] is True and check["complete"] is True
    assert "No CVE feed is imported" in check["notes"][0]
    assert second["partial_reason"] == ""  # skipped is not a failure
    counts = second["summary"]["counts"]
    assert (counts["no_longer_observed"], counts["not_checked"]) == (0, 1)
    (row,) = tester.get(f"/api/targets/{target.id}/findings").json()
    assert row["in_latest_scan"] is True


def test_an_imported_cve_bundle_is_what_the_apk_is_matched_against(make_user, login, db, make_app):
    """No stand-in for the feed: a signed bundle is imported, as an admin does
    under Licensing & Offline, and the next upload is checked against it."""
    import json
    import os
    import tempfile

    from app.offline import bundle as bundle_mod
    from app.offline import service as offline
    from tests.test_cve_feed import _dev_signer

    admin = make_user(Role.ADMIN, email="bundle-admin@example.test")
    with tempfile.TemporaryDirectory() as tmp:
        feed_path = os.path.join(tmp, "nvd.json")
        with open(feed_path, "w") as fh:
            json.dump({"vulnerabilities": [OKHTTP_CVE]}, fh)
        out = os.path.join(tmp, "bundle.riftbundle")
        bundle_mod.pack({"nvd_cve": feed_path}, "2099.01.01", _dev_signer(), out)
        with open(out, "rb") as fh:
            offline.import_bundle(db, fh.read(), admin)
        db.commit()

    target = make_app()
    body = upload(login(admin), target, with_okhttp("4.9.0")).json()
    assert "skipped" not in body["checks"]["apk_components"]
    assert [f.cve for f in apk_findings(db, target).values()] == ["CVE-2099-1001"]
