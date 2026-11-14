"""Licensing: editions, features and limits (docs/licensing.md).

Most of the suite runs as Enterprise without a license (conftest). Tests here
take the ``community`` fixture to see what a real install gets.
"""

import importlib
import io
import pkgutil
import tempfile
import uuid
from datetime import UTC, date, datetime, timedelta

import pytest
from fastapi.routing import APIRoute
from sqlalchemy import select

import app.routers as routers_pkg
from app import entitlements
from app.config import get_settings
from app.entitlements import Edition, Feature, Limit
from app.enums import ProjectStatus, ScanStatus, TargetAuthKind
from app.models import NotificationChannel, Scan, User
from app.offline import license as lic_mod
from app.offline import service as offline_service
from app.rbac import Role
from app.reporting.generate import watermark_docx, watermark_html
from tests.conftest import PASSWORD
from tests.test_offline import _days_pass, _dev_signer, _future, _make_bundle, _post_license


def _issue(
    *,
    edition: str | None = None,
    term: str = "subscription",
    limits: dict[str, int] | None = None,
    add_ons: tuple[str, ...] = (),
    instance: str | None = None,
    modules: tuple[str, ...] = (),
    cap: int = 0,
    expires: str | None = None,
    issued: str = "2026-01-01",
    updates_until: str | None = None,
) -> bytes:
    lic = lic_mod.License(
        license_id=f"RS-{uuid.uuid4().hex[:12].upper()}",
        org="Acme Corp",
        target_cap=cap,
        modules=list(modules),
        issued_at=issued,
        expires_at=expires or _future(365),
        edition=edition,
        term=term,
        limits=dict(limits or {}),
        add_ons=list(add_ons),
        instance=instance,
        updates_until=updates_until,
    )
    return lic_mod.issue(lic, _dev_signer())


def _install(client, **kw) -> dict:
    r = _post_license(client, _issue(**kw))
    assert r.status_code == 200, r.text
    return r.json()


def _refused(r, code: str, **expect) -> dict:
    assert r.status_code == 403, r.text
    detail = r.json()["detail"]
    assert detail["code"] == code, detail
    for key, value in expect.items():
        assert detail[key] == value, detail
    return detail


def _plan(client, target, **body):
    return client.post(
        f"/api/targets/{target.id}/scans",
        json={"profile": "quick", "intensity": "passive", **body},
    )


def _add_target(client, project, host: str):
    return client.post(
        f"/api/projects/{project.id}/targets",
        json={"type": "web_app", "base_url": f"https://{host}.example.test"},
    )


def _new_user(client, role: str, **extra):
    return client.post(
        "/api/users",
        json={
            "email": f"{uuid.uuid4().hex[:8]}@example.test",
            "name": "New",
            "role": role,
            "password": PASSWORD,
            **extra,
        },
    )


# ── The matrix ───────────────────────────────────────────────────────────────


def test_editions_nest_and_seats_are_the_roles_that_test() -> None:
    f = entitlements.EDITION_FEATURES
    assert f[Edition.COMMUNITY] < f[Edition.STANDARD] < f[Edition.PROFESSIONAL]
    assert f[Edition.PROFESSIONAL] < f[Edition.ENTERPRISE] == frozenset(Feature)
    assert entitlements.needed_edition(Feature.FOCUS) is Edition.PROFESSIONAL
    assert entitlements.needed_edition(Feature.SCAN_NUCLEI) is Edition.STANDARD
    assert entitlements.needed_edition(Feature.SCAN) is Edition.COMMUNITY
    assert {Role.ADMIN, Role.LEAD, Role.TESTER} == entitlements.SEAT_ROLES


def _mutating_routes() -> list[APIRoute]:
    routes = []
    for info in pkgutil.iter_modules(routers_pkg.__path__):
        module = importlib.import_module(f"app.routers.{info.name}")
        router = getattr(module, "router", None)
        for route in getattr(router, "routes", []):
            if isinstance(route, APIRoute) and route.methods & {"POST", "PUT", "PATCH", "DELETE"}:
                routes.append(route)
    return routes


def test_every_route_that_changes_state_has_a_license_decision() -> None:
    """A new route must say what it needs: a feature, a check in its handler
    (HANDLER_GATED), or nothing ever (ALWAYS_ON)."""
    seen = set()
    undecided, contradictory = [], []
    for route in _mutating_routes():
        declared = entitlements.route_features(route.dependant)
        for method in route.methods & {"POST", "PUT", "PATCH", "DELETE"}:
            key = (method, route.path)
            seen.add(key)
            listed = key in entitlements.ALWAYS_ON or key in entitlements.HANDLER_GATED
            if not declared and not listed:
                undecided.append(key)
            if declared and key in entitlements.ALWAYS_ON:
                contradictory.append(key)
    assert not undecided, f"no license decision: {sorted(undecided)}"
    assert not contradictory, f"gated but listed as always on: {sorted(contradictory)}"
    stale = (entitlements.ALWAYS_ON | entitlements.HANDLER_GATED) - seen
    assert not stale, f"listed but no such route: {sorted(stale)}"


# ── Community ────────────────────────────────────────────────────────────────


def test_without_a_license_the_install_is_community(client, make_user, login, community) -> None:
    login(make_user(Role.ADMIN))
    ent = client.get("/api/system/entitlements").json()
    assert ent["edition"] == "community" and ent["state"] == "unlicensed"
    assert ent["licensed"] is False
    assert ent["features"] == ["reports", "scan"]
    assert ent["limits"]["seats"] == {"used": 1, "max": 2}
    assert ent["limits"]["active_targets"] == {"used": 0, "max": 5}
    assert ent["watermark"] == entitlements.COMMUNITY_WATERMARK
    assert ent["needs"]["focus"] == "professional" and ent["needs"]["api_tokens"] == "standard"
    lic = client.get("/api/system/offline").json()["license"]
    assert lic["edition"] == "community" and lic["installed"] is False


def test_client_viewers_do_not_read_the_license(client, make_user, login, org, community) -> None:
    login(make_user(Role.CLIENT_VIEWER, organization_id=org.id))
    assert client.get("/api/system/entitlements").status_code == 403


def test_community_refuses_what_it_does_not_include(
    client, make_user, login, make_target, community
) -> None:
    login(make_user(Role.ADMIN))
    target = make_target(ready=True)
    assert _plan(client, target).status_code == 201  # a plain scan is Community
    _refused(_plan(client, target, use_nuclei=True), "feature", feature="scan.nuclei")
    _refused(_plan(client, target, use_zap=True), "feature", feature="scan.zap")
    _refused(
        _plan(client, target, profile="focus"), "feature", feature="focus", edition="professional"
    )
    _refused(client.post("/api/tokens", json={"name": "ci"}), "feature", feature="api_tokens")
    _refused(
        client.post(
            f"/api/targets/{target.id}/schedules",
            json={"name": "Nightly", "cadence": "daily", "time_of_day": "02:30"},
        ),
        "feature",
        feature="scan.schedules",
    )
    _refused(client.put(f"/api/targets/{target.id}/auth", json={}), "feature")
    _refused(client.post("/api/notifications/channels", json={}), "feature")
    _refused(client.put(f"/api/projects/{target.project_id}/tracker", json={}), "feature")
    _refused(
        client.post("/api/uploads", json={"kind": "apk", "filename": "a.apk", "size": 10}),
        "feature",
        feature="mobile",
    )


def test_limits_stop_additions_and_closed_projects_do_not_count(
    client, make_user, login, make_project, community
) -> None:
    login(make_user(Role.ADMIN))
    first = make_project(status=ProjectStatus.ACTIVE)
    for n in range(5):
        assert _add_target(client, first, f"h{n}").status_code == 201
    detail = _refused(_add_target(client, first, "h5"), "limit", limit="active_targets")
    assert detail["max"] == 5 and detail["used"] == 5
    # Closing the engagement frees its targets: it can never be reopened.
    assert client.post(f"/api/projects/{first.id}/close").status_code == 200
    second = make_project(status=ProjectStatus.ACTIVE)
    assert _add_target(client, second, "next").status_code == 201


def test_seats_count_the_roles_that_test(client, make_user, login, org, community) -> None:
    login(make_user(Role.ADMIN))  # seat 1 of 2
    assert _new_user(client, "Tester").status_code == 201  # seat 2
    _refused(_new_user(client, "Lead"), "limit", limit="seats", max=2, used=2)
    assert _new_user(client, "Developer").status_code == 201  # developers are free
    _refused(
        _new_user(client, "ClientViewer", organization_id=str(org.id)),
        "feature",
        feature="client_portal",
    )


def test_promotion_and_reactivation_take_a_seat(client, make_user, login, db, community) -> None:
    login(make_user(Role.ADMIN))
    tester = make_user(Role.TESTER)  # 2 of 2
    dev = make_user(Role.DEVELOPER)
    _refused(client.patch(f"/api/users/{dev.id}", json={"role": "Tester"}), "limit")
    assert client.patch(f"/api/users/{tester.id}", json={"is_active": False}).status_code == 200
    assert client.patch(f"/api/users/{dev.id}", json={"role": "Tester"}).status_code == 200
    _refused(client.patch(f"/api/users/{tester.id}", json={"is_active": True}), "limit")
    # A change that keeps a seat never counts as a new one.
    assert client.patch(f"/api/users/{dev.id}", json={"name": "Renamed"}).status_code == 200


def test_organizations_are_limited(client, make_user, login, org, community) -> None:
    login(make_user(Role.ADMIN))
    r = client.post("/api/organizations", json={"name": "Second client"})
    _refused(r, "limit", limit="organizations", max=1)


def test_bundles_need_updates_and_freeze_at_the_update_end(
    client, make_user, login, community
) -> None:
    login(make_user(Role.ADMIN))
    with (
        tempfile.TemporaryDirectory() as tmp,
        open(_make_bundle(tmp, "2026.10.27"), "rb") as fh,  # made 2026-10-27
    ):
        data = fh.read()

    def post():
        return client.post(
            "/api/system/bundles",
            files={"file": ("b.riftbundle", data, "application/octet-stream")},
        )

    _refused(post(), "feature", feature="content.updates")
    _install(client, edition="standard", updates_until="2026-10-01")
    detail = _refused(post(), "entitlement")
    assert "2026-10-01" in detail["message"]
    _install(client, edition="standard", updates_until="2026-12-31", issued="2026-02-01")
    assert post().status_code == 201


# ── Editions and terms ───────────────────────────────────────────────────────


def test_a_standard_license(client, make_user, login, make_target, community) -> None:
    login(make_user(Role.ADMIN))
    lic = _install(client, edition="standard", limits={"active_targets": 7})
    assert lic["edition"] == "standard" and lic["edition_label"] == "Standard"
    assert lic["limits"]["active_targets"] == 7 and lic["limits"]["seats"] == 5
    target = make_target(ready=True)
    assert _plan(client, target, use_nuclei=True).status_code == 201
    assert client.post("/api/tokens", json={"name": "ci"}).status_code == 201
    _refused(_plan(client, target, profile="focus"), "feature", feature="focus")
    ent = client.get("/api/system/entitlements").json()
    assert ent["watermark"] is None and ent["limits"]["active_targets"]["max"] == 7


def test_professional_with_the_mobile_add_on(client, make_user, login, community) -> None:
    login(make_user(Role.ADMIN))
    _install(client, edition="professional", add_ons=("mobile", "from-a-newer-build"))
    ent = client.get("/api/system/entitlements").json()
    assert {"focus", "mobile", "sso.provisioning", "client_portal"} <= set(ent["features"])
    assert ent["limits"]["organizations"]["max"] == 0  # unlimited
    r = client.post("/api/uploads", json={"kind": "apk", "filename": "a.apk", "size": 10})
    assert r.status_code == 201, r.text


def test_a_trial_is_watermarked_whatever_its_edition(client, make_user, login, community) -> None:
    login(make_user(Role.ADMIN))
    _install(client, edition="professional", term="trial", expires=_future(30))
    ent = client.get("/api/system/entitlements").json()
    assert ent["term"] == "trial" and ent["watermark"] == entitlements.TRIAL_WATERMARK
    assert "reports.unwatermarked" not in ent["features"] and "focus" in ent["features"]


def test_a_perpetual_license_never_expires(client, make_user, login, community) -> None:
    login(make_user(Role.ADMIN))
    lic = _install(
        client,
        edition="standard",
        term="perpetual",
        expires="9999-12-31",  # the far end: grace must not overflow
        updates_until="2027-06-30",
    )
    assert lic["state"] == "valid" and lic["term"] == "perpetual"
    assert lic["expires_at"] is None and lic["days_to_expiry"] is None
    assert lic["message"].startswith("Perpetual license")
    assert lic["updates_until"] == "2027-06-30"
    raw = _issue(edition="standard", term="perpetual", expires="9999-12-31")
    pub = _dev_signer().public_key_pem()
    assert lic_mod.verify(raw, pub, date(9999, 12, 30)).state == lic_mod.LicenseState.VALID


def test_grace_keeps_the_edition_and_expiry_falls_back(
    client, make_user, login, db, community
) -> None:
    login(make_user(Role.ADMIN))
    _install(client, edition="standard", expires=_future(10))
    _days_pass(db, 13)
    ent = client.get("/api/system/entitlements").json()
    assert ent["state"] == "grace" and ent["edition"] == "standard" and ent["grace_days_left"]
    _days_pass(db, 40)
    ent = client.get("/api/system/entitlements").json()
    assert ent["state"] == "expired" and ent["edition"] == "community"
    assert "Running as Community" in ent["message"]


def test_a_license_bound_to_another_installation_is_refused(
    client, make_user, login, db, community
) -> None:
    login(make_user(Role.ADMIN))
    mine = client.get("/api/system/offline").json()["installation_id"]
    assert lic_mod.INSTANCE_RE.match(mine)
    assert offline_service.installation_id(db) == mine  # made once, then kept
    other = "rsi_" + "0" * 32
    r = _post_license(client, _issue(edition="enterprise", instance=other))
    assert r.status_code == 422 and other in r.text and mine in r.text
    lic = _install(client, edition="enterprise", instance=mine)
    assert lic["edition"] == "enterprise" and lic["instance"] == mine


def test_licenses_from_before_editions_keep_their_meaning(
    client, make_user, login, make_target, community
) -> None:
    login(make_user(Role.ADMIN))
    _install(client, modules=("reporting",), cap=3)
    ent = client.get("/api/system/entitlements").json()
    assert ent["edition"] == "legacy" and ent["limits"]["active_targets"]["max"] == 3
    # Their scanning module is enforced now; it never was.
    _refused(_plan(client, make_target(ready=True)), "feature", feature="scan")
    _install(client, modules=(), cap=0, issued="2026-02-01")  # no modules: everything
    ent = client.get("/api/system/entitlements").json()
    assert set(ent["features"]) == {f.value for f in Feature} and ent["watermark"] is None


# ── Work that starts later is checked when it starts ─────────────────────────


def test_approval_and_dispatch_check_the_license_again(
    client, make_user, login, make_target, db, community
) -> None:
    login(make_user(Role.ADMIN))
    _install(client, edition="standard", expires=_future(10))
    target = make_target(ready=True)
    target.auth_kind = TargetAuthKind.HEADER  # credentials make it an authenticated scan
    db.commit()
    r = _plan(client, target)
    assert r.status_code == 201, r.text
    _days_pass(db, 40)  # expired: Community from now on
    _refused(
        client.post(f"/api/scans/{r.json()['id']}/approve", json={}),
        "feature",
        feature="scan.authenticated",
    )
    from app.scanning import dispatch

    scan = db.get(Scan, uuid.UUID(r.json()["id"]))
    assert scan.status == ScanStatus.AWAITING_APPROVAL
    reasons = dispatch._start_refusal(scan, entitlements.current(db))
    assert reasons and "Authenticated scanning" in reasons[0]


def test_a_schedule_is_skipped_when_the_license_no_longer_covers_it(
    client, make_user, login, make_target, db, community
) -> None:
    from app.db import get_sessionmaker
    from app.models import ScanSchedule
    from app.scanning import schedules

    login(make_user(Role.ADMIN))
    _install(client, edition="standard", expires=_future(10))
    target = make_target(ready=True)
    r = client.post(
        f"/api/targets/{target.id}/schedules",
        json={
            "name": "Nightly",
            "intensity": "passive",
            "cadence": "daily",
            "time_of_day": "02:30",
        },
    )
    assert r.status_code == 201, r.text
    assert client.post(f"/api/schedules/{r.json()['id']}/approve").status_code == 200
    sched = db.get(ScanSchedule, uuid.UUID(r.json()["id"]))
    # Due a minute ago. (Days ago would be a missed run, not a refused one.)
    sched.next_run_at = datetime.now(UTC) - timedelta(minutes=1)
    db.commit()
    _days_pass(db, 40)
    [result] = schedules.tick(get_sessionmaker())
    assert result.outcome == "skipped"
    db.expire_all()
    assert "Scheduled scans" in db.get(ScanSchedule, sched.id).last_detail


def test_concurrency_is_held_to_the_license(community) -> None:
    assert entitlements.concurrency_cap(entitlements.community(), 4) == 1
    ent = entitlements.Entitlements(
        edition=Edition.ENTERPRISE,
        state="valid",
        features=frozenset(Feature),
        limits={Limit.CONCURRENT_SCANS: 0},
    )
    assert entitlements.concurrency_cap(ent, 4) == 4


def test_existing_channels_keep_delivering_after_a_downgrade(db, make_user, community) -> None:
    """Making or changing a channel needs the license; one that exists keeps
    working (docs/licensing.md, principle 3)."""
    from app import notify

    admin = make_user(Role.ADMIN)
    db.add(
        NotificationChannel(
            name="Ops",
            kind="webhook",
            url="https://hooks.example.test/x",
            events=["scan.finished"],
            created_by=admin.id,
        )
    )
    db.commit()
    assert notify.emit(db, "scan.finished", {"scan": {"id": "x"}}) == 1


def test_sso_provisioning_needs_the_license_and_a_seat(db, make_user, monkeypatch, community):
    from app.routers.oidc import SsoRejected, resolve_sso_user

    admin = make_user(Role.ADMIN)
    settings = get_settings()
    monkeypatch.setattr(settings, "oidc_auto_provision", True)
    monkeypatch.setattr(settings, "oidc_default_role", "Tester")

    def claims(name: str) -> dict:
        return {"sub": name, "email": f"{name}@example.test", "email_verified": True}

    with pytest.raises(SsoRejected) as e:
        resolve_sso_user(db, "https://idp.example.test", claims("a"))
    assert e.value.code == "sso_not_provisioned"
    offline_service.install_license(db, _issue(edition="professional", limits={"seats": 1}), admin)
    db.commit()
    with pytest.raises(SsoRejected) as e:  # the admin holds the only seat
        resolve_sso_user(db, "https://idp.example.test", claims("b"))
    assert e.value.code == "sso_seat_limit"
    monkeypatch.setattr(settings, "oidc_default_role", "Developer")  # free
    user = resolve_sso_user(db, "https://idp.example.test", claims("c"))
    assert user.role == Role.DEVELOPER
    assert db.scalar(select(User).where(User.email == "c@example.test")) is not None


def test_ai_answers_with_the_built_in_proposer_without_the_license() -> None:
    from app.ai import service

    s = get_settings().model_copy(
        update={"ai_mode": "self_hosted", "ai_base_url": "http://llm.example.test/v1"}
    )
    info = service.status(s, models_licensed=False)
    assert info["mode"] == "heuristic" and info["models_licensed"] is False
    assert "Professional" in info["model_label"]
    assert service.status(s, models_licensed=True)["mode"] == "self_hosted"


# ── Reports ──────────────────────────────────────────────────────────────────


def test_reports_carry_the_edition_watermark(
    client, make_user, login, make_project, monkeypatch, community
) -> None:
    from app.reporting.generate import Rendered
    from app.routers import reports

    seen = {}

    def fake_generate(*args, **kwargs):
        seen.update(kwargs)
        return Rendered(
            filename="r.json",
            content_type="application/json",
            body=b"{}",
            snapshot={},
            title="Report",
            finding_count=0,
        )

    monkeypatch.setattr(reports, "generate", fake_generate)
    login(make_user(Role.ADMIN))
    project = make_project()
    r = client.post(
        f"/api/projects/{project.id}/reports", json={"kind": "technical", "format": "json"}
    )
    assert r.status_code == 201, r.text
    assert seen["watermark"] == entitlements.COMMUNITY_WATERMARK


def test_watermarks_mark_every_page() -> None:
    from docx import Document

    html = watermark_html("<html><body><p>x</p></body></html>", "Community <edition>")
    assert "Community &lt;edition&gt;" in html and html.index("rs-watermark") < html.index(
        "</body>"
    )
    doc = Document()
    doc.add_paragraph("Findings")
    out = io.BytesIO()
    doc.save(out)
    marked = Document(io.BytesIO(watermark_docx(out.getvalue(), "Trial license")))
    assert "TRIAL LICENSE" in "\n".join(p.text for p in marked.sections[0].header.paragraphs)
